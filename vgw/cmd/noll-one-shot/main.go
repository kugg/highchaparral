// Command noll-one-shot is an explicitly staged, one-use outbound
// SPA112-to-Eventphone diagnostic. It is not a persistent office service.
package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"example.com/ata/voip-gateway/internal/asterisk"
	"example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/callapproval"
	"example.com/ata/voip-gateway/internal/office"
	"example.com/ata/voip-gateway/internal/provider"
	"example.com/ata/voip-gateway/internal/serviceconfig"
)

var attemptID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{7,63}$`)

func ownedKey(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() != 32 {
		return nil, errors.New("one-use Noll key unavailable")
	}
	info, ok := before.Sys().(*syscall.Stat_t)
	if !ok || info.Uid != uint32(os.Geteuid()) || info.Nlink != 1 {
		return nil, errors.New("one-use Noll key ownership changed")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("one-use Noll key unavailable")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("one-use Noll key changed")
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(f, key); err != nil {
		return nil, errors.New("one-use Noll key unreadable")
	}
	return key, nil
}

func privateDir(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid())
}

func stage(root, id string) error {
	if !privateDir(root) || !attemptID.MatchString(id) {
		return errors.New("Noll stage ownership unavailable")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return errors.New("Noll stage unavailable")
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "attempt-") || entry.Name() == "approval.key" || entry.Name() == "result.json" {
			return errors.New("Noll stage already reserved; no replay")
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return errors.New("Noll approval key unavailable")
	}
	f, err := os.OpenFile(filepath.Join(root, "approval.key"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("Noll approval key already exists")
	}
	if n, writeErr := f.Write(key); writeErr != nil || n != len(key) {
		_ = f.Close()
		return errors.New("Noll approval key not durable")
	}
	if f.Sync() != nil || f.Close() != nil {
		return errors.New("Noll approval key not durable")
	}
	if _, err := callapproval.Reserve(root, id, "0310", key); err != nil {
		return errors.New("Noll attempt could not be reserved")
	}
	return nil
}

func sourceIPv4(address string) bool {
	ip := net.ParseIP(address)
	if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.To4()})
	if err != nil {
		return false
	}
	return socket.Close() == nil // no packet sent
}

func writeResult(root, category string, result office.NollResult) error {
	if category != "pass" && category != "unconfirmed" {
		return errors.New("Noll result category invalid")
	}
	f, err := os.OpenFile(filepath.Join(root, "result.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("Noll result already exists")
	}
	defer f.Close()
	record := struct {
		Category  string `json:"category"`
		ToPhone   uint64 `json:"to_phone_rtp"`
		FromPhone uint64 `json:"from_phone_rtp"`
	}{category, result.HandsetRTP.ToHandset, result.HandsetRTP.FromHandset}
	if json.NewEncoder(f).Encode(record) != nil || f.Sync() != nil {
		return errors.New("Noll result not durable")
	}
	dir, err := os.Open(root)
	if err != nil {
		return errors.New("Noll result directory unavailable")
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errors.New("Noll result directory not durable")
	}
	return nil
}

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("noll-one-shot", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	options := serviceconfig.BindRuntimeFlags(flags, serviceconfig.DefaultRuntimeOptions())
	prepare := flags.Bool("stage", false, "reserve one offline approved target")
	call := flags.Bool("run", false, "one bounded outbound call")
	id := flags.String("attempt-id", "", "one-use owner stage identifier")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*prepare && *call) {
		return errors.New("Noll test command refused")
	}
	if !*prepare && !*call {
		_, _ = fmt.Fprintln(out, "DRY_RUN_NOLL_NO_PHONE_OR_PROVIDER")
		return nil
	}
	selected, err := options.Options()
	if err != nil || !privateDir(selected.StateDir) || !attemptID.MatchString(*id) || os.Geteuid() == 0 {
		return errors.New("Noll test runtime unavailable")
	}
	config, err := serviceconfig.ReadWithOptions(selected)
	if err != nil || config.UpstreamHost != "hg.eventphone.de" || config.UpstreamTLSName != config.UpstreamHost ||
		config.UpstreamPort != 5061 || !config.CAOnly || !sourceIPv4(config.BindIPv4) {
		return errors.New("Noll test account or source unavailable")
	}
	peer, err := serviceconfig.ReadARIPeerCertificateWithOptions(selected)
	if err != nil {
		return errors.New("Noll authenticated ARI peer unavailable")
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return errors.New("Noll CA roots unavailable")
	}
	if _, err := serviceconfig.TLSClient(config, roots); err != nil {
		return errors.New("Noll provider TLS trust unavailable")
	}
	if *prepare {
		if err := stage(selected.StateDir, *id); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, "NOLL_0310_STAGE_RESERVED_NO_CALL")
		return nil
	}
	key, err := ownedKey(filepath.Join(selected.StateDir, "approval.key"))
	if err != nil {
		return err
	}
	ari, err := asterisk.New(asterisk.Config{BaseURL: config.ARIBaseURL, PeerCertificate: peer,
		Username: config.ARIUser, Password: config.ARIPassword,
		Timeout: 3 * time.Second, Target: asterisk.NollTestDesk})
	if err != nil {
		return errors.New("Noll ARI configuration unavailable")
	}
	defer ari.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	result, callErr := office.CallNollOnce(ctx, ari, provider.Profile{
		Host: config.UpstreamHost, TLSName: config.UpstreamTLSName, Port: int(config.UpstreamPort),
		BindIPv4: config.BindIPv4, BindPort: int(config.BindPort), Roots: roots,
	}, byok.Credentials{Identity: config.UpstreamUsername, Password: []byte(config.UpstreamPassword), Target: "0310"},
		filepath.Join(selected.StateDir, "attempt-"+*id+".json"), key)
	category := "pass"
	if callErr != nil {
		category = "unconfirmed"
	}
	if writeResult(selected.StateDir, category, result) != nil || callErr != nil {
		return errors.New("Noll one-use call unconfirmed; no retry")
	}
	_, _ = fmt.Fprintln(out, "NOLL_0310_TWO_WAY_MEDIA_AND_CLEANUP_PASS")
	return nil
}

func main() {
	syscall.Umask(077)
	if run(os.Args[1:], os.Stdout) != nil {
		_, _ = fmt.Fprintln(os.Stdout, "NOLL_0310_REFUSED_OR_UNCONFIRMED")
		os.Exit(2)
	}
}
