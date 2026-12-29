package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDefaultDryRunAndBadArgumentsDoNotEchoCredentials(t *testing.T) {
	var stdout bytes.Buffer
	if err := run(nil, &stdout); err != nil || !strings.Contains(stdout.String(), "DRY RUN") {
		t.Fatal("default vgw command should not read config or open network")
	}
	stdout.Reset()
	for _, args := range [][]string{
		{"--password=synthetic-secret-only"},
		{"--serve", "--check-config"},
		{"--serve", "--serve-byok"},
		{"--check-config", "--serve-byok"},
		{"--serve-byok", "--call-config=/etc/fixture-only"},
		{"--serve", "--registration-only"},
		{"--debug"},
		{"--office-account", "--check-config"},
		{"--serve", "unexpected"},
	} {
		err := run(args, &stdout)
		if err == nil || strings.Contains(err.Error(), "synthetic-secret-only") || stdout.Len() != 0 {
			t.Fatal("untrusted argv accepted or secret echoed")
		}
	}
}

func TestCheckConfigFromRootlessPrivatePathWithoutEtcOrProvider(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(directory, 0700) != nil {
		t.Fatal("synthetic rootless config directory unavailable")
	}
	path := filepath.Join(directory, "vgw.config")
	logPath := filepath.Join(directory, "vgw_error.log")
	content := "ARI_USER=synthetic\nARI_PASSWORD=synthetic_secure_ari_password\n" +
		"UPSTREAM_HOST=sip.provider.test\nUPSTREAM_PORT=15061\n" +
		"UPSTREAM_TLS_NAME=sip.provider.test\nUPSTREAM_USERNAME=synthetic\n" +
		"UPSTREAM_PASSWORD=unit-only\nUPSTREAM_CERT_SHA256=ca-only\n" +
		"ARI_BASE_URL=https://127.0.0.1:18088\nSIP_BIND_IPV4=127.0.0.1\nSIP_BIND_PORT=15062\n" +
		"ERROR_LOG_PATH=" + logPath + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil || os.Chmod(path, 0600) != nil {
		t.Fatal("synthetic rootless config unavailable")
	}
	args := []string{"--check-config", "--config=" + path,
		"--run-uid=" + strconv.Itoa(os.Geteuid()), "--run-gid=" + strconv.Itoa(os.Getegid())}
	var out bytes.Buffer
	if err := run(args, &out); err != nil || !strings.Contains(out.String(), "syntax PASS") {
		t.Fatal("local config check required /etc or refused reviewed rootless options")
	}
	if _, err := os.Lstat(logPath); !os.IsNotExist(err) {
		t.Fatal("offline config check opened a log or listener")
	}
	line := filepath.Join(directory, "line.config")
	lineText := "ATA_BIND=192.168.10.1:5060\nATA_PEER=192.168.10.2:5060\nATA_USER=1001\n" +
		"ATA_PASSWORD=synthetic-fixture-only-phrase\nATA_CODEC=pcma\nPROVIDER_EXTENSION=2001\n" +
		"PROVIDER_MEDIA_IPV4=192.0.2.30\nPROVIDER_MEDIA_PROFILE=sdes-aes128-sha1-80\nDIAL_ALLOW=2002\n"
	if err := os.WriteFile(line, []byte(lineText), 0600); err != nil {
		t.Fatal("fixture call line could not be provisioned")
	}
	out.Reset()
	if err := run(append(args, "--call-config="+line), &out); err == nil || out.Len() != 0 {
		t.Fatal("persistent calling accepted an implicit state directory")
	}
	if err := run(append(args, "--call-config="+line, "--state-dir="+filepath.Join(directory, "call-state")), &out); err != nil || !strings.Contains(out.String(), "syntax PASS") {
		t.Fatal("valid persistent calling configuration failed offline validation")
	}
	account := filepath.Join(directory, "office.config")
	if err := os.WriteFile(account, []byte("Server/Registrar: pbx-epvpn-voip.eventphone.de\nAuthUser: 2001\nPassword: synthetic-provider-only\nExtension: 2001\n"), 0600); err != nil {
		t.Fatal(err)
	}
	lineText = strings.NewReplacer("192.0.2.30", "none", "DIAL_ALLOW=2002", "DIAL_ALLOW=none").Replace(lineText)
	if err := os.WriteFile(line, []byte(lineText), 0600); err != nil {
		t.Fatal(err)
	}
	officeArgs := []string{"--check-config", "--config=" + account, "--call-config=" + line, "--office-account", "--state-dir=" + filepath.Join(directory, "call-state")}
	if run(officeArgs, &out) == nil {
		t.Fatal("registration-only profile was allowed in call mode")
	}
	if err := run(append(officeArgs, "--registration-only", "--debug"), &out); err != nil {
		t.Fatal("office profile should not need ARI")
	}
	out.Reset()
	if err := run(append(args, "--run-uid=0001"), &out); err == nil || out.Len() != 0 {
		t.Fatal("ambiguous runtime identity accepted or reflected")
	}
	link := filepath.Join(directory, "config-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--check-config", "--config=" + link}, &out); err == nil || out.Len() != 0 {
		t.Fatal("rootless config symlink accepted or reflected")
	}
}

func TestBYOKServiceRefusesWrongIdentityBeforeOpeningAnySocket(t *testing.T) {
	var stdout bytes.Buffer
	if err := run([]string{"--serve-byok"}, &stdout); err == nil || stdout.Len() != 0 {
		t.Fatal("unowned BYOK service started without a vgw user, owned dirs and private config")
	}
}

func TestSourceAddressProbeNeverNeedsProviderConnection(t *testing.T) {
	selected, err := onlySourceAddress(context.Background(), "127.0.0.1", 5061)
	if err != nil || selected != "127.0.0.1" {
		t.Fatal("source address probe failed for synthetic local provider")
	}
	if _, err := onlySourceAddress(context.Background(), "%%invalid", 5061); err == nil {
		t.Fatal("malformed provider name accepted")
	}
}

// Serve the Go resolver's length-prefixed DNS exchange entirely in memory.
// Only the packet-free source probe itself touches a loopback socket.
type registrarDNS struct {
	answerA, silentAAAA bool
	sawA, sawAAAA       atomic.Bool
}

func (d *registrarDNS) serve(ctx context.Context, server net.Conn) {
	defer server.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = server.SetDeadline(deadline)
	}
	var size uint16
	if binary.Read(server, binary.BigEndian, &size) != nil {
		return
	}
	data := make([]byte, size)
	var query dnsmessage.Message
	if _, err := io.ReadFull(server, data); err != nil || query.Unpack(data) != nil || len(query.Questions) != 1 {
		return
	}
	q := query.Questions[0]
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true},
		Questions: query.Questions,
	}
	switch q.Type {
	case dnsmessage.TypeAAAA:
		d.sawAAAA.Store(true)
		if d.silentAAAA {
			<-ctx.Done()
			return
		}
	case dnsmessage.TypeA:
		d.sawA.Store(true)
		if d.answerA {
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class},
				Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
			}}
		}
	}
	packed, err := reply.Pack()
	if err == nil && binary.Write(server, binary.BigEndian, uint16(len(packed))) == nil {
		_, _ = server.Write(packed)
	}
}

func TestRegistrarSourceDNS(t *testing.T) {
	for _, tc := range []struct {
		name       string
		answerA    bool
		silentAAAA bool
	}{
		{name: "healthy", answerA: true},
		{name: "noAddress"},
		{name: "silentAAAA", answerA: true, silentAAAA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			dns := registrarDNS{answerA: tc.answerA, silentAAAA: tc.silentAAAA}
			resolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
				client, server := net.Pipe()
				go dns.serve(ctx, server)
				return client, nil
			}}
			ip, err := registrarSource(ctx, resolver, "registrar.test.", 5061)
			if !dns.sawA.Load() || ctx.Err() != nil {
				t.Fatalf("IPv4 startup: A=%t AAAA=%t context=%v", dns.sawA.Load(), dns.sawAAAA.Load(), ctx.Err())
			}
			if tc.answerA && (ip != "127.0.0.1" || err != nil) {
				t.Fatalf("usable IPv4 answer: selected %q, err=%v", ip, err)
			}
			if !tc.answerA && (ip != "" || err == nil) {
				t.Fatal("selected a source without an IPv4 answer")
			}
		})
	}
}
