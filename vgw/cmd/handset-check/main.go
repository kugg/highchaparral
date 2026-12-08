// Command handset-check performs one explicitly staged handset listening check.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"example.com/ata/voip-gateway/internal/asterisk"
	"example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/handsetcheck"
	"example.com/ata/voip-gateway/internal/provider"
	"example.com/ata/voip-gateway/internal/serviceconfig"
)

var refused = errors.New("handset check unavailable")

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("handset-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	runtime := serviceconfig.BindRuntimeFlags(flags, serviceconfig.DefaultRuntimeOptions())
	mode := flags.String("mode", "plan", "plan, preflight, stage or run")
	routeFile := flags.String("route-file", "", "protected route file (default: handset-route next to config)")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return refused
	}
	switch *mode {
	case "plan":
		_, err := fmt.Fprintln(out, "HANDSET_CHECK_PLAN")
		return err
	case "preflight", "stage", "run":
	default:
		return refused
	}
	options, err := runtime.Options()
	if err != nil {
		return refused
	}
	attempt, err := handsetcheck.OpenAttempt(options.StateDir)
	if err != nil {
		return refused
	}
	defer attempt.Close()
	config, err := serviceconfig.ReadWithOptions(options)
	if err != nil || !config.CAOnly {
		return refused
	}
	route, err := serviceconfig.ReadHandsetRoute(options, *routeFile)
	if err != nil {
		return refused
	}
	peer, err := serviceconfig.ReadARIPeerCertificateWithOptions(options)
	if err != nil {
		return refused
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil || roots.Equal(x509.NewCertPool()) {
		return refused
	}
	if _, err := serviceconfig.TLSClient(config, roots); err != nil {
		return refused
	}
	profile := provider.Profile{Host: config.UpstreamHost, TLSName: config.UpstreamTLSName,
		Port: int(config.UpstreamPort), BindIPv4: config.BindIPv4, BindPort: int(config.BindPort), Roots: roots}
	credentials := byok.Credentials{Identity: config.UpstreamUsername, Password: []byte(config.UpstreamPassword), Target: route.Destination}
	defer credentials.Clear()
	ip := net.ParseIP(config.BindIPv4)
	if provider.Validate(profile, credentials) != nil || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return refused
	}
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.To4()})
	if err != nil {
		return refused
	}
	if probe.Close() != nil {
		return refused
	}
	ari, err := asterisk.NewHandsetCheck(asterisk.Config{BaseURL: config.ARIBaseURL, PeerCertificate: peer,
		Username: config.ARIUser, Password: config.ARIPassword, Timeout: 3 * time.Second}, route.AOR)
	if err != nil {
		return refused
	}
	defer ari.Close()
	if *mode == "preflight" {
		_, err := fmt.Fprintln(out, "HANDSET_CHECK_PREFLIGHT_PASS")
		return err
	}
	binding := handsetcheck.Binding(config, route, peer)
	if *mode == "stage" {
		if attempt.Reserve(binding, time.Now()) != nil {
			return refused
		}
		_, err := fmt.Fprintln(out, "HANDSET_CHECK_STAGED")
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if attempt.Spend(binding, time.Now()) != nil {
		return refused
	}
	result := handsetcheck.Call(ctx, ari, profile, credentials)
	if attempt.Record(result) != nil {
		return refused
	}
	_, _ = fmt.Fprintln(out, "HANDSET_CHECK_RESULT", result.Status, result.End, result.Provider)
	if result.Status != "transport-verified" {
		return refused
	}
	return nil
}

func main() {
	syscall.Umask(077)
	if run(os.Args[1:], os.Stdout) != nil {
		fmt.Println("HANDSET_CHECK_UNCONFIRMED")
		os.Exit(2)
	}
}
