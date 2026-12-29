// Command vgw maintains SIP/TLS registration. A separately provisioned
// call line enables persistent provider and ATA dialogs in the same service.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	callstate "example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/phone"
	"example.com/ata/voip-gateway/internal/registration"
	"example.com/ata/voip-gateway/internal/serviceconfig"
)

func onlySourceAddress(ctx context.Context, host string, port uint16) (string, error) {
	return registrarSource(ctx, net.DefaultResolver, host, port)
}

func registrarSource(ctx context.Context, resolver *net.Resolver, host string, port uint16) (string, error) {
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// This uplink is IPv4-only. An unanswered AAAA query must not consume
	// the startup deadline when the registrar already has a usable A record.
	addresses, err := resolver.LookupIP(lookup, "ip4", host)
	if err != nil || len(addresses) == 0 || len(addresses) > 16 {
		return "", errors.New("reviewed registrar DNS unavailable")
	}
	for _, address := range addresses {
		if address == nil || address.To4() == nil || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() {
			continue
		}
		remote := &net.UDPAddr{IP: address, Port: int(port)}
		conn, dialErr := net.DialUDP("udp4", nil, remote) // source selection only; sends NO packet
		if dialErr != nil {
			continue
		}
		selected := conn.LocalAddr().(*net.UDPAddr).IP
		_ = conn.Close()
		if selected != nil && selected.To4() != nil && !selected.IsUnspecified() && !selected.IsMulticast() {
			return selected.String(), nil
		}
	}
	return "", errors.New("reviewed registrar source address unavailable")
}

func selectedBindIPv4(selected, override string) (string, error) {
	if override == "" {
		return selected, nil
	}
	ip := net.ParseIP(override)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return "", errors.New("invalid local SIP bind address")
	}
	// Bind and immediately close a packet-free socket to prove the
	// configured IPv4 address belongs to this host before SIP traffic.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.To4()})
	if err != nil {
		return "", errors.New("unowned local SIP bind address")
	}
	_ = probe.Close()
	return ip.To4().String(), nil
}

func run(args []string, out io.Writer) (runErr error) {
	flags := flag.NewFlagSet("vgw", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // never reflect an argv string containing a credential
	runtimeFlags := serviceconfig.BindRuntimeFlags(flags, serviceconfig.DefaultRuntimeOptions())
	check := flags.Bool("check-config", false, "verify fixed service config without contacting provider")
	serve := flags.Bool("serve", false, "maintain upstream SIP/TLS registration; --call-config enables calling")
	callConfig := flags.String("call-config", "", "protected persistent ATA call-line profile")
	office := flags.Bool("office-account", false, "use the dedicated office SIP profile without PBX credentials")
	registerOnly := flags.Bool("registration-only", false, "authenticate both endpoints with all calls disabled")
	debug := flags.Bool("debug", false, "write bounded redacted line diagnostics to stderr")
	byok := flags.Bool("serve-byok", false, "run one-at-a-time browser BYOK softphone service")
	testCheck := flags.Bool("test-register-check", false, "check owner-only development credential shape offline")
	testOnce := flags.Bool("test-register-once", false, "one bounded development REGISTER and Unregister; no INVITE")
	testStatus := flags.Bool("test-register-status", false, "read fixed-category one-use development result")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		((*office || *registerOnly || *debug) && *callConfig == "") ||
		(*callConfig != "" && !*serve && !*check) ||
		(boolInt(*check)+boolInt(*serve)+boolInt(*byok)+boolInt(*testCheck)+boolInt(*testOnce)+boolInt(*testStatus) > 1) {
		return errors.New("unsupported vgw operation; no network used")
	}
	defaultPath := serviceconfig.Path
	if *office {
		defaultPath = serviceconfig.OfficePath
	}
	if *byok {
		defaultPath = serviceconfig.BYOKPath
	}
	options, err := runtimeFlags.OptionsFor(defaultPath)
	if err != nil {
		return errors.New("invalid trusted vgw runtime options; no network used")
	}
	if *testStatus {
		return reportTestRegisterStatus(out)
	}
	if *testCheck {
		return checkTestRegisterCredentials(out)
	}
	if *testOnce {
		return runTestRegisterOnce(out)
	}
	if !*check && !*serve && !*byok {
		_, _ = fmt.Fprintln(out, "DRY RUN: voip-gateway config/connector; no file, VM or provider network access")
		return nil
	}
	if *byok {
		return runBYOK(out, options)
	}
	var c serviceconfig.Config
	var extension string
	if *office {
		account, readErr := serviceconfig.ReadOfficeWithOptions(options)
		if readErr != nil || options.OfficePort != serviceconfig.DefaultOfficePort {
			return errors.New("dedicated office profile unavailable")
		}
		extension = account.Extension
		c = serviceconfig.Config{UpstreamHost: account.Registrar, UpstreamTLSName: account.TLSName,
			UpstreamPort: options.OfficePort, UpstreamUsername: account.AuthUser,
			UpstreamPassword: string(account.Password), CAOnly: true}
		account.Clear()
	} else {
		c, err = serviceconfig.ReadWithOptions(options)
	}
	if err != nil {
		return errors.New("owner-private vgw config unavailable")
	}
	var line serviceconfig.CallLine
	if *callConfig != "" {
		line, err = serviceconfig.ReadCallLine(options, *callConfig)
		explicitState := false
		flags.Visit(func(f *flag.Flag) { explicitState = explicitState || f.Name == "state-dir" })
		if err != nil || line.Password == c.UpstreamPassword || line.RegistrationOnly != *registerOnly ||
			(*office && line.Extension != extension) || !explicitState || options.StateDir == serviceconfig.DefaultRuntimeOptions().StateDir {
			return errors.New("persistent call-line profile unavailable")
		}
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return errors.New("vgw system CA trust unavailable")
	}
	if _, err := serviceconfig.TLSClient(c, roots); err != nil {
		return errors.New("vgw provider identity trust unavailable")
	}
	if *check {
		_, _ = fmt.Fprintln(out, "vgw private config/CA/hostname/TLS policy syntax PASS; no network used")
		return nil
	}
	logFile, err := serviceconfig.OpenErrorLog(c.ErrorLogPath, options.UID, options.GID)
	if err != nil {
		return errors.New("owner-only vgw error log unavailable")
	}
	if logFile != nil {
		defer func() {
			category := "VGW_SERVICE_STOPPED"
			if runErr != nil {
				category = "VGW_SERVICE_REFUSED"
			}
			if serviceconfig.WriteLogCategory(logFile, category) != nil && runErr == nil {
				runErr = errors.New("bounded vgw error log unavailable")
			}
			_ = logFile.Close()
		}()
	}
	closePID, err := serviceconfig.OpenPIDFile(options)
	if err != nil {
		return errors.New("owned vgw PID file unavailable")
	}
	defer func() {
		if closePID() != nil && runErr == nil {
			runErr = errors.New("owned vgw PID file cleanup incomplete")
		}
	}()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	local, err := onlySourceAddress(ctx, c.UpstreamHost, c.UpstreamPort)
	if err != nil {
		return errors.New("vgw local registrar source address unavailable")
	}
	local, err = selectedBindIPv4(local, c.BindIPv4)
	if err != nil {
		return errors.New("reviewed SIP bind address unavailable")
	}
	seenRegister, seenRefresh := false, false
	observe := func(refreshed bool) error {
		category := "VGW_REGISTER_ACCEPTED"
		if refreshed {
			if seenRefresh {
				return nil
			}
			seenRefresh, category = true, "VGW_REGISTER_REFRESHED"
		} else {
			if seenRegister {
				return nil
			}
			seenRegister = true
		}
		_, err := fmt.Fprintln(out, category)
		if err == nil {
			err = serviceconfig.WriteLogCategory(logFile, category)
		}
		return err
	}
	if *callConfig != "" {
		if !serviceconfig.TrustedAncestors(options.StateDir, options.UID) {
			return errors.New("persistent call-state directory unavailable")
		}
		ledger, err := callstate.OpenDirectJournal(options.StateDir)
		if err != nil {
			return errors.New("persistent call journal unavailable or unsettled")
		}
		defer ledger.Close()
		return phone.Run(ctx, c, roots, local, line, ledger, observe, phone.Options{
			Debug: *debug, RuntimeDir: options.RuntimeDir, StateDir: options.StateDir, Office: *office,
		})
	}
	if err := registration.RunUpstreamObserved(ctx, c, roots, local, func() error { return observe(false) }, func() error { return observe(true) }); err != nil {
		return errors.New("vgw registration unavailable; no call retry")
	}
	return nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		// Fixed category only. Do not log the provider library error,
		// hostname, SIP headers, credentials, Contact or TLS certificate.
		slog.Error("vgw operation stopped", "category", "registration-or-config")
		os.Exit(2)
	}
}
