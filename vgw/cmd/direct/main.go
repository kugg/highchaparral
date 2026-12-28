// Command direct exercises the native VGW endpoint without provider access.
package main

import (
	"context"
	"io"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"example.com/ata/voip-gateway/internal/direct"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: direct VGW_IP:PORT ATA_IP:PORT < local-account")
		os.Exit(2)
	}
	raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, 200))
	defer clear(raw)
	user, password, ok := strings.Cut(strings.TrimSuffix(string(raw), "\n"), "\n")
	if readErr != nil || !ok || len(raw) >= 200 {
		fmt.Fprintln(os.Stderr, "expected local account on stdin")
		os.Exit(2)
	}
	bind, err := netip.ParseAddrPort(os.Args[1])
	peer, peerErr := netip.ParseAddrPort(os.Args[2])
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err != nil || peerErr != nil || (direct.ServeEcho(ctx, bind, peer, user, password) != nil && ctx.Err() == nil) {
		fmt.Fprintln(os.Stderr, "direct SIP endpoint unavailable")
		os.Exit(1)
	}
}
