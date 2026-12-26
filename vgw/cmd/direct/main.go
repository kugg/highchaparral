// Command direct exercises the native VGW endpoint without provider access.
package main

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"example.com/ata/voip-gateway/internal/direct"
)

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: direct VGW_IP:PORT ATA_IP:PORT [pcma|pcmu] < local-account")
		os.Exit(2)
	}
	codec := "pcma"
	if len(os.Args) == 4 {
		codec = os.Args[3]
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
	if err != nil || peerErr != nil || (direct.ServeEcho(ctx, bind, peer, user, password, codec) != nil && ctx.Err() == nil) {
		fmt.Fprintln(os.Stderr, "direct SIP endpoint unavailable")
		os.Exit(1)
	}
}
