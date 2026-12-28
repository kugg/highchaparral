// Package direct accepts one local SIP dialog at a time from a fixed peer.
package direct

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"example.com/ata/voip-gateway/internal/safesip"
	"github.com/emiago/diago"
	"github.com/emiago/diago/media"
	"github.com/emiago/diago/media/sdp"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

func valid(a netip.AddrPort) bool {
	return a.Port() != 0 && a.Addr().Is4() && a.Addr().IsPrivate()
}

// Select capabilities explicitly. Device names and User-Agent are untrusted.
func localCodec(name string) (media.Codec, error) {
	switch name {
	case "pcma":
		return media.CodecAudioAlaw, nil
	case "pcmu":
		return media.CodecAudioUlaw, nil
	default:
		return media.Codec{}, errors.New("unsupported local codec")
	}
}

func offer(raw []byte, peer netip.AddrPort, codec media.Codec) (netip.AddrPort, bool) {
	if !valid(peer) {
		return netip.AddrPort{}, false
	}
	return parseOffer(raw, peer, codec)
}

func parseOffer(raw []byte, peer netip.AddrPort, codec media.Codec) (netip.AddrPort, bool) {
	if len(raw) > 2<<10 || !bytes.HasSuffix(raw, []byte("\r\n")) {
		return netip.AddrPort{}, false
	}
	payload := strconv.Itoa(int(codec.PayloadType))
	mapping := "a=rtpmap:" + payload + " " + strings.ToUpper(codec.Name) + "/8000"
	lines := bytes.Split(raw[:len(raw)-2], []byte("\r\n"))
	if len(lines) < 6 || string(lines[0]) != "v=0" || !safesip.ValidOrigin(string(lines[1]), string(lines[2])) || string(lines[4]) != "t=0 0" {
		return netip.AddrPort{}, false
	}
	seen := make(map[string]bool)
	for i, line := range lines {
		if len(line) < 2 || (i < 6 && line[0] != "vosctm"[i]) || (i >= 6 && line[0] != 'a') {
			return netip.AddrPort{}, false
		}
		key := strings.ToLower(string(line))
		if seen[key] {
			return netip.AddrPort{}, false
		}
		seen[key] = true
		if len(line) < 2 || line[1] != '=' || bytes.ContainsAny(line, "\r\n\x00") {
			return netip.AddrPort{}, false
		}
		if line[0] == 'a' && !bytes.Equal(line, []byte("a=sendrecv")) &&
			!bytes.EqualFold(line, []byte(mapping)) && !bytes.Equal(line, []byte("a=ptime:20")) {
			return netip.AddrPort{}, false
		}
	}
	sd := sdp.SessionDescription{}
	if sdp.Unmarshal(raw, &sd) != nil || len(sd.Values("c")) != 1 ||
		sd.Value("c") != "IN IP4 "+peer.Addr().String() || len(sd.Values("m")) != 1 {
		return netip.AddrPort{}, false
	}
	f := strings.Fields(sd.Value("m"))
	if len(f) != 4 || f[0] != "audio" || f[2] != "RTP/AVP" || f[3] != payload {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(f[1], 10, 16)
	if err != nil || port < 1<<10 || port%2 != 0 || uint16(port) == peer.Port() || uint16(port)+1 == peer.Port() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(peer.Addr(), uint16(port)), true
}

// ServeEcho provides a local call to extension 8 on an isolated voice LAN.
// Source filtering is not authentication. There is no upstream dial path.
func ServeEcho(ctx context.Context, bind, peer netip.AddrPort, user, password, codecName string) error {
	codec, err := localCodec(codecName)
	if err != nil {
		return err
	}
	if !valid(bind) || !valid(peer) || bind.Addr() == peer.Addr() {
		return errors.New("distinct private IPv4 endpoints required")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil || !onVoiceLink(addrs, bind.Addr(), peer.Addr()) {
		return errors.New("ATA must share the configured voice interface subnet")
	}
	if !regexp.MustCompile(`^[0-9]{1,16}$`).MatchString(user) || !regexp.MustCompile(`^[!-~]{16,128}$`).MatchString(password) {
		return errors.New("invalid local account")
	}
	return serveEcho(ctx, bind, peer, user, password, codec, 30*time.Second)
}

func onVoiceLink(addrs []net.Addr, local, peer netip.Addr) bool {
	onLink := false
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			continue
		}
		if prefix.Addr() == peer {
			return false
		}
		if prefix.Addr() == local && prefix.Contains(peer) {
			onLink = true
		}
	}
	return onLink
}

func serveEcho(ctx context.Context, bind, peer netip.AddrPort, user, password string, codec media.Codec, duration time.Duration) error {
	r := registrar{user: user, password: password}
	var active atomic.Pointer[echoDialog]
	ua, err := sipgo.NewUA(sipgo.WithUserAgentTransportLayerOptions(
		sip.WithTransportLayerReadFilter(echoFilter(bind, peer, user, &active))))
	if err != nil {
		return err
	}
	defer ua.Close()
	socket, err := listenPeerUDP(bind, peer)
	if err != nil {
		return err
	}
	defer socket.Close()
	defer context.AfterFunc(ctx, func() { _ = socket.Close() })()
	server, err := sipgo.NewServer(ua, sipgo.WithServerLogger(safesip.Logger))
	if err != nil {
		return err
	}
	server.OnRegister(func(req *sip.Request, tx sip.ServerTransaction) {
		if req.Source() == peer.String() {
			_ = tx.Respond(r.response(req, bind, peer, time.Now()))
		}
	})
	d := diago.NewDiago(ua, diago.WithServer(server), diago.WithLogger(safesip.Logger),
		diago.WithTransport(diago.Transport{Transport: "udp", RewriteContact: true, BindHost: bind.Addr().String(), BindPort: int(bind.Port())}))
	var busy atomic.Bool
	d.HandleFunc(func(dialog *diago.DialogServerSession) {
		req := dialog.InviteRequest
		if req.Source() != peer.String() || req.Recipient.User != "8" ||
			req.From() == nil || req.From().Address.User != user || !r.active(time.Now()) {
			_ = dialog.Respond(sip.StatusForbidden, "Forbidden", nil)
			return
		}
		dst, ok := parseOffer(req.Body(), peer, codec)
		if !ok {
			_ = dialog.Respond(sip.StatusNotAcceptableHere, "Not Acceptable Here", nil)
			return
		}
		if !busy.CompareAndSwap(false, true) {
			_ = dialog.Respond(sip.StatusBusyHere, "Busy Here", nil)
			return
		}
		defer busy.Store(false)
		session, err := listenEchoMedia(bind.Addr(), dst, codec)
		if err != nil {
			_ = dialog.Respond(sip.StatusTemporarilyUnavailable, "Temporarily Unavailable", nil)
			return
		}
		defer session.Close()
		active.Store(&echoDialog{id: dialog.ID, seq: req.CSeq().SeqNo})
		defer active.Store(nil)
		// Signal with an answer built from the already-approved codec and
		// bound sockets. Do not let Answer reopen unguarded media sockets.
		if err := dialog.RespondSDP(session.LocalSDP(true)); err != nil {
			return
		}
		rtp := media.NewRTPSession(session)
		defer rtp.MonitorClose()
		if rtp.MonitorBackground() != nil {
			return
		}
		reader := media.NewRTPPacketReaderSession(rtp)
		writer := media.NewRTPPacketWriterSession(rtp)
		defer writer.ClockDisable()
		if session.StopRTP(1, duration) != nil {
			return
		}
		wake := func() { _ = session.StopRTP(1, 0) }
		defer context.AfterFunc(ctx, wake)()
		defer context.AfterFunc(dialog.Context(), wake)()
		var buf [2 << 10]byte
		for ctx.Err() == nil && dialog.Context().Err() == nil {
			n, err := reader.Read(buf[:])
			if err != nil {
				return
			}
			if n != 160 || reader.PacketHeader.Version != 2 || reader.PacketHeader.PayloadType != codec.PayloadType {
				continue
			}
			if written, err := writer.Write(buf[:n]); err != nil || written != n {
				return
			}
		}
	})
	return server.ServeUDP(socket)
}
