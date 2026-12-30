package phone

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"example.com/ata/voip-gateway/internal/direct"
	"example.com/ata/voip-gateway/internal/safesip"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	"golang.org/x/time/rate"
)

var (
	errFlow       = errors.New("persistent SIP flow unavailable")
	errMedia      = errors.New("persistent call media refused")
	errSettlement = errors.New("persistent call settlement unconfirmed")
)

const transactionTime = 5 * time.Second

type wire struct {
	ua          *sipgo.UserAgent
	client      *sipgo.Client
	local, peer netip.AddrPort
	kind        string
	conn        atomic.Pointer[sip.Connection]
	done        <-chan struct{} // present on the UDP listener
}

type readyPacketConn struct {
	net.PacketConn
	ready chan struct{}
}

func (c *readyPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-c.ready:
	default:
		close(c.ready) // one reader; sipgo publishes the socket first
	}
	return c.PacketConn.ReadFrom(b)
}

func openWire(ctx context.Context, bind, peer netip.AddrPort, trust *tls.Config,
	handle func(*wire, *sip.Request, sip.ServerTransaction)) (*wire, error) {
	w := &wire{local: bind, peer: peer, kind: "UDP"}
	var used atomic.Bool
	var transport sip.TransportsConfig
	if trust != nil {
		w.kind = "TLS"
		// The library may try to replace a lost connection. No operation
		// (including ACK or BYE) may put an existing dialog on a new flow.
		transport.TLS = &sip.TransportTLS{TransportTCP: &sip.TransportTCP{
			ReadTimeout: 2 * time.Minute, WriteTimeout: transactionTime,
			DialerCreate: func(local net.Addr) net.Dialer {
				return net.Dialer{LocalAddr: local, Timeout: transactionTime,
					ControlContext: func(_ context.Context, _, addr string, _ syscall.RawConn) error {
						if addr != peer.String() || !used.CompareAndSwap(false, true) {
							return errFlow
						}
						return nil
					}}
			},
		}}
	}
	log := safesip.Logger
	parser := sip.NewParser()
	parser.MaxMessageLength = 8 << 10
	ingress := rate.NewLimiter(80, 32)
	stream := safesip.StreamGuard()
	filter := func(props sip.TransportReadProps, data []byte) ([]byte, error) {
		if props.RemoteAddr.String() != peer.String() || !ingress.Allow() {
			if trust != nil {
				return nil, errFlow // never drop part of a TLS message and resume parsing
			}
			return nil, nil
		}
		if trust == nil {
			msg := safesip.Datagram(data)
			if msg == nil || !sipHeaders(msg) {
				return nil, nil
			}
			if req, ok := msg.(*sip.Request); ok {
				v := req.Via()
				port := v.Port
				if port == 0 {
					port = sip.DefaultUdpPort
				}
				if v.Transport != "UDP" || v.Host != peer.Addr().String() || port != int(peer.Port()) ||
					v.Params.Has("received") || v.Params.Has("maddr") || !fixedDialogProfile(req) || req.CSeq().MethodName != req.Method {
					return nil, nil
				}
				if p, ok := v.Params.Get("rport"); ok && p != "" {
					return nil, nil
				}
			}
		}
		if trust != nil {
			return stream(props, data)
		}
		return data, nil
	}
	noPeerDNS := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errFlow
	}}
	ua, err := sipgo.NewUA(sipgo.WithUserAgenTLSConfig(trust), sipgo.WithUserAgentParser(parser), sipgo.WithUserAgentDNSResolver(noPeerDNS),
		sipgo.WithUserAgentTransportLayerOptions(sip.WithTransportLayerLogger(log), sip.WithTransportLayerReadFilter(filter),
			sip.WithTransportLayerTransports(transport)),
		sipgo.WithUserAgentTransactionLayerOptions(sip.WithTransactionLayerLogger(log), sip.WithTransactionLayerTerminateOnConnClose(),
			sip.WithTransactionLayerUnhandledResponseHandler(func(*sip.Response) {})))
	if err != nil {
		return nil, errFlow
	}
	w.ua = ua
	good := false
	defer func() {
		if !good {
			_ = ua.Close()
		}
	}()
	w.client, err = sipgo.NewClient(ua, sipgo.WithClientLogger(log))
	if err != nil {
		return nil, errFlow
	}
	server, err := sipgo.NewServer(ua, sipgo.WithServerLogger(log))
	if err != nil {
		return nil, errFlow
	}
	callback := func(req *sip.Request, tx sip.ServerTransaction) {
		conn := w.conn.Load()
		if conn == nil || req.Source() != w.peer.String() || req.Transport() != w.kind {
			return
		}
		if serverTx, ok := tx.(*sip.ServerTx); ok && serverTx.Connection() != *conn {
			return
		}
		if !sipHeaders(req) || !fixedDialogProfile(req) || req.CSeq().MethodName != req.Method {
			if req.Method != sip.ACK {
				_ = w.reply(tx, req, sip.StatusBadRequest, "Bad Request", nil)
			}
			return
		}
		handle(w, req, tx)
	}
	server.OnNoRoute(callback)
	var conn sip.Connection
	if trust == nil {
		socket, err := direct.ListenPeerUDP(bind, peer)
		if err != nil {
			return nil, errFlow
		}
		packet := &readyPacketConn{PacketConn: socket, ready: make(chan struct{})}
		done := make(chan struct{})
		w.done = done
		go func() {
			defer close(done)
			_ = server.ServeUDP(packet)
		}()
		select {
		case <-packet.ready:
		case <-done:
			_ = packet.Close()
			return nil, errFlow
		case <-ctx.Done():
			_ = packet.Close()
			return nil, errFlow
		}
		if conn, err = ua.TransportLayer().GetConnection(w.kind, bind.String()); err != nil {
			_ = packet.Close()
			return nil, errFlow
		}
	} else {
		// ClientRequestConnection opens and verifies TLS but sends no SIP.
		setup := w.request(sip.OPTIONS, w.peerURI(logicalPeer, peer.Addr().String()), logicalPeer, nil)
		if conn, err = ua.TransportLayer().ClientRequestConnection(ctx, setup); err != nil {
			// Only transport failures are retryable. In particular a failed
			// certificate or VerifyConnection pin check must be terminal.
			var op *net.OpError
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
				(errors.As(err, &op) && (op.Op == "dial" || op.Op == "read" || op.Op == "write")) {
				return nil, errFlow
			}
			return nil, errBinding
		}
		tcp, ok := conn.(*sip.TCPConnection)
		if !ok || tcp.RemoteAddr().String() != peer.String() {
			return nil, errBinding
		}
		verified, ok := tcp.Conn.(*tls.Conn)
		if !ok || len(verified.ConnectionState().VerifiedChains) == 0 {
			return nil, errBinding
		}
		w.local, err = netip.ParseAddrPort(tcp.LocalAddr().String())
		if err != nil || w.local.Addr() != bind.Addr() {
			return nil, errBinding
		}
	}
	w.conn.Store(&conn)
	good = true
	return w, nil
}

const logicalPeer = "vgw"

func (w *wire) close() { _ = w.ua.Close() }

func (w *wire) uri(addr netip.AddrPort, user string) sip.Uri {
	u := sip.Uri{Scheme: "sip", Host: addr.Addr().String(), Port: int(addr.Port()), User: user}
	if w.kind == "TLS" {
		u.Scheme = "sips"
		u.UriParams.Add("transport", "tls")
	}
	return u
}

func (w *wire) peerURI(user, host string) sip.Uri {
	u := w.uri(w.peer, user)
	u.Host = host
	return u
}

func (w *wire) prepare(req *sip.Request) {
	req.SetDestination(w.peer.String())
	req.SetTransport(w.kind)
	req.Laddr = sip.Addr{IP: w.local.Addr().AsSlice(), Port: int(w.local.Port())}
	if req.Via() == nil {
		v := &sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: w.kind,
			Host: w.local.Addr().String(), Port: int(w.local.Port())}
		v.Params.Add("branch", sip.GenerateBranch())
		v.Params.Add("rport", "")
		req.PrependHeader(v)
	}
}

func (w *wire) request(method sip.RequestMethod, target sip.Uri, localUser string, body []byte) *sip.Request {
	req := sip.NewRequest(method, target)
	local := w.uri(w.local, localUser)
	from := &sip.FromHeader{Address: local}
	from.Params.Add("tag", randomID())
	id := sip.CallIDHeader(randomID())
	req.AppendHeader(&id)
	req.AppendHeader(from)
	req.AppendHeader(&sip.ToHeader{Address: target})
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: method})
	req.AppendHeader(&sip.ContactHeader{Address: local})
	max := sip.MaxForwardsHeader(70)
	req.AppendHeader(&max)
	if len(body) != 0 {
		req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	}
	req.SetBody(body)
	w.prepare(req)
	return req
}

func (w *wire) start(ctx context.Context, req *sip.Request) (*sip.ClientTx, error) {
	if ctx.Err() != nil {
		return nil, errFlow
	}
	w.prepare(req)
	tx, err := w.client.TransactionLayer().NewClientTransaction(ctx, req)
	if err != nil {
		return nil, errFlow
	}
	if tx.Connection() != *w.conn.Load() || tx.Init() != nil {
		tx.Terminate()
		return nil, errFlow
	}
	return tx, nil
}

func (w *wire) reply(tx sip.ServerTransaction, req *sip.Request, status int, reason string, header sip.Header) error {
	res := sip.NewResponseFromRequest(req, status, reason, nil)
	if header != nil {
		res.AppendHeader(header)
	}
	return w.respond(tx, res)
}

func (w *wire) respond(tx sip.ServerTransaction, res *sip.Response) error {
	if tx == nil {
		return errFlow
	}
	res.SetDestination(w.peer.String())
	return tx.Respond(res)
}

func sipHeaders(m sip.Message) bool {
	return safesip.Envelope(m) && isCallID(m.CallID().Value())
}

func fixedDialogProfile(m sip.Message) bool {
	return len(m.GetHeaders("Require")) == 0 && len(m.GetHeaders("Proxy-Require")) == 0 &&
		len(m.GetHeaders("Route")) == 0 && len(m.GetHeaders("Record-Route")) == 0
}

func matchingResponse(res *sip.Response, req *sip.Request, w *wire) bool {
	return res != nil && res.Source() == w.peer.String() && res.Transport() == w.kind && sipHeaders(res) &&
		res.CallID().Value() == req.CallID().Value() && tag(res.From().Params) == tag(req.From().Params) &&
		res.CSeq().SeqNo == req.CSeq().SeqNo && res.CSeq().MethodName == req.Method &&
		(tag(req.To().Params) == "" || tag(res.To().Params) == tag(req.To().Params))
}

func hasSDP(m sip.Message) bool {
	h := m.GetHeaders("Content-Type")
	return len(h) == 1 && strings.EqualFold(h[0].Value(), "application/sdp")
}
