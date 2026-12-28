package direct

import (
	"net/netip"
	"strings"
	"sync/atomic"

	"example.com/ata/voip-gateway/internal/safesip"
	"github.com/emiago/sipgo/sip"
)

type echoDialog struct {
	id  string
	seq uint32
}

// Filter before the transaction layer, including retransmissions and CANCEL.
// Returning an error here would stop the UDP listener.
func echoFilter(bind, peer netip.AddrPort, user string, active *atomic.Pointer[echoDialog]) sip.TransportReadFilter {
	return func(info sip.TransportReadProps, data []byte) ([]byte, error) {
		if info.RemoteAddr.String() != peer.String() || len(data) > 8192 {
			return nil, nil
		}
		msg := safesip.Datagram(data)
		if msg == nil || len(msg.GetHeaders("Route")) != 0 || len(msg.GetHeaders("Record-Route")) != 0 {
			return nil, nil
		}
		body := msg.Body()
		call := active.Load()
		req, ok := msg.(*sip.Request)
		if !ok {
			// Only the response to our own hangup is expected.
			res, ok := msg.(*sip.Response)
			if ok && res.CSeq().MethodName == sip.BYE && len(body) == 0 {
				return data, nil
			}
			return nil, nil
		}
		via := req.Via()
		if via == nil || via.Transport != "UDP" || via.Host != peer.Addr().String() ||
			(via.Port != int(peer.Port()) && !(via.Port == 0 && peer.Port() == 5060)) ||
			via.Params.Has("maddr") || via.Params.Has("received") ||
			req.CSeq().MethodName != req.Method || req.From().Address.User != user ||
			req.Recipient.Host != bind.Addr().String() ||
			(req.Recipient.Port != int(bind.Port()) && req.Recipient.Port != 0) {
			return nil, nil
		}
		// An empty rport asks us to use the transport source. A supplied
		// response port is not a request from the fixed SIP profile.
		if rport, ok := via.Params.Get("rport"); ok && rport != "" {
			return nil, nil
		}
		switch req.Method {
		case sip.REGISTER:
			if len(body) == 0 {
				return data, nil
			}
		case sip.INVITE:
			c := req.Contact()
			if req.To().Params.Has("tag") || req.Recipient.User != "8" ||
				len(req.GetHeaders("Contact")) != 1 || c == nil || c.Address.User != user ||
				c.Address.Host != peer.Addr().String() || c.Address.Scheme != "sip" ||
				(c.Address.Port != int(peer.Port()) && !(c.Address.Port == 0 && peer.Port() == 5060)) ||
				c.Address.Headers.Length() != 0 || c.Address.UriParams.Has("maddr") ||
				len(req.GetHeaders("Content-Type")) != 1 || !strings.EqualFold(req.GetHeader("Content-Type").Value(), "application/sdp") {
				return nil, nil
			}
			if tr, ok := c.Address.UriParams.Get("transport"); ok && !strings.EqualFold(tr, "udp") {
				return nil, nil
			}
			return data, nil
		case sip.ACK, sip.BYE:
			id, err := sip.DialogIDFromRequestUAS(req)
			if err == nil && call != nil && id == call.id && len(body) == 0 &&
				(req.Method == sip.ACK && req.CSeq().SeqNo == call.seq ||
					req.Method == sip.BYE && req.CSeq().SeqNo > call.seq) {
				return data, nil
			}
		}
		return nil, nil
	}
}
