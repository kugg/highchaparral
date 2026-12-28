package direct

import (
	"net/netip"
	"strconv"
	"time"

	"github.com/emiago/sipgo/sip"
)

func (l *LineRegistration) Respond(req *sip.Request, bind, peer netip.AddrPort, now time.Time) *sip.Response {
	return l.reg.response(req, bind, peer, now)
}

func (r *registrar) response(req *sip.Request, bind, peer netip.AddrPort, now time.Time) *sip.Response {
	reply := func(code int, reason string) *sip.Response {
		return sip.NewResponseFromRequest(req, code, reason, nil)
	}
	forbid := func() *sip.Response { return reply(sip.StatusForbidden, "Forbidden") }
	if req.Method != sip.REGISTER || req.Source() != peer.String() || req.Recipient.Host != bind.Addr().String() ||
		req.Recipient.User != "" || (req.Recipient.Port != 0 && req.Recipient.Port != int(bind.Port())) ||
		req.CSeq() == nil || req.CSeq().MethodName != sip.REGISTER ||
		req.To() == nil || req.From() == nil || req.To().Address.User != r.user ||
		req.From().Address.User != r.user || req.To().Address.Host != bind.Addr().String() ||
		len(req.GetHeaders("Contact")) != 1 || len(req.GetHeaders("Authorization")) > 1 {
		return forbid()
	}
	c := req.Contact()
	if c == nil || c.Address.User != r.user || c.Address.Host != peer.Addr().String() ||
		(c.Address.Port != int(peer.Port()) && !(c.Address.Port == 0 && int(peer.Port()) == sip.DefaultUdpPort)) {
		return forbid()
	}
	exp := req.GetHeaders("Expires")
	if len(exp) > 1 {
		return forbid()
	}
	value, ok := c.Params.Get("expires")
	if !ok && len(exp) == 1 {
		value, ok = exp[0].Value(), true
	}
	seconds := 60
	if ok {
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return forbid()
		}
		if n > 0 && n < 60 {
			res := reply(sip.StatusIntervalToBrief, "Interval Too Brief")
			res.AppendHeader(sip.NewHeader("Min-Expires", "60"))
			return res
		}
		if n == 0 {
			seconds = 0
		}
	}
	h := req.GetHeader("Authorization")
	if h == nil || !r.register(now, req.Recipient.String(), h.Value(), seconds) {
		res := reply(sip.StatusUnauthorized, "Unauthorized")
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", r.issue(now)))
		return res
	}
	res := reply(sip.StatusOK, "OK")
	lifetime := strconv.Itoa(seconds)
	res.AppendHeader(sip.NewHeader("Expires", lifetime))
	if seconds != 0 {
		res.AppendHeader(sip.NewHeader("Contact", "<sip:"+r.user+"@"+peer.String()+">;expires="+lifetime))
	}
	return res
}
