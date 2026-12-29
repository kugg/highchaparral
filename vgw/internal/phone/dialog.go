package phone

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
)

var (
	token       = regexp.MustCompile("^[A-Za-z0-9.!%*_+`'~-]{1,128}$")
	validCallID = regexp.MustCompile(`^[A-Za-z0-9.!_%+@~-]{1,128}$`)
	contactUser = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
)

func randomID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func isCallID(s string) bool { return validCallID.MatchString(s) }

func tag(p sip.HeaderParams) string {
	var value string
	for _, x := range p {
		if strings.EqualFold(x.K, "tag") {
			if value != "" || !token.MatchString(x.V) {
				return ""
			}
			value = x.V
		}
	}
	return value
}

func hasTag(p sip.HeaderParams) bool {
	for _, x := range p {
		if strings.EqualFold(x.K, "tag") {
			return true
		}
	}
	return false
}

type credentials struct{ user, password string }

func authenticate(req *sip.Request, res *sip.Response, auth credentials) bool {
	if auth.user == "" {
		return false
	}
	challenge, authorization := "WWW-Authenticate", "Authorization"
	if res.StatusCode == sip.StatusProxyAuthRequired {
		challenge, authorization = "Proxy-Authenticate", "Proxy-Authorization"
	}
	h := res.GetHeaders(challenge)
	if len(h) != 1 || len(h[0].Value()) > 1<<10 {
		return false
	}
	ch, err := digest.ParseChallenge(h[0].Value())
	if err != nil {
		return false
	}
	c, err := digest.Digest(ch, digest.Options{Method: req.Method.String(), URI: req.Recipient.String(),
		Username: auth.user, Password: auth.password, Count: 1})
	if err != nil {
		return false
	}
	req.RemoveHeader("Via")
	req.RemoveHeader("Authorization")
	req.RemoveHeader("Proxy-Authorization")
	req.CSeq().SeqNo++
	req.AppendHeader(sip.NewHeader(authorization, c.String()))
	return true
}

func (w *wire) exchange(ctx context.Context, req *sip.Request, auth credentials) (*sip.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		tx, err := w.start(ctx, req)
		if err != nil {
			return nil, err
		}
		res, err := w.waitFinal(ctx, tx, req)
		tx.Terminate()
		if err != nil {
			return nil, err
		}
		if attempt == 0 && (res.StatusCode == sip.StatusUnauthorized || res.StatusCode == sip.StatusProxyAuthRequired) {
			next := req.Clone()
			if authenticate(next, res, auth) {
				req = next
				continue
			}
		}
		return res, nil
	}
	return nil, errFlow
}

func (w *wire) waitFinal(ctx context.Context, tx *sip.ClientTx, req *sip.Request) (*sip.Response, error) {
	for range 16 {
		select {
		case res := <-tx.Responses():
			if !matchingResponse(res, req, w) || !fixedDialogProfile(res) {
				return nil, errBinding // invalid signaling is not a transport outage
			}
			if !res.IsProvisional() {
				return res, nil
			}
		case <-tx.Done():
			return nil, errFlow
		case <-ctx.Done():
			return nil, errFlow
		}
	}
	return nil, errBinding
}

// dialog carries only the state of one leg. No request or response from the
// other leg is ever passed to this type. Only a parsed, pinned Contact user
// can change the local in-dialog Request-URI; the wire still owns routing.
type dialog struct {
	wire                        *wire
	id, local, remote           string
	from                        *sip.FromHeader
	to                          *sip.ToHeader
	target                      sip.Uri
	localSeq, remoteSeq, ackSeq uint32
	invite                      *sip.ClientTx
	ack                         chan struct{}
	ended                       chan struct{}
	ackOnce, endOnce            sync.Once
	mu                          sync.Mutex
	accepted, peerEnding        bool
}

func incomingDialog(w *wire, req *sip.Request, user string) *dialog {
	local := randomID()
	from := &sip.FromHeader{Address: w.uri(w.local, user)}
	from.Params.Add("tag", local)
	to := &sip.ToHeader{Address: req.From().Address}
	to.Params.Add("tag", tag(req.From().Params))
	return &dialog{wire: w, id: req.CallID().Value(), local: local, remote: tag(req.From().Params),
		from: from, to: to, target: pinnedContact(w, req, logicalPeer), localSeq: 0, remoteSeq: req.CSeq().SeqNo,
		ackSeq: req.CSeq().SeqNo, ack: make(chan struct{}), ended: make(chan struct{})}
}

func outgoingDialog(w *wire, req *sip.Request, res *sip.Response, tx *sip.ClientTx) *dialog {
	to := &sip.ToHeader{Address: req.To().Address}
	remote := tag(res.To().Params)
	to.Params.Add("tag", remote)
	return &dialog{wire: w, id: req.CallID().Value(), local: tag(req.From().Params), remote: remote,
		from: req.From(), to: to, target: pinnedContact(w, res, req.Recipient.User), localSeq: req.CSeq().SeqNo,
		ackSeq: req.CSeq().SeqNo, invite: tx, accepted: true, ack: make(chan struct{}), ended: make(chan struct{})}
}

func pinnedContact(w *wire, message interface {
	sip.Message
	Contact() *sip.ContactHeader
}, fallback string) sip.Uri {
	if c := message.Contact(); c != nil && len(message.GetHeaders("Contact")) == 1 && contactUser.MatchString(c.Address.User) {
		fallback = c.Address.User
	}
	return w.uri(w.peer, fallback)
}

func (d *dialog) request(method sip.RequestMethod, sequence uint32) *sip.Request {
	req := sip.NewRequest(method, d.target)
	id := sip.CallIDHeader(d.id)
	req.AppendHeader(&id)
	req.AppendHeader(sip.HeaderClone(d.from))
	req.AppendHeader(sip.HeaderClone(d.to))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: sequence, MethodName: method})
	max := sip.MaxForwardsHeader(70)
	req.AppendHeader(&max)
	req.SetBody(nil)
	d.wire.prepare(req)
	return req
}

func (d *dialog) matches(req *sip.Request) bool {
	return req.CallID().Value() == d.id && tag(req.To().Params) == d.local && tag(req.From().Params) == d.remote &&
		len(req.Body()) == 0
}

func (d *dialog) receive(req *sip.Request, tx sip.ServerTransaction, stop context.CancelFunc) {
	d.mu.Lock()
	if d.accepted && req.Method == sip.ACK && req.CSeq().SeqNo == d.ackSeq {
		d.ackOnce.Do(func() { close(d.ack) })
		d.mu.Unlock()
		return
	}
	if !d.accepted || req.Method != sip.BYE || req.CSeq().SeqNo <= d.remoteSeq {
		d.mu.Unlock()
		if req.Method != sip.ACK {
			_ = d.wire.reply(tx, req, sip.StatusCallTransactionDoesNotExists, "Dialog unavailable", nil)
		}
		return
	}
	d.remoteSeq = req.CSeq().SeqNo
	d.peerEnding = true
	d.mu.Unlock()
	stop() // stop both media directions before replying to hangup
	if d.wire.reply(tx, req, sip.StatusOK, "OK", nil) == nil {
		d.endOnce.Do(func() { close(d.ended) })
	}
}

func (d *dialog) answer(ctx context.Context, tx sip.ServerTransaction, req *sip.Request, body []byte) bool {
	if ctx.Err() != nil {
		return false
	}
	res := sip.NewSDPResponseFromRequest(req, body)
	res.To().Params.Add("tag", d.local)
	res.AppendHeader(&sip.ContactHeader{Address: d.from.Address})
	d.mu.Lock()
	d.accepted = true // may be ambiguous even if writing the 2xx fails
	d.mu.Unlock()
	if d.wire.respond(tx, res) != nil {
		return false
	}
	limit := time.NewTimer(transactionTime)
	defer limit.Stop()
	retry := time.NewTicker(sip.T1)
	defer retry.Stop()
	for {
		select {
		case <-d.ack:
			return true
		case ack := <-tx.Acks():
			if ack != nil && sipHeaders(ack) && fixedDialogProfile(ack) && ack.Method == sip.ACK && ack.CSeq().MethodName == sip.ACK &&
				ack.Source() == d.wire.peer.String() && ack.Transport() == d.wire.kind && d.matches(ack) {
				d.receive(ack, nil, func() {})
			}
		case <-retry.C:
			if d.wire.kind == "UDP" && d.wire.respond(tx, res) != nil {
				return false
			}
		case <-limit.C:
			return false
		case <-ctx.Done():
			return false
		case <-tx.Done():
			return false
		}
	}
}

func (d *dialog) hangup(ctx context.Context) bool {
	if d.invite != nil {
		defer d.invite.Terminate()
	}
	d.mu.Lock()
	accepted, peerEnding := d.accepted, d.peerEnding
	d.mu.Unlock()
	if !accepted {
		return true
	}
	if !peerEnding {
		res, err := d.wire.exchange(ctx, d.request(sip.BYE, d.localSeq+1), credentials{})
		if err == nil && res.StatusCode == sip.StatusOK && len(res.Body()) == 0 {
			return true
		}
		d.mu.Lock()
		peerEnding = d.peerEnding
		d.mu.Unlock()
		if !peerEnding {
			return false
		}
	}
	select {
	case <-d.ended:
		return true
	default:
	}
	select {
	case <-d.ended:
		return true
	case <-ctx.Done():
		return false
	}
}

func (w *wire) invite(ctx context.Context, req *sip.Request, auth credentials, ringing func(), bind func(*dialog)) (*dialog, *sip.Response, bool) {
	for attempt := 0; attempt < 2; attempt++ {
		tx, err := w.start(ctx, req)
		if err != nil {
			return nil, nil, false
		}
		res := w.waitInvite(ctx, tx, req, ringing)
		if res == nil {
			tx.Terminate()
			return nil, nil, false
		}
		if !res.IsSuccess() {
			// sipgo has sent the non-2xx transaction ACK.
			tx.Terminate()
			if attempt == 0 && ctx.Err() == nil && (res.StatusCode == sip.StatusUnauthorized || res.StatusCode == sip.StatusProxyAuthRequired) {
				next := req.Clone()
				next.SetBody(req.Body())
				if authenticate(next, res, auth) {
					req = next
					continue
				}
			}
			return nil, res, true
		}
		if tag(res.To().Params) == "" {
			tx.Terminate()
			return nil, nil, false
		}
		d := outgoingDialog(w, req, res, tx)
		bind(d) // catch a matching early BYE while acknowledging the final
		ack := d.request(sip.ACK, d.ackSeq)
		conn := *w.conn.Load()
		tx.OnRetransmission(func(retry *sip.Response) {
			if retry != nil && retry.IsSuccess() && matchingResponse(retry, req, w) && tag(retry.To().Params) == d.remote {
				_ = conn.WriteMsg(ack)
			}
		})
		if conn.WriteMsg(ack) != nil {
			return d, nil, false
		}
		return d, res, true
	}
	return nil, nil, false
}

// A canceled setup can race a successful answer. Wait a bounded interval
// for the final outcome; a late 2xx is acknowledged and ended without media.
func (w *wire) waitInvite(ctx context.Context, tx *sip.ClientTx, req *sip.Request, ringing func()) *sip.Response {
	done := ctx.Done()
	var grace context.Context
	var cleanup <-chan struct{}
	var sawProvisional, cancelSent bool
	for range 20 {
		if grace != nil && sawProvisional && !cancelSent {
			cancelSent = true
			stop := req.Clone()
			stop.Method = sip.CANCEL
			stop.CSeq().MethodName = sip.CANCEL
			stop.SetBody(nil)
			stop.RemoveHeader("Authorization")
			stop.RemoveHeader("Proxy-Authorization")
			stop.RemoveHeader("Content-Type")
			// Terminated on exit regardless of whether a CANCEL reply arrives;
			// only the final INVITE response proves which cleanup is needed.
			if cancelTx, err := w.start(grace, stop); err == nil {
				defer cancelTx.Terminate()
				go func() { _, _ = w.waitFinal(grace, cancelTx, stop) }()
			}
		}
		select {
		case res := <-tx.Responses():
			if !matchingResponse(res, req, w) {
				return nil
			}
			if !res.IsProvisional() {
				return res
			}
			sawProvisional = true
			if res.StatusCode == sip.StatusRinging && ctx.Err() == nil {
				ringing()
			}
		case <-done:
			var release context.CancelFunc
			grace, release = context.WithTimeout(context.Background(), transactionTime)
			defer release()
			cleanup = grace.Done()
			done = nil
		case <-cleanup:
			return nil
		case <-tx.Done():
			return nil
		}
	}
	return nil
}
