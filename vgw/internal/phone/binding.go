package phone

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
)

const bindingSeconds = 180

var errBinding = errors.New("provider registration requires reconciliation")

func (p linePolicy) domain() string {
	if p.office {
		return p.provider.UpstreamTLSName
	}
	return p.provider.UpstreamHost
}

// One owner, one TLS connection, one Contact, from query through removal.
type registration struct {
	w                 *wire
	h                 *health
	domain, extension string
	contact           sip.Uri
	auth              credentials
	id, from          string
	sequence          uint32
	challenge         *digest.Challenge
	header, cnonce    string
	count             int
	mayOwn            bool
	marker            string
	created           os.FileInfo
}

func newRegistration(w *wire, p linePolicy) *registration {
	contact := w.uri(w.local, p.config.Extension)
	contact.Scheme = "sip"
	contact.UriParams.Add("line", randomID())
	return &registration{w: w, h: p.health, domain: p.domain(), extension: p.config.Extension, contact: contact,
		auth: credentials{p.provider.UpstreamUsername, p.provider.UpstreamPassword}, id: randomID(), from: randomID(), marker: p.marker}
}

func (w *wire) connected() bool {
	if w == nil || w.conn.Load() == nil {
		return false
	}
	c, err := w.ua.TransportLayer().GetConnection("tls", w.peer.String())
	if err != nil || c == nil {
		return false
	}
	defer c.TryClose()
	return c == *w.conn.Load()
}

func (s *lineService) leasesActive(now time.Time) bool {
	deadline := s.ready.Load()
	return !s.policy.config.RegistrationOnly && deadline != nil && now.Before(*deadline) && s.registration.Active(now) && s.wan.connected()
}

func (r *registration) request(seconds int) (*sip.Request, error) {
	// The Request-URI names the SIP domain. Destination and TLS peer are
	// independently pinned in wire.start; no routing from response headers.
	target := sip.Uri{Scheme: "sip", Host: r.domain, Port: int(r.w.peer.Port())}
	req := r.w.request(sip.REGISTER, target, r.extension, nil)
	aor := sip.Uri{Scheme: "sip", Host: r.domain, User: r.extension}
	req.From().Address = aor
	req.From().Params.Add("tag", r.from)
	req.To().Address = aor
	id := sip.CallIDHeader(r.id)
	req.ReplaceHeader(&id)
	r.sequence++
	req.CSeq().SeqNo = r.sequence
	req.Contact().Address = *r.contact.Clone()
	req.Contact().Params.Add("expires", strconv.Itoa(seconds))
	req.AppendHeader(sip.NewHeader("Expires", strconv.Itoa(seconds)))
	if r.challenge != nil {
		r.count++
		signed, err := digest.Digest(r.challenge, digest.Options{Method: "REGISTER", URI: req.Recipient.String(), Username: r.auth.user,
			Password: r.auth.password, Count: r.count, Cnonce: r.cnonce})
		if err != nil {
			return nil, errBinding
		}
		req.AppendHeader(sip.NewHeader(r.header, signed.String()))
	}
	return req, nil
}

func (r *registration) challenged(res *sip.Response) bool {
	name, header := "WWW-Authenticate", "Authorization"
	if res.StatusCode == sip.StatusProxyAuthRequired {
		name, header = "Proxy-Authenticate", "Proxy-Authorization"
	}
	h := res.GetHeaders(name)
	if len(h) != 1 || len(h[0].Value()) > 1<<10 {
		return false
	}
	c, err := digest.ParseChallenge(h[0].Value())
	if err != nil || c.Realm == "" || c.Nonce == "" || !digest.CanDigest(c) || (len(c.QOP) != 0 && !c.SupportsQOP("auth")) {
		return false
	}
	if r.challenge != nil && r.challenge.Realm == c.Realm && r.challenge.Nonce == c.Nonce && header == r.header {
		return false
	}
	r.challenge, r.header, r.cnonce, r.count = c, header, randomID(), 0
	return true
}

func (r *registration) update(ctx context.Context, seconds int) (*sip.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, transactionTime)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		if !r.w.connected() {
			return nil, errFlow
		}
		req, err := r.request(seconds)
		if err != nil {
			return nil, err
		}
		tx, err := r.w.start(ctx, req)
		if err != nil {
			return nil, err
		}
		res, err := r.w.waitFinal(ctx, tx, req)
		tx.Terminate()
		if err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				r.h.trace(regTimeout, 0, 0)
				return nil, context.DeadlineExceeded
			}
			return nil, err
		}
		r.h.trace(regResponse, res.StatusCode, 0)
		if len(res.Body()) != 0 || !r.w.connected() {
			return nil, errBinding
		}
		if res.StatusCode == sip.StatusUnauthorized || res.StatusCode == sip.StatusProxyAuthRequired {
			if attempt != 0 || !r.challenged(res) {
				return res, errBinding
			}
			r.h.trace(queryChallenge, res.StatusCode, 0)
			continue
		}
		if r.challenge == nil || res.StatusCode != sip.StatusOK {
			return res, errBinding
		}
		return res, nil
	}
	return nil, errBinding
}

func uniqueParam(params sip.HeaderParams, name string) (string, bool) {
	var value string
	found := false
	for _, p := range params {
		if strings.EqualFold(p.K, name) {
			if found {
				return "", false
			}
			value, found = p.V, true
		}
	}
	return value, found
}

func (r *registration) grant(res *sip.Response) (int, bool) {
	if res == nil || res.StatusCode != sip.StatusOK || len(res.GetHeaders("Contact")) != 1 {
		return 0, false
	}
	c := res.Contact()
	if c == nil || c.Address.Wildcard || c.Address.User != r.extension || c.Address.Headers.Length() != 0 || c.Address.UriParams.Has("maddr") {
		return 0, false
	}
	// An SBC can rewrite a private address. Correlate by the random per-flow
	// line token, not by accepting the rewritten Contact as a next hop.
	line, ok := uniqueParam(c.Address.UriParams, "line")
	if !ok || line == "" || line != r.contact.UriParams.GetOr("line", "") {
		return 0, false
	}
	if tr, ok := uniqueParam(c.Address.UriParams, "transport"); !ok || !strings.EqualFold(tr, "tls") {
		return 0, false
	}
	v, ok := uniqueParam(c.Params, "expires")
	if !ok && c.Params.Has("expires") {
		return 0, false
	}
	hs := res.GetHeaders("Expires")
	if len(hs) > 1 {
		return 0, false
	}
	if !ok && len(hs) == 1 {
		v = hs[0].Value()
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || n < 2 || n > 3600 {
		return 0, false
	}
	return min(int(n), bindingSeconds), true
}

// A crash or uncertain cleanup must never cause a competing registration
// on restart. The marker contains no credentials or provider identifiers.
func (r *registration) reserve() error {
	if r.marker != "" {
		fd, err := os.OpenFile(r.marker, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return errBinding
		}
		defer fd.Close()
		r.created, err = fd.Stat()
		if err != nil || fd.Sync() != nil || !r.syncDir() {
			return errBinding
		}
	}
	r.mayOwn = true
	return nil
}

func (r *registration) syncDir() bool {
	d, err := os.Open(filepath.Dir(r.marker))
	if err != nil {
		return false
	}
	defer d.Close()
	return d.Sync() == nil
}

func (r *registration) release() bool {
	res, err := r.update(context.Background(), 0)
	if err != nil || len(res.GetHeaders("Contact")) != 0 {
		return false
	}
	if r.marker != "" {
		st, err := os.Lstat(r.marker)
		if err != nil || !os.SameFile(st, r.created) || os.Remove(r.marker) != nil || !r.syncDir() {
			return false
		}
	}
	r.h.trace(removed, sip.StatusOK, 0)
	return true
}

func retryDelay(res *sip.Response, err error, attempt int) time.Duration {
	if attempt >= 5 {
		return 0
	}
	delay := time.Second * (2 << attempt)
	if res == nil {
		if err == context.DeadlineExceeded {
			return delay
		}
		return 0
	}
	switch res.StatusCode {
	case sip.StatusRequestTimeout, 500, 502, 503, 504:
	default:
		return 0
	}
	if h := res.GetHeaders("Retry-After"); len(h) != 0 {
		if len(h) != 1 {
			return 0
		}
		n, e := strconv.ParseUint(h[0].Value(), 10, 32)
		if e != nil {
			return 0
		}
		delay = max(delay, time.Duration(n)*time.Second)
	}
	return delay
}

func (s *lineService) maintain(ctx context.Context, r *registration, observe func(bool) error) error {
	// Query with expiry zero for a fresh, never-used Contact. A wildcard
	// removal could unregister someone else. Never replace a foreign binding.
	query, err := r.update(ctx, 0)
	if err != nil {
		return errBinding
	}
	if len(query.GetHeaders("Contact")) != 0 {
		r.h.trace(queryOccupied, 0, 0)
		return errBinding
	}
	r.h.trace(queryClear, sip.StatusOK, 0)
	if err := r.reserve(); err != nil {
		return err
	}
	var expires time.Time
	failures := 0
	for {
		sent := time.Now()
		refresh := !expires.IsZero()
		if refresh && !sent.Before(expires) {
			return errBinding
		}
		res, err := r.update(ctx, bindingSeconds)
		var delay time.Duration
		if err != nil {
			delay = retryDelay(res, err, failures)
			if !refresh || delay == 0 || !time.Now().Add(delay+transactionTime).Before(expires) {
				return errBinding
			}
			failures++
			r.h.trace(regRetry, 0, int(delay/time.Second))
		} else {
			seconds, ok := r.grant(res)
			until := sent.Add(time.Duration(seconds) * time.Second)
			if !ok || !time.Now().Before(until) || (refresh && !time.Now().Before(expires)) {
				r.h.trace(regInvalid, res.StatusCode, 0)
				return errBinding
			}
			failures, expires = 0, until
			s.ready.Store(&until)
			r.h.confirm(true, until)
			r.h.trace(regReady, sip.StatusOK, seconds)
			if observe != nil && observe(refresh) != nil {
				return errBinding
			}
			delay = time.Until(sent.Add(min(20*time.Second, time.Duration(seconds)*time.Second/2)))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-s.lan.done:
			return errFlow
		case <-r.h.failure:
			r.h.trace(stateFailed, 0, 0)
			return errBinding
		case <-time.After(delay):
		}
		if !r.w.connected() {
			r.h.trace(flowLost, 0, 0)
			return errBinding
		}
	}
}
