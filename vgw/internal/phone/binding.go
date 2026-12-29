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
	notBefore         time.Time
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

// Publish the deadline and its connection together. A delayed request from
// an old transport must never borrow a later registration's authority.
type providerLease struct {
	w     *wire
	until time.Time
}

func (s *lineService) registeredProvider(now time.Time) *wire {
	lease := s.ready.Load()
	if s.policy.config.RegistrationOnly || lease == nil || !now.Before(lease.until) || !s.registration.Active(now) || !lease.w.connected() {
		return nil
	}
	return lease.w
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
		if r.mayOwn && !r.ownsMarker() {
			return nil, errBinding
		}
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
		if len(res.Body()) != 0 {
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

func (r *registration) ownsContact(res *sip.Response) bool {
	if res == nil || res.StatusCode != sip.StatusOK || len(res.GetHeaders("Contact")) != 1 {
		return false
	}
	c := res.Contact()
	if c == nil || c.Address.Wildcard || c.Address.User != r.extension || c.Address.Headers.Length() != 0 || c.Address.UriParams.Has("maddr") {
		return false
	}
	// An SBC can rewrite a private address. Correlate by the random per-flow
	// line token, not by accepting the rewritten Contact as a next hop.
	line, ok := uniqueParam(c.Address.UriParams, "line")
	if !ok || line == "" || line != r.contact.UriParams.GetOr("line", "") {
		return false
	}
	tr, ok := uniqueParam(c.Address.UriParams, "transport")
	return ok && strings.EqualFold(tr, "tls")
}

func (r *registration) grant(res *sip.Response) (int, bool) {
	if !r.ownsContact(res) {
		return 0, false
	}
	c := res.Contact()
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

func (r *registration) ownsMarker() bool {
	if r.marker == "" {
		return true
	}
	st, err := os.Lstat(r.marker)
	return err == nil && r.created != nil && os.SameFile(st, r.created) && st.Size() == 0 && st.Mode() == r.created.Mode()
}

func (r *registration) release() bool {
	if !r.ownsMarker() || time.Now().Before(r.notBefore) {
		return false
	}
	res, err := r.update(context.Background(), 0)
	if err != nil || len(res.GetHeaders("Contact")) != 0 {
		return false
	}
	if r.marker != "" {
		if !r.ownsMarker() || os.Remove(r.marker) != nil || !r.syncDir() {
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

// Only transport loss, timeouts and explicitly retryable REGISTER responses
// can select a fresh flow. Carry Retry-After across the connection boundary.
func (r *registration) reconnectError(res *sip.Response, err error) error {
	if err == errFlow {
		return errFlow
	}
	if delay := retryDelay(res, err, 0); delay > 0 {
		r.notBefore = time.Now().Add(delay)
		return errFlow
	}
	return errBinding
}

func (s *lineService) maintain(ctx context.Context, r, previous *registration, observe func(bool) error) error {
	// Query with expiry zero for a fresh, never-used Contact. A wildcard
	// removal could unregister someone else. Never replace a foreign binding.
	query, err := r.update(ctx, 0)
	if err != nil {
		return r.reconnectError(query, err)
	}
	if len(query.GetHeaders("Contact")) != 0 {
		if previous != nil && previous.ownsContact(query) {
			// The registrar may keep a disconnected flow until expiry. Wait
			// for an authenticated empty result, never delete via another flow.
			r.h.trace(priorPending, 0, 0)
			return errFlow
		}
		r.h.trace(queryOccupied, 0, 0)
		return errBinding
	}
	if !r.w.connected() {
		return errFlow
	}
	r.h.trace(queryClear, sip.StatusOK, 0)
	if previous != nil {
		// Keep the original reservation continuously, even during backoff.
		if !previous.ownsMarker() {
			return errBinding
		}
		r.created, r.mayOwn = previous.created, true
	} else if err := r.reserve(); err != nil {
		return err
	}
	var expires time.Time
	failures := 0
	for {
		sent := time.Now()
		refresh := !expires.IsZero()
		if refresh && !sent.Before(expires) {
			return errFlow
		}
		deadline := sent.Add(transactionTime)
		if refresh {
			deadline = expires
		}
		attempt, cancel := context.WithDeadline(ctx, deadline)
		res, err := r.update(attempt, bindingSeconds)
		cancel()
		var delay time.Duration
		if err != nil {
			delay = retryDelay(res, err, failures)
			if !refresh || delay == 0 || !time.Now().Add(delay+transactionTime).Before(expires) {
				return r.reconnectError(res, err)
			}
			failures++
			r.notBefore = time.Now().Add(delay)
			r.h.trace(regRetry, 0, int(delay/time.Second))
		} else {
			seconds, ok := r.grant(res)
			until := sent.Add(time.Duration(seconds) * time.Second)
			if !ok {
				r.h.trace(regInvalid, res.StatusCode, 0)
				return errBinding
			}
			if !r.w.connected() || !time.Now().Before(until) || (refresh && !time.Now().Before(expires)) {
				return errFlow
			}
			failures, expires = 0, until
			r.notBefore = time.Time{}
			s.ready.Store(&providerLease{w: r.w, until: until})
			r.h.confirm(true, until)
			r.h.trace(regReady, sip.StatusOK, seconds)
			if !refresh && previous != nil {
				r.h.trace(recovered, sip.StatusOK, seconds)
			}
			if observe != nil && observe(refresh) != nil {
				return errBinding
			}
			delay = time.Until(sent.Add(min(20*time.Second, time.Duration(seconds)*time.Second/2)))
		}
		if err := s.waitProvider(delay, r.w); err != nil {
			return err
		}
	}
}
