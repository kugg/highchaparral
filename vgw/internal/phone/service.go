// Package phone terminates one persistent provider line and one fixed ATA.
package phone

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/ata/voip-gateway/internal/direct"
	"example.com/ata/voip-gateway/internal/serviceconfig"
	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
)

type Journal interface {
	Begin(string) error
	End(string) error
}

type linePolicy struct {
	config   serviceconfig.CallLine
	provider serviceconfig.Config
	bind     netip.AddrPort
	codec    uint8
}

func Run(ctx context.Context, cfg serviceconfig.Config, roots *x509.CertPool, local string, line serviceconfig.CallLine,
	ledger Journal, observe func(refreshed bool) error) error {
	ip, err := netip.ParseAddr(local)
	if err != nil || !ip.Is4() || ip.IsLoopback() || !ip.IsGlobalUnicast() || !line.Valid() ||
		line.Bind.Addr() == ip || line.ATA.Addr() == ip || cfg.UpstreamPassword == line.Password || ledger == nil {
		return errFlow
	}
	trust, err := serviceconfig.TLSClient(cfg, roots)
	if err != nil {
		return errFlow
	}
	policy := linePolicy{config: line, provider: cfg, bind: netip.AddrPortFrom(ip, cfg.BindPort), codec: pcma}
	if line.Codec == "pcmu" {
		policy.codec = pcmu
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return errFlow
	}
	// An address on the voice interface may never authorize provider media.
	var voice []netip.Prefix
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || !prefix.Addr().Is4() {
			continue
		}
		if prefix.Addr() == line.Bind.Addr() {
			voice = append(voice, prefix)
		}
		for _, media := range line.Media {
			if media == prefix.Addr() {
				return errFlow
			}
		}
	}
	if len(voice) == 0 {
		return errFlow
	}
	outsideVoice := func(addr netip.Addr) bool {
		return !slices.ContainsFunc(voice, func(p netip.Prefix) bool { return p.Contains(addr) })
	}
	if !slices.ContainsFunc(voice, func(p netip.Prefix) bool { return p.Contains(line.ATA.Addr()) }) || !outsideVoice(ip) {
		return errFlow
	}
	for _, media := range line.Media {
		if !outsideVoice(media) {
			return errFlow
		}
	}
	for attempts := 0; ctx.Err() == nil; attempts++ {
		if attempts == 5 {
			return errFlow
		}
		lookup, cancel := context.WithTimeout(ctx, transactionTime)
		peers, err := net.DefaultResolver.LookupNetIP(lookup, "ip4", cfg.UpstreamHost)
		cancel()
		if err == nil && len(peers) <= 16 {
			for _, addr := range peers {
				if !addr.Is4() || !addr.IsGlobalUnicast() || addr == ip || !outsideVoice(addr) {
					continue
				}
				err = runLine(ctx, policy, trust, netip.AddrPortFrom(addr, cfg.UpstreamPort), ledger, observe)
				if err != errFlow {
					return err // never reconnect after uncertain call settlement
				}
				break
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

type lineService struct {
	ctx               context.Context
	policy            linePolicy
	journal           Journal
	lan, wan          *wire
	registration      *direct.LineRegistration
	ready             atomic.Pointer[time.Time]
	mu                sync.Mutex
	stopping, blocked bool
	active            *ownedCall
	recent            map[inviteKey]time.Time
	challenge         inviteChallenge
}

type ownedCall struct {
	in, out *dialog
	stop    context.CancelFunc
	done    chan struct{}
}

type inviteKey struct {
	wire         string
	callID, from string
}

type inviteChallenge struct {
	key        inviteKey
	uri, nonce string
	sequence   uint32
	until      time.Time
}

func callKey(req *sip.Request) inviteKey {
	return inviteKey{req.Transport(), req.CallID().Value(), tag(req.From().Params)}
}

const dialRealm = "vgw-call"

func (s *lineService) authenticate(req *sip.Request, now time.Time) bool {
	// Caller holds the slot lock. REGISTER has a separate nonce and realm.
	key, uri := callKey(req), req.Recipient.String()
	h := req.GetHeaders("Authorization")
	if len(h) == 1 && len(h[0].Value()) <= 1<<10 {
		c, err := digest.ParseCredentials(h[0].Value())
		ch := s.challenge
		if err == nil && ch.nonce != "" && now.Before(ch.until) && key == ch.key && ch.uri == uri &&
			req.CSeq().SeqNo > ch.sequence && c.Nonce == ch.nonce && c.Realm == dialRealm && c.URI == uri &&
			c.Username == s.policy.config.User && !c.Userhash && (c.Algorithm == "" || c.Algorithm == "MD5") &&
			c.QOP == "auth" && c.Nc == 1 && token.MatchString(c.Cnonce) {
			want, err := digest.Digest(dialChallenge(ch.nonce), digest.Options{Method: "INVITE", URI: uri, Count: 1,
				Cnonce: c.Cnonce, Username: c.Username, Password: s.policy.config.Password})
			if err == nil && subtle.ConstantTimeCompare([]byte(c.Response), []byte(want.Response)) == 1 {
				s.challenge = inviteChallenge{}
				return true
			}
		}
	}
	s.challenge = inviteChallenge{key: key, uri: uri, nonce: randomID(), sequence: req.CSeq().SeqNo, until: now.Add(30 * time.Second)}
	return false
}

func dialChallenge(nonce string) *digest.Challenge {
	return &digest.Challenge{Realm: dialRealm, Algorithm: "MD5", QOP: []string{"auth"}, Nonce: nonce}
}

func runLine(ctx context.Context, p linePolicy, trust *tls.Config, provider netip.AddrPort, journal Journal, observe func(bool) error) error {
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &lineService{ctx: lifetime, policy: p, journal: journal, recent: make(map[inviteKey]time.Time),
		registration: direct.NewLineRegistration(p.config.User, p.config.Password)}
	dial, stop := context.WithTimeout(ctx, transactionTime)
	wan, err := openWire(dial, p.bind, provider, trust, s.handle)
	stop()
	if err != nil {
		return err
	}
	defer wan.close()
	s.wan = wan
	lan, err := openWire(ctx, p.config.Bind, p.config.ATA, nil, s.handle)
	if err != nil {
		return err
	}
	defer lan.close()
	s.lan = lan
	up := registration{w: wan, host: p.provider.UpstreamHost, extension: p.config.Extension,
		auth: credentials{p.provider.UpstreamUsername, p.provider.UpstreamPassword}, id: randomID(), from: randomID()}
	registered := false
	for {
		refresh, err := up.update(ctx, false)
		if err != nil {
			break
		}
		s.ready.Store(&refresh)
		if observe != nil && observe(registered) != nil {
			registered = true // the REGISTER succeeded; still unregister on local failure
			break
		}
		registered = true
		timer := time.NewTimer(time.Until(refresh) / 2)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-lan.done:
			timer.Stop()
		case <-timer.C:
			continue
		}
		break
	}
	s.ready.Store(nil)
	s.mu.Lock()
	s.stopping = true
	active := s.active
	s.mu.Unlock()
	cancel()
	if active != nil {
		// Per-transaction deadlines bound setup and both BYEs. Keep the
		// original transports alive until the call has used its cleanup window.
		select {
		case <-active.done:
		case <-time.After(6 * transactionTime):
			return errSettlement
		}
	}
	if registered {
		stop, cancel := context.WithTimeout(context.Background(), transactionTime)
		_, _ = up.update(stop, true)
		cancel()
	}
	s.mu.Lock()
	blocked := s.blocked
	s.mu.Unlock()
	if blocked {
		return errSettlement
	}
	if ctx.Err() != nil {
		return nil
	}
	return errFlow
}

type registration struct {
	w               *wire
	host, extension string
	auth            credentials
	id, from        string
	sequence        uint32
}

func (r *registration) update(ctx context.Context, remove bool) (time.Time, error) {
	const seconds = 90
	expires := seconds
	if remove {
		expires = 0
	}
	r.sequence += 2 // leave space for the one permitted Digest response
	req := r.w.request(sip.REGISTER, r.w.peerURI("", r.host), r.extension, nil)
	origin := r.w.peerURI(r.extension, r.host)
	req.From().Address = origin
	req.From().Params.Add("tag", r.from)
	req.To().Address = origin
	id := sip.CallIDHeader(r.id)
	req.ReplaceHeader(&id)
	req.CSeq().SeqNo = r.sequence
	req.AppendHeader(sip.NewHeader("Expires", strconv.Itoa(expires)))
	request, cancel := context.WithTimeout(ctx, transactionTime)
	defer cancel()
	res, err := r.w.exchange(request, req, r.auth)
	if err != nil || res.StatusCode != sip.StatusOK || len(res.Body()) != 0 {
		return time.Time{}, errFlow
	}
	if remove {
		return time.Now(), nil
	}
	if h := res.GetHeader("Expires"); h != nil {
		n, err := strconv.Atoi(h.Value())
		if err != nil || len(res.GetHeaders("Expires")) != 1 || n < 2 {
			return time.Time{}, errFlow
		}
		expires = min(expires, n)
	}
	if h := res.GetHeaders("Contact"); len(h) != 0 {
		contact := res.Contact()
		if len(h) != 1 || contact == nil || contact.Address.User != r.extension || contact.Address.Host != r.w.local.Addr().String() ||
			contact.Address.Port != int(r.w.local.Port()) {
			return time.Time{}, errFlow
		}
		if value, ok := contact.Params.Get("expires"); ok {
			n, err := strconv.Atoi(value)
			if err != nil || n < 2 {
				return time.Time{}, errFlow
			}
			expires = min(expires, n)
		}
	}
	return time.Now().Add(time.Duration(expires) * time.Second), nil
}

func (s *lineService) handle(w *wire, req *sip.Request, tx sip.ServerTransaction) {
	switch req.Method {
	case sip.REGISTER:
		if w.kind == "UDP" && len(req.Body()) == 0 && !hasTag(req.To().Params) && len(req.GetHeaders("Proxy-Authorization")) == 0 {
			_ = w.respond(tx, s.registration.Respond(req, w.local, w.peer, time.Now()))
			return
		}
	case sip.INVITE:
		s.accept(w, req, tx)
		return
	case sip.ACK, sip.BYE:
		s.mu.Lock()
		call := s.active
		var d *dialog
		if call != nil {
			for _, candidate := range []*dialog{call.in, call.out} {
				if candidate != nil && candidate.wire == w && candidate.matches(req) {
					d = candidate
					break
				}
			}
		}
		s.mu.Unlock()
		if d != nil {
			d.receive(req, tx, call.stop)
		} else if req.Method == sip.BYE {
			_ = w.reply(tx, req, sip.StatusCallTransactionDoesNotExists, "Dialog unavailable", nil)
		}
		return
	case sip.OPTIONS:
		if len(req.Body()) == 0 {
			_ = w.reply(tx, req, sip.StatusOK, "OK", nil)
			return
		}
	}
	_ = w.reply(tx, req, sip.StatusMethodNotAllowed, "Method Not Allowed", nil)
}

func (s *lineService) accept(w *wire, req *sip.Request, tx sip.ServerTransaction) {
	refuse := func(code int, reason string) { _ = w.reply(tx, req, code, reason, nil) }
	line := s.policy.config
	fromProvider := w.kind == "TLS"
	target := req.Recipient.User
	if req.Recipient.Host != w.local.Addr().String() || (req.Recipient.Port != 0 && req.Recipient.Port != int(w.local.Port())) ||
		(req.Recipient.Scheme != "sip" && req.Recipient.Scheme != "sips") || req.Recipient.Headers.Length() != 0 ||
		req.Recipient.UriParams.Has("maddr") || hasTag(req.To().Params) || tag(req.From().Params) == "" ||
		target != req.To().Address.User || (fromProvider && target != line.Extension) ||
		(!fromProvider && (req.From().Address.User != line.User || !slices.Contains(line.Dial, target))) {
		refuse(sip.StatusForbidden, "Forbidden")
		return
	}
	if !fromProvider && !validLocalContact(req, w, line.User) {
		refuse(sip.StatusForbidden, "Forbidden")
		return
	}
	codec, allowed := s.policy.codec, []netip.Addr{line.ATA.Addr()}
	if fromProvider {
		codec, allowed = pcma, line.Media
	}
	remote, ok := checkSDP(req.Body(), codec, fromProvider, allowed)
	if !hasSDP(req) || !ok {
		refuse(sip.StatusNotAcceptableHere, "Not Acceptable Here")
		return
	}
	now := time.Now()
	s.mu.Lock()
	if expiry := s.ready.Load(); s.stopping || s.blocked || expiry == nil || !now.Before(*expiry) || !s.registration.Active(now) {
		s.mu.Unlock()
		refuse(sip.StatusTemporarilyUnavailable, "Temporarily Unavailable")
		return
	}
	key := callKey(req)
	for key, until := range s.recent {
		if !now.Before(until) {
			delete(s.recent, key)
		}
	}
	if s.active != nil || now.Before(s.recent[key]) || len(s.recent) >= 64 {
		s.mu.Unlock()
		refuse(sip.StatusBusyHere, "Busy Here")
		return
	}
	if !fromProvider && !s.authenticate(req, now) {
		ch := dialChallenge(s.challenge.nonce).String()
		s.mu.Unlock()
		_ = w.reply(tx, req, sip.StatusUnauthorized, "Unauthorized", sip.NewHeader("WWW-Authenticate", ch))
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
	defer cancel()
	localUser := target
	if fromProvider {
		localUser = line.Extension
	}
	call := &ownedCall{in: incomingDialog(w, req, localUser), stop: cancel, done: make(chan struct{})}
	s.active = call
	s.recent[key] = now.Add(2 * time.Minute)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active = nil
		close(call.done)
		s.mu.Unlock()
	}()
	if !tx.OnCancel(func(*sip.Request) { cancel() }) || w.reply(tx, req, sip.StatusTrying, "Trying", nil) != nil {
		return
	}
	s.call(ctx, call, req, tx, remote, codec, fromProvider)
}

func validLocalContact(req *sip.Request, w *wire, user string) bool {
	if len(req.GetHeaders("Contact")) != 1 {
		return false
	}
	c := req.Contact()
	if c == nil || c.Address.User != user || c.Address.Scheme != "sip" || c.Address.Host != w.peer.Addr().String() ||
		c.Address.Headers.Length() != 0 || c.Address.UriParams.Has("maddr") ||
		!strings.EqualFold(c.Address.UriParams.GetOr("transport", "udp"), "udp") {
		return false
	}
	port := c.Address.Port
	if port == 0 {
		port = sip.DefaultUdpPort
	}
	return port == int(w.peer.Port())
}

func (s *lineService) call(ctx context.Context, call *ownedCall, req *sip.Request, tx sip.ServerTransaction,
	remote mediaSpec, inCodec uint8, fromProvider bool) {
	in, err := listenMedia(call.in.wire.local.Addr(), inCodec, fromProvider)
	if err != nil || !in.admit(remote) {
		if in != nil {
			in.close()
		}
		_ = call.in.wire.reply(tx, req, sip.StatusTemporarilyUnavailable, "Temporarily Unavailable", nil)
		return
	}
	var outWire *wire
	var outTarget sip.Uri
	var auth credentials
	var outUser string
	line := s.policy.config
	outCodec, allowed := s.policy.codec, []netip.Addr{line.ATA.Addr()}
	if fromProvider {
		outWire, outUser = s.lan, line.Extension
		outTarget = outWire.uri(outWire.peer, line.User)
	} else {
		outWire, outUser = s.wan, line.Extension
		outTarget = outWire.peerURI(req.Recipient.User, s.policy.provider.UpstreamHost)
		outCodec, allowed = pcma, line.Media
		auth = credentials{s.policy.provider.UpstreamUsername, s.policy.provider.UpstreamPassword}
	}
	out, err := listenMedia(outWire.local.Addr(), outCodec, !fromProvider)
	if err != nil {
		in.close()
		_ = call.in.wire.reply(tx, req, sip.StatusTemporarilyUnavailable, "Temporarily Unavailable", nil)
		return
	}
	id := randomID()
	if ctx.Err() != nil || s.journal.Begin(id) != nil {
		in.close()
		out.close()
		_ = call.in.wire.reply(tx, req, sip.StatusTemporarilyUnavailable, "Temporarily Unavailable", nil)
		return
	}
	settled := false
	var d *dialog
	defer func() {
		in.close()
		out.close()
		cleanup, cancel := context.WithTimeout(context.Background(), 2*transactionTime)
		defer cancel()
		if d != nil {
			settled = d.hangup(cleanup) && settled
		}
		if !call.in.hangup(cleanup) || !settled || s.journal.End(id) != nil {
			s.mu.Lock()
			s.blocked = true
			s.mu.Unlock()
		}
	}()
	// No provider dial side effects before the fsynced call reservation.
	setup, cancel := context.WithTimeout(ctx, 25*time.Second)
	var answer *sip.Response
	d, answer, settled = outWire.invite(setup, outWire.request(sip.INVITE, outTarget, outUser, out.sdp()), auth,
		func() {
			res := sip.NewResponseFromRequest(req, sip.StatusRinging, "Ringing", nil)
			res.To().Params.Add("tag", call.in.local)
			_ = call.in.wire.respond(tx, res)
		},
		func(outbound *dialog) { s.mu.Lock(); call.out = outbound; s.mu.Unlock() })
	cancel()
	if ctx.Err() != nil {
		_ = call.in.wire.reply(tx, req, sip.StatusTemporarilyUnavailable, "Temporarily Unavailable", nil)
		return
	}
	if answer == nil || !answer.IsSuccess() {
		code, reason := sip.StatusTemporarilyUnavailable, "Temporarily Unavailable"
		if answer != nil && answer.StatusCode == sip.StatusBusyHere {
			code, reason = sip.StatusBusyHere, "Busy Here"
		}
		_ = call.in.wire.reply(tx, req, code, reason, nil)
		return
	}
	approved, ok := checkSDP(answer.Body(), outCodec, !fromProvider, allowed)
	if !fixedDialogProfile(answer) || !hasSDP(answer) || !ok || !out.admit(approved) {
		_ = call.in.wire.reply(tx, req, sip.StatusNotAcceptableHere, "Not Acceptable Here", nil)
		return // end the successfully answered SIP dialog without starting media
	}
	if call.in.answer(ctx, tx, req, in.sdp()) {
		bridge(ctx, id, in, out)
	}
}
