// Package phone terminates one persistent provider line and one fixed ATA.
package phone

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
	health   *health
	office   bool
	marker   string
}

func Run(ctx context.Context, cfg serviceconfig.Config, roots *x509.CertPool, local string, line serviceconfig.CallLine,
	ledger Journal, observe func(refreshed bool) error, options Options) error {
	var debug io.Writer
	if options.Debug {
		debug = os.Stderr
	}
	h, err := newHealth(options.RuntimeDir, line.RegistrationOnly, debug)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(local)
	if err != nil || !ip.Is4() || ip.IsLoopback() || !ip.IsGlobalUnicast() || !line.Valid() ||
		line.Bind.Addr() == ip || line.ATA.Addr() == ip || cfg.UpstreamPassword == line.Password || ledger == nil {
		return errFlow
	}
	trust, err := serviceconfig.TLSClient(cfg, roots)
	if err != nil {
		return errFlow
	}
	policy := linePolicy{config: line, provider: cfg, bind: netip.AddrPortFrom(ip, cfg.BindPort), codec: pcma, health: h, office: options.Office}
	if options.StateDir == "" {
		return errBinding
	}
	policy.marker = filepath.Join(options.StateDir, "registration.active")
	if _, err := os.Lstat(policy.marker); !os.IsNotExist(err) {
		return errBinding
	}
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
		if err != nil || len(peers) == 0 {
			h.trace(dnsFailed, 0, 0)
		}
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
	if p.health == nil {
		p.health, _ = newHealth("", p.config.RegistrationOnly, nil)
	}
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &lineService{ctx: lifetime, policy: p, journal: journal, recent: make(map[inviteKey]time.Time),
		registration: direct.NewLineRegistration(p.config.User, p.config.Password)}
	dial, stop := context.WithTimeout(ctx, transactionTime)
	wan, err := openWire(dial, p.bind, provider, trust, s.handle)
	stop()
	if err != nil {
		p.health.trace(tlsFailed, 0, 0)
		return err
	}
	p.health.trace(tlsReady, 0, 0)
	defer wan.close()
	s.wan = wan
	lan, err := openWire(ctx, p.config.Bind, p.config.ATA, nil, s.handle)
	if err != nil {
		p.health.trace(lanFailed, 0, 0)
		return err
	}
	defer lan.close()
	s.lan = lan
	up := newRegistration(wan, p)
	result := s.maintain(ctx, up, observe)
	s.ready.Store(nil)
	s.mu.Lock()
	s.stopping = true
	active := s.active
	s.mu.Unlock()
	p.health.confirm(true, time.Time{})
	p.health.confirm(false, time.Time{})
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
	if up.mayOwn && !up.release() {
		p.health.trace(uncertain, 0, 0)
		return errSettlement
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
	return result
}

func (s *lineService) handle(w *wire, req *sip.Request, tx sip.ServerTransaction) {
	switch req.Method {
	case sip.REGISTER:
		if w.kind == "UDP" && len(req.Body()) == 0 && !hasTag(req.To().Params) && len(req.GetHeaders("Proxy-Authorization")) == 0 {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.stopping {
				return
			}
			now := time.Now()
			res := s.registration.Respond(req, w.local, w.peer, now)
			s.policy.health.trace(ataResponse, res.StatusCode, 0)
			if w.respond(tx, res) == nil && res.StatusCode == sip.StatusOK {
				if res.Contact() != nil {
					s.policy.health.confirm(false, now.Add(time.Minute))
					s.policy.health.trace(ataReady, sip.StatusOK, 60)
				} else {
					s.policy.health.confirm(false, time.Time{})
					s.policy.health.trace(ataRemoved, sip.StatusOK, 0)
				}
			}
			return
		}
	case sip.INVITE:
		if s.policy.config.RegistrationOnly {
			s.policy.health.trace(inviteRefused, sip.StatusForbidden, 0)
			_ = w.reply(tx, req, sip.StatusForbidden, "Calls disabled", nil)
			return
		}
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
	refuse := func(code int, reason string) {
		s.policy.health.trace(inviteRefused, code, 0)
		_ = w.reply(tx, req, code, reason, nil)
	}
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
	// Neither the RTP nor the adjacent RTCP port may be the handset's SIP port.
	usesSignaling := !fromProvider && (remote.peer.Port() == line.ATA.Port() || remote.peer.Port()+1 == line.ATA.Port())
	if !hasSDP(req) || !ok || usesSignaling {
		refuse(sip.StatusNotAcceptableHere, "Not Acceptable Here")
		return
	}
	now := time.Now()
	s.mu.Lock()
	if s.stopping || s.blocked || !s.leasesActive(now) {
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
	if fromProvider {
		s.policy.health.trace(callInbound, 0, 0)
	} else {
		s.policy.health.trace(callOutbound, 0, 0)
	}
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
		outTarget = outWire.peerURI(req.Recipient.User, s.policy.domain())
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
			s.policy.health.trace(callUnsettled, 0, 0)
			s.mu.Lock()
			s.blocked = true
			s.mu.Unlock()
		} else {
			s.policy.health.trace(callClosed, 0, 0)
		}
	}()
	// No provider dial side effects before the fsynced call reservation.
	if ctx.Err() != nil || !s.leasesActive(time.Now()) {
		settled = true
		_ = call.in.wire.reply(tx, req, sip.StatusTemporarilyUnavailable, "Temporarily Unavailable", nil)
		return
	}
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
	approved, ok := checkSingleSDP(answer.Body(), outCodec, !fromProvider, allowed)
	if !fixedDialogProfile(answer) || !hasSDP(answer) || !ok || !out.admit(approved) {
		_ = call.in.wire.reply(tx, req, sip.StatusNotAcceptableHere, "Not Acceptable Here", nil)
		return // end the successfully answered SIP dialog without starting media
	}
	if call.in.answer(ctx, tx, req, in.sdp()) {
		s.policy.health.trace(mediaActive, 0, 0)
		bridge(ctx, id, in, out)
	}
}
