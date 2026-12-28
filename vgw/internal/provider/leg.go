// Package provider owns one outbound BYOK SIP/TLS and PCMA media leg.
// It cannot accept inbound SIP, choose a browser destination or redial.
package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"regexp"
	"time"

	"example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/calls"
	"example.com/ata/voip-gateway/internal/safesip"
	"github.com/emiago/diago"
	"github.com/emiago/diago/media"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

type Profile struct {
	Host     string
	TLSName  string
	Port     int
	BindIPv4 string
	BindPort int // 0 means kernel-assigned ephemeral source port
	Roots    *x509.CertPool
	// OnAnswer admits the browser only after provider SDP/PCMA is verified.
	// It must make at most one owned ARI answer request, never redial SIP.
	OnAnswer func(context.Context) error
	// Fixed-category, fsynced progress; never passes upstream data or secrets.
	OnMilestone func(byok.Milestone) error
	// OnPeerBye reports that the exact dialog's peer BYE was answered.
	// The connector still must finish local cleanup and unregister.
	OnPeerBye func()
	// Only same-package synthetic tests can permit localhost SDP/TLS.
	allowLoopback bool
}

func refuse() error { return errors.New("provider BYOK call unavailable or ambiguous") }

var (
	errDialogEnd  = errors.New("provider dialog termination unconfirmed")
	errUnregister = errors.New("provider unregister unconfirmed")
	errMedia      = errors.New("provider media incomplete")
)

// FailureCategory returns fixed categories. Never serialize a SIP library error.
func FailureCategory(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, errDialogEnd):
		return "dialog-end-unconfirmed"
	case errors.Is(err, errUnregister):
		return "unregister-unconfirmed"
	case errors.Is(err, errMedia):
		return "media-incomplete"
	default:
		return "call-unconfirmed"
	}
}

// inviteFailureMilestone extracts ONLY an allowlisted numeric response from
// typed sipgo errors. Never call err.Error(): a SIP Reason can contain
// upstream-controlled text, CRLF, account or display-name data.
func inviteFailureMilestone(err error) byok.Milestone {
	var pointer *sipgo.ErrDialogResponse
	var value sipgo.ErrDialogResponse
	var code int
	if errors.As(err, &pointer) && pointer != nil && pointer.Res != nil {
		code = int(pointer.Res.StatusCode)
	} else if errors.As(err, &value) && value.Res != nil {
		code = int(value.Res.StatusCode)
	}
	switch code {
	case 403:
		return byok.InviteStatus403
	case 404:
		return byok.InviteStatus404
	case 480:
		return byok.InviteStatus480
	case 486:
		return byok.InviteStatus486
	case 488:
		return byok.InviteStatus488
	case 500:
		return byok.InviteStatus500
	case 503:
		return byok.InviteStatus503
	}
	if code >= 300 && code <= 699 {
		return byok.InviteOtherStatus
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return byok.InviteTimeout
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return byok.InviteTimeout
	}
	return byok.InviteOtherError
}

// Validate checks the profile and dial authority without accessing the network.
func Validate(p Profile, c byok.Credentials) error {
	if p.Roots == nil || p.Port < 1 || p.Port > 65535 || p.BindPort < 0 || p.BindPort > 65535 || p.Host == "" || p.TLSName == "" ||
		net.ParseIP(p.BindIPv4).To4() == nil ||
		!regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`).MatchString(c.Identity) ||
		!regexp.MustCompile(`^[0-9]{2,5}$`).MatchString(c.Target) || len(c.Password) == 0 || len(c.Password) > 256 ||
		(!p.allowLoopback && (p.Host != "hg.eventphone.de" || p.TLSName != p.Host ||
			net.ParseIP(p.BindIPv4).IsLoopback())) {
		return refuse()
	}
	for _, b := range c.Password {
		if b < '!' || b > '~' {
			return refuse()
		}
	}
	return nil
}

// Call makes at most one REGISTER and one authenticated INVITE. It routes
// only owned 160-byte PCMA frames, never SIP/SDP/RTP headers, to/from ARI.
// settled is true only when BYE, unregister and local media cleanup succeed;
// the separate ARI bridge cleanup must ALSO succeed before releasing the
// BYOK Store. No error contains an upstream header, credential or number.
func Call(ctx context.Context, p Profile, c byok.Credentials, callID string,
	fromARI <-chan calls.AudioFrame, toARI chan<- calls.AudioFrame) (settled bool, err error) {
	if Validate(p, c) != nil || ctx.Err() != nil || fromARI == nil || toARI == nil ||
		!regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(callID) {
		return false, refuse()
	}
	mark := func(step byok.Milestone) bool {
		return p.OnMilestone == nil || p.OnMilestone(step) == nil
	}
	if !mark(byok.RegisterStart) {
		return false, refuse() // no provider transaction started
	}
	ua, e := sipgo.NewUA(sipgo.WithUserAgenTLSConfig(&tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: p.Roots, ServerName: p.TLSName,
	}), sipgo.WithUserAgentTransportLayerOptions(sip.WithTransportLayerLogger(safesip.Logger), sip.WithTransportLayerReadFilter(safesip.StreamGuard())),
		sipgo.WithUserAgentTransactionLayerOptions(sip.WithTransactionLayerLogger(safesip.Logger),
			sip.WithTransactionLayerUnhandledResponseHandler(func(*sip.Response) {})))
	if e != nil {
		return false, refuse()
	}
	defer ua.Close()
	server, e := sipgo.NewServer(ua, sipgo.WithServerLogger(safesip.Logger))
	if e != nil {
		return false, refuse()
	}
	ending := newTermination()
	defer ending.end()
	dg := diago.NewDiago(ua, diago.WithServer(server), diago.WithTransport(diago.Transport{
		Transport: "tls", BindHost: p.BindIPv4, BindPort: p.BindPort,
	}), diago.WithMediaConfig(diago.MediaConfig{Codecs: []media.Codec{media.CodecAudioAlaw}}),
		diago.WithLogger(safesip.Logger))
	server.OnBye(ending.onBye)
	// This is an outbound-only leg with a fixed negotiated media contract.
	// Ignore attempts to create or reroute dialogs on the client TLS flow.
	for _, method := range []sip.RequestMethod{sip.INVITE, sip.REFER} {
		server.OnRequest(method, func(req *sip.Request, tx sip.ServerTransaction) {
			_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusMethodNotAllowed, "Method not allowed", nil))
		})
	}
	uri := sip.Uri{Scheme: "sips", User: c.Identity, Host: p.Host, Port: p.Port}
	uri.UriParams = sip.NewParams()
	uri.UriParams.Add("transport", "tls")
	password := string(c.Password) // pinned SIP library requires an immutable string
	register, e := dg.RegisterTransaction(ctx, uri, diago.RegisterOptions{
		Username: c.Identity, Password: password, Expiry: 90 * time.Second,
	})
	if e != nil {
		_ = mark(byok.RegisterRefused)
		return false, refuse()
	}
	regCtx, cancelReg := context.WithTimeout(ctx, 8*time.Second)
	e = register.Register(regCtx)
	cancelReg()
	if e != nil {
		_ = mark(byok.RegisterRefused)
		return false, refuse()
	}
	registered := true
	byeOK, unregisterOK, mediaOK := false, false, false
	milestonesOK := true
	defer func() {
		if registered {
			if !mark(byok.UnregisterStart) {
				milestonesOK = false
			}
			stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			unregisterOK = register.Unregister(stop) == nil
			cancel()
			if unregisterOK {
				if !mark(byok.UnregisterOK) {
					milestonesOK = false
				}
			} else {
				_ = mark(byok.UnregisterRefused)
			}
		}
		settled = err == nil && byeOK && unregisterOK && mediaOK && milestonesOK
		if !settled {
			if !unregisterOK {
				err = errors.Join(errUnregister, err)
			} else if err == nil {
				err = refuse()
			}
		}
	}()
	if !mark(byok.RegisterOK) {
		return false, refuse()
	}
	byeOK, mediaOK, milestonesOK, err = runDialog(ctx, dg, ending, p, c.Identity, password,
		c.Target, callID, fromARI, toARI, mark)
	return false, err // deferred unregister determines final settlement
}

// runDialog owns one outbound dialog on an already registered transport.
// The caller owns registration and must install the per-dialog BYE handler.
// Only encoded PCMA payloads cross the boundary to the local endpoint.
func runDialog(ctx context.Context, dg *diago.Diago, ending *termination, p Profile,
	username, password, target, callID string, fromLocal <-chan calls.AudioFrame,
	toLocal chan<- calls.AudioFrame, mark func(byok.Milestone) bool,
) (byeOK, mediaOK, milestonesOK bool, err error) {
	milestonesOK = true
	to := sip.Uri{Scheme: "sip", User: target, Host: p.Host, Port: p.Port}
	to.UriParams = sip.NewParams()
	to.UriParams.Add("transport", "tls")
	inviteCtx, cancelInvite := context.WithTimeout(ctx, 12*time.Second)
	if !mark(byok.InviteStart) {
		cancelInvite()
		return byeOK, mediaOK, milestonesOK, refuse()
	}
	call, e := dg.NewDialog(to, diago.NewDialogOptions{Transport: "tls"})
	if e != nil {
		cancelInvite()
		_ = mark(byok.InviteRefused)
		return byeOK, mediaOK, milestonesOK, refuse()
	}
	defer call.Close()
	var rejected *sip.Response
	med, e := call.Invite(inviteCtx, diago.InviteClientOptions{
		Username: username, Password: password,
		OnResponse: func(res *sip.Response) error {
			if res == nil || !safesip.Envelope(res) || res.CSeq().MethodName != sip.INVITE ||
				call.InviteRequest.CSeq() == nil || res.CSeq().SeqNo != call.InviteRequest.CSeq().SeqNo ||
				call.InviteRequest.CallID() == nil || res.CallID().Value() != call.InviteRequest.CallID().Value() {
				return refuse()
			}
			// EarlyMediaDetect is disabled. Provisional SDP does not open media
			// and does not interrupt the wait for the final answer.
			if !res.IsSuccess() {
				return nil
			}
			if identity(res, false) == (dialogIdentity{}) || p.checkAnswer(res) != nil || inviteCtx.Err() != nil {
				rejected = res
				return refuse()
			}
			// Returning nil authorizes Diago to apply RemoteSDP and start
			// RTCP. Complete application admission before that transition.
			if !mark(byok.InviteAnswered) {
				rejected = res
				return refuse()
			}
			answerCtx, cancelAnswer := context.WithCancel(inviteCtx)
			defer cancelAnswer()
			stopAnswer := context.AfterFunc(ending.ending, cancelAnswer)
			defer stopAnswer()
			if ending.ending.Err() != nil || (p.OnAnswer != nil && p.OnAnswer(answerCtx) != nil) || answerCtx.Err() != nil {
				_ = mark(byok.BrowserRefused)
				rejected = res
				return refuse()
			}
			if !mark(byok.BrowserAnswered) {
				rejected = res
				return refuse()
			}
			return nil
		},
	})
	if e == nil && (med == nil || call.InviteResponse == nil) {
		e = refuse()
	}
	if e == nil {
		ending.bind(identity(call.InviteResponse, false)) // before ACK can trigger a peer BYE
		e = call.Ack(inviteCtx)
	}
	cancelInvite()
	if e != nil {
		_ = mark(inviteFailureMilestone(e))
		_ = mark(byok.InviteRefused)
		if rejected != nil {
			started := mark(byok.ByeStart)
			stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			byeOK = endRejectedAnswer(stop, call.DialogClientSession, rejected, ending)
			cancel()
			if !byeOK {
				_ = mark(byok.ByeRefused)
				return false, false, milestonesOK, errors.Join(errDialogEnd, refuse())
			}
			milestonesOK = mark(byok.ByeOK) && started
		}
		return byeOK, mediaOK, milestonesOK, refuse()
	}
	defer func() {
		if !mark(byok.ByeStart) {
			milestonesOK = false
		}
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		confirmed, peerEnded := ending.settle(stop, func(active context.Context) bool {
			// Hangup may return nil when no BYE was exchanged. Require
			// the confirmed dialog to make the successful end transition.
			return call.LoadState() == sip.DialogStateConfirmed && call.Hangup(active) == nil &&
				call.LoadState() == sip.DialogStateEnded && context.Cause(call.Context()) == context.Canceled
		})
		byeOK = confirmed
		cancel()
		if call.Close() != nil {
			byeOK = false
		}
		if byeOK {
			if peerEnded && p.OnPeerBye != nil {
				p.OnPeerBye()
			}
			if !mark(byok.ByeOK) {
				milestonesOK = false
			}
		} else {
			_ = mark(byok.ByeRefused)
			err = errors.Join(errDialogEnd, err)
		}
	}()
	session := med.MediaSession()
	if session == nil || session.Raddr.IP.To4() == nil || session.Raddr.Port < 1 ||
		(!p.allowLoopback && (session.Raddr.IP.IsPrivate() || session.Raddr.IP.IsLoopback() ||
			session.Raddr.IP.IsMulticast() || session.Raddr.IP.IsUnspecified())) {
		return byeOK, mediaOK, milestonesOK, refuse()
	}
	codecs := session.CommonCodecs()
	if len(codecs) != 1 || codecs[0].PayloadType != 8 {
		return byeOK, mediaOK, milestonesOK, refuse()
	}
	reader, e := med.AudioReader()
	if e != nil {
		return byeOK, mediaOK, milestonesOK, refuse()
	}
	writer, e := med.AudioWriter()
	if e != nil {
		return byeOK, mediaOK, milestonesOK, refuse()
	}
	rtpCtx, stopRTP := context.WithCancel(ctx)
	readDone := make(chan struct{})
	defer func() {
		stopRTP()
		_ = session.StopRTP(1, 0) // wake the sole reader before dialog teardown
		select {
		case <-readDone:
		case <-time.After(time.Second):
			err = errors.Join(errMedia, err)
		}
	}()
	go func() {
		defer close(readDone)
		var buf [2048]byte
		for rtpCtx.Err() == nil {
			n, readErr := reader.Read(buf[:])
			if readErr != nil {
				return
			}
			from, ok := session.ReadRTPFromAddr.(*net.UDPAddr)
			if !ok || !from.IP.Equal(session.Raddr.IP) || from.Port != session.Raddr.Port ||
				n != 160 || med.RTPPacketReader.PacketHeader.PayloadType != 8 {
				continue
			}
			var frame calls.AudioFrame
			frame.ID = callID
			copy(frame.Payload[:], buf[:n])
			select {
			case toLocal <- frame:
			case <-rtpCtx.Done():
				return
			default: // never block provider RTP on a slow local endpoint
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			mediaOK = true // caller may hang up after fully owned cleanup
			return byeOK, mediaOK, milestonesOK, nil
		case <-ending.ending.Done():
			mediaOK = true // the deferred fence waits for the actual reply
			return byeOK, mediaOK, milestonesOK, nil
		case <-call.Context().Done():
			return byeOK, mediaOK, milestonesOK, errDialogEnd // a library context alone is not a peer BYE
		case <-readDone:
			if ctx.Err() == nil {
				return byeOK, mediaOK, milestonesOK, errMedia
			}
			mediaOK = true
			return byeOK, mediaOK, milestonesOK, nil
		case frame, ok := <-fromLocal:
			if !ok {
				mediaOK = true
				return byeOK, mediaOK, milestonesOK, nil
			}
			if frame.ID != callID {
				continue
			}
			if session.StopRTP(2, 250*time.Millisecond) != nil {
				return byeOK, mediaOK, milestonesOK, errMedia
			}
			if n, writeErr := writer.Write(frame.Payload[:]); writeErr != nil || n != len(frame.Payload) {
				return byeOK, mediaOK, milestonesOK, errMedia
			}
		}
	}
}
