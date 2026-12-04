package office

// This is an outbound, one-use diagnostic, not a persistent office service.
// The only allowed provider destination is the automated Network Announcement
// and the only local target is the separately admitted SPA112 AOR.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"example.com/ata/voip-gateway/internal/asterisk"
	"example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/callapproval"
	"example.com/ata/voip-gateway/internal/calls"
	"example.com/ata/voip-gateway/internal/provider"
)

const nollAnnouncement = "0310"
const minimumFrames = 20

var nollIdentity = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type NollResult struct {
	ProviderFrames uint64
	HandsetFrames  uint64
	HandsetRTP     asterisk.NollMediaStats
}

type nollRelay interface {
	Counts() asterisk.NollMediaStats
	Stop() error
}

type nollSession interface {
	TargetStatusClass(context.Context) (string, error)
	StartNollTestRelay(context.Context, string, *net.UDPConn, asterisk.Frames) (nollRelay, error)
	Close() error
}

type realNollSession struct{ *asterisk.Session }

func (s realNollSession) StartNollTestRelay(ctx context.Context, id string, socket *net.UDPConn,
	lanes asterisk.Frames) (nollRelay, error) {
	return s.Session.StartNollTestRelay(ctx, id, socket, lanes)
}

type nollDependencies struct {
	subscribe func(context.Context) (<-chan error, error)
	start     func(context.Context, string, *net.UDPConn) (nollSession, error)
	call      func(context.Context, provider.Profile, byok.Credentials, string,
		<-chan calls.AudioFrame, chan<- calls.AudioFrame) (bool, error)
}

// CallNollOnce consumes the approved stage before dialing the SPA112. No
// second attempt is made after an error, a lost SIP response, or a crash.
// A pass means validated PCMA frames crossed both locally owned lanes and
// provider BYE/Unregister plus ARI cleanup completed. It is not proof of
// intelligible speech or of SRTP on the provider leg.
func CallNollOnce(ctx context.Context, ari *asterisk.Client, profile provider.Profile,
	credentials byok.Credentials, stage string, key []byte) (NollResult, error) {
	if ari == nil {
		return NollResult{}, errors.New("Noll ARI client unavailable")
	}
	return runNollOnce(ctx, profile, credentials, stage, key, nollDependencies{
		subscribe: ari.Subscribe,
		start: func(c context.Context, id string, socket *net.UDPConn) (nollSession, error) {
			session, err := ari.Start(c, id, socket)
			if err != nil {
				return nil, err
			}
			return realNollSession{session}, nil
		},
		call: provider.Call,
	})
}

func runNollOnce(ctx context.Context, profile provider.Profile, credentials byok.Credentials,
	stage string, key []byte, dep nollDependencies) (result NollResult, err error) {
	if ctx == nil || credentials.Target != nollAnnouncement || profile.Host != "hg.eventphone.de" ||
		profile.TLSName != profile.Host || profile.Port != 5061 || profile.Roots == nil ||
		profile.BindPort < 0 || profile.BindPort > 65535 ||
		net.ParseIP(profile.BindIPv4).To4() == nil || net.ParseIP(profile.BindIPv4).IsLoopback() ||
		!nollIdentity.MatchString(credentials.Identity) || len(credentials.Password) == 0 ||
		len(credentials.Password) > 256 || dep.subscribe == nil || dep.start == nil || dep.call == nil {
		return result, errors.New("Noll one-use test policy unavailable")
	}
	for _, value := range credentials.Password {
		if value < '!' || value > '~' {
			return result, errors.New("Noll one-use test policy unavailable")
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	if callCtx.Err() != nil {
		return result, errors.New("Noll test window unavailable")
	}
	gone, subscribeErr := dep.subscribe(callCtx)
	if subscribeErr != nil || gone == nil {
		return result, errors.New("Noll ARI subscription unavailable")
	}
	// This fsynced, owner-private marker is created before the first phone
	// dial, not only before the provider INVITE.
	if callapproval.Commit(stage, credentials.Target, key) != nil {
		return result, errors.New("fresh approved Noll target unavailable")
	}
	var random [16]byte
	if _, e := rand.Read(random[:]); e != nil {
		return result, errors.New("Noll call identity unavailable")
	}
	id := hex.EncodeToString(random[:])
	socket, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return result, errors.New("Noll local media socket unavailable")
	}
	defer socket.Close()
	session, e := dep.start(callCtx, id, socket)
	if e != nil || session == nil {
		return result, errors.New("Noll SPA112 dial unavailable; stage spent")
	}
	var relay nollRelay
	defer func() {
		if relay != nil && relay.Stop() != nil {
			err = errors.New("Noll media relay cleanup ambiguous")
		}
		if session.Close() != nil {
			err = errors.New("Noll ARI cleanup ambiguous")
		}
	}()
	// A channel in Stasis is not an answered handset. Do not send a
	// provider INVITE until readback reports the fixed channel Up.
	ring, stopRing := context.WithTimeout(callCtx, 30*time.Second)
	defer stopRing()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		state, e := session.TargetStatusClass(ring)
		if e != nil || (state != "up-stasis" && state != "down-stasis") {
			return result, errors.New("Noll SPA112 answer readback unavailable")
		}
		if state == "up-stasis" {
			break
		}
		select {
		case <-ring.Done():
			return result, errors.New("Noll SPA112 did not answer")
		case <-gone:
			return result, errors.New("Noll ARI subscription lost")
		case <-tick.C:
		}
	}
	fromProvider := make(chan calls.AudioFrame, 4)
	toProvider := make(chan calls.AudioFrame, 4)
	toHandset := make(chan calls.AudioFrame, 4)
	fromHandset := make(chan calls.AudioFrame, 4)
	relay, e = session.StartNollTestRelay(callCtx, id, socket,
		asterisk.Frames{FromSIP: toHandset, ToSIP: fromHandset})
	if e != nil || relay == nil {
		return result, errors.New("Noll owned media relay unavailable")
	}
	var providerCount, handsetCount atomic.Uint64
	var handsetGone, unknown atomic.Bool
	var workers sync.WaitGroup
	forward := func(src <-chan calls.AudioFrame, dst chan<- calls.AudioFrame, count *atomic.Uint64) {
		defer workers.Done()
		for {
			select {
			case <-callCtx.Done():
				return
			case frame, ok := <-src:
				if !ok {
					return
				}
				if frame.ID != id {
					continue
				}
				select {
				case dst <- frame:
					count.Add(1)
				case <-callCtx.Done():
					return
				}
			}
		}
	}
	workers.Add(4)
	go forward(fromProvider, toHandset, &providerCount)
	go forward(fromHandset, toProvider, &handsetCount)
	go func() {
		defer workers.Done()
		poll := time.NewTicker(100 * time.Millisecond)
		defer poll.Stop()
		for {
			select {
			case <-callCtx.Done():
				return
			case <-poll.C:
				stats := relay.Counts()
				if providerCount.Load() >= minimumFrames && handsetCount.Load() >= minimumFrames &&
					stats.ToHandset >= minimumFrames && stats.FromHandset >= minimumFrames {
					cancel() // actual local RTP directions observed, then BYE/Unregister
					return
				}
			}
		}
	}()
	go func() {
		defer workers.Done()
		poll := time.NewTicker(time.Second)
		defer poll.Stop()
		for {
			select {
			case <-callCtx.Done():
				return
			case <-gone:
				unknown.Store(true)
				cancel()
				return
			case <-poll.C:
				check, stop := context.WithTimeout(callCtx, 750*time.Millisecond)
				state, e := session.TargetStatusClass(check)
				stop()
				if e != nil || state != "up-stasis" {
					handsetGone.Store(e == nil)
					unknown.Store(e != nil)
					cancel()
					return
				}
			}
		}
	}()
	profile.OnAnswer = func(active context.Context) error {
		state, checkErr := session.TargetStatusClass(active)
		if checkErr != nil || state != "up-stasis" {
			return errors.New("Noll SPA112 answer no longer owned")
		}
		return nil
	}
	settled, callErr := dep.call(callCtx, profile, credentials, id, toProvider, fromProvider)
	cancel()
	workers.Wait()
	if relay.Stop() != nil {
		return result, errors.New("Noll media relay cleanup ambiguous")
	}
	result = NollResult{ProviderFrames: providerCount.Load(), HandsetFrames: handsetCount.Load(),
		HandsetRTP: relay.Counts()}
	relay = nil // stopped before the ARI session's deferred Close
	if callErr != nil || !settled || unknown.Load() || handsetGone.Load() ||
		result.ProviderFrames < minimumFrames || result.HandsetFrames < minimumFrames ||
		result.HandsetRTP.ToHandset < minimumFrames || result.HandsetRTP.FromHandset < minimumFrames {
		return result, errors.New("Noll provider or handset media/teardown unconfirmed")
	}
	return result, nil
}
