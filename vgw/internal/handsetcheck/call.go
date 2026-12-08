package handsetcheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"time"

	"example.com/ata/voip-gateway/internal/asterisk"
	"example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/calls"
	"example.com/ata/voip-gateway/internal/provider"
)

// Result contains fixed categories and counts only. The local bridge is
// not the earpiece; the operator confirms playback separately.
type Result struct {
	Status   string `json:"status"`
	End      string `json:"end"`
	Provider string `json:"provider"`
	asterisk.HandsetStats
}

const listenWindow = 20 * time.Second

func Call(ctx context.Context, ari *asterisk.Client, profile provider.Profile, credentials byok.Credentials) (result Result) {
	result.Status, result.End, result.Provider = "unconfirmed", "local-setup", "not-started"
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	var seed [16]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return result
	}
	id := hex.EncodeToString(seed[:])
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return result
	}
	defer socket.Close()
	callCtx, stopCall := context.WithCancelCause(ctx)
	gone, err := ari.Subscribe(ctx)
	if err != nil {
		stopCall(errSubscription)
		result.End = "subscription-lost"
		return result
	}
	// An ARI loss also interrupts setup. The owner joins the monitor before
	// closing its resources, so neither side can publish a late result.
	subStopped := make(chan struct{})
	go func() {
		defer close(subStopped)
		select {
		case <-gone:
			stopCall(errSubscription)
		case <-callCtx.Done():
		}
	}()
	defer func() { stopCall(errReturned); <-subStopped }()
	session, err := ari.Start(callCtx, id, socket)
	if err != nil {
		if errors.Is(context.Cause(callCtx), errSubscription) {
			result.End = "subscription-lost"
		}
		return result
	}
	defer func() {
		if session.Close() != nil {
			result.Status, result.End = "unconfirmed", "bridge-cleanup-unconfirmed"
		}
	}()
	wait, stopWait := context.WithTimeout(callCtx, 25*time.Second)
	err = awaitAnswer(wait, session)
	stopWait()
	if err != nil {
		switch {
		case errors.Is(context.Cause(callCtx), errSubscription):
			result.End = "subscription-lost"
		case errors.Is(err, errHandsetGone):
			result.End = "handset-released"
		case errors.Is(err, context.DeadlineExceeded):
			result.End = "handset-no-answer"
		default:
			result.End = "handset-readback-unconfirmed"
		}
		return result
	}
	fromBridge, toBridge := make(chan calls.AudioFrame, 4), make(chan calls.AudioFrame, 4)
	relay, err := session.StartHandsetRelay(callCtx, id, socket, asterisk.Frames{FromSIP: toBridge, ToSIP: fromBridge})
	if err != nil {
		return result
	}
	result = listen(callCtx, stopCall, session, profile, listenWindow, func(ctx context.Context, p provider.Profile) (bool, error) {
		return provider.Call(ctx, p, credentials, id, fromBridge, toBridge)
	})
	if relay.Stop() != nil {
		result.Status, result.End = "unconfirmed", "media-cleanup-unconfirmed"
	}
	result.HandsetStats = relay.Counts()
	if result.Status == "transport-verified" && (result.ToBridge < 20 || result.FromBridge < 20 || result.SignalFrames < 20) {
		result.Status, result.End = "incomplete", "insufficient-signal"
	}
	return result
}

type handsetStatus interface {
	TargetStatusClass(context.Context) (string, error)
}

var (
	errReturned     = errors.New("connector finished")
	errWindow       = errors.New("listening window finished")
	errHandsetGone  = errors.New("handset released")
	errReadback     = errors.New("handset readback unavailable")
	errSubscription = errors.New("subscription lost")
)

func awaitAnswer(ctx context.Context, handset handsetStatus) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := handset.TargetStatusClass(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return errReadback
		}
		switch state {
		case "up-stasis":
			return nil
		case "gone":
			return errHandsetGone
		case "down-stasis", "ringing-stasis":
		default:
			return errReadback
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func listen(ctx context.Context, stop context.CancelCauseFunc, handset handsetStatus, profile provider.Profile,
	window time.Duration, connect func(context.Context, provider.Profile) (bool, error)) Result {
	answered := make(chan struct{}, 1)
	monitored := make(chan struct{})
	go func() {
		defer close(monitored)
		monitor(ctx, stop, handset, answered, window)
	}()
	accepted := false
	profile.OnAnswer = func(active context.Context) error {
		state, err := handset.TargetStatusClass(active)
		if err != nil || state != "up-stasis" || ctx.Err() != nil {
			return errReadback
		}
		accepted = true
		select {
		case answered <- struct{}{}:
		default: // timing starts only once; repeated notifications cannot extend it
		}
		return nil
	}
	peerEnded := false
	profile.OnPeerBye = func() { peerEnded = true }
	settled, err := connect(ctx, profile)
	stop(errReturned)
	<-monitored
	result := Result{Status: "unconfirmed", End: "provider-unconfirmed", Provider: provider.FailureCategory(err)}
	switch context.Cause(ctx) {
	case errReadback:
		result.End = "handset-readback-unconfirmed"
	case errSubscription:
		result.End = "subscription-lost"
	case errHandsetGone:
		result.End = "handset-released"
	case errWindow:
		result.End = "window-complete"
	case context.Canceled, context.DeadlineExceeded:
		result.End = "interrupted"
	case errReturned:
		if peerEnded {
			result.End = "peer-ended"
		}
	}
	if settled && err == nil {
		result.Provider = "settled"
		if accepted && (result.End == "window-complete" || result.End == "peer-ended") {
			result.Status = "transport-verified"
		} else if result.End == "handset-released" {
			result.Status = "incomplete"
		}
	}
	return result
}

func monitor(ctx context.Context, stop context.CancelCauseFunc, handset handsetStatus, answered <-chan struct{}, window time.Duration) {
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	var timer *time.Timer
	var deadline <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-answered:
			answered = nil
			timer = time.NewTimer(window)
			deadline = timer.C
		case <-deadline:
			stop(errWindow)
			return
		case <-poll.C:
			check, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
			state, err := handset.TargetStatusClass(check)
			cancel()
			if ctx.Err() != nil {
				return // settled connector interrupted a read, not a readback failure
			}
			if err != nil || state != "up-stasis" {
				cause := errReadback
				if err == nil && state == "gone" {
					cause = errHandsetGone
				}
				stop(cause)
				return
			}
		}
	}
}
