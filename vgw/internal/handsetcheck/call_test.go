package handsetcheck

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"example.com/ata/voip-gateway/internal/provider"
)

type statusFunc func(context.Context) (string, error)

func (s statusFunc) TargetStatusClass(ctx context.Context) (string, error) { return s(ctx) }

func TestListeningStartsAtAnswerAndDoesNotEndOnInitialTraffic(t *testing.T) {
	synctest.Test(t, checkListeningWindow)
}

func checkListeningWindow(t *testing.T) {
	parent, cancel := context.WithTimeout(t.Context(), 4*listenWindow)
	defer cancel()
	ctx, stop := context.WithCancelCause(parent)
	defer stop(errReturned)
	handset := statusFunc(func(context.Context) (string, error) { return "up-stasis", nil })
	result := listen(ctx, stop, handset, provider.Profile{}, listenWindow, func(active context.Context, p provider.Profile) (bool, error) {
		select {
		case <-time.After(2 * listenWindow):
		case <-active.Done():
			t.Fatal("listening expired before answer")
		}
		start := time.Now()
		if p.OnAnswer(active) != nil {
			t.Fatal("owned answer was refused")
		}
		<-active.Done()
		if time.Since(start) != listenWindow || context.Cause(active) != errWindow {
			t.Fatal("active call did not use the listening window from answer")
		}
		return true, nil
	})
	if result.Status != "transport-verified" || result.End != "window-complete" {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestConfirmedPeerEndWhileStatusCheckIsInFlight(t *testing.T) {
	synctest.Test(t, checkPeerEndDuringPoll)
}

func checkPeerEndDuringPoll(t *testing.T) {
	parent, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ctx, stop := context.WithCancelCause(parent)
	defer stop(errReturned)
	checking := make(chan struct{})
	var polls atomic.Int32
	status := statusFunc(func(ctx context.Context) (string, error) {
		if polls.Add(1) == 1 {
			return "up-stasis", nil
		}
		close(checking)
		<-ctx.Done()
		return "", ctx.Err()
	})
	result := listen(ctx, stop, status, provider.Profile{}, listenWindow, func(active context.Context, p provider.Profile) (bool, error) {
		if p.OnAnswer(active) != nil {
			t.Fatal("owned answer was refused")
		}
		select {
		case <-checking:
		case <-active.Done():
			t.Fatal("no health poll")
		}
		p.OnPeerBye()
		return true, nil
	})
	if result.Status != "transport-verified" || result.End != "peer-ended" {
		t.Fatalf("connector tear-down was confused with status check cancellation: %+v", result)
	}
}
