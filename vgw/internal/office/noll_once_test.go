package office

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"example.com/ata/voip-gateway/internal/asterisk"
	"example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/callapproval"
	"example.com/ata/voip-gateway/internal/calls"
	"example.com/ata/voip-gateway/internal/provider"
)

type syntheticDesk struct {
	closed atomic.Bool
}

type syntheticRelay struct {
	to, from atomic.Uint64
	done     chan struct{}
}

func (r *syntheticRelay) Counts() asterisk.NollMediaStats {
	return asterisk.NollMediaStats{ToHandset: r.to.Load(), FromHandset: r.from.Load()}
}

func (r *syntheticRelay) Stop() error { <-r.done; return nil }

func (*syntheticDesk) TargetStatusClass(context.Context) (string, error) {
	return "up-stasis", nil
}

func (*syntheticDesk) StartNollTestRelay(ctx context.Context, id string, _ *net.UDPConn,
	lanes asterisk.Frames) (nollRelay, error) {
	r := &syntheticRelay{done: make(chan struct{})}
	go func() {
		defer close(r.done)
		for {
			select {
			case <-ctx.Done():
				return
			case frame := <-lanes.FromSIP:
				if frame.ID != id {
					continue
				}
				r.to.Add(1)
				select {
				case lanes.ToSIP <- frame:
					r.from.Add(1)
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return r, nil
}

func (s *syntheticDesk) Close() error {
	s.closed.Store(true)
	return nil
}

func testNollInputs(t *testing.T) (string, []byte, provider.Profile, byok.Credentials) {
	t.Helper()
	key := []byte("synthetic-owner-only-key-32-bytes!!!")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	stage, err := callapproval.Reserve(dir, "nolltest1", nollAnnouncement, key)
	if err != nil {
		t.Fatal(err)
	}
	return stage, key, provider.Profile{Host: "hg.eventphone.de", TLSName: "hg.eventphone.de",
			Port: 5061, BindIPv4: "192.0.2.10", Roots: x509.NewCertPool()},
		byok.Credentials{Identity: "synthetic", Password: []byte("unit-only"), Target: nollAnnouncement}
}

func TestNollOneUseCoordinatorConsumesApprovalAndNeedsTwoMediaDirections(t *testing.T) {
	stage, key, profile, credentials := testNollInputs(t)
	var starts, invites atomic.Int32
	desk := new(syntheticDesk)
	deps := nollDependencies{
		subscribe: func(context.Context) (<-chan error, error) { return make(chan error), nil },
		start: func(_ context.Context, _ string, _ *net.UDPConn) (nollSession, error) {
			if _, err := os.Stat(stage + ".spent"); err != nil {
				t.Error("phone dial preceded durable spent marker")
			}
			starts.Add(1)
			return desk, nil
		},
		call: func(ctx context.Context, p provider.Profile, c byok.Credentials, id string,
			fromDesk <-chan calls.AudioFrame, toDesk chan<- calls.AudioFrame) (bool, error) {
			invites.Add(1)
			if c.Target != nollAnnouncement || p.OnAnswer(ctx) != nil {
				t.Error("provider admitted without fixed target and owned answer")
				return false, nil
			}
			sent := 0
			for {
				select {
				case <-fromDesk:
				case toDesk <- calls.AudioFrame{ID: id}:
					sent++
				case <-ctx.Done():
					return true, nil
				}
				if sent >= 30 {
					select {
					case <-fromDesk:
					case <-ctx.Done():
						return true, nil
					}
				}
			}
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := runNollOnce(ctx, profile, credentials, stage, key, deps)
	if err != nil || result.ProviderFrames < minimumFrames || result.HandsetFrames < minimumFrames ||
		result.HandsetRTP.ToHandset < minimumFrames || result.HandsetRTP.FromHandset < minimumFrames ||
		starts.Load() != 1 || invites.Load() != 1 || !desk.closed.Load() {
		t.Fatalf("one-use synthetic coordinator failed: counts=%+v err=%v", result, err)
	}
	if _, err := os.Stat(stage + ".spent"); err != nil {
		t.Fatal("attempt was not consumed before the call")
	}
	if _, err := runNollOnce(ctx, profile, credentials, stage, key, deps); err == nil ||
		starts.Load() != 1 || invites.Load() != 1 {
		t.Fatal("spent stage allowed a second SPA or provider attempt")
	}
}

func TestNollOneUseCoordinatorRejectsWrongTargetBeforeDial(t *testing.T) {
	stage, key, profile, credentials := testNollInputs(t)
	credentials.Target = "2089"
	var starts atomic.Int32
	deps := nollDependencies{
		subscribe: func(context.Context) (<-chan error, error) { return make(chan error), nil },
		start: func(context.Context, string, *net.UDPConn) (nollSession, error) {
			starts.Add(1)
			return new(syntheticDesk), nil
		},
		call: func(context.Context, provider.Profile, byok.Credentials, string,
			<-chan calls.AudioFrame, chan<- calls.AudioFrame) (bool, error) {
			t.Fatal("wrong target reached provider")
			return false, nil
		},
	}
	if _, err := runNollOnce(context.Background(), profile, credentials, stage, key, deps); err == nil || starts.Load() != 0 {
		t.Fatal("unapproved destination dialed the handset")
	}
	if _, err := os.Stat(stage + ".spent"); !os.IsNotExist(err) {
		t.Fatal("invalid target consumed approved attempt")
	}
}
