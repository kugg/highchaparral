package phone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/emiago/sipgo/sip"
)

func (b bench) waitCounts(t *testing.T, provider, station uint64) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var current status
		raw, err := os.ReadFile(filepath.Join(b.state, "line-status.json"))
		if err != nil || json.Unmarshal(raw, &current) != nil {
			t.Fatal("missing line status")
		}
		if current.Provider.Count == provider && current.ATA.Count == station &&
			(current.Provider.Until == 0) == (provider == 0) && (current.ATA.Until == 0) == (station == 0) {
			return
		}
	}
	t.Fatal("unexpected registration counts")
}

func (b bench) expectStopped(t *testing.T, want error) {
	t.Helper()
	select {
	case err := <-b.done:
		if !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("service did not stop")
	}
	_, err := os.Lstat(filepath.Join(b.state, "registration.active"))
	if (want == nil && !os.IsNotExist(err)) || (want != nil && err != nil) {
		t.Fatal("unexpected registration reservation after stop")
	}
}

func TestReconnectInboundAfterProviderDrop(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 90)
	b.ata.registerATA(t, b.local)
	b.waitCounts(t, 1, 1)
	marker := filepath.Join(b.state, "registration.active")
	before, err := os.Lstat(marker)
	if err != nil {
		t.Fatal(err)
	}
	old := b.contact
	_ = b.conn.Close()
	b.waitCounts(t, 0, 1)

	// An outage must leave the local listener available but cannot authorize
	// a call. The replacement flow may still see the previous binding.
	b.ata.registerATA(t, b.local)
	handset, err := listenMedia(loopback, pcma, false)
	if err != nil {
		t.Fatal(err)
	}
	defer handset.close()
	q := b.ata.invite(testUser, fixtureURI(b.local, testDial), handset.sdp())
	b.ata.send(t, q)
	refused := b.ata.response(t, sip.StatusTemporarilyUnavailable, sip.INVITE)
	ack := b.ata.followUp(q, refused, sip.ACK)
	ack.ReplaceHeader(sip.HeaderClone(q.Via())) // stop UDP retransmissions of the 480
	b.ata.send(t, ack)
	b.acceptTLS(t)
	check := b.query(t)
	if old.String() == b.contact.String() {
		t.Fatal("query targeted the previous Contact")
	}
	pending := testReply(check, sip.StatusOK, nil, sip.Uri{})
	pending.AppendHeader(&sip.ContactHeader{Address: old})
	b.provider.send(t, pending)
	if _, err := b.provider.read(); err == nil {
		t.Fatal("registered or removed a Contact while previous binding remained")
	}
	b.acceptTLS(t)
	clear := b.query(t)
	b.waitCounts(t, 0, 2)
	b.bind(t, clear, 2)
	refresh := b.provider.request(t, sip.REGISTER)
	if refresh.GetHeader("Authorization") == nil || refresh.Contact().Address.String() != b.contact.String() ||
		b.contact.UriParams.GetOr("line", "") == old.UriParams.GetOr("line", "") {
		t.Fatal("reconnected flow did not refresh its own fresh binding")
	}
	b.provider.send(t, grantReply(refresh, 4))
	b.waitCounts(t, 2, 2)
	after, err := os.Lstat(marker)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("reservation changed during reconnect")
	}

	inv, answer := b.incomingAudio(t, handset)
	b.provider.send(t, b.provider.followUp(inv, answer, sip.BYE))
	b.provider.response(t, sip.StatusOK, sip.BYE)
	bye := b.ata.request(t, sip.BYE)
	b.ata.send(t, testReply(bye, sip.StatusOK, nil, sip.Uri{}))
	waitJournal(t, b.state)
	afterCall := b.provider.request(t, sip.REGISTER)
	b.provider.send(t, grantReply(afterCall, 90))
	b.waitCounts(t, 3, 2)
	b.stop()
	remove := b.provider.request(t, sip.REGISTER)
	if remove.Contact().Address.String() != b.contact.String() || remove.GetHeader("Expires").Value() != "0" {
		t.Fatal("shutdown did not remove the replacement binding")
	}
	b.provider.send(t, testReply(remove, sip.StatusOK, nil, sip.Uri{}))
	b.expectStopped(t, nil)
}

func (b bench) incomingAudio(t *testing.T, handset *mediaLeg) (*sip.Request, *sip.Response) {
	t.Helper()
	remote, err := listenMedia(loopback, pcma, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.close)
	inv := b.provider.invite("fixture-caller", b.contact, remote.sdp())
	b.provider.send(t, inv)
	ring := b.ata.request(t, sip.INVITE)
	b.ata.send(t, testReply(ring, sip.StatusRinging, nil, sip.Uri{}))
	b.provider.response(t, sip.StatusRinging, sip.INVITE)
	offer, ok := checkSDP(ring.Body(), pcma, false, []netip.Addr{loopback})
	if !ok || !handset.admit(offer) || ring.Recipient.User != testUser {
		t.Fatal("bad local leg")
	}
	b.ata.send(t, testReply(ring, sip.StatusOK, handset.sdp(), fixtureURI(b.ata.addr, testUser)))
	b.ata.request(t, sip.ACK)
	answer := b.provider.response(t, sip.StatusOK, sip.INVITE)
	media, ok := checkSDP(answer.Body(), pcma, true, []netip.Addr{loopback})
	if !ok || !remote.admit(media) {
		t.Fatal("bad provider leg")
	}
	b.provider.send(t, b.provider.followUp(inv, answer, sip.ACK))
	transfer(t, remote, handset)
	transfer(t, handset, remote)
	return inv, answer
}

func TestReconnectRefusesUnsettledDialog(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 90)
	b.ata.registerATA(t, b.local)
	b.waitCounts(t, 1, 1)
	handset, err := listenMedia(loopback, pcma, false)
	if err != nil {
		t.Fatal(err)
	}
	defer handset.close()
	b.incomingAudio(t, handset)
	_ = b.conn.Close()
	bye := b.ata.request(t, sip.BYE)
	b.ata.send(t, testReply(bye, sip.StatusOK, nil, sip.Uri{}))
	b.expectStopped(t, errSettlement)
	raw, err := os.ReadFile(filepath.Join(b.state, "direct-calls.journal"))
	if err != nil || !bytes.HasPrefix(raw, []byte("begin ")) || bytes.Contains(raw, []byte("end ")) {
		t.Fatal("unconfirmed call was cleared")
	}
}

func TestReconnectSilentFlowAndFailedHandshake(t *testing.T) {
	t.Parallel()
	b := startBench(t, pcma, 2, true, nil)
	b.waitCounts(t, 1, 0)
	b.provider.request(t, sip.REGISTER) // keep TLS open but withhold the refresh reply
	b.waitCounts(t, 0, 0)
	b.acceptTLS(t)
	_ = b.conn.NetConn().Close() // transient transport failure during the handshake
	b.acceptTLS(t)
	b.bind(t, b.query(t), 60)
	b.waitCounts(t, 1, 0)
	b.provider.send(t, b.provider.invite("fixture-caller", b.contact, nil))
	b.provider.response(t, sip.StatusForbidden, sip.INVITE)
}

func TestReconnectStopsOnForeignContactOrRejection(t *testing.T) {
	for _, reason := range []string{"foreign", "rejected", "untrusted"} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			b := newBench(t, pcma, 90)
			b.waitCounts(t, 1, 0)
			_ = b.conn.Close()
			if reason == "untrusted" {
				b.serverTrust, _ = tlsFixture(t)
			}
			b.acceptTLS(t)
			if reason == "untrusted" {
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				if b.conn.HandshakeContext(ctx) == nil {
					t.Fatal("unexpectedly trusted another certificate")
				}
				b.expectStopped(t, errBinding)
				return
			}
			q := b.query(t)
			response := testReply(q, sip.StatusForbidden, nil, sip.Uri{})
			if reason == "foreign" {
				response = grantReply(q, 45)
				response.Contact().Address.UriParams.Add("line", "foreign")
			}
			b.provider.send(t, response)
			b.expectStopped(t, errSettlement)
			if _, err := b.provider.read(); err == nil {
				t.Fatal("sent a request after permanent refusal")
			}
		})
	}
}

func TestReconnectCanceledDuringBackoff(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 90)
	b.waitCounts(t, 1, 0)
	_ = b.conn.Close()
	b.waitCounts(t, 0, 0)
	b.stop()
	b.expectStopped(t, errSettlement)
}

func TestReconnectBackoffOutlastsTransientOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, err := newHealth("", true, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := lineService{ctx: ctx, policy: linePolicy{health: h}, lan: &wire{}}
		start, last := time.Now(), time.Now()
		attempts := 0
		resolve := func(context.Context) (netip.AddrPort, error) {
			elapsed := time.Since(last)
			if attempts > 0 && (elapsed < 2*time.Second || elapsed > time.Minute) {
				t.Fatalf("unbounded retry delay: %v", elapsed)
			}
			last = time.Now()
			attempts++
			if time.Since(start) >= 24*time.Hour {
				cancel()
			}
			return netip.AddrPort{}, errFlow
		}
		if err := s.serveProvider(nil, resolve, nil); err != nil || time.Since(start) < 24*time.Hour || attempts > 1500 {
			t.Fatalf("transient outage: attempts=%d err=%v", attempts, err)
		}
	})
}

func TestReconnectRejectsChangedReservation(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 90)
	b.waitCounts(t, 1, 0)
	_ = b.conn.Close()
	b.acceptTLS(t)
	check := b.query(t)
	marker := filepath.Join(b.state, "registration.active")
	if err := os.Rename(marker, marker+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	b.provider.send(t, testReply(check, sip.StatusOK, nil, sip.Uri{}))
	b.expectStopped(t, errSettlement)
	if _, err := b.provider.read(); err == nil {
		t.Fatal("attempted to register with a different reservation")
	}
}
