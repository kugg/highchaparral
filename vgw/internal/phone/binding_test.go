package phone

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

func grantReply(req *sip.Request, seconds int) *sip.Response {
	r := testReply(req, sip.StatusOK, nil, sip.Uri{})
	c := req.Contact().Clone()
	c.Params.Add("expires", strconv.Itoa(seconds))
	r.AppendHeader(c)
	return r
}

func TestRequireOwnedProviderGrant(t *testing.T) {
	w := &wire{kind: "TLS", local: netip.MustParseAddrPort("127.0.0.1:38000"), peer: netip.MustParseAddrPort("127.0.0.1:5061")}
	r := newRegistration(w, linePolicy{})
	r.domain, r.extension = "provider.test", testExtension
	r.contact.User = testExtension
	q, err := r.request(bindingSeconds)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"no-contact", "wrong-token", "wrong-line", "multiple", "no-expiry", "expired", "overflow", "clear"} {
		t.Run(bad, func(t *testing.T) {
			res := grantReply(q, 90)
			switch bad {
			case "no-contact":
				res = testReply(q, 200, nil, sip.Uri{})
			case "wrong-token":
				res.Contact().Address.UriParams.Add("line", "different")
			case "wrong-line":
				res.Contact().Address.User = "other"
			case "multiple":
				res.AppendHeader(q.Contact().Clone())
			case "no-expiry":
				res.Contact().Params.Remove("expires")
			case "expired":
				res.Contact().Params.Add("expires", "0")
			case "overflow":
				res.Contact().Params.Add("expires", "99999999999")
			case "clear":
				res.Contact().Address.UriParams.Add("transport", "udp")
			}
			if _, ok := r.grant(res); ok {
				t.Fatal("accepted unowned or invalid lease")
			}
		})
	}
	if n, ok := r.grant(grantReply(q, 45)); !ok || n != 45 {
		t.Fatal("valid shorter lease rejected")
	}
}

func TestAuthenticatedRegistrationOnly(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	b := startBench(t, pcma, 2, true, &log)
	b.ata.registerATA(t, b.local)
	for _, p := range []phonePeer{b.ata, b.provider} {
		inv := p.invite(testUser, fixtureURI(b.local, testDial), []byte("test-body-never-log"))
		if p.kind == "TLS" {
			inv = p.invite("fixture-provider", b.contact, []byte("test-body-never-log"))
		}
		p.send(t, inv)
		p.response(t, sip.StatusForbidden, sip.INVITE)
	}
	refresh := b.provider.request(t, sip.REGISTER)
	if refresh.GetHeader("Authorization") == nil || refresh.Contact().Address.String() != b.contact.String() {
		t.Fatal("unauthenticated refresh")
	}
	b.provider.send(t, grantReply(refresh, 60))
	var s status
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		raw, err := os.ReadFile(filepath.Join(b.state, "line-status.json"))
		if err != nil || json.Unmarshal(raw, &s) != nil {
			t.Fatal("bad registration status")
		}
		if s.Provider.Count == 2 {
			break
		}
	}
	if !s.Restricted || s.ATA.Count != 1 || s.Provider.Count != 2 || s.ATA.Until <= time.Now().Unix() || s.Provider.Until <= time.Now().Unix() {
		t.Fatal("missing current confirmations")
	}
	b.stop()
	remove := b.provider.request(t, sip.REGISTER)
	if remove.Contact().Address.String() != b.contact.String() || remove.GetHeader("Expires").Value() != "0" || remove.GetHeader("Authorization") == nil {
		t.Fatal("unexpected removal")
	}
	b.provider.send(t, testReply(remove, sip.StatusOK, nil, sip.Uri{}))
	if err := <-b.done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(b.state, "registration.active")); !os.IsNotExist(err) {
		t.Fatal("confirmed teardown did not clear marker")
	}
	if raw, err := os.ReadFile(filepath.Join(b.state, "direct-calls.journal")); err != nil || len(raw) != 0 {
		t.Fatal("registration-only mode started a call")
	}
	for _, v := range []string{testPassword, "provider-only-fixture", "fixture-account", "test-body-never-log", "sip:", "Authorization", "nonce", "127.0.0.1"} {
		if strings.Contains(log.String(), v) {
			t.Fatal("unsafe debug output")
		}
	}
	for _, v := range []string{"provider_challenge", "provider_authenticated", "ata_authenticated", "provider_unregistered"} {
		if !strings.Contains(log.String(), v) {
			t.Errorf("missing diagnostic %s", v)
		}
	}
}

func TestUnconfirmedRegistrationRemovalPreservesMarker(t *testing.T) {
	t.Parallel()
	b := startBench(t, pcma, 2, true, nil)
	refresh := b.provider.request(t, sip.REGISTER)
	b.provider.send(t, grantReply(refresh, 60))
	b.stop()
	remove := b.provider.request(t, sip.REGISTER)
	b.provider.send(t, grantReply(remove, 60))
	if err := <-b.done; !errors.Is(err, errSettlement) {
		t.Fatal("ambiguous removal accepted")
	}
	marker := filepath.Join(b.state, "registration.active")
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("lost registration evidence")
	}
	if err := (&registration{marker: marker}).reserve(); err == nil {
		t.Fatal("overwrote prior registration")
	}
}

func TestRetryRequiresRemainingLease(t *testing.T) {
	res := sip.NewResponse(sip.StatusServiceUnavailable, "Unavailable")
	res.AppendHeader(sip.NewHeader("Retry-After", "15"))
	if retryDelay(res, errBinding, 0) != 15*time.Second || retryDelay(res, errBinding, 5) != 0 {
		t.Fatal("retry budget or registrar delay ignored")
	}
	res.AppendHeader(sip.NewHeader("Retry-After", "30"))
	if retryDelay(res, errBinding, 0) != 0 || retryDelay(sip.NewResponse(sip.StatusForbidden, "Forbidden"), errBinding, 0) != 0 {
		t.Fatal("ambiguous or permanent refusal retried")
	}
}
