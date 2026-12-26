package direct

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

// TestSyntheticDirectRegister checks VGW policy with generated inputs, independent of ATA model.
func TestSyntheticDirectRegister(t *testing.T) {
	t.Parallel()
	r := registrar{user: "101", password: "synthetic"}
	bind := netip.MustParseAddrPort("192.168.1.1:5060")
	peer := netip.MustParseAddrPort("192.168.1.2:5060")
	now := time.Unix(100, 0)
	send := func(contact, expires, auth string) *sip.Response {
		t.Helper()
		wire := strings.Join([]string{
			"REGISTER " + testURI + " SIP/2.0",
			"Via: SIP/2.0/UDP 192.168.1.2:5060;branch=z9hG4bK123",
			"From: <sip:101@192.168.1.1>;tag=abc",
			"To: <sip:101@192.168.1.1>",
			"Call-ID: synthetic",
			"CSeq: 2 REGISTER",
			"Contact: <sip:101@" + contact + ">",
			"Expires: " + expires,
			"Content-Length: 0", "", "",
		}, "\r\n")
		msg, err := sip.ParseMessage([]byte(wire))
		if err != nil {
			t.Fatal(err)
		}
		req := msg.(*sip.Request)
		req.SetSource(peer.String())
		if auth != "" {
			req.AppendHeader(sip.NewHeader("Authorization", auth))
		}
		return r.response(req, bind, peer, now)
	}
	if send("192.168.1.3:5060", "60", "").StatusCode != 403 {
		t.Fatal("foreign contact")
	}
	short := send(peer.String(), "10", "")
	if short.StatusCode != 423 || short.GetHeader("Min-Expires").Value() != "60" {
		t.Fatal("missing interval retry")
	}
	first := send(peer.String(), "120", "")
	if first.StatusCode != 401 || r.active(now) {
		t.Fatal("registration without challenge")
	}
	auth := sign(t, first.GetHeader("WWW-Authenticate").Value(), r.password)
	ok := send(peer.String(), "120", auth)
	if ok.StatusCode != 200 || ok.GetHeader("Expires").Value() != "60" ||
		ok.Contact() == nil || !r.active(now) || ok.CSeq().SeqNo != 2 {
		t.Fatal("registration failed")
	}
	if send(peer.String(), "0", auth).StatusCode != 401 || !r.active(now) {
		t.Fatal("replayed removal")
	}
}
