package direct

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emiago/diago/media"
	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
)

func TestEchoListener(t *testing.T) {
	t.Parallel()
	for _, codec := range []media.Codec{media.CodecAudioAlaw, media.CodecAudioUlaw} {
		t.Run(codec.Name, func(t *testing.T) {
			t.Parallel()
			testListener(t, codec, codec.PayloadType == media.CodecAudioUlaw.PayloadType, false)
		})
	}
}

func TestEchoHandsetOffer(t *testing.T) {
	t.Parallel()
	for _, codec := range []media.Codec{media.CodecAudioAlaw, media.CodecAudioUlaw} {
		t.Run(codec.Name, func(t *testing.T) {
			t.Parallel()
			testListener(t, codec, false, true)
		})
	}
}

func testListener(t *testing.T, codec media.Codec, gatewayHangsUp, legacy bool) {
	socket := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	probe, phone := socket(), socket()
	bind := netip.MustParseAddrPort(probe.LocalAddr().String())
	peer := netip.MustParseAddrPort(phone.LocalAddr().String())
	rtp := socket()
	for rtp.LocalAddr().(*net.UDPAddr).Port%2 != 0 || rtp.LocalAddr().(*net.UDPAddr).Port+1 == int(peer.Port()) {
		rtp = socket()
	}
	probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	const password = "only-for-testing"
	go func() { done <- serveEcho(ctx, bind, peer, "101", password, codec, 2*time.Second) }()
	target := "sip:" + bind.String()
	tag := ""
	branch := 0
	send := func(method string, seq int, extra, body string) {
		t.Helper()
		branch++
		uri := "sip:8@" + bind.String()
		if method == "REGISTER" {
			uri = target
		}
		if body != "" {
			extra += "Content-Type: application/sdp\r\n"
		}
		wire := fmt.Sprintf("%s %s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=z9hG4bK-%d;rport\r\nFrom: <sip:101@%s>;tag=phone\r\nTo: <%s>%s\r\nCall-ID: local-%t\r\nCSeq: %d %s\r\nContact: <sip:101@%s>\r\n%sContent-Length: %d\r\n\r\n%s",
			method, uri, peer, branch, bind, uri, tag, method == "REGISTER", seq, method, peer, extra, len(body), body)
		if method == "REGISTER" {
			wire = strings.Replace(wire, "To: <"+target+">", "To: <sip:101@"+bind.String()+">", 1)
		}
		if _, err := phone.WriteToUDPAddrPort([]byte(wire), bind); err != nil {
			t.Fatal(err)
		}
	}
	var buf [8192]byte
	read := func(method string, code int) *sip.Response {
		t.Helper()
		phone.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			n, from, err := phone.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			if from != bind {
				t.Fatal("SIP response did not come from the listener socket")
			}
			msg, err := sip.ParseMessage(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			res := msg.(*sip.Response)
			if res.StatusCode < 200 || res.CSeq().MethodName != sip.RequestMethod(method) {
				continue
			}
			if res.StatusCode != code {
				t.Fatalf("%s returned %d", method, res.StatusCode)
			}
			return res
		}
	}
	// Retry the first datagram while the listener binds.
	for i := 0; ; i++ {
		select {
		case err := <-done:
			t.Fatal(err)
		default:
		}
		send("REGISTER", 1, "", "")
		phone.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, _, err := phone.ReadFromUDP(buf[:])
		if err != nil && i < 15 {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		msg, err := sip.ParseMessage(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		ch, err := digest.ParseChallenge(msg.(*sip.Response).GetHeader("WWW-Authenticate").Value())
		if err != nil {
			t.Fatal(err)
		}
		auth, err := digest.Digest(ch, digest.Options{Method: "REGISTER", URI: target, Username: "101", Password: password, Count: 1})
		if err != nil {
			t.Fatal(err)
		}
		send("REGISTER", 2, "Authorization: "+auth.String()+"\r\n", "")
		break
	}
	read("REGISTER", 200)
	sdp := func(port int) string {
		return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP %d\r\n", port, codec.PayloadType)
	}
	body := sdp(rtp.LocalAddr().(*net.UDPAddr).Port)
	if legacy {
		// Advertise an unselected codec first. No packet time was specified.
		prefix, _, _ := strings.Cut(body, "RTP/AVP ")
		body = prefix + "RTP/AVP 4 8 0 101\r\n" +
			"a=rtpmap:4 G723/8000/1\r\na=rtpmap:8 PCMA/8000/1\r\na=rtpmap:0 PCMU/8000/1\r\n" +
			"a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"
	}
	send("INVITE", 3, "", body)
	answer := read("INVITE", 200)
	localTag, ok := answer.To().Params.Get("tag")
	if !ok {
		t.Fatal("no dialog tag")
	}
	tag = ";tag=" + localTag
	_, audio, ok := strings.Cut(string(answer.Body()), "m=audio ")
	if !ok {
		t.Fatal("no audio")
	}
	fields := strings.Fields(strings.Split(audio, "\r\n")[0])
	if len(fields) != 3 || fields[1] != "RTP/AVP" || fields[2] != strconv.Itoa(int(codec.PayloadType)) ||
		strings.Contains(audio, "telephone-event") || strings.Contains(audio, "G723") {
		t.Fatal("echo did not answer with only the configured G.711 codec")
	}
	port, err := strconv.Atoi(fields[0])
	if err != nil {
		t.Fatal(err)
	}
	other := socket()
	for other.LocalAddr().(*net.UDPAddr).Port%2 != 0 {
		other = socket()
	}
	redirect := sdp(other.LocalAddr().(*net.UDPAddr).Port)
	send("ACK", 3, "", redirect)
	send("ACK", 3, "", "")
	echo := func(seq byte) {
		t.Helper()
		packet := append([]byte{128, codec.PayloadType, 0, seq, 0, 0, seq, 0, 1, 2, 3, 4}, bytes.Repeat([]byte{seq}, 160)...)
		if _, err := rtp.WriteToUDP(packet, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err != nil {
			t.Fatal(err)
		}
		rtp.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := rtp.ReadFromUDP(buf[:])
		if err != nil || n != 172 || buf[1]&127 != codec.PayloadType || !bytes.Equal(buf[12:n], packet[12:]) {
			t.Fatalf("echo failed: %d bytes, %v", n, err)
		}
	}
	echo(1)
	send("INVITE", 4, "", redirect)
	send("INVITE", 5, "", redirect+"a=rtcp:35000\r\n")
	send("INVITE", 6, "", redirect+"m=audio 35002 RTP/AVP 8\r\n")
	send("INVITE", 7, "Route: <sip:other.invalid>\r\n", redirect)
	send("BYE", 8, "Record-Route: <sip:other.invalid>\r\n", "")
	send("BYE", 5, "", redirect)
	other.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := other.ReadFromUDP(buf[:]); err == nil {
		t.Fatal("redirect received media")
	}
	echo(2)
	if gatewayHangsUp {
		phone.SetReadDeadline(time.Now().Add(4 * time.Second))
		for {
			n, from, err := phone.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			msg, err := sip.ParseMessage(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			bye, ok := msg.(*sip.Request)
			if !ok || bye.Method != sip.BYE {
				continue
			}
			if from != bind || bye.Recipient.Host != peer.Addr().String() || bye.Recipient.Port != int(peer.Port()) {
				t.Fatal("gateway did not send BYE from the fixed listener to the ATA")
			}
			res := sip.NewResponseFromRequest(bye, sip.StatusOK, "OK", nil)
			if _, err := phone.WriteToUDPAddrPort([]byte(res.String()), bind); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	send("BYE", 9, "", "")
	read("BYE", 200)
}
