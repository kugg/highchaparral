package safesip

import (
	"net"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
)

func TestTLSFramesBeforeDispatch(t *testing.T) {
	const valid = "SIP/2.0 200 OK\r\nVia: SIP/2.0/TLS 127.0.0.1:5061;branch=z9hG4bK-1\r\nFrom: <sip:local@localhost>;tag=one\r\nTo: <sip:line@localhost>;tag=two\r\nCall-ID: synthetic\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n"
	p := sip.TransportReadProps{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 34567}, RemoteAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5061}}
	for i := 1; i < len(valid); i++ {
		guard := StreamGuard()
		if first, err := guard(p, []byte(valid[:i])); err != nil || len(first) != 0 {
			t.Fatal("partial frame dispatched")
		}
		if frames, err := guard(p, []byte(valid[i:]+valid)); err != nil || string(frames) != valid+valid {
			t.Fatal("valid coalesced frames lost")
		}
	}
	for _, bad := range []string{strings.Replace(valid, "Call-ID:", "Other:", 1), strings.Replace(valid, "1 REGISTER", "invalid", 1), strings.Replace(valid, "Content-Length: 0", "Content-Length: 0\r\nl: 0", 1), strings.Repeat("a", 8<<10)} {
		if frames, err := StreamGuard()(p, []byte(bad)); err == nil || len(frames) != 0 {
			t.Fatal("invalid frame escaped to transaction layer")
		}
	}
}

func TestBoundedEnvelope(t *testing.T) {
	const headers = "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-1\r\nFrom: <sip:local@localhost>;tag=one\r\nTo: <sip:line@localhost>\r\nCall-ID: synthetic\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	for _, start := range []string{"INVITE sip:line@localhost SIP/2.0\r\n", "SIP/2.0 200 OK\r\n"} {
		valid := start + headers
		for _, bad := range []string{strings.Replace(valid, "From:", "Other:", 1), strings.Replace(valid, "Call-ID:", "Other:", 1),
			strings.Replace(valid, "1 INVITE", "invalid", 1), strings.Replace(valid, "synthetic", strings.Repeat("a", 1025), 1),
			strings.Replace(valid, "synthetic", "\xff", 1), valid + "trailing"} {
			if Datagram([]byte(bad)) != nil {
				t.Fatal("malformed message passed the dispatch boundary")
			}
		}
		if Datagram([]byte(valid)) == nil {
			t.Fatal("valid traffic rejected after malformed message")
		}
	}
}
