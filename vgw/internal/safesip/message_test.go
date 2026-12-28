package safesip

import (
	"strings"
	"testing"
)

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
