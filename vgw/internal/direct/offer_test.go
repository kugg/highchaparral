package direct

import (
	"net/netip"
	"strings"
	"testing"
)

func TestHandsetOffer(t *testing.T) {
	const base = "v=0\r\no=- 1 1 IN IP4 192.168.10.11\r\ns=-\r\nc=IN IP4 192.168.10.11\r\nt=0 0\r\nm=audio 20000 RTP/AVP "
	const events = "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"
	const legacy = base + "8 0 4 101\r\na=rtpmap:8 PCMA/8000/1\r\na=rtpmap:0 PCMU/8000/1\r\na=rtpmap:4 G723/8000/1\r\n" + events
	station := netip.MustParseAddr("192.168.10.11")
	replace := func(old, new string) string { return strings.Replace(legacy, old, new, 1) }
	for _, tc := range []struct {
		name string
		sdp  string
		pt   uint8
		want bool
	}{
		{"explicit mono", legacy, 0, true},
		{"configured alaw", legacy, 8, true},
		{"implicit mono", strings.ReplaceAll(legacy, "/8000/1", "/8000"), 0, true},
		{"padded encoding", replace("PCMU/8000/1", "  pcmu/8000/1 "), 0, true},
		{"static plus event", base + "0 101\r\n" + events, 0, true},
		{"event first", replace("8 0 4 101", "101 4 0 8"), 0, true},
		{"unknown configured codec", legacy, 4, false},
		{"missing configured codec", base + "8 101\r\n" + events, 0, false},
		{"duplicate map", legacy + "a=rtpmap:0 PCMU/8000\r\n", 0, false},
		{"undeclared map", base + "0\r\na=rtpmap:4 G723/8000\r\n", 0, false},
		{"remapped alternative", replace("PCMA/8000", "PCMU/8000"), 0, false},
		{"wrong rate", replace("PCMU/8000", "PCMU/16000"), 0, false},
		{"stereo", replace("PCMU/8000/1", "PCMU/8000/2"), 0, false},
		{"extra channels field", replace("G723/8000/1", "G723/8000/1/1"), 0, false},
		{"event not mapped", base + "0 101\r\n", 0, false},
		{"event remapped", replace("telephone-event", "PCMU"), 0, false},
		{"event wrong range", replace("0-15", "0-127"), 0, false},
		{"event wrong target", replace("fmtp:101", "fmtp:8"), 0, false},
		{"duplicate fmtp", legacy + "a=fmtp:101 0-16\r\n", 0, false},
		{"two dynamic payloads", base + "0 101 102\r\n" + events + "a=rtpmap:102 telephone-event/8000\r\n", 0, false},
		{"unknown static", base + "0 9\r\n", 0, false},
		{"out of range", strings.ReplaceAll(legacy, "101", "128"), 0, false},
		{"noncanonical payload", strings.ReplaceAll(legacy, "101", "0101"), 0, false},
		{"bad framing", replace("PCMU/8000", "PCMU/8000\n"), 0, false},
		{"extra stream", legacy + "m=audio 20002 RTP/AVP 0\r\n", 0, false},
		{"rebind", replace("c=IN IP4 192.168.10.11", "c=IN IP4 192.168.10.12"), 0, false},
		{"RTCP redirect", legacy + "a=rtcp:20003\r\n", 0, false},
		{"odd port", replace("20000", "20001"), 0, false},
		{"hold", legacy + "a=inactive\r\n", 0, false},
		{"wrong duration", legacy + "a=ptime:30\r\n", 0, false},
		{"duplicate duration", legacy + "a=ptime:20\r\na=ptime:20\r\n", 0, false},
		{"non-AVP", replace("RTP/AVP", "RTP/SAVP"), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := HandsetOffer([]byte(tc.sdp), station, tc.pt)
			if ok != tc.want || ok && got != netip.AddrPortFrom(station, 20000) || !ok && got.IsValid() {
				t.Fatalf("got endpoint %v, admitted %t; want admitted %t", got, ok, tc.want)
			}
		})
	}
}
