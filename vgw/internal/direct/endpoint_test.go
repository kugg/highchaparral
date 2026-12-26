package direct

import (
	"net/netip"
	"strings"
	"testing"
)

// TestSyntheticDirectOffer checks VGW policy with generated inputs, independent of ATA model.
func TestSyntheticDirectOffer(t *testing.T) {
	t.Parallel()
	const base = "v=0\r\no=- 1 1 IN IP4 192.168.1.2\r\ns=-\r\nc=IN IP4 192.168.1.2\r\nt=0 0\r\nm=audio 16000 RTP/AVP 8\r\n"
	peer := netip.MustParseAddrPort("192.168.1.2:5060")
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"pcma", base, true},
		{"mapping", base + "a=rtpmap:8 PCMA/8000\r\na=ptime:20\r\n", true},
		{"redirect", strings.ReplaceAll(base, "192.168.1.2", "192.168.1.3"), false},
		{"second address", base + "c=IN IP4 192.168.1.3\r\n", false},
		{"second stream", base + "m=audio 16002 RTP/AVP 8\r\n", false},
		{"wrong codec", strings.Replace(base, "AVP 8", "AVP 0", 1), false},
		{"signaling port", strings.Replace(base, "16000", "5060", 1), false},
		{"hold", strings.Replace(base, "16000", "0", 1), false},
		{"rtcp redirect", base + "a=rtcp:16001 IN IP4 192.168.1.3\r\n", false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dst, ok := offer([]byte(tc.body), peer)
			if ok != tc.want || (ok && dst.String() != "192.168.1.2:16000") {
				t.Fatalf("destination %v accepted %v", dst, ok)
			}
		})
	}
}
