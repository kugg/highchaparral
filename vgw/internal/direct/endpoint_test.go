package direct

import (
	"net/netip"
	"strings"
	"testing"
)

// TestSyntheticDirectOffer checks VGW policy with generated inputs, independent of ATA model.
func TestSyntheticDirectOffer(t *testing.T) {
	t.Parallel()
	codec, err := localCodec("pcma")
	if err != nil {
		t.Fatal(err)
	}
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
			dst, ok := offer([]byte(tc.body), peer, codec)
			if ok != tc.want || (ok && dst.String() != "192.168.1.2:16000") {
				t.Fatalf("destination %v accepted %v", dst, ok)
			}
		})
	}
}

func TestLocalCodecPolicy(t *testing.T) {
	t.Parallel()
	if _, err := localCodec("unknown"); err == nil {
		t.Fatal("unknown codec accepted")
	}
	const base = "v=0\r\no=- 1 1 IN IP4 192.168.1.2\r\ns=-\r\nc=IN IP4 192.168.1.2\r\nt=0 0\r\nm=audio 16000 RTP/AVP "
	peer := netip.MustParseAddrPort("192.168.1.2:5060")
	for _, tc := range []struct {
		name, codec, sdp string
		want             bool
	}{
		{"static", "pcmu", "0", true},
		{"explicit", "pcmu", "0\r\na=rtpmap:0 PCMU/8000", true},
		{"lowercase", "pcma", "8\r\na=rtpmap:8 pcma/8000", true},
		{"wrong law", "pcmu", "8", false},
		{"remapped", "pcmu", "0\r\na=rtpmap:0 PCMA/8000", false},
		{"configured law second", "pcmu", "8 0", true},
		{"static alternatives", "pcmu", "0 8", true},
		{"repeated payload", "pcmu", "0 8 0", false},
		{"redirect", "pcmu", "0\r\nc=IN IP4 192.168.1.3", false},
		{"wrong duration", "pcmu", "0\r\na=ptime:40", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			codec, err := localCodec(tc.codec)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := offer([]byte(base+tc.sdp+"\r\n"), peer, codec); ok != tc.want {
				t.Fatalf("offer accepted = %v", ok)
			}
		})
	}
}
