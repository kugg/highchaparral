package provider

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/emiago/sipgo/sip"
)

// sipgo calls this before Diago applies the answer or starts RTCP.
// No early media, alternate control address, or secondary stream.
func (p Profile) checkAnswer(res *sip.Response) error {
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if res.StatusCode < 200 && len(res.Body()) != 0 {
			return refuse()
		}
		return nil
	}
	if len(res.GetHeaders("Content-Type")) != 1 || !strings.EqualFold(res.GetHeader("Content-Type").Value(), "application/sdp") ||
		len(res.Body()) > 4096 {
		return refuse()
	}
	lines := strings.Split(string(res.Body()), "\r\n")
	if len(lines) < 7 || lines[len(lines)-1] != "" || lines[0] != "v=0" ||
		!strings.HasPrefix(lines[1], "o=") || !strings.HasPrefix(lines[2], "s=") ||
		!strings.HasPrefix(lines[3], "c=IN IP4 ") || lines[4] != "t=0 0" {
		return refuse()
	}
	for _, line := range lines {
		if strings.ContainsAny(line, "\r\n\x00") {
			return refuse()
		}
	}
	ip, err := netip.ParseAddr(strings.TrimPrefix(lines[3], "c=IN IP4 "))
	if err != nil || !ip.Is4() || !(ip.IsGlobalUnicast() && !ip.IsPrivate() ||
		p.allowLoopback && ip.IsLoopback()) {
		return refuse()
	}
	m := strings.Split(lines[5], " ")
	if len(m) != 4 || m[0] != "m=audio" || m[2] != "RTP/AVP" || m[3] != "8" {
		return refuse()
	}
	port, err := strconv.ParseUint(m[1], 10, 16)
	if err != nil || port == 0 || port == 65535 {
		return refuse()
	}
	seen := make(map[string]bool)
	for _, line := range lines[6 : len(lines)-1] {
		key := strings.ToLower(line)
		switch key {
		case "a=rtpmap:8 pcma/8000", "a=sendrecv", "a=ptime:20", "a=maxptime:20":
			if seen[key] {
				return refuse()
			}
			seen[key] = true
		default:
			return refuse()
		}
	}
	return nil
}
