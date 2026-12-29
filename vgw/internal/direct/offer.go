package direct

import (
	"net/netip"
	"strconv"
	"strings"

	"example.com/ata/voip-gateway/internal/safesip"
)

// HandsetOffer admits one initial RTP/AVP audio offer from the configured
// station. Only its RTP port is negotiable. Neither the offered preference order
// nor any unselected formats reach the answer, RTP session or provider leg.
func HandsetOffer(body []byte, station netip.Addr, codec uint8) (netip.AddrPort, bool) {
	if len(body) > 2<<10 || !station.Is4() || (codec != 0 && codec != 8) {
		return netip.AddrPort{}, false
	}
	sdp, ok := strings.CutSuffix(string(body), "\r\n")
	if !ok {
		return netip.AddrPort{}, false
	}
	lines := strings.SplitN(sdp, "\r\n", 17)
	if len(lines) < 6 || len(lines) > 16 || lines[0] != "v=0" ||
		!safesip.ValidOrigin(lines[1], lines[2]) || lines[3] != "c=IN IP4 "+station.String() || lines[4] != "t=0 0" {
		return netip.AddrPort{}, false
	}
	for _, line := range lines {
		if len(line) < 2 || len(line) > 160 {
			return netip.AddrPort{}, false
		}
		for i := range len(line) {
			if line[i] < ' ' || line[i] > '~' {
				return netip.AddrPort{}, false
			}
		}
	}
	m := strings.Split(lines[5], " ")
	if len(m) < 4 || len(m) > 7 || m[0] != "m=audio" || m[2] != "RTP/AVP" {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(m[1], 10, 16)
	if err != nil || port < 1<<10 || port%2 != 0 || strconv.FormatUint(port, 10) != m[1] {
		return netip.AddrPort{}, false
	}
	if !handsetFormats(m[3:], lines[6:], strconv.Itoa(int(codec))) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(station, uint16(port)), true
}

// Static RTP payloads have implicit mappings. If a mapping is supplied it
// must agree, even for an alternative we will discard. At most one dynamic
// payload may describe telephone events; VGW never negotiates it.
func handsetFormats(payloads, attrs []string, selected string) bool {
	offered := make(map[string]string, len(payloads))
	var event string
	for _, pt := range payloads {
		if _, duplicate := offered[pt]; duplicate {
			return false
		}
		switch pt {
		case "0":
			offered[pt] = "PCMU/8000"
		case "8":
			offered[pt] = "PCMA/8000"
		case "4":
			offered[pt] = "G723/8000"
		default:
			n, err := strconv.ParseUint(pt, 10, 7)
			if err != nil || n < 96 || strconv.FormatUint(n, 10) != pt || event != "" {
				return false
			}
			event = pt
			offered[pt] = "telephone-event/8000"
		}
	}
	if _, ok := offered[selected]; !ok {
		return false
	}

	seen := make(map[string]bool, len(attrs))
	for _, line := range attrs {
		key, value, _ := strings.Cut(line, " ")
		if seen[key] {
			return false
		}
		seen[key] = true
		switch line {
		case "a=sendrecv", "a=ptime:20", "a=maxptime:20", "b=RS:0", "b=RR:0":
			continue
		}
		value = strings.Trim(value, " ")
		if event != "" && key == "a=fmtp:"+event && (value == "0-15" || value == "0-16") {
			continue
		}
		pt, mapping := strings.CutPrefix(key, "a=rtpmap:")
		want, declared := offered[pt]
		// RFC 4566: a single audio channel may be implicit or explicit.
		if !mapping || !declared || !strings.EqualFold(strings.TrimSuffix(value, "/1"), want) {
			return false
		}
	}
	return event == "" || seen["a=rtpmap:"+event]
}
