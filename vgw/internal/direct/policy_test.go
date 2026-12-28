package direct

import (
	"net"
	"net/netip"
	"testing"
)

func TestExplicitVoiceSubnet(t *testing.T) {
	addrs := []net.Addr{&net.IPNet{IP: net.IPv4(192, 168, 4, 1), Mask: net.CIDRMask(24, 32)}}
	local := netip.MustParseAddr("192.168.4.1")
	if !onVoiceLink(addrs, local, netip.MustParseAddr("192.168.4.2")) || onVoiceLink(addrs, local, netip.MustParseAddr("192.168.5.2")) || onVoiceLink(addrs, local, local) {
		t.Fatal("echo peer did not stay on the selected link")
	}
}
