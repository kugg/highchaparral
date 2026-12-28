package direct

import (
	"errors"
	"net"
	"net/netip"

	"github.com/emiago/diago/media"
)

// peerUDP is the socket boundary shared by SIP, RTP and RTCP. Datagrams from
// other endpoints never reach the protocol libraries. For egress we check the
// requested destination but write using our stored tuple, not caller data.
type peerUDP struct {
	*net.UDPConn
	peer netip.AddrPort
}

var errPeerEndpoint = errors.New("datagram destination is not the fixed peer")

// ListenPeerUDP opens a PacketConn confined to one remote endpoint, for the
// direct voice LAN. Only the PacketConn interface is exposed to its consumer.
func ListenPeerUDP(bind, peer netip.AddrPort) (net.PacketConn, error) {
	return listenPeerUDP(bind, peer)
}

func listenPeerUDP(bind, peer netip.AddrPort) (*peerUDP, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return nil, err
	}
	return &peerUDP{UDPConn: conn, peer: peer}, nil
}

func (c *peerUDP) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, src, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return 0, nil, err
		}
		if src.Port() == c.peer.Port() && src.Addr().Unmap() == c.peer.Addr() {
			return n, net.UDPAddrFromAddrPort(c.peer), nil
		}
	}
}

func (c *peerUDP) WriteTo(buf []byte, addr net.Addr) (int, error) {
	dst, ok := addr.(*net.UDPAddr)
	if !ok || dst == nil || dst.Port != int(c.peer.Port()) || dst.AddrPort().Addr().Unmap() != c.peer.Addr() {
		return 0, errPeerEndpoint
	}
	return c.WriteToUDPAddrPort(buf, c.peer)
}

func listenEchoMedia(bind netip.Addr, peer netip.AddrPort, codec media.Codec) (*media.MediaSession, error) {
	rtcpPeer := netip.AddrPortFrom(peer.Addr(), peer.Port()+1) // parseOffer requires an even RTP port
	for range 16 {
		rtp, err := listenPeerUDP(netip.AddrPortFrom(bind, 0), peer)
		if err != nil {
			return nil, err
		}
		local := rtp.LocalAddr().(*net.UDPAddr)
		if local.Port%2 != 0 {
			_ = rtp.Close()
			continue
		}
		rtcp, err := listenPeerUDP(netip.AddrPortFrom(bind, uint16(local.Port)+1), rtcpPeer)
		if err != nil {
			_ = rtp.Close()
			continue // a neighboring port can be taken between the two binds
		}
		session := &media.MediaSession{Codecs: []media.Codec{codec}}
		session.InitWithListeners(rtp, rtcp, net.UDPAddrFromAddrPort(peer))
		// Pinned Diago initializes Laddr from the RTCP socket. The answer
		// advertises the RTP socket; RTCP is the adjacent port.
		session.Laddr = *local
		return session, nil
	}
	return nil, errors.New("no adjacent echo media ports available")
}
