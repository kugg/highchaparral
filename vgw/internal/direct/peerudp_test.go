package direct

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/emiago/diago/media"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func openTestUDP(t *testing.T, port uint16) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func peerAddr(c *net.UDPConn) netip.AddrPort {
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func sendDatagram(t *testing.T, c *net.UDPConn, dst netip.AddrPort, body string) {
	t.Helper()
	if _, err := c.WriteToUDPAddrPort([]byte(body), dst); err != nil {
		t.Fatal(err)
	}
}

func TestPeerUDPConfinesReadsAndWrites(t *testing.T) {
	peer, other := openTestUDP(t, 0), openTestUDP(t, 0)
	socket, err := listenPeerUDP(netip.AddrPortFrom(loopback, 0), peerAddr(peer))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	dst := peerAddr(socket.UDPConn)
	sendDatagram(t, other, dst, "other")
	sendDatagram(t, peer, dst, "peer")
	var buf [32]byte
	_ = socket.SetReadDeadline(time.Now().Add(time.Second))
	n, addr, err := socket.ReadFrom(buf[:])
	if err != nil || addr.String() != peerAddr(peer).String() || string(buf[:n]) != "peer" {
		t.Fatalf("expected the authorized datagram, got %d bytes: %v", n, err)
	}
	if _, err := socket.WriteTo([]byte("refused"), other.LocalAddr()); !errors.Is(err, errPeerEndpoint) {
		t.Fatal("an out-of-policy destination did not fail closed")
	}
	if _, err := socket.WriteTo([]byte("allowed"), peer.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	n, from, err := peer.ReadFromUDPAddrPort(buf[:])
	if err != nil || from != dst || string(buf[:n]) != "allowed" {
		t.Fatal("the allowed write did not arrive from its original socket")
	}
	_ = other.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := other.ReadFromUDPAddrPort(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the refused write was not confined")
	}
}

func TestEchoMediaUsesSeparateFixedRTPAndRTCPSockets(t *testing.T) {
	var rtp, rtcp *net.UDPConn
	for range 32 {
		rtp = openTestUDP(t, 0)
		port := peerAddr(rtp).Port()
		if port%2 == 0 {
			var err error
			rtcp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, port+1)))
			if err == nil {
				break
			}
		}
		_ = rtp.Close()
	}
	if rtcp == nil {
		t.Fatal("could not reserve an adjacent loopback port pair")
	}
	defer rtcp.Close()
	session, err := listenEchoMedia(loopback, peerAddr(rtp), media.CodecAudioAlaw)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	localRTP := session.Laddr.AddrPort()
	localRTCP := netip.AddrPortFrom(loopback, localRTP.Port()+1)
	_ = session.StopRTP(1, time.Second)
	for _, lane := range []struct {
		name            string
		peer, wrongPeer *net.UDPConn
		local           netip.AddrPort
		read            func([]byte) (int, error)
		write           func([]byte) (int, error)
	}{
		{"RTP", rtp, rtcp, localRTP, session.ReadRTPRaw, session.WriteRTPRaw},
		{"RTCP", rtcp, rtp, localRTCP, func(b []byte) (int, error) {
			return session.ReadRTCPRawDeadline(b, time.Now().Add(time.Second))
		}, session.WriteRTCPRaw},
	} {
		t.Run(lane.name, func(t *testing.T) {
			sendDatagram(t, lane.wrongPeer, lane.local, "other lane")
			sendDatagram(t, lane.peer, lane.local, "right lane")
			var buf [32]byte
			n, err := lane.read(buf[:])
			if err != nil || string(buf[:n]) != "right lane" {
				t.Fatalf("lane did not filter the source before handing off: %v", err)
			}
			if _, err := lane.write([]byte("reply")); err != nil {
				t.Fatal(err)
			}
			_ = lane.peer.SetReadDeadline(time.Now().Add(time.Second))
			n, from, err := lane.peer.ReadFromUDPAddrPort(buf[:])
			if err != nil || from != lane.local || string(buf[:n]) != "reply" {
				t.Fatal("reply did not use the authorized peer and the advertised local port")
			}
		})
	}
}
