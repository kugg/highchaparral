package phone

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"example.com/ata/voip-gateway/internal/direct"
	"example.com/ata/voip-gateway/internal/safesip"
	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
	"github.com/zaf/g711"
	"golang.org/x/time/rate"
)

const (
	pcma      = 8
	pcmu      = 0
	samples   = 160
	frameTime = 20 * time.Millisecond
	sdes      = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"
)

type mediaSpec struct {
	peer netip.AddrPort
	key  [30]byte // SDES master key and salt, scoped to one direction of one leg
}

func rtpmap(codec uint8) string {
	if codec == pcmu {
		return "a=rtpmap:0 PCMU/8000"
	}
	return "a=rtpmap:8 PCMA/8000"
}

// checkSDP validates an initial INVITE offer. Only a handset can propose a
// choice of formats; the provider must use the single secure profile.
func checkSDP(body []byte, codec uint8, secure bool, allowed []netip.Addr) (mediaSpec, bool) {
	if secure {
		return checkSingleSDP(body, codec, true, allowed)
	}
	if len(allowed) != 1 {
		return mediaSpec{}, false
	}
	peer, ok := direct.HandsetOffer(body, allowed[0], codec)
	return mediaSpec{peer: peer}, ok
}

// VGW always offers one codec, so an answer must never add alternatives.
func checkSingleSDP(body []byte, codec uint8, secure bool, allowed []netip.Addr) (mediaSpec, bool) {
	var result mediaSpec
	if len(body) > 2<<10 {
		return result, false
	}
	raw, ok := strings.CutSuffix(string(body), "\r\n")
	if !ok {
		return result, false
	}
	lines := strings.Split(raw, "\r\n")
	if len(lines) < 6 || len(lines) > 12 || lines[0] != "v=0" ||
		!safesip.ValidOrigin(lines[1], lines[2]) || lines[4] != "t=0 0" {
		return result, false
	}
	for _, line := range lines {
		if len(line) < 2 || len(line) > 160 {
			return result, false
		}
		for i := 0; i < len(line); i++ {
			if line[i] < ' ' || line[i] > '~' {
				return result, false
			}
		}
	}
	address, ok := strings.CutPrefix(lines[3], "c=IN IP4 ")
	ip, err := netip.ParseAddr(address)
	if !ok || err != nil || !ip.Is4() || !slices.Contains(allowed, ip) {
		return result, false
	}
	m := strings.Split(lines[5], " ")
	profile := "RTP/AVP"
	if secure {
		profile = "RTP/SAVP"
	}
	if len(m) != 4 || m[0] != "m=audio" || m[2] != profile || m[3] != strconv.Itoa(int(codec)) {
		return result, false
	}
	port, err := strconv.ParseUint(m[1], 10, 16)
	if err != nil || port < 1<<10 || port%2 != 0 || strconv.FormatUint(port, 10) != m[1] {
		return result, false
	}
	var seen [6]bool
	for _, line := range lines[6:] {
		var attr int
		switch line {
		case rtpmap(codec):
			attr = 0
		case "a=sendrecv":
			attr = 1
		case "a=ptime:20":
			attr = 2
		case "a=maxptime:20":
			attr = 3
		case "b=RS:0":
			attr = 4
		case "b=RR:0":
			attr = 5
		default:
			value, ok := strings.CutPrefix(line, sdes)
			if !secure || !ok || result.key != [30]byte{} || len(value) != base64.StdEncoding.EncodedLen(len(result.key)) {
				return mediaSpec{}, false
			}
			if n, err := base64.StdEncoding.Strict().Decode(result.key[:], []byte(value)); err != nil || n != len(result.key) || result.key == [30]byte{} {
				return mediaSpec{}, false
			}
			continue
		}
		if seen[attr] {
			return mediaSpec{}, false
		}
		seen[attr] = true
	}
	if secure && result.key == [30]byte{} {
		return result, false
	}
	result.peer = netip.AddrPortFrom(ip, uint16(port))
	return result, true
}

type mediaLeg struct {
	rtp, rtcp *net.UDPConn
	local     netip.AddrPort
	remote    mediaSpec
	codec     uint8
	secure    bool
	key       [30]byte
	seal      *srtp.Context // used by the writer only
}

func listenMedia(ip netip.Addr, codec uint8, secure bool) (*mediaLeg, error) {
	for range 32 {
		rtpConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
		if err != nil {
			return nil, errMedia
		}
		local := rtpConn.LocalAddr().(*net.UDPAddr).AddrPort()
		if local.Port()%2 != 0 {
			_ = rtpConn.Close()
			continue
		}
		// Reserve the adjacent port. This profile disables RTCP: its bytes
		// are neither read, interpreted nor sent to the other leg.
		rtcpConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, local.Port()+1)))
		if err != nil {
			_ = rtpConn.Close()
			continue
		}
		m := &mediaLeg{rtp: rtpConn, rtcp: rtcpConn, local: local, codec: codec, secure: secure}
		if secure {
			rand.Read(m.key[:])
			m.seal, err = srtpContext(m.key)
			if err != nil {
				m.close()
				return nil, errMedia
			}
		}
		return m, nil
	}
	return nil, errMedia
}

func srtpContext(key [30]byte) (*srtp.Context, error) {
	return srtp.CreateContext(key[:16], key[16:], srtp.ProtectionProfileAes128CmHmacSha1_80, srtp.SRTPReplayProtection(64))
}

func (m *mediaLeg) close() {
	_ = m.rtp.Close()
	_ = m.rtcp.Close()
	clear(m.key[:])
	clear(m.remote.key[:])
}

func (m *mediaLeg) sdp() []byte {
	profile, crypto := "RTP/AVP", ""
	if m.secure {
		profile = "RTP/SAVP"
		crypto = sdes + base64.StdEncoding.EncodeToString(m.key[:]) + "\r\n"
	}
	return fmt.Appendf(nil, "v=0\r\no=- 1 1 IN IP4 %s\r\ns=VGW\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d %s %d\r\nb=RS:0\r\nb=RR:0\r\n%s\r\na=sendrecv\r\na=ptime:20\r\n%s",
		m.local.Addr(), m.local.Addr(), m.local.Port(), profile, m.codec, rtpmap(m.codec), crypto)
}

func (m *mediaLeg) admit(remote mediaSpec) bool {
	if !remote.peer.IsValid() || (m.secure && (remote.key == m.key || remote.key == [30]byte{})) {
		return false
	}
	m.remote = remote
	return true
}

type pcmFrame struct {
	callID string
	pcm    [samples]int16
}

func (m *mediaLeg) receive(ctx context.Context, callID string, out chan<- pcmFrame) {
	const plainSize = 12 + samples
	const tagSize = 10
	wireSize := plainSize
	if m.secure {
		wireSize += tagSize
	}
	// An extra byte lets us detect truncation of oversized UDP datagrams.
	var b [plainSize + tagSize + 1]byte
	var decrypted [plainSize]byte
	var open *srtp.Context
	var started bool
	var lastSeq uint16
	var clock, ssrc uint32
	budget := rate.NewLimiter(100, 8)
	for ctx.Err() == nil {
		n, source, err := m.rtp.ReadFromUDPAddrPort(b[:])
		if err != nil {
			return
		}
		if source != m.remote.peer || n != wireSize || !budget.Allow() || b[0] != 0x80 || b[1]&0x7f != m.codec {
			continue
		}
		seq := binary.BigEndian.Uint16(b[2:4])
		ts, sender := binary.BigEndian.Uint32(b[4:8]), binary.BigEndian.Uint32(b[8:12])
		if started {
			gap, elapsed := seq-lastSeq, ts-clock
			if sender != ssrc || gap == 0 || gap >= 1<<15 || elapsed >= 1<<31 || elapsed%samples != 0 || elapsed/samples < uint32(gap) {
				continue
			}
		}
		cleartext := b[:plainSize]
		if m.secure {
			candidate := open
			if candidate == nil {
				// Do not retain SRTP state for an unauthenticated SSRC.
				candidate, err = srtpContext(m.remote.key)
				if err != nil {
					return
				}
			}
			cleartext, err = candidate.DecryptRTP(decrypted[:0], b[:n], nil)
			if err != nil || len(cleartext) != plainSize {
				continue
			}
			open = candidate
		}
		started, lastSeq, clock, ssrc = true, seq, ts, sender
		frame := pcmFrame{callID: callID}
		for i, v := range cleartext[12:] {
			if m.codec == pcmu {
				frame.pcm[i] = g711.DecodeUlawFrame(v)
			} else {
				frame.pcm[i] = g711.DecodeAlawFrame(v)
			}
		}
		select {
		case out <- frame:
		default: // bounded queue: never backlog voice across a stalled leg
		}
	}
}

func (m *mediaLeg) send(ctx context.Context, callID string, in <-chan pcmFrame) {
	var seed [10]byte
	rand.Read(seed[:])
	hdr := rtp.Header{Version: 2, PayloadType: m.codec, SSRC: binary.BigEndian.Uint32(seed[:4]), SequenceNumber: binary.BigEndian.Uint16(seed[4:6]), Timestamp: binary.BigEndian.Uint32(seed[6:])}
	ticker := time.NewTicker(frameTime)
	defer ticker.Stop()
	var payload [samples]byte
	var packet [12 + samples]byte
	var encrypted [12 + samples + 10]byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			hdr.Timestamp += samples
		}
		select {
		case frame := <-in:
			if frame.callID != callID || ctx.Err() != nil {
				continue
			}
			for i, v := range frame.pcm {
				if m.codec == pcmu {
					payload[i] = g711.EncodeUlawFrame(v)
				} else {
					payload[i] = g711.EncodeAlawFrame(v)
				}
			}
			p := rtp.Packet{Header: hdr, Payload: payload[:]}
			n, err := p.MarshalTo(packet[:])
			if err != nil {
				return
			}
			wire := packet[:n]
			if m.secure {
				wire, err = m.seal.EncryptRTP(encrypted[:0], wire, nil)
				if err != nil {
					return
				}
			}
			_ = m.rtp.SetWriteDeadline(time.Now().Add(frameTime))
			if _, err := m.rtp.WriteToUDPAddrPort(wire, m.remote.peer); err != nil {
				return
			}
			hdr.SequenceNumber++
		default:
		}
	}
}

func bridge(ctx context.Context, callID string, a, b *mediaLeg) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ab, ba := make(chan pcmFrame, 3), make(chan pcmFrame, 3)
	var workers sync.WaitGroup
	for _, run := range []func(){func() { a.receive(ctx, callID, ab) }, func() { b.send(ctx, callID, ab) },
		func() { b.receive(ctx, callID, ba) }, func() { a.send(ctx, callID, ba) }} {
		workers.Go(func() { defer cancel(); run() })
	}
	<-ctx.Done()
	_ = a.rtp.SetReadDeadline(time.Now())
	_ = b.rtp.SetReadDeadline(time.Now())
	workers.Wait()
}
