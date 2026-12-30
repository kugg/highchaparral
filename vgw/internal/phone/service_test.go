package phone

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/ata/voip-gateway/internal/byok"
	"example.com/ata/voip-gateway/internal/serviceconfig"
	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
	"github.com/zaf/g711"
)

const testUser, testPassword = "1001", "fixture-only-line-passphrase"
const testExtension, testDial = "2001", "2002"

var loopback = netip.MustParseAddr("127.0.0.1")

type phonePeer struct {
	addr  netip.AddrPort
	kind  string
	read  func() ([]byte, error)
	write func([]byte) error
}

func (p phonePeer) send(t *testing.T, msg sip.Message) {
	t.Helper()
	if err := p.write([]byte(msg.String())); err != nil {
		t.Fatalf("%s fixture send: %v", p.kind, err)
	}
}

func (p phonePeer) recv(t *testing.T) sip.Message {
	t.Helper()
	b, err := p.read()
	if err != nil {
		t.Fatalf("%s fixture receive: %v", p.kind, err)
	}
	m, err := sip.ParseMessage(b)
	if err != nil {
		t.Fatalf("%s fixture could not parse response", p.kind)
	}
	return m
}

func (p phonePeer) request(t *testing.T, method sip.RequestMethod) *sip.Request {
	t.Helper()
	m := p.recv(t)
	q, ok := m.(*sip.Request)
	if !ok || q.Method != method {
		t.Fatalf("%s: expected %s request, got %T", p.kind, method, m)
	}
	return q
}

func (p phonePeer) response(t *testing.T, code int, method sip.RequestMethod) *sip.Response {
	t.Helper()
	for range 8 {
		m := p.recv(t)
		r, ok := m.(*sip.Response)
		if !ok || r.CSeq().MethodName != method {
			t.Fatalf("%s: expected reply to %s, got %T", p.kind, method, m)
		}
		if r.IsProvisional() && int(r.StatusCode) != code {
			continue
		}
		if int(r.StatusCode) != code {
			t.Fatalf("%s: expected %d for %s, got %d", p.kind, code, method, r.StatusCode)
		}
		return r
	}
	t.Fatal("too many provisional responses")
	return nil
}

func testReply(req *sip.Request, code int, body []byte, local sip.Uri) *sip.Response {
	r := sip.NewResponseFromRequest(req, code, "Fixture", body)
	if len(body) != 0 {
		r.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		r.AppendHeader(&sip.ContactHeader{Address: local})
	}
	return r
}

func fixtureURI(addr netip.AddrPort, user string) sip.Uri {
	return sip.Uri{Scheme: "sip", Host: addr.Addr().String(), Port: int(addr.Port()), User: user}
}

func (p phonePeer) invite(from string, dst sip.Uri, body []byte) *sip.Request {
	req := sip.NewRequest(sip.INVITE, dst)
	uri := fixtureURI(p.addr, from)
	req.AppendHeader(&sip.ContactHeader{Address: uri})
	h := &sip.FromHeader{Address: uri}
	h.Params.Add("tag", randomID())
	req.AppendHeader(h)
	req.AppendHeader(&sip.ToHeader{Address: dst})
	id := sip.CallIDHeader(randomID())
	req.AppendHeader(&id)
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: req.Method})
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	req.SetBody(body)
	p.withVia(req)
	return req
}

func (p phonePeer) withVia(req *sip.Request) {
	req.RemoveHeader("Via")
	v := &sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: p.kind, Host: p.addr.Addr().String(), Port: int(p.addr.Port())}
	v.Params.Add("branch", sip.GenerateBranch())
	v.Params.Add("rport", "")
	req.PrependHeader(v)
}

func (p phonePeer) followUp(inv *sip.Request, res *sip.Response, method sip.RequestMethod) *sip.Request {
	q := sip.NewRequest(method, inv.Recipient)
	q.AppendHeader(sip.HeaderClone(inv.CallID()))
	q.AppendHeader(sip.HeaderClone(inv.From()))
	q.AppendHeader(sip.HeaderClone(res.To()))
	seq := inv.CSeq().SeqNo
	if method == sip.BYE {
		seq++
	}
	q.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: method})
	q.SetBody(nil)
	p.withVia(q)
	return q
}

func (p phonePeer) retry(t *testing.T, req *sip.Request, res *sip.Response) *sip.Request {
	t.Helper()
	ch, err := digest.ParseChallenge(res.GetHeader("WWW-Authenticate").Value())
	if err != nil {
		t.Fatal("invalid Digest challenge")
	}
	auth, err := digest.Digest(ch, digest.Options{Username: testUser, Password: testPassword,
		Method: req.Method.String(), URI: req.Recipient.String(), Count: 1})
	if err != nil {
		t.Fatal("fixture could not calculate authorized response")
	}
	if req.Method == sip.INVITE {
		ack := p.followUp(req, res, sip.ACK)
		ack.ReplaceHeader(sip.HeaderClone(req.Via())) // ACK to a non-2xx transaction
		p.send(t, ack)
	}
	next := req.Clone()
	next.SetBody(req.Body())
	next.CSeq().SeqNo++
	next.AppendHeader(sip.NewHeader("Authorization", auth.String()))
	p.withVia(next)
	return next
}

func (p phonePeer) registerATA(t *testing.T, gw netip.AddrPort) {
	t.Helper()
	q := p.invite(testUser, fixtureURI(gw, ""), nil)
	q.Method, q.CSeq().MethodName = sip.REGISTER, sip.REGISTER
	q.To().Address.User = testUser
	q.RemoveHeader("Content-Type")
	p.send(t, q)
	res := p.response(t, sip.StatusUnauthorized, sip.REGISTER)
	p.send(t, p.retry(t, q, res))
	p.response(t, sip.StatusOK, sip.REGISTER)
}

type bench struct {
	provider, ata phonePeer
	listener      *net.TCPListener
	serverTrust   *tls.Config
	conn          *tls.Conn
	contact       sip.Uri
	local         netip.AddrPort
	state         string
	stop          context.CancelFunc
	done          <-chan error
}

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func tlsFixture(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"provider.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12},
		&tls.Config{RootCAs: roots, ServerName: "provider.test", MinVersion: tls.VersionTLS12}
}

func fixtureReadTLS(r *bufio.Reader) ([]byte, error) {
	var bytes []byte
	length := 0
	for range 32 {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		bytes = append(bytes, line...)
		if line == "\r\n" {
			body := make([]byte, length)
			_, err := io.ReadFull(r, body)
			return append(bytes, body...), err
		}
		name, value, _ := strings.Cut(line, ":")
		if strings.EqualFold(name, "Content-Length") {
			length, err = strconv.Atoi(strings.TrimSpace(value))
			if err != nil || length < 0 || length > 8192 {
				return nil, errFlow
			}
		}
	}
	return nil, errFlow
}

func newBench(t *testing.T, codec uint8, providerExpiry int) bench {
	return startBench(t, codec, providerExpiry, false, nil)
}

func startBench(t *testing.T, codec uint8, providerExpiry int, restricted bool, debug io.Writer) bench {
	t.Helper()
	serverTrust, clientTrust := tlsFixture(t)
	tcp, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	providerAddr := tcp.Addr().(*net.TCPAddr).AddrPort()
	ata := listenUDP(t)
	t.Cleanup(func() { _ = ata.Close() })
	b := bench{listener: tcp, serverTrust: serverTrust}
	b.ata = phonePeer{addr: ata.LocalAddr().(*net.UDPAddr).AddrPort(), kind: "UDP"}
	reserved := listenUDP(t)
	b.local = reserved.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = reserved.Close()
	b.ata.read = func() ([]byte, error) {
		var buf [2048]byte
		_ = ata.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, from, err := ata.ReadFromUDPAddrPort(buf[:])
		if err == nil && from != b.local {
			return nil, errFlow
		}
		return buf[:n], err
	}
	b.ata.write = func(data []byte) error { _, err := ata.WriteToUDPAddrPort(data, b.local); return err }
	b.state, err = filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(b.state, 0700); err != nil {
		t.Fatal(err)
	}
	ledger, err := byok.OpenDirectJournal(b.state)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	b.stop, b.done = cancel, done
	h, err := newHealth(b.state, restricted, debug)
	if err != nil {
		t.Fatal(err)
	}
	state, local, peer := b.state, b.local, b.ata.addr
	go func() {
		defer close(done)
		done <- runLine(ctx, linePolicy{
			bind: netip.AddrPortFrom(loopback, 0), codec: codec, health: h, office: true, marker: filepath.Join(state, "registration.active"),
			provider: serviceconfig.Config{UpstreamHost: "registrar.test", UpstreamTLSName: "provider.test", UpstreamUsername: "fixture-account", UpstreamPassword: "provider-only-fixture"},
			config: serviceconfig.CallLine{Bind: local, ATA: peer, User: testUser, Password: testPassword, RegistrationOnly: restricted,
				Extension: testExtension, Media: []netip.Addr{loopback}, Dial: []string{testDial}},
		}, clientTrust, func(context.Context) (netip.AddrPort, error) { return providerAddr, nil }, ledger, nil)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
			_ = ledger.Close()
		case <-time.After(5 * time.Second):
			t.Error("call service failed to shut down")
		}
	})
	b.acceptTLS(t)
	b.bind(t, b.query(t), providerExpiry)
	return b
}

func (b *bench) acceptTLS(t *testing.T) {
	t.Helper()
	_ = b.listener.SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := b.listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	tlsConn := tls.Server(conn, b.serverTrust)
	t.Cleanup(func() { _ = tlsConn.Close() })
	b.conn = tlsConn
	r := bufio.NewReader(tlsConn)
	b.provider = phonePeer{addr: b.listener.Addr().(*net.TCPAddr).AddrPort(), kind: "TLS", read: func() ([]byte, error) {
		_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		return fixtureReadTLS(r)
	}, write: func(p []byte) error {
		_ = tlsConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err := tlsConn.Write(p)
		return err
	}}
}

func (b *bench) query(t *testing.T) *sip.Request {
	t.Helper()
	reg := b.provider.request(t, sip.REGISTER)
	if reg.GetHeader("Authorization") != nil || reg.GetHeader("Proxy-Authorization") != nil {
		t.Fatal("new connection reused credentials before its own challenge")
	}
	if reg.Contact() == nil || reg.Contact().Address.User != testExtension || reg.To().Address.User != testExtension || reg.Recipient.User != "" ||
		reg.Recipient.Host != "provider.test" || reg.To().Address.Host != "provider.test" || reg.GetHeader("Expires").Value() != "0" || reg.Contact().Address.UriParams.GetOr("line", "") == "" {
		t.Fatal("registration did not use configured AOR and dedicated Contact")
	}
	b.contact = reg.Contact().Address
	ch := (&digest.Challenge{Realm: "fixture-provider", Nonce: randomID(), Algorithm: "MD5", QOP: []string{"auth"}}).String()
	res := testReply(reg, 401, nil, sip.Uri{})
	res.AppendHeader(sip.NewHeader("WWW-Authenticate", ch))
	b.provider.send(t, res)
	reg = b.provider.request(t, sip.REGISTER)
	if reg.GetHeader("Authorization") == nil || reg.GetHeader("Expires").Value() != "0" {
		t.Fatal("persistent provider flow did not authenticate REGISTER")
	}
	return reg
}

func (b *bench) bind(t *testing.T, query *sip.Request, providerExpiry int) {
	t.Helper()
	b.provider.send(t, testReply(query, 200, nil, sip.Uri{}))
	reg := b.provider.request(t, sip.REGISTER)
	if reg.Contact().Address.String() != b.contact.String() || reg.GetHeader("Authorization") == nil || reg.GetHeader("Expires").Value() == "0" {
		t.Fatal("registration lost the queried Contact or authentication")
	}
	b.provider.send(t, grantReply(reg, providerExpiry))
}

func TestPersistentCallsBothDirections(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		codec        uint8
		fromProvider bool
		legacyOffer  bool
	}{
		{name: "outgoing-same-codec", codec: pcma},
		{name: "incoming-transcode", codec: pcmu, fromProvider: true},
		{name: "outgoing-handset-transcode", codec: pcmu, legacyOffer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			codec, fromProvider := tc.codec, tc.fromProvider
			b := newBench(t, codec, 90)
			b.ata.registerATA(t, b.local)
			internet, err := listenMedia(loopback, pcma, true)
			if err != nil {
				t.Fatal(err)
			}
			defer internet.close()
			handset, err := listenMedia(loopback, codec, false)
			if err != nil {
				t.Fatal(err)
			}
			defer handset.close()
			source, target, in, out := b.ata, b.provider, handset, internet
			dst, caller, destination := fixtureURI(b.local, testDial), testUser, testDial
			if fromProvider {
				source, target, in, out = b.provider, b.ata, internet, handset
				dst, caller, destination = b.contact, "fixture-caller", testUser
			}
			body := in.sdp()
			if tc.legacyOffer {
				body = handsetOffer(in)
			}
			q := source.invite(caller, dst, body)
			source.send(t, q)
			if !fromProvider {
				unauthorized := source.response(t, sip.StatusUnauthorized, sip.INVITE)
				q = source.retry(t, q, unauthorized)
				source.send(t, q)
			}
			other := target.request(t, sip.INVITE)
			if other.CallID().Value() == q.CallID().Value() || other.Recipient.User != destination ||
				other.From().Address.User != testExtension || other.GetHeader("Authorization") != nil {
				t.Fatal("opposite leg did not use independent configured signaling")
			}
			if !fromProvider {
				// Prove the provider-side challenge uses its own credentials
				// and preserves the offer on the already-registered TLS flow.
				previous := other
				ch := &digest.Challenge{Realm: "fixture-provider", Nonce: randomID(), Algorithm: "MD5", QOP: []string{"auth"}}
				res := testReply(other, sip.StatusUnauthorized, nil, sip.Uri{})
				res.AppendHeader(sip.NewHeader("WWW-Authenticate", ch.String()))
				target.send(t, res)
				target.request(t, sip.ACK)
				other = target.request(t, sip.INVITE)
				h := other.GetHeader("Authorization")
				if h == nil || other.CallID().Value() != previous.CallID().Value() ||
					other.CSeq().SeqNo != previous.CSeq().SeqNo+1 || string(other.Body()) != string(previous.Body()) {
					t.Fatal("provider authentication did not preserve the independently generated offer")
				}
				auth, err := digest.ParseCredentials(h.Value())
				if err != nil || auth.Username != "fixture-account" || auth.Nonce != ch.Nonce {
					t.Fatal("provider authentication did not use its own identity and challenge")
				}
			}
			remote, ok := checkSingleSDP(other.Body(), out.codec, out.secure, []netip.Addr{loopback})
			if !ok || !out.admit(remote) || remote.peer == in.local {
				t.Fatal("opposite offer did not anchor media at VGW")
			}
			outRes := testReply(other, 200, out.sdp(), fixtureURI(target.addr, destination))
			target.send(t, outRes)
			ack := target.request(t, sip.ACK)
			if ack.CallID().Value() != other.CallID().Value() || len(ack.Body()) != 0 || tag(ack.To().Params) != tag(outRes.To().Params) {
				t.Fatal("opposite ACK did not identify its own dialog")
			}
			final := source.response(t, 200, sip.INVITE)
			reply, ok := checkSingleSDP(final.Body(), in.codec, in.secure, []netip.Addr{loopback})
			if !ok || !in.admit(reply) || reply.peer == out.local || reply.peer == remote.peer {
				t.Fatal("answer did not identify an independent gateway RTP leg")
			}
			source.send(t, source.followUp(q, final, sip.ACK))
			transfer(t, internet, handset)
			transfer(t, handset, internet)
			source.send(t, source.followUp(q, final, sip.BYE))
			source.response(t, sip.StatusOK, sip.BYE)
			bye := target.request(t, sip.BYE)
			if bye.CallID().Value() != other.CallID().Value() {
				t.Fatal("opposite hangup lost its dialog identity")
			}
			target.send(t, testReply(bye, 200, nil, sip.Uri{}))
			waitJournal(t, b.state)
		})
	}
}

// Synthetic legacy SIP audio offer. The handset's preference order does not
// determine the configured codec, and the extra payloads must not cross legs.
func handsetOffer(handset *mediaLeg) []byte {
	prefix, _, _ := strings.Cut(string(handset.sdp()), "RTP/AVP ")
	return []byte(prefix + "RTP/AVP 8 0 4 100\r\n" +
		"a=rtpmap:8 PCMA/8000/1\r\na=rtpmap:0 PCMU/8000/1\r\na=rtpmap:4 G723/8000/1\r\n" +
		"a=rtpmap:100 telephone-event/8000\r\na=fmtp:100 0-16\r\n")
}

func TestHandsetOfferScope(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcmu, 90)
	b.ata.registerATA(t, b.local)
	phone, err := listenMedia(loopback, pcmu, false)
	if err != nil {
		t.Fatal(err)
	}
	defer phone.close()
	local := handsetOffer(phone)
	// An invalid mapping, even for an unselected codec, must not trigger a
	// Digest challenge or reach the other leg.
	bad := strings.Replace(string(local), "PCMA/8000/1", "PCMU/8000/1", 1)
	b.ata.send(t, b.ata.invite(testUser, fixtureURI(b.local, testDial), []byte(bad)))
	b.ata.response(t, sip.StatusNotAcceptableHere, sip.INVITE)

	provider, err := listenMedia(loopback, pcma, true)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.close()
	// Keep the SDES key and secure transport valid: the extra provider
	// payload alone must cause rejection.
	multi := strings.Replace(string(provider.sdp()), "RTP/SAVP 8\r\n", "RTP/SAVP 8 0\r\n", 1)
	b.provider.send(t, b.provider.invite("fixture-caller", b.contact, []byte(multi)))
	b.provider.response(t, sip.StatusNotAcceptableHere, sip.INVITE)
	if data, err := os.ReadFile(b.state + "/direct-calls.journal"); err != nil || len(data) != 0 {
		t.Fatal("rejected offer reached the durable call slot")
	}

	// The same body is not a legal answer to VGW's single-codec offer.
	// Settle the successful handset dialog without answering the provider.
	call := b.provider.invite("fixture-caller", b.contact, provider.sdp())
	b.provider.send(t, call)
	ring := b.ata.request(t, sip.INVITE)
	b.ata.send(t, testReply(ring, sip.StatusOK, local, fixtureURI(b.ata.addr, testUser)))
	b.ata.request(t, sip.ACK)
	b.provider.response(t, sip.StatusNotAcceptableHere, sip.INVITE)
	bye := b.ata.request(t, sip.BYE)
	b.ata.send(t, testReply(bye, sip.StatusOK, nil, sip.Uri{}))
	waitJournal(t, b.state)
}

func waitJournal(t *testing.T, state string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(state + "/direct-calls.journal")
		if strings.Count(string(data), "begin ") == 1 && strings.Count(string(data), "end ") == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("both hangups did not settle the durable reservation")
}

func transfer(t *testing.T, src, dst *mediaLeg) {
	t.Helper()
	const sourceSSRC = 0x12345678
	var packet [172]byte
	packet[0], packet[1] = 0x80, src.codec
	binary.BigEndian.PutUint32(packet[8:12], sourceSSRC)
	encoded := g711.EncodeAlawFrame(1032)
	decoded := g711.DecodeAlawFrame(encoded)
	if src.codec == pcmu {
		encoded = g711.EncodeUlawFrame(1032)
		decoded = g711.DecodeUlawFrame(encoded)
	}
	for i := 12; i < len(packet); i++ {
		packet[i] = encoded
	}
	for i := 1; i <= 3; i++ {
		binary.BigEndian.PutUint16(packet[2:4], uint16(i))
		binary.BigEndian.PutUint32(packet[4:8], uint32(i*160))
		data := packet[:]
		if src.secure {
			var err error
			data, err = src.seal.EncryptRTP(nil, data, nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, err := src.rtp.WriteToUDPAddrPort(data, src.remote.peer); err != nil {
			t.Fatal(err)
		}
	}
	var buf [256]byte
	_ = dst.rtp.SetReadDeadline(time.Now().Add(time.Second))
	n, peer, err := dst.rtp.ReadFromUDPAddrPort(buf[:])
	if err != nil || peer != dst.remote.peer {
		t.Fatalf("no media from anchored peer: %v", err)
	}
	data := buf[:n]
	if dst.secure {
		open, err := srtpContext(dst.remote.key)
		if err != nil {
			t.Fatal(err)
		}
		data, err = open.DecryptRTP(nil, data, nil)
		if err != nil {
			t.Fatal("provider did not receive independently authenticated SRTP")
		}
	}
	want := g711.EncodeAlawFrame(decoded)
	if dst.codec == pcmu {
		want = g711.EncodeUlawFrame(decoded)
	}
	if len(data) != len(packet) || data[0] != 0x80 || data[1] != dst.codec || binary.BigEndian.Uint32(data[8:12]) == sourceSSRC {
		t.Fatal("received packet did not have independently generated RTP state")
	}
	for _, v := range data[12:] {
		if v != want {
			t.Fatal("received audio did not pass through the correct encoder")
		}
	}
}

func TestProviderRegistrationRefreshStaysOnFlow(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 2)
	reg := b.provider.request(t, sip.REGISTER)
	if reg.Contact() == nil || reg.Contact().Address.String() != b.contact.String() || reg.CSeq().SeqNo <= 3 {
		t.Fatal("refresh changed Contact or did not advance registration CSeq")
	}
	b.provider.send(t, grantReply(reg, 90))
}

func TestPersistentCallsRefusePlainProviderMediaAndUnlistedNumbers(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 90)
	b.ata.registerATA(t, b.local)
	plain, err := listenMedia(loopback, pcma, false)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.close()
	q := b.provider.invite("fixture-caller", b.contact, plain.sdp())
	b.provider.send(t, q)
	b.provider.response(t, sip.StatusNotAcceptableHere, sip.INVITE)
	q = b.ata.invite(testUser, fixtureURI(b.local, "2003"), plain.sdp())
	b.ata.send(t, q)
	b.ata.response(t, sip.StatusForbidden, sip.INVITE)
	if data, err := os.ReadFile(b.state + "/direct-calls.journal"); err != nil || len(data) != 0 {
		t.Fatal("an ineligible call reached the durable call slot")
	}
	secure, err := listenMedia(loopback, pcma, true)
	if err != nil {
		t.Fatal(err)
	}
	defer secure.close()
	q = b.provider.invite("fixture-caller", b.contact, secure.sdp())
	b.provider.send(t, q)
	ring := b.ata.request(t, sip.INVITE)
	if ring.Recipient.User != testUser {
		t.Fatal("eligible call did not ring the registered ATA")
	}
	b.ata.send(t, testReply(ring, sip.StatusBusyHere, nil, sip.Uri{}))
	b.ata.request(t, sip.ACK)
	b.provider.response(t, sip.StatusBusyHere, sip.INVITE)
	waitJournal(t, b.state)
}

func TestUnconfirmedProviderHangupBlocksNextCall(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 90)
	b.ata.registerATA(t, b.local)
	internet, err := listenMedia(loopback, pcma, true)
	if err != nil {
		t.Fatal(err)
	}
	defer internet.close()
	handset, err := listenMedia(loopback, pcma, false)
	if err != nil {
		t.Fatal(err)
	}
	defer handset.close()
	q := b.ata.invite(testUser, fixtureURI(b.local, testDial), handset.sdp())
	b.ata.send(t, q)
	q = b.ata.retry(t, q, b.ata.response(t, sip.StatusUnauthorized, sip.INVITE))
	b.ata.send(t, q)
	dial := b.provider.request(t, sip.INVITE)
	b.provider.send(t, testReply(dial, sip.StatusOK, internet.sdp(), fixtureURI(b.provider.addr, "fixture")))
	b.provider.request(t, sip.ACK)
	answer := b.ata.response(t, sip.StatusOK, sip.INVITE)
	b.ata.send(t, b.ata.followUp(q, answer, sip.ACK))
	b.ata.send(t, b.ata.followUp(q, answer, sip.BYE))
	b.ata.response(t, sip.StatusOK, sip.BYE)
	bye := b.provider.request(t, sip.BYE)
	b.provider.send(t, testReply(bye, sip.StatusServiceUnavailable, nil, sip.Uri{}))
	// Admission must stay unavailable after processing the failed BYE; an
	// immediate busy response is also allowed while teardown is in flight.
	for range 10 {
		b.provider.send(t, b.provider.invite("fixture-caller", b.contact, internet.sdp()))
		result := b.provider.recv(t)
		res, ok := result.(*sip.Response)
		if !ok || (res.StatusCode != sip.StatusBusyHere && res.StatusCode != sip.StatusTemporarilyUnavailable) {
			t.Fatal("another call proceeded despite uncertain settlement")
		}
		if res.StatusCode == sip.StatusTemporarilyUnavailable {
			data, err := os.ReadFile(b.state + "/direct-calls.journal")
			if err != nil || strings.Count(string(data), "begin ") != 1 || strings.Contains(string(data), "end ") {
				t.Fatal("the journal lost the unsettled reservation")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("teardown did not reach a blocked decision")
}

func TestCancelWhileRingingSettlesBothLegs(t *testing.T) {
	t.Parallel()
	b := newBench(t, pcma, 90)
	b.ata.registerATA(t, b.local)
	internet, err := listenMedia(loopback, pcma, true)
	if err != nil {
		t.Fatal(err)
	}
	defer internet.close()
	call := b.provider.invite("fixture-caller", b.contact, internet.sdp())
	b.provider.send(t, call)
	ring := b.ata.request(t, sip.INVITE)
	b.ata.send(t, testReply(ring, sip.StatusRinging, nil, sip.Uri{}))
	b.provider.response(t, sip.StatusRinging, sip.INVITE)
	stop := call.Clone()
	stop.Method, stop.CSeq().MethodName = sip.CANCEL, sip.CANCEL
	stop.RemoveHeader("Content-Type")
	stop.SetBody(nil)
	b.provider.send(t, stop)
	b.provider.response(t, sip.StatusOK, sip.CANCEL)
	declined := b.provider.response(t, sip.StatusRequestTerminated, sip.INVITE)
	ack := b.provider.followUp(call, declined, sip.ACK)
	ack.ReplaceHeader(sip.HeaderClone(call.Via()))
	b.provider.send(t, ack)
	end := b.ata.request(t, sip.CANCEL)
	if end.CallID().Value() != ring.CallID().Value() || end.CSeq().SeqNo != ring.CSeq().SeqNo || len(end.Body()) != 0 {
		t.Fatal("CANCEL did not identify the independent ringing transaction")
	}
	b.ata.send(t, testReply(end, sip.StatusOK, nil, sip.Uri{}))
	b.ata.send(t, testReply(ring, sip.StatusRequestTerminated, nil, sip.Uri{}))
	b.ata.request(t, sip.ACK)
	waitJournal(t, b.state)
}
