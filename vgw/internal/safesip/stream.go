package safesip

import (
	"bytes"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/emiago/sipgo/sip"
)

var errFrame = errors.New("invalid SIP stream frame")

// StreamGuard is scoped to one provider UA. The hook sees decrypted chunks
// before the transaction layer. Never join a partial frame across connections.
func StreamGuard() sip.TransportReadFilter {
	var mu sync.Mutex
	var pending []byte
	var local, remote string
	return func(info sip.TransportReadProps, data []byte) (out []byte, err error) {
		mu.Lock()
		defer mu.Unlock()
		defer func() {
			if recover() != nil {
				out, err = nil, errFrame
			}
			if err != nil {
				pending = nil
			}
		}()
		if info.LocalAddr == nil || info.RemoteAddr == nil || len(data) > 64<<10 {
			return nil, errFrame
		}
		if len(pending) > 0 && (local != info.LocalAddr.String() || remote != info.RemoteAddr.String()) {
			return nil, errFrame
		}
		local, remote = info.LocalAddr.String(), info.RemoteAddr.String()
		input := append(pending, data...)
		pending = nil
		for len(input) > 0 {
			if bytes.HasPrefix(input, []byte("\r\n")) {
				if len(out) == 0 && (len(input) == 2 || bytes.Equal(input, []byte("\r\n\r\n"))) {
					return input, nil
				}
				input = input[2:]
				continue
			}
			n, err := frameLength(input)
			if err != nil {
				return nil, err
			}
			if n == 0 {
				pending = bytes.Clone(input)
				break
			}
			frame := input[:n]
			m := Datagram(frame)
			if m == nil || m.Via().Transport != "TLS" {
				return nil, errFrame
			}
			switch msg := m.(type) {
			case *sip.Response:
				if msg.StatusCode < 100 || msg.StatusCode > 699 {
					return nil, errFrame
				}
				// These are the only transaction types initiated by our TLS
				// clients. sipgo then matches the branch and method; the
				// application additionally matches the original dialog.
				switch msg.CSeq().MethodName {
				case sip.REGISTER, sip.INVITE, sip.CANCEL, sip.BYE, sip.OPTIONS:
				default:
					return nil, errFrame
				}
			case *sip.Request:
				if msg.Method != msg.CSeq().MethodName {
					return nil, errFrame
				}
			default:
				return nil, errFrame
			}
			out = append(out, frame...)
			input = input[n:]
		}
		return out, nil
	}
}

// Zero means the bounded input needs another read. Never resynchronize after
// a broken length field: close that flow without forwarding a partial frame.
func frameLength(data []byte) (int, error) {
	const limit = 8 << 10
	i := bytes.Index(data, []byte("\r\n\r\n"))
	if i < 0 {
		if len(data) >= limit {
			return 0, errFrame
		}
		return 0, nil
	}
	if i+4 > limit {
		return 0, errFrame
	}
	size := -1
	for _, line := range bytes.Split(data[:i], []byte("\r\n"))[1:] {
		name, v, ok := bytes.Cut(line, []byte(":"))
		if !ok || !bytes.Equal(name, bytes.TrimSpace(name)) {
			return 0, errFrame
		}
		if !bytes.EqualFold(name, []byte("content-length")) && !bytes.EqualFold(name, []byte("l")) {
			continue
		}
		if size >= 0 {
			return 0, errFrame
		}
		length, err := strconv.ParseUint(string(bytes.TrimSpace(v)), 10, 16)
		if err != nil {
			return 0, errFrame
		}
		size = i + 4 + int(length)
	}
	if size < 0 || size > limit {
		return 0, errFrame
	}
	if size > len(data) {
		return 0, nil
	}
	return size, nil
}

// ValidOrigin checks the mandatory SDP origin and session fields. Neither
// field grants authority to select a media or signaling destination.
func ValidOrigin(origin, session string) bool {
	if len(origin) > 1<<8 || len(session) > 160 || len(session) < 3 || !strings.HasPrefix(session, "s=") ||
		!strings.HasPrefix(origin, "o=") {
		return false
	}
	for _, line := range []string{origin, session} {
		for _, ch := range line {
			if ch < ' ' || ch > '~' {
				return false
			}
		}
	}
	fields := strings.Fields(origin[2:])
	if len(fields) != 6 || fields[3] != "IN" || fields[4] != "IP4" {
		return false
	}
	for _, field := range fields[1:3] {
		if _, err := strconv.ParseUint(field, 10, 64); err != nil {
			return false
		}
	}
	ip, err := netip.ParseAddr(fields[5])
	return err == nil && ip.Is4()
}
