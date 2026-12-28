package safesip

import (
	"bytes"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/emiago/sipgo/sip"
)

var callID = regexp.MustCompile(`^[A-Za-z0-9.!_%+@~-]{1,128}$`)

// Envelope checks fields the downstream dialog library assumes are present.
// Do not dispatch a partially parsed request or response to the application.
func Envelope(m sip.Message) bool {
	for _, key := range []string{"From", "To", "Via", "Call-ID", "CSeq", "Content-Length"} {
		if len(m.GetHeaders(key)) != 1 {
			return false
		}
	}
	return m.Via() != nil && m.From() != nil && m.To() != nil && m.CallID() != nil &&
		callID.MatchString(m.CallID().Value()) && m.CSeq() != nil &&
		m.CSeq().SeqNo > 0 && m.CSeq().SeqNo < 1<<31 && m.GetHeaders("Content-Length")[0].Value() == strconv.Itoa(len(m.Body()))
}

// Datagram runs before sipgo creates a transaction on either UDP listener.
// A parser failure drops only this packet and cannot tear down the listener.
func Datagram(raw []byte) (msg sip.Message) {
	defer func() {
		if recover() != nil {
			msg = nil
		}
	}()
	if len(raw) > 8<<10 || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil
	}
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok || bytes.Count(head, []byte("\r\n")) > 64 {
		return nil
	}
	for _, line := range bytes.Split(head, []byte("\r\n")) {
		if len(line) == 0 || len(line) > 1<<10 || line[0] == ' ' || line[0] == '\t' || bytes.ContainsAny(line, "\r\n") {
			return nil
		}
	}
	msg, err := sip.ParseMessage(raw)
	if err != nil || msg == nil || !Envelope(msg) || !bytes.Equal(msg.Body(), body) {
		return nil
	}
	return msg
}
