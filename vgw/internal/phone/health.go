package phone

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"example.com/ata/voip-gateway/internal/serviceconfig"
	"golang.org/x/time/rate"
)

// Options are trusted process inputs, never set by a peer.
type Options struct {
	Debug      bool
	RuntimeDir string
	StateDir   string
	Office     bool
}

// Only numeric evidence and fixed vocabulary leave the service. In particular
// there is no string argument for an error, header, address, or SIP reason.
type event uint8

const (
	dnsFailed event = iota
	tlsFailed
	tlsReady
	lanFailed
	queryChallenge
	queryClear
	queryOccupied
	regResponse
	regTimeout
	regInvalid
	regRetry
	regReady
	flowLost
	removed
	uncertain
	ataResponse
	ataReady
	ataRemoved
	inviteRefused
	callInbound
	callOutbound
	mediaActive
	callClosed
	callUnsettled
	stateFailed
	reconnecting
	priorPending
	recovered
)

var labels = [...]string{
	"dns_unavailable", "tls_failed", "tls_verified", "ata_bind_failed", "provider_challenge",
	"provider_query_clear", "provider_contact_exists", "provider_response", "provider_timeout",
	"provider_binding_invalid", "provider_retry", "provider_authenticated", "flow_lost",
	"provider_unregistered", "unregister_unconfirmed", "ata_response", "ata_authenticated", "ata_removed",
	"invite_refused", "inbound_admitted", "outbound_admitted", "media_active", "call_closed",
	"call_unsettled", "state_write_failed", "provider_reconnecting", "previous_contact_pending", "provider_recovered",
}

type leaseStatus struct {
	Count uint64 `json:"confirmations"`
	Until int64  `json:"expires"`
}

type status struct {
	PID        int         `json:"pid"`
	Updated    int64       `json:"updated"`
	Restricted bool        `json:"registration_only"`
	Provider   leaseStatus `json:"provider"`
	ATA        leaseStatus `json:"ata"`
}

type health struct {
	mu      sync.Mutex
	file    string
	log     io.Writer
	budget  *rate.Limiter
	state   status
	failure chan struct{}
}

func newHealth(dir string, restricted bool, debug io.Writer) (*health, error) {
	h := &health{log: debug, budget: rate.NewLimiter(2, 12), failure: make(chan struct{}),
		state: status{PID: os.Getpid(), Restricted: restricted}}
	if dir != "" {
		st, err := os.Lstat(dir)
		uid := uint32(os.Geteuid())
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uid ||
			!serviceconfig.TrustedAncestors(dir, uid) {
			return nil, errors.New("private line status directory unavailable")
		}
		h.file = filepath.Join(dir, "line-status.json")
		if !h.publish() {
			return nil, errFlow
		}
	}
	return h, nil
}

func (h *health) trace(e event, code, seconds int) {
	if h == nil || h.log == nil || int(e) >= len(labels) {
		return
	}
	// An ATA retry burst must not suppress the final disposition of the flow.
	if e != removed && e != uncertain && e != stateFailed && !h.budget.Allow() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if code < 100 || code > 699 {
		code = 0
	}
	if seconds < 0 || seconds > 3600 {
		seconds = 0
	}
	fmt.Fprintf(h.log, "%s VGW_DEBUG event=%s sip=%d seconds=%d\n", time.Now().UTC().Format(time.RFC3339), labels[e], code, seconds)
}

// A snapshot is valid only for this process and the current flow. Readers
// must check process ownership, timestamps and both deadlines, not a log line.
func (h *health) confirm(provider bool, until time.Time) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	lease := &h.state.ATA
	if provider {
		lease = &h.state.Provider
	}
	if until.IsZero() {
		*lease = leaseStatus{}
	} else {
		lease.Count++
		lease.Until = until.Unix()
	}
	if !h.publish() {
		select {
		case <-h.failure:
		default:
			close(h.failure)
		}
	}
}

func (h *health) publish() bool {
	if h.file == "" {
		return true
	}
	h.state.Updated = time.Now().Unix()
	f, err := os.CreateTemp(filepath.Dir(h.file), ".line-*")
	if err != nil {
		return false
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(h.state)
	if f.Close() != nil || err != nil {
		return false
	}
	return os.Rename(f.Name(), h.file) == nil
}
