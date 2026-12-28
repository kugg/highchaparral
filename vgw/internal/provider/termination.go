package provider

import (
	"context"
	"strings"
	"sync"

	"github.com/emiago/sipgo/sip"
)

// termination owns BYE for one outgoing dialog. The generic SIP library
// marks a dialog ended before responding to a peer BYE. Keeping the response
// here lets settlement depend on the response write, not a context signal.
type termination struct {
	mu           sync.Mutex
	id           dialogIdentity
	peerSource   string // nonempty when teardown must stay on the original flow
	localClaimed bool
	sealed       bool
	peer         *peerBye
	ending       context.Context
	end          context.CancelFunc
}

type dialogIdentity struct {
	callID, localTag, peerTag string
}

func identity(message sip.Message, request bool) dialogIdentity {
	if message.CallID() == nil || message.From() == nil || message.To() == nil {
		return dialogIdentity{}
	}
	from, _ := message.From().Params.Get("tag")
	to, _ := message.To().Params.Get("tag")
	if request {
		from, to = to, from
	}
	id := dialogIdentity{string(*message.CallID()), from, to}
	for _, value := range []string{id.callID, id.localTag, id.peerTag} {
		if len(value) == 0 || len(value) > 128 {
			return dialogIdentity{}
		}
	}
	return id
}

type peerBye struct {
	done  chan struct{}
	acked bool // published before closing done
}

func newTermination() *termination {
	ctx, cancel := context.WithCancel(context.Background())
	return &termination{ending: ctx, end: cancel}
}

func (t *termination) bind(id dialogIdentity) {
	t.bindPeer(id, "")
}

func (t *termination) bindPeer(id dialogIdentity, source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.id = id
	t.peerSource = source
}

// onBye runs on the outbound TLS UA, which never starts a SIP listener.
// Admit only the exact established dialog, not a transport close, unmatched
// request or library context cancellation. The SIP transaction owns retransmits.
func (t *termination) onBye(req *sip.Request, tx sip.ServerTransaction) {
	id := identity(req, true)
	if id == (dialogIdentity{}) || req.Method != sip.BYE || !strings.EqualFold(req.Transport(), "tls") ||
		req.CSeq() == nil || req.CSeq().MethodName != sip.BYE || req.CSeq().SeqNo == 0 {
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusCallTransactionDoesNotExists, "Dialog unavailable", nil))
		return
	}
	t.mu.Lock()
	if t.id != id || (t.peerSource != "" && t.peerSource != req.Source()) || t.sealed || t.peer != nil {
		t.mu.Unlock()
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusCallTransactionDoesNotExists, "Dialog unavailable", nil))
		return
	}
	peer := &peerBye{done: make(chan struct{})}
	t.peer = peer
	t.end()
	t.mu.Unlock()
	peer.acked = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)) == nil
	close(peer.done)
}

// settle is called once by the dialog owner. A peer BYE that wins the race
// suppresses the local BYE. In a crossed BYE, each side may send once, and
// the owned peer response must finish before releasing the dialog.
func (t *termination) settle(ctx context.Context, local func(context.Context) bool) (bool, bool) {
	t.mu.Lock()
	if t.sealed || t.localClaimed {
		t.mu.Unlock()
		return false, false
	}
	shouldSend := t.peer == nil
	t.localClaimed = true
	t.mu.Unlock()
	localOK := shouldSend && local(ctx)
	t.mu.Lock()
	t.sealed = true
	peer := t.peer
	t.mu.Unlock()
	if peer == nil {
		return localOK, false
	}
	select {
	case <-peer.done:
		return peer.acked || localOK, peer.acked
	case <-ctx.Done():
		return false, false
	}
}
