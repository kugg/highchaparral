package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

func fixtureBye() (*sip.Request, dialogIdentity) {
	address := sip.Uri{User: "fixture"}
	req := sip.NewRequest(sip.BYE, address)
	req.SetTransport("TLS")
	callID := sip.CallIDHeader("synthetic-dialog")
	from, to := sip.NewParams(), sip.NewParams()
	from.Add("tag", "remote-tag")
	to.Add("tag", "local-tag")
	req.AppendHeader(&callID)
	req.AppendHeader(&sip.FromHeader{Address: address, Params: from})
	req.AppendHeader(&sip.ToHeader{Address: address, Params: to})
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.BYE})
	return req, dialogIdentity{string(callID), "local-tag", "remote-tag"}
}

type responseTx struct {
	sip.ServerTransaction
	write func(int) error
}

func (tx responseTx) Respond(r *sip.Response) error { return tx.write(int(r.StatusCode)) }

func TestPeerByeSuppressesLocalByeButMustFinishItsReply(t *testing.T) {
	fence := newTermination()
	req, id := fixtureBye()
	fence.bind(id)
	replied, resume := make(chan struct{}), make(chan struct{})
	go fence.onBye(req, responseTx{write: func(status int) error {
		if status != sip.StatusOK {
			t.Error("owned peer BYE was refused")
		}
		close(replied)
		<-resume
		return nil
	}})
	<-replied
	result := make(chan bool, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		ok, remote := fence.settle(ctx, func(context.Context) bool {
			t.Error("sent a local BYE while replying to the peer")
			return false
		})
		result <- ok && remote
	}()
	select {
	case <-result:
		close(resume)
		t.Fatal("settlement preceded the peer reply")
	case <-time.After(25 * time.Millisecond):
	}
	close(resume)
	if !<-result {
		t.Fatal("completed peer reply did not settle the dialog")
	}
}

func TestWrongDialogAndFailedReplyCannotSettle(t *testing.T) {
	req, id := fixtureBye()
	bad := newTermination()
	bad.bind(dialogIdentity{callID: "different-dialog", localTag: id.localTag, peerTag: id.peerTag})
	bad.onBye(req, responseTx{write: func(status int) error {
		if status != sip.StatusCallTransactionDoesNotExists {
			t.Fatal("unowned dialog accepted")
		}
		return nil
	}})
	if ok, peer := bad.settle(context.Background(), func(context.Context) bool { return true }); !ok || peer {
		t.Fatal("unowned BYE interfered with a valid local termination")
	}
	bad = newTermination()
	bad.bind(id)
	bad.onBye(req, responseTx{write: func(int) error { return errors.New("synthetic write failure") }})
	if ok, peer := bad.settle(context.Background(), func(context.Context) bool {
		t.Error("failed peer response permitted a retry")
		return true
	}); ok || peer {
		t.Fatal("failed response was reported as settled")
	}
}

func TestRejectedAnswerTeardownRequiresItsTLSFlow(t *testing.T) {
	req, id := fixtureBye()
	fence := newTermination()
	defer fence.end()
	const peer = "127.0.0.1:5061"
	fence.bindPeer(id, peer)
	req.SetSource("127.0.0.1:5062")
	fence.onBye(req, responseTx{write: func(status int) error {
		if status != sip.StatusCallTransactionDoesNotExists {
			t.Fatal("BYE on another flow was accepted")
		}
		return nil
	}})
	req.SetSource(peer)
	fence.onBye(req, responseTx{write: func(status int) error {
		if status != sip.StatusOK {
			t.Fatal("BYE on the owned flow was refused")
		}
		return nil
	}})
	if ok, remote := fence.settle(context.Background(), func(context.Context) bool {
		t.Fatal("an owned BYE did not suppress redundant teardown")
		return false
	}); !ok || !remote {
		t.Fatal("the confirmed peer BYE did not settle the dialog")
	}
}

func TestCrossedByeHasOnlyOneLocalOwner(t *testing.T) {
	fence := newTermination()
	req, id := fixtureBye()
	fence.bind(id)
	localStarted, localRelease := make(chan struct{}), make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		ok, remote := fence.settle(context.Background(), func(context.Context) bool {
			close(localStarted)
			<-localRelease
			return false
		})
		result <- ok && remote
	}()
	<-localStarted
	if ok, _ := fence.settle(context.Background(), func(context.Context) bool {
		t.Error("competing cleanup sent a second local BYE")
		return true
	}); ok {
		t.Error("competing cleanup settled the dialog")
	}
	fence.onBye(req, responseTx{write: func(status int) error {
		if status != sip.StatusOK {
			t.Error("crossed peer BYE did not receive confirmation")
		}
		return nil
	}})
	close(localRelease)
	if !<-result {
		t.Fatal("completed crossed peer response did not settle")
	}
}
