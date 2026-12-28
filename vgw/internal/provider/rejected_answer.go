package provider

import (
	"context"
	"crypto/tls"
	"net/netip"
	"regexp"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

var dialogTag = regexp.MustCompile("^[A-Za-z0-9.!%*_+`'~-]{1,128}$")

// A 2xx still needs ACK and BYE when the media contract was refused. Diago
// leaves its dialog unconfirmed when the pre-media callback returns an
// error. End that one SIP dialog without passing it to Diago's media path.
func endRejectedAnswer(ctx context.Context, call *sipgo.DialogClientSession, answer *sip.Response, ending *termination) bool {
	invite := call.InviteRequest
	id := identity(answer, false)
	peer, err := netip.ParseAddrPort(answer.Source())
	if err != nil || peer.Port() == 0 || !answer.IsSuccess() || answer.Transport() != "TLS" ||
		invite.CallID() == nil || invite.From() == nil || invite.To() == nil || invite.CSeq() == nil || answer.CSeq() == nil ||
		id.callID != string(*invite.CallID()) || !dialogTag.MatchString(id.peerTag) ||
		answer.CSeq().MethodName != sip.INVITE || answer.CSeq().SeqNo != invite.CSeq().SeqNo {
		return false
	}
	if tag, ok := invite.From().Params.Get("tag"); !ok || tag != id.localTag {
		return false
	}

	// This call has a per-call UA with no listening TLS socket. Look up the
	// connection that delivered the response. Contact and Record-Route
	// have no authority over the destination of these cleanup requests.
	client := call.UA.Client
	conn, err := client.TransportLayer().GetConnection("tls", peer.String())
	if err != nil {
		return false
	}
	defer conn.TryClose()
	tcp, ok := conn.(*sip.TCPConnection)
	if !ok || tcp.RemoteAddr().String() != peer.String() {
		return false
	}
	verified, ok := tcp.Conn.(*tls.Conn)
	if !ok || len(verified.ConnectionState().VerifiedChains) == 0 {
		return false
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || tcp.SetWriteDeadline(deadline) != nil {
		return false
	}
	defer tcp.SetWriteDeadline(time.Time{})

	seq := invite.CSeq().SeqNo
	ack := rejectedDialogRequest(invite, id.peerTag, peer, sip.ACK, seq)
	if err := sipgo.ClientRequestBuild(client, ack); err != nil {
		return false
	}
	host, port, err := sip.ParseAddr(tcp.LocalAddr().String())
	if err != nil {
		return false
	}
	ack.Via().Host, ack.Via().Port = host, port
	ending.bindPeer(id, peer.String()) // allow a BYE on this flow to win the teardown race
	if err := conn.WriteMsg(ack); err != nil {
		return false
	}
	ended, _ := ending.settle(ctx, func(ctx context.Context) bool {
		bye := rejectedDialogRequest(invite, id.peerTag, peer, sip.BYE, seq+1)
		if sipgo.ClientRequestBuild(client, bye) != nil {
			return false
		}
		tx, err := client.TransactionLayer().NewClientTransaction(ctx, bye)
		if err != nil {
			return false
		}
		defer tx.Terminate()
		if tx.Connection() != conn || tx.Init() != nil {
			return false
		}
		for {
			select {
			case reply := <-tx.Responses():
				if reply == nil {
					return false
				}
				if reply.IsProvisional() {
					continue
				}
				return reply.StatusCode == sip.StatusOK && reply.Transport() == "TLS" && reply.Source() == peer.String() &&
					identity(reply, false) == id && reply.CSeq() != nil &&
					reply.CSeq().MethodName == sip.BYE && reply.CSeq().SeqNo == seq+1
			case <-tx.Done():
				return false
			case <-ctx.Done():
				return false
			}
		}
	})
	return ended
}

func rejectedDialogRequest(invite *sip.Request, tag string, peer netip.AddrPort, method sip.RequestMethod, seq uint32) *sip.Request {
	req := sip.NewRequest(method, *invite.Recipient.Clone())
	req.SetDestination(peer.String())
	req.SetTransport("TLS")
	to := sip.HeaderClone(invite.To()).(*sip.ToHeader)
	to.Params.Add("tag", tag)
	req.AppendHeader(to)
	req.AppendHeader(sip.HeaderClone(invite.From()))
	req.AppendHeader(sip.HeaderClone(invite.CallID()))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: method})
	req.SetBody(nil)
	return req
}
