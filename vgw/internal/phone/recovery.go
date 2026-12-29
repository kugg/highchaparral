package phone

import (
	"context"
	"crypto/tls"
	"net/netip"
	"time"
)

type providerResolver func(context.Context) (netip.AddrPort, error)

// Keep one UDP registrar for the process lifetime. Only this loop opens
// provider flows, and only after retiring the previous flow and its dialogs.
func (s *lineService) serveProvider(trust *tls.Config, resolve providerResolver, observe func(bool) error) error {
	var previous *registration
	backoff := 2 * time.Second
	for s.ctx.Err() == nil {
		if previous != nil && !previous.ownsMarker() {
			return errSettlement
		}
		delay := backoff
		r, err := s.connect(trust, resolve)
		if err == nil {
			err = s.maintain(s.ctx, r, previous, observe)
			if s.ready.Load() != nil {
				backoff = 2 * time.Second
			}
			if !s.drain() {
				r.w.close()
				return errSettlement
			}
			if r.mayOwn {
				previous = r
			}
			if s.ctx.Err() != nil || err != errFlow {
				// Never send removal for an earlier flow on this connection.
				if previous != nil && (previous != r || !r.release()) {
					s.policy.health.trace(uncertain, 0, 0)
					err = errSettlement
				} else if s.ctx.Err() != nil {
					err = nil
				}
				r.w.close()
				return err
			}
			r.w.close()
			delay = max(backoff, time.Until(r.notBefore))
		} else if err != errFlow {
			return err
		}
		s.policy.health.trace(reconnecting, 0, int(delay/time.Second))
		if err := s.waitProvider(delay, nil); err != nil {
			if err != context.Canceled && err != context.DeadlineExceeded {
				return err
			}
			break
		}
		backoff = min(2*backoff, time.Minute)
	}
	if previous != nil {
		s.policy.health.trace(uncertain, 0, 0)
		return errSettlement
	}
	return nil
}

func (s *lineService) connect(trust *tls.Config, resolve providerResolver) (*registration, error) {
	provider, err := resolve(s.ctx)
	if err != nil {
		return nil, err
	}
	dial, stop := context.WithTimeout(s.ctx, transactionTime)
	defer stop()
	wan, err := openWire(dial, s.policy.bind, provider, trust, s.handle)
	if err != nil {
		s.policy.health.trace(tlsFailed, 0, 0)
		return nil, err
	}
	s.policy.health.trace(tlsReady, 0, 0)
	return newRegistration(wan, s.policy), nil
}

// Stop admitting calls before inspecting the slot. Keep the original wires
// available for bounded teardown. A missing End cannot be retried on new TLS.
func (s *lineService) drain() bool {
	s.mu.Lock()
	s.ready.Store(nil)
	s.challenge = inviteChallenge{}
	active := s.active
	s.mu.Unlock()
	s.policy.health.confirm(true, time.Time{})
	if active != nil {
		active.stop()
		select {
		case <-active.done:
		case <-time.After(6 * transactionTime):
			return false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.blocked
}

// A closed TCP stream need not wait for the next scheduled refresh. A
// silent peer is detected separately by the REGISTER transaction deadline.
func (s *lineService) waitProvider(delay time.Duration, w *wire) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var check <-chan time.Time
	if w != nil {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		check = tick.C
	}
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-s.lan.done:
			return errBinding
		case <-s.policy.health.failure:
			s.policy.health.trace(stateFailed, 0, 0)
			return errBinding
		case <-timer.C:
			return nil
		case <-check:
			if !w.connected() {
				s.policy.health.trace(flowLost, 0, 0)
				return errFlow
			}
		}
	}
}
