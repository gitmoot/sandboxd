package control

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gitmoot/sandboxd/internal/envd"
)

// errSandboxPaused answers a paused sandbox's own credentials on its envd,
// guest ports and tunnels when it does not resume on them.
var errSandboxPaused = &envd.Refusal{Status: http.StatusConflict, Code: refusalPaused, Message: "sandbox is paused"}

// errWakeInProgress answers a caller that stopped waiting for a wake.
var errWakeInProgress = &envd.Refusal{Status: http.StatusServiceUnavailable, Message: "sandbox resume still in progress; retry"}

// wakeCall is an auto-resume in flight: err is set before done closes.
type wakeCall struct {
	done chan struct{}
	err  error
}

// PausedAccess implements envd.E2BSandboxes: AuthorizeEnvd or
// AuthorizeTraffic refused token for sandbox id, and the e2b proxy asks
// whether that is because the sandbox is paused. The token is checked as
// those check it, against the ledger, whatever the sandbox's state.
func (s *Service) PausedAccess(ctx context.Context, id, token string, traffic, wake bool) error {
	if !validID(id) || token == "" {
		return envd.ErrNotPaused
	}
	if traffic {
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.trafficToken(id))) != 1 {
			return envd.ErrNotPaused
		}
		token = s.envdToken(id)
	}
	return s.pausedAccess(ctx, id, token, wake)
}

// pausedAccess is PausedAccess for envd token: errSandboxPaused, or with
// wake for a sandbox created with autoResume, wake's answer.
func (s *Service) pausedAccess(ctx context.Context, id, token string, wake bool) error {
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	s.mu.Lock()
	row, _, err := s.owned(readCtx, id)
	s.mu.Unlock()
	cancel()
	if err != nil || rowProfile(row.Profile) != ProfileE2B || !pausedState(row.State) {
		return envd.ErrNotPaused
	}
	hash := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(row.TokenHash, hash[:]) != 1 {
		return envd.ErrNotPaused
	}
	if !wake || !row.AutoResume {
		return errSandboxPaused
	}
	return s.wake(ctx, id)
}

// wake resumes paused sandbox id as connect does and returns nil once it
// runs, or the *envd.Refusal to answer. Concurrent wakes of one sandbox
// share a single resume, which outlives a caller that gives up waiting.
func (s *Service) wake(ctx context.Context, id string) error {
	s.mu.Lock()
	call := s.wakes[id]
	if call == nil {
		call = &wakeCall{done: make(chan struct{})}
		s.wakes[id] = call
		go func() {
			wakeCtx, cancel := context.WithTimeout(context.Background(), 2*workerSlowTimeout)
			call.err = s.wakeOnce(wakeCtx, id)
			cancel()
			s.mu.Lock()
			delete(s.wakes, id)
			s.mu.Unlock()
			close(call.done)
		}()
	}
	s.mu.Unlock()
	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return errWakeInProgress
	}
}

// wakeOnce runs one wake: connect's resume (its default lifetime, refusals
// and end time), after any pause or resume in flight settles.
func (s *Service) wakeOnce(ctx context.Context, id string) error {
	for {
		row, m, err := s.present(ctx, id)
		if err != nil {
			return &envd.Refusal{Status: statusFor(err), Message: fmt.Sprintf("sandbox %q unavailable", id)}
		}
		switch row.State {
		case "running":
			return nil
		case "paused":
			if s.pauser == nil || !m.local {
				return errSandboxPaused
			}
			ttl, _ := s.ttl(min(int64(defaultTimeout), int64(s.cfg.MaxTTL/time.Second)))
			_, err := s.resumeRow(ctx, id, ttl, nil)
			var ref *refusal
			switch {
			case err == nil, errors.Is(err, errResumeRunning):
				return nil
			case errors.Is(err, errResumeBusy):
				// A pause or resume that ended since is retried at once.
				if err := s.settle(ctx, id); err != nil && err != errSandboxPaused {
					return err
				}
				continue
			case errors.Is(err, sql.ErrNoRows):
				return &envd.Refusal{Status: http.StatusNotFound, Message: fmt.Sprintf("sandbox %q not found", id)}
			case errors.As(err, &ref):
				refused := &envd.Refusal{Status: ref.status, Code: ref.code, Message: ref.message}
				if ref.code == refusalDraining {
					refused.RetryAfter = drainRetryAfter
				}
				return refused
			}
			return &envd.Refusal{Status: http.StatusServiceUnavailable, Code: refusalStateUnavailable, Message: stateUnavailable.message}
		default: // pausing or resuming
			if err := s.settle(ctx, id); err != nil {
				return err
			}
		}
	}
}

// settle waits for the pause or resume of id in flight to end.
func (s *Service) settle(ctx context.Context, id string) error {
	s.mu.Lock()
	settled := s.busy[id]
	s.mu.Unlock()
	if settled == nil {
		return errSandboxPaused
	}
	select {
	case <-settled:
		return nil
	case <-ctx.Done():
		return errWakeInProgress
	}
}
