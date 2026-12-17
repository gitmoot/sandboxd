package control

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/gitmoot/sandboxd/internal/store"
	"github.com/gitmoot/sandboxd/internal/vm"
)

// DefaultPauseRetention is Config.PauseRetention when unset.
const DefaultPauseRetention = 24 * time.Hour

// defaultResumeTimeout is E2B's ResumedSandbox timeout default in seconds.
const defaultResumeTimeout = 15

// A paused sandbox's row moves running → pausing → paused, and back through
// resuming. pausing and resuming rows are busy while the driver call runs:
// reconciliation leaves them alone, every other action is refused (409) and
// GET still describes them. A paused row holds its slot and capacity until
// it is resumed, deleted, or its retention (Config.PauseRetention, kept as
// the row's end time) lapses; reconciliation then destroys it like any
// expired sandbox. With Config.MaxPaused a paused row holds one of the
// MaxPaused slots beyond MaxVMs instead (a pause beyond it is refused, 409
// paused-capacity, and an auto-pause beyond it destroys the sandbox), and
// a resume needs one of MaxVMs free (409 capacity). A failed pause or
// resume leaves the row in its prior state, and reconciliation destroys a
// VM that is no longer in it. Once Close starts, pauses and resumes are
// refused (503), and Close waits for those in flight to settle their rows
// before it closes the ledger.
//
// A paused sandbox keeps its envd token, traffic token, tunnel leases and
// signed-URL index entry: they get 409 paused on its envd, guest ports and
// tunnels, or resume it first (wake) when it was created with autoResume.

type pauseRequest struct {
	Memory *bool `json:"memory"`
}

type resumeRequest struct {
	Timeout   *int64 `json:"timeout"`
	AutoPause *bool  `json:"autoPause"`
	Memory    *bool  `json:"memory"`
}

// pausable checks that a pause or resume names a present e2b sandbox on the
// local worker, answering the request otherwise.
func (s *Service) pausable(w http.ResponseWriter, r *http.Request, id string) bool {
	if !validID(id) {
		s.fail(w, ProfileE2B, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return false
	}
	row, m, err := s.present(r.Context(), id)
	if err != nil {
		s.fail(w, ProfileE2B, statusFor(err), fmt.Sprintf("sandbox %q unavailable", id))
		return false
	}
	if profile := rowProfile(row.Profile); profile != ProfileE2B {
		s.fail(w, ProfileE2B, http.StatusConflict, fmt.Sprintf("sandbox %q uses the %s profile, which cannot pause", id, profile))
		return false
	}
	if !m.local {
		s.refuse(w, refusePauseRemote)
		return false
	}
	return true
}

// pause answers POST /sandboxes/{id}/pause: 204 once the sandbox is paused,
// 409 when it is already paused (the SDKs then report false).
func (s *Service) pause(w http.ResponseWriter, r *http.Request, id string) {
	var request pauseRequest
	if !readJSON(w, r, &request) {
		s.fail(w, ProfileE2B, http.StatusBadRequest, "invalid pause request body")
		return
	}
	if request.Memory != nil && !*request.Memory {
		s.refuse(w, refusePauseFilesystem)
		return
	}
	if !s.pausable(w, r, id) {
		return
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		s.fail(w, ProfileE2B, http.StatusServiceUnavailable, "service closing")
		return
	}
	row, err := s.ledger.Get(r.Context(), id)
	switch {
	case err != nil || released(row):
		s.mu.Unlock()
		s.fail(w, ProfileE2B, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	case row.State == "paused" || row.State == "pausing" || row.State == "resuming":
		s.mu.Unlock()
		s.fail(w, ProfileE2B, http.StatusConflict, fmt.Sprintf("sandbox %q is already paused", id))
		return
	case row.State != "running" || s.busy[id] != nil:
		s.mu.Unlock()
		s.fail(w, ProfileE2B, http.StatusConflict, fmt.Sprintf("sandbox %q is not running", id))
		return
	}
	if s.cfg.MaxPaused > 0 {
		_, paused, err := s.localPlaces(r.Context())
		if err != nil {
			s.mu.Unlock()
			s.fail(w, ProfileE2B, http.StatusServiceUnavailable, "sandbox state unavailable")
			return
		}
		if paused >= s.cfg.MaxPaused {
			s.mu.Unlock()
			s.writeRefusal(w, ProfileE2B, &refusal{status: http.StatusConflict, code: refusalPausedCapacity,
				message: fmt.Sprintf("paused sandbox capacity exhausted: %d sandboxes are paused (-max-paused)", paused)})
			return
		}
	}
	if err := s.setState(r.Context(), id, "pausing"); err != nil {
		s.mu.Unlock()
		s.fail(w, ProfileE2B, http.StatusServiceUnavailable, "sandbox state unavailable")
		return
	}
	s.markBusy(id)
	s.lifecycle.Add(1)
	s.mu.Unlock()
	defer s.lifecycle.Done()
	if err := errors.Join(s.pauseRow(context.WithoutCancel(r.Context()), row, true)); err != nil {
		log.Printf("sandbox %s: pause failed: %v", id, err)
		switch {
		case errors.Is(err, vm.ErrImageTooOld):
			s.fail(w, ProfileE2B, http.StatusInternalServerError, "template image does not support pause; the operator must rebuild it")
		case errors.Is(err, vm.ErrNotRunning):
			s.fail(w, ProfileE2B, http.StatusConflict, fmt.Sprintf("sandbox %q is not running", id))
		default:
			s.fail(w, ProfileE2B, http.StatusServiceUnavailable, "sandbox pause failed")
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// pauseRow pauses row's VM, whose row the caller set pausing and busy, and
// settles the row: paused until its retention lapses on success. On failure
// an explicit pause (revert) returns the row to running, and reconciliation
// destroys the VM if the driver left it stopped; a failed auto-pause marks
// the row unknown, so reconciliation destroys it as at any end time.
// pauseErr is the driver's error, settleErr the ledger's.
func (s *Service) pauseRow(ctx context.Context, row store.Row, revert bool) (pauseErr, settleErr error) {
	pauseCtx, cancel := context.WithTimeout(ctx, workerSlowTimeout)
	pauseErr = s.pauser.Pause(pauseCtx, row.ID)
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearBusy(row.ID)
	if pauseErr == nil {
		paused, err := s.ledger.Transition(ctx, row.ID, "pausing", "paused", time.Now().UTC().Add(s.cfg.PauseRetention), row.AutoPause)
		if err == nil && !paused {
			err = errors.New("sandbox row left pausing during the pause")
		}
		return nil, err
	}
	if !revert {
		return pauseErr, s.setState(ctx, row.ID, "unknown")
	}
	running, err := s.ledger.Transition(ctx, row.ID, "pausing", "running", row.Ends, row.AutoPause)
	if err == nil && running {
		s.indexSigner(row.ID)
	}
	return pauseErr, err
}

// autoPause pauses an e2b sandbox with autoPause at its end time;
// reconciliation set its row pausing and busy, and counted it in lifecycle.
func (s *Service) autoPause(row store.Row) {
	defer s.lifecycle.Done()
	pauseErr, settleErr := s.pauseRow(context.Background(), row, false)
	switch {
	case pauseErr == nil && settleErr != nil:
		log.Printf("sandbox %s: auto-paused, but the ledger did not record it: %v", row.ID, settleErr)
	case settleErr != nil:
		log.Printf("sandbox %s: auto-pause failed (%v), and the ledger did not mark it unknown: %v", row.ID, pauseErr, settleErr)
	case pauseErr != nil:
		log.Printf("sandbox %s: auto-pause failed; marked unknown for reconciliation to remove: %v", row.ID, pauseErr)
	}
}

// resume answers POST /sandboxes/{id}/resume: 201 with the sandbox once it
// runs again, 409 when it is not paused.
func (s *Service) resume(w http.ResponseWriter, r *http.Request, id string) {
	var request resumeRequest
	if !readJSON(w, r, &request) {
		s.fail(w, ProfileE2B, http.StatusBadRequest, "invalid resume request body")
		return
	}
	seconds := min(int64(defaultResumeTimeout), int64(s.cfg.MaxTTL/time.Second))
	if request.Timeout != nil {
		seconds = *request.Timeout
	}
	ttl, ok := s.ttl(seconds)
	if !ok {
		s.fail(w, ProfileE2B, http.StatusBadRequest, fmt.Sprintf("timeout must be between 1 and %d seconds", int64(s.cfg.MaxTTL/time.Second)))
		return
	}
	if request.Memory != nil && !*request.Memory {
		s.refuse(w, refusePauseFilesystem)
		return
	}
	if !s.pausable(w, r, id) {
		return
	}
	s.resumeSandbox(w, r, id, ttl, request.AutoPause)
}

// resumeSandbox resumes paused sandbox id for ttl and answers 201 with it;
// autoPause, when set, replaces the sandbox's choice. The caller checked
// that id is a present e2b sandbox on the local worker.
func (s *Service) resumeSandbox(w http.ResponseWriter, r *http.Request, id string, ttl time.Duration, autoPause *bool) {
	row, err := s.resumeRow(r.Context(), id, ttl, autoPause)
	var ref *refusal
	switch {
	case err == nil:
		jsonResponse(w, http.StatusCreated, s.e2bResponse(row))
	case errors.As(err, &ref):
		s.writeRefusal(w, ProfileE2B, ref)
	case errors.Is(err, sql.ErrNoRows):
		s.fail(w, ProfileE2B, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
	case errors.Is(err, errResumeRunning):
		s.fail(w, ProfileE2B, http.StatusConflict, fmt.Sprintf("sandbox %q is already running", id))
	default:
		s.fail(w, ProfileE2B, http.StatusConflict, fmt.Sprintf("sandbox %q is being paused or resumed", id))
	}
}

var (
	// errResumeRunning is the resume of a sandbox that runs and is idle.
	errResumeRunning = errors.New("sandbox is already running")
	// errResumeBusy is the resume of a sandbox being paused or resumed, or
	// busy otherwise.
	errResumeBusy = errors.New("sandbox is being paused or resumed")
)

// resumeRow resumes paused sandbox id for ttl, the one resume path of
// resume, connect and an autoResume wake; autoPause, when set, replaces
// the sandbox's choice. It returns the running row, or sql.ErrNoRows,
// errResumeRunning, errResumeBusy or the *refusal to answer (draining,
// capacity, memory floor, closing, failed). The caller checked that id is
// a present e2b sandbox on the local worker.
func (s *Service) resumeRow(ctx context.Context, id string, ttl time.Duration, autoPause *bool) (store.Row, error) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return store.Row{}, &refusal{status: http.StatusServiceUnavailable, message: "service closing", code: refusalServiceClosing}
	}
	row, err := s.ledger.Get(ctx, id)
	switch {
	case err != nil || released(row):
		s.mu.Unlock()
		return store.Row{}, sql.ErrNoRows
	case row.State == "running" && s.busy[id] == nil:
		s.mu.Unlock()
		return store.Row{}, errResumeRunning
	case row.State != "paused" || s.busy[id] != nil:
		s.mu.Unlock()
		return store.Row{}, errResumeBusy
	}
	// Only the resume of a paused sandbox is refused while draining or
	// full; the answers above stay what they are outside drain mode.
	if s.draining {
		s.mu.Unlock()
		return store.Row{}, errDraining
	}
	if s.cfg.MaxPaused > 0 {
		running, _, err := s.localPlaces(ctx)
		if err != nil {
			s.mu.Unlock()
			return store.Row{}, stateUnavailable
		}
		if running >= s.cfg.MaxVMs {
			s.mu.Unlock()
			return store.Row{}, &refusal{status: http.StatusConflict, message: "sandbox capacity exhausted: the local worker runs -max-vms sandboxes", code: refusalCapacity}
		}
	}
	if err := s.setState(ctx, id, "resuming"); err != nil {
		s.mu.Unlock()
		return store.Row{}, stateUnavailable
	}
	s.markBusy(id)
	s.lifecycle.Add(1)
	s.mu.Unlock()
	defer s.lifecycle.Done()

	ctx = context.WithoutCancel(ctx)
	resumeCtx, cancel := context.WithTimeout(ctx, workerSlowTimeout)
	resumeErr := s.pauser.Resume(resumeCtx, id)
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearBusy(id)
	if resumeErr != nil {
		log.Printf("sandbox %s: resume failed: %v", id, resumeErr)
		if _, err := s.ledger.Transition(ctx, id, "resuming", "paused", row.Ends, row.AutoPause); err != nil {
			log.Printf("sandbox %s: record failed resume: %v", id, err)
		}
		switch {
		case errors.Is(resumeErr, vm.ErrMemoryPressure):
			return store.Row{}, &refusal{status: http.StatusServiceUnavailable, message: "worker host memory is below its floor; retry later", code: refusalMemoryFloor}
		case errors.Is(resumeErr, vm.ErrNotPaused):
			return store.Row{}, &refusal{status: http.StatusConflict, message: fmt.Sprintf("sandbox %q is not paused", id)}
		default:
			return store.Row{}, &refusal{status: http.StatusServiceUnavailable, message: "sandbox resume failed", code: refusalLaunchFailed}
		}
	}
	if autoPause != nil {
		row.AutoPause = *autoPause
	}
	row.State, row.Ends = "running", time.Now().UTC().Add(ttl)
	running, err := s.ledger.Transition(ctx, id, "resuming", "running", row.Ends, row.AutoPause)
	if err != nil || !running {
		// The row stays resuming and settled: reconciliation destroys the VM.
		log.Printf("sandbox %s: record resume: %v (row moved: %t)", id, err, !running)
		return store.Row{}, stateUnavailable
	}
	s.indexSigner(id)
	// Leases minted before the pause stay capped at the sandbox's lifetime.
	s.capTunnelLeases(id, row.Ends)
	return row, nil
}
