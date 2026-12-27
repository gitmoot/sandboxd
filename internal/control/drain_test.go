package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gitmoot/sandboxd/internal/vm"
)

func expectDraining(t *testing.T, got *httptest.ResponseRecorder, what string) {
	t.Helper()
	if got.Code != http.StatusServiceUnavailable || got.Header().Get("X-Sandboxd-Refusal") != "draining" || got.Header().Get("Retry-After") != "30" {
		t.Fatalf("%s while draining: %d refusal=%q retry-after=%q body=%q", what, got.Code, got.Header().Get("X-Sandboxd-Refusal"), got.Header().Get("Retry-After"), got.Body.String())
	}
}

// TestDrainRefusesStrictCreateBeforeAllocating: once draining, a strict
// create answers the contract's 503 with a plain-text body, and nothing was
// started or reserved; capacity reports the drain.
func TestDrainRefusesStrictCreateBeforeAllocating(t *testing.T) {
	driver := &fakeDriver{instances: make(map[string]vm.Instance)}
	s := openService(t, driver)
	if readCapacity(t, s).Draining {
		t.Fatal("capacity reports draining before Drain")
	}
	s.Drain()
	s.Drain() // idempotent
	got := request(t, s, http.MethodPost, "/sandboxes", createBody("job-A", 1))
	expectDraining(t, got, "strict create")
	if body := got.Body.String(); body != "draining: sandboxd is restarting; retry later\n" {
		t.Fatalf("strict draining body = %q", body)
	}
	if len(driver.instances) != 0 {
		t.Fatalf("a refused create started VMs: %v", driver.instances)
	}
	report := readCapacity(t, s)
	if !report.Draining || report.UsedSlots != 0 || report.FreeSlots != 1 {
		t.Fatalf("capacity while draining: %+v", report)
	}
}

// TestDrainRefusesE2BCreateAndResumeButServesTheRest: an e2b create and the
// resume of a paused sandbox (directly or through connect) are refused with
// the contract's 503 in E2B's JSON shape; the paused sandbox stays paused
// and every other route keeps working.
func TestDrainRefusesE2BCreateAndResumeButServesTheRest(t *testing.T) {
	driver := newPausingDriver()
	s := openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), driver, mixedConfig(e2bBase, 3))
	running := createE2B(t, s, map[string]any{"templateID": "base"}).ID
	paused := createE2B(t, s, map[string]any{"templateID": "base"}).ID
	expectStatus(t, s, http.MethodPost, "/sandboxes/"+paused+"/pause", nil, http.StatusNoContent)
	s.Drain()

	got := request(t, s, http.MethodPost, "/v2/sandboxes", map[string]any{"templateID": "base"})
	expectDraining(t, got, "e2b create")
	var body e2bError
	if err := json.Unmarshal(got.Body.Bytes(), &body); err != nil || body != (e2bError{Code: 503, Message: "draining: sandboxd is restarting; retry later"}) {
		t.Fatalf("e2b draining body = %q (%v)", got.Body.String(), err)
	}
	got = request(t, s, http.MethodPost, "/sandboxes/"+paused+"/resume", nil)
	expectDraining(t, got, "resume")
	got = request(t, s, http.MethodPost, "/v2/sandboxes/"+paused+"/connect", map[string]any{"timeout": 60})
	expectDraining(t, got, "connect of a paused sandbox")
	if described := describedSandbox(t, s, paused); described.State != "paused" {
		t.Fatalf("paused sandbox after refused resumes: %+v", described)
	}

	// The rest still works: connect to a running sandbox, pause, kill.
	expectStatus(t, s, http.MethodPost, "/v2/sandboxes/"+running+"/connect", map[string]any{"timeout": 60}, http.StatusOK)
	expectStatus(t, s, http.MethodPost, "/sandboxes/"+running+"/pause", nil, http.StatusNoContent)
	expectStatus(t, s, http.MethodDelete, "/sandboxes/"+running, nil, http.StatusNoContent)
	expectStatus(t, s, http.MethodDelete, "/sandboxes/"+paused, nil, http.StatusNoContent)
}

// TestRefusalCodesNameTheCause: a client branches on X-Sandboxd-Refusal, so
// each retryable or definite refusal of a create names its cause: a full
// instance (capacity), a VM start that failed (launch-failed); the strict
// bodies keep their historical text.
func TestRefusalCodesNameTheCause(t *testing.T) {
	driver := &fakeDriver{instances: make(map[string]vm.Instance)}
	s := openService(t, driver)
	expectStatus(t, s, http.MethodPost, "/sandboxes", createBody("job-A", 1), http.StatusCreated)
	full := request(t, s, http.MethodPost, "/sandboxes", createBody("job-B", 1))
	if full.Code != http.StatusConflict || full.Header().Get("X-Sandboxd-Refusal") != "capacity" {
		t.Fatalf("create on a full instance: %d %v %s", full.Code, full.Header(), full.Body.String())
	}

	failing := &fakeDriver{instances: make(map[string]vm.Instance), createError: errors.New("boot failed")}
	s = openService(t, failing)
	got := request(t, s, http.MethodPost, "/sandboxes", createBody("job-C", 1))
	if got.Code != http.StatusServiceUnavailable || got.Header().Get("X-Sandboxd-Refusal") != "launch-failed" || got.Body.String() != "sandbox state unavailable\n" {
		t.Fatalf("create whose VM start failed: %d %v %q", got.Code, got.Header(), got.Body.String())
	}
}

// TestLaunchRefusalAnswers: every error launch returns becomes one status,
// code and body per profile; the strict bodies keep their historical shape.
func TestLaunchRefusalAnswers(t *testing.T) {
	s := openService(t, &fakeDriver{instances: make(map[string]vm.Instance)})
	const unavailable = "sandbox state unavailable"
	for _, c := range []struct {
		name       string
		err        error
		status     int
		code       string
		retryAfter string
		message    string
		strictText bool
	}{
		{"no worker", fmt.Errorf("place: %w", errNoWorker), 503, "worker-unavailable", "", unavailable, true},
		{"failed start", fmt.Errorf("%w: boot failed", errLaunch), 503, "launch-failed", "", unavailable, true},
		{"ledger", errors.New("database is locked"), 503, "state-unavailable", "", unavailable, true},
		{"draining", errDraining, 503, "draining", "30", "draining: sandboxd is restarting; retry later", true},
		{"memory floor", errMemoryFloor, 503, "memory-floor", "", "worker host memory is below its floor; retry later", false},
		{"uncoded", &refusal{status: http.StatusConflict, message: "volume is attached to another sandbox"}, 409, "", "", "volume is attached to another sandbox", false},
	} {
		for _, profile := range []Profile{ProfileStrict, ProfileE2B} {
			got := httptest.NewRecorder()
			s.writeRefusal(got, profile, launchRefusal(c.err))
			want := fmt.Sprintf("{\"code\":%d,\"message\":%q}\n", c.status, c.message)
			if profile == ProfileStrict && c.strictText {
				want = c.message + "\n"
			}
			if got.Code != c.status || got.Header().Get("X-Sandboxd-Refusal") != c.code || got.Header().Get("Retry-After") != c.retryAfter || got.Body.String() != want {
				t.Errorf("%s, %s: %d %v %q, want %d %q %q", c.name, profile, got.Code, got.Header(), got.Body.String(), c.status, c.code, want)
			}
		}
	}
}

// TestE2BRefusalsNameTheCause: the routes that start an e2b sandbox name
// the cause of every 503, also when it lies outside the launch itself.
func TestE2BRefusalsNameTheCause(t *testing.T) {
	expect := func(what, code string, got *httptest.ResponseRecorder) {
		t.Helper()
		if got.Code != http.StatusServiceUnavailable || got.Header().Get("X-Sandboxd-Refusal") != code {
			t.Errorf("%s: %d %v %s, want 503 %s", what, got.Code, got.Header(), got.Body.String(), code)
		}
	}
	driver := newPausingDriver()
	s := openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), driver, mixedConfig(e2bBase, 2))
	id := createE2B(t, s, map[string]any{"templateID": "base"}).ID
	driver.pauseError = errors.New("snapshot failed")
	expect("failed pause", "pause-failed", request(t, s, http.MethodPost, "/sandboxes/"+id+"/pause", nil))
	driver.pauseError = nil

	// The driver pauses the VM, but the ledger cannot record it.
	unrecorded := newPausingDriver()
	unrecorded.entered, unrecorded.release = make(chan struct{}, 1), make(chan struct{})
	u := openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), unrecorded, mixedConfig(e2bBase, 1))
	lost := createE2B(t, u, map[string]any{"templateID": "base"}).ID
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() { answer <- request(t, u, http.MethodPost, "/sandboxes/"+lost+"/pause", nil) }()
	<-unrecorded.entered
	u.mu.Lock()
	err := u.setState(t.Context(), lost, "unknown")
	u.mu.Unlock()
	close(unrecorded.release)
	if err != nil {
		t.Fatal(err)
	}
	expect("pause the ledger did not record", "state-unavailable", <-answer)

	expectStatus(t, s, http.MethodPost, "/sandboxes/"+id+"/pause", nil, http.StatusNoContent)
	driver.mu.Lock()
	driver.listError = errors.New("worker offline")
	driver.mu.Unlock()
	expect("resume of an unobservable sandbox", "state-unavailable", request(t, s, http.MethodPost, "/sandboxes/"+id+"/resume", nil))
	expect("connect to an unobservable sandbox", "state-unavailable", request(t, s, http.MethodPost, "/v2/sandboxes/"+id+"/connect", map[string]any{}))
	driver.mu.Lock()
	driver.listError = nil
	driver.mu.Unlock()
	setClosing := func(closing bool) {
		s.mu.Lock()
		s.closing = closing
		s.mu.Unlock()
	}
	setClosing(true)
	closing := request(t, s, http.MethodPost, "/sandboxes/"+id+"/resume", nil)
	setClosing(false)
	expect("resume while closing", "service-closing", closing)

	withVolumes, _, volumes := openVolumes(t, 1)
	volumes.err = errors.New("disk on fire")
	expect("create when volumes cannot be read", "state-unavailable", request(t, withVolumes, http.MethodPost, "/v2/sandboxes",
		json.RawMessage(`{"templateID":"base","volumeMounts":[{"name":"data","path":"/data"}]}`)))

	// envd refuses its /init: the started sandbox is destroyed.
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	defer guest.Close()
	broken := &wakeDriver{pausingDriver: newPausingDriver(), guest: guest.Listener.Addr().String()}
	s = openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), broken, mixedConfig(e2bBase, 1))
	expect("create whose envd fails", "launch-failed", request(t, s, http.MethodPost, "/v2/sandboxes", map[string]any{"templateID": "base"}))
}

// TestDrainKeepsResumeAnswersForNonPausedSandboxes: draining refuses only the
// resume of a paused sandbox; a running one still answers 409, and a failed
// resume names launch-failed.
func TestDrainKeepsResumeAnswersForNonPausedSandboxes(t *testing.T) {
	driver := newPausingDriver()
	s := openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), driver, mixedConfig(e2bBase, 2))
	running := createE2B(t, s, map[string]any{"templateID": "base"}).ID
	paused := createE2B(t, s, map[string]any{"templateID": "base"}).ID
	expectStatus(t, s, http.MethodPost, "/sandboxes/"+paused+"/pause", nil, http.StatusNoContent)
	driver.resumeError = errors.New("restore failed")
	got := request(t, s, http.MethodPost, "/sandboxes/"+paused+"/resume", nil)
	if got.Code != http.StatusServiceUnavailable || got.Header().Get("X-Sandboxd-Refusal") != "launch-failed" {
		t.Fatalf("failed resume: %d %v", got.Code, got.Header())
	}
	s.Drain()
	expectStatus(t, s, http.MethodPost, "/sandboxes/"+running+"/resume", nil, http.StatusConflict)
	expectDraining(t, request(t, s, http.MethodPost, "/sandboxes/"+paused+"/resume", nil), "resume of a paused sandbox")
}
