package envd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/sandboxd/internal/guestagent"
	"github.com/gitmoot/sandboxd/internal/vm"
)

func processRequest(ctx context.Context, route, payload string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://mac.private.test/process.Process/"+route, bytes.NewReader(framed(0, []byte(payload)))).WithContext(ctx)
	r.Header.Set("X-Access-Token", "job-capability")
	r.Header.Set("E2b-Sandbox-Id", "sandboxd-a1")
	r.Header.Set("E2b-Sandbox-Port", "49983")
	r.Header.Set("Content-Type", connectMediaType)
	r.Header.Set("connect-protocol-version", "1")
	return r
}

// streamEvents reads a process stream: its events, then its end frame.
func streamEvents(t *testing.T, body []byte) ([]map[string]json.RawMessage, []byte) {
	t.Helper()
	reader := bytes.NewReader(body)
	var events []map[string]json.RawMessage
	for {
		flag, payload := nextFrame(t, reader)
		if flag == 2 {
			if reader.Len() != 0 {
				t.Fatalf("bytes after the end frame")
			}
			return events, payload
		}
		var wrapper struct {
			Event map[string]json.RawMessage `json:"event"`
		}
		if err := json.Unmarshal(payload, &wrapper); err != nil {
			t.Fatal(err)
		}
		events = append(events, wrapper.Event)
	}
}

// attachGuestFixture keeps one tagged command: Attach replays its output
// from the offsets it was given, or fails with err; with replaced it first
// replays, then ends as a newer attach would end it.
type attachGuestFixture struct {
	guestFixture
	err      error
	replaced bool
	got      vm.Attachment
	ran      vm.Command
	runs     int
}

// Attachable fails only as a guest without the attach feature does.
func (g *attachGuestFixture) Attachable(context.Context, string) error {
	if errors.Is(g.err, vm.ErrAttachUnsupported) {
		return g.err
	}
	return nil
}

func (g *attachGuestFixture) Run(_ context.Context, _ string, command vm.Command, stdout, _ io.Writer) (int, error) {
	g.ran, g.runs = command, g.runs+1
	if g.err != nil {
		return 0, g.err
	}
	command.OnStart(123)
	_, _ = stdout.Write([]byte("ready\n"))
	return 0, nil
}

func (g *attachGuestFixture) Attach(_ context.Context, id string, attachment vm.Attachment, stdout, stderr io.Writer) (int, error) {
	if id != "sandboxd-a1" {
		panic("incorrect sandbox")
	}
	g.got = attachment
	if g.err != nil {
		return 0, g.err
	}
	attachment.OnStart(123)
	_, _ = stdout.Write([]byte("0123456789")[attachment.StdoutOffset:])
	_, _ = stderr.Write([]byte("abc")[attachment.StderrOffset:])
	if g.replaced {
		return 0, fmt.Errorf("guest: %w", guestagent.ErrReplaced)
	}
	return 5, nil
}

// A stream replaced by a newer Connect for its tag ends with "aborted"
// after the output it delivered; the process and the sandbox are kept.
func TestGuestConnectReplacedKeepsSandbox(t *testing.T) {
	guest := &attachGuestFixture{replaced: true}
	auth := abortRecorder{calls: make(chan string, 1)}
	h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test"}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, processRequest(context.Background(), "Connect", `{"process":{"tag":"job-1"}}`))
	events, end := streamEvents(t, w.Body.Bytes())
	var terminal struct {
		Error struct{ Code string } `json:"error"`
	}
	if err := json.Unmarshal(end, &terminal); err != nil || terminal.Error.Code != "aborted" || len(events) != 3 || events[0]["start"] == nil || events[1]["data"] == nil {
		t.Fatalf("events=%v end=%s", events, end)
	}
	if len(auth.calls) != 0 {
		t.Fatal("a replaced stream aborted the sandbox")
	}
}

// goneWriter is a response whose client went away: every write fails.
type goneWriter struct{ header http.Header }

func (w *goneWriter) Header() http.Header       { return w.header }
func (w *goneWriter) Write([]byte) (int, error) { return 0, errors.New("client gone") }
func (w *goneWriter) WriteHeader(int)           {}
func (w *goneWriter) Flush()                    {}

// A replaced stream keeps the sandbox even with its client gone and its
// request ended.
func TestGuestConnectReplacedWithClientGoneKeepsSandbox(t *testing.T) {
	guest := &attachGuestFixture{replaced: true}
	auth := abortRecorder{calls: make(chan string, 1)}
	h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.ServeHTTP(&goneWriter{header: http.Header{}}, processRequest(ctx, "Connect", `{"process":{"tag":"job-1"}}`))
	if guest.got.Tag != "job-1" {
		t.Fatal("the stream never reached the guest")
	}
	if len(auth.calls) != 0 {
		t.Fatal("a replaced stream aborted the sandbox")
	}
}

// blockedGuest attaches streams that write one chunk of output when told to
// and end, as the real client does, with the writer's own error.
type blockedGuest struct {
	guestFixture
	attached chan chan struct{} // per Attach, once started: close it to write
	lost     bool               // Attach then ends with ErrIsolationLost instead
}

func (g *blockedGuest) Attachable(context.Context, string) error { return nil }

func (g *blockedGuest) Attach(_ context.Context, _ string, attachment vm.Attachment, stdout, _ io.Writer) (int, error) {
	attachment.OnStart(123)
	write := make(chan struct{})
	g.attached <- write
	<-write
	if g.lost {
		return 0, vm.ErrIsolationLost
	}
	_, err := stdout.Write([]byte("0123456789"))
	return 0, err
}

// A stream whose output cannot be written destroys the sandbox, unless a
// newer stream took its command over meanwhile, whether that one still runs
// or already ended. A stream of another tag takes nothing over, and a lost
// firewall destroys the sandbox in any case.
func TestGuestOutputFailureAfterTakeoverKeepsSandbox(t *testing.T) {
	for _, c := range []struct {
		name       string
		newer      string // the tag of the newer stream
		newerEnded bool
		lost       bool // the firewall, once the newer stream ended
		aborts     int
	}{
		{"no newer stream", "", false, false, 1},
		{"another command", "job-2", false, false, 1},
		{"taken over", "job-1", false, false, 0},
		{"taken over by a stream that ended", "job-1", true, false, 0},
		{"taken over, then the firewall is lost", "job-1", true, true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			guest := &blockedGuest{attached: make(chan chan struct{})}
			auth := abortRecorder{calls: make(chan string, 2)}
			h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test"}
			connect := func(w http.ResponseWriter, tag string) (write, ended chan struct{}) {
				ended = make(chan struct{})
				go func() {
					defer close(ended)
					h.ServeHTTP(w, processRequest(context.Background(), "Connect", `{"process":{"tag":"`+tag+`"}}`))
				}()
				return <-guest.attached, ended
			}
			oldWrite, oldEnded := connect(&goneWriter{header: http.Header{}}, "job-1")
			finishNewer := func() {}
			if c.newer != "" {
				answer := httptest.NewRecorder()
				write, ended := connect(answer, c.newer)
				finishNewer = sync.OnceFunc(func() {
					close(write)
					<-ended
					if _, end := streamEvents(t, answer.Body.Bytes()); string(end) != "{}" {
						t.Errorf("newer stream ended with %s", end)
					}
				})
			}
			if c.newerEnded {
				finishNewer()
			}
			guest.lost = c.lost
			close(oldWrite)
			<-oldEnded
			if len(auth.calls) != c.aborts {
				t.Errorf("%d aborts, want %d", len(auth.calls), c.aborts)
			}
			finishNewer()
			if len(h.holders) != 0 {
				t.Errorf("holders left: %v", h.holders)
			}
		})
	}
}

func TestGuestConnectReattachesByTagFromOffsets(t *testing.T) {
	guest := &attachGuestFixture{}
	auth := abortRecorder{calls: make(chan string, 1)}
	h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test"}
	w := httptest.NewRecorder()
	// Routes sends Connect to the guest handler, as it does Start.
	Routes(h, nil, http.NotFoundHandler()).ServeHTTP(w, processRequest(context.Background(), "Connect", `{"process":{"tag":"job-1"},"stdoutOffset":6,"stderrOffset":1}`))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != connectMediaType {
		t.Fatalf("status=%d type=%q body=%q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	if guest.got.Tag != "job-1" || guest.got.StdoutOffset != 6 || guest.got.StderrOffset != 1 {
		t.Fatalf("attachment = %+v", guest.got)
	}
	events, end := streamEvents(t, w.Body.Bytes())
	if string(end) != "{}" || len(events) != 4 {
		t.Fatalf("events=%v end=%s", events, end)
	}
	var start struct {
		PID int    `json:"pid"`
		Tag string `json:"tag"`
	}
	var stdout, stderr struct {
		Stdout []byte `json:"stdout"`
		Stderr []byte `json:"stderr"`
	}
	var exit struct {
		ExitCode int  `json:"exitCode"`
		Exited   bool `json:"exited"`
	}
	for i, target := range []any{&start, &stdout, &stderr, &exit} {
		key := [...]string{"start", "data", "data", "end"}[i]
		if err := json.Unmarshal(events[i][key], target); err != nil {
			t.Fatalf("event %d (%s): %v", i, key, err)
		}
	}
	if start.PID != 123 || start.Tag != "job-1" || string(stdout.Stdout) != "6789" || string(stderr.Stderr) != "bc" || exit.ExitCode != 5 || !exit.Exited {
		t.Fatalf("start=%+v stdout=%q stderr=%q end=%+v", start, stdout.Stdout, stderr.Stderr, exit)
	}
	if len(auth.calls) != 0 {
		t.Fatal("a completed connect aborted the sandbox")
	}
}

func TestGuestConnectUnsupportedIsNotImplemented(t *testing.T) {
	for name, driver := range map[string]Guest{
		"driver without attach": &guestFixture{},
		"guest image too old":   &attachGuestFixture{err: fmt.Errorf("worker w1: %w", vm.ErrAttachUnsupported)},
	} {
		auth := abortRecorder{calls: make(chan string, 1)}
		h := &Handler{Driver: driver, Authorizer: auth, GatewayHost: "mac.private.test"}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, processRequest(context.Background(), "Connect", `{"process":{"tag":"job-1"}}`))
		if w.Code != http.StatusNotImplemented || !bytes.Contains(w.Body.Bytes(), []byte("rebuild its image")) || len(auth.calls) != 0 {
			t.Fatalf("%s: status=%d body=%q aborts=%d", name, w.Code, w.Body.String(), len(auth.calls))
		}
	}
}

// A refused tag operation ends the stream with its connect code and keeps
// the sandbox.
func TestGuestTagRefusalsKeepSandbox(t *testing.T) {
	for _, tc := range []struct {
		route, payload string
		err            error
		code           string
	}{
		{"Connect", `{"process":{"tag":"gone"}}`, guestagent.ErrUnknownTag, "not_found"},
		{"Connect", `{"process":{"tag":"job-1"},"stdoutOffset":1}`, guestagent.ErrOutputDropped, "out_of_range"},
		{"Connect", `{"process":{"tag":"job-1"},"stdoutOffset":99}`, guestagent.ErrOffsetBeyondEnd, "out_of_range"},
		{"Start", `{"process":{"cmd":"/bin/echo"},"tag":"job-1"}`, guestagent.ErrTagInUse, "already_exists"},
		{"Start", `{"process":{"cmd":"/bin/echo"},"tag":"job-9"}`, guestagent.ErrTooManyTags, "resource_exhausted"},
		{"Start", `{"process":{"cmd":"/bin/echo"},"tag":"job-1"}`, vm.ErrAttachUnsupported, "unimplemented"},
	} {
		auth := abortRecorder{calls: make(chan string, 1)}
		h := &Handler{Driver: &attachGuestFixture{err: fmt.Errorf("guest: %w", tc.err)}, Authorizer: auth, GatewayHost: "mac.private.test"}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, processRequest(context.Background(), tc.route, tc.payload))
		if w.Code != http.StatusOK {
			t.Fatalf("%s %v: status %d %q", tc.route, tc.err, w.Code, w.Body.String())
		}
		events, end := streamEvents(t, w.Body.Bytes())
		var terminal struct {
			Error struct{ Code string } `json:"error"`
		}
		if err := json.Unmarshal(end, &terminal); err != nil || len(events) != 0 || terminal.Error.Code != tc.code {
			t.Fatalf("%s %v: events=%v end=%s", tc.route, tc.err, events, end)
		}
		if len(auth.calls) != 0 {
			t.Fatalf("%s %v aborted the sandbox", tc.route, tc.err)
		}
	}
}

func TestGuestTagValidation(t *testing.T) {
	for _, tc := range []struct{ route, payload string }{
		{"Connect", `{"process":{"pid":12}}`},
		{"Connect", `{"process":{"tag":"job-1","pid":12}}`},
		{"Connect", `{"process":{"tag":"Job_1"}}`},
		{"Connect", `{"process":{"tag":"job-1"},"stdoutOffset":-1}`},
		{"Start", `{"process":{"cmd":"/bin/echo"},"tag":"Job_1"}`},
	} {
		guest := &attachGuestFixture{}
		h := &Handler{Driver: guest, Authorizer: allowedSandbox{}, GatewayHost: "mac.private.test"}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, processRequest(context.Background(), tc.route, tc.payload))
		if w.Code != http.StatusBadRequest || guest.runs != 0 || guest.got.Tag != "" {
			t.Fatalf("%s %s: status=%d", tc.route, tc.payload, w.Code)
		}
	}
}

// Start passes its tag to the guest and reports it in the start event; an
// untagged start event stays exactly {"pid": N}.
func TestGuestStartTag(t *testing.T) {
	for tag, want := range map[string]string{"job-1": `{"pid":123,"tag":"job-1"}`, "": `{"pid":123}`} {
		guest := &attachGuestFixture{}
		h := &Handler{Driver: guest, Authorizer: allowedSandbox{}, GatewayHost: "mac.private.test"}
		payload := `{"process":{"cmd":"/bin/echo"}}`
		if tag != "" {
			payload = `{"process":{"cmd":"/bin/echo"},"tag":"` + tag + `"}`
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, processRequest(context.Background(), "Start", payload))
		events, end := streamEvents(t, w.Body.Bytes())
		if guest.ran.Tag != tag || string(end) != "{}" || len(events) == 0 || string(events[0]["start"]) != want {
			t.Fatalf("tag %q: command tag %q, events %v", tag, guest.ran.Tag, events)
		}
	}
}

// detachGuestFixture runs until its context ends and records the cause.
type detachGuestFixture struct {
	guestFixture
	started chan struct{}
	cause   error
}

func (g *detachGuestFixture) Run(ctx context.Context, _ string, command vm.Command, _, _ io.Writer) (int, error) {
	command.OnStart(123)
	close(g.started)
	<-ctx.Done()
	g.cause = context.Cause(ctx)
	return 0, ctx.Err()
}

// Detach ends a running stream: the command is not cancelled, the stream
// ends without an end event, and the sandbox is kept.
func TestDetachEndsStreamAndKeepsSandbox(t *testing.T) {
	guest := &detachGuestFixture{started: make(chan struct{})}
	auth := abortRecorder{calls: make(chan string, 1)}
	h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test"}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, processRequest(context.Background(), "Start", `{"process":{"cmd":"/bin/sleep"},"tag":"job-1"}`))
		close(done)
	}()
	<-guest.started
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.Detach(ctx)
	select {
	case <-done:
	default:
		t.Fatal("Detach returned before the stream ended")
	}
	if guest.cause != guestagent.ErrDetached {
		t.Fatalf("run ended with cause %v, not a detach", guest.cause)
	}
	if len(auth.calls) != 0 {
		t.Fatal("daemon shutdown aborted the sandbox")
	}
	events, end := streamEvents(t, w.Body.Bytes())
	if len(events) != 1 || events[0]["start"] == nil || !bytes.Contains(end, []byte(`"unavailable"`)) || !bytes.Contains(end, []byte("process.Process/Connect")) {
		t.Fatalf("events=%v end=%s", events, end)
	}
	// A request after Detach gets the same answer without reaching the guest.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, processRequest(context.Background(), "Start", `{"process":{"cmd":"/bin/sleep"}}`))
	if events, end := streamEvents(t, w.Body.Bytes()); len(events) != 0 || !bytes.Contains(end, []byte(`"unavailable"`)) {
		t.Fatalf("after detach: events=%v end=%s", events, end)
	}
}

// lostGuest loses its VM's isolation while Detach ends its stream.
type lostGuest struct {
	guestFixture
	started chan struct{}
}

func (g *lostGuest) Run(ctx context.Context, _ string, command vm.Command, _, _ io.Writer) (int, error) {
	command.OnStart(123)
	close(g.started)
	<-ctx.Done()
	return 0, vm.ErrIsolationLost
}

// A VM lost during the shutdown's detach is gone: the sandbox is aborted
// and the client is not told that it was kept.
func TestDetachOfALostGuestAborts(t *testing.T) {
	guest := &lostGuest{started: make(chan struct{})}
	auth := abortRecorder{calls: make(chan string, 1)}
	h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test"}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, processRequest(context.Background(), "Start", `{"process":{"cmd":"/bin/sleep"}}`))
	}()
	<-guest.started
	h.Detach(context.Background())
	<-done
	if _, end := streamEvents(t, w.Body.Bytes()); len(auth.calls) != 1 || bytes.Contains(end, []byte("kept")) {
		t.Fatalf("%d aborts, end=%s", len(auth.calls), end)
	}
}

// shutdownGuestFixture: an untagged command runs until release (or its
// context ends), a tagged one until its context ends.
type shutdownGuestFixture struct {
	guestFixture
	started chan struct{}
	release chan struct{}
	causes  chan error
}

func (g *shutdownGuestFixture) Run(ctx context.Context, _ string, command vm.Command, _, _ io.Writer) (int, error) {
	command.OnStart(123)
	g.started <- struct{}{}
	if command.Tag == "" {
		select {
		case <-g.release:
			return 0, nil
		case <-ctx.Done():
		}
	} else {
		<-ctx.Done()
	}
	g.causes <- context.Cause(ctx)
	return 0, ctx.Err()
}

// The daemon's clean exit drains first: a process ending within the grace
// period still delivers its end event, and only streams still open after it
// are detached (sandbox kept) before the connections are closed.
func TestShutdownDrainsBeforeDetaching(t *testing.T) {
	guest := &shutdownGuestFixture{started: make(chan struct{}, 2), release: make(chan struct{}), causes: make(chan error, 2)}
	auth := abortRecorder{calls: make(chan string, 2)}
	h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test"}
	ts := httptest.NewServer(h)
	defer ts.Close()
	draining := make(chan struct{})
	ts.Config.RegisterOnShutdown(func() { close(draining) })
	bodies := make(chan string, 2)
	call := func(payload string) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Start", bytes.NewReader(framed(0, []byte(payload))))
		if err != nil {
			panic(err)
		}
		req.Host = "mac.private.test"
		for key, value := range processRequest(context.Background(), "Start", "").Header {
			req.Header[key] = value
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			bodies <- payload + ": " + err.Error()
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		bodies <- string(body)
	}
	go call(`{"process":{"cmd":"/bin/true"}}`)
	go call(`{"process":{"cmd":"/bin/sleep"},"tag":"job-1"}`)
	<-guest.started
	<-guest.started
	shutdown := make(chan error, 1)
	go func() { shutdown <- Shutdown(ts.Config, h, 300*time.Millisecond) }()
	<-draining
	close(guest.release)
	var untagged, tagged []byte
	for range 2 {
		body := <-bodies
		events, end := streamEvents(t, []byte(body))
		if string(events[0]["start"]) == `{"pid":123}` {
			untagged = end
			if len(events) != 2 || events[1]["end"] == nil {
				t.Fatalf("untagged: events=%v end=%s", events, end)
			}
		} else {
			tagged = end
		}
	}
	if string(untagged) != "{}" || !strings.Contains(string(tagged), `"unavailable"`) {
		t.Fatalf("untagged end=%s tagged end=%s", untagged, tagged)
	}
	if cause := <-guest.causes; cause != guestagent.ErrDetached {
		t.Fatalf("tagged run ended with cause %v, not a detach", cause)
	}
	if err := <-shutdown; err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	if len(auth.calls) != 0 {
		t.Fatal("shutdown aborted a sandbox")
	}
}
