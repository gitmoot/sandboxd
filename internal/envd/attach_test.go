package envd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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
// from the offsets it was given, or fails with err.
type attachGuestFixture struct {
	guestFixture
	err  error
	got  vm.Attachment
	ran  vm.Command
	runs int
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
	return 5, nil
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
		{"Connect", `{"process":{"tag":"gone"}}`, vm.ErrUnknownTag, "not_found"},
		{"Connect", `{"process":{"tag":"job-1"},"stdoutOffset":1}`, vm.ErrOutputDropped, "out_of_range"},
		{"Connect", `{"process":{"tag":"job-1"},"stdoutOffset":99}`, vm.ErrOffsetBeyondEnd, "out_of_range"},
		{"Start", `{"process":{"cmd":"/bin/echo"},"tag":"job-1"}`, vm.ErrTagInUse, "already_exists"},
		{"Start", `{"process":{"cmd":"/bin/echo"},"tag":"job-9"}`, vm.ErrTooManyTags, "resource_exhausted"},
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

// Daemon shutdown (Closing) detaches a running stream: the command is not
// cancelled, the stream ends without an end event, and the sandbox is kept.
func TestClosingDetachesStreamAndKeepsSandbox(t *testing.T) {
	guest := &detachGuestFixture{started: make(chan struct{})}
	auth := abortRecorder{calls: make(chan string, 1)}
	closing := make(chan struct{})
	h := &Handler{Driver: guest, Authorizer: auth, GatewayHost: "mac.private.test", Closing: closing}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, processRequest(context.Background(), "Start", `{"process":{"cmd":"/bin/sleep"},"tag":"job-1"}`))
		close(done)
	}()
	<-guest.started
	close(closing)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("closing did not end the stream")
	}
	if guest.cause != vm.ErrDetached {
		t.Fatalf("run ended with cause %v, not a detach", guest.cause)
	}
	if len(auth.calls) != 0 {
		t.Fatal("daemon shutdown aborted the sandbox")
	}
	events, end := streamEvents(t, w.Body.Bytes())
	if len(events) != 1 || events[0]["start"] == nil || !bytes.Contains(end, []byte(`"unavailable"`)) || !bytes.Contains(end, []byte("process.Process/Connect")) {
		t.Fatalf("events=%v end=%s", events, end)
	}
}
