// Package envd serves the small, authenticated E2B guest API Gitmoot uses.
package envd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/sandboxd/internal/guestagent"
	"github.com/gitmoot/sandboxd/internal/vm"
)

const (
	maxStartBytes    = 1 << 20
	maxOutputChunk   = 64 << 10
	defaultMaxUpload = 512 << 20
	defaultMaxOutput = 64 << 20
	connectMediaType = "application/connect+json"
)

// Authorizer checks the sandbox-scoped data-plane capability and live state.
type Authorizer interface {
	Authorize(sandboxID, token string) bool
	Abort(context.Context, string, string) error
}

// ErrRetryable marks a Guest failure that reached no verdict on the guest:
// the worker hosting it was unreachable, lost the stream, or is owned by a
// newer gateway. The data plane answers "unavailable" and keeps the VM; only
// a real guest failure, an output overflow or the caller's own cancellation
// tears it down.
var ErrRetryable = errors.New("guest temporarily unreachable")

// retryable reports an ErrRetryable failure of a request its caller has not
// abandoned. A cancelled request still aborts the VM, since a guest process
// can outlive its disconnected exec.
func retryable(r *http.Request, err error) bool {
	return r.Context().Err() == nil && errors.Is(err, ErrRetryable)
}

// Guest is the part of a VM driver the data plane uses. The gateway passes a
// router that sends each call to the worker owning the sandbox.
type Guest interface {
	CopyIn(ctx context.Context, id, hostPath, guestPath string) error
	Run(ctx context.Context, id string, cmd vm.Command, stdout, stderr io.Writer) (exitCode int, err error)
}

// Handler exposes only file upload, process start and process connect
// (re-attach to a tagged command) for an owned VM.
type Handler struct {
	Driver     Guest
	Authorizer Authorizer
	Domain     string
	// GatewayHost permits E2B's header-routed data plane on one private
	// hostname instead of requiring wildcard sandbox DNS and certificates.
	GatewayHost    string
	MaxUploadBytes int64
	MaxOutputBytes int64

	// detachMu guards detached and closing (closed by Detach); streams
	// counts the process streams running.
	detachMu sync.Mutex
	detached bool
	closing  chan struct{}
	streams  sync.WaitGroup

	// holders is, by tagged command, the stream that attached to it last,
	// until that stream ends. The order is that in which the guest's start
	// frames are handled here, not the guest's own. So an old stream that
	// fails before its successor's start is handled still destroys the
	// sandbox. Of two attaches at the same moment the older may count as the
	// last: if its write fails, it destroys the sandbox; if it ends as
	// replaced, a later failure of the newer keeps the sandbox until its end
	// time.
	holdersMu sync.Mutex
	holders   map[taggedCommand]*eventWriter
}

type taggedCommand struct{ sandbox, tag string }

// hold records stream as command's latest.
func (h *Handler) hold(command taggedCommand, stream *eventWriter) {
	h.holdersMu.Lock()
	defer h.holdersMu.Unlock()
	if h.holders == nil {
		h.holders = make(map[taggedCommand]*eventWriter)
	}
	h.holders[command] = stream
}

// letGo ends stream's hold and reports whether it still had it: false once
// a newer stream took the command over.
func (h *Handler) letGo(command taggedCommand, stream *eventWriter) bool {
	h.holdersMu.Lock()
	defer h.holdersMu.Unlock()
	if h.holders[command] != stream {
		return false
	}
	delete(h.holders, command)
	return true
}

// Detach ends every running process stream without cancelling its
// process: each ends with an "unavailable" error, a tagged command keeps
// running for process.Process/Connect (an untagged one is killed by its
// guest once its connection closes), and the sandbox is kept. A later
// process request is answered the same way. Detach returns once every
// stream ended, or when ctx ends.
func (h *Handler) Detach(ctx context.Context) {
	h.detachMu.Lock()
	if !h.detached {
		h.detached = true
		if h.closing != nil {
			close(h.closing)
		}
	}
	h.detachMu.Unlock()
	ended := make(chan struct{})
	go func() {
		h.streams.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-ctx.Done():
	}
}

// track counts a new process stream and returns the channel Detach closes;
// false once Detach ran.
func (h *Handler) track() (<-chan struct{}, bool) {
	h.detachMu.Lock()
	defer h.detachMu.Unlock()
	if h.detached {
		return nil, false
	}
	if h.closing == nil {
		h.closing = make(chan struct{})
	}
	h.streams.Add(1)
	return h.closing, true
}

// Shutdown stops server as the daemon's clean exit does: open requests get
// grace to finish, so a process that ends within it still delivers its end
// event; then guest (nil when the server has none) detaches the process
// streams still open (waiting up to DetachWait for them to end), and server
// closes every connection left, which it logs. It returns server.Close's
// error.
func Shutdown(server *http.Server, guest *Handler, grace time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if server.Shutdown(ctx) == nil {
		return nil
	}
	if guest != nil {
		detachCtx, cancel := context.WithTimeout(context.Background(), DetachWait)
		guest.Detach(detachCtx)
		cancel()
	}
	log.Printf("closing connections still open after %s", grace)
	return server.Close()
}

// DetachWait bounds how long Shutdown waits for the process streams it
// detached to end before closing their connections.
const DetachWait = 5 * time.Second

// Routes serves the guest data-plane paths with guest and every other path
// with api, so every sandboxd binary splits its single listener the same way.
// envd traffic addressed to an e2b-profile sandbox goes to e2b instead (nil
// when the binary serves no e2b data plane); gitmoot-strict sandboxes are
// routed exactly as before.
func Routes(guest http.Handler, e2b *Proxy, api http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e2b.serve(w, r) {
			return
		}
		if r.URL.Path == "/files" || r.URL.Path == "/process.Process/Start" || r.URL.Path == "/process.Process/Connect" || r.URL.Path == "/health" {
			guest.ServeHTTP(w, r)
			return
		}
		api.ServeHTTP(w, r)
	})
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.Driver == nil || h.Authorizer == nil {
		http.Error(w, "guest service unavailable", http.StatusServiceUnavailable)
		return
	}
	id, ok := sandboxHostID(r.Host, h.Domain)
	if h.GatewayHost != "" && strings.EqualFold(hostName(r.Host), hostName(h.GatewayHost)) {
		headerID := r.Header.Get("E2b-Sandbox-Id")
		if r.Header.Get("E2b-Sandbox-Port") == "49983" && validSandboxID(headerID) {
			id, ok = headerID, true
		}
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	token := r.Header.Get("X-Access-Token")
	if token == "" || !h.Authorizer.Authorize(id, token) {
		if r.URL.Path == "/health" {
			// E2B's edge answers 502 for a sandbox it cannot reach; the
			// SDKs' is_running/isRunning read exactly that as "not running".
			http.Error(w, "sandbox not running", http.StatusBadGateway)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/health":
		// envd's health check: the sandbox is live and the token valid.
		w.WriteHeader(http.StatusNoContent)
	case "/files":
		h.upload(w, r, id, token)
	case "/process.Process/Start":
		h.start(w, r, id, token)
	case "/process.Process/Connect":
		h.connect(w, r, id, token)
	default:
		http.NotFound(w, r)
	}
}

func hostName(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.TrimSuffix(host, ".")
}

func sandboxHostID(host, domain string) (string, bool) {
	host = strings.ToLower(hostName(host))
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return "", false
	}
	prefix := "49983-"
	suffix := "." + domain
	if !strings.HasPrefix(host, prefix) || !strings.HasSuffix(host, suffix) {
		return "", false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(host, prefix), suffix)
	return id, validSandboxID(id)
}

func validSandboxID(id string) bool {
	return id != "" && len(id) <= 128 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

func (h *Handler) upload(w http.ResponseWriter, r *http.Request, id, token string) {
	if r.Method != http.MethodPost || r.URL.Query().Get("username") != "user" || r.Header.Get("Content-Type") != "application/octet-stream" {
		http.Error(w, "invalid upload request", http.StatusBadRequest)
		return
	}
	guestPath := r.URL.Query().Get("path")
	if !safeGuestPath(guestPath) {
		http.Error(w, "invalid guest path", http.StatusBadRequest)
		return
	}
	limit := h.MaxUploadBytes
	if limit <= 0 {
		limit = defaultMaxUpload
	}
	if r.ContentLength > limit {
		http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	file, err := os.CreateTemp("", "sandboxd-upload-*")
	if err != nil {
		http.Error(w, "upload unavailable", http.StatusServiceUnavailable)
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()
	amount, err := io.Copy(file, io.LimitReader(r.Body, limit+1))
	if err != nil {
		http.Error(w, "upload failed", http.StatusBadRequest)
		return
	}
	if amount > limit {
		http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := file.Close(); err != nil {
		http.Error(w, "upload failed", http.StatusServiceUnavailable)
		return
	}
	if err := h.Driver.CopyIn(r.Context(), id, file.Name(), guestPath); err != nil {
		if retryable(r, err) {
			http.Error(w, "guest temporarily unreachable; sandbox kept, retry", http.StatusServiceUnavailable)
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = h.Authorizer.Abort(cleanup, id, token)
		cancel()
		http.Error(w, "guest upload failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "{}")
}

func safeGuestPath(p string) bool {
	if !path.IsAbs(p) || path.Clean(p) != p || !strings.HasPrefix(p, "/home/user/") || strings.ContainsAny(p, ":\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." || part == "." {
			return false
		}
	}
	return true
}

type startRequest struct {
	Process struct {
		Command string            `json:"cmd"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"envs"`
		Dir     string            `json:"cwd"`
	} `json:"process"`
	Stdin bool `json:"stdin"`
	// Tag makes the command re-attachable through process.Process/Connect.
	Tag string `json:"tag"`
}

// connectRequest is E2B's ConnectRequest with sandboxd's per-stream offsets:
// the bytes of each stream the client already received.
type connectRequest struct {
	Process struct {
		Tag *string `json:"tag"`
		PID *uint32 `json:"pid"`
	} `json:"process"`
	StdoutOffset int64 `json:"stdoutOffset"`
	StderrOffset int64 `json:"stderrOffset"`
}

// processFrame checks a process request's connect headers and returns its
// single request frame, or answers 400 and returns false.
func processFrame(w http.ResponseWriter, r *http.Request) (http.Flusher, []byte, bool) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != connectMediaType || r.Header.Get("connect-protocol-version") != "1" {
		http.Error(w, "invalid process request", http.StatusBadRequest)
		return nil, nil, false
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unavailable", http.StatusServiceUnavailable)
		return nil, nil, false
	}
	var header [5]byte
	if _, err := io.ReadFull(r.Body, header[:]); err != nil || header[0] != 0 || binary.BigEndian.Uint32(header[1:]) > maxStartBytes {
		http.Error(w, "invalid process frame", http.StatusBadRequest)
		return nil, nil, false
	}
	payload := make([]byte, int(binary.BigEndian.Uint32(header[1:])))
	if r.ContentLength != int64(5+len(payload)) {
		http.Error(w, "invalid process frame length", http.StatusBadRequest)
		return nil, nil, false
	}
	if _, err := io.ReadFull(r.Body, payload); err != nil {
		http.Error(w, "invalid process frame", http.StatusBadRequest)
		return nil, nil, false
	}
	return flusher, payload, true
}

// decodeOne decodes payload, which must hold exactly one JSON value.
func decodeOne(payload []byte, value any) bool {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	return decoder.Decode(value) == nil && decoder.Decode(new(any)) == io.EOF
}

func (h *Handler) start(w http.ResponseWriter, r *http.Request, id, token string) {
	flusher, payload, ok := processFrame(w, r)
	if !ok {
		return
	}
	var request startRequest
	if !decodeOne(payload, &request) || request.Stdin || strings.TrimSpace(request.Process.Command) == "" || len(request.Process.Args) > 512 || !safeGuestDir(request.Process.Dir) {
		http.Error(w, "invalid process payload", http.StatusBadRequest)
		return
	}
	if request.Tag != "" && !guestagent.ValidTag(request.Tag) {
		http.Error(w, "invalid process tag: use 1-64 characters of [a-z0-9-]", http.StatusBadRequest)
		return
	}
	if len(request.Process.Env) > 256 {
		http.Error(w, "too many environment values", http.StatusBadRequest)
		return
	}
	for key := range request.Process.Env {
		if key == "" || strings.ContainsAny(key, "=\x00") {
			http.Error(w, "invalid environment name", http.StatusBadRequest)
			return
		}
	}
	stream := h.newStream(w, flusher)
	command := vm.Command{Args: append([]string{request.Process.Command}, request.Process.Args...), Dir: request.Process.Dir, Env: request.Process.Env, User: "user", Tag: request.Tag}
	h.stream(r, id, token, stream, request.Tag, func(ctx context.Context, stdout, stderr io.Writer, onStart func(int)) (int, error) {
		command.OnStart = onStart
		return h.Driver.Run(ctx, id, command, stdout, stderr)
	})
}

// connect re-attaches to a tagged command (E2B's process.Process/Connect,
// selected by tag only) and streams the same events as start: start, the
// output after the request's offsets, end.
func (h *Handler) connect(w http.ResponseWriter, r *http.Request, id, token string) {
	flusher, payload, ok := processFrame(w, r)
	if !ok {
		return
	}
	var request connectRequest
	if !decodeOne(payload, &request) {
		http.Error(w, "invalid process payload", http.StatusBadRequest)
		return
	}
	if request.Process.Tag == nil {
		http.Error(w, "connect needs process.tag; connecting by pid is not supported", http.StatusBadRequest)
		return
	}
	tag := *request.Process.Tag
	if request.Process.PID != nil || !guestagent.ValidTag(tag) || request.StdoutOffset < 0 || request.StderrOffset < 0 {
		http.Error(w, "invalid process payload: give only process.tag (1-64 characters of [a-z0-9-]) and non-negative stdoutOffset/stderrOffset", http.StatusBadRequest)
		return
	}
	attacher, ok := h.Driver.(vm.Attacher)
	var err error
	if ok {
		err = attacher.Attachable(r.Context(), id)
	}
	if !ok || errors.Is(err, vm.ErrAttachUnsupported) {
		http.Error(w, vm.ErrAttachUnsupported.Error(), http.StatusNotImplemented)
		return
	}
	// Any other failure to check recurs in Attach, which reports it.
	stream := h.newStream(w, flusher)
	attachment := vm.Attachment{Tag: tag, StdoutOffset: request.StdoutOffset, StderrOffset: request.StderrOffset}
	h.stream(r, id, token, stream, tag, func(ctx context.Context, stdout, stderr io.Writer, onStart func(int)) (int, error) {
		attachment.OnStart = onStart
		return attacher.Attach(ctx, id, attachment, stdout, stderr)
	})
}

// refusals are the tagged-command errors that leave the guest's commands as
// they were: the stream ends with their connect code and the sandbox is
// kept.
var refusals = []struct {
	err     error
	code    string
	message string
}{
	{vm.ErrAttachUnsupported, "unimplemented", vm.ErrAttachUnsupported.Error()},
	{guestagent.ErrUnknownTag, "not_found", "no command with this tag in the sandbox (never started, or its record was freed)"},
	{guestagent.ErrTagInUse, "already_exists", "a command with this tag is still running or its end was not delivered yet; connect to it instead"},
	{guestagent.ErrTooManyTags, "resource_exhausted", "the sandbox keeps its maximum of tagged commands"},
	{guestagent.ErrOutputDropped, "out_of_range", "an offset is below the oldest output still kept for this tag"},
	{guestagent.ErrOffsetBeyondEnd, "out_of_range", "an offset is past the output the process wrote"},
	{guestagent.ErrReplaced, "aborted", "a newer process.Process/Connect stream took over this process, which keeps running; sandbox kept"},
}

func (h *Handler) newStream(w http.ResponseWriter, flusher http.Flusher) *eventWriter {
	limit := h.MaxOutputBytes
	if limit <= 0 {
		limit = defaultMaxOutput
	}
	w.Header().Set("Content-Type", connectMediaType)
	w.Header().Set("connect-protocol-version", "1")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	return &eventWriter{w: w, flush: flusher, outputLimit: limit}
}

// stream runs one guest command through run and writes its events: start
// (with the tag of a tagged command), data and end. Detach ends the run
// with guestagent.ErrDetached: a tagged command keeps running for Connect,
// and the sandbox is kept.
func (h *Handler) stream(r *http.Request, id, token string, stream *eventWriter, tag string, run func(ctx context.Context, stdout, stderr io.Writer, onStart func(int)) (int, error)) {
	closing, ok := h.track()
	if !ok {
		_ = stream.errorFrame("unavailable", "sandboxd is shutting down; sandbox kept")
		return
	}
	defer h.streams.Done()
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	go func() {
		select {
		case <-closing:
			cancel(guestagent.ErrDetached)
		case <-ctx.Done():
		}
	}()
	started := false
	command := taggedCommand{id, tag}
	onStart := func(pid int) {
		if pid > 0 {
			started = true
			start := map[string]any{"pid": pid}
			if tag != "" {
				start["tag"] = tag
				h.hold(command, stream)
			}
			_ = stream.event(map[string]any{"event": map[string]any{"start": start}})
		}
	}
	code, err := run(ctx, &outputWriter{stream: stream, kind: "stdout"}, &outputWriter{stream: stream, kind: "stderr"}, onStart)
	lost := errors.Is(err, vm.ErrIsolationLost)
	if replaced := started && tag != "" && !h.letGo(command, stream); replaced && err != nil && !lost {
		// Unless the VM is lost, the process and the sandbox belong to the
		// newer stream, however this one failed. A stream blocked on a
		// client that is gone fails to write and never reads the guest's
		// ErrReplaced.
		err = guestagent.ErrReplaced
	}
	// A refusal reached the guest, which kept its commands as they were,
	// even if the caller went away meanwhile.
	for _, refusal := range refusals {
		if errors.Is(err, refusal.err) {
			_ = stream.errorFrame(refusal.code, refusal.message)
			return
		}
	}
	stream.outputMu.Lock()
	outputErr := stream.outputErr
	stream.outputMu.Unlock()
	if err != nil && outputErr == nil && !lost {
		if r.Context().Err() == nil && errors.Is(context.Cause(ctx), guestagent.ErrDetached) {
			message := "sandboxd is shutting down; sandbox kept"
			if tag != "" {
				message += "; the command keeps running: re-attach with process.Process/Connect"
			}
			_ = stream.errorFrame("unavailable", message)
			return
		}
		if retryable(r, err) {
			_ = stream.errorFrame("unavailable", "guest temporarily unreachable; sandbox kept")
			return
		}
	}
	if err != nil || outputErr != nil || !started {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = h.Authorizer.Abort(cleanup, id, token)
		cancel()
		_ = stream.frame(2, []byte(`{"error":{"code":"unavailable","message":"guest execution failed"}}`))
		return
	}
	if err := stream.event(map[string]any{"event": map[string]any{"end": map[string]any{"exitCode": code, "exited": true}}}); err != nil {
		return
	}
	_ = stream.frame(2, []byte("{}"))
}

func safeGuestDir(dir string) bool {
	return dir == "" || dir == "/home/user" || safeGuestPath(dir)
}

type eventWriter struct {
	mu          sync.Mutex
	outputMu    sync.Mutex
	w           http.ResponseWriter
	flush       http.Flusher
	outputBytes int64
	outputErr   error
	outputLimit int64
}

// errorFrame ends the stream with a connect error.
func (s *eventWriter) errorFrame(code, message string) error {
	body, err := json.Marshal(map[string]any{"error": map[string]string{"code": code, "message": message}})
	if err != nil {
		return err
	}
	return s.frame(2, body)
}

func (s *eventWriter) event(event any) error {
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return s.frame(0, body)
}

func (s *eventWriter) frame(flag byte, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var header [5]byte
	header[0] = flag
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := s.w.Write(header[:]); err != nil {
		return err
	}
	if _, err := s.w.Write(payload); err != nil {
		return err
	}
	s.flush.Flush()
	return nil
}

type outputWriter struct {
	stream *eventWriter
	kind   string
}

func (o *outputWriter) Write(p []byte) (int, error) {
	o.stream.outputMu.Lock()
	defer o.stream.outputMu.Unlock()
	if o.stream.outputErr != nil {
		return 0, o.stream.outputErr
	}
	for offset := 0; offset < len(p); {
		end := min(offset+maxOutputChunk, len(p))
		if int64(end-offset) > o.stream.outputLimit-o.stream.outputBytes {
			o.stream.outputErr = errors.New("guest output exceeds stream limit")
			return offset, o.stream.outputErr
		}
		if err := o.stream.event(map[string]any{"event": map[string]any{"data": map[string][]byte{o.kind: p[offset:end]}}}); err != nil {
			o.stream.outputErr = err
			return offset, err
		}
		o.stream.outputBytes += int64(end - offset)
		offset = end
	}
	return len(p), nil
}
