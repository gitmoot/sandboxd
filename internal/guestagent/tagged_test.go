//go:build linux

package guestagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// signalWriter records writes and closes ready once it holds want.
type signalWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	want  string
	ready chan struct{}
}

func newSignalWriter(want string) *signalWriter {
	return &signalWriter{want: want, ready: make(chan struct{})}
}

func (w *signalWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if w.want != "" && strings.Contains(w.buf.String(), w.want) {
		w.want = ""
		close(w.ready)
	}
	return len(p), nil
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// detachedExec starts a tagged command and detaches from it once its stdout
// held want, returning the command's correlation ID.
func detachedExec(t *testing.T, s *Server, request Request, want string) int {
	t.Helper()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	stdout := newSignalWriter(want)
	id := 0
	done := make(chan error, 1)
	go func() {
		_, err := Exec(ctx, connect(t, s), request, stdout, io.Discard, func(n int) { id = n })
		done <- err
	}()
	select {
	case <-stdout.ready:
	case err := <-done:
		t.Fatalf("tagged exec ended before detaching: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("tagged command printed nothing")
	}
	cancel(ErrDetached)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("detached exec: %v", err)
	}
	return id
}

// A tagged command outlives its host connection; Attach streams the rest
// of its output from the host's offsets, and its exit status.
func TestTaggedCommandSurvivesDetachAndReattaches(t *testing.T) {
	s := testServer(t)
	gate := filepath.Join(t.TempDir(), "go")
	id := detachedExec(t, s, Request{Tag: "build-1", Args: []string{"sh", "-c", `echo one; echo err >&2; while [ ! -e ` + gate + ` ]; do sleep 0.01; done; echo two; exit 7`}}, "one\n")
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	attached := 0
	code, err := Attach(context.Background(), connect(t, s), "build-1", int64(len("one\n")), 0, &stdout, &stderr, func(n int) { attached = n })
	if err != nil || code != 7 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if stdout.String() != "two\n" || stderr.String() != "err\n" || attached != id {
		t.Fatalf("stdout=%q stderr=%q attached=%d id=%d", stdout.String(), stderr.String(), attached, id)
	}
}

// Cancelling a tagged exec (not detaching) kills its process group.
func TestTaggedCancelKillsProcessGroup(t *testing.T) {
	s := testServer(t)
	marker := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Exec(ctx, connect(t, s), Request{Tag: "sleeper", Args: []string{"sh", "-c", `sleep 300 & echo $! > ` + marker + `; wait`}}, io.Discard, io.Discard, nil)
		done <- err
	}()
	var pid int
	waitFor(t, "child did not start", func() bool {
		data, _ := os.ReadFile(marker)
		fmt.Sscanf(string(data), "%d", &pid)
		return pid > 0
	})
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	waitFor(t, "background child survived cancellation", func() bool {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		return err != nil || strings.Contains(string(data), ") Z ")
	})
}

// An exited command stays attachable from any kept offset; once its end was
// delivered its record is freed after the grace period, and not before.
func TestTaggedRecordKeptUntilDeliveredThenGrace(t *testing.T) {
	s := testServer(t)
	s.tagGrace = 100 * time.Millisecond
	detachedExec(t, s, Request{Tag: "t", Args: []string{"sh", "-c", `printf abc; sleep 0.2; printf def; printf XYZ >&2; exit 2`}}, "abc")
	// Undelivered: kept well past the grace period.
	time.Sleep(4 * s.tagGrace)
	var stdout, stderr bytes.Buffer
	code, err := Attach(context.Background(), connect(t, s), "t", 2, 1, &stdout, &stderr, nil)
	if err != nil || code != 2 || stdout.String() != "cdef" || stderr.String() != "YZ" {
		t.Fatalf("code=%d err=%v stdout=%q stderr=%q", code, err, stdout.String(), stderr.String())
	}
	// Delivered: still attachable within the grace period...
	stdout.Reset()
	if code, err := Attach(context.Background(), connect(t, s), "t", 6, 3, &stdout, io.Discard, nil); err != nil || code != 2 || stdout.Len() != 0 {
		t.Fatalf("within grace: code=%d err=%v stdout=%q", code, err, stdout.String())
	}
	// ...then freed (each delivery restarts the grace period, so wait
	// without attaching).
	waitFor(t, "delivered record was never freed", func() bool {
		s.tagsMu.Lock()
		defer s.tagsMu.Unlock()
		return s.tags["t"] == nil
	})
	if _, err := Attach(context.Background(), connect(t, s), "t", 0, 0, io.Discard, io.Discard, nil); !errors.Is(err, ErrUnknownTag) {
		t.Fatalf("freed record: %v", err)
	}
}

// Beyond the per-stream limit the oldest bytes go; an offset into them is
// ErrOutputDropped, an offset past the end ErrOffsetBeyondEnd.
func TestTaggedRecordDropsOldestOutput(t *testing.T) {
	s := testServer(t)
	s.tagOutputBytes = 8
	detachedExec(t, s, Request{Tag: "big", Args: []string{"sh", "-c", `echo; sleep 0.2; printf 0123456789abcdef`}}, "\n")
	waitFor(t, "command did not finish", func() bool {
		s.tagsMu.Lock()
		rec := s.tags["big"]
		s.tagsMu.Unlock()
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.done
	})
	if _, err := Attach(context.Background(), connect(t, s), "big", 1, 0, io.Discard, io.Discard, nil); !errors.Is(err, ErrOutputDropped) {
		t.Fatalf("offset into dropped output: %v", err)
	}
	if _, err := Attach(context.Background(), connect(t, s), "big", 18, 0, io.Discard, io.Discard, nil); !errors.Is(err, ErrOffsetBeyondEnd) {
		t.Fatalf("offset past the end: %v", err)
	}
	var stdout bytes.Buffer
	if code, err := Attach(context.Background(), connect(t, s), "big", 9, 0, &stdout, io.Discard, nil); err != nil || code != 0 || stdout.String() != "89abcdef" {
		t.Fatalf("code=%d err=%v stdout=%q", code, err, stdout.String())
	}
}

// A host attached throughout gets every byte, however far beyond the limit.
func TestTaggedAttachedHostGetsAllOutput(t *testing.T) {
	s := testServer(t)
	s.tagOutputBytes = 8
	var stdout bytes.Buffer
	code, err := Exec(context.Background(), connect(t, s), Request{Tag: "all", Args: []string{"sh", "-c", `printf 0123456789abcdef; printf ghijklmnopqrstuvwxyz`}}, &stdout, io.Discard, nil)
	if err != nil || code != 0 || stdout.String() != "0123456789abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("code=%d err=%v stdout=%q", code, err, stdout.String())
	}
}

// A running tag is refused; a second attach replaces the first, whose
// stream ends with ErrReplaced (not a bare EOF the host would take for a
// failed guest) while the command keeps running.
func TestTaggedTagInUseAndAttachReplaces(t *testing.T) {
	s := testServer(t)
	gate := filepath.Join(t.TempDir(), "go")
	detachedExec(t, s, Request{Tag: "dup", Args: []string{"sh", "-c", `echo up; while [ ! -e ` + gate + ` ]; do sleep 0.01; done; echo bye`}}, "up\n")
	if _, err := Exec(context.Background(), connect(t, s), Request{Tag: "dup", Args: []string{"true"}}, io.Discard, io.Discard, nil); !errors.Is(err, ErrTagInUse) {
		t.Fatalf("duplicate tag: %v", err)
	}
	first := make(chan error, 1)
	firstOut := newSignalWriter("up\n")
	go func() {
		_, err := Attach(context.Background(), connect(t, s), "dup", 0, 0, firstOut, io.Discard, nil)
		first <- err
	}()
	<-firstOut.ready
	second := make(chan error, 1)
	secondOut := newSignalWriter("bye\n")
	go func() {
		_, err := Attach(context.Background(), connect(t, s), "dup", 3, 0, secondOut, io.Discard, nil)
		second <- err
	}()
	if err := <-first; !errors.Is(err, ErrReplaced) {
		t.Fatalf("replaced attach: %v", err)
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if got := secondOut.buf.String(); got != "bye\n" {
		t.Fatalf("second attach stdout=%q", got)
	}
}

// frameLog records the order of the frames an attach delivers, across both
// streams.
type frameLog struct {
	mu     sync.Mutex
	frames []byte
	bytes  [2]bytes.Buffer
}

func (l *frameLog) writer(stream int) io.Writer {
	return writerFunc(func(p []byte) (int, error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.frames = append(l.frames, byte(stream))
		return l.bytes[stream].Write(p)
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Interleaved stdout and stderr writes each become a chunk. Recording them
// while the oldest are dropped, and replaying them to an attach, must stay
// linear in the chunks kept: a quadratic record took minutes here (and held
// the command's writes behind the scan).
func TestTaggedInterleavedOutputRecordsAndReplaysLinearly(t *testing.T) {
	const (
		pairs = 100_000
		piece = 8
		limit = 512 << 10 // 64k pieces kept per stream; the rest dropped
	)
	s := testServer(t)
	s.tagOutputBytes = limit
	rec, refused := s.register("interleaved")
	if refused.Error != "" {
		t.Fatal(refused.Error)
	}
	rec.id = 1
	var want [2]bytes.Buffer
	finished := make(chan error, 1)
	frames := &frameLog{}
	conn := connect(t, s)
	go func() {
		for i := range pairs {
			for stream := range 2 {
				p := fmt.Appendf(nil, "%c%07d", "oe"[stream], i)
				want[stream].Write(p)
				_, _ = recordWriter{rec, stream}.Write(p)
			}
		}
		s.finish(rec, Result{Code: 3})
		written := int64(pairs * piece)
		code, err := Attach(context.Background(), conn, "interleaved", written-limit, written-limit, frames.writer(streamStdout), frames.writer(streamStderr), nil)
		if err == nil && code != 3 {
			err = fmt.Errorf("exit code %d", code)
		}
		finished <- err
	}()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("recording and replaying interleaved output took over 60 s")
	}
	for stream := range 2 {
		if got, kept := frames.bytes[stream].Bytes(), want[stream].Bytes()[want[stream].Len()-limit:]; !bytes.Equal(got, kept) {
			t.Fatalf("%s replayed %d bytes, not the newest %d written", streamNames[stream], len(got), len(kept))
		}
	}
	// Replayed in the order written: the streams alternate.
	if len(frames.frames) != 2*limit/piece {
		t.Fatalf("%d frames, want one per kept piece (%d)", len(frames.frames), 2*limit/piece)
	}
	for i, stream := range frames.frames {
		if int(stream) != i%2 {
			t.Fatalf("frame %d is %s: replay out of write order", i, streamNames[stream])
		}
	}
}

func TestTaggedRejectsBadTagsAndUnknownTags(t *testing.T) {
	s := testServer(t)
	for _, tag := range []string{"UPPER", "under_score", strings.Repeat("a", 65), "sp ace"} {
		if ValidTag(tag) {
			t.Errorf("ValidTag(%q)", tag)
		}
		if _, err := Exec(context.Background(), connect(t, s), Request{Tag: tag, Args: []string{"true"}}, io.Discard, io.Discard, nil); err == nil {
			t.Errorf("exec with tag %q was accepted", tag)
		}
	}
	if !ValidTag(strings.Repeat("a", 64)) || !ValidTag("job-9") {
		t.Error("valid tags refused")
	}
	if _, err := Attach(context.Background(), connect(t, s), "never", 0, 0, io.Discard, io.Discard, nil); !errors.Is(err, ErrUnknownTag) {
		t.Fatalf("unknown tag: %v", err)
	}
}
