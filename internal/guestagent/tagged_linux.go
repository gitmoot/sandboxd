package guestagent

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"sync"
	"syscall"
	"time"
)

// Stream indexes of a tagged command's record.
const (
	streamStdout = iota
	streamStderr
)

var (
	streamFrames = [2]byte{FrameStdout, FrameStderr}
	streamNames  = [2]string{"stdout", "stderr"}
)

// maxChunkBytes bounds how far a record grows its newest chunk before it
// starts another, so many small writes do not each cost a chunk.
const maxChunkBytes = 64 << 10

// tagged is a tagged command's record: the newest output of each stream (at
// most limit bytes each), its result once it exited, and the one host
// connection attached to it, if any. The command runs on its own, whatever
// happens to the connections.
type tagged struct {
	tag   string
	limit int64

	mu   sync.Mutex
	cond *sync.Cond
	id   int
	// chunks is the kept output of both streams, in the order it was
	// written; start and end are each stream's kept-start and total byte
	// offsets.
	chunks     []outputChunk
	start, end [2]int64
	att        *attachment
	pid        int
	done       bool
	result     Result
	cancelled  bool
	// delivered: the grace period runs (the result was written to a host,
	// or the command exited after a cancel), from graceSince.
	delivered  bool
	graceSince time.Time
	timer      *time.Timer
	released   bool
}

// outputChunk is part of one stream; offset is that stream's byte offset of
// data[0]. A chunk's bytes are never modified once written, so a pump may
// send a slice of them without the lock.
type outputChunk struct {
	stream int
	offset int64
	data   []byte
}

// attachment is a host connection attached to a tagged command; pos is the
// next byte of each stream it is sent.
type attachment struct {
	pos  [2]int64
	conn io.Closer
}

func (s *Server) tagLimit() int64 {
	if s.TagOutputBytes > 0 {
		return s.TagOutputBytes
	}
	return TagOutputBytes
}

func (s *Server) tagGrace() time.Duration {
	if s.TagGrace > 0 {
		return s.TagGrace
	}
	return TagGrace
}

// register reserves tag for a new command. A command under the tag that
// still runs or was never delivered keeps it; at MaxTags the record whose
// grace period started first is freed.
func (s *Server) register(tag string) (*tagged, Result) {
	s.tagsMu.Lock()
	defer s.tagsMu.Unlock()
	if s.tags == nil {
		s.tags = make(map[string]*tagged)
	}
	if old := s.tags[tag]; old != nil {
		if !old.freeable() {
			return nil, Result{Error: fmt.Sprintf("guest command tag %q is in use", tag), Reason: ReasonTagInUse}
		}
		s.dropLocked(old)
	}
	if len(s.tags) >= MaxTags {
		var oldest *tagged
		var since time.Time
		for _, t := range s.tags {
			t.mu.Lock()
			freeable, at := t.delivered, t.graceSince
			t.mu.Unlock()
			if freeable && (oldest == nil || at.Before(since)) {
				oldest, since = t, at
			}
		}
		if oldest == nil {
			return nil, Result{Error: fmt.Sprintf("%d tagged guest commands are running or undelivered", MaxTags), Reason: ReasonTooManyTags}
		}
		s.dropLocked(oldest)
	}
	t := &tagged{tag: tag, limit: s.tagLimit()}
	t.cond = sync.NewCond(&t.mu)
	s.tags[tag] = t
	return t, Result{}
}

func (t *tagged) freeable() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.delivered
}

// dropLocked frees t's record; s.tagsMu is held. A connection still
// attached to it ends without a result.
func (s *Server) dropLocked(t *tagged) {
	if s.tags[t.tag] == t {
		delete(s.tags, t.tag)
	}
	t.mu.Lock()
	t.released = true
	t.chunks = nil
	if t.timer != nil {
		t.timer.Stop()
	}
	t.cond.Broadcast()
	t.mu.Unlock()
}

func (s *Server) drop(t *tagged) {
	s.tagsMu.Lock()
	defer s.tagsMu.Unlock()
	s.dropLocked(t)
}

// startGrace (re)starts t's grace period: TagGrace from now, its record is
// freed. A later delivery restarts it.
func (s *Server) startGrace(t *tagged) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.released {
		return
	}
	t.delivered, t.graceSince = true, time.Now()
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(s.tagGrace(), func() { s.drop(t) })
}

// execTagged starts a tagged command, attached to conn. Only a refusal
// before FrameStarted returns an Error; everything else is written here.
func (s *Server) execTagged(conn io.ReadWriteCloser, reader *bufio.Reader, request Request) Result {
	if !ValidTag(request.Tag) {
		return Result{Error: fmt.Sprintf("invalid guest command tag %q", request.Tag)}
	}
	dir, refused := s.checkExec(request)
	if refused.Error != "" {
		return refused
	}
	t, refused := s.register(request.Tag)
	if refused.Error != "" {
		return refused
	}
	a := &attachment{conn: conn}
	t.mu.Lock()
	t.id = int(s.next.Add(1))
	t.att = a
	id := t.id
	t.mu.Unlock()
	if err := WriteJSONFrame(conn, FrameStarted, Started{ID: id}); err != nil {
		s.drop(t) // never started: the tag is free again
		return Result{Error: err.Error()}
	}
	cmd, failed := s.startExec(request, dir, recordWriter{t, streamStdout}, recordWriter{t, streamStderr})
	if cmd == nil {
		s.finish(t, failed)
	} else {
		t.mu.Lock()
		t.pid = cmd.Process.Pid
		t.mu.Unlock()
		go func() {
			err := cmd.Wait()
			s.finish(t, exitResult(cmd, err))
		}()
	}
	s.serveAttached(conn, reader, t, a)
	return Result{}
}

// attach attaches conn to a kept tagged command, replacing (and closing)
// the connection attached before. Only a refusal before FrameStarted
// returns an Error.
func (s *Server) attach(conn io.ReadWriteCloser, reader *bufio.Reader, request Request) Result {
	if !ValidTag(request.Tag) {
		return Result{Error: fmt.Sprintf("invalid guest command tag %q", request.Tag)}
	}
	offsets := [2]int64{request.StdoutOffset, request.StderrOffset}
	s.tagsMu.Lock()
	t := s.tags[request.Tag]
	s.tagsMu.Unlock()
	unknown := Result{Error: fmt.Sprintf("no guest command tagged %q", request.Tag), Reason: ReasonUnknownTag}
	if t == nil {
		return unknown
	}
	t.mu.Lock()
	if t.released {
		t.mu.Unlock()
		return unknown
	}
	for i, offset := range offsets {
		if offset < 0 || offset > t.end[i] {
			end := t.end[i]
			t.mu.Unlock()
			return Result{Error: fmt.Sprintf("%s offset %d is outside the %d bytes written", streamNames[i], offset, end), Reason: ReasonOffsetBeyondEnd}
		}
		if offset < t.start[i] {
			start := t.start[i]
			t.mu.Unlock()
			return Result{Error: fmt.Sprintf("%s bytes before offset %d were dropped (more than %d bytes kept)", streamNames[i], start, t.limit), Reason: ReasonOutputDropped}
		}
	}
	old := t.att
	a := &attachment{pos: offsets, conn: conn}
	t.att = a
	id := t.id
	t.cond.Broadcast()
	t.mu.Unlock()
	if old != nil {
		_ = old.conn.Close()
	}
	if err := WriteJSONFrame(conn, FrameStarted, Started{ID: id}); err != nil {
		t.detach(a)
		return Result{}
	}
	s.serveAttached(conn, reader, t, a)
	return Result{}
}

// serveAttached streams t to conn while a is attached: FrameCancel from the
// host kills the command; the host closing conn only detaches it.
func (s *Server) serveAttached(conn io.Writer, reader *bufio.Reader, t *tagged, a *attachment) {
	go func() {
		for {
			kind, _, err := ReadFrame(reader)
			if err != nil || kind != FrameCancel {
				t.detach(a)
				return
			}
			s.cancel(t)
		}
	}()
	if t.pump(conn, a) {
		s.startGrace(t)
	}
}

func (t *tagged) detach(a *attachment) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.att == a {
		t.att = nil
		t.cond.Broadcast()
	}
}

// cancel kills the command's process group. The host gave the command up,
// so once it exited its record is in its grace period.
func (s *Server) cancel(t *tagged) {
	t.mu.Lock()
	t.cancelled = true
	done := t.done
	if !done && t.pid > 0 {
		_ = syscall.Kill(-t.pid, syscall.SIGKILL)
	}
	t.mu.Unlock()
	if done {
		s.startGrace(t)
	}
}

func (s *Server) finish(t *tagged, result Result) {
	t.mu.Lock()
	t.done, t.result = true, result
	cancelled := t.cancelled
	t.cond.Broadcast()
	t.mu.Unlock()
	if cancelled {
		s.startGrace(t)
	}
}

// pump sends t's output from a's offsets, then its result, while a stays
// attached. It reports whether the result was written.
func (t *tagged) pump(w io.Writer, a *attachment) bool {
	for {
		t.mu.Lock()
		var stream int
		var offset int64
		var data []byte
		for {
			if t.att != a || t.released {
				t.mu.Unlock()
				return false
			}
			if stream, offset, data = t.nextLocked(a); data != nil || t.done {
				break
			}
			t.cond.Wait()
		}
		result := t.result
		t.mu.Unlock()
		if data == nil {
			err := WriteJSONFrame(w, FrameResult, result)
			t.detach(a)
			return err == nil
		}
		if err := WriteFrame(w, streamFrames[stream], data); err != nil {
			t.detach(a)
			return false
		}
		t.mu.Lock()
		a.pos[stream] = offset + int64(len(data))
		t.cond.Broadcast()
		t.mu.Unlock()
	}
}

// nextLocked returns the oldest output not yet sent to a: its stream, its
// stream offset and at most MaxFrameBytes of it; nil data when a has
// everything written so far.
func (t *tagged) nextLocked(a *attachment) (int, int64, []byte) {
	for _, c := range t.chunks {
		pos := a.pos[c.stream]
		if pos >= c.offset+int64(len(c.data)) {
			continue
		}
		from := max(pos-c.offset, 0)
		data := c.data[from:]
		if len(data) > MaxFrameBytes {
			data = data[:MaxFrameBytes]
		}
		return c.stream, c.offset + from, data
	}
	return 0, 0, nil
}

// recordWriter appends one stream of a tagged command to its record. While a
// host is attached and behind, it waits rather than drop bytes not yet sent;
// otherwise the oldest bytes beyond the limit are dropped.
type recordWriter struct {
	t      *tagged
	stream int
}

func (w recordWriter) Write(p []byte) (int, error) {
	t := w.t
	t.mu.Lock()
	defer t.mu.Unlock()
	// Pieces of at most limit bytes let an attached host take each in
	// turn instead of losing the start of a large write.
	for rest := p; len(rest) > 0; {
		n := min(int64(len(rest)), t.limit)
		w.writeLocked(rest[:n])
		rest = rest[n:]
	}
	return len(p), nil
}

func (w recordWriter) writeLocked(p []byte) {
	t, i := w.t, w.stream
	for t.att != nil && !t.released && t.end[i]+int64(len(p))-t.att.pos[i] > t.limit {
		t.cond.Wait()
	}
	if t.released {
		return
	}
	if n := len(t.chunks); n > 0 && t.chunks[n-1].stream == i && len(t.chunks[n-1].data) < maxChunkBytes {
		// Appending never changes bytes a pump may hold a slice of.
		t.chunks[n-1].data = append(t.chunks[n-1].data, p...)
	} else {
		t.chunks = append(t.chunks, outputChunk{stream: i, offset: t.end[i], data: slices.Clone(p)})
	}
	t.end[i] += int64(len(p))
	for t.end[i]-t.start[i] > t.limit {
		excess := t.end[i] - t.start[i] - t.limit
		k := slices.IndexFunc(t.chunks, func(c outputChunk) bool { return c.stream == i })
		c := &t.chunks[k]
		if int64(len(c.data)) <= excess {
			t.start[i] += int64(len(c.data))
			t.chunks = slices.Delete(t.chunks, k, k+1)
		} else {
			c.data = c.data[excess:]
			c.offset += excess
			t.start[i] += excess
		}
	}
	t.cond.Broadcast()
}
