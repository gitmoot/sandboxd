package guestagent

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"slices"
	"sort"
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

// replacedWait is how long a replaced connection's pump gets to write its
// ReasonReplaced Result (its host may not be reading) before the agent
// closes the connection.
const replacedWait = 5 * time.Second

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
	// streams is the kept output of stdout and stderr; seq numbers their
	// chunks across both streams in the order they were written.
	streams   [2]streamRecord
	seq       uint64
	att       *attachment
	pid       int
	done      bool
	result    Result
	cancelled bool
	// delivered: the grace period runs (the result was written to a host,
	// or the command exited after a cancel), from graceSince.
	delivered  bool
	graceSince time.Time
	timer      *time.Timer
	released   bool
}

// streamRecord is the kept output of one stream: chunks[head:], in offset
// order, holding bytes start to end of the stream. Dropped chunks before
// head are compacted away once they are at least half of the slice.
type streamRecord struct {
	chunks     []outputChunk
	head       int
	start, end int64
}

// outputChunk is part of one stream; offset is that stream's byte offset of
// data[0] and seq its place in the order both streams were written. A
// chunk's bytes are never modified once written, so a pump may send a slice
// of them without the lock.
type outputChunk struct {
	seq    uint64
	offset int64
	data   []byte
}

// attachment is a host connection attached to a tagged command; pos is the
// next byte of each stream it is sent. replaced is set when a newer attach
// took over; ended is closed once its pump returned.
type attachment struct {
	pos      [2]int64
	conn     io.Closer
	replaced bool
	ended    chan struct{}
}

func newAttachment(conn io.Closer, pos [2]int64) *attachment {
	return &attachment{pos: pos, conn: conn, ended: make(chan struct{})}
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
	t := &tagged{tag: tag, limit: cmp.Or(s.tagOutputBytes, TagOutputBytes)}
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
// attached to it gets a ReasonUnknownTag Result.
func (s *Server) dropLocked(t *tagged) {
	if s.tags[t.tag] == t {
		delete(s.tags, t.tag)
	}
	t.mu.Lock()
	t.released = true
	t.streams = [2]streamRecord{}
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
	t.timer = time.AfterFunc(cmp.Or(s.tagGrace, TagGrace), func() { s.drop(t) })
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
	a := newAttachment(conn, [2]int64{})
	t.mu.Lock()
	t.id = int(s.next.Add(1))
	t.att = a
	id := t.id
	t.mu.Unlock()
	if err := WriteJSONFrame(conn, FrameStarted, Started{ID: id}); err != nil {
		close(a.ended)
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

// attach attaches conn to a kept tagged command, replacing the connection
// attached before: that one gets a ReasonReplaced Result and is closed.
// Only a refusal before FrameStarted returns an Error.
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
		r := &t.streams[i]
		if offset < 0 || offset > r.end {
			end := r.end
			t.mu.Unlock()
			return Result{Error: fmt.Sprintf("%s offset %d is outside the %d bytes written", streamNames[i], offset, end), Reason: ReasonOffsetBeyondEnd}
		}
		if offset < r.start {
			start := r.start
			t.mu.Unlock()
			return Result{Error: fmt.Sprintf("%s bytes before offset %d were dropped (more than %d bytes kept)", streamNames[i], start, t.limit), Reason: ReasonOutputDropped}
		}
	}
	old := t.att
	if old != nil {
		old.replaced = true
	}
	a := newAttachment(conn, offsets)
	t.att = a
	id := t.id
	t.cond.Broadcast()
	t.mu.Unlock()
	if old != nil {
		go old.closeReplaced()
	}
	if err := WriteJSONFrame(conn, FrameStarted, Started{ID: id}); err != nil {
		close(a.ended)
		t.detach(a)
		return Result{}
	}
	s.serveAttached(conn, reader, t, a)
	return Result{}
}

// closeReplaced closes a replaced attachment's connection unless its pump
// wrote the ReasonReplaced Result and returned within replacedWait (the
// connection is then closed by ServeConn).
func (a *attachment) closeReplaced() {
	timer := time.NewTimer(replacedWait)
	defer timer.Stop()
	select {
	case <-a.ended:
	case <-timer.C:
		_ = a.conn.Close()
	}
}

// serveAttached streams t to conn while a is attached: FrameCancel from the
// host kills the command; the host closing conn only detaches it.
func (s *Server) serveAttached(conn io.Writer, reader *bufio.Reader, t *tagged, a *attachment) {
	defer close(a.ended)
	go func() {
		for {
			kind, _, err := ReadFrame(reader)
			if err != nil || kind != FrameCancel {
				t.detach(a)
				return
			}
			s.cancel(t, a)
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

// cancel kills the command's process group if a is still attached: a
// replaced connection no longer speaks for the command. The host gave the
// command up, so once it exited its record is in its grace period.
func (s *Server) cancel(t *tagged, a *attachment) {
	t.mu.Lock()
	if t.att != a {
		t.mu.Unlock()
		return
	}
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
// attached. It reports whether the command's result was written. A pump
// whose attachment was replaced, or whose record was freed, ends with a
// Result naming why.
func (t *tagged) pump(w io.Writer, a *attachment) bool {
	for {
		t.mu.Lock()
		var stream int
		var offset int64
		var data []byte
		for {
			if t.released || a.replaced {
				replaced := a.replaced && !t.released
				t.mu.Unlock()
				if replaced {
					_ = WriteJSONFrame(w, FrameResult, Result{Error: fmt.Sprintf("a newer attach took over guest command %q", t.tag), Reason: ReasonReplaced})
				} else {
					_ = WriteJSONFrame(w, FrameResult, Result{Error: fmt.Sprintf("the record of guest command %q was freed", t.tag), Reason: ReasonUnknownTag})
				}
				return false
			}
			if t.att != a {
				t.mu.Unlock()
				return false // the host went away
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

// nextLocked returns the oldest output not yet sent to a, in the order both
// streams were written: its stream, its stream offset and at most
// MaxFrameBytes of it; nil data when a has everything written so far.
func (t *tagged) nextLocked(a *attachment) (int, int64, []byte) {
	stream := -1
	var next *outputChunk
	for i := range t.streams {
		if c := t.streams[i].chunkAt(a.pos[i]); c != nil && (next == nil || c.seq < next.seq) {
			stream, next = i, c
		}
	}
	if next == nil {
		return 0, 0, nil
	}
	from := max(a.pos[stream]-next.offset, 0)
	data := next.data[from:]
	if len(data) > MaxFrameBytes {
		data = data[:MaxFrameBytes]
	}
	return stream, next.offset + from, data
}

// chunkAt returns the kept chunk holding byte pos (the first kept one when
// pos is before the kept start), nil when pos is the end.
func (r *streamRecord) chunkAt(pos int64) *outputChunk {
	if pos >= r.end {
		return nil
	}
	kept := r.chunks[r.head:]
	k := sort.Search(len(kept), func(k int) bool { return kept[k].offset+int64(len(kept[k].data)) > pos })
	return &kept[k]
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
	t := w.t
	r := &t.streams[w.stream]
	for t.att != nil && !t.released && r.end+int64(len(p))-t.att.pos[w.stream] > t.limit {
		t.cond.Wait()
	}
	if t.released {
		return
	}
	if n := len(r.chunks); n > r.head && r.chunks[n-1].seq == t.seq && len(r.chunks[n-1].data) < maxChunkBytes {
		// The newest chunk of both streams is this stream's: grow it.
		// Appending never changes bytes a pump may hold a slice of.
		r.chunks[n-1].data = append(r.chunks[n-1].data, p...)
	} else {
		t.seq++
		r.chunks = append(r.chunks, outputChunk{seq: t.seq, offset: r.end, data: slices.Clone(p)})
	}
	r.end += int64(len(p))
	for r.end-r.start > t.limit {
		excess := r.end - r.start - t.limit
		c := &r.chunks[r.head]
		if int64(len(c.data)) <= excess {
			r.start += int64(len(c.data))
			*c = outputChunk{}
			r.head++
		} else {
			c.data = c.data[excess:]
			c.offset += excess
			r.start += excess
		}
	}
	if r.head > 0 && 2*r.head >= len(r.chunks) {
		n := copy(r.chunks, r.chunks[r.head:])
		clear(r.chunks[n:])
		r.chunks, r.head = r.chunks[:n], 0
	}
	t.cond.Broadcast()
}
