package guestagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Handshake performs Firecracker's host-initiated vsock handshake on a fresh
// connection to the VM's vsock Unix socket. It reads byte by byte so no
// agent data is consumed.
func Handshake(conn io.ReadWriter, port int) error {
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		return err
	}
	var line []byte
	var one [1]byte
	for len(line) < 64 {
		if _, err := io.ReadFull(conn, one[:]); err != nil {
			return fmt.Errorf("vsock handshake: %w", err)
		}
		if one[0] == '\n' {
			fields := strings.Fields(string(line))
			if len(fields) != 2 || fields[0] != "OK" {
				return fmt.Errorf("vsock handshake refused: %q", string(line))
			}
			if _, err := strconv.ParseUint(fields[1], 10, 32); err != nil {
				return fmt.Errorf("vsock handshake refused: %q", string(line))
			}
			return nil
		}
		line = append(line, one[0])
	}
	return errors.New("vsock handshake reply too long")
}

// closeOnCancel closes conn when ctx ends; the returned stop must be called.
func closeOnCancel(ctx context.Context, conn io.Closer) func() bool {
	return context.AfterFunc(ctx, func() { _ = conn.Close() })
}

func readResult(conn io.Reader) (Result, error) {
	kind, payload, err := ReadFrame(conn)
	if err != nil {
		return Result{}, err
	}
	if kind != FrameResult {
		return Result{}, fmt.Errorf("unexpected guest agent frame %q", kind)
	}
	var result Result
	if err := json.Unmarshal(payload, &result); err != nil {
		return Result{}, fmt.Errorf("malformed guest agent result: %w", err)
	}
	return result, nil
}

// Ping confirms the agent is serving and returns the features its guest's
// init applied (none from an agent older than features).
func Ping(ctx context.Context, conn io.ReadWriteCloser) ([]string, error) {
	defer closeOnCancel(ctx, conn)()
	if err := WriteRequest(conn, Request{Op: OpPing}); err != nil {
		return nil, contextErr(ctx, err)
	}
	result, err := readResult(conn)
	if err != nil {
		return nil, contextErr(ctx, err)
	}
	if result.Error != "" {
		return nil, errors.New(result.Error)
	}
	return result.Features, nil
}

// OpenPort asks the agent to bridge conn to port on the guest loopback. On
// success conn carries raw bytes of that port from then on; on failure it is
// closed.
func OpenPort(ctx context.Context, conn io.ReadWriteCloser, port int) error {
	return openPort(ctx, conn, port, OpDial)
}

// OpenTunnel negotiates a framed, half-close-capable guest port stream.
// The caller wraps conn with tunnel.New only after this succeeds.
func OpenTunnel(ctx context.Context, conn io.ReadWriteCloser, port int) error {
	return openPort(ctx, conn, port, OpTunnel)
}

func openPort(ctx context.Context, conn io.ReadWriteCloser, port int, op string) error {
	stop := closeOnCancel(ctx, conn)
	err := WriteRequest(conn, Request{Op: op, Port: port})
	var result Result
	if err == nil {
		result, err = readResult(conn)
	}
	if !stop() || err != nil || result.Error != "" {
		_ = conn.Close()
		if err == nil && result.Error != "" {
			return errors.New(result.Error)
		}
		return contextErr(ctx, err)
	}
	return nil
}

// Disk returns the total and used bytes of the guest's writable filesystem.
func Disk(ctx context.Context, conn io.ReadWriteCloser) (total, used uint64, err error) {
	defer closeOnCancel(ctx, conn)()
	if err := WriteRequest(conn, Request{Op: OpDisk}); err != nil {
		return 0, 0, contextErr(ctx, err)
	}
	result, err := readResult(conn)
	if err != nil {
		return 0, 0, contextErr(ctx, err)
	}
	if result.Error != "" {
		return 0, 0, errors.New(result.Error)
	}
	if result.DiskTotal == 0 || result.DiskUsed > result.DiskTotal {
		return 0, 0, errors.New("inconsistent guest disk report")
	}
	return result.DiskTotal, result.DiskUsed, nil
}

// Sync asks the agent to flush the guest's filesystems and remount an
// attached volume read-only, before the host kills the VM.
func Sync(ctx context.Context, conn io.ReadWriteCloser) error {
	defer closeOnCancel(ctx, conn)()
	if err := WriteRequest(conn, Request{Op: OpSync}); err != nil {
		return contextErr(ctx, err)
	}
	result, err := readResult(conn)
	if err != nil {
		return contextErr(ctx, err)
	}
	if result.Error != "" {
		return errors.New(result.Error)
	}
	return nil
}

// ErrRefused marks an error the agent itself answered with, as opposed to
// a connection that failed: retrying the same request cannot help.
var ErrRefused = errors.New("guest agent refused the request")

// Restore sends OpRestore to a guest just restored from a snapshot: fresh
// entropy (RestoreEntropyBytes) for its kernel and the host's wall clock.
func Restore(ctx context.Context, conn io.ReadWriteCloser, entropy []byte, now time.Time) error {
	if len(entropy) != RestoreEntropyBytes {
		return fmt.Errorf("restore entropy must be %d bytes", RestoreEntropyBytes)
	}
	defer closeOnCancel(ctx, conn)()
	if err := WriteRequest(conn, Request{Op: OpRestore, Entropy: entropy, Time: now.UnixNano()}); err != nil {
		return contextErr(ctx, err)
	}
	result, err := readResult(conn)
	if err != nil {
		return contextErr(ctx, err)
	}
	if result.Error != "" {
		return fmt.Errorf("%w: %s", ErrRefused, result.Error)
	}
	return nil
}

func contextErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Exec runs a command and streams its output. onStart receives the agent's
// positive correlation ID once the request is accepted. A transport failure
// or a truncated stream is an error, never an exit status.
//
// A tagged request (Request.Tag) needs an agent reporting FeatureAttach. When
// ctx ends, Exec cancels the command with FrameCancel before closing conn,
// unless ctx's cause is ErrDetached: the command then keeps running in the
// guest, for Attach. A later Attach to the tag ends this stream with
// ErrReplaced; the command keeps running.
func Exec(ctx context.Context, conn io.ReadWriteCloser, request Request, stdout, stderr io.Writer, onStart func(int)) (int, error) {
	request.Op = OpExec
	return command(ctx, conn, request, request.Tag != "", stdout, stderr, onStart)
}

// Attach re-attaches to the tagged command tag of an agent reporting
// FeatureAttach: it streams the command's output from stdoutOffset and
// stderrOffset (bytes of each stream already received), its live output and
// its exit status. ctx ending cancels the command as in a tagged Exec. An
// unknown tag is ErrUnknownTag, an offset below what the agent kept
// ErrOutputDropped, and a later Attach to the tag ends this one with
// ErrReplaced.
func Attach(ctx context.Context, conn io.ReadWriteCloser, tag string, stdoutOffset, stderrOffset int64, stdout, stderr io.Writer, onStart func(int)) (int, error) {
	request := Request{Op: OpAttach, Tag: tag, StdoutOffset: stdoutOffset, StderrOffset: stderrOffset}
	return command(ctx, conn, request, true, stdout, stderr, onStart)
}

// cancelOnDone closes conn when ctx ends, first writing FrameCancel when
// cancellable and ctx was not ended with ErrDetached. The returned stop must
// be called.
func cancelOnDone(ctx context.Context, conn io.WriteCloser, cancellable bool) func() bool {
	return context.AfterFunc(ctx, func() {
		if cancellable && !errors.Is(context.Cause(ctx), ErrDetached) {
			_ = WriteFrame(conn, FrameCancel, nil)
		}
		_ = conn.Close()
	})
}

func command(ctx context.Context, conn io.ReadWriteCloser, request Request, cancellable bool, stdout, stderr io.Writer, onStart func(int)) (int, error) {
	defer cancelOnDone(ctx, conn, cancellable)()
	if err := WriteRequest(conn, request); err != nil {
		return 0, contextErr(ctx, err)
	}
	started := false
	for {
		kind, payload, err := ReadFrame(conn)
		if err != nil {
			return 0, contextErr(ctx, err)
		}
		switch kind {
		case FrameStarted:
			var ack Started
			if started || json.Unmarshal(payload, &ack) != nil || ack.ID <= 0 {
				return 0, errors.New("malformed guest agent start frame")
			}
			started = true
			if onStart != nil {
				onStart(ack.ID)
			}
		case FrameStdout, FrameStderr:
			if !started {
				return 0, errors.New("guest output before start")
			}
			w := stdout
			if kind == FrameStderr {
				w = stderr
			}
			if _, err := w.Write(payload); err != nil {
				// The caller cannot take the output: give the command up,
				// as closing an untagged command's connection does.
				if cancellable {
					_ = WriteFrame(conn, FrameCancel, nil)
				}
				return 0, err
			}
		case FrameResult:
			var result Result
			if err := json.Unmarshal(payload, &result); err != nil {
				return 0, fmt.Errorf("malformed guest agent result: %w", err)
			}
			if result.Error != "" {
				return 0, reasonErr(result)
			}
			if !started {
				return 0, errors.New("guest command result without start")
			}
			return result.Code, nil
		default:
			return 0, fmt.Errorf("unexpected guest agent frame %q", kind)
		}
	}
}

// Write streams exactly size bytes from r to path in the guest. The agent
// may reject the request before reading the body, so the result is read
// while the body is still being sent; r is no longer read once Write returns.
func Write(ctx context.Context, conn io.ReadWriteCloser, path string, size int64, r io.Reader) error {
	defer closeOnCancel(ctx, conn)()
	if err := WriteRequest(conn, Request{Op: OpWrite, Path: path, Size: size}); err != nil {
		return contextErr(ctx, err)
	}
	copied := make(chan error, 1)
	go func() {
		_, err := io.CopyN(conn, r, size)
		copied <- err
	}()
	result, err := readResult(conn)
	if err != nil || result.Error != "" {
		// Unblock and wait for the sender before giving r back.
		_ = conn.Close()
		<-copied
		if err != nil {
			return contextErr(ctx, err)
		}
		return errors.New(result.Error)
	}
	if err := <-copied; err != nil {
		return contextErr(ctx, err)
	}
	return nil
}
