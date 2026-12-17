// Package guestagent is the wire protocol between sandboxd and the small agent
// that runs as PID 1 inside a Firecracker guest. The host reaches the agent
// only over vsock (Firecracker's host-initiated Unix socket proxy), never over
// the guest network.
//
// A connection carries exactly one request. The host writes one JSON Request
// line; for OpWrite it then writes exactly Request.Size raw bytes. The agent
// answers with frames: one type byte, a big-endian uint32 payload length and
// the payload. OpExec yields FrameStarted, any number of FrameStdout and
// FrameStderr, then FrameResult. OpWrite and OpPing yield only FrameResult.
// Closing the connection before FrameResult cancels the request: the agent
// kills the command's whole process group.
//
// A tagged OpExec (Request.Tag, agents reporting FeatureAttach) is different:
// it records its output and result under the tag, and a connection that just
// closes only detaches the host. The host cancels it explicitly by writing one
// FrameCancel on the connection. OpAttach re-attaches to it by tag; see
// OpAttach and TagOutputBytes for what is kept and for how long.
package guestagent

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
)

// Port is the guest vsock port the agent listens on.
const Port = 1024

// EnvdPort is the guest TCP port upstream envd listens on.
const EnvdPort = 49983

const (
	OpPing  = "ping"
	OpExec  = "exec"
	OpWrite = "write"
	// OpDial bridges the connection to Request.Port on the guest loopback
	// (envd, or a port the sandbox's template exposes; e2b guests only).
	// After a successful Result frame the connection carries raw bytes in
	// both directions until either side closes; no further frames follow.
	OpDial = "dial"
	// OpTunnel uses internal/tunnel data and directional EOF frames after
	// the Result acknowledgement. Unsupported agents reject the operation.
	OpTunnel = "tunnel"
	// OpDisk reports the guest's writable filesystem: DiskTotal and DiskUsed.
	OpDisk = "disk"
	// OpSync flushes the guest's filesystems before the host kills the VM,
	// and remounts an attached volume read-only so nothing more is written
	// to it. Error reports only a failed remount; the flush always runs.
	OpSync = "sync"
	// OpRestore runs once in a guest restored from a snapshot, before the
	// host hands it out: the agent mixes Request.Entropy into the guest
	// kernel's entropy pool, makes the kernel reseed its random number
	// generator from it, and sets the wall clock to Request.Time. Clones of
	// one snapshot then never share kernel randomness or a stale clock.
	// Only an agent reporting FeatureRestore serves it.
	OpRestore = "restore"
	// OpAttach streams the output of the tagged command Request.Tag from
	// Request.StdoutOffset and Request.StderrOffset (bytes of each stream
	// already received), then its live output, then its Result, exactly as
	// the OpExec that started it does, FrameStarted carrying the same ID.
	// One host connection is attached to a tag at a time: a newer OpAttach
	// replaces the attached connection, which gets a Result with
	// ReasonReplaced and is closed; a FrameCancel it sends after that is
	// ignored. The attached connection may cancel the command
	// (FrameCancel). Only an agent reporting FeatureAttach serves it.
	OpAttach = "attach"
)

// TagOutputBytes is how much of each stream (stdout, stderr) the agent keeps
// per tagged command: the newest bytes. Once a stream's record is full the
// oldest bytes are dropped, and an OpAttach from an offset below the kept
// start fails with ReasonOutputDropped. While a host connection is attached,
// the command's output waits for it instead of dropping bytes not yet sent.
const TagOutputBytes = 16 << 20

// TagGrace is how long a tagged command's record (output and result) is kept
// after its Result was written to a host connection, or after the command
// exited following a FrameCancel: a write does not prove the host read it.
// The record otherwise lives until the VM ends.
const TagGrace = 10 * time.Minute

// MaxTags bounds the tagged commands an agent keeps at once. At the limit a
// record whose grace period runs is freed for a new tag; if there is none,
// the tagged OpExec is refused with ReasonTooManyTags.
const MaxTags = 8

// tagPattern is the rule for Request.Tag.
var tagPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// ValidTag reports whether tag may name a tagged command: 1-64 characters
// of [a-z0-9-].
func ValidTag(tag string) bool {
	return tagPattern.MatchString(tag)
}

// Reasons qualify a Result.Error the host maps to a typed error.
const (
	// ReasonUnknownTag: no command is kept under the tag (ErrUnknownTag).
	ReasonUnknownTag = "unknown-tag"
	// ReasonTagInUse: a command under the tag runs or its result was not
	// delivered yet (ErrTagInUse).
	ReasonTagInUse = "tag-in-use"
	// ReasonTooManyTags: MaxTags records are kept, none freeable
	// (ErrTooManyTags).
	ReasonTooManyTags = "too-many-tags"
	// ReasonOutputDropped: an attach offset is below the kept start of its
	// stream (ErrOutputDropped).
	ReasonOutputDropped = "output-dropped"
	// ReasonOffsetBeyondEnd: an attach offset is past the bytes its stream
	// wrote (ErrOffsetBeyondEnd).
	ReasonOffsetBeyondEnd = "offset-beyond-end"
	// ReasonReplaced: a newer OpAttach took over the connection's command,
	// which keeps running (ErrReplaced).
	ReasonReplaced = "replaced"
)

// Typed errors of tagged commands, from a Result's Reason.
var (
	ErrUnknownTag      = errors.New("no command with this tag")
	ErrTagInUse        = errors.New("a command with this tag is still running or undelivered")
	ErrTooManyTags     = errors.New("too many tagged commands are kept in the guest")
	ErrOutputDropped   = errors.New("output before the requested offset was dropped")
	ErrOffsetBeyondEnd = errors.New("the requested offset is past the output written")
	ErrReplaced        = errors.New("a newer attach took over the command")
)

// reasons maps every Result.Reason to its typed error.
var reasons = map[string]error{
	ReasonUnknownTag:      ErrUnknownTag,
	ReasonTagInUse:        ErrTagInUse,
	ReasonTooManyTags:     ErrTooManyTags,
	ReasonOutputDropped:   ErrOutputDropped,
	ReasonOffsetBeyondEnd: ErrOffsetBeyondEnd,
	ReasonReplaced:        ErrReplaced,
}

// ErrDetached is the context cause with which a host ends a tagged command's
// stream without cancelling the command (e.g. when sandboxd shuts down):
// Exec and Attach then close the connection without FrameCancel.
var ErrDetached = errors.New("host detached from the guest command")

// TaggedRefusal reports whether err is one of the typed errors of tagged
// commands above: the guest refused or ended the stream and kept its
// commands as they were, whether or not the caller went away meanwhile.
func TaggedRefusal(err error) bool {
	for _, known := range reasons {
		if errors.Is(err, known) {
			return true
		}
	}
	return false
}

func reasonErr(result Result) error {
	if err, ok := reasons[result.Reason]; ok {
		return fmt.Errorf("%w: %s", err, result.Error)
	}
	return errors.New(result.Error)
}

// RestoreEntropyBytes is the length of OpRestore's Request.Entropy.
const RestoreEntropyBytes = 64

// VolumeArg is the kernel argument prefix naming the guest path of an
// attached volume (the VM's third disk, /dev/vdc): "sandboxd.volume=/data".
const VolumeArg = "sandboxd.volume="

// volumePathChars is the volume path character set (vm.ValidMountPath uses
// this rule; the guest re-checks the path it is given).
var volumePathChars = regexp.MustCompile(`^[a-zA-Z0-9._/-]{2,255}$`)

// ValidVolumePath reports whether p may be a volume mount path: absolute,
// clean, not "/", and limited to characters that need no quoting in a
// kernel command line. It is the same rule as vm.ValidMountPath.
func ValidVolumePath(p string) bool {
	return volumePathChars.MatchString(p) && strings.HasPrefix(p, "/") && path.Clean(p) == p && p != "/"
}

// VolumePath returns the volume path a kernel command line names, "" when it
// names none. A malformed or repeated argument is an error.
func VolumePath(cmdline string) (string, error) {
	found := ""
	for _, field := range strings.Fields(cmdline) {
		value, ok := strings.CutPrefix(field, VolumeArg)
		if !ok {
			continue
		}
		if found != "" || !ValidVolumePath(value) {
			return "", fmt.Errorf("invalid volume kernel argument %q", field)
		}
		found = value
	}
	return found, nil
}

// HardenedArg is the kernel argument of a hardened e2b guest (vm.Spec.Hardened):
// the image stays the read-only, nosuid root and only HardenedHome and bounded
// tmpfs mounts are writable.
const HardenedArg = "sandboxd.hardened=1"

// HardenedHome is a hardened guest's writable per-VM disk, the guest user's
// home.
const HardenedHome = "/home/user"

// ValidHardenedVolumePath reports whether p may be a hardened guest's volume
// path: a valid volume path strictly below HardenedHome, the only place its
// read-only root lets the guest create a mount point.
func ValidHardenedVolumePath(p string) bool {
	return ValidVolumePath(p) && strings.HasPrefix(p, HardenedHome+"/")
}

const (
	FrameStarted byte = 'S'
	FrameStdout  byte = 'O'
	FrameStderr  byte = 'E'
	FrameResult  byte = 'X'
	// FrameCancel is the only frame a host writes after its request: on a
	// tagged OpExec or an OpAttach it kills the command's process group.
	FrameCancel byte = 'C'
)

const (
	// MaxRequestBytes bounds the JSON request line.
	MaxRequestBytes = 1 << 20
	// MaxFrameBytes bounds one frame payload.
	MaxFrameBytes = 1 << 20
	// MaxWriteBytes bounds one file write (the drivers' copy limit).
	MaxWriteBytes = 512 << 20
)

// Request is the single request line of a connection.
type Request struct {
	Op   string            `json:"op"`
	Args []string          `json:"args,omitempty"`
	Dir  string            `json:"dir,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
	Path string            `json:"path,omitempty"`
	Size int64             `json:"size,omitempty"`
	// Port is OpDial's guest TCP port, 1-65535.
	Port int `json:"port,omitempty"`
	// Entropy is OpRestore's fresh host randomness, RestoreEntropyBytes
	// long, and Time the host's wall clock in Unix nanoseconds.
	Entropy []byte `json:"entropy,omitempty"`
	Time    int64  `json:"time,omitempty"`
	// Tag names a tagged OpExec, or the command OpAttach attaches to
	// (ValidTag). An OpExec without one behaves as it always has.
	Tag string `json:"tag,omitempty"`
	// StdoutOffset and StderrOffset are OpAttach's starting byte offsets
	// in each stream: the bytes of it the host already received.
	StdoutOffset int64 `json:"stdoutOffset,omitempty"`
	StderrOffset int64 `json:"stderrOffset,omitempty"`
}

// Started acknowledges an accepted command. ID is a positive per-agent
// correlation number, not a guest PID; an OpAttach repeats its command's ID.
type Started struct {
	ID int `json:"id"`
}

// Result ends every request. Error reports an agent-side failure; a command
// that started and exited reports its status in Code with an empty Error.
type Result struct {
	Code  int    `json:"code"`
	Error string `json:"error,omitempty"`
	// Reason qualifies Error for tagged commands (ReasonUnknownTag...);
	// the host maps it to a typed error (ErrUnknownTag...).
	Reason string `json:"reason,omitempty"`
	// DiskTotal and DiskUsed answer OpDisk, in bytes.
	DiskTotal uint64 `json:"diskTotal,omitempty"`
	DiskUsed  uint64 `json:"diskUsed,omitempty"`
	// Features answers OpPing: what this guest's init applied, from
	// FeatureHardened and FeatureVolume, FeatureRestore when the agent
	// serves OpRestore and FeatureAttach when it serves tagged commands. An
	// agent older than them reports none, so the host can tell a guest that
	// ignored a request.
	Features []string `json:"features,omitempty"`
}

// Features a guest reports in its ping once init has applied them.
const (
	FeatureHardened = "hardened"
	FeatureVolume   = "volume"
	// FeatureRestore: the agent serves OpRestore, so its guest may be
	// snapshotted and restored.
	FeatureRestore = "restore"
	// FeatureAttach: the agent serves tagged OpExec, FrameCancel and
	// OpAttach. An older agent ignores Request.Tag, so the host checks it.
	FeatureAttach = "attach"
)

// WriteRequest sends the request line.
func WriteRequest(w io.Writer, request Request) error {
	line, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if len(line) >= MaxRequestBytes {
		return errors.New("guest agent request too large")
	}
	_, err = w.Write(append(line, '\n'))
	return err
}

// ReadRequest reads the request line without consuming any following bytes
// beyond what the returned reader buffers; callers must keep reading from it.
func ReadRequest(r *bufio.Reader) (Request, error) {
	var line []byte
	for {
		chunk, prefix, err := r.ReadLine()
		if err != nil {
			return Request{}, err
		}
		line = append(line, chunk...)
		if len(line) >= MaxRequestBytes {
			return Request{}, errors.New("guest agent request too large")
		}
		if !prefix {
			break
		}
	}
	var request Request
	if err := json.Unmarshal(line, &request); err != nil {
		return Request{}, fmt.Errorf("malformed guest agent request: %w", err)
	}
	return request, nil
}

// WriteFrame sends one frame.
func WriteFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > MaxFrameBytes {
		return errors.New("guest agent frame too large")
	}
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// WriteJSONFrame sends one frame with a JSON payload.
func WriteJSONFrame(w io.Writer, kind byte, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return WriteFrame(w, kind, payload)
}

// ReadFrame reads one frame. A truncated frame is an error, never a short
// payload.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > MaxFrameBytes {
		return 0, nil, errors.New("guest agent frame too large")
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, fmt.Errorf("truncated guest agent frame: %w", errors.Join(err, io.ErrUnexpectedEOF))
	}
	return header[0], payload, nil
}
