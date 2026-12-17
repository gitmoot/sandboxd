package vm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/sandboxd/internal/egress"
	"github.com/gitmoot/sandboxd/internal/firewall"
)

const (
	appleNamePrefix       = "sandboxd-"
	appleOwnerLabel       = "gitmoot.sandboxd.owner=apple-v1"
	appleVolumeOwnerLabel = "gitmoot.sandboxd.volume=apple-v1"
	appleWorkerLabel      = "gitmoot.sandboxd.worker"
	appleVolumeSize       = "10g"
	maxCopyBytes          = 512 << 20
)

var appleID = regexp.MustCompile(`^sandboxd-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
var envName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*$`)
var appleNetworkName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var pinDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// AppleDriver uses Apple container 1.4.1's one-VM-per-container runtime.
// Each guest has a read-only root, a fixed-size private ext4 home volume,
// bounded tmpfs mounts, and exclusive use of one dedicated host-only slot
// network. No writable host paths are exposed to the guest.
type AppleDriver struct {
	cli      string
	images   map[string]struct{}
	pinImage string
	networks []string
	workerID string
	gate     firewall.Gate
}

var _ Driver = (*AppleDriver)(nil)

// NewAppleDriver requires an absolute CLI path, an exact image allowlist, the
// dedicated host-only slot networks, a stable worker identity, and a privileged
// PF gate. It never falls back to the default NAT or runs without that gate.
func NewAppleDriver(cliPath string, images []string, networks []string, workerID, pinImage string, gate firewall.Gate) (*AppleDriver, error) {
	if !filepath.IsAbs(cliPath) || filepath.Clean(cliPath) != cliPath || strings.ContainsRune(cliPath, 0) {
		return nil, fmt.Errorf("Apple container CLI path must be absolute and clean")
	}
	if len(images) == 0 {
		return nil, fmt.Errorf("Apple container image allowlist must not be empty")
	}
	if gate == nil {
		return nil, fmt.Errorf("privileged firewall gate is required")
	}
	if pinImage == "" || pinImage[0] == '-' || !pinDigest.MatchString(pinImage) ||
		strings.IndexFunc(pinImage, func(r rune) bool { return r <= ' ' || r == 127 }) >= 0 {
		return nil, fmt.Errorf("trusted pin VM image must be an OCI digest reference")
	}
	allowed := make(map[string]struct{}, len(images))
	for _, image := range images {
		if image == "" || image[0] == '-' || strings.IndexFunc(image, func(r rune) bool { return r <= ' ' || r == 127 }) >= 0 {
			return nil, fmt.Errorf("invalid Apple container image %q", image)
		}
		allowed[image] = struct{}{}
	}
	if len(networks) == 0 {
		return nil, fmt.Errorf("at least one private Apple container slot network is required")
	}
	for i, network := range networks {
		if !appleNetworkName.MatchString(network) || network == "default" || slices.Contains(networks[:i], network) {
			return nil, fmt.Errorf("invalid or duplicate private Apple container network %q", network)
		}
	}
	if !appleNetworkName.MatchString(workerID) {
		return nil, fmt.Errorf("invalid Apple container worker ID %q", workerID)
	}
	return &AppleDriver{cli: cliPath, images: allowed, pinImage: pinImage, networks: slices.Clone(networks), workerID: workerID, gate: gate}, nil
}

func validAppleID(id string) error {
	if len(id) > 63 || !appleID.MatchString(id) {
		return fmt.Errorf("invalid sandboxd container ID %q", id)
	}
	return nil
}

func (d *AppleDriver) command(ctx context.Context, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, d.cli, args...)
	// Never inherit host secrets or CLI configuration from the worker's shell.
	// Apple's CLI needs the current user's HOME to locate its service socket.
	c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}
	return c
}

// EnsureSystem starts Apple's container services if they are not running.
// They do not start by themselves after a Mac restart (measured 2026-09-30:
// "apiserver is not running and not registered with launchd"), and the
// worker may start them without privileges. The kernel is not (re)installed.
func (d *AppleDriver) EnsureSystem(ctx context.Context) error {
	if out, err := d.output(ctx, "system", "status"); err == nil && systemRunning(out) {
		return nil
	}
	if _, err := d.output(ctx, "system", "start", "--disable-kernel-install"); err != nil {
		return err
	}
	out, err := d.output(ctx, "system", "status")
	if err != nil {
		return err
	}
	if !systemRunning(out) {
		return fmt.Errorf("container system services are not running after start")
	}
	return nil
}

// systemRunning reads `container system status`: a "status running" row.
func systemRunning(out []byte) bool {
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "status" && f[1] == "running" {
			return true
		}
	}
	return false
}

func (d *AppleDriver) output(ctx context.Context, args ...string) ([]byte, error) {
	c := d.command(ctx, args...)
	out, err := c.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("container %s: %w: %s", args[0], err, strings.TrimSpace(string(exit.Stderr)))
		}
		return nil, fmt.Errorf("container %s: %w", args[0], err)
	}
	return out, nil
}

type appleContainer struct {
	Configuration struct {
		ID     string            `json:"id"`
		Labels map[string]string `json:"labels"`
		Image  struct {
			Reference string `json:"reference"`
		} `json:"image"`
		Networks []struct {
			Network string `json:"network"`
		} `json:"networks"`
		InitProcess struct {
			Executable string   `json:"executable"`
			Arguments  []string `json:"arguments"`
			User       struct {
				ID struct {
					UID int `json:"uid"`
					GID int `json:"gid"`
				} `json:"id"`
			} `json:"user"`
		} `json:"initProcess"`
		Mounts           []json.RawMessage `json:"mounts"`
		PublishedPorts   []json.RawMessage `json:"publishedPorts"`
		PublishedSockets []json.RawMessage `json:"publishedSockets"`
		DNS              json.RawMessage   `json:"dns"`
		CapAdd           []string          `json:"capAdd"`
		Resources        struct {
			CPUs          int   `json:"cpus"`
			MemoryInBytes int64 `json:"memoryInBytes"`
		} `json:"resources"`
		ReadOnly bool     `json:"readOnly"`
		CapDrop  []string `json:"capDrop"`
	} `json:"configuration"`
	Status struct {
		State string `json:"state"`
	} `json:"status"`
}

// inventory always asks for stopped containers as well. The JSON structure
// follows ManagedContainer in Apple's 1.4.1 CLI, not its human-readable table.
func (d *AppleDriver) inventory(ctx context.Context) ([]appleContainer, error) {
	out, err := d.output(ctx, "list", "--all", "--format", "json")
	if err != nil {
		return nil, err
	}
	var items []appleContainer
	if err := json.Unmarshal(out, &items); err != nil {
		return nil, fmt.Errorf("incomplete Apple container inventory: %w", err)
	}
	if items == nil {
		return nil, fmt.Errorf("incomplete Apple container inventory: null result")
	}
	for _, item := range items {
		if item.Configuration.ID == "" || item.Status.State == "" {
			return nil, fmt.Errorf("incomplete Apple container inventory entry")
		}
	}
	return items, nil
}

func (d *AppleDriver) owned(item appleContainer) bool {
	return strings.HasPrefix(item.Configuration.ID, appleNamePrefix) &&
		item.Configuration.Labels["gitmoot.sandboxd.owner"] == "apple-v1" &&
		item.Configuration.Labels[appleWorkerLabel] == d.workerID
}

// lookup rejects a prefix collision without the ownership label; it must not
// treat such an existing container as absent or operate on it.
func (d *AppleDriver) lookup(ctx context.Context, id string) (appleContainer, bool, error) {
	if err := validAppleID(id); err != nil {
		return appleContainer{}, false, err
	}
	items, err := d.inventory(ctx)
	if err != nil {
		return appleContainer{}, false, err
	}
	for _, item := range items {
		if item.Configuration.ID == id {
			if !d.owned(item) {
				return appleContainer{}, false, fmt.Errorf("container %q is not owned by sandboxd", id)
			}
			return item, true, nil
		}
	}
	return appleContainer{}, false, nil
}

type appleVolume struct {
	ID            string `json:"id"`
	Configuration struct {
		Labels map[string]string `json:"labels"`
	} `json:"configuration"`
}

// lookupVolume relies on complete volume inventory; a missing or malformed
// inventory is not proof that a job's writable disk was deleted.
func (d *AppleDriver) lookupVolume(ctx context.Context, id string) (bool, error) {
	if err := validAppleID(id); err != nil {
		return false, err
	}
	out, err := d.output(ctx, "volume", "list", "--format", "json")
	if err != nil {
		return false, err
	}
	var volumes []appleVolume
	if err := json.Unmarshal(out, &volumes); err != nil || volumes == nil {
		return false, fmt.Errorf("incomplete Apple volume inventory: %w", errors.Join(err, errors.New("no volume list")))
	}
	for _, volume := range volumes {
		if volume.ID == "" {
			return false, errors.New("incomplete Apple volume inventory entry")
		}
		if volume.ID == id {
			if volume.Configuration.Labels["gitmoot.sandboxd.volume"] != "apple-v1" ||
				volume.Configuration.Labels[appleWorkerLabel] != d.workerID {
				return false, fmt.Errorf("volume %q is not owned by sandboxd", id)
			}
			return true, nil
		}
	}
	return false, nil
}

type appleNetwork struct {
	ID            string `json:"id"`
	Configuration struct {
		Mode   string            `json:"mode"`
		Labels map[string]string `json:"labels"`
	} `json:"configuration"`
}

// checkNetworks requires every named network to be an owned host-only network.
func (d *AppleDriver) checkNetworks(ctx context.Context, names ...string) error {
	out, err := d.output(ctx, "network", "list", "--format", "json")
	if err != nil {
		return err
	}
	var networks []appleNetwork
	if err := json.Unmarshal(out, &networks); err != nil || networks == nil {
		return fmt.Errorf("incomplete Apple network inventory: %w", errors.Join(err, errors.New("no network list")))
	}
	for _, name := range names {
		index := slices.IndexFunc(networks, func(network appleNetwork) bool { return network.ID == name })
		if index < 0 {
			return fmt.Errorf("Apple host-only network %q is absent", name)
		}
		network := networks[index]
		if network.Configuration.Mode != "hostOnly" || network.Configuration.Labels["gitmoot.sandboxd.network"] != "apple-v1" {
			return fmt.Errorf("Apple network %q is not an owned host-only network", name)
		}
	}
	return nil
}

// slotFree refuses a slot network already used by any VM other than its pin,
// running or not: guests sharing an Apple network can reach each other.
func (d *AppleDriver) slotFree(ctx context.Context, network string) error {
	items, err := d.inventory(ctx)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.Configuration.ID == d.pinID(network) {
			continue
		}
		for _, attached := range item.Configuration.Networks {
			if attached.Network == network {
				return fmt.Errorf("slot network %q is already used by VM %q", network, item.Configuration.ID)
			}
		}
	}
	return nil
}

func (d *AppleDriver) Create(ctx context.Context, spec Spec) (Instance, error) {
	if err := validAppleID(spec.ID); err != nil {
		return Instance{}, err
	}
	if spec.Egress != nil {
		// PF guards every guest alike; a policy is refused, never ignored.
		return Instance{}, fmt.Errorf("apple: %w", ErrEgressUnsupported)
	}
	if spec.Hardened {
		// Hardening is a Firecracker guest init; refused, never ignored.
		return Instance{}, fmt.Errorf("apple: %w", ErrHardenedUnsupported)
	}
	if spec.Envd {
		// The e2b guest (images/e2b-arm64) and its exec-stdio envd channel
		// are not wired into the Apple driver yet.
		return Instance{}, fmt.Errorf("apple: %w", ErrNoEnvd)
	}
	if _, ok := d.images[spec.Image]; !ok {
		return Instance{}, fmt.Errorf("image %q is not allowlisted", spec.Image)
	}
	if spec.CPUs <= 0 || spec.MemoryMiB <= 0 {
		return Instance{}, fmt.Errorf("CPU and memory limits must be positive")
	}
	if err := d.Ready(ctx); err != nil {
		return Instance{}, fmt.Errorf("firewall is not armed before guest creation: %w", err)
	}
	if !slices.Contains(d.networks, spec.Network) {
		return Instance{}, fmt.Errorf("guest network %q is not a configured slot", spec.Network)
	}
	if err := d.checkNetworks(ctx, spec.Network); err != nil {
		return Instance{}, err
	}
	if err := d.slotFree(ctx, spec.Network); err != nil {
		return Instance{}, err
	}
	_, exists, err := d.lookup(ctx, spec.ID)
	if err != nil {
		return Instance{}, err
	}
	if exists {
		return Instance{}, fmt.Errorf("container %q already exists", spec.ID)
	}
	volume, err := d.lookupVolume(ctx, spec.ID)
	if err != nil {
		return Instance{}, err
	}
	if volume {
		return Instance{}, fmt.Errorf("volume %q already exists", spec.ID)
	}
	out, err := d.output(ctx, "volume", "create", "--label", appleVolumeOwnerLabel,
		"--label", appleWorkerLabel+"="+d.workerID, "--opt", "size="+appleVolumeSize, spec.ID)
	if err != nil {
		return Instance{}, errors.Join(err, d.cleanupCreated(spec.ID))
	}
	if strings.TrimSpace(string(out)) != spec.ID {
		return Instance{}, errors.Join(fmt.Errorf("volume create returned unexpected ID %q", strings.TrimSpace(string(out))), d.cleanupCreated(spec.ID))
	}
	// Public resolvers, reached through the helper's NAT: the Mac's own
	// resolver on the gateway is denied like every other host address.
	args := []string{"create", "--name", spec.ID,
		"--label", appleOwnerLabel, "--label", appleWorkerLabel + "=" + d.workerID,
		"--network", spec.Network, "--platform", "linux/arm64",
		"--cpus", strconv.Itoa(spec.CPUs), "--memory", strconv.Itoa(spec.MemoryMiB) + "M",
		"--read-only", "--mount", "type=volume,source=" + spec.ID + ",target=/home/user",
		"--tmpfs", "/tmp:size=512M,mode=1777", "--tmpfs", "/var/tmp:size=256M,mode=1777"}
	for _, resolver := range egress.PublicResolvers {
		args = append(args, "--dns", resolver)
	}
	out, err = d.output(ctx, append(args, "--uid", "1000", "--gid", "1000", "--entrypoint", "/bin/sleep",
		spec.Image, "2147483647")...)
	if err != nil {
		// A failed create can still have persisted a container. Only clean up
		// when a fresh inventory positively confirms our ownership label.
		return Instance{}, errors.Join(err, d.cleanupCreated(spec.ID))
	}
	if strings.TrimSpace(string(out)) != spec.ID {
		return Instance{}, errors.Join(fmt.Errorf("container create returned unexpected ID %q", strings.TrimSpace(string(out))), d.cleanupCreated(spec.ID))
	}
	out, err = d.output(ctx, "start", spec.ID)
	if err != nil {
		return Instance{}, errors.Join(err, d.cleanupCreated(spec.ID))
	}
	if strings.TrimSpace(string(out)) != spec.ID {
		return Instance{}, errors.Join(fmt.Errorf("container start returned unexpected ID %q", strings.TrimSpace(string(out))), d.cleanupCreated(spec.ID))
	}
	item, found, err := d.lookup(ctx, spec.ID)
	if err != nil || !found || item.Status.State != "running" {
		if err == nil {
			err = fmt.Errorf("container %q did not become running", spec.ID)
		}
		return Instance{}, errors.Join(err, d.cleanupCreated(spec.ID))
	}
	if err := d.Ready(ctx); err != nil {
		return Instance{}, errors.Join(fmt.Errorf("firewall lost after guest start: %w", err), d.cleanupCreated(spec.ID))
	}
	if _, err := d.output(ctx, "exec", "--user", "0:0", spec.ID,
		"/bin/chown", "1000:1000", "/home/user"); err != nil {
		return Instance{}, errors.Join(err, d.cleanupCreated(spec.ID))
	}
	return Instance{ID: spec.ID, Running: true, Network: spec.Network}, nil
}

func (d *AppleDriver) cleanupCreated(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return d.Destroy(ctx, id)
}

func (d *AppleDriver) List(ctx context.Context) ([]Instance, error) {
	items, err := d.inventory(ctx)
	if err != nil {
		return nil, err
	}
	instances := make([]Instance, 0, len(items))
	for _, item := range items {
		if !d.owned(item) {
			continue
		}
		if err := validAppleID(item.Configuration.ID); err != nil {
			return nil, err
		}
		var network string
		if len(item.Configuration.Networks) == 1 {
			network = item.Configuration.Networks[0].Network
		}
		switch item.Status.State {
		case "running":
			instances = append(instances, Instance{ID: item.Configuration.ID, Running: true, Network: network})
		case "stopped", "stopping":
			instances = append(instances, Instance{ID: item.Configuration.ID, Network: network})
		default:
			return nil, fmt.Errorf("unknown status %q for container %q", item.Status.State, item.Configuration.ID)
		}
	}
	return instances, nil
}

type appleStats struct {
	ID               string  `json:"id"`
	CPUUsageUsec     *uint64 `json:"cpuUsageUsec"`
	MemoryUsageBytes *uint64 `json:"memoryUsageBytes"`
	MemoryLimitBytes *uint64 `json:"memoryLimitBytes"`
}

func (d *AppleDriver) stats(ctx context.Context, id string) (appleStats, error) {
	out, err := d.output(ctx, "stats", "--format", "json", "--no-stream", id)
	if err != nil {
		return appleStats{}, err
	}
	var samples []appleStats
	if err := json.Unmarshal(out, &samples); err != nil {
		return appleStats{}, err
	}
	if len(samples) != 1 || samples[0].ID != id || samples[0].CPUUsageUsec == nil ||
		samples[0].MemoryUsageBytes == nil || samples[0].MemoryLimitBytes == nil || *samples[0].MemoryLimitBytes == 0 {
		return appleStats{}, fmt.Errorf("incomplete VM resource sample for %q", id)
	}
	return samples[0], nil
}

// Usage samples Apple VM counters twice to derive measured CPU utilization.
func (d *AppleDriver) Usage(ctx context.Context, id string) (Usage, error) {
	item, found, err := d.lookup(ctx, id)
	if err != nil {
		return Usage{}, err
	}
	if !found || item.Status.State != "running" {
		return Usage{}, fmt.Errorf("container %q is not running", id)
	}
	first, err := d.stats(ctx, id)
	if err != nil {
		return Usage{}, err
	}
	started := time.Now()
	second, err := d.stats(ctx, id)
	if err != nil {
		return Usage{}, err
	}
	if *second.CPUUsageUsec < *first.CPUUsageUsec || *second.MemoryUsageBytes > *second.MemoryLimitBytes {
		return Usage{}, fmt.Errorf("inconsistent VM resource sample for %q", id)
	}
	return Usage{
		CPUUsedPct:       float64(*second.CPUUsageUsec-*first.CPUUsageUsec) / float64(time.Since(started).Microseconds()) * 100,
		MemoryUsedBytes:  *second.MemoryUsageBytes,
		MemoryLimitBytes: *second.MemoryLimitBytes,
	}, nil
}

func safeGuestPath(path string) bool {
	if !strings.HasPrefix(path, "/") || path == "/" || strings.ContainsAny(path, ":\x00\n\r") || filepath.Clean(path) != path {
		return false
	}
	for _, component := range strings.Split(path, "/") {
		if component == ".." || component == "." {
			return false
		}
	}
	return true
}

// guestArgv applies the request's environment through /usr/bin/env
// assignments, as E2B's envd applies it over the image's. container exec
// --env does not: it appends a second entry after the image's own, and
// getenv/execvp read the first, so every variable the image also sets (PATH,
// HOME, GOCACHE, ...) kept the image's value. That is why Gitmoot's runtime,
// started as bare "omp" with its upload directory first on PATH, was not
// found even through env (measured on the Mac, sandboxd#10). An assignment
// given to env replaces the variable, so a bare name also resolves on the
// request PATH. Requests without variables run unchanged.
func guestArgv(args []string, env map[string]string) ([]string, error) {
	if len(env) == 0 {
		return args, nil
	}
	// env would parse a leading "-" as an option; such a name was never
	// runnable (container exec itself took it as a flag).
	if strings.HasPrefix(args[0], "-") {
		return nil, fmt.Errorf("unsafe guest command name %q", args[0])
	}
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	argv := []string{"/usr/bin/env", "--"}
	for _, key := range keys {
		argv = append(argv, key+"="+env[key])
	}
	// env would take a command containing "=" (e.g. /opt/x=y) as one more
	// assignment. Hand it to sh as $0 instead: expanded words are never
	// assignments, and exec keeps the process tree unchanged.
	if strings.Contains(args[0], "=") {
		argv = append(argv, "/bin/sh", "-c", `exec "$0" "$@"`)
	}
	return append(argv, args...), nil
}

// copyInScript writes stdin to "$1" as the guest user, creating missing parent
// directories (mode 0700) first, as E2B's envd does for file writes. Gitmoot
// uploads its credential material to /home/user/.gitmoot/credential-gateway/
// on a fresh volume, where that directory does not exist yet (sandboxd#10).
const copyInScript = `umask 077; mkdir -p -- "$(dirname -- "$1")" && cat > "$1"`

// CopyIn snapshots at most 512 MiB of a regular host file and streams it to
// the guest's mounted filesystem; Apple's copy command bypasses live mounts.
func (d *AppleDriver) CopyIn(ctx context.Context, id, source, destination string) error {
	if !safeGuestPath(destination) {
		return fmt.Errorf("unsafe container destination %q", destination)
	}
	if !filepath.IsAbs(source) || filepath.Clean(source) != source || strings.ContainsRune(source, 0) {
		return fmt.Errorf("source must be an absolute clean host file path")
	}
	item, found, err := d.lookup(ctx, id)
	if err != nil {
		return err
	}
	if !found || item.Status.State != "running" {
		return fmt.Errorf("container %q is not running", id)
	}
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxCopyBytes {
		return fmt.Errorf("copy source must be a regular file no larger than %d bytes", maxCopyBytes)
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return fmt.Errorf("copy source changed while opening")
	}
	staged, err := os.CreateTemp("", "sandboxd-copy-*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	defer staged.Close()
	n, err := io.Copy(staged, io.LimitReader(in, maxCopyBytes+1))
	if err != nil {
		return err
	}
	if n > maxCopyBytes {
		return fmt.Errorf("copy source exceeds %d bytes", maxCopyBytes)
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return err
	}
	c := d.command(ctx, "exec", "--interactive", "--user", "1000:1000", id,
		"/bin/sh", "-c", copyInScript, "sh", destination)
	c.Stdin = staged
	out, err := c.CombinedOutput()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("guest copy failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Run streams stdout and stderr directly. Apple's CLI propagates guest exit
// codes, but a CLI transport failure after launch can share a guest exit code.
// Cancellation kills the host CLI; Destroy tears down remaining guest processes.
// OnStart receives the host CLI PID, not the guest PID.
func (d *AppleDriver) Run(ctx context.Context, id string, command Command, stdout, stderr io.Writer) (int, error) {
	if err := d.Ready(ctx); err != nil {
		return 0, fmt.Errorf("firewall is not armed before guest execution: %w", err)
	}
	item, found, err := d.lookup(ctx, id)
	if err != nil {
		return 0, err
	}
	if !found || item.Status.State != "running" {
		return 0, fmt.Errorf("container %q is not running", id)
	}
	if command.Tag != "" {
		return 0, ErrAttachUnsupported
	}
	if len(command.Args) == 0 || command.Args[0] == "" {
		return 0, fmt.Errorf("empty guest command")
	}
	for _, arg := range command.Args {
		if strings.ContainsRune(arg, 0) {
			return 0, fmt.Errorf("NUL in guest command")
		}
	}
	args := []string{"exec", "--user", "1000:1000"}
	if command.User != "" && command.User != "user" && command.User != "1000" && command.User != "1000:1000" {
		return 0, fmt.Errorf("guest user %q is not permitted", command.User)
	}
	if command.Dir != "" {
		if !safeGuestPath(command.Dir) && command.Dir != "/" {
			return 0, fmt.Errorf("unsafe guest working directory %q", command.Dir)
		}
		args = append(args, "--workdir", command.Dir)
	}
	for key, value := range command.Env {
		if !envName.MatchString(key) || strings.ContainsRune(value, 0) {
			return 0, fmt.Errorf("unsafe guest environment variable %q", key)
		}
	}
	args = append(args, id)
	guest, err := guestArgv(command.Args, command.Env)
	if err != nil {
		return 0, err
	}
	args = append(args, guest...)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := d.command(runCtx, args...)
	c.Stdout, c.Stderr = stdout, stderr
	if err := c.Start(); err != nil {
		return 0, err
	}
	failed := make(chan error, 1)
	done := make(chan struct{})
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				checkCtx, stop := context.WithTimeout(runCtx, 5*time.Second)
				checkErr := d.Ready(checkCtx)
				stop()
				if checkErr != nil {
					failed <- checkErr
					cancel()
					return
				}
			}
		}
	}()
	if command.OnStart != nil {
		command.OnStart(c.Process.Pid)
	}
	err = c.Wait()
	close(done)
	// A check already in progress must finish before reporting success; closing
	// done only prevents the next check, not one blocked on the helper.
	<-monitorDone
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	select {
	case gateErr := <-failed:
		cleanupCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		return 0, errors.Join(fmt.Errorf("firewall lost during guest execution: %w", gateErr), d.Destroy(cleanupCtx, id))
	default:
	}
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// Destroy confirms both the owned VM and its bounded writable volume are gone.
// An unlabeled collision is never deleted, even if it has sandboxd's prefix.
func (d *AppleDriver) Destroy(ctx context.Context, id string) error {
	_, found, err := d.lookup(ctx, id)
	if err != nil {
		return err
	}
	if found {
		_, deleteErr := d.output(ctx, "delete", "--force", id)
		_, still, lookupErr := d.lookup(ctx, id)
		if lookupErr != nil {
			return errors.Join(deleteErr, lookupErr)
		}
		if still {
			return errors.Join(deleteErr, fmt.Errorf("container %q remains after delete", id))
		}
	}
	present, err := d.lookupVolume(ctx, id)
	if err != nil {
		return err
	}
	if present {
		_, deleteErr := d.output(ctx, "volume", "delete", id)
		still, lookupErr := d.lookupVolume(ctx, id)
		if lookupErr != nil {
			return errors.Join(deleteErr, lookupErr)
		}
		if still {
			return errors.Join(deleteErr, fmt.Errorf("volume %q remains after delete", id))
		}
	}
	return nil
}
