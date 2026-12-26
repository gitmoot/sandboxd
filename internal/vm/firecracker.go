//go:build linux

package vm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/sandboxd/internal/egress"
	"github.com/gitmoot/sandboxd/internal/guestagent"
	"github.com/gitmoot/sandboxd/internal/tunnel"
)

const (
	fcNetnsPrefix = "sbx-" // the default instance's; see fcInstanceNames
	fcNetCgroup   = "net-"
	fcGuestTap    = "sbxvm0"
	fcSlirpTap    = "sbxsl0"
	fcGuestAddr   = "10.200.0.2"
	fcGatewayAddr = "10.200.0.1"
	fcGatewayCIDR = fcGatewayAddr + "/30"
	fcGuestMAC    = "06:00:0a:c8:00:02"
	// fcGatewayMAC is every VM tap's own address. It is fixed, not random
	// per namespace, so a guest restored from a snapshot finds the gateway
	// at the MAC its ARP cache already holds.
	fcGatewayMAC = "06:00:0a:c8:00:01"
	fcGuestCID   = 3
	fcHostTable  = "sbx_fc" // the default instance's; see fcInstanceNames
	fcNetnsTable = "sbx_vm"
	fcUIDStride  = 1000
	// fcMaxSlots leaves the last UID pair of each stride to the one
	// template snapshot build VM (fcBuildSlot).
	fcMaxSlots     = fcUIDStride - 1
	fcVMMOverhead  = 128 // MiB above guest RAM for the VMM; past it, memory.high throttles
	fcWritebackMiB = 256 // MiB above that for dirty page cache waiting on writeback
	fcVMMPids      = 64
	fcNetMemoryMax = 256 << 20
	fcNetPids      = 16
	fcVsockDir     = "run"
	fcVsockName    = "v.sock"
	fcVsockPath    = "/" + fcVsockDir + "/" + fcVsockName
	fcConfigPath   = "/vm.json"
	fcMaxCPUs      = 32
	fcMinMemoryMiB = 128
	fcMaxMemoryMiB = 256 << 10
	// fcHostAlias is slirp4netns's virtual host address. With host loopback
	// enabled, slirp4netns connects there as the NAT UID to fcHostLoopback.
	fcHostAlias    = "10.0.2.2"
	fcHostLoopback = "127.0.0.1"
)

var fcSlotName = regexp.MustCompile(`^sbx[0-9]{1,3}$`)

// FirecrackerConfig fixes a Linux/KVM worker. All paths are absolute. Root
// holds the per-VM jails (Root/jail) and ownership records (Root/run); the
// kernel and images must be on the same filesystem so they can be hard-linked
// read-only into each jail.
type FirecrackerConfig struct {
	// Instance names one of several sandboxd instances on a host (see
	// ValidateFirecrackerInstance); empty is the default instance, whose
	// host names are those of a host with one instance.
	Instance string
	// ClaimDir holds the instance claims (Claim), on a tmpfs: a claim lasts
	// until reboot, exactly as long as guests can.
	ClaimDir    string
	Root        string
	Firecracker string
	Jailer      string
	Kernel      string
	Images      []string
	Slots       []string
	// UIDBase is the first host UID of the VMMs; slot i runs its VMM as
	// UIDBase+i and its user-mode network stack as UIDBase+1000+i.
	UIDBase      int
	HomeDiskMiB  int
	DiskFloorMiB int
	BootTimeout  time.Duration
	// ConsoleLog keeps the guest serial console in <jail>/console.log for
	// debugging. Off by default; the log is bounded by the VMM's fsize limit.
	// Without it an envd guest's console is kept in memory for the logs API
	// (Console); with it, it goes only to the file.
	ConsoleLog bool
	// DenyCIDRs extends both guest deny lists, for example with a cloud
	// provider's metadata endpoints on public addresses.
	DenyCIDRs []netip.Prefix
	// HostPort, when nonzero, is the one host TCP port guests may reach:
	// fcHostAlias:HostPort in the guest is the host's 127.0.0.1:HostPort,
	// for a host service such as a credential gateway. Every other host
	// port and address stays denied. Zero (the default) allows none.
	HostPort int
	// VolumeBudgetMiB, when nonzero, enables durable volumes (Volumes): the
	// total MiB all volumes may take. Each volume is a VolumeMiB ext4 file
	// in VolumeDir, which must be on Root's filesystem (it is hard-linked
	// into the jail of the VM it is attached to). Zero keeps volumes off;
	// VolumeDir and VolumeMiB are then ignored.
	VolumeBudgetMiB int
	VolumeMiB       int
	VolumeDir       string
	// Balloon gives every VM a virtio-balloon device with free page
	// reporting: the guest kernel hands pages it has freed back to the
	// host, so a VM's resident memory follows what the guest uses rather
	// than its peak. The balloon itself is never inflated. Off by default:
	// every VM then boots exactly as before.
	Balloon bool
	// Snapshots starts VMs by restoring a template snapshot instead of
	// booting (firecracker_snapshot.go): built once per image and VM shape
	// in the background, after the first cold boot that needs it. A VM
	// whose snapshot is missing, outdated or rejected cold boots, and the
	// reason is logged. Off by default: every VM then boots as before.
	Snapshots bool
	// CPUs and MemoryMiB are the VM shape this host serves (sandboxd's
	// -cpus and -memory-mib), TemplateShapes the further shapes templates
	// registered with their own give its VMs. A current template snapshot
	// no VM uses is collected once none was built or restored from for
	// fcSnapshotServedIdle when it is of a served shape, for fcSnapshotIdle
	// when it is of any other, such as one left by an earlier
	// configuration. Zero serves no shape in particular, so every snapshot
	// is kept only fcSnapshotIdle.
	CPUs, MemoryMiB int
	TemplateShapes  []Shape
	// MemoryFloorMiB, when nonzero, refuses a new VM (ErrMemoryPressure)
	// while the host's available memory (MemAvailable) is below it:
	// capacity then follows what VMs really use, not their configured RAM.
	MemoryFloorMiB int
}

// FirecrackerDriver runs one Firecracker microVM per sandbox under the jailer:
// a separate UID pair per VM, a chroot, cgroup v2 CPU, memory and PID limits,
// a read-only root image, a fresh private ext4 home disk, and a private
// network namespace whose only exit is a user-mode NAT (slirp4netns) confined
// by the sandboxd-owned nftables table. The host reaches the guest agent only
// over vsock.
type FirecrackerDriver struct {
	cfg          FirecrackerConfig
	images       map[string]struct{}
	deny4, deny6 []string
	host         fcHost
	names        fcNames

	mu    sync.Mutex
	armed string
	// claim is the locked claim file (Claim), held until a clean Disarm.
	claim *os.File

	// firewall is the one monitor that re-checks the host table for every
	// running command and open envd stream, every firewallEvery.
	firewall      fcFirewallMonitor
	firewallEvery time.Duration
	// lost carries the first firewall loss the event path (or its failing
	// subscription) found, for the daemon to stop on (FirewallLost).
	lost     chan error
	lostOnce sync.Once

	// consoles keeps the console output of envd guests started by this
	// process (see firecracker_console.go).
	consoleMu sync.Mutex
	consoles  map[string]*Console

	// volumeMu orders every volume create, delete, attach and release, so
	// an attach's in-use check and its record write are one step.
	volumeMu        sync.Mutex
	volumeTransfers map[string]fcVolumeTransfer
	// mkfs is the trusted host mke2fs, set when volumes are on.
	mkfs string

	// egressMu orders every egress update and record removal, so an update
	// never rewrites the record of a VM that Destroy has just removed.
	egressMu sync.Mutex

	// snap is the template snapshot state (firecracker_snapshot.go).
	snap fcSnapshots

	// writes are the snapshot writes (pauses and template builds) admitted
	// under Root and not yet done (firecracker_disk.go); writesMu guards
	// them.
	writesMu sync.Mutex
	writes   map[*fcWrite]struct{}

	// attaches caches, per VM, whether its guest agent keeps tagged
	// commands (agentAttaches); Destroy forgets the VM.
	attachMu sync.Mutex
	attaches map[string]bool
}

var (
	_ Driver             = (*FirecrackerDriver)(nil)
	_ ResourceMeter      = (*FirecrackerDriver)(nil)
	_ PortDialer         = (*FirecrackerDriver)(nil)
	_ Volumes            = (*FirecrackerDriver)(nil)
	_ EgressPolicies     = (*FirecrackerDriver)(nil)
	_ HostMemoryReporter = (*FirecrackerDriver)(nil)
	_ Attacher           = (*FirecrackerDriver)(nil)
)

// fcHost is every host operation the driver performs outside Root. The
// production implementation is linuxFCHost; tests substitute a fake.
type fcHost interface {
	TrustedFile(path string, executable bool) error
	FreeBytes(path string) (uint64, error)
	// WrittenBytes is the disk space file name in the open directory dir
	// takes, if it is a regular file of owner with one link; 0 for
	// anything else, a missing file included. Nothing is followed.
	WrittenBytes(dir int, name string, owner int) uint64
	Chown(path string, uid, gid int) error
	// ChownAt changes the owner of name in the open directory dir, without
	// following a symlink or resolving anything above dir.
	ChownAt(dir int, name string, uid, gid int) error
	// FormatVolume runs the trusted mkfs binary on the volume image file
	// path; nothing is mounted on the host.
	FormatVolume(ctx context.Context, mkfs, path string) error
	// ResizeVolume runs the trusted e2fsck (-f -p) and resize2fs on a
	// volume image file already extended to its new size. Nothing is mounted.
	// lock is the flocked disk file; the tools inherit it (see volumeLocked).
	ResizeVolume(ctx context.Context, e2fsck, resize2fs, path string, lock *os.File) error

	ApplyFirewall(ctx context.Context, ruleset string) error
	FirewallState(ctx context.Context) (string, error)
	RemoveFirewall(ctx context.Context) error
	// MonitorRuleset subscribes to the host namespace's nftables change
	// events and calls event once per event until ctx ends or the
	// subscription stops, which it reports.
	MonitorRuleset(ctx context.Context, event func()) error

	EnsureCgroupParent() error
	RemoveCgroupParent() error
	Cgroups() ([]string, error)
	CgroupPopulated(name string) (bool, error)
	CgroupStats(name string) (fcCgroupSample, error)
	KillCgroup(ctx context.Context, name string) error

	Netns() ([]string, error)
	NetnsPath(name string) string
	CreateNetwork(ctx context.Context, network fcNetwork) error
	DeleteNetns(ctx context.Context, name string) error
	// ReplaceNetnsFirewall atomically replaces the namespace's table with
	// ruleset in one nft transaction and returns its `nft -s list` readback.
	ReplaceNetnsFirewall(ctx context.Context, netns, ruleset string) (string, error)

	// StartVMM runs the jailer with console as its and the VMM's stdout and
	// stderr, the guest serial console.
	StartVMM(ctx context.Context, jailer string, args []string, console *os.File) error
	// Dial connects to the VMM's vsock socket <chroot>/run/v.sock, which
	// must be a socket owned by owner, without following symlinks.
	Dial(ctx context.Context, chroot string, owner int) (net.Conn, error)
	// DialAPI connects to the VMM's API socket <chroot>/run/api.sock, of a
	// VMM started with one, exactly as Dial does.
	DialAPI(ctx context.Context, chroot string, owner int) (net.Conn, error)
	// SnapshotFacts reports what a snapshot is tied to beyond its files:
	// the Firecracker binary's version, the host kernel and the host CPU.
	SnapshotFacts(ctx context.Context, firecracker string) (fcHostFacts, error)
	// HostMemory samples the host's memory (/proc/meminfo, and
	// /proc/pressure/memory when the kernel has it).
	HostMemory() (HostMemory, error)
}

// fcCgroupSample is one reading of a VMM cgroup: cpu.stat usage_usec,
// memory.current, memory.max and the file-backed (page cache) bytes of
// memory.stat.
type fcCgroupSample struct {
	CPUUsec, Memory, MemoryMax, File uint64
}

// fcNetwork is one VM's private network: a namespace owned by a user
// namespace of NetUID, the VMM's tap (owned by VMMUID), the namespace's own
// nftables table, and slirp4netns running as NetUID in Cgroup. A nonzero
// HostPort enables slirp4netns's host loopback, and the namespace table must
// then list exactly fcNetnsHostPortRule(HostPort) or the network fails. A
// nonempty Marker (an egress policy table's) must read back too.
type fcNetwork struct {
	Netns    string
	Cgroup   string
	NetUID   int
	VMMUID   int
	Ruleset  string
	HostPort int
	Marker   string
}

// fcMeta is the ownership record of one VM, written before any host state
// exists and removed last.
type fcMeta struct {
	ID        string `json:"id"`
	Slot      string `json:"slot"`
	VMMUID    int    `json:"vmmUid"`
	NetUID    int    `json:"netUid"`
	Image     string `json:"image"`
	CPUs      int    `json:"cpus"`
	MemoryMiB int    `json:"memoryMiB"`
	// Envd marks an e2b guest (Spec.Envd); only those serve DialPort.
	Envd bool `json:"envd,omitempty"`
	// Hardened marks a hardened e2b guest (Spec.Hardened).
	Hardened bool `json:"hardened,omitempty"`
	// Volume is the attached volume's ID, VolumePath its ext4 file on the
	// host and VolumeMiB its size. The record holds the volume until it is
	// removed, and lets Destroy return the file to root whatever the
	// current configuration.
	Volume     string `json:"volume,omitempty"`
	VolumePath string `json:"volumePath,omitempty"`
	VolumeMiB  int    `json:"volumeMiB,omitempty"`
	// Egress is the VM's egress policy (Spec.Egress, then UpdateEgress);
	// nil for a VM created without one, whose table is fcNetnsRuleset.
	Egress *EgressPolicy `json:"egress,omitempty"`
	// Snapshot names the template snapshot the VM was restored from ("" for
	// a cold boot, and once the VM was paused). The records are the
	// snapshots' reference counts: one is collected only once no record
	// names it.
	Snapshot string `json:"snapshot,omitempty"`
	// Paused marks a VM Pause stopped: its snapshot is in its jail and it
	// keeps nothing else on the host (see firecracker_pause.go).
	Paused bool `json:"paused,omitempty"`
}

func cleanAbs(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

// NewFirecrackerDriver validates cfg against the real host.
func NewFirecrackerDriver(cfg FirecrackerConfig) (*FirecrackerDriver, error) {
	return newFirecrackerDriver(cfg, newLinuxFCHost(fcInstanceNames(cfg.Instance)))
}

func newFirecrackerDriver(cfg FirecrackerConfig, host fcHost) (*FirecrackerDriver, error) {
	for _, path := range []string{cfg.Root, cfg.Firecracker, cfg.Jailer, cfg.Kernel} {
		if !cleanAbs(path) {
			return nil, fmt.Errorf("Firecracker paths must be absolute and clean: %q", path)
		}
	}
	if !strings.Contains(filepath.Base(cfg.Firecracker), "firecracker") {
		return nil, errors.New("the jailer requires a Firecracker binary whose name contains \"firecracker\"")
	}
	if len(cfg.Images) == 0 {
		return nil, errors.New("Firecracker image allowlist must not be empty")
	}
	if len(cfg.Slots) == 0 || len(cfg.Slots) > fcMaxSlots {
		return nil, fmt.Errorf("Firecracker worker needs between 1 and %d slots", fcMaxSlots)
	}
	for i, slot := range cfg.Slots {
		if slot != "sbx"+strconv.Itoa(i) || !fcSlotName.MatchString(slot) {
			return nil, fmt.Errorf("Firecracker slot %d must be named sbx%d", i, i)
		}
	}
	if cfg.UIDBase < 1<<20 || cfg.UIDBase > 1<<30 {
		return nil, errors.New("Firecracker UID base must be between 2^20 and 2^30")
	}
	if cfg.HomeDiskMiB < 64 || cfg.HomeDiskMiB > 1<<20 || cfg.DiskFloorMiB < 0 {
		return nil, errors.New("invalid Firecracker home disk size or disk floor")
	}
	// The host floor is not a guest size: any amount of host memory that
	// counts in bytes is valid.
	if cfg.MemoryFloorMiB < 0 || int64(cfg.MemoryFloorMiB) > math.MaxInt64>>20 {
		return nil, errors.New("invalid Firecracker memory floor")
	}
	if cfg.Snapshots && (cfg.CPUs != 0 || cfg.MemoryMiB != 0) && !fcValidShape(cfg.CPUs, cfg.MemoryMiB) {
		return nil, errors.New("Firecracker VM shape out of range")
	}
	for _, shape := range cfg.TemplateShapes {
		if !fcValidShape(shape.CPUs, shape.MemoryMiB) {
			return nil, fmt.Errorf("Firecracker template VM shape %d vCPUs, %d MiB out of range (1-%d vCPUs, %d-%d MiB)",
				shape.CPUs, shape.MemoryMiB, fcMaxCPUs, fcMinMemoryMiB, fcMaxMemoryMiB)
		}
	}
	if cfg.BootTimeout <= 0 {
		return nil, errors.New("Firecracker boot timeout must be positive")
	}
	if err := ValidateFirecrackerHostPort(cfg.HostPort); err != nil {
		return nil, err
	}
	if err := ValidateFirecrackerInstance(cfg.Instance); err != nil {
		return nil, err
	}
	for _, path := range []string{cfg.Firecracker, cfg.Jailer} {
		if err := host.TrustedFile(path, true); err != nil {
			return nil, err
		}
	}
	images := make(map[string]struct{}, len(cfg.Images))
	for _, image := range append([]string{cfg.Kernel}, cfg.Images...) {
		if !cleanAbs(image) {
			return nil, fmt.Errorf("Firecracker image paths must be absolute and clean: %q", image)
		}
		if err := host.TrustedFile(image, false); err != nil {
			return nil, err
		}
		if image != cfg.Kernel {
			images[image] = struct{}{}
		}
	}
	// Host addresses on every interface are denied separately (fib daddr
	// type local).
	deny4, deny6, err := egress.Deny(cfg.DenyCIDRs)
	if err != nil {
		return nil, fmt.Errorf("invalid Firecracker %w", err)
	}
	cfg.Images = slices.Clone(cfg.Images)
	cfg.Slots = slices.Clone(cfg.Slots)
	cfg.TemplateShapes = slices.Clone(cfg.TemplateShapes)
	cfg.DenyCIDRs = slices.Clone(cfg.DenyCIDRs)
	d := &FirecrackerDriver{cfg: cfg, images: images, deny4: prefixStrings(deny4), deny6: prefixStrings(deny6), host: host,
		names: fcInstanceNames(cfg.Instance), firewallEvery: time.Second, lost: make(chan error, 1)}
	if cfg.VolumeBudgetMiB != 0 {
		if err := d.initVolumes(); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		out[i] = prefix.String()
	}
	return out
}

func (d *FirecrackerDriver) runDir() string   { return filepath.Join(d.cfg.Root, "run") }
func (d *FirecrackerDriver) jailBase() string { return filepath.Join(d.cfg.Root, "jail") }
func (d *FirecrackerDriver) jailsDir() string {
	return filepath.Join(d.jailBase(), filepath.Base(d.cfg.Firecracker))
}
func (d *FirecrackerDriver) jailDir(id string) string  { return filepath.Join(d.jailsDir(), id) }
func (d *FirecrackerDriver) chroot(id string) string   { return filepath.Join(d.jailDir(id), "root") }
func (d *FirecrackerDriver) metaPath(id string) string { return filepath.Join(d.runDir(), id+".json") }
func (d *FirecrackerDriver) uidRange() (int, int) {
	return d.cfg.UIDBase, d.cfg.UIDBase + 2*fcUIDStride - 1
}

// fcHostRuleset is the sandboxd-owned host table. Every socket of a VMM or
// user-mode network stack UID is denied host addresses (on every interface),
// private and special ranges; everything else is the internet. The output
// hook only adds rejects for those UIDs and never touches other tables,
// Docker or iptables chains. auto-merge accepts overlapping deny entries.
// A nonzero hostPort lets the NAT UIDs (never the VMMs) open TCP connections
// to 127.0.0.1:hostPort, where slirp4netns sends guest connections to
// fcHostAlias:hostPort; no other host address or port.
func fcHostRuleset(table string, uidLow, uidHigh int, deny4, deny6 []string, hostPort int) string {
	exception := ""
	if hostPort != 0 {
		exception = "\t\t" + fcHostPortRule(uidLow+fcUIDStride, uidHigh, hostPort) + "\n"
	}
	return fmt.Sprintf(`table inet %s {
	set deny4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { %s }
	}
	set deny6 {
		type ipv6_addr
		flags interval
		auto-merge
		elements = { %s }
	}
	chain output {
		type filter hook output priority filter - 10; policy accept;
		meta skuid %d-%d jump guest
	}
	chain guest {
%s		fib daddr type { local, broadcast, multicast, anycast } counter reject with icmpx type admin-prohibited
		ip daddr @deny4 counter reject with icmpx type admin-prohibited
		ip6 daddr @deny6 counter reject with icmpx type admin-prohibited
	}
}
`, table, strings.Join(deny4, ", "), strings.Join(deny6, ", "), uidLow, uidHigh, exception)
}

// fcHostPortRule is the host table's one exception, exactly as
// `nft -s list` prints it back.
func fcHostPortRule(netLow, netHigh, port int) string {
	return fmt.Sprintf("meta skuid %d-%d ip daddr %s tcp dport %d accept", netLow, netHigh, fcHostLoopback, port)
}

// fcNetnsHostPortRule is the namespace table's one exception, exactly as
// `nft -s list` prints it back.
func fcNetnsHostPortRule(port int) string {
	return fmt.Sprintf("iifname %q oifname %q ip daddr %s tcp dport %d accept", fcGuestTap, fcSlirpTap, fcHostAlias, port)
}

// fcNetnsRuleset confines the VM's own namespace: the guest may only be
// forwarded to public addresses through the NAT tap, never to the namespace
// itself, the NAT's virtual host (10.0.2.2) or its resolver. A nonzero
// hostPort is the one exception: TCP to 10.0.2.2:hostPort is forwarded.
func fcNetnsRuleset(deny4 []string, hostPort int) string {
	exception := ""
	if hostPort != 0 {
		exception = "\t\t" + fcNetnsHostPortRule(hostPort) + "\n"
	}
	return fmt.Sprintf(`table inet %s {
	set deny4 {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { %s }
	}
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		iifname %[3]q reject with icmpx type admin-prohibited
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
%[5]s		iifname %[3]q oifname %[4]q meta nfproto ipv4 ip daddr != @deny4 accept
		iifname %[3]q reject with icmpx type admin-prohibited
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname %[4]q masquerade
	}
}
`, fcNetnsTable, strings.Join(deny4, ", "), fcGuestTap, fcSlirpTap, exception)
}

// Arm creates the cgroup parent and atomically (re)installs the host table,
// then records its exact state for Ready. Call it before admitting guests,
// including after a daemon restart with surviving guests. It then removes
// what an interrupted template snapshot build left, lets snapshot builds
// and due collections start again (stopBuilds stopped them) and collects
// snapshots no VM uses that this host will not restore (all of them with
// snapshots off).
func (d *FirecrackerDriver) Arm(ctx context.Context) error {
	if err := d.arm(ctx); err != nil {
		return err
	}
	if err := d.removeBuilds(ctx); err != nil {
		return err
	}
	d.snap.mu.Lock()
	d.snap.stopped = false
	d.snap.mu.Unlock()
	d.collectSnapshots()
	return nil
}

func (d *FirecrackerDriver) arm(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.armed = ""
	if err := d.host.EnsureCgroupParent(); err != nil {
		return err
	}
	low, high := d.uidRange()
	if err := d.host.ApplyFirewall(ctx, fcHostRuleset(d.names.table, low, high, d.deny4, d.deny6, d.cfg.HostPort)); err != nil {
		return err
	}
	state, err := d.host.FirewallState(ctx)
	if err != nil {
		return err
	}
	if state == "" {
		return errors.New("host firewall table is empty after install")
	}
	if err := fcCheckHostPortState(state, low+fcUIDStride, high, d.cfg.HostPort); err != nil {
		return err
	}
	d.armed = state
	return nil
}

// fcCheckHostPortState requires the host table's readback to hold the host
// port exception exactly when one is configured, as the guest chain's first
// rule, and no other accept rule. Ready then compares every later readback
// with this one, so the monitor covers the exception too.
func fcCheckHostPortState(state string, netLow, netHigh, hostPort int) error {
	var accepts []string
	inGuest, first := false, ""
	for line := range strings.Lines(state) {
		line = strings.TrimSpace(line)
		switch {
		case line == "chain guest {":
			inGuest = true
		case inGuest && line == "}":
			inGuest = false
		case inGuest && line != "" && first == "":
			first = line
		}
		if strings.HasSuffix(line, " accept") && !strings.HasPrefix(line, "type ") {
			accepts = append(accepts, line)
		}
	}
	if hostPort == 0 {
		if len(accepts) != 0 {
			return fmt.Errorf("host firewall table has unexpected accept rules %q", accepts)
		}
		return nil
	}
	want := fcHostPortRule(netLow, netHigh, hostPort)
	if first != want || len(accepts) != 1 {
		return fmt.Errorf("host firewall table does not read back the host port exception %q first (accept rules %q)", want, accepts)
	}
	return nil
}

// fcCheckNetnsHostPortState requires a namespace table's readback to name
// the NAT's host alias, or any port, only in the host port exception, and
// to hold that exception exactly when one is configured. Set elements are
// not rules: an egress policy may list the alias (always denied first).
func fcCheckNetnsHostPortState(state string, hostPort int) error {
	want := ""
	if hostPort != 0 {
		want = fcNetnsHostPortRule(hostPort)
	}
	found, inSet := false, false
	for line := range strings.Lines(state) {
		line = strings.TrimSpace(line)
		// nft prints a set's last element and its closing brace on one
		// line, so a lone brace ends the set block.
		if inSet || strings.HasPrefix(line, "set ") && strings.HasSuffix(line, "{") {
			inSet = line != "}"
			continue
		}
		if !strings.Contains(line, fcHostAlias) && !strings.Contains(line, "dport") {
			continue
		}
		if want == "" || line != want || found {
			return fmt.Errorf("namespace firewall table has unexpected host rule %q", line)
		}
		found = true
	}
	if want != "" && !found {
		return fmt.Errorf("namespace firewall table does not read back the host port exception %q", want)
	}
	return nil
}

// errFirewallLost is a check that observed the host table missing or
// changed, as opposed to one that could not complete.
var errFirewallLost = errors.New("host firewall lost")

// Ready confirms the host table is still exactly as armed.
func (d *FirecrackerDriver) Ready(ctx context.Context) error {
	d.mu.Lock()
	armed := d.armed
	d.mu.Unlock()
	if armed == "" {
		return fmt.Errorf("%w: host firewall is not armed", errFirewallLost)
	}
	state, err := d.host.FirewallState(ctx)
	if err != nil {
		d.firewall.confirmed("")
		return fmt.Errorf("host firewall check failed: %w", err)
	}
	if state != armed {
		d.firewall.confirmed("")
		return fmt.Errorf("%w: host firewall table changed since it was armed", errFirewallLost)
	}
	d.firewall.confirmed(armed)
	return nil
}

// firewallReady is Ready, answered from the monitor's latest check when that
// confirmed the current table less than one check interval ago: dials and
// commands then cost no extra nft run. A table lost since is caught by the
// monitor within the interval, which destroys every watched VM.
func (d *FirecrackerDriver) firewallReady(ctx context.Context) error {
	d.mu.Lock()
	armed := d.armed
	d.mu.Unlock()
	if armed != "" && d.firewall.fresh(armed, d.firewallEvery) {
		return nil
	}
	return d.Ready(ctx)
}

// HostTable is the name of this instance's host nftables table (inet).
func (d *FirecrackerDriver) HostTable() string { return d.names.table }

// Disarm removes the host table and cgroup parent once no VM but paused ones
// remains, then the instance's claim. Snapshot builds and collections are
// stopped first (stopBuilds), and one still running awaited. Paused VMs hold
// no host state outside Root and resume under the next start's table.
func (d *FirecrackerDriver) Disarm(ctx context.Context) error {
	if err := d.stopBuilds(ctx); err != nil {
		return err
	}
	vms, err := d.inventory()
	if err != nil {
		return err
	}
	if remain := slices.DeleteFunc(vms, fcVM.paused); len(remain) != 0 {
		return fmt.Errorf("%d Firecracker VMs remain; destroy them before disarming", len(remain))
	}
	d.mu.Lock()
	d.armed = ""
	d.mu.Unlock()
	if err := errors.Join(d.host.RemoveFirewall(ctx), d.host.RemoveCgroupParent()); err != nil {
		return err
	}
	return d.releaseClaim()
}

// Detach stops snapshot builds and collections (stopBuilds, which removes a
// build's VM) and leaves everything else: running and paused VMs, the host
// table, the cgroup parent and the claim stay as a daemon kill leaves them,
// for the next start's Arm and the control plane's reconciliation to take
// back. The exiting daemon calls it; a guest operation still under way then
// ends with the process, as after a crash.
func (d *FirecrackerDriver) Detach(ctx context.Context) error {
	return d.stopBuilds(ctx)
}

// CleanupGuests destroys every VM this driver owns except paused ones (kept
// for Resume after the next start), after stopping snapshot builds and
// collections (stopBuilds): a build still running removes its VM.
func (d *FirecrackerDriver) CleanupGuests(ctx context.Context) error {
	if err := d.stopBuilds(ctx); err != nil {
		return err
	}
	vms, err := d.inventory()
	if err != nil {
		return err
	}
	var errs []error
	for _, vm := range vms {
		if !vm.paused() {
			errs = append(errs, d.Destroy(ctx, vm.id))
		}
	}
	return errors.Join(errs...)
}

// fcVM is every trace of one VM found on the host.
type fcVM struct {
	id      string
	meta    *fcMeta
	netns   bool
	jail    bool
	vmm     bool // VMM cgroup exists
	vmmUp   bool // VMM cgroup has processes
	network bool
	netUp   bool
}

func (vm fcVM) running() bool {
	return vm.up() && !vm.meta.Paused
}

// up reports VM vm's VMM and network stack running in its namespace,
// whatever its record says: a resume confirms this before it records the VM
// as running.
func (vm fcVM) up() bool {
	return vm.meta != nil && vm.netns && vm.vmmUp && vm.netUp
}

func (d *FirecrackerDriver) readMeta(id string) (*fcMeta, error) {
	data, err := os.ReadFile(d.metaPath(id))
	if err != nil {
		return nil, err
	}
	var meta fcMeta
	if json.Unmarshal(data, &meta) != nil || meta.ID != id || !slices.Contains(d.cfg.Slots, meta.Slot) {
		return nil, nil
	}
	if meta.Volume != "" && (!ValidVolumeID(meta.Volume) || !cleanAbs(meta.VolumePath) ||
		filepath.Base(meta.VolumePath) != meta.Volume+".ext4" || meta.VolumeMiB < 1) {
		return nil, nil
	}
	if meta.Egress != nil && validEgress(*meta.Egress) != nil {
		return nil, nil
	}
	if meta.Snapshot != "" && !fcSnapshotName.MatchString(meta.Snapshot) {
		return nil, nil
	}
	slot := slices.Index(d.cfg.Slots, meta.Slot)
	if meta.VMMUID != d.cfg.UIDBase+slot || meta.NetUID != d.cfg.UIDBase+fcUIDStride+slot {
		return nil, nil
	}
	return &meta, nil
}

func readDirNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

// inventory merges every trace (records, jails, namespaces, cgroups) into a
// complete list. Any unreadable source or foreign name makes it fail rather
// than report an incomplete observation. The template snapshot build VM is
// not a sandbox: its traces are left out (see buildTraces).
func (d *FirecrackerDriver) inventory() ([]fcVM, error) {
	vms := map[string]*fcVM{}
	get := func(id string) (*fcVM, error) {
		if fcBuildID.MatchString(id) {
			return &fcVM{id: id}, nil // not kept
		}
		if err := validAppleID(id); err != nil {
			return nil, fmt.Errorf("incomplete Firecracker inventory: %w", err)
		}
		vm, ok := vms[id]
		if !ok {
			vm = &fcVM{id: id}
			vms[id] = vm
		}
		return vm, nil
	}
	records, err := readDirNames(d.runDir())
	if err != nil {
		return nil, err
	}
	for _, name := range records {
		id, ok := strings.CutSuffix(name, ".json")
		if !ok {
			return nil, fmt.Errorf("incomplete Firecracker inventory: unexpected record %q", name)
		}
		vm, err := get(id)
		if err != nil {
			return nil, err
		}
		meta, err := d.readMeta(id)
		if err != nil {
			return nil, err
		}
		vm.meta = meta
	}
	jails, err := readDirNames(d.jailsDir())
	if err != nil {
		return nil, err
	}
	for _, id := range jails {
		vm, err := get(id)
		if err != nil {
			return nil, err
		}
		vm.jail = true
	}
	namespaces, err := d.host.Netns()
	if err != nil {
		return nil, err
	}
	for _, name := range namespaces {
		id, ok := strings.CutPrefix(name, d.names.netnsPrefix)
		if !ok {
			continue
		}
		vm, err := get(id)
		if err != nil {
			return nil, err
		}
		vm.netns = true
	}
	cgroups, err := d.host.Cgroups()
	if err != nil {
		return nil, err
	}
	for _, name := range cgroups {
		id, network := strings.CutPrefix(name, fcNetCgroup)
		vm, err := get(id)
		if err != nil {
			return nil, err
		}
		populated, err := d.host.CgroupPopulated(name)
		if err != nil {
			return nil, err
		}
		if network {
			vm.network, vm.netUp = true, populated
		} else {
			vm.vmm, vm.vmmUp = true, populated
		}
	}
	ids := make([]string, 0, len(vms))
	for id := range vms {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]fcVM, 0, len(ids))
	for _, id := range ids {
		out = append(out, *vms[id])
	}
	return out, nil
}

func (d *FirecrackerDriver) lookup(id string) (fcVM, bool, error) {
	vms, err := d.inventory()
	if err != nil {
		return fcVM{}, false, err
	}
	for _, vm := range vms {
		if vm.id == id {
			return vm, true, nil
		}
	}
	return fcVM{}, false, nil
}

// List reports every VM with any host trace. Only a VM whose record,
// namespace, VMM and network stack are all present is running, and only one
// whose record says paused and whose jail alone remains is paused; anything
// else is stopped and must be destroyed by the caller.
func (d *FirecrackerDriver) List(ctx context.Context) ([]Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vms, err := d.inventory()
	if err != nil {
		return nil, err
	}
	instances := make([]Instance, 0, len(vms))
	for _, vm := range vms {
		instance := Instance{ID: vm.id, Running: vm.running(), Paused: vm.paused()}
		if vm.meta != nil && (vm.netns || instance.Paused) {
			instance.Network = vm.meta.Slot
		}
		instances = append(instances, instance)
	}
	return instances, nil
}

// fcEnvdBootArg tells the guest agent to boot an e2b guest: a writable
// overlay root and upstream envd (cmd/sandboxd-guest-agent).
const fcEnvdBootArg = "sandboxd.envd=1"

// bootArgs names hardening and an attached volume's guest path only when the
// spec asks for them, so any other VM boots exactly as before they existed.
func (d *FirecrackerDriver) bootArgs(spec Spec) string {
	args := "console=ttyS0 reboot=k panic=1 pci=off i8042.noaux i8042.nomux i8042.dumbkbd " +
		"random.trust_cpu=on quiet init=/sbin/sandboxd-agent " +
		"ip=" + fcGuestAddr + "::" + fcGatewayAddr + ":255.255.255.252:sandbox:eth0:off"
	if spec.Envd {
		args += " " + fcEnvdBootArg
	}
	if spec.Hardened {
		args += " " + guestagent.HardenedArg
	}
	if spec.Volume != nil {
		args += " " + guestagent.VolumeArg + spec.Volume.Path
	}
	if d.cfg.Balloon {
		args += " " + guestagent.BalloonArg
	}
	return args
}

func (d *FirecrackerDriver) vmConfig(spec Spec) ([]byte, error) {
	type drive struct {
		ID       string `json:"drive_id"`
		Path     string `json:"path_on_host"`
		Root     bool   `json:"is_root_device"`
		ReadOnly bool   `json:"is_read_only"`
		// Cache is set only on the volume: Writeback passes the guest's
		// flushes to the host file, so a synced volume is on disk.
		Cache string `json:"cache_type,omitempty"`
	}
	drives := []drive{
		{ID: "rootfs", Path: "/rootfs.ext4", Root: true, ReadOnly: true},
		{ID: "home", Path: "/home.ext4"},
	}
	if spec.Volume != nil {
		drives = append(drives, drive{ID: fcVolumeDrive, Path: fcVolumeFile, Cache: "Writeback"})
	}
	config := map[string]any{
		"boot-source":    map[string]any{"kernel_image_path": "/vmlinux", "boot_args": d.bootArgs(spec)},
		"drives":         drives,
		"machine-config": map[string]any{"vcpu_count": spec.CPUs, "mem_size_mib": spec.MemoryMiB, "smt": false},
		"network-interfaces": []map[string]any{
			{"iface_id": "eth0", "host_dev_name": fcGuestTap, "guest_mac": fcGuestMAC},
		},
		"vsock": map[string]any{"guest_cid": fcGuestCID, "uds_path": fcVsockPath},
	}
	if d.cfg.Balloon {
		// Target size 0: the host never takes memory the guest is using.
		// Free page reporting only returns pages the guest has freed;
		// deflate_on_oom is moot at size 0 but keeps a later nonzero
		// target from causing an out-of-memory kill. No statistics: they
		// come from the untrusted guest and nothing here reads them.
		config["balloon"] = map[string]any{
			"amount_mib": 0, "deflate_on_oom": true, "stats_polling_interval_s": 0, "free_page_reporting": true,
		}
	}
	return json.MarshalIndent(config, "", "  ")
}

// fcCgroupMemory is a VM cgroup's memory.high and memory.max in bytes for a
// guest of memoryMiB: the VMM's overhead above guest RAM, then room for the
// guest's disk writes still in flight. Admission reserves the max.
func fcCgroupMemory(memoryMiB int) (high, maxBytes int64) {
	high = int64(memoryMiB+fcVMMOverhead) << 20
	return high, high + int64(fcWritebackMiB)<<20
}

// fcBootArgs are a cold-booted VMM's own arguments: the VM booted from its
// configuration file, and the API socket Pause snapshots it through.
var fcBootArgs = []string{"--api-sock", fcAPIPath, "--config-file", fcConfigPath}

// jailerArgs runs the VMM with vmm as its own arguments. Its file size limit
// covers every file a VMM writes: the home disk, an attached volume, and
// the memory file of a snapshot, since every VMM has an API socket (a
// template build, and every sandbox, which can be paused).
func (d *FirecrackerDriver) jailerArgs(meta fcMeta, vmm ...string) []string {
	fsizeMiB := max(d.cfg.HomeDiskMiB, meta.VolumeMiB, meta.MemoryMiB)
	high, maxBytes := fcCgroupMemory(meta.MemoryMiB)
	args := []string{
		"--id", meta.ID,
		"--exec-file", d.cfg.Firecracker,
		"--uid", strconv.Itoa(meta.VMMUID), "--gid", strconv.Itoa(meta.VMMUID),
		"--chroot-base-dir", d.jailBase(),
		"--netns", d.host.NetnsPath(d.names.netnsPrefix + meta.ID),
		"--new-pid-ns",
		"--cgroup-version", "2",
		"--parent-cgroup", d.names.cgroupParent,
		// The guest's disk writes are page cache on the host, charged here,
		// and dirty pages can't be reclaimed until written back. With only
		// memory.max, a guest that writes while its RAM is full is killed
		// whenever the disk lags (#95). memory.high makes the kernel
		// throttle the VMM and write back instead; memory.max stays above it
		// for the pages already in flight.
		"--cgroup", "memory.high=" + strconv.FormatInt(high, 10),
		"--cgroup", "memory.max=" + strconv.FormatInt(maxBytes, 10),
		"--cgroup", "memory.swap.max=0",
		"--cgroup", "cpu.max=" + strconv.Itoa(meta.CPUs*100000) + " 100000",
		"--cgroup", "pids.max=" + strconv.Itoa(fcVMMPids),
		"--resource-limit", "fsize=" + strconv.FormatInt(int64(fsizeMiB)<<20, 10),
		"--resource-limit", "no-file=256",
		"--",
	}
	return append(append(args, vmm...), "--level", "Warning")
}

// writeFileExcl creates path with exactly mode and data; it never replaces
// an existing file. The mode is set explicitly: the daemon's umask (0077
// under a hardened service manager) must not decide what the VMM can read.
func writeFileExcl(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return errors.Join(err, file.Chmod(mode), file.Sync(), file.Close())
}

// mkdirExact creates one directory with exactly mode, whatever the umask.
func mkdirExact(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// makeJail creates the VM's jail directory and its empty chroot.
func (d *FirecrackerDriver) makeJail(id string) (string, error) {
	root := d.chroot(id)
	for _, dir := range []string{d.jailBase(), d.jailsDir()} {
		if err := mkdirExact(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	if err := mkdirExact(d.jailDir(id), 0o700); err != nil {
		return "", err
	}
	return root, mkdirExact(root, 0o755)
}

// makeRunDir creates the chroot's socket directory, owned by the VMM UID,
// where the VMM binds its vsock (and API) socket.
func (d *FirecrackerDriver) makeRunDir(root string, meta fcMeta) error {
	run := filepath.Join(root, filepath.Dir(fcVsockPath))
	if err := mkdirExact(run, 0o700); err != nil {
		return err
	}
	return d.host.Chown(run, meta.VMMUID, meta.VMMUID)
}

// prepareJail lays out the chroot before the jailer runs: hard links of the
// read-only kernel and root image, a fresh sparse home disk and a socket
// directory owned by the VMM UID, and the world-readable VM configuration.
// The VMM reads these as its own UID, so no mode may depend on the umask.
func (d *FirecrackerDriver) prepareJail(spec Spec, meta fcMeta) error {
	root, err := d.makeJail(spec.ID)
	if err != nil {
		return err
	}
	if err := os.Link(d.cfg.Kernel, filepath.Join(root, "vmlinux")); err != nil {
		return fmt.Errorf("link kernel into jail (same filesystem required): %w", err)
	}
	if err := os.Link(spec.Image, filepath.Join(root, "rootfs.ext4")); err != nil {
		return fmt.Errorf("link image into jail (same filesystem required): %w", err)
	}
	home := filepath.Join(root, "home.ext4")
	file, err := os.OpenFile(home, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Truncate(int64(d.cfg.HomeDiskMiB)<<20), file.Chmod(0o600), file.Close()); err != nil {
		return err
	}
	if err := d.host.Chown(home, meta.VMMUID, meta.VMMUID); err != nil {
		return err
	}
	if err := d.makeRunDir(root, meta); err != nil {
		return err
	}
	if meta.Volume != "" {
		if err := d.linkVolume(root, meta); err != nil {
			return err
		}
	}
	config, err := d.vmConfig(spec)
	if err != nil {
		return err
	}
	return writeFileExcl(filepath.Join(root, fcConfigPath), config, 0o444)
}

// Create boots one VM on spec.Network's slot. Any failure after the record is
// written destroys every trace it created; once the VMM has been started, the

// BootsHardened declares hardened guest support (HardenedBooter).
func (d *FirecrackerDriver) BootsHardened() {}

var _ HardenedBooter = (*FirecrackerDriver)(nil)

// error also carries the head of its output (see fcStartup).
func (d *FirecrackerDriver) Create(ctx context.Context, spec Spec) (Instance, error) {
	if err := validAppleID(spec.ID); err != nil {
		return Instance{}, err
	}
	if _, ok := d.images[spec.Image]; !ok {
		return Instance{}, fmt.Errorf("Firecracker image %q is not allowlisted", spec.Image)
	}
	slot := slices.Index(d.cfg.Slots, spec.Network)
	if slot < 0 {
		return Instance{}, fmt.Errorf("Firecracker slot %q is not configured", spec.Network)
	}
	if !fcValidShape(spec.CPUs, spec.MemoryMiB) {
		return Instance{}, errors.New("Firecracker VM shape out of range")
	}
	// The hardened guest init exists only in the e2b path, and its root is
	// read-only, so a volume needs a mount point below the writable home.
	if spec.Hardened && !spec.Envd {
		return Instance{}, errors.New("only e2b guests can be hardened")
	}
	if spec.Hardened && spec.Volume != nil && !ValidHardenedMountPath(spec.Volume.Path) {
		return Instance{}, fmt.Errorf("%w: a hardened guest mounts a volume only below %s, not at %q", ErrVolumeMountPath, guestagent.HardenedHome, spec.Volume.Path)
	}
	if err := d.checkVolumeSpec(spec); err != nil {
		return Instance{}, err
	}
	egress, err := d.checkEgressSpec(spec)
	if err != nil {
		return Instance{}, err
	}
	if err := d.Ready(ctx); err != nil {
		return Instance{}, fmt.Errorf("firewall is not armed before guest start: %w", err)
	}
	vms, err := d.inventory()
	if err != nil {
		return Instance{}, err
	}
	for _, vm := range vms {
		switch {
		case vm.id == spec.ID:
			return Instance{}, fmt.Errorf("Firecracker VM %q already exists", spec.ID)
		case vm.meta == nil:
			return Instance{}, fmt.Errorf("Firecracker VM %q has no ownership record; destroy it first", vm.id)
		case vm.meta.Slot == spec.Network:
			return Instance{}, fmt.Errorf("Firecracker slot %q is in use by %q", spec.Network, vm.id)
		}
	}
	free, err := d.rootFree()
	if err != nil {
		return Instance{}, err
	}
	if need := uint64(d.cfg.DiskFloorMiB+d.cfg.HomeDiskMiB) << 20; free < need {
		return Instance{}, fmt.Errorf("%w: %d MiB free, %d MiB floor plus %d MiB home disk needed",
			ErrDiskFloor, free>>20, d.cfg.DiskFloorMiB, d.cfg.HomeDiskMiB)
	}
	if err := d.checkMemoryFloor(); err != nil {
		return Instance{}, err
	}
	meta := fcMeta{
		ID: spec.ID, Slot: spec.Network, VMMUID: d.cfg.UIDBase + slot, NetUID: d.cfg.UIDBase + fcUIDStride + slot,
		Image: spec.Image, CPUs: spec.CPUs, MemoryMiB: spec.MemoryMiB, Envd: spec.Envd, Hardened: spec.Hardened, Egress: egress,
	}
	if d.cfg.Snapshots {
		if done, err := d.createFromSnapshot(ctx, spec, meta); done {
			if err != nil {
				return Instance{}, err
			}
			return Instance{ID: spec.ID, Running: true, Network: spec.Network}, nil
		}
	}
	if err := d.writeRecord(spec, &meta); err != nil {
		return Instance{}, err
	}
	startup := &fcStartup{}
	if err := d.start(ctx, spec, meta, startup); err != nil {
		if d.cfg.ConsoleLog {
			startup.readFile(d.consoleLogPath(spec.ID)) // before cleanup removes the jail
		}
		err = errors.Join(err, d.cleanupCreated(spec.ID))
		return Instance{}, startup.annotate(err)
	}
	return Instance{ID: spec.ID, Running: true, Network: spec.Network}, nil
}

// fcValidShape reports whether a VM can have cpus vCPUs and memoryMiB of RAM.
func fcValidShape(cpus, memoryMiB int) bool {
	return cpus >= 1 && cpus <= fcMaxCPUs && memoryMiB >= fcMinMemoryMiB && memoryMiB <= fcMaxMemoryMiB
}

func (d *FirecrackerDriver) start(ctx context.Context, spec Spec, meta fcMeta, startup *fcStartup) error {
	if err := d.prepareJail(spec, meta); err != nil {
		return err
	}
	if err := d.launch(ctx, spec, meta, startup, fcBootArgs...); err != nil {
		return err
	}
	if _, err := d.waitAgent(ctx, spec, meta.VMMUID); err != nil {
		return err
	}
	return d.confirmStarted(ctx, spec.ID)
}

// launch creates the VM's network and runs its VMM, with vmm as the VMM's
// own arguments (jailerArgs), in the prepared jail. An envd guest's console
// is kept.
func (d *FirecrackerDriver) launch(ctx context.Context, spec Spec, meta fcMeta, startup *fcStartup, vmm ...string) error {
	ruleset, marker := d.netnsRuleset(meta.Egress)
	if err := d.host.CreateNetwork(ctx, fcNetwork{
		Netns: d.names.netnsPrefix + spec.ID, Cgroup: fcNetCgroup + spec.ID,
		NetUID: meta.NetUID, VMMUID: meta.VMMUID, Ruleset: ruleset,
		HostPort: d.cfg.HostPort, Marker: marker,
	}); err != nil {
		return err
	}
	console, guest, err := d.consoleSink(spec, startup)
	if err != nil {
		return err
	}
	err = d.host.StartVMM(ctx, d.cfg.Jailer, d.jailerArgs(meta, vmm...), console)
	_ = console.Close() // the VMM holds its own descriptor
	if err != nil {
		return err
	}
	if guest != nil {
		d.keepConsole(spec.ID, guest)
	}
	return nil
}

// confirmStarted requires a started VM's VMM and network stack to be
// running behind the armed firewall before it is handed out.
func (d *FirecrackerDriver) confirmStarted(ctx context.Context, id string) error {
	vm, found, err := d.lookup(id)
	if err != nil {
		return err
	}
	if !found || !vm.up() {
		return fmt.Errorf("Firecracker VM %q did not stay running", id)
	}
	if err := d.Ready(ctx); err != nil {
		return fmt.Errorf("firewall lost after guest start: %w", err)
	}
	return nil
}

// waitAgent polls the guest agent of the VMM running as uid until it
// answers or the VMM is gone. Once it answers, the guest must report every
// feature spec asks for: an image whose agent predates a feature boots
// without it and says nothing. It returns every feature reported.
func (d *FirecrackerDriver) waitAgent(ctx context.Context, spec Spec, uid int) ([]string, error) {
	id := spec.ID
	ctx, cancel := context.WithTimeout(ctx, d.cfg.BootTimeout)
	defer cancel()
	started := time.Now()
	var last error
	for {
		conn, err := d.dialAgentAs(ctx, id, uid)
		if err == nil {
			var features []string
			features, err = guestagent.Ping(ctx, conn)
			_ = conn.Close()
			if err == nil {
				return features, missingFeatures(spec, features)
			}
		}
		last = err
		if time.Since(started) > 3*time.Second {
			populated, perr := d.host.CgroupPopulated(id)
			if perr != nil || !populated {
				return nil, errors.Join(fmt.Errorf("Firecracker VMM for %q exited during boot", id), last, perr)
			}
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(fmt.Errorf("guest agent of %q did not answer: %w", id, ctx.Err()), last)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func missingFeatures(spec Spec, reported []string) error {
	var missing []string
	if spec.Hardened && !slices.Contains(reported, guestagent.FeatureHardened) {
		missing = append(missing, guestagent.FeatureHardened)
	}
	if spec.Volume != nil && !slices.Contains(reported, guestagent.FeatureVolume) {
		missing = append(missing, guestagent.FeatureVolume)
	}
	if len(missing) != 0 {
		return fmt.Errorf("%w: image %s did not apply %s", ErrImageTooOld, spec.Image, strings.Join(missing, ", "))
	}
	return nil
}

func (d *FirecrackerDriver) dialAgent(ctx context.Context, id string) (net.Conn, error) {
	meta, err := d.readMeta(id)
	if err != nil {
		return nil, err
	}
	if meta == nil {
		return nil, fmt.Errorf("Firecracker VM %q has no valid ownership record", id)
	}
	return d.dialAgentAs(ctx, id, meta.VMMUID)
}

// dialAgentAs opens a connection to the guest agent of VM id, whose VMM
// runs as uid.
func (d *FirecrackerDriver) dialAgentAs(ctx context.Context, id string, uid int) (net.Conn, error) {
	conn, err := d.host.Dial(ctx, d.chroot(id), uid)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err = guestagent.Handshake(conn, guestagent.Port)
	if !stop() || err != nil {
		_ = conn.Close()
		return nil, errors.Join(err, ctx.Err())
	}
	return conn, nil
}

func (d *FirecrackerDriver) cleanupCreated(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return d.Destroy(ctx, id)
}

func (d *FirecrackerDriver) running(id string) error {
	vm, found, err := d.lookup(id)
	if err != nil {
		return err
	}
	if !found || !vm.running() {
		return fmt.Errorf("Firecracker VM %q is not running", id)
	}
	return nil
}

// CopyIn streams at most 512 MiB of a regular host file to the guest, where
// the agent writes it as the guest user, creating missing parents (0700) and
// the file (0600) as `umask 077; mkdir -p; cat >` does.
func (d *FirecrackerDriver) CopyIn(ctx context.Context, id, source, destination string) error {
	if !safeGuestPath(destination) {
		return fmt.Errorf("unsafe guest destination %q", destination)
	}
	if !cleanAbs(source) {
		return errors.New("source must be an absolute clean host file path")
	}
	if err := d.running(id); err != nil {
		return err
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
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		return errors.New("copy source changed while opening")
	}
	conn, err := d.dialAgent(ctx, id)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := guestagent.Write(ctx, conn, destination, opened.Size(), in); err != nil {
		return fmt.Errorf("guest copy failed: %w", err)
	}
	return nil
}

// Run executes a command as the guest user through the vsock agent. It
// re-checks the host firewall every second and destroys the VM if it was
// lost. OnStart receives the agent's correlation ID, not a guest PID.
func (d *FirecrackerDriver) Run(ctx context.Context, id string, command Command, stdout, stderr io.Writer) (int, error) {
	if err := d.firewallReady(ctx); err != nil {
		return 0, fmt.Errorf("firewall is not armed before guest execution: %w", err)
	}
	if len(command.Args) == 0 || command.Args[0] == "" {
		return 0, errors.New("empty guest command")
	}
	for _, arg := range command.Args {
		if strings.ContainsRune(arg, 0) {
			return 0, errors.New("NUL in guest command")
		}
	}
	if command.User != "" && command.User != "user" && command.User != "1000" && command.User != "1000:1000" {
		return 0, fmt.Errorf("guest user %q is not permitted", command.User)
	}
	if command.Dir != "" && !safeGuestPath(command.Dir) && command.Dir != "/" {
		return 0, fmt.Errorf("unsafe guest working directory %q", command.Dir)
	}
	for key, value := range command.Env {
		if !envName.MatchString(key) || strings.ContainsRune(value, 0) {
			return 0, fmt.Errorf("unsafe guest environment variable %q", key)
		}
	}
	if err := d.running(id); err != nil {
		return 0, err
	}
	if command.Tag != "" {
		if err := d.agentAttaches(ctx, id); err != nil {
			return 0, err
		}
	}
	request := guestagent.Request{Args: command.Args, Dir: command.Dir, Env: command.Env, Tag: command.Tag}
	return d.streamAgent(ctx, id, func(ctx context.Context, conn net.Conn) (int, error) {
		return guestagent.Exec(ctx, conn, request, stdout, stderr, command.OnStart)
	})
}

// streamAgent runs one command stream (an exec or an attach) on its own
// agent connection to VM id, under the firewall monitor for the whole
// stream: a firewall loss destroys the VM and cuts the stream, and is
// reported before anything else. A tagged command's refusal
// (guestagent.TaggedRefusal, e.g. ErrReplaced) is returned even when ctx
// ended meanwhile: the guest kept its commands, and a caller must not take
// the stream for a cancelled one.
func (d *FirecrackerDriver) streamAgent(ctx context.Context, id string, stream func(context.Context, net.Conn) (int, error)) (int, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, err := d.dialAgent(runCtx, id)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	failed := make(chan error, 1)
	unwatch := d.watchFirewall(id, func(err error) {
		failed <- err
		cancel()
	})
	code, err := stream(runCtx, conn)
	unwatch()
	select {
	case gateErr := <-failed:
		return 0, fmt.Errorf("firewall lost during guest execution: %w", gateErr)
	default:
	}
	if guestagent.TaggedRefusal(err) {
		return 0, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	if err != nil {
		return 0, err
	}
	return code, nil
}

// agentAttaches confirms VM id's guest agent keeps tagged commands: an
// older agent ignores a tag and would run the command untagged. An agent's
// features do not change while its VM lives, so the answer is asked once
// per VM.
func (d *FirecrackerDriver) agentAttaches(ctx context.Context, id string) error {
	d.attachMu.Lock()
	attaches, known := d.attaches[id]
	d.attachMu.Unlock()
	if !known {
		conn, err := d.dialAgent(ctx, id)
		if err != nil {
			return err
		}
		features, err := guestagent.Ping(ctx, conn)
		_ = conn.Close()
		if err != nil {
			return err
		}
		attaches = slices.Contains(features, guestagent.FeatureAttach)
		d.attachMu.Lock()
		if d.attaches == nil {
			d.attaches = make(map[string]bool)
		}
		d.attaches[id] = attaches
		d.attachMu.Unlock()
	}
	if !attaches {
		return ErrAttachUnsupported
	}
	return nil
}

func (d *FirecrackerDriver) forgetAttaches(id string) {
	d.attachMu.Lock()
	defer d.attachMu.Unlock()
	delete(d.attaches, id)
}

// Attachable reports whether VM id runs and its guest agent keeps tagged
// commands (Attacher).
func (d *FirecrackerDriver) Attachable(ctx context.Context, id string) error {
	if err := d.running(id); err != nil {
		return err
	}
	return d.agentAttaches(ctx, id)
}

// Attach re-attaches to a tagged command of VM id (Attacher), under the
// firewall monitor as Run is. Cancelling ctx cancels the command unless its
// cause is guestagent.ErrDetached.
func (d *FirecrackerDriver) Attach(ctx context.Context, id string, attachment Attachment, stdout, stderr io.Writer) (int, error) {
	if err := d.firewallReady(ctx); err != nil {
		return 0, fmt.Errorf("firewall is not armed before guest execution: %w", err)
	}
	if err := d.Attachable(ctx, id); err != nil {
		return 0, err
	}
	return d.streamAgent(ctx, id, func(ctx context.Context, conn net.Conn) (int, error) {
		return guestagent.Attach(ctx, conn, attachment.Tag, attachment.StdoutOffset, attachment.StderrOffset, stdout, stderr, attachment.OnStart)
	})
}

// Usage samples the VMM cgroup twice: CPU from usage_usec, memory against
// the cgroup limit (guest RAM plus VMM overhead), and page cache from the
// file-backed bytes of its memory.stat. Disk use is the guest's own report
// on its writable filesystem (the home disk, or an e2b guest's root), over
// the agent's vsock channel. A guest that cannot report disk use (an image
// whose agent predates the disk operation) still gets its CPU and memory
// sample, marked not Detailed.
func (d *FirecrackerDriver) Usage(ctx context.Context, id string) (Usage, error) {
	if err := d.running(id); err != nil {
		return Usage{}, err
	}
	first, err := d.host.CgroupStats(id)
	if err != nil {
		return Usage{}, err
	}
	started := time.Now()
	var diskTotal, diskUsed uint64
	detailed := false
	if conn, err := d.dialAgent(ctx, id); err == nil {
		diskTotal, diskUsed, err = guestagent.Disk(ctx, conn)
		_ = conn.Close()
		detailed = err == nil
	}
	select {
	case <-ctx.Done():
		return Usage{}, ctx.Err()
	case <-time.After(250*time.Millisecond - time.Since(started)):
	}
	second, err := d.host.CgroupStats(id)
	if err != nil {
		return Usage{}, err
	}
	if second.CPUUsec < first.CPUUsec || second.MemoryMax == 0 || second.Memory > second.MemoryMax || second.File > second.Memory {
		return Usage{}, fmt.Errorf("inconsistent VM resource sample for %q", id)
	}
	usage := Usage{
		CPUUsedPct:       float64(second.CPUUsec-first.CPUUsec) / float64(time.Since(started).Microseconds()) * 100,
		MemoryUsedBytes:  second.Memory,
		MemoryLimitBytes: second.MemoryMax,
	}
	if detailed {
		usage.Detailed, usage.MemoryCacheBytes = true, second.File
		usage.DiskUsedBytes, usage.DiskTotalBytes = diskUsed, diskTotal
	}
	return usage, nil
}

// DialPort opens a host-initiated stream to a TCP port of an e2b guest: a
// fresh vsock connection to the guest agent, which bridges it to that port on
// the guest loopback. While it is open the stream is watched by the driver's
// firewall monitor, as Run is; losing the firewall destroys the VM and ends
// it.
func (d *FirecrackerDriver) DialPort(ctx context.Context, id string, port int) (net.Conn, error) {
	return d.dialPort(ctx, id, port, false)
}

func (d *FirecrackerDriver) DialTunnel(ctx context.Context, id string, port int) (net.Conn, error) {
	return d.dialPort(ctx, id, port, true)
}

func (d *FirecrackerDriver) dialPort(ctx context.Context, id string, port int, framed bool) (net.Conn, error) {
	if !ValidPort(port) {
		return nil, fmt.Errorf("invalid guest port %d", port)
	}
	if err := d.firewallReady(ctx); err != nil {
		return nil, fmt.Errorf("firewall is not armed before guest access: %w", err)
	}
	if err := d.running(id); err != nil {
		return nil, err
	}
	meta, err := d.readMeta(id)
	if err != nil {
		return nil, err
	}
	if meta == nil || !meta.Envd {
		return nil, fmt.Errorf("Firecracker VM %q runs no envd", id)
	}
	conn, err := d.dialAgent(ctx, id)
	if err != nil {
		return nil, err
	}
	open := guestagent.OpenPort
	if framed {
		open = guestagent.OpenTunnel
	}
	if err := open(ctx, conn, port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	guarded := &fcGuestConn{Conn: conn}
	guarded.unwatch = d.watchFirewall(id, func(error) { _ = conn.Close() })
	if framed {
		return tunnel.New(guarded, nil), nil
	}
	return guarded, nil
}

// fcGuestConn is a guest port stream whose Close also ends its firewall
// watch.
type fcGuestConn struct {
	net.Conn
	once    sync.Once
	unwatch func()
}

func (c *fcGuestConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.unwatch)
	return err
}

// Destroy kills the VMM and network stack, deletes the namespace (and with it
// the tap), the jail and finally the record, then confirms nothing remains.
// It is idempotent and works from any partial state, including after a host
// or daemon restart. A running guest with a volume first flushes it.
func (d *FirecrackerDriver) Destroy(ctx context.Context, id string) error {
	return d.destroy(ctx, id, true)
}

// destroy is Destroy; syncVolume false skips the guest flush, for a host
// whose firewall is lost and whose guests must stop at once. Volumes are
// never removed: only the jail's link to one goes, and the disk returns to
// root before the record that holds it.
func (d *FirecrackerDriver) destroy(ctx context.Context, id string, syncVolume bool) error {
	if err := validAppleID(id); err != nil {
		return err
	}
	// Keep the console until the VM is gone, so a logs request racing this
	// delete sees output or "not running", never "keeps no console".
	defer d.dropConsole(id)
	defer d.forgetAttaches(id)
	vm, found, err := d.lookup(id)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if syncVolume && vm.meta != nil && vm.meta.Volume != "" && vm.running() && d.firewallReady(ctx) == nil {
		d.syncGuest(ctx, id)
	}
	if vm.vmm {
		if err := d.host.KillCgroup(ctx, id); err != nil {
			return err
		}
	}
	if vm.network {
		if err := d.host.KillCgroup(ctx, fcNetCgroup+id); err != nil {
			return err
		}
	}
	if vm.netns {
		if err := d.host.DeleteNetns(ctx, d.names.netnsPrefix+id); err != nil {
			return err
		}
	}
	if vm.jail {
		if err := os.RemoveAll(d.jailDir(id)); err != nil {
			return err
		}
	}
	if err := d.releaseVolume(vm.meta); err != nil {
		return err
	}
	// Under egressMu: an egress update in flight writes the record first.
	d.egressMu.Lock()
	err = os.Remove(d.metaPath(id))
	d.egressMu.Unlock()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, still, err := d.lookup(id); err != nil || still {
		return errors.Join(err, fmt.Errorf("Firecracker VM %q remains after destroy", id))
	}
	// The record held a reference to its snapshot: an outdated one may now
	// be unused.
	if vm.meta != nil && vm.meta.Snapshot != "" {
		d.collectSnapshots()
	}
	return nil
}
