# Linux worker: Firecracker driver

`sandboxd -driver firecracker` runs each sandbox as a Firecracker microVM on
Linux/KVM (x86_64 only). It serves the same API as the Apple worker: the
Gitmoot review profile (`gitmoot-strict`) and, unlike the Apple worker, the
`e2b` profile that the stock E2B SDKs use. Tracking: [#29](https://github.com/gitmoot/sandboxd/issues/29).

## Isolation per VM

| Boundary | How |
| --- | --- |
| VM | One Firecracker microVM per sandbox, started by the jailer with `--new-pid-ns` |
| Host identity | Slot *i* runs its VMM as UID/GID `fc-uid-base + i` and its NAT as `fc-uid-base + 1000 + i`. Each VM gets its own chroot under `<fc-root>/jail/firecracker/<id>/root` |
| Limits | cgroup v2 `sbx-fc/<id>`: `memory.high` = guest RAM + 128 MiB (the kernel throttles the VMM and writes back dirty page cache past it), `memory.max` = guest RAM + 384 MiB (room for the guest's disk writes still in flight; a guest that filled its RAM and kept writing was killed at a single 128 MiB limit), `memory.swap.max=0`, `cpu.max` = vCPUs × 100 ms per 100 ms, `pids.max=64`. Plus rlimits `fsize` (the larger of the home disk and an attached volume; for a [template snapshot](#template-snapshots--fc-snapshots) build, at least the guest RAM it writes) and `nofile=256` |
| Disk | The root image is a hard link of a 0444 ext4 file, attached read-only. A fresh sparse `home.ext4` (`-fc-home-disk-mib`, default 10 GiB) is the only writable disk besides an attached [volume](#volumes). The guest formats it at boot and mounts it on `/home/user`, owned by 1000:1000. `/tmp` and `/var/tmp` are bounded tmpfs |
| Exec and files | Over vsock only, through Firecracker's host-side Unix socket in the jail. The VMM owns that directory, so the daemon opens each path component beneath the root-owned jail directory with `O_NOFOLLOW`, requires the directory and socket to be owned by the VMM UID, and connects through the opened socket (`/proc/self/fd/N`), never through a re-resolved path. The guest agent (`cmd/sandboxd-guest-agent`, PID 1) runs every command and file write as uid/gid 1000 with no supplementary groups |
| Admission | `-fc-disk-floor-mib` (default 8 GiB): `Create` refuses when free disk on `fc-root` is below the floor plus one home disk plus what snapshot writes in progress (pauses, template builds) have yet to write. `-fc-memory-floor-mib` (default 0, off): `Create` refuses with `ErrMemoryPressure` (the gateway answers a retryable `503`) while the host's `MemAvailable` is below the floor; `/sandboxd/capacity` reports the local host's memory |

CPU and memory come from `-cpus` and `-memory-mib`, the same flags the Apple
worker uses.

## Network: internet yes, private networks no

Each VM has its own network namespace `sbx-<id>`. It contains the VM's tap
`sbxvm0` (10.200.0.1/30, guest 10.200.0.2) and a user-mode NAT,
[slirp4netns](https://github.com/rootless-containers/slirp4netns), on tap
`sbxsl0`. Nothing in the namespace is bridged or routed to the host network,
and no host forwarding is used. Docker's `FORWARD DROP` policy, and every
Docker, Tailscale or iptables chain, stays untouched.

- **Namespace.** A user namespace that maps only the NAT UID owns the
  namespace. slirp4netns joins it as that UID with no host capabilities,
  using `--enable-sandbox --enable-seccomp --disable-host-loopback
  --disable-dns` (`--disable-host-loopback` is dropped only with
  `-fc-host-port`, below). The namespace table `inet sbx_vm` forwards only
  from `sbxvm0` to `sbxsl0`, and only to addresses outside the deny list. It
  rejects all traffic to the namespace itself (including the NAT's 10.0.2.2
  host alias and 10.0.2.3 resolver), and it masquerades.
- **Host.** All guest traffic leaves the host as sockets of the NAT UIDs.
  The sandboxd-owned table `inet sbx_fc` has one `output` hook. For those
  UIDs (`meta skuid`) it rejects every host-local, broadcast, multicast and
  anycast destination (`fib daddr type`, which covers all host interfaces:
  public, Docker bridges, Tailscale, loopback aliases). It also rejects
  `0/8, 10/8, 100.64/10, 127/8, 168.63.129.16/32 (Azure WireServer),
  169.254/16, 172.16/12, 192.168/16, 224/3` and
  `::/127, ::ffff:0:0/96, 64:ff9b::/96, fc00::/7, fe80::/10, ff00::/8`,
  plus every `-fc-deny-cidr`. All other sockets on the host are unaffected.
- **Other guests.** Every guest has the same private address in its own
  namespace, and no route to any other.
- **DNS.** The image's `/etc/resolv.conf` points at public resolvers
  (1.1.1.1, 8.8.8.8), reached through the NAT. The host resolver
  (127.0.0.53) is deliberately unreachable.
- **IPv6.** Disabled in the namespace; guests get IPv4 internet only.
- **Cloud metadata on public addresses.** Guests can reach the public
  internet. Metadata services on link-local addresses (169.254.169.254 on
  AWS, GCP, Azure IMDS and most others) and Azure's WireServer are denied
  above. If the deployment host runs on a cloud that serves metadata,
  credentials or other host-scoped services on a public address, list each
  one with a repeatable `-fc-deny-cidr <prefix>`. It is added to both the
  host and the namespace tables.

The daemon installs the table atomically before admitting guests (`Arm`),
re-checks it (`nft -s list table inet sbx_fc`) before every create, and
destroys the guest if it changed. While any command runs or any envd stream
is open, one monitor per daemon re-checks the table once a second for all of
them (commands and envd dials reuse its result from the last second). A
check that finds the table missing or changed destroys every watched guest at
once; a check that fails to complete (an `nft` error or timeout) is tolerated
once, and a second consecutive failure counts as a loss.

The table is also re-checked the moment anything changes the host's
ruleset ([#70](https://github.com/gitmoot/sandboxd/issues/70)): the daemon
runs `nft monitor` in the host namespace and checks the table after each
burst of events (an event that leaves the table as armed costs one check).
On real KVM a `delete table` or `flush table` destroyed a guest running a
command and stopped the daemon about 0.1 s after the change, instead of up
to a second later. A loss found this way stops the daemon as its own
one-second check does, so idle guests are destroyed too. The polls stay as
backups for missed events. If `nft monitor` stops, it is restarted and the
table re-checked; a second stop in a row (within 10 s of starting) counts as
a loss. Each per-VM namespace table is checked when it is installed or
replaced; namespace events are not watched. On a clean shutdown the daemon
stops the event watch, destroys every guest, then removes the table and the
cgroup parent. With `-fc-keep-guests` it leaves both, and every guest, in
place (see [Keeping guests across a restart](#keeping-guests-across-a-restart)).

### One host port (`-fc-host-port`)

Guests cannot reach the host, with one opt-in exception: `-fc-host-port
<port>` (default 0, none) lets every guest open TCP connections to
`10.0.2.2:<port>`, which is the host's `127.0.0.1:<port>`. It exists for a
host service the review agent must call, such as Gitmoot's credential
gateway (the model and GitHub credential broker): guests use
`https://10.0.2.2:<port>`, so that service's TLS certificate needs the IP
SAN `10.0.2.2`, and it must accept connections on loopback (from
127.0.0.1). It is one port, not a list: one broker per host is the only
use, and each extra port is one more host service reachable from untrusted
code.

What it changes, and nothing else:

- slirp4netns runs without `--disable-host-loopback`, so it connects to
  `127.0.0.1:<port>` as the NAT UID when the guest connects to
  `10.0.2.2:<port>`.
- `inet sbx_vm` gains, before the internet rule, `iifname "sbxvm0" oifname
  "sbxsl0" ip daddr 10.0.2.2 tcp dport <port> accept`. Every other port or
  protocol (UDP included) to 10.0.2.2 still hits the reject.
- `inet sbx_fc` gains, as the first rule of `chain guest`, `meta skuid
  <NAT UIDs> ip daddr 127.0.0.1 tcp dport <port> accept`. Only the NAT UIDs
  (base+1000 … base+1999), never the VMM UIDs, and only that address and
  port; other loopback ports, the host's other addresses (public, Docker,
  Tailscale) on any port including `<port>`, private ranges and other
  guests stay rejected.

The daemon refuses port 22 (SSH), its own `-listen` port and anything
outside 1–65535. It fails closed: `Arm` reads the host table back and fails
unless the exception is present exactly once, first in `chain guest`, and
no other accept rule exists (with no host port: no accept rule at all);
each create reads the namespace table back and fails unless the 10.0.2.2
rule is exactly as configured. The armed readback includes the exception,
so the per-create check and the once-a-second monitor treat any change to
it as a lost firewall. The real-KVM test `TestFirecrackerKVMHostPort` checks
that guests reach a host listener on the allowed port at 10.0.2.2 and not on
the host's own addresses, and that a second listener on another port, host
SSH, UDP to the alias and the rest of the deny list stay unreachable.

### Per-sandbox egress policies

A gateway whose local driver is Firecracker enforces E2B's
`allow_internet_access` and `network.allowOut`/`denyOut` for `e2b`
sandboxes, at create and through `PUT /sandboxes/{id}/network` (API
semantics: [compatibility](compatibility.md#egress-policies)). There is
nothing to configure: the per-sandbox request is the opt-in. A sandbox
created without one keeps the namespace table above, byte for byte;
a `gitmoot-strict` sandbox takes only `allow_internet_access: false`, at
create, and it cannot be changed later. Enrolled workers, the Mac
driver and `sandboxd-dev` enforce none, so the gateway refuses such requests
(or places the sandbox on its local worker only) instead of ignoring them.

A policy only narrows what the namespace table forwards; the host table
`inet sbx_fc` is the same for every guest. The policy VM's `inet sbx_vm`
`forward` chain judges every packet from `sbxvm0`, in order:

1. the `-fc-host-port` exception (TCP `10.0.2.2:<port>`), so a sandbox
   without internet still reaches its gateway;
2. the always-denied set (set `deny4`: the deny list above plus every
   `-fc-deny-cidr`), rejected: no policy reopens it, and the host table
   rejects it again;
3. the policy's `allowOut` (set `allow4`), accepted;
4. with internet access, the policy's `denyOut` (set `udeny4`) rejected and
   every other IPv4 destination accepted; without, nothing more;
5. everything else rejected (IPv6 included). This last rule carries a
   comment with a digest of the policy.

Guest packets are judged before any conntrack accept, so tightening a
policy cuts established connections at once; conntrack admits only replies
to the guest. An update first records the new policy in the VM's ownership record, then
replaces the namespace table in one `nft -f`
transaction (delete and re-add, so the guest is never without a table and
conntrack's NAT mappings survive), reads it back and requires the policy's
digest exactly once and the host-port rule exactly as configured. If the
readback fails, the previous record and table are put back (best effort),
the update answers `503`, and the client can retry. Recording first means a
daemon killed mid-update leaves the record ahead of the kernel, never behind:
at every start sandboxd installs each running VM's recorded policy again
(and destroys a VM whose policy it cannot install) before it serves, so a
crash during a tightening update never leaves the looser table in force once
the daemon is back. While the daemon is down, such a guest keeps whichever
table it had (kernel tables outlive the daemon). A VM created with a policy
gets that table, read back the same way, before its VMM starts. DNS goes to
the image's public resolvers (1.1.1.1, 8.8.8.8) like any destination, so a
sandbox without internet has no DNS unless its `allowOut` lists them.

## Recovery

The driver keeps no in-memory state. Its inventory joins the ownership
records (`<fc-root>/run/<id>.json`), the jails, the instance's namespaces
(`sbx-*` for the default instance, see
[Several instances](#several-instances-on-one-host)), and
the VMM and NAT cgroups. A VM is running only if all of them are present and
both cgroups have processes. Everything else is reported as stopped. A
foreign or malformed entry makes `List` fail rather than return an
incomplete inventory.

VMs survive a daemon crash or `kill -9`: their processes live in their own
cgroups, and the table outlives the daemon. On restart the daemon re-arms
the table. The control plane then keeps the VMs its ledger still owns and
destroys orphans and partial VMs through `Destroy`, which kills both
cgroups, deletes the namespace (and with it the tap), and removes the jail
and the record. `Destroy` is idempotent from any partial state.

### Keeping guests across a restart

`-fc-keep-guests` (off by default) makes a clean shutdown (SIGTERM or
SIGINT, as `systemctl restart` sends) leave guests the way a crash does: it
stops the event watch and any template snapshot build, then exits without
destroying a VM, removing the table or the cgroup parent. The next start
re-arms the table, and the control plane keeps every running sandbox whose
ledger row it still owns, with the same ID, envd token, end time, disks,
volume and egress policy. Before it leaves them it checks the host table
once more: a table changed or missing at that point (a loss during the
shutdown grace period, when nothing watches it any more) destroys the
guests as without the flag. Any other exit (a lost isolation boundary, a
startup failure) also destroys every guest that is not paused.

The VMs keep running while no daemon runs, confined by the table, but
without the per-second firewall check. A restart still ends what lives
only in the daemon process:

- Open connections through the gateway: envd and guest-port streams, a
  untagged strict `Run` (the guest agent then kills that command's process group;
  a tagged one keeps running, see [Re-attachable processes](#re-attachable-processes))
  and tunnel streams. A stream that ends within 15 s of the signal ends
  normally; streams still open after that are cut (a strict process stream
  first ends with the error `unavailable`).
- Tunnel leases ([memory-only](compatibility.md#raw-guest-tcp-tunnels)): mint new ones.
- The guest console that the logs API serves: adopted VMs answer `501`
  until they are paused and resumed or replaced. With `-fc-console-log` the
  console keeps going to `<jail>/console.log`.
- A create or resume still running when the process exits: it is
  reconciled away on the next start (drain first to avoid that).

Keep the same `-fc-root`, `-fc-uid-base`, `-max-vms` and template images
across the restart: a VM whose slot, UIDs or image no longer match is
destroyed on the next start.

### Re-attachable processes

A tagged `gitmoot-strict` process ([API](compatibility.md#re-attaching-a-strict-process))
lives in the guest agent, not in the daemon: the agent keeps its output
(newest 16 MiB per stream) and exit status in guest memory and runs it
whatever happens to the vsock connection. Closing that connection only
detaches a tagged process; the daemon cancels one explicitly, with an
in-band cancel frame, when the client cancels its stream. A daemon
restart with `-fc-keep-guests` therefore keeps both the VM and its tagged processes, and the
client re-attaches through `process.Process/Connect`. A newer attach to the
same tag takes the process over: the agent ends the older connection with
a `replaced` result, which the daemon reports as `aborted` and which never
tears the sandbox down. Untagged processes are still killed when their
connection closes. The feature needs the
guest agent of this release (`attach` feature); an image built before it
refuses tagged processes, so rebuild the images to use it.

## Volumes

Durable volumes ([API](compatibility.md#volumes)) are off unless
`-fc-volume-budget-mib` is above 0. They exist only for `e2b` sandboxes on
the gateway's own Firecracker driver: the volume flags are refused in
worker mode (`-worker-key-file`) and with other drivers, and the gateway
never places a sandbox with a volume on an enrolled worker.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-fc-volume-budget-mib` | 0 (off) | Sum of the sizes of all volumes; a create past it is refused |
| `-fc-volume-mib` | 512 | Size of each new volume (64 to 1048576), a hard limit: it is the block device's size |
| `-fc-volume-dir` | `<fc-root>/volumes` | Where volumes live. It must be on `fc-root`'s filesystem, since a volume is hard-linked into a jail |

A create also needs free disk on the volume directory of
`-fc-disk-floor-mib` plus the volume's size.

Layout: the directory is 0700 root (startup narrows a wider mode and refuses
one owned by another user). Each volume is `<id>.ext4` and
`<id>.json` (`{id, name, sizeMiB}`), both 0600 and owned by root while
detached. The host formats the file as ext4 with its own trusted `mke2fs`
(`/usr/sbin/mke2fs` or `/sbin/mke2fs`, a root-owned regular file, not a
symlink); the host never mounts a volume. Leftovers of a
crashed create (`*.ext4.tmp`, a record without its file) are removed at
startup. A detached disk still owned by a former VMM UID (a crash during
release) goes back to root. A disk without its record never comes from
sandboxd; it is logged and left for the operator.

Isolation: a volume is attached to at most one VM. While attached, its
file is owned by that VM's VMM UID and hard-linked into that VM's jail
only, as `/volume.ext4`, and the VM's ownership record names it, which
holds the volume until `Destroy` removes the record. The guest sees it as
`/dev/vdc`; the guest agent mounts it (ext4, `nosuid,nodev`) at the
requested path before envd starts, owned by 1000:1000, and the VM halts if
it cannot. The guest never formats it.

Lifetime: `Destroy` of a running VM first asks the guest agent to sync the
volume and remount it read-only (5 s, failures logged), then kills the VMM
and gives the file back to root. The destroy after a lost firewall skips
that step on purpose (the guest is cut off at once), so writes of the last
few seconds the guest had not yet flushed (ext4 commits every 5 s) can be
lost there; the volume's journal keeps it consistent. A volume
survives its VM's end, a daemon restart or `kill -9` and that destroy;
only `DELETE /volumes/{id}` removes it.

### Growing a detached volume

`POST /volumes/{id}/resize` with `{"sizeMiB": N}` (control API key, like the
backup route; sandbox envd tokens cannot reach it) grows a **detached** volume
in place and answers `200 {"volumeID", "name", "sizeMiB"}`. It never shrinks:
a smaller size is `400`, the same size is a no-op `200`. An attached,
backing-up, restoring or already-growing volume is `409`; an unknown ID `404`;
a grow past `-fc-volume-budget-mib` or below the disk floor (the growth, not
the whole size, counts) is `400`. The new size must be between 64 MiB and
1 TiB. Drivers without the capability answer `501`. Use it to raise an
existing volume after `-fc-volume-mib` was raised, which only affects new
volumes.

Steps, with the volume held (no attach, delete or backup) throughout: check
budget and floor, take an exclusive `flock` on the disk file, extend it, `e2fsck -f -p`, `resize2fs`, then
replace the record with one atomic rename. The host uses its own trusted
`e2fsck` and `resize2fs` (root-owned regular files under `/usr/sbin` or
`/sbin`, found when a grow runs; `e2fsprogs` ships them with `mke2fs`). Nothing is mounted. If `e2fsck` cannot
repair the filesystem safely (exit 2 or higher, e.g. `4`) the file goes back to its
old size and the volume is unchanged. If `resize2fs` fails, or the daemon
stops mid-grow, the disk file is larger than its record until the same
request is repeated: the steps are repeatable, and a disk file larger than the
requested size is refused rather than cut. Until then the volume can still
be attached (the guest sees a larger device holding the old filesystem) but a
backup of it is refused. Budget accounting counts a volume at the larger of
its record and its disk file, so an unfinished grow is never free space.

`e2fsck` and `resize2fs` do not die with the daemon. They inherit the locked
disk, so the `flock` outlives a killed daemon until the last tool has exited;
every disk user (attach, delete, backup, grow) checks it and answers busy
(`409`) meanwhile. A restarted daemon therefore cannot attach a disk a tool
is still writing.

Trust: `e2fsck` and `resize2fs` run as root on a filesystem the guest wrote,
which is the one place the host parses guest-controlled metadata (`mke2fs`
only writes a fresh one). They take an image file, not a mount, and run with
the daemon's minimal environment. An operator who does not accept that parsing
should not call the route.

### Controller-only cold backup and new-volume restore

These operations use the control `X-API-Key`, not a guest token, and are available
only on a local Firecracker worker with volumes enabled. **Raw ext4 backups are
credential-bearing**, including possible deleted blocks. They are not sanitized
customer exports. Store artifacts privately with trusted provenance; SHA-256
detects corruption, not an attacker replacing both manifest and payload.

`POST /volumes/{volumeID}/backup` takes no body/query and returns
`application/vnd.sandboxd.volume-backup`. A detached check and per-volume
reservation atomically exclude guest attachment, deletion and another backup
(409) until hashing and streaming finish or are cancelled. Unrelated volumes
can progress; the driver does not hold its global mutex across bulk I/O.

The binary envelope is:

| Bytes | Content |
|---|---|
| 8 | ASCII `SBXVOL01` |
| 4 | Big-endian unsigned JSON manifest length, 1–4096 |
| manifest length | UTF-8 JSON fields below |
| exactly `sizeBytes` | Raw ext4 data; no trailing bytes |

Manifest fields: `sourceVolumeID`, integer `sizeBytes`, lowercase hex `sha256`
of the disk payload, and `applicationConsistency:"not-asserted"`. Disk size must
be a whole MiB, from 64 MiB through 1 TiB. The server hashes the reserved stable
disk before emitting the manifest. A receiver must verify exact payload length,
source ID and digest before atomically publishing its immutable artifact.
HTTP 200 headers alone do not establish a completed backup.

`POST /volumes/restore?name=<new-name>&sourceVolumeID=<expected-origin-ID>`
accepts that media type and envelope. The explicitly expected source must match
the manifest. It returns 201 with the usual volume identity/token response only
after publishing a complete, synced disk under a **fresh random ID**. Existing
IDs/names are never overwritten; a duplicate/reserved name returns 409.
Unknown versions, malformed metadata, truncated/extra data and checksum mismatch
return 400. An unsupported native backup driver returns 501.

At most two transfers per daemon run concurrently; each has a ten-minute total
deadline including hashing and transfer. Additional HTTP transfers return 429.
Native operation conflicts return 409. Imports reserve name and full logical
capacity before accepting disk bytes; existing budget and disk-floor checks
apply (400 on insufficient capacity). Disk headroom conservatively reserves the
full size of concurrent imports even when their staging files are partly written.
Transfer buffers are fixed-size; no disk-sized in-memory archive is built.

Restore writes root-only staging, validates all bytes, syncs the file, then
publishes record-before-disk without replacing an existing file. Errors/cancel
remove staging; restart removes incomplete import leftovers only after obtaining
the exclusive instance claim. A competing daemon constructor cannot erase an
active restore before its conflicting claim is rejected. A crash after complete
durable publication but before
the response may leave a valid new volume: reconcile by its requested name
instead of retrying under another name. No untrusted filesystem is mounted on
the host.

Detached does **not** mean application-quiesced: the guest flush above is
best-effort. Forge's integration policy stops admission/customer access and
customer services, verifies their exit, and requires a successful explicit sync;
failed/unknown quiescence aborts a normal backup. Forge records that separate
receipt, not a native application-consistency guarantee.

Forge restores into quarantine: no internet, customer route or automatic
service replay; the original workspace stays stopped/revoked during cutover.
Capabilities, client enrollment and guest SSH host identity must be rotated.
Retained service/subscription credentials are cleared through their supported
interfaces and deliberately re-enrolled before release. Deleting local tokens
does not prove provider-side revocation. Customer file export remains a separate
explicit allowlist policy; this raw API makes no secret-free-content promise.

## Memory return (`-fc-balloon`)

A Firecracker VM keeps every page its guest has ever touched: after a
burst of work the VMM's resident memory stays at its peak until the VM
ends, even when the guest itself is using little. `-fc-balloon` (off by
default) makes running VMs give that memory back:

- Each VM gets a virtio-balloon device with free page reporting (target
  size 0, statistics off). The guest kernel reports pages it has freed and
  Firecracker returns them to the host (`MADV_DONTNEED`). The balloon is
  never inflated, so the host never takes memory the guest is using.
- The guest is told so on its command line (`sandboxd.balloon=1`). Once
  it has used under 5% of a CPU for 30 s, the guest agent syncs, drops the
  page cache and reclaimable slab (`drop_caches=3`) and compacts memory,
  once per quiet period. Most of what a busy guest holds is page cache
  (binaries and model files it read), which free page reporting alone does
  not return. The next read of a dropped file comes from the virtual disk,
  in practice the host's page cache.

It needs a guest kernel with `CONFIG_VIRTIO_BALLOON` and
`CONFIG_PAGE_REPORTING` (the pinned `vmlinux-6.1.186` has both) and
Firecracker 1.11 or later. The idle reclaim needs the guest agent of this
release in the image; an image with an older agent still gets the balloon,
which then returns only memory the guest freed by itself. The flag applies
to every VM of the daemon; to use it for some templates only, run those on
their own [instance](#several-instances-on-one-host).

Measured on the fleet host with the Phobos image (1536 MiB guest, `omp
--help` then whisper.cpp small on 60 s of audio): without the flag the VMM
stayed at 1137 MiB until the VM ended; with it, it was at 270 MiB 50 s
after the work finished, against 129 MiB the guest was using. A second
round of the same work took 20.0 s instead of 19.2 s.

The balloon is one more paravirtualized device driven by the untrusted
guest. A compromised guest driver can only make the host return or keep
its own guest's pages; Firecracker checks every reported page is inside
that guest's memory. The VM's cgroup limit (`memory.max`) is unchanged.

## Template snapshots (`-fc-snapshots`)

A cold boot runs the kernel and the guest's init for every VM: about
0.55 s per create on the fleet host. With `-fc-snapshots` (off by default)
a VM starts instead by restoring a snapshot of an already booted guest of
the same image and shape (`#46`):

- **Build.** The first create of an image, vCPU count, memory size, envd
  and hardening combination cold boots as before and starts one background
  build: a VM named `template-<key>` (never a sandbox ID) in the last UID
  pair of the instance's range, which no slot uses, boots, waits until its
  agent (and envd) answer, flushes its disks, is paused and written as a
  full Firecracker snapshot. The files go to `<fc-root>/snapshots/<key>/`
  (`vmstate`, `mem`, `home.ext4`, `meta.json`), root-owned and read-only.
  The image and kernel linked into the build jail must be the files the key
  was computed from (a file replaced in between fails the build), and so
  must the Firecracker binary the jailer copied. The build VMM owns its
  chroot, so its files are taken only through the chroot and output
  directories the daemon opened before it started, never through a path
  resolved again or a symlink; each must be a regular single-link file
  owned by the build UID.
  One build runs at a time, beside the create that started it; it is
  skipped while it would take the host below `-fc-memory-floor-mib`. A
  failed build is retried after 15 minutes at the earliest.
- **Restore.** Each later create of that shape gets its own jail, network
  namespace and UIDs exactly as a cold boot does. The jail holds hard links
  of `vmstate` and `mem` (so clones share one page cache for the snapshot's
  memory, mapped private: a clone's writes stay its own) and a sparse copy
  of the template's home disk. The image linked into the jail must be the
  one the snapshot was built from. Firecracker loads the snapshot through
  its API socket and resumes the guest.
- **Home disk.** A clone's home disk is a copy of the template's, not a
  blank disk: the guest agent formats and mounts it during boot, so the
  snapshot's memory depends on it. It holds nothing per sandbox: envd
  `/init` (environment, access token) runs per sandbox after the restore,
  as for a cold boot.
- **Clone uniqueness.** Before a restored VM is handed out the daemon
  redials its agent (the vsock device resets on restore) and sends
  `OpRestore`: 64 bytes of host randomness, which the agent adds to the
  guest kernel's entropy pool before forcing a reseed of its random number
  generator (`RNDADDENTROPY`, `RNDRESEEDCRNG`), and the host's wall clock,
  which it sets. Firecracker's VM generation ID device makes the guest
  kernel reseed on its own as well. A guest that does not accept
  `OpRestore` within 10 s is destroyed; it never runs as a sandbox.
- **Compatibility.** A snapshot is named by a hash of everything it
  depends on: the Firecracker version and binary hash, the guest kernel's
  hash, the host kernel release, the CPU model and microcode, the image
  (inode, size, modification time), the home disk size and the exact VM
  configuration. Any change names another snapshot, which is built anew;
  a VM never restores a snapshot of another host, binary or image.
- **Fallback.** A VM with a volume, an image whose agent lacks `OpRestore`,
  a missing snapshot or any failed restore cold boots, and the log says
  why. Three loads in a row that Firecracker rejects retire the snapshot.
- **Lifetime.** A snapshot is kept while a VM record names it. One that no
  VM uses and that this daemon would no longer restore (changed
  Firecracker, kernel, image or configuration, or `-fc-snapshots` off) is
  deleted when a VM ends, after a build and at startup, together with
  anything an interrupted build left. Any other snapshot is deleted once no
  VM uses it and none was built or restored from it for a day, or for an
  hour when it is of a shape the host does not serve: neither
  `-cpus`/`-memory-mib` nor a template's own `cpus`/`memory-mib` (say, from
  before they changed). Whether a template still asks for a snapshot's
  image, envd and hardening is the gateway's to know, so none is kept for
  good.

An image needs the guest agent of this release (`OpRestore`); rebuild it
with the scripts below. Older images keep cold booting.

Measured on the fleet host (Ryzen 5 3600, Firecracker 1.17.0, guest
kernel 6.1.186, review image, 1 vCPU, 512 MiB) with
`TestFirecrackerKVMSnapshotBench`, 20 creates per mode, timing `Create`
until the VM's agent answered:

| | p50 | p95 | VM cgroup `memory.current` | VMM RSS | VMM PSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold boot | 529–562 ms | 553–694 ms | 91–107 MiB | 58 MiB | 58 MiB |
| Restore | 157–211 ms | 176–556 ms | 4–20 MiB | 27 MiB | 16 MiB |

Ranges are over three runs; the restore p95 of 556 ms was the run right
after the snapshot was built, the others were 176 and 211 ms. A restored
VM's memory is mostly shared snapshot pages, charged to the cgroup that
first read them, so `memory.current` understates it and PSS is the fairer
per-VM figure. A template build took 1.2 s.

## Pause and resume

The Firecracker driver pauses an `e2b` sandbox with its memory and resumes
it where it stopped
([API](compatibility.md#pause-and-resume), [#86](https://github.com/gitmoot/sandboxd/issues/86)).
Every VMM starts with an API socket for this.

- **Pause.** The daemon checks that the guest agent accepts `OpRestore`
  (an older image answers `500`: rebuild it) and removes what an earlier
  pause left in the jail. The snapshot is admitted like a template build's:
  the disk must keep `-fc-disk-floor-mib`, plus what every pause and build
  in progress has yet to write (what they wrote already shows in the free
  space), plus the guest's memory size and 1 MiB of VM state; creates
  count the writes in progress too. Each writer's progress is read before
  the free space, so a write that lands meanwhile can only make admission
  refuse near the floor, never admit past it; a write stays admitted until
  its VMM is known to have stopped writing (a VMM that cannot be stopped
  keeps it until the daemon exits; a build whose VMM stopped releases it
  even if removing its network stack, namespace or jail then fails). A
  refused pause is an error like any other:
  an auto-pause refused below the floor destroys the sandbox, as its end
  time would have. The daemon flushes the guest's disks, pauses the vCPUs
  and writes a full snapshot
  (VM state and a memory file as large as the guest's memory) into the
  VM's own jail (`<chroot>/paused/`), then stops the VMM and the VM's
  network stack and marks its record paused. A clone restored from a
  template snapshot drops its links to the template, which may then be
  collected. If the snapshot fails the guest is resumed and keeps running,
  and what the snapshot wrote is deleted.
- **Paused.** Nothing of the VM runs: no VMM, no slirp/NAT process, no
  network namespace, no host RAM. It keeps its jail, disks, UIDs, record
  and network slot, and the gateway counts it against `-max-vms` until it
  is resumed, killed or its `-pause-retention` (default 24 h) lapses. With
  `-max-paused N` (default 0: as described) the daemon has `-max-vms` plus
  `N` slots (at most 64 together) and a paused sandbox counts against `N`
  instead of `-max-vms`, so it no longer takes a running sandbox's place.
  A pause with `N` sandboxes paused already answers `409`
  (`X-Sandboxd-Refusal: paused-capacity`) and the sandbox keeps running;
  an auto-pause that comes due then is skipped and the sandbox is
  destroyed at its end time like one without `autoPause`. A resume (or an
  auto-resume wake) admits against `-max-vms` and answers `409`
  (`capacity`) when that many run. A sandbox being paused or resumed
  counts against both. Its
  disk use is its home disk plus the memory file (the guest's memory size).
  Paused VMs survive daemon restarts, clean ones included: startup cleanup
  and shutdown keep them. Without `-fc-keep-guests` a clean shutdown
  destroys every guest that is not paused, those with `autoPause`
  included: once the gateway starts
  closing it starts no pause or resume, auto-pauses due included, and only
  waits for those already under way.
- **Resume.** The daemon checks `-fc-memory-floor-mib`, clears what the
  last jailer run left in the jail (device nodes, the VMM binary and its
  PID file, the sockets), starts a VMM in the same jail and rebuilds the
  network namespace with the same names, addresses and egress policy. It
  loads the snapshot, resumes the guest and sends `OpRestore` as for a
  template clone: fresh host entropy (a resumed guest never repeats the
  random state of an earlier run of itself) and the host's clock. Processes,
  their PIDs and open files continue; the agent is redialed on the new
  vsock. Only once the guest runs behind the armed host firewall is the
  record marked running; the memory file stays mapped by the new VMM and
  is unlinked then, so its disk is returned when that VMM exits. A resume
  that fails at any step, the final firewall check included, stops the
  VMM and network stack again and leaves the VM paused, its snapshot and
  record intact.
- **Network namespace.** E2B keeps a paused sandbox's network. sandboxd
  rebuilds it instead: the namespace, its slirp/NAT process and their host
  tables go with the VMM on pause (a clean shutdown may remove the host
  tables, so nothing may outlive the VMM) and come back identical on
  resume. Connections open across a pause end; the guest's
  addresses, slot and egress policy are unchanged.

Measured on a Ryzen 5 3600 with Firecracker 1.17.0 and the review image
(1 vCPU, 512 MiB, 20 cycles of `TestFirecrackerKVMPause`): pause p50 0.86 s,
p95 0.93 s (writing the 512 MiB memory file dominates); resume p50 145 ms,
p95 169 ms, until the guest agent answers again. An earlier run on the same
host under concurrent load measured pause p50 1.05 s, p95 1.51 s and resume
p50 171 ms, p95 423 ms.

## Install

Host prerequisites: an x86_64 host with `/dev/kvm`, cgroup v2 with
`cpu memory pids` enabled at the root, `nft`, `ip`, `nsenter`, `unshare`,
`setpriv` and `slirp4netns` (tested with 1.2.1), `curl`, plus Docker for
building the images. Run the commands below as root, from a checkout of the
same tag as the `sandboxd` binary: the guest agent in the images and the
daemon talk a private protocol, so build the images with the agent of that
release.

### From a release

Releases after v0.2.0 publish `sandboxd-<tag>-linux-amd64.tar.gz`
(`sandboxd` and `sandboxd-guest-agent`) and, for a gateway that runs no VMs
itself (`-driver none`), `sandboxd-<tag>-linux-arm64.tar.gz` (`sandboxd`
only), built by `.github/workflows/release.yml` with
`CGO_ENABLED=0 go build -trimpath`. The release page lists their SHA-256
in `SHA256SUMS`; compare it in your own browser before a first install.

```sh
tag=<tag>
git clone --branch "$tag" https://github.com/gitmoot/sandboxd && cd sandboxd
d=$(mktemp -d)
(cd "$d" && curl -fsSLO "https://github.com/gitmoot/sandboxd/releases/download/$tag/sandboxd-$tag-linux-amd64.tar.gz" \
  && curl -fsSLO "https://github.com/gitmoot/sandboxd/releases/download/$tag/SHA256SUMS" \
  && sha256sum -c --ignore-missing SHA256SUMS && tar -xzf "sandboxd-$tag-linux-amd64.tar.gz")
install -m 0755 "$d/sandboxd" /usr/local/bin/sandboxd
# The image build scripts take the release's guest agent instead of
# building one; then they need no Go toolchain.
export SANDBOXD_GUEST_AGENT="$d/sandboxd-guest-agent"
```

### From source

With Go 1.26 (`go.mod`), from the checkout:

```sh
CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/sandboxd ./cmd/sandboxd
```

Leave `SANDBOXD_GUEST_AGENT` unset; each image build script then builds
`cmd/sandboxd-guest-agent` itself (`GOTOOLCHAIN` defaults to go1.26.4).

### Firecracker, kernel and images (`/var/lib/sandboxd-fc`)

```sh
# Firecracker v1.17.0 + jailer and guest kernel 6.1.186, each SHA-256 pinned.
images/linux-amd64-fc/install-firecracker.sh /var/lib/sandboxd-fc
# Optional newer guest kernel (6.18.51, Landlock ABI 7), installed next to 6.1.186:
images/linux-amd64-fc/install-firecracker.sh --kernel 6.18.51 /var/lib/sandboxd-fc
# Read-only review root image (debian:bookworm-slim by digest, git, bash, curl,
# gcc/g++/make, python3, user 1000, plus the guest agent). Prints the path,
# images/review-amd64-<sha256 prefix>.ext4, about 600 MB.
images/linux-amd64-fc/build.sh /var/lib/sandboxd-fc
# The same plus Go 1.26 and a module cache (below). Prints the path,
# images/review-go126-amd64-<sha256 prefix>.ext4, about 1 GB.
images/linux-amd64-fc/build.sh --go126 /var/lib/sandboxd-fc
```

| Path | Content |
| --- | --- |
| `bin/firecracker`, `bin/jailer` | v1.17.0 x86_64, release tarball SHA-256 `06094a11…de558` |
| `kernel/vmlinux-6.1.186` | Firecracker CI kernel, SHA-256 `ea0e55d0…f69c8` |
| `kernel/vmlinux-6.18.51` | Only with `--kernel 6.18.51`: the same CI set, SHA-256 `0545ba17…1ed447` |
| `images/review-amd64-<sha>.ext4` | The read-only root image, with its `.sha256` |
| `images/review-go126-amd64-<sha>.ext4` | The read-only Go review image, with its `.sha256` |
| `jail/`, `run/` | Per-VM state, empty when no VM exists |

A worker opts in to the newer kernel with `-fc-kernel
/var/lib/sandboxd-fc/kernel/vmlinux-6.18.51`; the choice is per instance, and
`6.1.186` stays the default. Firecracker's kernel policy lists 6.18 as a
supported guest since v1.16.1 (6.1 is past its minimum support date). A boot of
the hardened e2b profile with sandboxd c9c7e070 on Firecracker 1.17.0 reported
`uname` 6.18.51+ and Landlock ABI 7 (Deimos Forge, 2026-11); the other profiles
and images have not been exercised on it.

### Go review image (`--go126`)

The amd64 counterpart of the Mac's `review-go126` image
(`images/linux-arm64`): the review image above plus `/usr/local/go` copied
unchanged from the same `golang:1.26.4-bookworm` image index, pinned by
digest (Go 1.26.4, `go` and `gofmt` also in `/usr/local/bin`), and a
pre-filled module cache. The cache holds the full module graph of each
`GOMOD_REPOS` entry in the `Dockerfile` (`<clone URL>@<commit>`; currently
gitmoot/gitmoot at `8d58db9d…63e3265f9`), downloaded and verified at build
time exactly as `images/linux-arm64` does, about 75 MB. Bump the commit and
rebuild when a listed repository changes its `go.mod`.

Unlike the Mac image, guests here have internet access, so the cache is a
read-only module proxy, not the module cache itself. The image's
`/etc/sandboxd/env` sets `GOPROXY=file:///opt/gomodcache/cache/download,https://proxy.golang.org,direct`,
`GOMODCACHE=/home/user/go/pkg/mod`, `GOPATH=/home/user/go`,
`GOCACHE=/home/user/.cache/go-build`, `GOTOOLCHAIN=local` and
`GOFLAGS=-mod=readonly`, and puts `/home/user/go/bin` and
`/usr/local/go/bin` first on `PATH`. Cached modules are extracted onto the
guest's private home disk without network access; anything else comes from
the public proxy. Both are checked against the repository's `go.sum`, and
modules missing from it against the default checksum database.

`TestFirecrackerKVMGoImage` (`SANDBOXD_FC_KVM=1`; `SANDBOXD_FC_GO_IMAGE`
overrides the image) boots it, checks `go version`, `git` and the CA bundle,
builds a module without network access (`GOPROXY=off`), and builds a module
using gitmoot's dependency `gopkg.in/yaml.v3` with the image's cache as the
only proxy.

## E2B base image

Templates with `profile=e2b` use this image instead of the review image.
Build it like the review image (root, from the repository root):

```sh
# Prints the path, images/e2b-amd64-<sha256 prefix>.ext4, about 340 MB.
images/e2b-amd64-fc/build.sh /var/lib/sandboxd-fc
```

It is `debian:bookworm-slim` (same digest) with bash, ca-certificates, curl,
git, sudo, python3 (also as `python`), procps, iproute2, netbase, tar, gzip
and e2fsprogs; no compilers. User `user` (1000:1000, home `/home/user`,
shell bash) has passwordless sudo (`/etc/sudoers.d/user`). The guest agent is
still PID 1 (`/sbin/sandboxd-agent`); for e2b guests the driver adds the
kernel argument `sandboxd.envd=1` and the agent starts `/usr/bin/envd`.

`/usr/bin/envd` is upstream [E2B envd](https://github.com/e2b-dev/infra)
0.9.0, built from e2b-dev/infra commit `0c2108b1b76a66d18cf095d51fd7c51c703648ae`
(the release has no git tag). The script downloads E2B's release binary and
refuses any other SHA-256 than `c42a31d7…a02355`. envd is Apache-2.0; the
image carries its license and source note in `/usr/share/doc/envd/`
(`LICENSE`, `SOURCE`).

`images/e2b-arm64` is the same image for the Apple driver (linux/arm64,
envd arm64 SHA-256 `bf346976…d89189`), with envd as its entrypoint; the
build command is in its header.

### Root inside an e2b guest

An `e2b` guest boots the same way, then the agent formats the per-VM disk,
mounts an overlay of the read-only image (lower) and that disk (upper) and
`pivot_root`s into it, so the root filesystem is writable and private to the
VM; the image file itself is attached read-only and never changes. envd runs
as root and starts commands as `user` or, when the SDK asks, `root`.

Root inside the guest can do anything to *that VM*: write any file of its
overlay root, change the guest's network configuration, kill the agent or
envd (which ends the VM: the agent halts it), load nothing (the kernel has no
modules) and use only the two virtio disks attached to it (`/dev/vda` is
read-only at the VMM). It cannot leave the VM: the boundary is KVM plus the
jailed, unprivileged Firecracker process, the guest has no shared host
filesystem and no host-side vsock listener (guest-initiated vsock connections
are reset), and its only network path is the NAT confined by the host and
namespace tables above, which it cannot change from inside. The probes in
[#25](https://github.com/gitmoot/sandboxd/issues/25) ran as root in a real
guest: host addresses on every interface, Docker bridges, Tailscale and
ZeroTier, the NAT's own host and resolver, metadata and RFC 1918 addresses
were unreachable, vsock to the host was refused, and the internet was
reachable.

### Hardened e2b templates

Registering an `e2b` template with `hardened=true` boots its guests without
the overlay root ([#49](https://github.com/gitmoot/sandboxd/issues/49)):

```sh
  -register-template id=e2b-hardened,profile=e2b,envd-version=0.9.0,hardened=true,image=/var/lib/sandboxd-fc/images/e2b-amd64-<sha>.ext4
```

The driver adds the kernel argument `sandboxd.hardened=1` (after
`sandboxd.envd=1`) and records `"hardened": true` in the VM's record; the
agent then remounts the image root read-only, `nosuid` and `nodev`, formats
the per-VM disk as `/home/user` exactly as for a `gitmoot-strict` guest, and
mounts bounded tmpfs on `/tmp` (256 MiB), `/var/tmp` (64 MiB), `/run`
(32 MiB) and `/root` (16 MiB) before the volume and envd. `sudo` and every
setuid binary of the same image stop working; envd's `root` user still
works (see [compatibility](compatibility.md#hardened-templates)). A volume
mounts only below `/home/user`. Hardened sandboxes run only on the gateway's
local Firecracker worker; the gateway refuses to start with a hardened
template on any other driver or without a local image for it, and enrolled
workers never serve it. Other templates boot with byte-identical kernel
arguments.

Images must come from a sandboxd release that knows the feature. An agent
from before v0.4.0 ignores `sandboxd.hardened=1` and `sandboxd.volume=`
and would boot a writable guest without its volume, so the guest agent
reports in its ping what its init applied (`hardened`, `volume`), and the
driver refuses a VM that did not apply what it asked for: the create fails
with `500` (`the operator must rebuild it`), and the VM is destroyed
([#68](https://github.com/gitmoot/sandboxd/issues/68)). Rebuild the e2b
image from the matching checkout to use hardening or volumes.

## Code-interpreter image

The image of the `code-interpreter-v1` template: E2B's
[code-interpreter](https://github.com/e2b-dev/code-interpreter) template
(Jupyter Server, the FastAPI code-interpreter server on port 49999 and the
python, javascript, r, java and bash kernels) on top of the e2b guest
contract above (guest agent as PID 1, envd 0.9.0, `/etc/sandboxd/env`, user
`user` 1000:1000 with passwordless sudo). Build it like the others (root,
from the repository root; about 11 minutes uncached):

```sh
# Prints the path, images/code-interpreter-amd64-<sha256 prefix>.ext4,
# about 3.6 GiB (3.4 GiB allocated).
images/code-interpreter-amd64-fc/build.sh /var/lib/sandboxd-fc
```

`build.sh` downloads upstream's `template/` from GitHub at
`@e2b/code-interpreter-template@0.4.6` (commit
`8d51873ccf620498347210dc3ec9698cf67c2829`, codeload archive SHA-256
`0a03c6b0…eb130ca`), and the `Dockerfile` translates its `make_template()`
(non-docker variant) step by step. Everything upstream leaves floating is
pinned where it can be:

| Component | Upstream | This image |
| --- | --- | --- |
| Base image | `python:3.13` | `python:3.13@sha256:138ea058…4d920d` (Python 3.13.16, Debian 13) |
| Node.js | `setup_20.x` script, newest 20.x | nodesource `nodejs=20.20.2-1nodesource1`, repository key SHA-256 `b42e0321…0a271d` |
| `e2b_charts` | unpinned | `1.0.0` (the repository's own `chart_data_extractor` at the commit) |
| Python packages | `requirements.txt` | as upstream (top-level pins; dependencies resolve at build time) |
| R | `r-base=4.5.*` | same (Debian 13 has 4.5.0-3) |
| IRkernel | cloud.r-project.org, newest | Posit Package Manager CRAN snapshot `2026-10-01` (IRkernel 1.3.2) |
| ijavascript | `e2b-dev/ijavascript` default branch | commit `79cb7d56dcfe0df9ff55eff0ca4dc920a6dcc361` (5.2.1); its git and semver dependencies still float |
| bash_kernel | unpinned | `0.10.0` |
| JDK | OpenJDK 11 GA tarball | same, SHA-256 `3784cfc4…6610f2e` as published by java.net |
| IJava | 1.3.0 release zip | same, observed SHA-256 `484cc625…ec246b2` (no published checksum) |
| Server venv | `server/requirements.txt` | as upstream (all pinned there) |

Debian packages come from the live Debian and nodesource mirrors, so a
rebuild picks up their security updates; the image's SHA-256 changes with
them. Unlike upstream, apt installs skip recommended packages, and man and
info pages, message catalogs, package documentation (copyright files stay)
and the JDK's `jmods` and `src.zip` are removed.

There is no systemd in the guest, so upstream's `jupyter.service` and
`code-interpreter.service` become one supervisor,
`/root/.jupyter/sandboxd-start.sh` (root, 0755). It runs in the foreground
until killed: Jupyter Server (`MATPLOTLIBRC` set, stdout discarded), then,
once `/root/.jupyter/jupyter-healthcheck.sh` passes, the code-interpreter
server (`uvicorn main:app` on `0.0.0.0:49999`). Either one is restarted 1 s
after it exits; when Jupyter exits, the code-interpreter server and the
kernels Jupyter started are stopped too and everything restarts. Its own
messages go to `/var/log/sandboxd-start.log`, Jupyter's stderr to
`/var/log/jupyter.log`, the server's output to
`/var/log/code-interpreter.log`. A second instance exits at once.

sandboxd starts it through the template's start and ready commands: after
envd's `/init` it runs the start command once as root through envd
(`/bin/bash -l -c <start-cmd>`), does not wait for it, then runs the ready
command until it exits 0 (at most `-template-ready-timeout`, default 3m, or the create fails). The
registration:

```sh
-register-template 'id=code-interpreter-v1,image=/var/lib/sandboxd-fc/images/code-interpreter-amd64-<sha>.ext4,profile=e2b,envd-version=0.9.0,port=49999,start-cmd=/root/.jupyter/sandboxd-start.sh,ready-cmd=curl -fsS -o /dev/null --max-time 2 http://127.0.0.1:49999/health'
```

Measured on this host's Firecracker worker (2 vCPUs, `-memory-mib 2048`,
images `code-interpreter-amd64-487b6992d8d3` and `-a5e50c1be0ff` (the latter
with the guest agent that closes a port stream as soon as the guest port
closes), stock `e2b` and `e2b_code_interpreter` SDKs):

- Create to ready (boot, envd init, start, ready): 5.1–6.9 s.
- All five kernels execute through `/execute`, including create-time
  `envs` in python and bash; a matplotlib plot returns a PNG and chart data.
- Guest memory used (`free -m`): about 110 MiB booted, 390 MiB ready (the
  server opens python and javascript contexts), 730–760 MiB with all five
  kernels started. `-memory-mib 2048` is the recommended size; it leaves
  about 1.2 GiB for user code.
- `kill -9` of the code-interpreter server: healthy and executing again
  within 4 s, measured inside the guest; of Jupyter Server: within 6 s (new
  kernels; the old ones are gone, as under systemd). Through sandboxd's port
  proxy, `run_code` works again 3.0 s after the server is killed and 5.1 s
  after Jupyter is (image `-a5e50c1be0ff`; before it, a stale pooled stream
  made the first call hang for 20 s).
- Stock upstream suites against this worker (image `-a5e50c1be0ff`):
  code-interpreter Python 163 passed, 0 failed; JS 82 passed, 0 failed.

Upstream's tests kill with `kill -9 $(pgrep -f 'jupyter server')` and
`kill -9 $(pgrep -f 'uvicorn main:app')`. The supervisor's own command lines
contain neither string. Jupyter's process is
`/usr/local/bin/python3.13 /usr/local/bin/jupyter-server …`, so the first
command matches only the shell running it, here as on E2B.

Licensing: the template is Apache-2.0; the image carries upstream's license
and a source note in `/usr/share/doc/code-interpreter/` (`LICENSE`,
`SOURCE`), next to envd's in `/usr/share/doc/envd/`. The kernels and
packages keep their own licenses (Debian's copyright files are in
`/usr/share/doc/<package>/copyright`).

## Running

```sh
sandboxd -driver firecracker -max-vms 2 \
  -image /var/lib/sandboxd-fc/images/review-amd64-<sha>.ext4 \
  -fc-kernel /var/lib/sandboxd-fc/kernel/vmlinux-6.1.186 \
  -template review-amd64 -cpus 2 -memory-mib 2048 \
  -db … -api-key-file … -domain … -gateway-host … -worker-id …
```

The daemon must run as root (jailer, namespaces, nftables). `-max-vms`
defaults to 2 for this driver, with at most 64 slots. `-slot`, `-pin-image`,
`-pf-socket` and the model relay flags are Apple-only, and the Firecracker
driver rejects them. The other `-fc-*` flags are listed in `sandboxd -h`.
`-cpus` and `-memory-mib` size every VM unless a template registered with
an image carries its own `cpus=<n>`/`memory-mib=<n>`
([VM shape per template](compatibility.md#template-registry-and-profiles)).

For the stock E2B SDKs, also register an `e2b` template on the E2B base
image and give the daemon the token secret those templates need (a 0600
file of at least 32 bytes); `alias=base` makes it the SDKs' default
template:

```sh
  -token-secret-file /var/lib/sandboxd/token-secret \
  -register-template id=e2b-base,alias=base,profile=e2b,envd-version=0.9.0,image=/var/lib/sandboxd-fc/images/e2b-amd64-<sha>.ext4
```

Clients then set `E2B_API_URL` and `E2B_SANDBOX_URL` to sandboxd's URL,
`E2B_API_KEY` to the API key and `E2B_DOMAIN` to `-domain`; the README's
[Linux quick start](../README.md#quick-start-linux-firecracker) has the
full sequence.

It needs no terminal and works under any umask, so it can run as a
systemd or other service with `UMask=0077` and stdin on `/dev/null`. The
driver sets every jail mode explicitly; the VMM's UID must be able to read
the root-owned `/vm.json`, kernel and root image in its jail.

A failed create answers `503` with a fixed message and is logged with its
cause by the worker and by the gateway. Once the jailer has run, the cause
also carries the quoted first 64 lines (at most 16 KiB) of the jailer's and
the VMM's stdout and stderr, where Firecracker writes a startup panic; with
`-fc-console-log` they are read from the jail's `console.log` before the
failed VM's jail is removed. That output is the guest serial console, so it
is guest-controlled: it appears only in the log, never in an API response.

To run it as a worker that another sandboxd gateway enrolls (see
[Multiple workers](compatibility.md#multiple-workers)), replace the gateway
flags with `-worker-key-file <0600 file>` and keep `-worker-id`. It then
declares architecture `amd64` and driver `firecracker`. The gateway enrolls
it with `-enroll id=<worker-id>,url=<https URL>,key-file=<same key>` and
`-template-arch review-amd64=amd64`. The worker destroys each VM at the end
time the gateway sent, capped by its own `-max-ttl` (default 1h), even when
it cannot reach the gateway.

### Standalone gateway on the client's host

[`examples/sandboxd-firecracker.service`](examples/sandboxd-firecracker.service)
is a sample systemd unit for a Firecracker gateway that serves a client on
the same host (for example Gitmoot, as its `sandboxd-linux` provider): root,
`UMask=0077`, stdin on `/dev/null`, API on `127.0.0.1:43190`, at most two
VMs of 2 vCPUs and 2 GiB, template `review-amd64` served from the Go review
image, `-fc-host-port 8443` for the host's credential gateway, and the
ledger (`ledger.sqlite`) and API key (`api-key`, 0600) in
`/var/lib/sandboxd-linux` (0700). The client uses
`http://127.0.0.1:43190` as both API and envd base URL; envd requests
carry `Host: 127.0.0.1:43190`, which `-gateway-host 127.0.0.1` matches.

### Several instances on one host

`-fc-instance <name>` runs one of several independent Firecracker daemons on
a host, each with its own ledger, templates and guests. The name is 1 to 12
characters, a lowercase letter then lowercase letters or digits, and not
`default`. Without the flag a daemon is the default instance, whose host
names are exactly those of a single-instance host. Every host-global name
carries the instance name; names inside a VM's own namespace (`inet sbx_vm`,
the taps) need none:

| | default | `-fc-instance phobos` |
|---|---|---|
| Host nftables table | `inet sbx_fc` | `inet sbx_fc_phobos` |
| cgroup v2 parent (VMM and `net-<id>` cgroups) | `/sys/fs/cgroup/sbx-fc` | `/sys/fs/cgroup/sbx-fc-phobos` |
| Network namespaces | `/run/netns/sbx-<id>` | `/run/netns/sbi-phobos-<id>` |
| Claim | `/run/sandboxd-fc/default.json` | `/run/sandboxd-fc/phobos.json` |

A named instance's namespaces start `sbi-`, never `sbx-`, which the default
instance's inventory owns; each instance's inventory ignores the others'.
Each instance also needs its own `-fc-root` (and `-fc-volume-dir`, if set),
a `-fc-uid-base` whose 2000 UIDs overlap no other instance's, its own
`-listen` port and its own `-db`. Its kernel and images must be on its
`-fc-root`'s filesystem; installing them into its own root is simplest. Its
host table lets only its own NAT UIDs reach 127.0.0.1 on its own
`-fc-host-port`, so each instance's guests reach only their own host port.

Claims keep conflicting instances apart. At startup, before arming its
table, each instance (the default one included) creates
`/run/sandboxd-fc` (0700, a tmpfs: a claim lasts until reboot, exactly as
long as guests can), locks its own claim file for the daemon's life, and
writes its name, root, UID range and, with volumes on, its volume directory
there. It refuses to start when its own claim is locked (`instance "phobos"
is already running`), when another claim, live or left by a killed daemon,
has the same root, overlapping UIDs or the same volume directory (each
instance's in-use check sees only its own VMs, so two sharing one could
attach one volume twice), or when its own claim left by a killed daemon
names another root or UIDs or cannot be read (those guests may still run,
and the new table would not confine them). A daemon that stops cleanly, destroying its guests and removing its
table, removes its claim. To clear a stale claim, start that instance again
as it was and stop it cleanly, or remove the file after confirming none of
its guests remain (no `sbx-<id>`/`sbi-<name>-<id>` namespaces in
`ip netns`, no processes under its cgroup parent).

An instance also logs a warning at startup, but still starts, when
`/etc/subuid` or `/etc/subgid` reserves any of its UIDs for a user: that
user's containers can then share a UID with a VM, and firewall rules for
that range hit guests. Move one of the two ranges.

A default daemon built before claims writes none. So while
`/run/sandboxd-fc/default.json` is absent, a named instance also refuses
the default root `/var/lib/sandboxd-fc`, the default UIDs 2900000-2901999
and the default volume directory `/var/lib/sandboxd-fc/volumes`; a default
claim recording another root and UIDs lifts
that. Upgrade every instance on a host to a binary with claims.

## Tests

- `go test ./internal/vm ./internal/guestagent ./cmd/sandboxd`: driver
  logic against a fake host, with no KVM needed. It covers jail layout,
  jailer limits, the disk floor, cleanup after failed creates, restart
  reconciliation, firewall loss, the rulesets (golden files in
  `internal/vm/testdata`, with and without `-fc-host-port`, and readbacks
  captured from nft 1.0.9), the symlink-safe vsock dial (a replaced socket
  or run directory never reaches another listener) and the guest agent
  protocol.
- `sudo SANDBOXD_FC_KVM=1 go test ./internal/vm -run TestFirecrackerKVM`:
  boots real VMs from the install above. `TestFirecrackerKVM` checks exec,
  exit codes, CopyIn, cross-guest isolation, host and private probes against
  a host listener on every interface, internet access and cleanup;
  `TestFirecrackerKVMHostPort` the `-fc-host-port` exception;
  `TestFirecrackerKVMStrictWithoutInternet` a `gitmoot-strict` guest that
  reaches only that port, beside one with internet;
  `TestFirecrackerKVMGoImage` the Go review image;
  `TestFirecrackerKVMSnapshot` two clones restored from one template
  snapshot (different `/dev/urandom` output, the host's clock, internet
  egress and the deny list). `SANDBOXD_FC_BENCH=20` with
  `-run TestFirecrackerKVMSnapshotBench` measures cold boots against
  restores (the [table above](#template-snapshots--fc-snapshots)).
