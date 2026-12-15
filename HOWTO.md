# HOWTO: from clone to a booted guest

Host: Debian 13 (trixie), x86_64, KVM. Everything runs as your user except the one `apt install`
and the optional tap device. Commands assume you are in the repo root.

## 0. Where things stand (2026-11-23)

Working on the development host:
- The kernel (`linux-6.18.67`, pinned and sha256-verified) configures, builds and passes `make check` and
  `make test` in the default profile (`out/`); `agent-test` passes with Claude Code 2.1.346 (run with `JAIL=0`;
  rerun it jailed after `sudo scripts/jail-setup.sh`). The vsock-only profile (`out-vsock/`, `scripts/all.sh --vsock`)
  was last run on 6.18.60 and has not been redone on 6.18.67. The syscall allowlist was retraced with Claude Code
  2.1.346 on 2026-12-12 (6c; one headless task using Bash, Read, Edit and Write, run with `JAIL=0`) and needed no
  change: every syscall the agent made is on it, apart from the two refusals 6c lists. The proxy logged no
  unlisted content block type in that session. Against a local server, one tool turn of 2.1.346 sent the same
  fields, headers, betas and tool list as 2.1.330.
- The agent VM (9.5) runs Claude Code jailed: Firecracker under the jailer with a uid per run, the API proxy as
  `supermax-proxy`, the credential outside the VM. `make agent-test` passes 32 checks (one of them records a known gap: in-process JIT works).

A caution before any of it: the author does not claim the jails are completely secure or free of errors. This is
hand-built defense in depth, with known gaps (listed where they occur, e.g. the serial console in 9.5 and the
in-process JIT note there) and, certainly, unknown ones. The `make agent-test` checks and the known-gap notes keep
the real posture visible; they do not certify it. Treat nothing here as a guarantee — read the code and judge it
against your own threat model.

On a fresh clone, start at section 1. `make deps` fetches and verifies Firecracker; `make fetch` the kernel.

## 1. Install the build packages (once, sudo)

```sh
sudo apt install flex bison libelf-dev libssl-dev
sudo apt install clang-22 lld-22      # the default clang build; both are in trixie main
```

Use the versioned packages: plain `clang lld` installs 19, which can't build `KSTACK_ERASE`. The LLVM build
needs clang >= 22 (`CLANG_MIN` in `VERSION`, the version the configs and checker results were verified with);
`make deps` reports an older one and `make config` / `make build` stop on it. With several LLVMs installed the
scripts take the newest `/usr/lib/llvm-N`; `SUPERMAX_LLVM_DIR=/usr/lib/llvm-22/bin` picks one explicitly.
`LLVM=0` builds with gcc and needs only the first line, but loses CFI, RANDSTRUCT and KSTACK_ERASE.

`make deps` tells you what's still missing and prints the apt line. Every make target first checks the host's
distro family from `/etc/os-release` (`make distro` shows the result) and stops on anything that is not Debian-
or RHEL-family; `SUPERMAX_DISTRO=debian|rhel` forces one. On the RHEL family (Fedora, CentOS Stream, Rocky, Alma)
`make deps` prints the `dnf` line with that family's package names (`elfutils-libelf-devel`, `openssl-devel`,
unversioned `clang lld`). CentOS Stream 10 and RHEL 10 ship clang 22.1.8, which meets the minimum; older
releases need a newer `llvm-toolset` or `LLVM=0`. The build is exercised on Debian 13 and CentOS Stream 10.

## 2. Configure

`make fetch` first: it downloads the pinned tarball, verifies it against `VERSION` and kernel.org, extracts it
and applies `patches/*.patch` in name order (`patches/README.md` lists each patch, why it is carried and its
upstream status). The tree records which patch set it carries; `make config` and `make build` refuse a tree
whose set is not the current one, and `make fetch` re-extracts a tree that carries another set rather than
patching on top of it.

```sh
make config            # clang build (default): also applies configs/llvm.fragment
LLVM=0 make config     # gcc build: no CFI, RANDSTRUCT or KSTACK_ERASE
VSOCK_ONLY=1 make config   # vsock-only profile: also applies configs/vsock-only.fragment
```

What happens: `base-firecracker-x86_64-6.18.config` + `configs/supermax.fragment` are merged with the kernel's
`merge_config.sh`, then `make olddefconfig` resolves dependencies. Then `scripts/configure.sh` re-reads
every fragment line against the final `out/.config`.

Expected output ends with something like:

```
enabled options: base 1391 -> lean <smaller number>
verification: 0 failed, N warnings
config: <repo>/out/.config
```

- `warn ... not present in final config`: the option name doesn't exist in 6.18 (renamed or removed),
  or a dependency is off so Kconfig hides it. With `VSOCK_ONLY=1`, expect this for `CIFS`, `NFS_FS`,
  `NFSD` and `SMB_SERVER`, which depend on `INET`. Harmless for an `is not set` line; look it up in `work/linux-6.18.67/` with
  `grep -rn "config NAME" --include=Kconfig*` and fix the fragment so the warning goes away.
- `FAIL ... wanted off, final config has =y`: a dependency turned the option back on. Find what selects it
  (`make O=out menuconfig`, then `/` search, shows "Selected by"). Either cut the selector too or
  record in the fragment why this one stays. Do not use `ALLOW_DRIFT=1` except to look at the result.
- `FAIL ... wanted y, final config has <absent>`: a dependency of a hardening option is off. Same drill.

First run on a new kernel series usually produces 3 to 10 of these. That's the work; it's finite.

## 3. Build

```sh
make build             # clang by default; LLVM=0 make build for gcc
```

Builds `out/bzImage`, which `make run` boots. Use bzImage, not the bare `vmlinux` ELF: only the bzImage
decompressor randomizes the kernel base (KASLR). `out/vmlinux` and `out/System.map` stay for decoding oopses.
With 12 threads a config this size builds in a few minutes. Prints build time and size; expect about 5 to 6 MB.
The script refuses to finish if `CONFIG_MODULES`, `CONFIG_IO_URING` or `CONFIG_USER_NS` ended up on.

## 4. Grade it

```sh
make check
```

Clones `kernel-hardening-checker` into `work/` and runs it against `out/.config`, failures only.
Some FAILs are intentional for a microVM guest (no modules means module-signing checks fail; no ACPI,
no PCI). Read each one. For accepted ones, add a line under "Accepted checker failures" at the bottom
of this file so the next run isn't a mystery.

## 5. Root filesystem

```sh
make rootfs            # ROOTFS_MB=128 make rootfs for a bigger image
```

Builds `out/rootfs.ext4` (64 MB) from the host's `busybox` plus its shared libraries, no root needed
(`mkfs.ext4 -d`). `/init` mounts proc/sys/dev and gives you a shell on the serial console.
This rootfs exists to prove the kernel; the agent's real image replaces it later.

## 6. Boot

```sh
make run
```

Firecracker starts with `vm/vm.json` (2 vCPUs, 512 MB, vsock CID 3, no network), console on your
terminal. The init script prints the first test:

```
supermax guest: 6.18.67
modules dir present? no
io_uring: absent
user ns:  absent
kallsyms: absent
sysrq:    absent
retbleed: Mitigation: IBRS
bhi:      BHI: SW loop, KVM: SW loop
```

`absent` means the code is really gone, not just disabled by sysctl. `make test` (§6a) checks far more.
Leave with `reboot -f` (`poweroff -f` halts the guest but leaves Firecracker running). If the guest panics on boot, the serial log is on your terminal; the usual
causes are a missing virtio or ext4 option (both pinned `=y` in the fragment, so check `make config`
didn't FAIL on them) or a boot arg the lean kernel doesn't understand.

Useful in-guest checks:

```sh
cat /proc/cmdline                       # confirm lockdown=confidentiality took
cat /sys/kernel/security/lockdown       # [confidentiality] when LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y
ls /proc/sys/kernel | grep -c .         # small
dmesg | grep -i -E "landlock|seccomp|yama|lockdown"
```

## 6a. Probe the walls

```sh
make test
```

Builds `tests/probe.c` and `guest/jail-exec.c` statically, puts them in a separate image
(`out/rootfs-test.ext4`) whose init runs the probe and reboots, boots that headless with the same kernel
command line as `make run`, and fails unless every check passes. Takes about 10 seconds after the build.
Full console log: `out/test.log`. Expect `PROBE: root 96 / user 83 / jailed 30 passed, 0 failed` (vsock-only: `jailed 28`). Both passes start with checks that `/proc`, `/sys` and `/dev` are actually mounted, so a failed mount can't make the
"absent" checks pass. The vsock-only build gets `probe_profile=vsock` on its kernel command line and asserts that
IPv4 is gone. To test that profile without touching `out/`, run `VSOCK_ONLY=1 SUPERMAX_OUT=$PWD/out-vsock make config build test`.
The root pass includes the image-ownership checks, `jail-exec` bad-UID refusals, and the boot sysctls (`kptr_restrict=2`, `memfd_noexec=2`, executable memfd refused). The jailed pass runs with the agent's policy shape (`--rw /tmp --connect 8080`). It checks the Landlock file and TCP rules against a world-writable directory, which only Landlock can refuse. It also checks that vsock and netlink sockets and an unlisted syscall are refused, and that inherited fds are closed.

The probe runs three passes: as root, as uid 65534, and as uid 65534 under `jail-exec` (§6c).
Cut code must be gone even for root:
- Cut syscalls return `ENOSYS`: io_uring, bpf, userfaultfd, kcmp, AIO, rseq, kexec, module loading,
  modify_ldt, iopl/ioperm, uselib, sysfs, SysV IPC (msg/sem/shm), POSIX mqueues, keyrings
  (add_key/keyctl/request_key), NUMA (mbind/set_mempolicy/migrate_pages/move_pages),
  quotas (quotactl/quotactl_fd), swap (swapon/swapoff), process accounting (acct).
  `unshare(CLONE_NEWUSER)` returns `EINVAL`.
- Cut sockets fail: AF_PACKET, AF_INET6, netlink XFRM and NETFILTER, MPTCP.
- Cut device and proc files don't exist: `/dev/mem`, `/dev/port`, `/dev/fuse`, `/dev/net/tun`, loop,
  MSR/CPUID, `/proc/kcore`, `/proc/kallsyms`, sysrq, pagemap, core_pattern, debugfs, tracefs.
- 32-bit `int 0x80` and a vsyscall-page read kill the process. `/proc/self/mem` can't write to read-only text.
- As the user only: no mapping below 64 KiB, no dmesg, no ptrace of a same-uid sibling (Yama), and
  `EPERM` from the root-only calls the kernel still has: mount, fsopen, chroot, `unshare(CLONE_NEWNS)`,
  open_by_handle_at, settimeofday, reboot, ptrace of PID 1. **Run the agent as non-root:**
  as root in the guest, every one of those works.

Positive checks make sure the test can't pass on a broken guest: vsock and Unix sockets work,
Landlock reports an ABI, seccomp strict mode really kills, and lockdown reads `[confidentiality]`.

`INFO` and `SURFACE` lines are reported but don't fail the run. They are what the plain user can still
reach without `jail-exec`:
- `perf_event_open`: x86 forces `PERF_EVENTS` on, and upstream's strictest `perf_event_paranoid` (2)
  still allows self-profiling. `jail-exec` blocks it.
- `vmsplice`, `process_vm_readv`, `name_to_handle_at`: blocked by `jail-exec`.
- `setxattr` (user.*): allowed under `jail-exec`; runtimes use it.
- `memfd_create`, `memfd_secret`: **not** in the `jail-exec` allowlist, so they return `ENOSYS` to the
  agent (an earlier version of this note said they were allowed; the code never added them). They are
  reachable by root before the drop; the agent does not get them.
- `AF_INET` is available in the default profile and unavailable with `VSOCK_ONLY=1`.

Run it after every `make build`. A new FAIL means a cut stopped holding: read the line, then check
`make config` output for the option behind it. A new kernel version can rename a symbol (see the
`BLK_DEV_BSG` miss in git history), and `make config` only warns when an off line names a missing symbol.

## 6b. List the kernel's syscalls

```sh
make syscalls
```

Reads `sys_call_table` out of `out/vmlinux` (no boot) and prints how many syscalls are present and which
are compiled out; the full list goes to `out/syscalls.txt`. As of 2026-10-31: 311 present, 72 compiled out
of 383. Blind spot: `iopl`/`ioperm` are compiled in but return `ENOSYS` (`X86_IOPL_IOPERM=n`), so they
count as present here; `make test` checks what actually happens.

## 6c. Start the agent through jail-exec

```sh
# in the guest, as root, e.g. from /init
jail-exec [--rw PATH]... [--connect PORT]... [--bind PORT]... [--vsock] UID COMMAND [ARGS...]
jail-exec --rw /home/agent --rw /tmp --connect 8080 10000 /bin/bash     # what the agent VM runs
```

`guest/jail-exec.c` (static, no libseccomp) applies these in order and fails closed (exit 127) at any step:

1. **Privilege drop.** It empties the capability bounding and ambient sets, then drops to `UID`, which must be
   1 to 65534 written as plain digits. It clears every capability set, then checks that every id changed, that
   no capability is left in any set, and that root can't be regained.
2. **`no_new_privs`.**
3. **Landlock (ABI 6 or later).**
   - Everything outside `/dev` is read and execute only.
   - In `/dev` the agent can open only `null`, `zero`, `full`, `random`, `urandom`, `tty`, `ptmx`, `/dev/pts` and
     the terminal it was started on, with read, write and ioctl. It can't open `kmsg`, `hwrng`, `cpu_dma_latency`,
     the disks or `vsock`. Landlock rules only ever add access, so read access is granted per top-level entry
     instead of on `/`, because a rule on `/` would cover `/dev` too.
   - Each `--rw` path gets full access beneath it.
   - The only TCP connects and binds allowed are to the `--connect` and `--bind` ports.
   - Scoping stops the agent from signalling, or reaching abstract unix sockets of, processes outside its own domain (init, socat).
   - With ABI 7, denials after exec go to the kernel log (`type=1423`).
4. **File descriptors.** Every inherited fd above 2 is closed.
5. **seccomp allowlist.** The checks run in this order:
   - A non-x86_64 or x32 syscall kills the process.
   - An explicit denylist returns `EPERM`: `perf_event_open`, `vmsplice`, ptrace, process_vm_*, `pidfd_getfd`,
     `process_madvise`, `kcmp`, file handles, fanotify, `unshare`/`setns`, the mount family, swap, reboot,
     clock setting including `adjtimex`, hostname, quota and syslog.
   - `clone` with namespace flags returns `EPERM`. `clone3` returns `ENOSYS`, because its flags sit behind a
     pointer seccomp can't read, and glibc falls back to `clone`.
   - `socket()` works only for `AF_UNIX`, `AF_INET` and `AF_INET6`, plus `AF_VSOCK` with `--vsock`.
   - Then comes the allowlist. Anything not on it returns `ENOSYS`.

   Every refusal is logged (`type=1326`, `syscall=N`).

The allowlist is the set of syscalls Claude Code, bash, busybox and socat were seen to make, plus close relatives
of those calls. To redo it after a Claude Code update, or for a different agent:

```sh
STRACE=1 make agent-rootfs && AGENT_STRACE=1 TASK='...' make agent   # out/runs/latest/strace-{agent,socat}.txt
make agent-rootfs                                                    # rebuild without strace afterwards
```
(Without the jail installed yet, add `JAIL=0`; see 9.5.)

`make agent` prints what the jail refused after each headless run. With Claude Code 2.1.346 expect `syscall=435`
(`clone3`, by design, once per process that starts a thread or child: three in the trace) and one `syscall=135`
(`personality`, once at startup). `personality` is not on the allowlist on purpose: it can turn off address space
randomisation and make readable memory executable for the caller, and the session runs without it. Earlier
versions also showed one `syscall=41` (a `socket()` call, almost certainly netlink); 2.1.346 did not.

## 7. Networking (optional, sudo)

```sh
sudo scripts/net-tap.sh up      # creates tap0 at 172.16.0.1/24, owned by you
NET=1 make run
# in the guest:
ip addr add 172.16.0.2/24 dev eth0 && ip link set eth0 up
ping -c1 172.16.0.1
```

Not available with the vsock-only profile (`VSOCK_ONLY=1`): it has no NIC driver, and `run.sh` refuses
`NET=1` against it.

The tap is deliberately not masqueraded. In the real design the guest's only route is to the egress
proxy (Envoy) on the host side, and the proxy owns DNS. Don't add a NAT rule "just to test"; that is
the exact hole the architecture exists to close.

## 8. Cadence (weekly, 30 seconds)

```sh
scripts/fetch-kernel.sh --check
```

Prints `up to date` or `BEHIND: pinned X, current longterm Y`. When behind:

1. Edit `VERSION`: set `KERNEL_VERSION=<new>`, then run `scripts/fetch-kernel.sh --pin` and copy the
   `KERNEL_SHA256=` line it prints into `VERSION`. It prints a hash only when kernel.org's
   `sha256sums.asc` carries a good signature by `KERNEL_SIGNING_KEY` (the autosigner's fingerprint, in
   `VERSION`), so it needs gpg with that key (`gpg --locate-keys autosigner@kernel.org`, once): a missing
   key or no gpg stops `--pin`, since "not verified" is also what a swapped signature looks like.
   The hash is read from the signed text only (`scripts/signed-sums.py`), and a bad signature, a good one
   by any other key in your keyring, or a list that is anything but one signed message, stops `--pin` and
   `make fetch`. A missing key does not stop `make fetch`: the pin is the anchor there, and it refuses any
   tarball that doesn't match the pin.
2. `rm -f out/scripts/basic/randstruct.seed` so the new kernel gets a fresh RANDSTRUCT layout (the
   seed otherwise survives every rebuild; see NOTES §5). Then `make fetch config build check` and
   reboot-test with `make run`:
   - `make fetch` fails on a patch in `patches/` that no longer applies: either the fix was merged (delete
     the patch) or the context moved (rebase it); `patches/README.md` has the per-patch upstream pointer.
   - `make config` fails on any fragment line that didn't take, including a cut whose symbol no longer
     exists (renamed upstream).
   - `make build` fails if the config it builds isn't byte-identical to the one `make config` verified.
     That happens when the toolchain changed, which can silently drop CFI, RANDSTRUCT, KSTACK_ERASE and LTO.
   - `make check` fails on any hardening-checker FAIL that isn't in `configs/checker-accepted.txt`.
3. Commit `VERSION` and the `.config` diff (`out/supermax-<ver>.config` is copied for exactly this; diff it
   against the previous one before committing).

Firecracker, weekly as well:

```sh
scripts/fetch-firecracker.sh --check                       # VERSION vs. the current GitHub release
scripts/fetch-firecracker.sh --pin v1.18.0 --via centos10  # when behind: download, verify, print the VERSION lines
```

Then paste the lines into `VERSION`, `make deps`, `sudo scripts/jail-setup.sh` (the jail's root-owned copies and
its seccomp filter come from the tarball), `make test agent-test`, and read the new release's
`seccomp-filter-<v>.json` diff against the old one, since `scripts/seccomp-filter.sh` edits it.

What `--pin` verifies, honestly: Firecracker signs nothing. Its tags are annotated but unsigned (v1.14.0
through v1.17.0 checked), release commits are unsigned, the tarball carries no signature or GitHub
attestation, and the PGP key in its repo is for encrypting vulnerability reports. The pin in `VERSION` is
therefore the anchor, and `--pin` works the one moment it is set: the release must be a published non-draft,
its tag's commit is recorded, a tarball or checksum file re-uploaded after the release is flagged, a release
younger than two days is refused without `--allow-fresh`, the tarball must match the release's published
`.sha256.txt`, `--via HOST` fetches and hashes the same URL from a second machine so a substitution would have to
reach both network paths, and the tarball's own `SHA256SUMS` and `firecracker --version` must agree with it.
After that, every `make deps` and `jail-setup.sh` reproduces the pinned bytes or stops.

If the weekly check isn't happening, this guest kernel is worse than a distro kernel, because a distro
kernel patches itself.

## 9. What comes after a clean boot

In order, one at a time:

1. **Real rootfs.** `debootstrap --variant=minbase trixie` (needs sudo) or the agent's container image
   flattened to ext4. Keep it read-only (`is_read_only: true` in `vm/vm.json.in`) and give the agent a
   separate scratch drive.
2. **Jailer.** Run Firecracker under the jailer (chroot, cgroups, its own seccomp on the VMM
   process). The VMM is host-side code the guest talks to; it deserves its own jail. For the agent VM
   this is set up: `sudo scripts/jail-setup.sh`, see 9.5.
   Copy `out/bzImage` into the chroot, not `vmlinux`: KASLR only happens on the bzImage path.
3. **Egress.** vsock from guest to a host-side proxy, or the tap to an Envoy pod with
   default-deny NetworkPolicy. Allowlist by destination first, then per-tool method/path/size via
   ext_authz once TLS termination is in place.
4. **Then** the in-guest stack from the reading: Landlock + seccomp around the agent process. Inside a
   lean guest they are the second wall, not the first.

### 9.5 Claude Code in the VM

`make agent` and `make agent-test` require the jail (9.2) by default. Before it's set up, prefix them with `JAIL=0`
to run Firecracker and the proxy as you.

Every Firecracker launch here (`make run`, `make test`, `make agent`, jailed or not) passes `--seccomp-filter`
with the release's own filter tightened by `scripts/seccomp-filter.sh`: the io_uring rules removed (io_uring
opcodes bypass seccomp, and the Async block engine that needs them is not used) and `kill_process` instead of
`trap` as the default action. The unjailed paths build `out/seccomp-filter.bpf`; `jail-setup.sh` builds a
root-owned copy from the verified tarball for the jail. `docs/firecracker-review-v1.17.0.md` has the reasoning.
`supermax-agent-jail --check` also shows the host-level items Firecracker's production guide asks for (io_uring
disabled, no swap, SMT, KSM); it reports them, it does not change them.

```sh
claude setup-token                       # on the host; prints a long-lived subscription token
mkdir -p ~/.config/supermax && (umask 077; cat > ~/.config/supermax/oauth-token)   # paste it, then ctrl-d
make agent-rootfs                        # out/rootfs-agent.ext4: the host's claude binary + bash + socat + jail-exec
make agent                               # interactive: bash as uid 10000, run `claude`; `exit` powers off
TASK='List the files in / and say what this machine is.' make agent   # headless, log in out/agent.log
```

The path: `claude` in the guest -> `127.0.0.1:8080` -> socat (as nobody, under jail-exec) -> vsock CID 2
port 8080 -> the run's `v.sock_8080` (in the jail's chroot, a hard link to the proxy's socket; unjailed,
`out/runs/<id>/v.sock_8080`) -> `scripts/api-proxy.py` on the host -> `https://api.anthropic.com`.
The guest holds only a placeholder token. The proxy swaps in the real one, forwards only `POST /v1/messages`
and `/v1/messages/count_tokens`, and logs one line per request to `out/agent-proxy.log`. It also rejects any
request that asks Anthropic's servers to reach out for the agent: server tools (`web_fetch`, `web_search`, code
execution), `mcp_servers`, and content blocks whose `source` is a URL or an uploaded file (an image or PDF "by URL"
is fetched server-side), anywhere in the messages, tool results included. That includes tools added
mid-conversation (`tool_definition` blocks). Otherwise a URL with data in its query string would be a way out. The
body checks are allowlists: top-level fields (`ALLOW_FIELDS`), source types (`ALLOW_SOURCES`: base64, text,
content), the query string (none, or `beta=true`), and request headers (`FORWARD_HEADERS`; the rest dropped),
with `anthropic-version` pinned and `content-type` set by the proxy. A field the API adds later is refused, with
its name in the DENY line, until it's read and added. Content block types have a list too (`ALLOW_BLOCKS`), but
it has not been traced against a live session, so by default (`AGENT_BLOCK_TYPES=log`) a block type not on it
is forwarded and reported: a `NOTE` line per request, and after the run a `***` line listing every one seen.
`AGENT_BLOCK_TYPES=enforce` refuses them with a 403. Until it is enforced, a new block type that names something
to fetch in a field of its own (not a `source`, not a tool) is not refused by anything. `anthropic-beta` is instead a **denylist** (`DENY_BETA_PREFIXES`): any beta is forwarded
except the server-reaching, server-state and costly families, matched by name stem (ignoring case) so a date bump stays refused.
A beta only changes what a request *field* means, and the body allowlist already gates every field that could
carry a fetch, so an unreviewed beta is let through but can do no more than the allowed body permits — which is
why this isn't the whack-a-mole an allowlist would be (each refused beta surfaces to the guest's Claude Code as a
spurious login/auth error). Also refused:
- References to stored server-side state by message id: the `thread` and `diagnostics` fields, and the
  `message-threads` / `cache-diagnosis` beta families. Nothing ties such an id to this session, so it could name
  another conversation on the account.
- Server tools and remote reach: the `web-search`, `web-fetch`, `code-execution`, `computer-use`, `mcp-servers`,
  `mcp-client`, `mcp-tunnels`, `files-api`, `skills`, `environments`, `ccr-byoc` and `advisor-tool` beta families (and, in the body, any
  typed tool, the `mcp_servers`/`container` field, or a URL/file source).
- Betas that charge more per token than the budget counts: `context-1m`, `fast-mode` (and its `speed` field) and
  `cache-keepalive`. A `[1m]` model fails in the VM. Tests: `python3 -I tests/api-proxy-test.py`. Claude Code's WebSearch tool is therefore unavailable in the VM. Log lines escape control
characters, and what headless `make agent` prints from the guest and the log has them stripped, so the guest
can't send escape sequences to your terminal. Interactive mode can't strip them all without breaking Claude Code's
full-screen interface, so the serial console goes through `scripts/console-filter.py`, which parses it as a terminal
would and re-emits only allowlisted sequences: text, CSI (cursor, colours, modes, mouse and keyboard protocols),
titles and colour queries. It drops OSC 52 (clipboard write and read), every other OSC (hyperlinks, notifications,
colour changes), DCS/APC/PM strings, title reports and window moves, xterm hilite mouse tracking (which hangs the
terminal until the program answers a click), CSI parameters of six or more digits (a billion-count REP), C1 controls
and bidi characters. At exit it
resets the terminal modes the guest may have left on and discards late terminal replies before your shell can read
them. The guest still controls what's on screen while it runs. Tests: `python3 -I tests/console-filter-test.py`, which include
every payload from STÖK's "Weaponizing Plain Text" appendix (DEF CON 31 / Black Hat USA 2023, linked in the README). Both host-side processes that read guest bytes,
the proxy and the console filter, load a seccomp filter once set up (the same block in both scripts): no exec,
no ptrace, no namespaces or mounts, no bpf, io_uring, userfaultfd, perf or keyrings; the proxy may open only
Unix and IP sockets, and the console filter (which runs as you) may open, create or change no file and make no socket or process. It's a
denylist answering EPERM, so a path nobody traced can't kill a run. Tests: `python3 -I tests/seccomp-test.py`.
Each session (one proxy process) also has a budget: 500 requests, 50M input tokens (cache reads included), 1M output
tokens and 60 requests a minute, with an optional model allowlist. Change them with `AGENT_MAX_REQUESTS`,
`AGENT_MAX_INPUT_TOKENS`, `AGENT_MAX_OUTPUT_TOKENS`, `AGENT_RPM` and `AGENT_MODELS='claude-sonnet-*'` (0 = unlimited).
Each forwarded request's log line shows its tokens and the running total, and the log ends with a session summary.
A Claude Code request costs about 16k input tokens, almost all of it cached system prompt and tool definitions.
Over budget, the agent gets a 403, which Claude Code reports as an authentication error ("Please run /login ·
API Error: 403 ..."), and stops. Over the rate,
it gets a 429 and backs off. In the guest, `/proc` is `hidepid=invisible`, so the agent sees only its own
processes, and the agent runs with `umask 077`. The guest has no other
route out. Root is read-only. `/home/agent` is a fresh 512 MB scratch drive each run, discarded at the end; `KEEP_SCRATCH=1` starts from
`out/scratch-agent.ext4` and saves the home back to it (one `KEEP_SCRATCH` run at a time: a second is refused).
The headless task and `TOOLS` arrive on a separate read-only drive written fresh each run, never from the home,
so a kept home can't replay an old task.
Runs can overlap: each works in its own `out/runs/<id>/` (VM config, socket, scratch drive, `agent.log`,
`agent-proxy.log`), `out/agent.log` and `out/agent-proxy.log` point at the newest run, and the newest 20 are kept.
`/tmp` and `/home/agent` are mounted `noexec`, and `vm.memfd_noexec=2` blocks the `memfd_create`+`execveat`
trick, so the agent can't run a binary it wrote **to a file or a memfd**. `AGENT_EXEC=1 make agent` lifts the
`noexec` mounts for workloads that build and run code.

This does **not** stop Claude Code's own process running native code it generates in anonymous memory at
runtime, i.e. an in-process JIT: for that process `mmap`/`mprotect` with `PROT_EXEC` are allowed (they have to
be — Claude Code is a Bun executable and JavaScriptCore JITs JavaScript into executable memory to run at all),
and no kernel option enforces userspace W^X. `make agent-test` asserts this state explicitly (the "in-process
JIT works" line) so the gap stays visible rather than assumed closed; `guest/jit-probe.c` is the probe.

It **is** stopped for everything the agent runs through that process. `/bin/bash` in the image is a launcher
(`guest/tool-shell.c`): it sets `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)`, the kernel's
Memory-Deny-Write-Execute (6.3+), which refuses every new writable-and-executable mapping whatever backs it and
any mapping gaining `PROT_EXEC`, checked at the VMA rather than the syscall, inherited across fork and exec and
impossible to turn off; then, as a backstop, a seccomp filter that refuses `mmap` with `PROT_EXEC` plus
`MAP_ANONYMOUS` or `PROT_WRITE` and any `mprotect`/`pkey_mprotect` with `PROT_EXEC`; then it execs
`/bin/bash.real`. (The seccomp filter alone, which is what the launcher had before 2026-11-07, could be
bypassed with a `MAP_PRIVATE` read-write-exec mapping of any readable file: not `MAP_ANONYMOUS`, so it passed,
and copy-on-write made the pages private executable memory. `jit-probe` now tries that path and `make
agent-test` expects it refused.) Claude Code runs every Bash tool
command through bash, so a tool shell and all its children inherit the policy, the real bash included: it can't
run the Bun runtime (so no `claude` with a `NODE_OPTIONS` or `BUN_*` preload, and no `bun:ffi` TinyCC `cc()`),
nor Python `ctypes`, V8 or LuaJIT. With the writable mounts, `/dev`, `/proc` and `/sys` all `noexec`, the only
executable mappings left to a tool shell are files on the read-only root. init starts the agent's own shell and
Claude Code through `bash.real`. `AGENT_EXEC=1` lifts this too (init bind-mounts the real bash over the launcher),
since a workload that builds and runs code may need a JIT in a tool shell. `make agent-test` checks a tool shell
runs, can't JIT, and can't shed the filter by exec'ing `bash.real`. What remains is the JIT the model can't feed
arbitrary code into; closing that would mean running Claude Code without its JIT, see the note on limits below.

What in-process native code does and does not buy an attacker: the agent already runs arbitrary logic as its
own uid, so this is not a new privilege at the host boundary — the syscall set is seccomp-limited whether the
code is JS or native, Landlock still gates the filesystem, and egress is still only the proxy. It matters
because native code can defeat any in-runtime (JS-level) restriction and has a freer hand to probe the guest
kernel's syscall surface for a privilege-escalation or VM-escape bug. The VM boundary, not the inability to
run native code, is the backstop here.

VM memory is 2 GB. This needs the default kernel profile, because `VSOCK_ONLY=1` also removes loopback TCP.

**Checking the agent VM: `make agent-test`.** It boots the real agent image, but doesn't start Claude Code, and nothing it
sends is forwarded upstream, so it spends no tokens.
- **As root, from init:** the mount options (read-only root, noexec `/tmp` and home, `hidepid`, read-only `/sys`),
  the boot sysctls and the bridge.
- **As the agent, under the same `jail-exec` policy the agent gets:**
  - no capabilities and only its own processes visible;
  - `/dev/kmsg` refused;
  - no exec of a binary it wrote;
  - in-process JIT works (W^X is not enforced) — asserted as a known gap, not a pass to be proud of;
  - no TCP connect except to port 8080;
  - the proxy refusing an off-allowlist path, `web_fetch`, `mcp_servers`, a non-JSON body, URL image and document
    sources (one inside a tool result), an unknown top-level field and a malformed `Content-Length`.

Run it after changing the image, `jail-exec`, the proxy or the wrapper.

**Claude Code is pinned.** `CLAUDE_CODE_VERSION` and `CLAUDE_CODE_SHA256` in `VERSION` set the version. The image build takes it
from the host's native install and caches it in `work/claude-code/`, since the installer prunes old versions. When
neither has it (a fresh host, or the installer already pruned it), the build downloads that version from the
installer's own release URL (`CLAUDE_CODE_URL`, about 330 MB) and accepts it only if it matches `CLAUDE_CODE_SHA256`.
A newer host version is noted and ignored. To bump:
1. Run `scripts/mkrootfs-agent.sh --pin <version>` and copy the two lines it prints into `VERSION`. It uses the
   host's installed copy when there is one, otherwise it downloads the release and checks it against the sha256
   in the release manifest (the same check the installer makes).
2. Redo the syscall trace (6c), because the allowlist was traced against the old version.
3. Recheck the proxy's `ALLOW_FIELDS` (`scripts/api-proxy.py`): a new top-level field shows up as `API Error: 403
   field 'X' not allowed` in Claude Code and a DENY line in `out/agent-proxy.log`. Find what X does before adding it.
4. Recheck the proxy's `ALLOW_BLOCKS`: run a session that uses the tools you use with `AGENT_BLOCK_TYPES=log` and
   read the `NOTE` lines and the `***` line after the run. Find what each new block type carries before adding it;
   then run with `AGENT_BLOCK_TYPES=enforce`.
5. Recheck `DENY_BETA_PREFIXES`. Betas are a denylist now, so a new *safe* beta needs nothing — it is forwarded.
   What to look for instead is a new *dangerous* family, or an existing allowed field gaining a fetch/server-state
   meaning under a new beta. Read the new version's beta table (the `k("name","value")` calls in the binary's
   strings) and, for anything that reaches out, stores state by id, or raises the per-token price, add its stem to
   `DENY_BETA_PREFIXES`. To see what the new version actually sends without spending anything, point it at a local
   server that logs request headers and bodies: `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>`, with the VM's
   environment (`CLAUDE_CODE_OAUTH_TOKEN=placeholder DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`,
   a throwaway `HOME`); answer with a streamed `tool_use` so a tool turn runs too.

**Jailed (9.2).** Run `sudo scripts/jail-setup.sh` once, and `make agent` uses the jail from then on. The jail is
the default: without it, `make agent` refuses to run. `JAIL=0` runs unjailed (Firecracker and the proxy as you), and
`JAIL=auto` uses the jail if it's installed and otherwise runs unjailed with a warning. What the setup installs:
- The user `supermax-proxy` (and removes `lean-fc` from an older install: Firecracker no longer has a user of its own).
- Root-owned copies of the jailer and Firecracker from the pinned release tarball, in `/usr/local/lib/supermax-agent`.
  Root never runs the ones in `bin/`, because you can write to that directory.
- The wrapper, `/usr/local/sbin/supermax-agent-jail`.
- `/etc/supermax-agent.conf`.
- A sudoers rule that lets you run only that wrapper without a password.

Each run gets a fresh chroot under `/srv/supermax-agent/firecracker/<id>/root`:
- **Firecracker** runs as a uid of its own for this run (from `FC_UID_BASE` in `/etc/supermax-agent.conf`, default
  2000000000, 64 of them; no passwd entry), so two VMs running at once can't reach each other's chroot. The wrapper
  claims it under `/run/supermax-agent/uids` and skips any uid with a passwd or group entry, a subuid/subgid range, a
  process, or files left by a crashed run. The chroot stays root-owned while root fills it and goes to that uid
  only just before Firecracker starts. It runs in an empty network namespace, so it has no route anywhere. A cgroup caps it
  at 2.5 GiB of memory, 64 pids and 2 CPUs, and the jailer applies an fd limit and Firecracker's own seccomp filter.
- **The proxy** runs as `supermax-proxy`, with no groups, no capabilities and `no_new_privs`. The wrapper pipes the
  token to it, so `supermax-proxy` never needs access to your home directory, which is mode 710 anyway.
- **Inputs:** the wrapper reads the kernel, images, config and proxy script as you and copies them into the jail,
  so root never reads a file for it that you couldn't.
- **Cleanup:** the scratch drive is copied back to the run's `out/runs/<id>/` (kept for `KEEP_SCRATCH=1`, else
  discarded), and everything else is removed. A run whose wrapper was killed outright is cleaned up by the next run.

`sudo supermax-agent-jail --check` verifies the installation. After editing `scripts/supermax-agent-jail`, run
`sudo scripts/jail-setup.sh` again; `sudo scripts/jail-setup.sh uninstall` removes it all. Changes to the proxy
take effect without reinstalling, because the wrapper copies `scripts/api-proxy.py` into the jail on every run.

**What the guest can make the host do.** The guest controls how much work it sends the proxy, so the proxy
bounds it. These are all set per session:
- **Connections:** at most 16 at once (`--max-connections`). A connection over the limit is closed at once and
  counted in the session summary.
- **Idle connections:** one that sends nothing for 30 s is closed (`--idle-timeout`).
- **The log:** every refused request is a line, so the log is rate-limited (a burst of 50, then 2 lines a second)
  and capped at 5000 lines (`--max-log-lines`). Dropped lines are counted and reported. Lines are bounded in
  bytes too: guest-chosen text in a refusal (a field name, a source type, a model) is cut to 64 characters and
  any line to 1024, so a 32 MB field name is not a 32 MB log line.
- **cgroup (jailed):** the proxy runs in its own, `supermax-agent/<id>-proxy`, with 256 MiB of memory, 32 tasks and
  one CPU (`PROXY_MEM_MAX`, `PROXY_PIDS_MAX`, `PROXY_CPU_MAX` in `/etc/supermax-agent.conf`). The CPU cap matters
  because a request is parsed before the budget and rate limit apply, so refused requests cost CPU that
  nothing else counts.
- **Firecracker's fds (jailed):** Firecracker never holds your terminal. Its stdin is a pipe from a relay that
  reads the terminal as you, its stderr goes to `out/runs/<id>/firecracker.log` (shown stripped after the run),
  and only its stdout, the serial console, reaches the console filter. A compromised VMM with the tty on fd 0 or 2
  could otherwise write escape sequences past the filter, which only sees stdout.

**Claude Code's own policy.** Claude Code reads settings from the agent's home, which the agent can write
(`~/.claude/settings.json`, `~/.claude.json`), so hooks, permission rules and MCP servers put there would be the agent
widening its own policy. The image carries managed settings on the read-only root, which take precedence:
`/etc/claude-code/managed-settings.json` blocks hooks from any other source (`allowManagedHooksOnly`), refuses
bypass-permissions mode and denies `WebFetch`/`WebSearch`, and `/etc/claude-code/managed-mcp.json` with no servers means
no MCP server can be configured from a user or project file. Permission rules stay with the host (`TOOLS` becomes
`--allowedTools`; interactive runs prompt), so `allowManagedPermissionRulesOnly` is deliberately not set: it would ignore
`--allowedTools` too. The agent can still add `permissions.allow` to its own settings; nothing kernel-enforced depends on
this layer. `make agent-test` checks the files are present, root-owned and readable by the agent.
Whether the pinned Claude Code honors the key is only visible from a real session, so the managed file also carries a
`SessionStart` hook that leaves a marker, and init reports `MANAGED-HOOKS=fired` or `not-fired` after the agent exits
(headless runs print it as `managed settings: ...`). To test the lock itself, in an interactive run add a user-level
hook to `~/.claude/settings.json` that writes a marker on `PreToolUse` for `Bash`, make one Bash call, and look: the
managed marker present and yours absent means the key is honored; the managed marker absent means the managed settings
did not load at all (check `claude doctor` or `/status` in the session). Settings reload live, so no restart is needed.

**Sysctls pinned at boot** (`vm/vm.json.in`): `kptr_restrict=2`, `memfd_noexec=2`, `user.max_user_namespaces=0` (user
namespaces are compiled out, but 6.18 shows the knob regardless, so it is pinned rather than left reading as "on"),
and `fs.protected_symlinks/hardlinks=1`, `fs.protected_fifos/regular=2`. `make agent-test` asserts each, and that the
agent's seccomp filter refuses `AF_VSOCK` and `AF_NETLINK` sockets (it allows `AF_UNIX`, `AF_INET`, `AF_INET6` only).
The `CLAUDE_CODE_OAUTH_TOKEN` the agent sees is a placeholder; the real credential exists only in the host proxy.

**Limits inside the guest.** init puts the agent in a cgroup, `/sys/fs/cgroup/agent`: 1.5 GiB of memory, killed as a
group when exceeded (`memory.oom.group`), and 512 pids. Those are inner limits so a runaway agent dies before the guest OOM
killer has to choose and init and the bridge survive to report the exit; the outer ones are the VM's 2 GiB, 2 vCPUs and
fixed-size drives (512 MiB home, 256 MiB `/tmp`), and the host cgroup around Firecracker. cgroupfs is root-owned and
`/sys` has no Landlock write rule, so the agent can't move itself out.
Inside the guest, `jail-exec` caps the agent's uid at 512 processes and threads (`--nproc`, `RLIMIT_NPROC`), so a
runaway agent can't starve init or the bridge, which run as other uids. The bridge is bounded too: socat forks one
child per connection, capped at 16 (`max-children=16`, the host proxy's own connection limit); a 17th connection
waits in the listen backlog, and the bridge's uid is capped at 32 processes as a backstop.

**Proxy egress.** The wrapper resolves `api.anthropic.com` as root and passes the addresses to the proxy, which connects
to them directly. It still verifies TLS for the name, so it needs no DNS. The nftables table `inet supermax_agent`, created on
the first jailed run and removed by uninstall, lets uid `supermax-proxy` open TCP 443 to those addresses and rejects
everything else it sends. Firecracker also gets a file size limit (`fsize`): the scratch drive plus 64 MiB.
It runs in its own PID namespace (`--new-pid-ns`), as that namespace's init, so it sees no host process. The jailer
exits as soon as it has started Firecracker, so the wrapper waits on the VM's cgroup (or, with `CGROUPS=0`, on the run's
uid) and exits 0 when the VM is gone, or 137 if the cgroup shows the OOM killer ended it; Firecracker's own exit
status is otherwise not passed on (a VMM killed by its seccomp filter shows only in the kernel audit log).

Not yet:
- No project workspace: the agent gets an empty home (or a kept one), not a copy of your repo.

### 9.7 The Rust agent VM

`AGENT_PROFILE=rust` is the agent VM of 9.5 with a Rust toolchain in the image and a way for cargo to fetch
crates. It is a second image and a second policy, chosen per run; the default profile does not change.

```sh
make rust-fetch                          # the pinned toolchain into work/rust/ (about 200 MB), verified
make rust-rootfs                         # out/rootfs-rust.ext4 (about 1.5 GB)
sudo scripts/jail-setup.sh               # once: the wrapper learns the profile, adds user supermax-crates
make rust-test                           # its self-test; RUST_NET_TEST=1 also fetches serde through the proxy
make rust                                # interactive, as make agent; TASK='...' make rust for headless
```

What the image adds:

- `/usr/local/rust`: rustc, cargo, the standard library, clippy and rustfmt from rust-lang.org's standalone
  tarball, pinned in `VERSION` (`RUST_VERSION`, `RUST_SHA256`). `scripts/fetch-rust.sh --pin <version>` prints
  the two lines only under a good signature by `RUST_SIGNING_KEY`, the Rust release key. The tarball's
  `install.sh` is never run; the components are unpacked as files.
- `cc`, `ld`, `as`, `ar`, the C library's headers and start files: rustc links through `cc`, and build scripts
  compile C. These are the build host's own packages (the ones that own gcc, cc1, binutils and the libc
  headers; the build prints their names), copied like bash and socat. They are not pinned: the image's C
  toolchain is as trustworthy as the host that built it. No C++ compiler.
- `/.cargo/config.toml`: cargo's crates.io source replaced by `sparse+http://127.0.0.1:8081/index/`. Lock
  files still name crates.io, and cargo checks each crate against the sha256 in its index entry.

What changes in the guest's policy, compared with 9.5:

- **`/home/agent` and `/tmp` are mounted exec.** cargo runs what it builds: build scripts, proc macros, tests,
  `cargo run`. So the default image's wall "the agent can't run a binary it wrote" does not exist here, and
  `make rust-test` asserts that it doesn't. Everything else around the agent is as in 9.5: its uid, Landlock,
  the seccomp allowlist (unchanged: the toolchain needs nothing the list lacks; its `clone3` calls get the
  same ENOSYS as everyone's and fall back to `clone`, and show up as `syscall=435` lines in the denials), the
  read-only root, the VM.
- **Tool shells keep W^X.** `/bin/bash` is still the launcher, so MDWE holds for cargo, rustc, the linker and
  whatever they build and run from a tool shell; none of them needs a JIT. A proc macro is a shared object
  rustc maps from the agent's home, which MDWE allows (a file mapping that is executable from the start) and a
  `noexec` mount would not. `AGENT_EXEC=1` still drops the launcher, as in 9.5.
- **A second way out of the guest: vsock port 8081.** A second socat bridge (uid 65533, its own jail: bind
  8081, vsock, MDWE) carries `127.0.0.1:8081` to `scripts/crates-proxy.py` on the host, and the agent's
  Landlock rules allow TCP connects to 8080 and 8081 and no other port.
- The VM has 4 GiB and 4 vCPUs (`RUST_MEM_MB`, `RUST_VCPUS`), the agent's cgroup the guest's memory less
  512 MiB, the home 4 GiB (`SCRATCH_MB`), kept with `KEEP_SCRATCH=1` in `out/scratch-rust.ext4`.

**The crates proxy** (`scripts/crates-proxy.py`, tested by `tests/crates-proxy-test.py`) serves three request
shapes, GET only, and refuses everything else:

| guest request | answered by |
|---|---|
| `/index/config.json` | the proxy itself |
| `/index/<prefix>/<name>` | `https://index.crates.io/<prefix>/<name>` |
| `/crates/<name>/<version>/download` | `https://static.crates.io/crates/<name>/<version>/download` |

The name must be a crate name as crates.io allows them and the index prefix the one cargo derives from it; no
query string, no request body. Only cargo's two cache validators go upstream of the guest's headers; only the
status (200, 304, 404; anything else becomes 502, redirects included), ETag, Last-Modified and the body come
back, under a size cap. It holds no credential. Jailed, it runs as user `supermax-crates` (not `supermax-proxy`: the
process that parses crates.io's replies is not the one that holds the API token), with Landlock required, the
shared seccomp filter, its own cgroup, and an nftables table (`inet supermax_crates`) that lets that uid reach the
two hosts' addresses on 443 and nothing else. Unjailed (`JAIL=0`) it runs as you, with no egress rule.
Budget per session: `CRATES_MAX_REQUESTS` (5000), `CRATES_MAX_MB` (2048), `CRATES_RPM` (1200); log in
`out/runs/<id>/crates-proxy.log`.

**What this profile gives up. Read before using it on anything you would not paste into a public issue.**

- *Inbound.* Anyone can publish a crate, and cargo runs a dependency's build script and proc macros at build
  time. So the agent can pull arbitrary third-party code and run it. It runs inside the agent's jail, with
  what the agent already has: the home, the two ports. A prompt injection that says "add this dependency" is
  now a way to run the injector's code in the guest, and text in a crate is one more thing the agent reads.
- *Outbound.* Every request names a crate and a version: a channel the agent chooses. crates.io's operators
  see all of it in their logs. Anyone else sees only what crates.io publishes, and that includes per-version
  download counts, so someone who has published crates of their own can read which of their versions were
  fetched: a slow channel, a few bits a request, bounded by `CRATES_MAX_REQUESTS` and not closed by it.
  The default profile has no such channel; its only way out is the API.
- *Native code at will.* With exec mounts the agent runs any binary it writes, so the guest kernel's syscall
  surface (through the seccomp allowlist) is open to native code of the agent's choosing, not only to what a
  JIT can be made to emit. The VM is the wall, as before.

Not included: a C++ compiler, other targets' standard libraries, `rustup`, git. Git dependencies and
alternative registries can't be fetched (the proxy reaches crates.io's two hosts and nothing else), and
`cargo publish`, `cargo search` and `cargo login` don't work, since it has no route to the crates.io API.

To bump Rust: `scripts/fetch-rust.sh --pin <version>`, paste the two lines into `VERSION` in a commit of
their own, `make rust-rootfs`, `RUST_NET_TEST=1 make rust-test`, and read the denials it prints: a new
`type=1326` line that is not `syscall=435` means the new toolchain wants a syscall the allowlist lacks.

### 9.6 Qwen in the VM: a local model, no network

A second agent VM, for running an open-weight model with nothing leaving the machine. Both halves are inside one
guest:

- **The model server**: llama.cpp's `llama-server` with the pinned Qwen model (`VERSION`: Qwen3 4B, 4-bit, about
  2.5 GB), listening on the guest's `127.0.0.1:8080`. It runs as `nobody` under `jail-exec`: it may bind TCP 8080
  and nothing else, write nowhere, and (`--mdwe`) not make memory executable.
- **The agent**: Qwen Code on Node.js, as the agent uid under `jail-exec`, exactly as Claude Code is in 9.5: `/home/agent`
  and `/tmp` writable and `noexec`, TCP connect to port 8080 only, the same seccomp allowlist, `/bin/bash` the
  W^X tool shell.

```sh
make qwen-rootfs                 # fetch + verify the four inputs (several GB), build llama-server, build the images
JAIL=0 make qwen                 # interactive: a shell in the VM; run `qwen`
JAIL=0 TASK='...' make qwen      # headless; output here and in out/runs/<id>/agent.log
```

**What is different from 9.5.** There is no vsock, no network device, no host proxy and no credential: the VM's
only connections to the host are the serial console (through `console-filter.py`, or stripped of control characters
in headless mode) and four drives (root and model read-only, the home, the task). So the things 9.5's proxy is
there for (keeping the token out of the guest, refusing requests that make a server fetch something, budgets) have
nothing to act on here. What an agent taken over by a prompt injection can do is bounded by the guest: use its CPUs
until `TIMEOUT`, fill its own home drive, and print to the console.

**`JAIL=0` is required.** `supermax-agent-jail` starts a proxy with every VM and this VM has none, so the wrapper does
not run it yet. Firecracker therefore runs as you, under the tightened seccomp filter but without the jailer's
chroot, its own uid, network namespace or cgroup. A guest that broke out of KVM and past that filter would be you
on the host. `run-qwen.sh` refuses to start without `JAIL=0`, so this is a choice and not a default.

**The inputs** (`scripts/fetch-qwen.sh`; `--pin` prints the hash lines for the versions named in `VERSION`):

| Input | Checked against at pin time | Pin |
|---|---|---|
| Node.js, `linux-x64` tarball | `SHASUMS256.txt.asc` under a good signature by `NODE_SIGNING_KEY` (a keyring of its own in `work/qwen/gnupg`) | `NODE_SHA256` |
| Qwen Code, npm tarball | the registry's `integrity` value (same origin) | `QWEN_CODE_SHA512` |
| llama.cpp, built from source | the tag's commit as GitHub lists it; git checks every object against the commit id | `LLAMA_CPP_COMMIT` |
| the model, one GGUF file | the sha256 Hugging Face lists for that file at `QWEN_MODEL_REV` (same origin) | `QWEN_MODEL_SHA256` |

Only Node's list is signed. For the other three the pin is the anchor, as for Firecracker: what was fetched on
the day of the pin is what every later build must reproduce. Qwen Code's tarball is one bundle with no
dependencies, so `npm` never runs and nothing is installed from the network; only the `node` binary is taken from
Node's tarball. llama.cpp is built for a fixed instruction set (AVX2, FMA, F16C, BMI2), without libcurl and without
OpenSSL.

**The model.** Qwen3 4B makes tool calls through llama.cpp's chat template (`--jinja`). Qwen2.5-Coder-7B-Instruct
was tried first and did not: it wrote the call out as text, so the agent never ran anything. A larger Qwen3 is a
change of the four `QWEN_MODEL_*` lines and of `QWEN_MEM_MB`; it will be slower in proportion.

**Speed.** The model answers from the VM's CPUs (Firecracker has no GPU to pass through). It is slow, and the reason is
the length of Qwen Code's prompt, not the VM. Measured on the development host (i9-8950HK, 6 vCPUs, 5 model threads,
the CPU at its thermal limit throughout):

- A short prompt in the guest: 48 tokens/s reading, 11.8 tokens/s writing, the same as on the host and the same
  with or without `jail-exec` around the server.
- Inside a Qwen Code session, where every request carries its instructions and tool descriptions (well over ten
  thousand tokens): 14 to 16 tokens/s reading and 1.7 to 2.0 tokens/s writing. The host alone shows the same fall
  with length (43 tokens/s over the first 2,000 tokens of a prompt, about 12 by the fourteen-thousandth).
- So a task of a few steps ("write a script, run it, edit it, run it again, grep for a word") took 17 minutes, and a
  one-step task 16 to 19. The first request of a session times out in the client after about five minutes while the
  server is still reading the prompt; Qwen Code retries, the server has kept what it read, and the session goes on.
  It prints one `Retrying provider attempt ... ETIMEDOUT` line when that happens.

After a headless run `run-qwen.sh` prints the server's own timing lines, per request.

**Sizing knobs** (`scripts/run-qwen.sh`): `QWEN_VCPUS` (default: half the host's CPUs, at most 8), `QWEN_MEM_MB`
(8192), `QWEN_CTX` (32768 tokens), `TIMEOUT` (3600 s, headless), `QWEN_APPROVAL` (`yolo`: every tool call runs,
which is what the VM is for). The model server gets one thread fewer than the vCPUs: its threads work in step, and
with a thread on every vCPU the agent's own process stalled them (0.7 tokens/s instead of 11 in a test).

**Syscalls.** `jail-exec`'s allowlist was traced for Claude Code, not for Node or llama.cpp. One traced session
(2026-12-12: the multi-step task above, Qwen Code 0.29.10 on Node v26.15.0, llama.cpp v1.1.1) needed no change to it:
the agent made 97 distinct syscalls and the server 58, all allowed or handled by the `clone`/`clone3`/`socket`
rules, except `io_uring_setup` (Node probes for io_uring nine times; refused, and this kernel has no io_uring in
any case) and `clone3` (refused by design, once per program). Expect those two under "refused by jail-exec" after
every run. One task is not every code path: a refusal of another syscall number means the trace needs redoing.
To redo the trace: `STRACE=1 make qwen-rootfs && JAIL=0 QWEN_STRACE=1 TASK='...' make qwen`, then
`make qwen-rootfs` again without strace.

Not yet:
- No jailed mode (above).
- No self-test target: `make agent-test` checks the walls of the 9.5 image, and the Qwen image uses the same
  `jail-exec`, tool shell and mount options, but nothing checks them from inside this image.
- Qwen Code's own settings are not locked down the way 9.5 locks Claude Code's managed settings: the system
  settings file turns off telemetry, usage statistics and update checks, which could only fail anyway, and the
  agent can write its own `~/.qwen/settings.json`. Nothing kernel-enforced depends on it.
- Qwen Code reports that ripgrep is missing and falls back to its built-in search.

## Troubleshooting

- `make config` fails before verification with a `flex: not found` or `bison` error: step 1.
- `fatal error: gelf.h` or `openssl/bio.h` during build: `libelf-dev` / `libssl-dev`, step 1.
- `pahole` missing: `apt install dwarves` (only needed if `CONFIG_DEBUG_INFO_BTF=y` sneaks in; it shouldn't).
- Firecracker: `Permission denied` on `/dev/kvm`: your user isn't in the `kvm` group (it is, as of 10/23).
- Guest hangs with no output: `console=ttyS0` needs `CONFIG_SERIAL_8250_CONSOLE=y` (pinned) and the
  Firecracker config's `boot_args`; check `vm/vm.json` was regenerated from `vm.json.in`.
- `IBT`/`shadow stack` warnings in dmesg: the host CPU (i9-8950HK) lacks CET. The options are harmless
  there and start working on hardware that has it.
- `does not carry the current patch set`: `patches/` changed since the tree was extracted; `make fetch`
  re-extracts and re-applies.
- Firecracker exits at once with no message (exit code 159, SIGSYS) after a Firecracker or kernel bump: the
  tightened seccomp filter (`scripts/seccomp-filter.sh`) denied a syscall the new version needs. The host's
  audit log (`journalctl -k | grep SECCOMP` or `dmesg`) names the syscall; compare with the new release's
  `seccomp-filter-<v>.json` and rebuild with `scripts/seccomp-filter.sh` (the jail: rerun `jail-setup.sh`).
- `x86/mm: Checked W+X mappings: FAILED, 6 W+X pages found` with `ITS: Mitigation: Aligned branch/return
  thunks` in the guest's dmesg: the ITS thunk pages were left writable+executable, a 6.18 bug with
  `MODULES=n`, fixed upstream in the pinned kernel (6.18.65 carried it as `patches/0001-*`; 6.18.67 has it).
  Seen under a RHEL 10 host kernel, which reports the i9-8950HK as
  ITS-affected; the Debian 13 host kernel reports it as not affected, so there the guest never takes that
  path. A one-shot `CPA detected W^X violation` warning during alternatives patching remains with the fix
  (mainline has it too) and is harmless: the final W+X check passes.

## Accepted checker failures

`make check` enforces this list, which lives in `configs/checker-accepted.txt` (option, scope, reason). The scope
is `all`, a compiler (`clang`, `gcc`) or a profile (`vsock`, for `VSOCK_ONLY=1` builds only).
The checker itself is pinned (`KHC_COMMIT` in `VERSION`). To bump it, review its diff first, set the new commit,
and rerun `make check`.

Recorded 2026-10-31 against 6.18.58. First run (gcc): 50 FAILs. Now clang 22 (default): 15. gcc 14.2 (`LLVM=0`): 20.
clang is the default because it is the safer build: it adds CFI, RANDSTRUCT and KSTACK_ERASE, and it passed
the same boot test (self-test all absent, kCFI active, KASLR offsets differ per boot, clean dmesg).
The build prints 10 modpost `section mismatch` warnings from `__apply_fineibt`, `cfi_enable_callers` and `cfi_rewrite_*` -> `.init.text`; that code only
runs during boot-time alternatives patching (it would also run on module load, but MODULES=n), and boot is clean. Re-check them on each kernel or clang bump.

Not applicable to a no-PCI virtio-mmio guest:
- `X86_MCE`, `X86_MCE_INTEL`, `X86_MCE_AMD`: Firecracker doesn't forward machine checks; the host handles hardware errors.
- `INTEL_IOMMU`, `AMD_IOMMU`, `INTEL_IOMMU_DEFAULT_ON`, `INTEL_IOMMU_SVM`: no IOMMU is exposed to the guest.
- `HW_RANDOM_TPM`: no TPM. Boot entropy comes from `random.trust_cpu=on` (RDRAND); no virtio-rng device is configured.
- `WERROR`: build-time only. It buys nothing at runtime and could break a build on a newer compiler.

Chosen LSM stack (landlock, lockdown, yama):
- `SECURITY_SELINUX`, `LSM` without selinux: SELinux was cut on purpose (NOTES §3).
- `LSM_MMAP_MIN_ADDR`: only exists with SELinux. `DEFAULT_MMAP_MIN_ADDR=65536` sets the same floor.

Checker naming lag (clang build):
- `CFI_CLANG`, `CFI_PERMISSIVE`: 6.18 renamed the option to `CONFIG_CFI`; `CFI_CLANG` is a hidden
  transitional symbol. `CONFIG_CFI=y` and `CFI_PERMISSIVE` off are verified by `make config`.

vsock-only profile (`VSOCK_ONLY=1`):
- `SYN_COOKIES`: the profile has no TCP/IP, so the option doesn't exist and there is no TCP listener to
  SYN-flood. The default profile keeps it on.

Compiler-specific:
- `GCC_PLUGIN_LATENT_ENTROPY`: gcc plugins only; no clang equivalent. Boot entropy comes from
  `random.trust_cpu=on` (RDRAND). The virtio-rng driver is built in but `vm/vm.json.in` configures no
  entropy device (Firecracker's `"entropy": {}` would add one, at the cost of one more emulated device).
- gcc build only: `RANDSTRUCT_FULL`, `KSTACK_ERASE` (+`_METRICS`, `_RUNTIME_DISABLE`), `CFI_*`. These need
  clang (or gcc plugin headers, `gcc-14-plugin-dev`, for the first two). All are on in the default clang build.
