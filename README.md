# SUPERMAX AI JAIL

A minimal, hardened Linux guest kernel for running untrusted AI agents in Firecracker microVMs, one VM per agent, and a jailed setup that runs Claude Code in one: the credential stays in a host-side proxy, never in the VM.

Three VMs are built from it, each chosen per run:

- **The agent VM** (`make agent`, HOWTO §9.5): Claude Code, no network, vsock to the API proxy. This is the default and the hardened one.
- **The Rust agent VM** (`make rust`, HOWTO §9.7): the agent VM plus a pinned Rust toolchain, exec on its writable mounts, and a second proxy that serves crates.io. Deliberately weaker; see the threat model.
- **The Qwen VM** (`JAIL=0 make qwen`, HOWTO §9.6): Qwen Code and a local Qwen model inside one guest. No network, no vsock, no proxy, no credential, but Firecracker runs without the jailer.

The point: an agent that processes attacker-controlled content should not share a kernel with the host. Landlock + seccomp + an egress proxy bound what a compromised *process* can do; they are all enforced by the kernel and do not survive a kernel privilege-escalation bug. A separate, tiny guest kernel turns a kernel escape into a VM escape, a much rarer bug class, and a guest kernel with 40 drivers instead of 4,000 carries fewer of the bugs in the first place.

## Read next

- `HOWTO.md`: step by step from here to a booted guest, expected outputs, troubleshooting, cadence, what comes after.
- `NOTES.md`: why a separate kernel, what every cut and hardening option buys, honest limits, open questions.
- `docs/GIT-WORKFLOW.md`: the git and review rules for changing anything here.
- `SECURITY.md`: how to report a vulnerability.
- `~/repos/supermax-devtools` (local working copy, not published): the same jail with a developer agent image (Python, Node.js, gcc/make, nasm on a Debian base). Its README lists how it differs from this repo.

## Layout

```
VERSION                  the AI JAIL's version (SUPERMAX_VERSION) and every pin: kernel, Firecracker, Claude Code,
                         the checker, the Rust toolchain, and the Qwen VM's Node.js, Qwen Code, llama.cpp and
                         model; `make version` prints them all
SECURITY.md              how to report a vulnerability, what is in scope, what goes upstream instead
LICENSE                  Apache-2.0 (this project's own source)
THIRD-PARTY.md           licenses of the components the build fetches and the image bundles
HOWTO.md                 the procedure; NOTES.md the reasoning
patches/                 kernel patches applied on top of the pinned tarball (currently none);
                         README.md there lists each with its upstream status
configs/
  base-firecracker-x86_64-6.18.config   Firecracker's reference microvm config (upstream, unmodified)
  supermax.fragment          the cuts and the gcc-safe hardening, applied on top of base
  llvm.fragment          CFI + RANDSTRUCT + KSTACK_ERASE, applied to the default clang build
  vsock-only.fragment    no TCP/IP, no NIC driver, no AF_PACKET; applied only with VSOCK_ONLY=1
  checker-accepted.txt   kernel-hardening-checker FAILs reviewed and accepted, each with its reason
scripts/
  _env.sh                shared settings for every script (paths, toolchain, VERSION)
  all.sh                 make all: every non-interactive step in order, with a timing summary
  version.sh             make version: SUPERMAX_VERSION, the commit, and every pin, for a report
  distro-check.sh        which distro family the host is (debian/rhel); every target stops on anything else
  deps-check.sh          what's missing on this host
  fetch-kernel.sh        download + verify the pinned longterm tarball into work/, apply patches/
  fetch-firecracker.sh   --check: behind the current release?  --pin: download, verify (checksum, second host,
                         asset history, contents) and print the VERSION lines; Firecracker ships unsigned
  configure.sh           base + fragment(s) -> out/.config, then PROVE every fragment line stuck
  build.sh               make bzImage -> out/bzImage (bzImage, so KASLR applies)
  check.sh               run kernel-hardening-checker (KSPP) against out/.config
  mkrootfs.sh            tiny busybox ext4 root image, no root privileges needed
  run.sh                 boot it in Firecracker (serial console on this terminal)
  test.sh                boot headless with tests/probe.c as init; fail unless every wall holds
  syscalls.sh, .py       which syscalls the built vmlinux has (static, no boot)
  net-tap.sh             optional host tap for guest networking (needs sudo)
  mkrootfs-agent.sh      the agent image: pinned Claude Code, bash, socat, jail-exec, and the guest init;
                         AGENT_PROFILE=rust adds the Rust and C toolchains (out/rootfs-rust.ext4)
  run-agent.sh           boot the agent VM (interactive, headless or self-test), one out/runs/<id>/ per run;
                         AGENT_PROFILE=rust boots the Rust image and starts the crates proxy
  fetch-qwen.sh          the Qwen VM's four pinned inputs (Node.js, Qwen Code, llama.cpp, the model): fetch, verify, build llama-server
  mkrootfs-qwen.sh       the Qwen VM images: Qwen Code and llama-server with the model, both in the guest, and the guest init
  fetch-rust.sh          the Rust agent VM's pinned toolchain: fetch, verify (--pin: under the release key's signature), unpack
  run-qwen.sh            boot the Qwen VM (interactive or headless): no network, no vsock, no proxy, no tokens
  console-filter.py      interactive console: passes the sequences the TUI needs, drops clipboard/OSC/DCS and the rest
  api-proxy.py           host-side API proxy: holds the credential, allowlists paths/headers/bodies, denylists dangerous betas, budgets
  crates-proxy.py        host-side crates.io proxy for AGENT_PROFILE=rust: GET on the index and crate downloads, nothing else
  supermax-agent-jail    root wrapper: Firecracker under the jailer (uid per run), the API proxy as supermax-proxy,
                         the crates proxy (rust profile) as supermax-crates
  jail-setup.sh          one-time sudo install of the wrapper, users, sudoers rule, config and seccomp filter
  signed-sums.py         reads a hash out of a PGP-signed checksum list: signed text only, bad signature fatal
  seccomp-filter.sh      Firecracker's seccomp filter: the release's own minus io_uring, default kill_process
  sbom.sh                SPDX + CycloneDX SBOM of the agent image with syft (make sbom)
tests/probe.c            in-guest probe: tries every cut as root, as a user, and under jail-exec
tests/console-filter-test.py  console-filter.py cases, split-read and fuzz checks
tests/api-proxy-test.py  api-proxy.py header, beta and body policy cases
tests/crates-proxy-test.py  crates-proxy.py path, method and header policy, caps and budget (fake upstream)
tests/seccomp-test.py    the seccomp filter in api-proxy.py, crates-proxy.py and console-filter.py
tests/jail-policy-test.py  static: the host-side hardening in the shell scripts stays in place
tests/invisible-chars-test.py  no literal bidi or zero-width characters anywhere in the source
tests/signed-sums-test.py  scripts/signed-sums.py: the kernel.org hash comes from the signed text, a bad signature is fatal
tests/tool-shell-test.py   the seccomp filter in guest/tool-shell.c, alone (built without MDWE; probe in tests/tool-shell-probe.c)
guest/jail-exec.c        in-guest launcher: drop to the agent uid, no_new_privs, Landlock, seccomp allowlist, exec
guest/jit-probe.c        posture probe: can this process get writable+executable memory (anonymous, or a private file mapping)
guest/tool-shell.c       /bin/bash in the agent image: PR_SET_MDWE (kernel W^X) + a seccomp backstop, then the real bash
guest/agent-selftest.sh  the agent VM's hardening, checked from inside it (make agent-test)
vm/vm.json.in            Firecracker config template
docs/                    architecture diagrams (target design; as built: HOWTO §9.5), GIT-WORKFLOW.md,
                         and a review of Firecracker v1.17.0
.github/workflows/       CI, two jobs: kernel (fetch, config, build, check, syscalls) and checks (the tests,
                         shellcheck, pyflakes, cppcheck, the guest C); no boot test, nothing published
bin/                     Firecracker release binaries (gitignored, fetched by deps-check)
work/                    kernel source + build tree, the Rust toolchain, the Qwen VM's inputs (gitignored)
out/                     bzImage, vmlinux + System.map, .config, images; runs/<id>/ per agent run (gitignored)
```

## Workflow

```sh
make all       # every step below that needs no input and spends no tokens, stopping at the first failure
               # (scripts/all.sh --vsock adds the vsock-only profile; --no-agent skips the agent steps)
make version   # the AI JAIL's version, the commit, and every pin in VERSION (paste into a report)
make distro    # detected distro family (debian or rhel); SUPERMAX_DISTRO=debian|rhel overrides detection
make deps      # lists missing packages; prints the apt (Debian family) or dnf (RHEL family) line
make fetch     # kernel tarball, sha256 verified against kernel.org, then patches/ applied
make config    # merge base + supermax.fragment, fail if any option was dropped by a dependency
make build     # clang build (the default); LLVM=0 make build for gcc, without CFI/RANDSTRUCT/KSTACK_ERASE
make check     # KSPP hardening checker, shows only failures
make rootfs    # 64 MB busybox ext4 image with a serial-console shell
make syscalls  # lists present and compiled-out syscalls from out/vmlinux
make test      # boots the probe guest headless; fails if any cut or hardening check doesn't hold
make run       # boots in Firecracker; ctrl-a x does nothing here, use `reboot -f` (exits Firecracker; `poweroff -f` only halts)
make agent-rootfs  # read-only image with Claude Code, bash, socat, jail-exec (root-owned, via fakeroot)
make agent     # Claude Code in the VM; credential stays in a host proxy (HOWTO §9.5); needs the jail (§9.2) or JAIL=0
make agent-test   # the agent VM's hardening, checked from inside it (no Claude Code, no tokens)
make rust-fetch   # the pinned Rust toolchain into work/rust/ (about 200 MB), verified
make rust-rootfs  # the Rust agent image: the agent image plus that toolchain and the host's C toolchain
make rust      # Claude Code in the Rust agent VM, crates.io through a second proxy (HOWTO §9.7); needs the jail or JAIL=0
make rust-test    # its self-test (no tokens); RUST_NET_TEST=1 also fetches a crate through the proxy
make qwen-fetch   # the Qwen VM's four pinned inputs into work/qwen/ (several GB), verified; builds llama-server
make qwen-rootfs  # the Qwen VM images
JAIL=0 make qwen  # Qwen Code and a local Qwen model in the VM: no network, no tokens (HOWTO §9.6)
make sbom      # SPDX + CycloneDX SBOM of the agent image (needs syft; run after agent-rootfs)
```

`make config` is the step that matters. `merge_config.sh` silently lets Kconfig dependencies override a fragment line; `configure.sh` re-reads the fragment afterwards and refuses to continue if any `=y` didn't take or any `is not set` came back as built-in. A cut that didn't happen is a false sense of security.

## What gets cut (see `configs/supermax.fragment` for the full list)

Modules (none; everything built in, no LKM rootkits), io_uring, user namespaces, BPF syscall, netfilter, kexec, /dev/mem, debugfs, 32-bit syscall table, legacy vsyscall, legacy (BSD) ptys, cross-process memory access, fanotify, file handles, FUSE/NFS/CIFS/9p, USB, sound, graphics, wireless, kprobes/ftrace, staging drivers. `perf_event_open` can't be cut on x86 (it's forced on), and Unix98 ptys stay; `jail-exec` refuses `perf_event_open` for the agent. With `VSOCK_ONLY=1`, also TCP/IP, the virtio NIC driver and packet sockets: the guest's only channel out is vsock. Kept: virtio block/net/console/vsock (net only in the default profile; the virtio-rng driver is built in but no entropy device is configured), ext4, serial console, seccomp, Landlock, Yama, lockdown.

## Threat model, stated plainly

Assume the agent is compromised (prompt injection is enough) and acting against you.

No claim is made that the jails are complete or correct. This is defense in depth built and reasoned about by hand; it has bugs and gaps, some known and listed below, others surely not yet found. The known-gap entries and the `make agent-test` assertions exist to keep the real posture visible, not to certify it. Read the code, run the checks, and decide for your own threat model; do not treat any layer here as a guarantee.

- Defends:
  - Reaching kernel code that isn't there, and exploit mitigations against the code that is. Inside the VM the agent is also unprivileged, under Landlock and a seccomp allowlist, on a read-only root with `noexec` writable mounts: a guest kernel bug comes before any VMM escape.
  - Credential theft: the token lives only in the host proxy; the guest holds a placeholder.
  - Exfiltration: the guest has no network, only vsock to the proxy. The proxy forwards two API paths and refuses request bodies that would make Anthropic's servers fetch anything (server tools, MCP servers, URL or file content sources), with duplicate keys refused and the checked body re-encoded before forwarding.
  - Runaway cost: per-session request, token and rate budgets.
  - The host side: Firecracker under the jailer (chroot, empty network namespace, cgroup, a uid per run); the proxy as its own user, allowed by nftables to reach only the API's addresses on 443.
- Does not defend:
  - Bugs in the virtio devices or KVM itself, or the host kernel's own LPE surface. Patch the host on its distro cadence.
  - The API itself as a channel: what the agent reads can still go to Anthropic as prompt content. The proxy stops it reaching anyone else through the API. It does notice one telling case: a request body carrying the guest's placeholder credential (as text or base64) is logged as a CANARY line and reported after the run. It is still forwarded; this is a tripwire for a careless injection, and any other encoding gets past it.
  - Misuse of the credential through allowed calls: budgets bound it, they don't prevent it.
  - Native code the agent generates at runtime: `noexec` and `vm.memfd_noexec=2` stop it running a binary it wrote to a file or a memfd, but not code it JITs into anonymous memory (`mmap`/`mprotect` with `PROT_EXEC` are allowed — Claude Code is itself a JIT — and nothing enforces userspace W^X). This grants nothing new at the host boundary (the agent already runs as its own uid under the same seccomp set), but it does hand native code a freer run at the guest kernel's syscall surface. `make agent-test` asserts this as a known gap; see HOWTO §9.5.
  - Interactive mode's serial console in full: `scripts/console-filter.py` drops the escape sequences that reach past the screen (OSC 52 clipboard, hyperlinks, title reports, DCS/APC strings, window moves, hilite mouse tracking, oversized repeat counts), but cursor, colour and mode sequences pass, so the guest can still draw anything on your screen, a fake host prompt included (headless output has all control characters stripped).
- The Rust agent VM (`make rust`, HOWTO 9.7) is a separate, weaker profile, chosen per run: its writable mounts are exec, and it has a second channel out, to crates.io through `scripts/crates-proxy.py`. That channel lets the agent pull and run any published crate, and its request paths leak slowly to whoever can read crates.io's download counts. Nothing above about `noexec` or "only vsock to the proxy" describes that profile; HOWTO 9.7 says what it gives up.
- The Qwen VM's host side (`JAIL=0 make qwen`, HOWTO §9.6): `supermax-agent-jail` does not start this VM, so Firecracker runs as you, under the tightened seccomp filter but with no jailer, chroot, uid of its own or cgroup. The guest itself has less to reach (no vsock, no network device), and `run-qwen.sh` refuses to start without `JAIL=0` so that this is a choice.
- Not a general-purpose kernel. Every option kept "in case" is a bug you chose to carry.

## Cadence (the real cost)

The pinned kernel is a **longterm** series. You now own its patch cadence for this guest:

1. Weekly: `scripts/fetch-kernel.sh --check` compares `VERSION` to kernel.org's current longterm for the series;
   `scripts/fetch-firecracker.sh --check` does the same against Firecracker's current release.
2. On a new point release: bump `VERSION`, `make fetch config build check`, boot test, commit the `.config` diff.
   Firecracker: `scripts/fetch-firecracker.sh --pin <version> --via <other host>` verifies the release every way it
   can be verified (it ships unsigned) and prints the `VERSION` lines; then `make deps`, `sudo scripts/jail-setup.sh`.
3. Firecracker releases: bump `VERSION`, `make deps` re-fetches and verifies the sha256, then `sudo scripts/jail-setup.sh` installs the new binaries.
4. Claude Code: pinned in `VERSION`. A bump means a new syscall trace and a check of the proxy's field allowlist (HOWTO §9.5).
5. Rust toolchain: `scripts/fetch-rust.sh --pin <version>` prints the `VERSION` lines only under a good signature by the pinned release key; then `make rust-rootfs rust-test`.
6. Qwen VM inputs (Node.js, Qwen Code, llama.cpp, the model): `scripts/fetch-qwen.sh --pin` prints the hash lines and says what each was checked against. Bump one input per commit, then redo the syscall trace (HOWTO §9.6).

## References

- Firecracker guest configs: https://github.com/firecracker-microvm/firecracker/tree/main/resources/guest_configs
- Firecracker getting started: https://github.com/firecracker-microvm/firecracker/blob/main/docs/getting-started.md
- KSPP recommended settings: https://kspp.github.io/Recommended_Settings
- kernel-hardening-checker: https://github.com/a13xp0p0v/kernel-hardening-checker
- Console filter threat model: STÖK, "Weaponizing Plain Text: ANSI Escape Sequences as a Forensic Nightmare" (DEF CON 31 / Black Hat USA 2023); the appendix's payloads are the corpus in `tests/console-filter-test.py`: https://i.blackhat.com/BH-US-23/Presentations/US-23-stok-weponizing-plain-text-ansi-escape-sequences-as-a-forensic-nightmare-appendix.pdf
- xterm control sequences (what the filter allows and denies, by name): https://invisible-island.net/xterm/ctlseqs/ctlseqs.html
