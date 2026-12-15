#!/usr/bin/env python3
"""Static checks that the host-side hardening in the shell scripts stays in place: python3 -I tests/jail-policy-test.py

These are text checks, not behaviour (the behaviour needs root, KVM or a booted guest: make agent-test). They exist
so a refactor can't silently drop a line that a security review asked for."""
import os
import re
import sys

sys.dont_write_bytecode = True
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
fails = 0


def src(p):
    return open(os.path.join(root, p)).read()


def check(name, ok):
    global fails
    if not ok:
        fails += 1
        print(f"FAIL {name}")


jail, run, setup, sbom = (src(f"scripts/{n}") for n in ("supermax-agent-jail", "run-agent.sh", "jail-setup.sh", "sbom.sh"))

# The kernel pin: a good signature counts only from the pinned key, and --pin prints no hash without one.
fk = src("scripts/fetch-kernel.sh")
check("fetch-kernel: signed-sums.py is given the pinned key", '"linux-$KERNEL_VERSION.tar.xz" "$KERNEL_SIGNING_KEY")' in fk)
check("fetch-kernel: --pin stops without a verified signature",
      re.search(r'\[\[ "\$sig" == "good signature, key \$KERNEL_SIGNING_KEY" \]\] \|\|\s+die .*?echo "KERNEL_SHA256=\$sum"', fk, re.S) is not None
      and "WARN: the signature was not checked" not in fk)
check("VERSION: KERNEL_SIGNING_KEY is a full fingerprint", re.search(r"^KERNEL_SIGNING_KEY=[0-9A-F]{40}$", src("VERSION"), re.M) is not None)
# Firecracker's filter: the io_uring and Nitro enclave rules are removed, and an NE_* rule that survives stops the build.
sf = src("scripts/seccomp-filter.sh")
check("seccomp-filter: io_uring and Nitro enclave rules removed, kill_process",
      'startswith("io_uring_")' in sf and '"enclave" not in r.get("comment", "").lower()' in sf and 'f["default_action"] = "kill_process"' in sf)
check("seccomp-filter: a surviving NE_* rule is fatal", re.search(r'if left:\s+sys\.exit\(', sf) is not None)
# The Qwen VM: nothing leaves the guest, both programs run jailed, and every input is checked against its pin.
qroot, qrun, qfetch = (src(f"scripts/{n}") for n in ("mkrootfs-qwen.sh", "run-qwen.sh", "fetch-qwen.sh"))
check("qwen: the VM has no vsock device", 'del c["vsock"]' in qrun and "network-interfaces" not in qrun)
check("qwen: unjailed Firecracker has to be asked for", re.search(r'\[\[ "\$\{JAIL:-1\}" == 0 \]\] \|\| die', qrun) is not None)
check("qwen: Firecracker runs under the tightened seccomp filter", '--seccomp-filter "$OUT/seccomp-filter.bpf"' in qrun)
check("qwen: root and model drives are read-only",
      'c["drives"][0]["is_read_only"] = True' in qrun and re.search(r'"drive_id": "model".*?"is_read_only": True', qrun, re.S) is not None)
check("qwen: guest output shown on the terminal is sanitized or filtered",
      all("| sanitize" in l for l in qrun.splitlines() if re.search(r'echo "\$(timing|denials)"', l)) and "console-filter.py" in qrun
      and "sed '1d; s/^| //' | sanitize" in qrun)
check("qwen: the model server is jailed: bind 8080 only, no writes, MDWE, as nobody",
      re.search(r'/bin/jail-exec --bind 8080 --mdwe --nproc \d+ 65534 /usr/local/bin/llama-server', qroot) is not None
      and "--host 127.0.0.1" in qroot and "--no-webui" in qroot)
check("qwen: the agent is jailed: home and /tmp writable, connect 8080 only",
      'JAIL="/bin/agent-cgroup /bin/jail-exec --rw /home/agent --rw /tmp --connect 8080 $AGENT_UID"' in qroot)
check("qwen: the agent's environment is built from nothing", "set -- env -i PATH=" in qroot)
check("qwen: model drive mounted read-only and noexec", "mount -t ext4 -o ro,nosuid,nodev,noexec /dev/vdd /model" in qroot)
check("qwen: the image build verifies the pins first, and never runs npm", '"$ROOT/scripts/fetch-qwen.sh"' in qroot
      and not re.search(r"^\s*(npm|npx)\s", qroot + qfetch, re.M))
check("qwen: every input is accepted only against its pin",
      'sha256 "$NODE_SHA256"' in qfetch and 'sha512 "$QWEN_CODE_SHA512"' in qfetch and 'sha256 "$QWEN_MODEL_SHA256"' in qfetch
      and '[[ "$(git -C "$llama" rev-parse HEAD)" == "$LLAMA_CPP_COMMIT" ]] || die' in qfetch)
check("qwen: Node's checksum list must carry a good signature by the pinned key",
      '"$node_name" "$NODE_SIGNING_KEY")' in qfetch and 'good signature, key $NODE_SIGNING_KEY' in qfetch)
check("VERSION: the Qwen VM pins are complete",
      all(re.search(p, src("VERSION"), re.M) for p in (r"^NODE_SHA256=[0-9a-f]{64}$", r"^NODE_SIGNING_KEY=[0-9A-F]{40}$",
          r"^QWEN_CODE_SHA512=[A-Za-z0-9+/]{86}==$", r"^LLAMA_CPP_COMMIT=[0-9a-f]{40}$", r"^QWEN_MODEL_REV=[0-9a-f]{40}$", r"^QWEN_MODEL_SHA256=[0-9a-f]{64}$")))
# The rust profile (AGENT_PROFILE=rust): the toolchain is accepted only against its pin, and the pin is set only
# under the release key's signature; the crates proxy runs as its own confined user behind its own egress rule;
# the guest's second bridge and the agent's second port are the rust image's alone.
rfetch, rroot = src("scripts/fetch-rust.sh"), src("scripts/mkrootfs-agent.sh")
check("rust: --pin prints nothing without a good signature by the pinned key",
      re.search(r'good_signature "\$R/\$name\.part" "\$R/\$name\.asc\.part" \\\n\s+\|\| \{ rm -f[^\n]*die [^\n]*\n.*?echo "RUST_SHA256=', rfetch, re.S) is not None
      and '== "$RUST_SIGNING_KEY" ]]' in rfetch and "BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG" in rfetch)
check("rust: the key file must hold exactly the pinned key before it is imported",
      re.search(r'\[\[ "\$fprs" == "\$RUST_SIGNING_KEY" \]\] \|\| \{[^\n]*die', rfetch) is not None)
check("rust: the tarball is accepted only against its pin", '[[ "$got" == "$RUST_SHA256" ]] || {' in rfetch
      and '"$(sha256_of "$tb")" != "$RUST_SHA256"' in rfetch)
check("rust: the toolchain's install.sh is never run", not re.search(r"^[^#\n]*install\.sh", rfetch + rroot, re.M))
check("VERSION: the Rust pins are complete",
      all(re.search(p, src("VERSION"), re.M) for p in (r"^RUST_SIGNING_KEY=[0-9A-F]{40}$", r"^RUST_VERSION=[0-9]+\.[0-9]+\.[0-9]+$", r"^RUST_SHA256=[0-9a-f]{64}$")))
check("rust: the image build verifies the pin first", '[[ "$profile" != rust ]] || "$ROOT/scripts/fetch-rust.sh"' in rroot)
check("rust: the crates bridge is jailed: bind 8081 only, vsock, MDWE, a uid of its own",
      re.search(r'/bin/jail-exec --bind 8081 --vsock --mdwe --nproc \d+ 65533 /usr/bin/socat TCP-LISTEN:8081,bind=127\.0\.0\.1,[^\n]*VSOCK-CONNECT:2:8081', rroot) is not None)
check("rust: port 8081 and exec mounts are the rust image's only",
      '[ "$PROFILE" = rust ] && { APATH=/usr/local/rust/bin:$APATH; CONNECT="$CONNECT --connect 8081"; }' in rroot
      and 'CONNECT="--connect 8080"' in rroot and '[ "$PROFILE" = rust ] && { wx=exec; tmpsize=512m; }' in rroot
      and rroot.count("--connect 8081") == 1 and rroot.count("wx=exec") == 2)
check("rust: tool shells keep W^X (bash.real is bound over the launcher for agent_exec=1 only)",
      rroot.count("mount -o bind /bin/bash.real /bin/bash") == 1
      and '[ "$agent_exec" = 1 ] && { mount -o bind /bin/bash.real /bin/bash' in rroot)
check("wrapper: profile is agent or rust, nothing else",
      re.search(r'profile=\*\)\s+v="\$\{arg#\*=\}"; \[\[ "\$v" == agent \|\| "\$v" == rust \]\] \|\| die', jail) is not None
      and 'put "$OUT/rootfs-$PROFILE.ext4" "$jail/rootfs.ext4" 0444 root:root' in jail)
check("wrapper: crates proxy runs as supermax-crates, no capabilities, Landlock required, no token on stdin",
      re.search(r'setpriv --reuid=supermax-crates --regid=supermax-crates --clear-groups \\\n\s+--inh-caps=-all --bounding-set=-all --no-new-privs -- \\\n'
                r'\s+python3 -I "\$cdir/crates-proxy\.py" --listen "\$cdir/c\.sock" --landlock require [^\n]*\\\n\s+</dev/null', jail) is not None)
check("wrapper: crates proxy only with profile=rust", re.search(r'if \[\[ "\$PROFILE" == rust \]\]; then\n\s+mkdir -m 0700 "\$cdir"', jail) is not None
      and jail.count("crates-proxy.py\" --listen") == 1)
check("wrapper: crates egress table validated before it is relied on",
      re.search(r'nft -n list chain inet "\$NFT_CRATES_TABLE" output.*?skuid \$crates_uid ip daddr @crates4 tcp dport 443 accept.*?reject.*?\|\| die', jail, re.S) is not None)
check("wrapper: crates proxy must still be running before the VM starts", re.search(r'kill -0 "\$cproxy".*"\$LIB/jailer"', jail, re.S) is not None)
check("wrapper: crates proxy socket link checked on the link itself",
      '"$(stat -c %U "$jail/v.sock_8081")" == supermax-crates' in jail and 'ln -P -- "$cdir/c.sock" "$jail/v.sock_8081"' in jail)
check("wrapper: a killed run's crates proxy is reaped", jail.count('"/sys/fs/cgroup/$CG_PARENT/$id-crates"') >= 3)
check("run-agent: refuses a wrapper without the rust profile", "profile=\\*)' \"$WRAPPER\"" in run)
check("run-agent: the crates proxy is started for the rust profile only",
      re.search(r'if \[\[ "\$profile" == rust \]\]; then\n(\s*#[^\n]*\n)*\s+python3 -I "\$ROOT/scripts/crates-proxy\.py"', run) is not None
      and run.count("crates-proxy.py") == 2)
check("setup: supermax-crates is its own system user", re.search(r'getent passwd supermax-crates >/dev/null \|\| useradd --system', setup) is not None)
# The jailer puts Firecracker in its own PID namespace.
check("jailer: --new-pid-ns", re.search(r'"\$LIB/jailer".*--new-pid-ns', jail, re.S) is not None)
# Every directory on the token's resolved path must be unwritable by others (or sticky), not only its parent,
# and the proxy must read the path that was checked.
check("wrapper: token path walked to /", re.search(r'while \[\[ "\$d" != / \]\].*?8#022.*?8#1000.*?done', jail, re.S) is not None)
check("wrapper: proxy reads the checked token path", 'as_owner cat -- "$tok_real"' in jail and 'cat -- "$TOKEN_FILE"' not in jail)
# With --new-pid-ns the jailer exits as soon as Firecracker starts: the wrapper must wait for the VM, not the jailer.
check("wrapper: waits for the VM after the jailer exits", re.search(r'wait "\$fc".*while vm_running', jail, re.S) is not None)
# The proxy runs confined (Landlock required) in the jail.
check("wrapper: proxy needs Landlock", "--landlock require" in jail)
check("wrapper: proxy must still be running before the VM starts", re.search(r'kill -0 "\$proxy".*"\$LIB/jailer"', jail, re.S) is not None)
check("wrapper: --check probes Landlock", "/sys/kernel/security/lsm" in jail)
check("wrapper: OOM kill of the VM is not a clean exit", "oom_kill" in jail and "exit 137" in jail)
# Every guest-derived line run-agent.sh prints passes through sanitize.
check("run-agent: MANAGED-HOOKS line sanitized",
      re.search(r"grep -m1 '\^MANAGED-HOOKS='[^\n]*\| sanitize", run) is not None)
check("run-agent: refuses a wrapper without the hardening",
      "new-pid-ns" in run and "landlock require" in run)
# jail-setup hashes the copy it extracts, never bin/'s file in place.
check("setup: tarball copied before it is hashed", re.search(r'cp -- "\$t" "\$tmp/release\.tgz"', setup) is not None)
check("setup: extracts the checked copy", 'tar xzf "$tgz" -C "$tmp"' in setup and 'sha256sum -c --quiet - 2>/dev/null; then tgz="$tmp/release.tgz"' in setup)
# No network installer piped into a shell.
check("sbom: no curl | sh", not re.search(r"curl[^\n]*\|\s*(ba)?sh", sbom.replace("Do not pipe", "")))

# The wrapper's settings come from the root-owned conf only: each one is unset before the conf is sourced.
m = re.search(r'\nunset ([^\n]*\\\n[^\n]*)\n.*?\nsource "\$CONF"', jail, re.S)
unset = set(m.group(1).replace("\\\n", " ").split()) if m else set()
used = set(re.findall(r'\$\{?((?:PROXY_|FC_UID_|RUST_)[A-Z_]+|MEM_MAX|PIDS_MAX|CPU_MAX|CGROUPS|OWNER|REPO|OUT|TOKEN_FILE)\b', jail))
check(f"wrapper: conf variables unset before the conf is read (missing: {sorted(used - unset)})", m is not None and used <= unset)
# An nftables table that already exists is checked for the egress rules before it is relied on.
check("wrapper: existing egress table validated", re.search(r'nft -n list chain inet "\$NFT_TABLE" output.*?reject.*?\|\| die', jail, re.S) is not None)
# The scratch copy-back reads a regular file, bounded, as Firecracker's uid.
check("wrapper: scratch copy-back bounded", 'as_fc head -c "${FSIZE_MAX:-0}" -- "$jail/scratch.ext4"' in jail
      and 'as_fc test -f "$jail/scratch.ext4" -a ! -L "$jail/scratch.ext4"' in jail and 'as_fc cat' not in jail)
# What the guest can make the host store is capped: the headless console log and Firecracker's stderr.
check("run-agent: headless log capped", re.search(r"tr -d '\\r' \| \{ head -c \"\$log_max\"; cat > /dev/null; \} > \"\$log\"", run) is not None
      and "log_full == 0 ]] || die" in run)
check("run-agent: sanitize does not read its whole input at once", "stdin.buffer.read()" not in run)
check("wrapper: firecracker.log capped", re.search(r'head -c "\$2" >> "\$1"; cat > /dev/null\' sh "\$RUNDIR/firecracker\.log" "\$FC_LOG_MAX"', jail) is not None)
# The proxy's block-type mode reaches the jailed proxy as one of two fixed words, and run-agent refuses a wrapper
# that would not understand it.
check("wrapper: block-types takes log or enforce only", re.search(r'block-types=\*\)\s+v="\$\{arg#\*=\}"; \[\[ "\$v" == log \|\| "\$v" == enforce \]\] \|\| die', jail) is not None)
check("run-agent: block-types passed and the wrapper checked for it", 'block-types="$block_types"' in run and "block-types=\\*)' \"$WRAPPER\"" in run)
# Every host-side python3 runs isolated (-I): without it PYTHONPATH is honoured, and "python3 -" also puts the
# current directory on sys.path, so a json.py wherever the script was started from would run as the owner.
scripts_dir = os.path.join(root, "scripts")
for name in sorted(os.listdir(scripts_dir)):
    if not (name.endswith(".sh") or name == "supermax-agent-jail"):
        continue
    for n, line in enumerate(open(os.path.join(scripts_dir, name)), 1):
        # An invocation: python3 followed by an option, "-" (a script on stdin) or a script path.
        if not line.lstrip().startswith("#") and re.search(r"\bpython3\s+(?!-I\s)(-|\S*\.py\b)", line):
            check(f"scripts/{name}:{n}: python3 without -I", False)

print("FAIL" if fails else "ok", f"({fails} failures)")
sys.exit(1 if fails else 0)
