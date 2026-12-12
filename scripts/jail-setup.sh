#!/usr/bin/env bash
# One-time host setup for running the agent VM under Firecracker's jailer. Run it yourself:
#
#   sudo scripts/jail-setup.sh            install, or update after editing scripts/supermax-agent-jail
#   sudo scripts/jail-setup.sh uninstall  remove everything it installed
#
# What it changes on the host:
#   users      supermax-proxy (runs the API proxy): system user, no home, no shell, no password.
#              Firecracker runs as a uid of its own per run (FC_UID_BASE.. in the conf, no passwd entry),
#              claimed under /run/supermax-agent/uids. An older install's lean-fc user is removed.
#              supermax-crates (runs the crates.io proxy of the rust profile, AGENT_PROFILE=rust): the same
#              kind of user, and a different one, so that proxy and the API proxy can't touch each other.
#   files      /usr/local/lib/supermax-agent/{jailer,firecracker}  root-owned copies from the release
#                tarball, re-verified against FIRECRACKER_SHA256 in VERSION. Root never runs the
#                copies in bin/, which the repo owner can write: it hashes and unpacks a root-owned copy.
#                What it does run from this checkout is VERSION (sourced) and scripts/seccomp-filter.sh,
#                which the owner can write: run the installer from a checkout you trust, as with any sudo script.
#              /usr/local/lib/supermax-agent/seccomp-filter.{bpf,json}  Firecracker's seccomp filter: the
#                release's own minus io_uring, default kill_process (scripts/seccomp-filter.sh), compiled
#                here from the verified tarball's JSON with its seccompiler
#              /usr/local/sbin/supermax-agent-jail                 root-owned copy of scripts/supermax-agent-jail
#              /etc/supermax-agent.conf                            owner, paths, cgroup limits
#              /etc/sudoers.d/supermax-agent                       lets OWNER run exactly
#                                                              /usr/local/sbin/supermax-agent-jail without a password
#              /srv/supermax-agent                                 per-run chroots (created and removed per run)
#   firewall   nftables table inet supermax_agent, created by the first run: uid supermax-proxy may open TCP 443
#              to api.anthropic.com's addresses and nothing else
#              nftables table inet supermax_crates, likewise: uid supermax-crates may open TCP 443 to the addresses
#              of index.crates.io and static.crates.io and nothing else
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo: sudo $0 ${*:-}" >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OWNER="${SUDO_USER:-}"
[[ -n "$OWNER" && "$OWNER" != root ]] || { echo "run with sudo from your own account" >&2; exit 1; }
LIB=/usr/local/lib/supermax-agent
WRAPPER=/usr/local/sbin/supermax-agent-jail
CONF=/etc/supermax-agent.conf
SUDOERS=/etc/sudoers.d/supermax-agent

if [[ "${1:-install}" == uninstall ]]; then
  rm -f "$WRAPPER" "$SUDOERS" "$CONF"
  rm -f "$LIB/jailer" "$LIB/firecracker" "$LIB/seccomp-filter.bpf" "$LIB/seccomp-filter.json"; rmdir "$LIB" 2>/dev/null || true
  rmdir /srv/supermax-agent/firecracker /srv/supermax-agent 2>/dev/null || true
  rmdir /sys/fs/cgroup/supermax-agent 2>/dev/null || true
  rm -f /run/supermax-agent/uids/.lock; rmdir /run/supermax-agent/uids /run/supermax-agent 2>/dev/null || true
  command -v nft >/dev/null && { nft delete table inet supermax_agent 2>/dev/null; nft delete table inet supermax_crates 2>/dev/null; } || true
  for u in lean-fc supermax-proxy supermax-crates; do getent passwd "$u" >/dev/null && userdel "$u"; done
  echo "uninstalled"
  exit 0
fi
[[ "${1:-install}" == install ]] || { echo "usage: sudo $0 [install|uninstall]" >&2; exit 2; }

# shellcheck disable=SC1091
source "$ROOT/VERSION"
tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
# The release tarball, under the name deps-check.sh uses or an earlier download's; it must match the pin.
# Copied into the root-owned $tmp first and checked there: bin/ is writable by the repo owner, so hashing
# bin/'s file and extracting it afterwards would let a swap between the two get root to run its contents.
tgz=""
for t in "$ROOT/bin/firecracker-$FIRECRACKER_VERSION-x86_64.tgz" "$ROOT/bin/fc.tgz"; do
  [[ -f "$t" ]] || continue
  cp -- "$t" "$tmp/release.tgz" 2>/dev/null || continue
  if echo "$FIRECRACKER_SHA256  $tmp/release.tgz" | sha256sum -c --quiet - 2>/dev/null; then tgz="$tmp/release.tgz"; srcname="$t"; break; fi
done
command -v nft >/dev/null || { echo "nft is needed for the proxy's egress rule: apt install nftables" >&2; exit 1; }
[[ -n "$tgz" ]] || { echo "no Firecracker $FIRECRACKER_VERSION tarball in bin/ matching FIRECRACKER_SHA256; run make deps" >&2; exit 1; }
echo "firecracker tarball: $srcname (sha256 ok, checked on a root-owned copy)"

# lean-fc ran Firecracker before it got a uid per run; nothing uses it now.
if getent passwd lean-fc >/dev/null; then userdel lean-fc; fi
getent passwd supermax-proxy >/dev/null || useradd --system --user-group --no-create-home \
  --home-dir /nonexistent --shell /usr/sbin/nologin --comment "supermax agent jail" supermax-proxy
getent passwd supermax-crates >/dev/null || useradd --system --user-group --no-create-home \
  --home-dir /nonexistent --shell /usr/sbin/nologin --comment "supermax agent jail, crates.io proxy" supermax-crates

tar xzf "$tgz" -C "$tmp"
rel="$tmp/release-$FIRECRACKER_VERSION-x86_64"
install -d -o root -g root -m 0755 "$LIB"
install -o root -g root -m 0755 "$rel/jailer-$FIRECRACKER_VERSION-x86_64" "$LIB/jailer"
install -o root -g root -m 0755 "$rel/firecracker-$FIRECRACKER_VERSION-x86_64" "$LIB/firecracker"
# Firecracker's seccomp filter, from the verified tarball's JSON and seccompiler (never from bin/):
# docs/firecracker-review-v1.17.0.md A and G. supermax-agent-jail copies it into every chroot.
SECCOMP_SRC="$rel" "$ROOT/scripts/seccomp-filter.sh" "$tmp/seccomp-filter.bpf"
install -o root -g root -m 0644 "$tmp/seccomp-filter.bpf" "$LIB/seccomp-filter.bpf"
install -o root -g root -m 0644 "$tmp/seccomp-filter.json" "$LIB/seccomp-filter.json"
install -o root -g root -m 0755 "$ROOT/scripts/supermax-agent-jail" "$WRAPPER"

home="$(getent passwd "$OWNER" | cut -d: -f6)"
cat > "$tmp/conf" <<EOF
# Written by scripts/jail-setup.sh. Root-owned: supermax-agent-jail refuses to run otherwise.
OWNER=$(printf %q "$OWNER")
REPO=$(printf %q "$ROOT")
OUT=$(printf %q "$ROOT/out")
TOKEN_FILE=$(printf %q "$home/.config/supermax/oauth-token")
# Per-VM cgroup v2 limits. The guest has 2 GiB and 2 vCPUs; this caps the whole Firecracker process.
CGROUPS=1
# Firecracker gets one uid per run from FC_UID_BASE .. FC_UID_BASE+FC_UID_COUNT-1 (no passwd entries).
# Keep the range clear of real users and of /etc/subuid ranges; the wrapper skips any uid in use anyway.
FC_UID_BASE=2000000000
FC_UID_COUNT=64
MEM_MAX=$((2560 * 1024 * 1024))
PIDS_MAX=64
CPU_MAX="200000 100000"
# The rust profile's VM (AGENT_PROFILE=rust): 4 GiB and 4 vCPUs by default. Raise these with RUST_MEM_MB / RUST_VCPUS.
RUST_MEM_MAX=$((4608 * 1024 * 1024))
RUST_CPU_MAX="400000 100000"
EOF
install -o root -g root -m 0644 "$tmp/conf" "$CONF"

printf '%s ALL=(root) NOPASSWD: %s\n' "$OWNER" "$WRAPPER" > "$tmp/sudoers"
visudo -cqf "$tmp/sudoers" || { echo "generated sudoers rule failed visudo" >&2; exit 1; }
install -o root -g root -m 0440 "$tmp/sudoers" "$SUDOERS"

install -d -o root -g root -m 0711 /srv/supermax-agent /srv/supermax-agent/firecracker

echo "installed. Checking:"
SUDO_USER="$OWNER" "$WRAPPER" --check
