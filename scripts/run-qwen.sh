#!/usr/bin/env bash
# Boot the Qwen VM: Qwen Code and the Qwen model it talks to, both inside one microVM, with no network
# device, no vsock, no host proxy and no credential. Images from scripts/mkrootfs-qwen.sh (make qwen-rootfs).
#
#   JAIL=0 make qwen                     interactive: a shell in the VM, run `qwen` (through console-filter.py)
#   JAIL=0 TASK='...' make qwen          headless: `qwen "$TASK"`, output here and in out/runs/<id>/agent.log
#     QWEN_APPROVAL=yolo                 headless approval mode: yolo (default; every tool call runs, which is
#                                        what the VM is for), auto-edit, default or plan (the last two refuse
#                                        shell commands, since nobody is there to approve them)
#     TIMEOUT=3600                       headless: seconds before the VM is stopped
#   QWEN_VCPUS=6 QWEN_MEM_MB=8192        the VM's size. The model answers from these CPUs; the 4B model needs
#                                        about 3 GiB plus the context, the agent's cgroup has 2 GiB
#   QWEN_CTX=32768                       the model server's context size, in tokens
#   QWEN_EXEC=1                          allow exec on /tmp and /home/agent (default noexec)
#   QWEN_STRACE=1                        trace agent + model server syscalls (image built with STRACE=1 make qwen-rootfs)
#   AGENT_LOG_MAX_MB=64                  most guest output kept in agent.log (headless)
#   KEEP_SCRATCH=1                       start from out/scratch-qwen.ext4 and save the home back to it
#
# JAIL=0 is required, and means what it means for run-agent.sh: Firecracker runs as you, under the tightened
# seccomp filter but with no jailer, chroot, uid of its own or cgroup. supermax-agent-jail does not start this VM
# yet (it starts a proxy with every VM, and this one has none), so there is no jailed mode to default to; the
# variable has to be set so that running unjailed is something you chose, not something the script did.
#
# What the guest can reach on the host: the serial console (filtered on the way to your terminal) and its
# four drives. It has nothing to send anywhere and nowhere to send it.
source "$(dirname "$0")/_env.sh"

AGENT_UID="${AGENT_UID:-10000}"
KEEP_RUNS=20
[[ "${JAIL:-1}" == 0 ]] || die "the Qwen VM has no jailed mode yet: run it with JAIL=0 (Firecracker as you, unjailed; see the top of $0)"
[[ -x "$FC" ]] || die "firecracker missing; run make deps"
"$ROOT/scripts/seccomp-filter.sh" >/dev/null
[[ -f "$OUT/bzImage" ]] || die "no out/bzImage; run make build"
[[ -f "$OUT/rootfs-qwen.ext4" && -f "$OUT/qwen-model.ext4" ]] || die "no out/rootfs-qwen.ext4 or out/qwen-model.ext4; run make qwen-rootfs"
vcpus="${QWEN_VCPUS:-$(( $(nproc) / 2 > 8 ? 8 : ($(nproc) / 2 < 1 ? 1 : $(nproc) / 2) ))}"
mem_mb="${QWEN_MEM_MB:-8192}"
ctx="${QWEN_CTX:-32768}"
approval="${QWEN_APPROVAL:-yolo}"
[[ "$vcpus" =~ ^[1-9][0-9]?$ && "$vcpus" -le 32 ]] || die "QWEN_VCPUS must be 1 to 32"
[[ "$mem_mb" =~ ^[1-9][0-9]{3,5}$ ]] || die "QWEN_MEM_MB must be a number of MiB, at least 1000"
[[ "$ctx" =~ ^[1-9][0-9]{3,6}$ ]] || die "QWEN_CTX must be a number of tokens, at least 1000"
case "$approval" in plan|default|auto-edit|yolo) ;; *) die "QWEN_APPROVAL must be yolo, auto-edit, default or plan" ;; esac

run_id="qwen-$(date +%Y%m%d-%H%M%S)-$$"
RUN="$OUT/runs/$run_id"
mkdir -p "$OUT/runs"
mkdir -m 0700 "$RUN"
scratch="$RUN/scratch.ext4"
saved="$OUT/scratch-qwen.ext4"
keep="${KEEP_SCRATCH:-0}"
cleanup_tty=""
finish() {
  local rc=$?
  if [[ -n "$cleanup_tty" ]]; then
    stty "$cleanup_tty"
    python3 -I -c 'import termios, time; time.sleep(0.3); termios.tcflush(0, termios.TCIFLUSH)' || true
  fi
  if [[ -s "$scratch" && "$keep" == 1 && -n "${have_lock:-}" ]]; then
    mv -f -- "$scratch" "$saved"
  else
    rm -f -- "$scratch"
  fi
  exit "$rc"
}
trap finish EXIT
ln -sfn "$run_id" "$OUT/runs/latest-qwen"

# Older run directories: keep the newest KEEP_RUNS, never one whose run-qwen.sh is still running.
prune_runs() {
  local d pid
  find "$OUT/runs" -mindepth 1 -maxdepth 1 -type d -name 'qwen-*' -printf '%f\n' | sort -r | tail -n +$((KEEP_RUNS + 1)) |
  while read -r d; do
    [[ "$d" =~ ^qwen-[0-9]{8}-[0-9]{6}-([0-9]+)$ ]] || continue
    pid="${BASH_REMATCH[1]}"
    [[ -d "/proc/$pid" ]] && continue
    rm -r -- "${OUT:?}/runs/$d"
  done
}
prune_runs

if [[ "$keep" == 1 ]]; then
  exec 8>"$OUT/.scratch-qwen.lock"
  flock -n 8 || die "another KEEP_SCRATCH=1 run is using $saved; wait for it, or run without KEEP_SCRATCH"
  have_lock=1
fi
if [[ "$keep" == 1 && -f "$saved" ]]; then
  cp --sparse=always -- "$saved" "$scratch"
else
  s="$RUN/stage"
  mkdir -p "$s"
  fakeroot -- sh -c "chown -R $AGENT_UID:$AGENT_UID '$s' && chmod 700 '$s' && /sbin/mkfs.ext4 -q -L qwen-home -E root_owner=${AGENT_UID}:${AGENT_UID} -d '$s' '$scratch' ${SCRATCH_MB:-512}M"
  rmdir -- "$s"
fi

# The task drive (/dev/vdc): raw bytes, written fresh each run. Line 1 the approval mode, then the task,
# NUL-padded to a 4 KiB multiple. The host never parses anything the guest wrote.
task_img="$RUN/task.img"
{ printf '%s\n' "$approval"; printf '%s' "${TASK:-}"; } > "$task_img"
truncate -s %4096 "$task_img"

# Guest output shown on this terminal: control characters and bidi/format controls dropped, a block at a
# time (as in run-agent.sh).
sanitize() {
  python3 -I -c 'import codecs, re, sys
bad = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
dec = codecs.getincrementaldecoder("utf-8")("replace")
while True:
    block = sys.stdin.buffer.read(1 << 16)
    sys.stdout.write(bad.sub("", dec.decode(block, final=not block)))
    if not block:
        break'
}
log="$RUN/agent.log"
log_max_mb="${AGENT_LOG_MAX_MB:-64}"
[[ "$log_max_mb" =~ ^[1-9][0-9]{0,4}$ ]] || die "AGENT_LOG_MAX_MB must be a number of MiB from 1 to 99999"
log_max=$(( log_max_mb << 20 ))
agent_exit() { grep '^AGENT-EXIT=' "$log" | tail -n 1; }

mode=interactive; [[ -n "${TASK:-}" ]] && mode=headless
rows=40 cols=120
if [[ -t 0 ]]; then read -r rows cols < <(stty size) || true; fi
cfg="$RUN/vm-qwen.json"
sed -e "s|@KERNEL@|$OUT/bzImage|" -e "s|@ROOTFS@|$OUT/rootfs-qwen.ext4|" -e "s|@VSOCK@|unused|" \
    "$ROOT/vm/vm.json.in" > "$cfg"
python3 -I - "$cfg" "$scratch" "$task_img" "$OUT/qwen-model.ext4" "$mode" "$rows" "$cols" "${TERM:-xterm-256color}" \
  "${QWEN_EXEC:-0}" "${QWEN_STRACE:-0}" "$vcpus" "$mem_mb" "$ctx" <<'EOF'
import json, os, sys
p, scratch, task_img, model, mode, rows, cols, term, agent_exec, agent_strace, vcpus, mem_mb, ctx = sys.argv[1:]
c = json.load(open(p))
b = c["boot-source"]
b["boot_args"] = b["boot_args"].replace(" rw ", " ro ") + \
    f" agent_mode={mode} agent_exec={agent_exec} agent_strace={agent_strace} agent_rows={rows} agent_cols={cols} agent_term={term} qwen_ctx={ctx}"
if mode == "interactive":
    b["boot_args"] += " quiet"
# No vsock device: this VM has no channel to the host but its console and drives.
del c["vsock"]
# Rate limiters as in run-agent.sh, so a hostile guest can't drive the host's disk without bound. The model
# drive's one-time burst is the model's size: it is read once, in full, when the server starts.
def limiter(mib_per_s, ops_per_s, burst_mib=0):
    bw = {"size": mib_per_s << 20, "refill_time": 1000}
    if burst_mib:
        bw["one_time_burst"] = burst_mib << 20
    return {"bandwidth": bw, "ops": {"size": ops_per_s, "refill_time": 1000}}
c["drives"][0]["is_read_only"] = True
c["drives"][0]["rate_limiter"] = limiter(200, 5000, burst_mib=1024)
c["drives"].append({"drive_id": "scratch", "path_on_host": scratch, "is_root_device": False, "is_read_only": False,
                    "rate_limiter": limiter(100, 5000, burst_mib=256)})
c["drives"].append({"drive_id": "task", "path_on_host": task_img, "is_root_device": False, "is_read_only": True,
                    "rate_limiter": limiter(1, 100)})
c["drives"].append({"drive_id": "model", "path_on_host": model, "is_root_device": False, "is_read_only": True,
                    "rate_limiter": limiter(200, 5000, burst_mib=(os.path.getsize(model) >> 20) + 64)})
c["machine-config"]["vcpu_count"] = int(vcpus)
c["machine-config"]["mem_size_mib"] = int(mem_mb)
json.dump(c, open(p, "w"), indent=2)
EOF
launch=("$FC" --no-api --level Error --config-file "$cfg" --seccomp-filter "$OUT/seccomp-filter.bpf")
where="unjailed: Firecracker runs as $(id -un); $vcpus vCPUs, $mem_mb MiB, no network, no vsock"

if [[ "$mode" == headless ]]; then
  note "headless Qwen VM ($where); run $run_id; approval $approval; task: $TASK"
  timeout "${TIMEOUT:-3600}" "${launch[@]}" </dev/null 2>&1 | tr -d '\r' | { head -c "$log_max"; cat > /dev/null; } > "$log" || true
  log_full=0; [[ "$(stat -c %s "$log")" -ge "$log_max" ]] && log_full=1
  sed -n '/^AGENT-START$/,/^AGENT-EXIT=/p' "$log" | sed '1d; s/^| //' | sanitize
  for f in agent llama; do
    grep -q "^STRACE-BEGIN $f\$" "$log" || continue
    sed -n "/^STRACE-BEGIN $f\$/,/^STRACE-END\$/p" "$log" | sed '1d;$d' > "$RUN/strace-$f.txt"
    echo "syscall summary: $RUN/strace-$f.txt"
  done
  timing="$(sed -n '/^LLAMA-BEGIN$/,/^LLAMA-END$/p' "$log" | sed '1d;$d')"
  if [[ -n "$timing" ]]; then echo "--- model server timing, per request (llama-server) ---"; echo "$timing" | sanitize; fi
  denials="$(sed -n '/^DENIALS-BEGIN$/,/^DENIALS-END$/p' "$log" | sed '1d;$d')"
  if [[ -n "$denials" ]]; then echo "--- refused by jail-exec (seccomp type=1326, Landlock type=1423) ---"; echo "$denials" | sanitize; fi
  grep -v '^| ' "$log" | grep -q 'Kernel panic' && die "guest panicked; see $log"
  [[ $log_full == 0 ]] || die "guest output reached AGENT_LOG_MAX_MB=$((log_max >> 20)) MiB and was cut there, so the run's result is unknown; see $log"
  [[ "$(agent_exit)" == AGENT-EXIT=0 ]] || die "the agent failed or did not finish ($(agent_exit | sanitize)); see $log"
  echo "qwen: ok"
else
  note "interactive Qwen VM ($where); run $run_id"
  if [[ -t 0 ]]; then
    cleanup_tty="$(stty -g)"
    stty raw -echo
  fi
  "${launch[@]}" | python3 -I "$ROOT/scripts/console-filter.py"
  [[ -n "$cleanup_tty" ]] && stty "$cleanup_tty"
fi
