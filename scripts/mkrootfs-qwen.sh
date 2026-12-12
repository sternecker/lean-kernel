#!/usr/bin/env bash
# Qwen VM images: out/rootfs-qwen.ext4 (read-only root) and out/qwen-model.ext4 (the model, read-only),
# booted by scripts/run-qwen.sh. The model and its agent both run inside the guest:
#
#   llama-server (llama.cpp)  serves the pinned Qwen model on the guest's 127.0.0.1:8080, as uid 65534 in its
#                             own jail-exec jail: may bind TCP 8080, may write nothing, no executable memory
#                             after start (--mdwe).
#   Qwen Code (on Node.js)    the agent, as AGENT_UID under jail-exec like Claude Code in the agent VM: may
#                             write /home/agent and /tmp, may connect to TCP 8080 and nothing else.
#
# Nothing leaves the guest: the VM has no network device and no vsock, and there is no host proxy and no
# credential. What the host shares with it is the serial console and four drives (root, home, task, model).
# So the walls are the VM's and jail-exec's; there is no request policy to keep, and no budget: the cost of a
# runaway agent is CPU time, bounded by TIMEOUT.
#
# Everything comes from scripts/fetch-qwen.sh (work/qwen/), verified against VERSION each build. Qwen Code is
# its npm tarball unpacked: one bundle with no dependencies, so npm never runs and nothing is installed from
# the network. Its optional native add-ons (node-pty, sharp, the Bun runtime) are not present; it runs on
# Node with QWEN_CODE_NO_RELAUNCH=1, which keeps it one process on one runtime.
#
# STRACE=1 also puts strace in the image, for QWEN_STRACE=1 make qwen (input for jail-exec's allowlist).
source "$(dirname "$0")/_env.sh"

AGENT_UID="${AGENT_UID:-10000}"
size_mb="${QWEN_ROOTFS_MB:-768}"
Q="$WORK/qwen"
"$ROOT/scripts/fetch-qwen.sh"

bb="$(command -v busybox)" || die "busybox not installed ($PKG_INSTALL busybox)"
command -v fakeroot >/dev/null 2>&1 || die "fakeroot not installed ($PKG_INSTALL fakeroot)"
for a in wget nproc; do busybox --list | grep -qx "$a" || die "this busybox has no $a applet, which the guest init uses"; done
bash_bin="$(readlink -f /bin/bash)"
grep -q "^# CONFIG_INET is not set" "$OUT/.config" 2>/dev/null \
  && die "out/.config is the vsock-only profile; the agent reaches the model over loopback TCP (rebuild without VSOCK_ONLY=1)"

mkdir -p "$OUT"
gcc -static -O2 -Wall -Wextra -Werror -o "$OUT/jail-exec" "$ROOT/guest/jail-exec.c"
gcc -static -O2 -Wall -Wextra -Werror -o "$OUT/tool-shell" "$ROOT/guest/tool-shell.c"

stage="$WORK/rootfs-qwen-stage"
[[ "$stage" == "$WORK"/rootfs-qwen-stage ]] || die "unexpected stage path"
if [[ -d "$stage" ]]; then find "$stage" -mindepth 1 -delete; fi
mkdir -p "$stage"/{bin,sbin,etc,proc,sys,dev,tmp,run,root,model,home/agent,usr/bin,usr/local/bin,usr/local/lib/qwen-code}

copy_libs() {  # copy every shared library (and the loader) a binary needs, at the same path
  { ldd "$1" 2>/dev/null || true; } | awk '/=> \//{print $3} /^\s*\/(lib|lib64|usr)/{print $1}' | while read -r lib; do
    mkdir -p "$stage$(dirname "$lib")"; cp -L "$lib" "$stage$lib"
  done
}
cp "$bb" "$stage/bin/busybox";           copy_libs "$bb"
cp "$bash_bin" "$stage/bin/bash.real";   copy_libs "$bash_bin"
# /bin/bash is the tool shell, as in the agent image (guest/tool-shell.c): a shell command the agent runs,
# and anything that command starts, can't make memory executable.
cp "$OUT/tool-shell" "$stage/bin/bash"
cp "$OUT/jail-exec" "$stage/bin/jail-exec"

# Node: the one binary out of the verified tarball. npm, npx and corepack stay out of the image.
node_dir="node-$NODE_VERSION-linux-x64"
tar -xJf "$Q/$node_dir.tar.xz" -C "$stage/usr/local/bin" --strip-components=2 "$node_dir/bin/node"
node_bin="$stage/usr/local/bin/node"
chmod 755 "$node_bin"; copy_libs "$node_bin"
# Qwen Code: the verified tarball, unpacked. Nothing in it runs at build time.
tar -xzf "$Q/qwen-code-$QWEN_CODE_VERSION.tgz" -C "$stage/usr/local/lib/qwen-code" --strip-components=1 --no-same-owner --no-same-permissions
cat > "$stage/usr/local/bin/qwen" <<'EOF'
#!/bin/sh
exec /usr/local/bin/node /usr/local/lib/qwen-code/cli-entry.js "$@"
EOF
chmod 755 "$stage/usr/local/bin/qwen"
server="$Q/llama.cpp/build/bin/llama-server"
install -m 755 "$server" "$stage/usr/local/bin/llama-server"; copy_libs "$server"

if [[ "${STRACE:-0}" == "1" ]]; then
  strace_bin="$(command -v strace)" || die "STRACE=1 but strace is not installed"
  cp "$strace_bin" "$stage/usr/bin/strace"; copy_libs "$strace_bin"
fi
for a in sh mount umount ls cat echo ip mkdir rm cp mv ln chmod touch env id ps dmesg uname cut grep \
         sed awk head tail sort uniq wc tr find xargs sleep date hostname stty setsid tty stat reboot true false \
         printf test which basename dirname readlink tee diff vi less clear wget nproc; do
  ln -sf busybox "$stage/bin/$a"
done
ln -sf /bin/env "$stage/usr/bin/env"

cat > "$stage/etc/passwd" <<EOF
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/bin/false
agent:x:$AGENT_UID:$AGENT_UID:agent:/home/agent:/bin/bash
EOF
cat > "$stage/etc/group" <<EOF
root:x:0:
nogroup:x:65534:
agent:x:$AGENT_UID:
EOF
printf '127.0.0.1 localhost\n::1 localhost\n' > "$stage/etc/hosts"
echo qwen > "$stage/etc/hostname"

# Qwen Code's system settings, on the read-only root: they take precedence over the agent's own
# ~/.qwen/settings.json on the scratch drive. Nothing here is a wall (the VM has no network to reach and
# jail-exec does the confining); it keeps the client from trying things that can only fail: telemetry,
# usage statistics and update checks. The timeout is long because the model answers from the guest's own
# CPUs: reading the first prompt alone takes minutes.
mkdir -p "$stage/etc/qwen-code"
cat > "$stage/etc/qwen-code/settings.json" <<'EOF'
{
  "security": {"auth": {"selectedType": "openai"}},
  "general": {"disableAutoUpdate": true, "disableUpdateNag": true, "enableAutoUpdate": false},
  "telemetry": {"enabled": false},
  "privacy": {"usageStatisticsEnabled": false},
  "model": {"generationConfig": {"timeout": 3600000, "maxRetries": 0, "contextWindowSize": 32768}}
}
EOF

cat > "$stage/bin/agent-cgroup" <<'EOF'
#!/bin/sh
echo $$ > /sys/fs/cgroup/agent/cgroup.procs || { echo "agent-cgroup: can't join the agent cgroup" >&2; exit 127; }
exec "$@"
EOF
chmod 755 "$stage/bin/agent-cgroup"

cat > "$stage/init" <<EOF
#!/bin/sh
# Qwen VM init. Kernel cmdline key=value params arrive as env vars: agent_mode, agent_exec, agent_strace,
# agent_rows, agent_cols, agent_term, qwen_ctx.
export PATH=/usr/local/bin:/usr/bin:/bin
AGENT_UID=$AGENT_UID
MODEL=/model/$QWEN_MODEL_FILE
EOF
cat >> "$stage/init" <<'EOF'
fail() { echo "AGENT-EXIT=init: $*"; reboot -f; }
# hidepid=invisible: the agent sees only its own processes, not init or the model server.
mount -t proc -o nosuid,nodev,noexec,hidepid=invisible proc /proc || fail "mount /proc"
mount -t sysfs -o ro,nosuid,nodev,noexec sys /sys || fail "mount /sys"
# The agent's cgroup, as in the agent VM: a runaway agent is killed as a group before the guest OOM killer
# has to choose between it and the model server, and init lives to report AGENT-EXIT and the denials.
mount -t cgroup2 -o nosuid,nodev,noexec cgroup2 /sys/fs/cgroup || fail "mount cgroup2"
echo "+memory +pids" > /sys/fs/cgroup/cgroup.subtree_control || fail "cgroup controllers"
mkdir /sys/fs/cgroup/agent || fail "cgroup agent"
echo 2048M > /sys/fs/cgroup/agent/memory.max || fail "cgroup memory.max"
echo 1 > /sys/fs/cgroup/agent/memory.oom.group || fail "cgroup oom.group"
echo 512 > /sys/fs/cgroup/agent/pids.max || fail "cgroup pids.max"
mount -o remount,nosuid,noexec /dev || fail "remount /dev"
chmod 0600 /dev/kmsg
mkdir -p /dev/pts && mount -t devpts -o nosuid,noexec,mode=620,ptmxmode=666 devpts /dev/pts || fail "mount /dev/pts"
# The only writable places, noexec unless agent_exec=1 (QWEN_EXEC=1 make qwen), as in the agent VM.
wx=noexec; [ "$agent_exec" = 1 ] && wx=exec
mount -t tmpfs -o nosuid,nodev,$wx,mode=1777,size=256m tmp /tmp || fail "mount /tmp"
mount -t ext4 -o nosuid,nodev,$wx /dev/vdb /home/agent || fail "mount scratch drive /dev/vdb"
# Root's own scratch space (the root fs is read-only): the model server's error output goes here.
mount -t tmpfs -o nosuid,nodev,noexec,mode=0700,size=16m run /run || fail "mount /run"
[ "$agent_exec" = 1 ] && { mount -o bind /bin/bash.real /bin/bash || fail "bind bash.real"; }
# The model: its own read-only drive, mounted read-only, nothing on it executable.
mount -t ext4 -o ro,nosuid,nodev,noexec /dev/vdd /model || fail "mount model drive /dev/vdd"
[ -r "$MODEL" ] || fail "no model at $MODEL"
hostname qwen
ip link set lo up || fail "loopback"
[ "$agent_mode" = headless ] && echo 1 > /proc/sys/kernel/printk

# Learning mode (agent_strace=1, image built with STRACE=1): root traces from outside the jails.
T=; TS=
if [ "$agent_strace" = 1 ]; then
  [ -x /usr/bin/strace ] || fail "agent_strace=1 but the image has no strace (STRACE=1 make qwen-rootfs)"
  T="/usr/bin/strace -f -qq -c -o /tmp/.strace-agent"; TS="/usr/bin/strace -f -qq -c -o /tmp/.strace-llama"
fi
export T

# The model server, as nobody in its own jail: it may bind TCP 8080 and nothing else, write nowhere, and
# (--mdwe) not make memory executable. It parses what the agent sends (HTTP, JSON, chat templates) in C++,
# so a bug there runs as nobody inside this jail, with the model file and the loopback port and no more.
# One slot with the whole context; no web interface, no slot or metrics endpoints, no built-in tools.
# Its log goes to a file only root can read (/run): the agent has no business reading the server's view of
# the conversation, and the console is the host's terminal. init prints the timing lines from it at the end.
# One thread fewer than the vCPUs. llama.cpp's threads work in step and wait for each other, so when one of
# them loses its CPU to another process the rest stall: with a thread on every vCPU and the agent's own
# process busy on one, generation ran at 0.7 tokens/s; with one vCPU left over, at 11 (measured in this
# guest, 6 vCPUs).
ncpu=$(( $(nproc) - 1 )); [ "$ncpu" -ge 1 ] || ncpu=1
$TS /bin/jail-exec --bind 8080 --mdwe --nproc 128 65534 /usr/local/bin/llama-server \
  -m "$MODEL" --host 127.0.0.1 --port 8080 -c "${qwen_ctx:-32768}" -np 1 -t "$ncpu" --jinja \
  --no-webui --no-slots > /run/llama-err 2>&1 &
llm=$!
echo "loading the model ($ncpu threads on $(nproc) vCPUs)..."
i=0; until wget -q -O /dev/null http://127.0.0.1:8080/health 2>/dev/null; do
  i=$((i+1))
  kill -0 $llm 2>/dev/null || { tail -n 5 /run/llama-err; fail "llama-server exited while loading the model"; }
  [ $i -gt 600 ] && fail "llama-server did not come up in 10 minutes"
  sleep 1
done

cd /home/agent
umask 077
# The agent's jail. OPENAI_API_KEY is a placeholder: the client refuses to start without one, and the server
# in the guest asks for none. There is no credential anywhere in this VM.
JAIL="/bin/agent-cgroup /bin/jail-exec --rw /home/agent --rw /tmp --connect 8080 $AGENT_UID"
set -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/agent USER=agent LOGNAME=agent SHELL=/bin/bash \
  TERM="${agent_term:-xterm-256color}" LANG=C.UTF-8 \
  OPENAI_BASE_URL=http://127.0.0.1:8080/v1 OPENAI_API_KEY=none-the-model-is-in-this-vm OPENAI_MODEL=qwen \
  QWEN_CODE_NO_RELAUNCH=1 \
  $JAIL
if [ "$agent_mode" = headless ]; then
  # The task drive (/dev/vdc), written fresh by the host each run: line 1 the approval mode, the rest the
  # task, NUL-padded. Root reads it here; the agent can't open the device.
  AGENT_APPROVAL="$(tr -d '\000' < /dev/vdc | sed -n 1p)"
  AGENT_TASK="$(tr -d '\000' < /dev/vdc | sed 1d)"
  [ -n "$AGENT_TASK" ] || fail "no task on /dev/vdc"
  case "$AGENT_APPROVAL" in plan|default|auto-edit|yolo) ;; *) fail "bad approval mode on /dev/vdc" ;; esac
  echo "AGENT-START"
  # Every line the agent prints is prefixed "| ", so none can pose as a marker run-qwen.sh reads from this
  # stream. Its fds 0-2 are a file and a pipe, never the console.
  set -o pipefail
  $T "$@" /usr/bin/env AGENT_TASK="$AGENT_TASK" AGENT_APPROVAL="$AGENT_APPROVAL" \
    /bin/bash.real -c 'qwen --approval-mode "$AGENT_APPROVAL" "$AGENT_TASK" 2>&1' \
    </dev/null 2>&1 | sed 's/^/| /'
  rc=$?; set +o pipefail
  echo; echo "AGENT-EXIT=$rc"
else
  export AGENT_UID wx
  setsid -c /bin/sh -c '
    [ -n "$agent_rows" ] && stty rows "$agent_rows" cols "$agent_cols"
    echo
    echo "qwen VM: kernel $(uname -r), uid $AGENT_UID, root fs read-only, /home/agent and /tmp $wx, no network"
    echo "run qwen. exit powers the VM off."
    echo
    exec $T "$@" /bin/bash.real -l' sh "$@" </dev/ttyS0 >/dev/ttyS0 2>&1 &
  wait $!
fi
# How fast the model was: llama-server's own per-request timing lines (numbers only, no prompt text).
echo "LLAMA-BEGIN"; grep -E 'print_timing: .*(prompt eval time|[^t] eval time|total time)' /run/llama-err | sed 's/^.*print_timing: //' | tail -n 60; echo "LLAMA-END"
echo "DENIALS-BEGIN"; dmesg | grep -E 'type=(1326|1423)' | tail -n 50; echo "DENIALS-END"
kill $llm 2>/dev/null
if [ -n "$T" ]; then
  for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = llama-server ] && kill ${p#/proc/}; done
  wait $llm
  for f in agent llama; do echo "STRACE-BEGIN $f"; cat /tmp/.strace-$f; echo "STRACE-END"; done
fi
reboot -f
EOF
chmod 755 "$stage/init"

img="$OUT/rootfs-qwen.ext4"
rm -f -- "$img"
fakeroot -- sh -c "chown -R 0:0 '$stage' && chmod -R go-w '$stage' && chmod 1777 '$stage/tmp' && /sbin/mkfs.ext4 -q -L qwen-root -d '$stage' '$img' ${size_mb}M"
echo "rootfs: $img (${size_mb} MB, Qwen Code $QWEN_CODE_VERSION on Node $NODE_VERSION, llama.cpp $LLAMA_CPP_TAG)"

# The model drive: one file on a filesystem sized to it, rebuilt only when the pinned model changes.
mimg="$OUT/qwen-model.ext4"
mstamp="$OUT/.qwen-model.sha256"
if [[ ! -f "$mimg" || "$(cat "$mstamp" 2>/dev/null)" != "$QWEN_MODEL_SHA256" ]]; then
  mstage="$WORK/qwen-model-stage"
  mkdir -p "$mstage"
  find "$mstage" -mindepth 1 -delete
  ln "$Q/$QWEN_MODEL_FILE" "$mstage/$QWEN_MODEL_FILE" 2>/dev/null || cp -- "$Q/$QWEN_MODEL_FILE" "$mstage/$QWEN_MODEL_FILE"
  msize=$(( $(stat -c %s "$Q/$QWEN_MODEL_FILE") / 1048576 + 192 ))
  rm -f -- "$mimg"
  fakeroot -- sh -c "chown -R 0:0 '$mstage' && chmod 444 '$mstage/$QWEN_MODEL_FILE' && /sbin/mkfs.ext4 -q -L qwen-model -m 0 -d '$mstage' '$mimg' ${msize}M"
  find "$mstage" -mindepth 1 -delete
  echo "$QWEN_MODEL_SHA256" > "$mstamp"
fi
echo "model:  $mimg ($QWEN_MODEL_FILE)"
