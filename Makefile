# supermax: minimal hardened Firecracker guest kernel.
# Every target is a thin wrapper over scripts/; run the script directly for options.

.PHONY: all version distro deps fetch config build check syscalls rootfs run test agent-rootfs agent agent-test qwen-fetch qwen-rootfs qwen rust-fetch rust-rootfs rust rust-test sbom clean distclean

# Every step that needs no input and spends no tokens, in order; see scripts/all.sh (--vsock, --no-agent).
all:
	@scripts/all.sh

# The AI JAIL's version, the commit, and every pin in VERSION; paste it into a bug or security report.
version:
	@scripts/version.sh

# Which distro family (debian/rhel) the scripts detected; every target stops on an unsupported host.
distro:
	@scripts/distro-check.sh

deps:
	@scripts/deps-check.sh

fetch:
	@scripts/fetch-kernel.sh

config:
	@scripts/configure.sh

build:
	@scripts/build.sh

check:
	@scripts/check.sh

syscalls:
	@scripts/syscalls.sh

rootfs:
	@scripts/mkrootfs.sh

run:
	@scripts/run.sh

test:
	@scripts/test.sh

agent-rootfs:
	@scripts/mkrootfs-agent.sh

# Claude Code in a VM; see scripts/run-agent.sh (TASK='...' for headless).
agent:
	@scripts/run-agent.sh

# The agent VM's hardening, from inside the real agent image; no Claude Code, no tokens.
agent-test:
	@AGENT_SELFTEST=1 scripts/run-agent.sh

# The Qwen VM: a local Qwen model (llama.cpp) and Qwen Code, both inside the guest; no network, no proxy, no
# tokens. qwen-fetch downloads and verifies the four pinned inputs (several GB) and builds llama-server;
# qwen-rootfs builds the images; JAIL=0 make qwen runs it (TASK='...' for headless). See scripts/run-qwen.sh.
qwen-fetch:
	@scripts/fetch-qwen.sh

qwen-rootfs:
	@scripts/mkrootfs-qwen.sh

qwen:
	@scripts/run-qwen.sh

# The Rust agent VM: the agent image plus a pinned Rust toolchain and the host's C toolchain, exec on the
# agent's home and /tmp, and crates.io through a second host proxy (scripts/crates-proxy.py; read its header
# for what that channel lets in and out). rust-fetch downloads and verifies the toolchain; rust-rootfs builds
# out/rootfs-rust.ext4; make rust runs it like make agent (TASK='...' for headless); rust-test is its
# self-test (RUST_NET_TEST=1 also fetches a crate). After pulling this in: sudo scripts/jail-setup.sh.
rust-fetch:
	@scripts/fetch-rust.sh

rust-rootfs:
	@AGENT_PROFILE=rust scripts/mkrootfs-agent.sh

rust:
	@AGENT_PROFILE=rust scripts/run-agent.sh

rust-test:
	@AGENT_PROFILE=rust AGENT_SELFTEST=1 scripts/run-agent.sh

# SPDX + CycloneDX SBOM of the agent image (needs syft); see scripts/sbom.sh. Run after agent-rootfs.
sbom:
	@scripts/sbom.sh

clean:
	rm -rf out

distclean: clean
	rm -rf work bin
