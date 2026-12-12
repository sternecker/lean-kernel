# Kernel patches

`make fetch` applies every `*.patch` here, in name order, to the freshly extracted pinned tarball
(`scripts/fetch-kernel.sh`). The tree records the sha256 of the set it carries in
`work/linux-<version>/.lean-kernel-patched`; `make config` and `make build` refuse a tree whose set is not
the current one, and `make fetch` re-extracts a tree that carries another set instead of patching on top.
GNU `patch` applies them, or `git apply` when `patch` is not installed (RHEL 10's default).

Each patch starts with a header: what it changes, the upstream submission it comes from, why this build
needs it, and when to drop it. The rule for carrying one: an upstream fix (submitted or merged in a later
series) for something this build can observe, never a local invention. When the pinned kernel gains the
fix, `make fetch` fails to apply the patch; delete it then.

| Patch | Fixes | Upstream |
|---|---|---|
| (none) | | |

Dropped: `0001-x86-Kconfig-execmem-rox-with-strict-kernel-rwx.patch` (ITS thunk pages left
writable+executable with `MODULES=n`), carried for 6.18.65. The 6.18.67 tarball has the fix as the stable
backport of upstream commit ae3398a7da22 ("x86/Kconfig: Enable ROX also when STRICT_KERNEL_RWX is present"),
the same one-line change, so `make fetch` stopped applying the patch.

Adding one: save the upstream patch as `NNNN-<topic>.patch` with the header, check it applies
(`patch -p1 --dry-run -d work/linux-<version> < patches/NNNN-*.patch`), then `make fetch config build check`
and a boot test. Rebasing after a kernel bump: regenerate the hunk against the new tree, keep the header.
