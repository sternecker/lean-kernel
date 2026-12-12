#!/usr/bin/env bash
# The Rust toolchain for the Rust agent image (AGENT_PROFILE=rust scripts/mkrootfs-agent.sh, make rust-rootfs):
# rust-lang.org's standalone installer tarball for x86_64-unknown-linux-gnu, fetched into work/rust/ and
# accepted only if it matches RUST_SHA256 in VERSION. Its install.sh is never run: the components the image
# uses (rustc, cargo, the standard library, clippy, rustfmt) are unpacked as files into
# work/rust/<version>/sysroot, and the documentation and the other components stay in the tarball.
#
#   scripts/fetch-rust.sh                 fetch what is missing, verify it, unpack it
#   scripts/fetch-rust.sh --pin <version> download <version> and its detached signature, and print the VERSION
#                                         lines only under a good signature by RUST_SIGNING_KEY
#
# What --pin establishes: the tarball is the one the Rust release key signed. The key is fetched from
# static.rust-lang.org (the same origin as the tarball) into a keyring of its own (work/rust/gnupg) and imported
# only if the file holds exactly the key whose fingerprint VERSION pins, so the anchor is that fingerprint,
# not the download: compare it with https://www.rust-lang.org/tools/install ("Other installation methods")
# before changing it. Without --pin nothing is signed-checked again: the sha256 in VERSION is the anchor, as
# for every other pin.
source "$(dirname "$0")/_env.sh"

R="$WORK/rust"
target=x86_64-unknown-linux-gnu
dist="https://static.rust-lang.org/dist"
components=(rustc cargo "rust-std-$target" clippy-preview rustfmt-preview)
get() { curl -fsSL --retry 2 "$@"; }
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
[[ "${RUST_SIGNING_KEY:-}" =~ ^[0-9A-F]{40}$ ]] || die "VERSION has no RUST_SIGNING_KEY (a 40-digit fingerprint)"
mkdir -p "$R"

# good_signature FILE SIG: a detached signature over FILE that gpg calls good, made by the pinned key (its
# primary fingerprint, whichever subkey signed) and by nothing else.
good_signature() {
  local home="$R/gnupg" key="$R/rust-key.asc" fprs st
  command -v gpg >/dev/null 2>&1 || die "--pin needs gpg to check the release signature ($PKG_INSTALL $(pkg gnupg gnupg2))"
  mkdir -p "$home"; chmod 700 "$home"
  if ! GNUPGHOME="$home" gpg --batch --list-keys "$RUST_SIGNING_KEY" >/dev/null 2>&1; then
    get -o "$key.part" "https://static.rust-lang.org/rust-key.gpg.ascii" || die "can't fetch the Rust release key"
    fprs="$(GNUPGHOME="$home" gpg --batch --show-keys --with-colons "$key.part" 2>/dev/null | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}')"
    [[ "$fprs" == "$RUST_SIGNING_KEY" ]] || { rm -f -- "$key.part"; die "the fetched key file does not hold exactly the key $RUST_SIGNING_KEY"; }
    mv -f -- "$key.part" "$key"
    GNUPGHOME="$home" gpg --batch --quiet --import "$key" || die "gpg could not import the Rust release key"
  fi
  st="$(GNUPGHOME="$home" gpg --batch --status-fd 1 --verify "$2" "$1" 2>/dev/null)" || return 1
  grep -q '^\[GNUPG:\] GOODSIG ' <<<"$st" || return 1
  grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG) ' <<<"$st" && return 1
  # VALIDSIG: the signing (sub)key's fingerprint, eight more fields, then the primary key's. Exactly one.
  [[ "$(awk '$2 == "VALIDSIG" { print $12 }' <<<"$st")" == "$RUST_SIGNING_KEY" ]]
}

if [[ "${1:-}" == "--pin" ]]; then
  v="${2:?usage: $0 --pin <version>}"
  # The version goes into URLs and file names.
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must look like 1.100.1, not '$v'"
  name="rust-$v-$target.tar.xz"
  get -o "$R/$name.asc.part" "$dist/$name.asc" || die "can't download $dist/$name.asc (not a released version?)"
  note "downloading $name"
  get -o "$R/$name.part" "$dist/$name" || die "download failed: $dist/$name"
  good_signature "$R/$name.part" "$R/$name.asc.part" \
    || { rm -f -- "$R/$name.part" "$R/$name.asc.part"; die "$name: no good signature by the pinned key $RUST_SIGNING_KEY; nothing to pin"; }
  mv -f -- "$R/$name.asc.part" "$R/$name.asc"
  mv -f -- "$R/$name.part" "$R/$name"
  echo "Rust $v: good signature by $RUST_SIGNING_KEY"
  echo "put these in VERSION:"
  echo "RUST_VERSION=$v"
  echo "RUST_SHA256=$(sha256_of "$R/$name")"
  exit 0
fi

[[ "${RUST_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "VERSION has no RUST_VERSION; run scripts/fetch-rust.sh --pin <version>"
[[ "${RUST_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || die "VERSION has no RUST_SHA256; run scripts/fetch-rust.sh --pin $RUST_VERSION"
name="rust-$RUST_VERSION-$target.tar.xz"
tb="$R/$name"
if [[ -f "$tb" && "$(sha256_of "$tb")" != "$RUST_SHA256" ]]; then
  note "cached $name does not match its pin; downloading it again"
  rm -f -- "$tb"
fi
if [[ ! -f "$tb" ]]; then
  note "downloading $name"
  get -o "$tb.part" "$dist/$name" || die "download failed: $dist/$name"
  got="$(sha256_of "$tb.part")"
  [[ "$got" == "$RUST_SHA256" ]] || { rm -f -- "$tb.part"; die "$name does not match RUST_SHA256 in VERSION (got $got)"; }
  mv -f -- "$tb.part" "$tb"
fi

# Unpacked once per pin. Each component is a directory of the tarball whose contents (bin/, lib/, libexec/,
# share/) are the files its install.sh would copy under the prefix, plus manifest.in, which lists them.
sysroot="$R/$RUST_VERSION/sysroot"
stamp="$R/$RUST_VERSION/.supermax-unpacked"
if [[ ! -x "$sysroot/bin/rustc" || "$(cat "$stamp" 2>/dev/null)" != "$RUST_SHA256" ]]; then
  note "unpacking Rust $RUST_VERSION (${components[*]})"
  [[ "$sysroot" == "$WORK/rust/$RUST_VERSION/sysroot" ]] || die "unexpected sysroot path"
  rm -rf -- "$sysroot"
  mkdir -p "$sysroot"
  top="rust-$RUST_VERSION-$target"
  tar -xJf "$tb" -C "$sysroot" --strip-components=2 --no-same-owner \
    --exclude="$top/*/manifest.in" --exclude="$top/*/share/doc" --exclude="$top/*/share/man" \
    "${components[@]/#/$top/}" || die "could not unpack $name"
  for b in rustc cargo rustdoc cargo-clippy rustfmt; do [[ -x "$sysroot/bin/$b" ]] || die "$name has no bin/$b"; done
  echo "$RUST_SHA256" > "$stamp"
fi
echo "rust: $sysroot ($("$sysroot/bin/rustc" --version))"
