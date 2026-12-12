#!/usr/bin/env bash
# Everything the Qwen VM (scripts/mkrootfs-qwen.sh, scripts/run-qwen.sh) is built from, fetched into
# work/qwen/ and accepted only if it matches the pins in VERSION:
#
#   Node.js      nodejs.org's linux-x64 tarball                NODE_VERSION, NODE_SHA256
#   Qwen Code    the npm registry's tarball (one bundle, no    QWEN_CODE_VERSION, QWEN_CODE_SHA512
#                dependencies to install; npm itself is never run)
#   llama.cpp    a git checkout at one commit, built here      LLAMA_CPP_TAG, LLAMA_CPP_COMMIT
#   the model    one GGUF file from Hugging Face, at one       QWEN_MODEL_REPO, QWEN_MODEL_REV,
#                revision of its repository                     QWEN_MODEL_FILE, QWEN_MODEL_SHA256
#
#   scripts/fetch-qwen.sh          fetch what is missing, verify all of it, build llama-server
#   scripts/fetch-qwen.sh --pin    for the versions named in VERSION, print the hash lines to paste. Each hash
#                                  is computed from the download here AND must equal what the publisher lists:
#                                  Node's SHASUMS256.txt.asc under a good signature by NODE_SIGNING_KEY, the npm
#                                  registry's integrity value, the tag's commit on GitHub, Hugging Face's LFS oid.
#
# What the publisher's list is worth differs. Node's is signed by a release key (the fingerprint is pinned and
# must also be in nodejs/node's README). The other three come from the same origin as the download, so they
# detect corruption and a half-done substitution, not a complete one: the pin in VERSION is the anchor, as
# for Firecracker. A model file is data, not code, but it is data a C++ parser reads (llama.cpp's GGUF
# loader), so it is pinned like code.
source "$(dirname "$0")/_env.sh"

Q="$WORK/qwen"
mkdir -p "$Q"
for v in NODE_VERSION QWEN_CODE_VERSION LLAMA_CPP_URL LLAMA_CPP_TAG QWEN_MODEL_REPO QWEN_MODEL_REV QWEN_MODEL_FILE NODE_SIGNING_KEY; do
  [[ -n "${!v:-}" ]] || die "VERSION has no $v"
done
# These go into URLs and file names.
[[ "$NODE_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "NODE_VERSION must look like v26.15.0"
[[ "$QWEN_CODE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "QWEN_CODE_VERSION must look like 0.29.10"
[[ "$LLAMA_CPP_TAG" =~ ^[A-Za-z0-9._-]+$ ]] || die "LLAMA_CPP_TAG has characters a tag name does not need"
[[ "$QWEN_MODEL_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die "QWEN_MODEL_REPO must look like Owner/Name"
[[ "$QWEN_MODEL_REV" =~ ^[0-9a-f]{40}$ ]] || die "QWEN_MODEL_REV must be a full commit id of the model repository"
[[ "$QWEN_MODEL_FILE" =~ ^[A-Za-z0-9._-]+\.gguf$ ]] || die "QWEN_MODEL_FILE must be a .gguf file name"
[[ "$NODE_SIGNING_KEY" =~ ^[0-9A-F]{40}$ ]] || die "NODE_SIGNING_KEY must be a 40-digit fingerprint"

node_name="node-$NODE_VERSION-linux-x64.tar.xz"
node_url="https://nodejs.org/dist/$NODE_VERSION"
qwen_name="qwen-code-$QWEN_CODE_VERSION.tgz"
qwen_url="https://registry.npmjs.org/@qwen-code/qwen-code/-/$qwen_name"
model_url="https://huggingface.co/$QWEN_MODEL_REPO/resolve/$QWEN_MODEL_REV/$QWEN_MODEL_FILE"
llama="$Q/llama.cpp"

# Downloads go to a .part file and move into place only once complete (and, outside --pin, verified).
get() { curl -fsSL --retry 2 "$@"; }
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
sha512_b64() { openssl dgst -sha512 -binary "$1" | base64 -w0; }

# fetch_pinned NAME URL KIND WANT: leave $Q/NAME in place only if its hash (KIND: sha256 or sha512) is WANT.
fetch_pinned() {
  local f="$Q/$1" url="$2" kind="$3" want="$4" got
  hash_of() { if [[ "$kind" == sha512 ]]; then sha512_b64 "$1"; else sha256_of "$1"; fi; }
  if [[ -f "$f" ]]; then
    [[ "$(hash_of "$f")" == "$want" ]] && return 0
    note "cached $1 does not match its pin; downloading it again"
    rm -f -- "$f"
  fi
  note "downloading $1"
  get -C - -o "$f.part" "$url" || die "download failed: $url"
  got="$(hash_of "$f.part")"
  [[ "$got" == "$want" ]] || { rm -f -- "$f.part"; die "$1 does not match its pin in VERSION (got $got)"; }
  mv -f -- "$f.part" "$f"
}

# Node's checksum list, clearsigned by the release's signer. The key lives in a keyring of its own
# (work/qwen/gnupg), fetched by fingerprint from nodejs/release-keys and imported only if the file holds
# exactly that key, so nothing here depends on or changes the caller's keyring.
node_signed_sum() {
  local home="$Q/gnupg" key="$Q/node-key.asc" sums="$Q/SHASUMS256-$NODE_VERSION.txt.asc" out fprs
  command -v gpg >/dev/null 2>&1 || die "--pin needs gpg to check Node's signed checksum list"
  mkdir -p "$home"; chmod 700 "$home"
  if ! GNUPGHOME="$home" gpg --batch --list-keys "$NODE_SIGNING_KEY" >/dev/null 2>&1; then
    get -o "$key.part" "https://raw.githubusercontent.com/nodejs/release-keys/main/keys/$NODE_SIGNING_KEY.asc" \
      || die "can't fetch the Node release key $NODE_SIGNING_KEY from nodejs/release-keys"
    fprs="$(GNUPGHOME="$home" gpg --batch --show-keys --with-colons "$key.part" 2>/dev/null | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}')"
    [[ "$fprs" == "$NODE_SIGNING_KEY" ]] || { rm -f -- "$key.part"; die "the fetched key file does not hold exactly the key $NODE_SIGNING_KEY"; }
    mv -f -- "$key.part" "$key"
    GNUPGHOME="$home" gpg --batch --quiet --import "$key" || die "gpg could not import the Node release key"
  fi
  get -o "$sums.part" "$node_url/SHASUMS256.txt.asc" || die "can't download $node_url/SHASUMS256.txt.asc"
  mv -f -- "$sums.part" "$sums"
  out="$(GNUPGHOME="$home" python3 -I "$ROOT/scripts/signed-sums.py" "$sums" "$node_name" "$NODE_SIGNING_KEY")" \
    || die "Node's SHASUMS256.txt.asc was refused (above)"
  [[ "${out%%$'\n'*}" == "good signature, key $NODE_SIGNING_KEY" ]] || die "Node's checksum list: ${out%%$'\n'*}"
  node_sum="${out##*$'\n'}"
  [[ "$node_sum" =~ ^[0-9a-f]{64}$ ]] || die "no usable hash for $node_name in Node's checksum list"
}

if [[ "${1:-}" == "--pin" ]]; then
  node_signed_sum
  get -o "$Q/$node_name.part" "$node_url/$node_name" || die "download failed: $node_url/$node_name"
  [[ "$(sha256_of "$Q/$node_name.part")" == "$node_sum" ]] || { rm -f -- "$Q/$node_name.part"; die "$node_name does not match Node's signed checksum list"; }
  mv -f -- "$Q/$node_name.part" "$Q/$node_name"

  integrity="$(get "https://registry.npmjs.org/@qwen-code/qwen-code/$QWEN_CODE_VERSION" | python3 -I -c '
import json, sys
print(json.load(sys.stdin)["dist"]["integrity"])')" || die "can't read the npm registry entry for @qwen-code/qwen-code $QWEN_CODE_VERSION"
  [[ "$integrity" == sha512-* ]] || die "the npm registry lists no sha512 integrity value for $QWEN_CODE_VERSION"
  get -o "$Q/$qwen_name.part" "$qwen_url" || die "download failed: $qwen_url"
  qwen_sum="$(sha512_b64 "$Q/$qwen_name.part")"
  [[ "sha512-$qwen_sum" == "$integrity" ]] || { rm -f -- "$Q/$qwen_name.part"; die "$qwen_name does not match the npm registry's integrity value"; }
  mv -f -- "$Q/$qwen_name.part" "$Q/$qwen_name"

  # The commit an annotated tag points at is listed as <tag>^{}; a lightweight tag has only the plain line.
  refs="$(git ls-remote "$LLAMA_CPP_URL" "refs/tags/$LLAMA_CPP_TAG" "refs/tags/$LLAMA_CPP_TAG^{}")" || die "can't list $LLAMA_CPP_URL"
  commit="$(awk '$2 ~ /\^\{\}$/ {print $1}' <<<"$refs")"; [[ -n "$commit" ]] || commit="$(awk 'NR==1{print $1}' <<<"$refs")"
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die "$LLAMA_CPP_URL has no tag $LLAMA_CPP_TAG"

  oid="$(get "https://huggingface.co/api/models/$QWEN_MODEL_REPO/tree/$QWEN_MODEL_REV" | python3 -I -c '
import json, sys
for f in json.load(sys.stdin):
    if f.get("path") == sys.argv[1]:
        print((f.get("lfs") or {}).get("oid", ""))' "$QWEN_MODEL_FILE")" || die "can't list $QWEN_MODEL_REPO at $QWEN_MODEL_REV"
  [[ "$oid" =~ ^[0-9a-f]{64}$ ]] || die "$QWEN_MODEL_REPO at $QWEN_MODEL_REV lists no sha256 for $QWEN_MODEL_FILE"
  if [[ ! -f "$Q/$QWEN_MODEL_FILE" || "$(sha256_of "$Q/$QWEN_MODEL_FILE")" != "$oid" ]]; then
    note "downloading $QWEN_MODEL_FILE (several GB)"
    get -C - -o "$Q/$QWEN_MODEL_FILE.part" "$model_url" || die "download failed: $model_url"
    [[ "$(sha256_of "$Q/$QWEN_MODEL_FILE.part")" == "$oid" ]] || { rm -f -- "$Q/$QWEN_MODEL_FILE.part"; die "$QWEN_MODEL_FILE does not match the sha256 Hugging Face lists"; }
    mv -f -- "$Q/$QWEN_MODEL_FILE.part" "$Q/$QWEN_MODEL_FILE"
  fi

  echo "Node $NODE_VERSION: signed checksum list, good signature by $NODE_SIGNING_KEY"
  echo "Qwen Code $QWEN_CODE_VERSION: matches the npm registry's integrity value (same origin as the tarball)"
  echo "llama.cpp $LLAMA_CPP_TAG: tag -> commit, as GitHub lists it (tags are not checked for a signature)"
  echo "model: matches the sha256 Hugging Face lists for the file at that revision (same origin as the file)"
  echo "put these in VERSION:"
  echo "NODE_SHA256=$node_sum"
  echo "QWEN_CODE_SHA512=$qwen_sum"
  echo "LLAMA_CPP_COMMIT=$commit"
  echo "QWEN_MODEL_SHA256=$oid"
  exit 0
fi

[[ "${NODE_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || die "VERSION has no NODE_SHA256; run scripts/fetch-qwen.sh --pin"
[[ "${QWEN_CODE_SHA512:-}" =~ ^[A-Za-z0-9+/]{86}==$ ]] || die "VERSION has no QWEN_CODE_SHA512; run scripts/fetch-qwen.sh --pin"
[[ "${LLAMA_CPP_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]] || die "VERSION has no LLAMA_CPP_COMMIT; run scripts/fetch-qwen.sh --pin"
[[ "${QWEN_MODEL_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || die "VERSION has no QWEN_MODEL_SHA256; run scripts/fetch-qwen.sh --pin"

fetch_pinned "$node_name" "$node_url/$node_name" sha256 "$NODE_SHA256"
fetch_pinned "$qwen_name" "$qwen_url" sha512 "$QWEN_CODE_SHA512"
fetch_pinned "$QWEN_MODEL_FILE" "$model_url" sha256 "$QWEN_MODEL_SHA256"
echo "$node_name, $qwen_name, $QWEN_MODEL_FILE: match their pins"

# llama.cpp at the pinned commit, like the hardening checker: code from the network that runs here (the build)
# and in the guest. The commit id is the check: git verifies every object against it.
command -v cmake >/dev/null 2>&1 || die "cmake is needed to build llama.cpp ($PKG_INSTALL cmake)"
command -v g++ >/dev/null 2>&1 || die "g++ is needed to build llama.cpp ($PKG_INSTALL g++)"
[[ -d "$llama/.git" ]] || git clone -q --filter=blob:none "$LLAMA_CPP_URL" "$llama"
if [[ "$(git -C "$llama" rev-parse HEAD)" != "$LLAMA_CPP_COMMIT" ]]; then
  git -C "$llama" cat-file -e "$LLAMA_CPP_COMMIT^{commit}" 2>/dev/null || git -C "$llama" fetch -q origin
  git -C "$llama" -c advice.detachedHead=false checkout -q --detach "$LLAMA_CPP_COMMIT"
fi
[[ "$(git -C "$llama" rev-parse HEAD)" == "$LLAMA_CPP_COMMIT" ]] || die "llama.cpp is not at LLAMA_CPP_COMMIT"
[[ -z "$(git -C "$llama" status --porcelain --untracked-files=no)" ]] || die "the llama.cpp checkout at $llama has local changes"
# Built for a fixed instruction set (AVX2, FMA, F16C, BMI2), not for this host's CPU: the guest sees the
# host's CPU, but the image should not change with the machine that built it. No libcurl: the server never
# downloads anything, and no OpenSSL: it listens on the guest's loopback only. Static llama libraries; libstdc++, libgomp and libc stay shared and are copied into
# the image by mkrootfs-qwen.sh.
server="$llama/build/bin/llama-server"
stamp="$llama/build/.supermax-built"
if [[ ! -x "$server" || "$(cat "$stamp" 2>/dev/null)" != "$LLAMA_CPP_COMMIT" ]]; then
  note "building llama-server ($LLAMA_CPP_TAG, ${LLAMA_CPP_COMMIT:0:12})"
  cmake -S "$llama" -B "$llama/build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=OFF \
    -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_SERVER=ON \
    -DGGML_NATIVE=OFF -DGGML_AVX=ON -DGGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON -DGGML_BMI2=ON \
    > "$Q/llama-cmake.log" 2>&1 || die "cmake failed; see $Q/llama-cmake.log"
  cmake --build "$llama/build" --target llama-server -j "$JOBS" > "$Q/llama-build.log" 2>&1 || die "llama-server build failed; see $Q/llama-build.log"
  echo "$LLAMA_CPP_COMMIT" > "$stamp"
fi
echo "llama-server: $server ($LLAMA_CPP_TAG)"
