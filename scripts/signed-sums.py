#!/usr/bin/env python3
"""Read one file's sha256 out of a clearsigned checksum list (kernel.org's sha256sums.asc), from the signed
text only, and check the signature when gpg can.

  python3 -I scripts/signed-sums.py SUMS.asc NAME [FINGERPRINT]

Prints two lines: the signature status, then NAME's sha256. Exit 0 when the hash can be used (the status says
whether the signature was checked), 1 when it can't: the file is not one clearsigned message and nothing
else, NAME is not listed exactly once in the signed text, gpg says the signature is bad, or the signature is
good but its key is not FINGERPRINT (40 hex digits, the primary key's; fetch-kernel.sh passes
KERNEL_SIGNING_KEY from VERSION).

Why not grep: gpg --verify vouches for the text between the armor lines and for nothing else in the file. A
line added before the message or after the signature is still "in the file", and grep would return it
under a good signature. So the file must be exactly one signed message (anything outside it is an error),
the hash is taken from inside it, and when gpg reports a good signature the text gpg verified must be the
text read here.

Why FINGERPRINT: gpg calls a signature good when any key in the caller's keyring made it. A list signed by
some other key that happens to be there (a colleague's, a key imported for another project) is not
kernel.org's list, so with FINGERPRINT given only that key's signature counts, and another key's is refused.

A missing key (or no gpg) is not an error here: the status says "not verified", and the caller decides
(make fetch goes on, the pin in VERSION being the anchor; fetch-kernel.sh --pin stops, because it sets that
anchor). A BAD signature is an error, always: someone changed the list.
"""
import re
import shutil
import subprocess
import sys

BEGIN_MSG, BEGIN_SIG, END_SIG = ("-----BEGIN PGP SIGNED MESSAGE-----", "-----BEGIN PGP SIGNATURE-----",
                                 "-----END PGP SIGNATURE-----")


class Refused(Exception):
    pass


def signed_lines(data):
    """The signed text of a file that is one clearsigned message and nothing else, as a list of lines."""
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError:
        raise Refused("not ASCII")
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines or lines[0] != BEGIN_MSG:
        raise Refused(f"does not start with {BEGIN_MSG} (text before the signed message)")
    i = 1
    while i < len(lines) and lines[i] != "":       # armor headers (Hash: SHA256), then one empty line
        if not re.fullmatch(r"[A-Za-z]+: [A-Za-z0-9 ,.-]+", lines[i]):
            raise Refused("malformed armor header")
        i += 1
    body = []
    for i in range(i + 1, len(lines)):
        line = lines[i]
        if line == BEGIN_SIG:
            break
        if line.startswith("-"):                    # dash-escaped in a clearsigned message: "- " + the line
            if not line.startswith("- "):
                raise Refused("an armor line inside the signed text")
            line = line[2:]
        body.append(line)
    else:
        raise Refused("no signature block")
    if lines.count(END_SIG) != 1 or lines[-1] != END_SIG or END_SIG in lines[:i]:
        raise Refused("text after the signature, or more than one signature block")
    return body


def find(body, name):
    hits = [m.group(1) for m in (re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line) for line in body)
            if m and m.group(2) == name]
    if len(hits) != 1:
        raise Refused(f"{name} is listed {len(hits)} times in the signed text, expected once")
    return hits[0]


def gpg_status(path, body, want=None):
    """A description of the signature check. Raises Refused on a bad signature, and on a good one made by
    a key other than want (a primary key fingerprint) when want is given."""
    gpg = shutil.which("gpg")
    if not gpg:
        return "not checked (no gpg)"
    r = subprocess.run([gpg, "--batch", "--status-fd", "1", "--verify", path], capture_output=True, text=True)
    st = [line.split()[1:] for line in r.stdout.splitlines() if line.startswith("[GNUPG:] ")]
    words = {s[0] for s in st if s}
    if "BADSIG" in words:
        raise Refused("BAD signature (gpg --verify): the list was changed after it was signed")
    if r.returncode == 0 and "GOODSIG" in words and "VALIDSIG" in words and not words & {"ERRSIG", "EXPKEYSIG", "REVKEYSIG"}:
        # The text gpg verified must be the text this script read the hash from.
        d = subprocess.run([gpg, "--batch", "--decrypt", path], capture_output=True)
        if d.returncode != 0 or [x.rstrip() for x in d.stdout.decode("ascii", "replace").splitlines()] != [x.rstrip() for x in body]:
            raise Refused("the text gpg verified is not the text in the file's signed message")
        # VALIDSIG: the fingerprint of the key that signed (possibly a subkey), eight more fields, then the
        # primary key's fingerprint. An older gpg without the last field names the signing key only.
        valid = [s for s in st if s and s[0] == "VALIDSIG"]
        if len(valid) != 1 or len(valid[0]) < 2:
            raise Refused("gpg reported more than one signature, or none it names")
        fpr = (valid[0][10] if len(valid[0]) > 10 else valid[0][1]).upper()
        if want and fpr != want:
            raise Refused(f"good signature, but by key {fpr}, not the pinned {want}: this is not the list that key signs")
        return f"good signature, key {fpr}"
    why = "no public key" if "NO_PUBKEY" in words else "expired or revoked key" if words & {"EXPKEYSIG", "REVKEYSIG"} else "gpg could not check it"
    return f"not verified ({why}; gpg --locate-keys autosigner@kernel.org fetches the key)"


def main(argv):
    if len(argv) not in (3, 4) or (len(argv) == 4 and not re.fullmatch(r"[0-9A-Fa-f]{40}", argv[3])):
        sys.exit(__doc__.split("\n\n")[1])
    path, name, want = argv[1], argv[2], argv[3].upper() if len(argv) == 4 else None
    try:
        with open(path, "rb") as f:
            body = signed_lines(f.read(16 << 20))
        digest = find(body, name)
        status = gpg_status(path, body, want)
    except (Refused, OSError) as e:
        sys.exit(f"signed-sums: {path}: {e}")
    print(status)
    print(digest)


if __name__ == "__main__":
    main(sys.argv)
