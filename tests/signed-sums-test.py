#!/usr/bin/env python3
"""Tests for scripts/signed-sums.py: python3 -I tests/signed-sums-test.py

The structural cases need nothing. The signature cases make a throwaway key in a temporary GNUPGHOME and are
skipped where gpg is missing."""
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
script = os.path.join(here, "..", "scripts", "signed-sums.py")
fails = 0
NAME = "linux-6.18.65.tar.xz"
GOOD, EVIL = "a" * 64, "e" * 64
BODY = f"{'b' * 64}  linux-6.18.64.tar.xz\n{GOOD}  {NAME}\n{'c' * 64}  linux-6.18.65.tar.gz\n"
SIG = "-----BEGIN PGP SIGNATURE-----\n\niHUEARYKAB0WIQQ=\n=abcd\n-----END PGP SIGNATURE-----\n"
MSG = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
tmp = tempfile.mkdtemp(dir=os.environ.get("TMPDIR", "/tmp"))


def check(name, ok, detail=""):
    global fails
    if not ok:
        fails += 1
        print(f"FAIL {name} {detail}")


def run(text, name=NAME, env=None, key=()):
    p = os.path.join(tmp, "sums.asc")
    with open(p, "w") as f:
        f.write(text)
    r = subprocess.run([sys.executable, "-I", script, p, name, *key], capture_output=True, text=True, env=env)
    return r.returncode, r.stdout.splitlines(), r.stderr


# No gpg on PATH: the structure is checked, the signature reported as not checked.
nogpg = {"PATH": os.path.join(tmp, "empty")}
rc, out, err = run(MSG + BODY + SIG, env=nogpg)
check("well-formed list: hash from the signed text", rc == 0 and out[1:] == [GOOD] and "not checked" in out[0], (rc, out, err))
rc, out, _ = run(MSG + BODY.replace("  " + NAME, " *" + NAME) + SIG, env=nogpg)
check("binary-mode marker accepted", rc == 0 and out[1:] == [GOOD], out)
for what, text in [
    ("line before the signed message", f"{EVIL}  {NAME}\n" + MSG + BODY + SIG),
    ("line after the signature", MSG + BODY + SIG + f"{EVIL}  {NAME}\n"),
    ("the only copy is after the signature", MSG + BODY.replace(NAME, "other") + SIG + f"{EVIL}  {NAME}\n"),
    ("no armor at all", BODY),
    ("no signature block", MSG + BODY),
    ("listed twice in the signed text", MSG + BODY + f"{EVIL}  {NAME}\n" + SIG),
    ("not listed", MSG + BODY.replace(NAME, "other") + SIG),
    ("second signed message appended", MSG + BODY + SIG + MSG + f"{EVIL}  {NAME}\n" + SIG),
    ("armor line inside the signed text", MSG + BODY + "-----BEGIN PGP SIGNED MESSAGE-----\n" + SIG),
    ("hash too short", MSG + f"{'a' * 63}  {NAME}\n" + SIG),
    ("name is only a suffix", MSG + f"{GOOD}  x-{NAME}\n" + SIG),
    ("non-ASCII", MSG + BODY + "é\n" + SIG),
]:
    rc, out, err = run(text, env=nogpg)
    check(f"refused: {what}", rc == 1 and not out and "signed-sums:" in err, (rc, out, err))

OTHER = "0123456789ABCDEF0123456789ABCDEF01234567"
rc, out, err = run(MSG + BODY + SIG, env=nogpg, key=[OTHER])
check("pinned key, no gpg: still not checked, hash read", rc == 0 and out[1:] == [GOOD] and "not checked" in out[0], (rc, out, err))
for bad in ("632D3A06589DA6B1", OTHER + "0", "G" * 40, ""):
    rc, out, err = run(MSG + BODY + SIG, env=nogpg, key=[bad])
    check(f"a fingerprint that is not 40 hex digits is a usage error ({bad!r})", rc == 1 and not out, (rc, out, err))

gpg = shutil.which("gpg")
if not gpg:
    print("skip: no gpg, signature cases not run")
else:
    home = tempfile.mkdtemp(dir=tmp)
    os.chmod(home, 0o700)
    env = dict(os.environ, GNUPGHOME=home)
    g = lambda *a, **kw: subprocess.run([gpg, "--batch", "--quiet", *a], env=env, capture_output=True, **kw)
    r = g("--passphrase", "", "--quick-generate-key", "lean-kernel test <test@invalid>", "ed25519", "sign", "never")
    plain = os.path.join(tmp, "plain")
    open(plain, "w").write(BODY)
    signed = os.path.join(tmp, "signed.asc")
    r2 = g("--yes", "--output", signed, "--clearsign", plain)
    if r.returncode or r2.returncode:
        print("skip: could not make a test key:", (r.stderr or r2.stderr).decode().strip()[:200])
    else:
        text = open(signed).read()
        rc, out, err = run(text, env=env)
        check("good signature", rc == 0 and out[0].startswith("good signature, key ") and out[1] == GOOD, (rc, out, err))
        rc, out, err = run(text.replace(GOOD, EVIL), env=env)
        check("changed signed text: bad signature is fatal", rc == 1 and not out and "BAD signature" in err, (rc, out, err))
        rc, out, err = run(f"{EVIL}  {NAME}\n" + text, env=env)
        check("good signature does not cover a line before it", rc == 1 and not out, (rc, out, err))
        rc, out, err = run(text + f"{EVIL}  {NAME}\n", env=env)
        check("good signature does not cover a line after it", rc == 1 and not out, (rc, out, err))
        empty = tempfile.mkdtemp(dir=tmp)
        os.chmod(empty, 0o700)
        rc, out, err = run(text, env=dict(os.environ, GNUPGHOME=empty))
        check("no public key: hash still read, reported as not verified",
              rc == 0 and out[0].startswith("not verified (no public key") and out[1] == GOOD, (rc, out, err))
        # The pinned key: a good signature counts only from it. gpg alone accepts any key in the keyring.
        fpr = [x.split(":")[9] for x in g("--with-colons", "--list-keys").stdout.decode().splitlines() if x.startswith("fpr:")][0]
        rc, out, err = run(text, env=env, key=[fpr])
        check("pinned key: its good signature is accepted", rc == 0 and out == [f"good signature, key {fpr}", GOOD], (rc, out, err))
        rc, out, err = run(text, env=env, key=[fpr.lower()])
        check("pinned key: fingerprint case does not matter", rc == 0 and out == [f"good signature, key {fpr}", GOOD], (rc, out, err))
        rc, out, err = run(text, env=env, key=[OTHER])
        check("pinned key: a good signature by another key in the keyring is refused",
              rc == 1 and not out and "not the pinned" in err, (rc, out, err))
        rc, out, err = run(text.replace(GOOD, EVIL), env=env, key=[fpr])
        check("pinned key: bad signature still fatal", rc == 1 and not out and "BAD signature" in err, (rc, out, err))
        rc, out, err = run(text, env=dict(os.environ, GNUPGHOME=empty), key=[fpr])
        check("pinned key, not in the keyring: not verified", rc == 0 and out[0].startswith("not verified (no public key"), (rc, out, err))
        # Signed by a signing subkey: the pin names the primary key, which is what VERSION holds.
        r3 = g("--passphrase", "", "--quick-add-key", fpr, "ed25519", "sign", "never")
        r4 = g("--yes", "--output", signed, "--clearsign", plain)
        if r3.returncode or r4.returncode:
            print("skip: could not add a signing subkey:", (r3.stderr or r4.stderr).decode().strip()[:200])
        else:
            rc, out, err = run(open(signed).read(), env=env, key=[fpr])
            st = subprocess.run([gpg, "--batch", "--status-fd", "1", "--verify", signed], env=env, capture_output=True, text=True).stdout
            by_subkey = any(x.split()[1:3][-1:] != [fpr] for x in st.splitlines() if x.startswith("[GNUPG:] VALIDSIG"))
            check("pinned key: a signature by its subkey is accepted as the primary's",
                  by_subkey and rc == 0 and out == [f"good signature, key {fpr}", GOOD], (by_subkey, rc, out, err))
        subprocess.run(["gpgconf", "--kill", "all"], env=env, capture_output=True)
shutil.rmtree(tmp, ignore_errors=True)
print("signed-sums:", "FAIL" if fails else "ok", f"({fails} failures)")
sys.exit(1 if fails else 0)
