"""ades-sign: sign ADES PSV files, verify their signatures and make keys (X-ADES-SIG, SPEC.md)."""

import argparse
import datetime
import getpass
import json
import os
import sys
from pathlib import Path

from . import core
from .version import __version__

LIFETIME = 2  # years: a new key expires on the same date two years after it is made, by default


def main(argv=None):
    p = argparse.ArgumentParser(prog="ades-sign", description=__doc__)
    p.add_argument("--version", action="version", version=f"ades-sign {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("sign", help="sign an ADES PSV file")
    s.add_argument("psv", help="the file to sign")
    s.add_argument("out", help="write the signed file here (it may be the same file)")
    s.add_argument("-k", "--key", action="append", required=True, metavar="KEYFILE",
                   help=f"a private key (PEM; repeat for more signatures); the passphrase of an encrypted key comes "
                        f"from {core.PASSPHRASE}, or is asked for")  # fmt: skip
    s.add_argument("--claim", action="append", default=[], metavar="TOKEN",
                   help="what the signature vouches for, signed with it (repeat for more claims); every signature "
                        "also signs the time it is made")  # fmt: skip
    s.add_argument("--keylist", help="a key list: warn if a key is not a current key of it")

    v = sub.add_parser("verify", help="check the signatures of ADES PSV files")
    v.add_argument("psv", nargs="+", help="signed ADES PSV files")
    v.add_argument("--keylist", required=True, help="the key list (JSON) whose keys are trusted")
    v.add_argument("--policy", help="a JSON file naming the signatures required (default: one by any current key)")

    k = sub.add_parser("keygen", help="make a new key and print its entry for a key list")
    k.add_argument("out", help="write the private key here (a new file)")
    k.add_argument("--name", required=True, help="the key's name in the key list, e.g. example-2026a")
    k.add_argument("--role", required=True, help="its role in the key list: who signs with it")
    k.add_argument(
        "--alg", choices=core.ALGORITHMS, default=core.COMPOSITE, help="its algorithm (default: %(default)s)"
    )
    k.add_argument("--expires", default=in_years(LIFETIME), help="the date it expires (default: in two years)")
    k.add_argument("--no-passphrase", action="store_true",
                   help=f"write the key unencrypted (otherwise the passphrase comes from {core.PASSPHRASE}, or is "
                        "asked for)")  # fmt: skip

    a = p.parse_args(argv)
    try:
        return {"sign": sign, "verify": verify, "keygen": keygen}[a.command](a)
    except OSError as e:
        return fail(f"{e.filename}: {e.strerror}")
    except ValueError as e:  # a malformed file, a bad key list or policy, a wrong passphrase
        return fail(str(e))


def fail(message):
    print(f"ades-sign: {core.printable(message)}", file=sys.stderr)
    return 2


def sign(a):
    if a.out == "-":
        return fail("sign: give a file to write, not '-'")
    claims = core.checked_attrs({"claims": " ".join(a.claim)} if a.claim else {})  # before asking for a passphrase
    keys = private_keys(a.key)
    listed = core.load_keylist(a.keylist) if a.keylist else None
    for key in keys if listed is not None else []:
        if key.fingerprint not in listed or not core.current(listed[key.fingerprint]):
            print(f"WARNING: key {key.fingerprint} is not a current key of {a.keylist}", file=sys.stderr)
    attrs = {"time": f"{datetime.datetime.now(datetime.UTC):%Y-%m-%dT%H:%M:%SZ}", **claims}
    Path(a.out).write_bytes(core.sign(Path(a.psv).read_bytes(), keys, attrs))
    return 0


def verify(a):
    keylist = core.load_keylist(a.keylist)
    policy = core.load_policy(a.policy) if a.policy else core.DEFAULT_POLICY
    ok = True
    for path in a.psv:
        result = core.verify(Path(path).read_bytes(), keylist, policy)
        ok &= result.valid
        print(f"{core.printable(path)}: {'VALID' if result.valid else 'INVALID'}")
        for line in result.report():
            print(f"  {line}")
    return 0 if ok else 1


def keygen(a):
    if not core.iso_date(a.expires) or a.expires <= core.utc_today():
        return fail(f"keygen: --expires {a.expires}: not a date (YYYY-MM-DD) after today")
    password = passphrase(ask=not a.no_passphrase, confirm=True)
    if a.no_passphrase:
        password = None
    elif password is None:
        return fail(f"keygen: no passphrase: set {core.PASSPHRASE}, run at a terminal, or give --no-passphrase")
    key = core.new_key(a.out, a.alg, password)
    print(json.dumps(core.key_entry(key, a.name, a.role, a.expires), indent=2))
    print(f"fingerprint: {key.fingerprint}", file=sys.stderr)
    return 0


def private_keys(paths):
    """The PrivateKeys in files: if any is encrypted, with the passphrase (passphrase()). Warns of any that is not
    encrypted. For tools that sign, such as this one."""
    password = passphrase(ask=any(core.encrypted_file(p) for p in paths))
    keys = [core.load_private(p, password) for p in paths]
    for path, key in zip(paths, keys, strict=True):
        if not key.encrypted:
            print(f"WARNING: {path}: the private key is not encrypted", file=sys.stderr)
    return keys


def passphrase(ask, confirm=False):
    """The passphrase of private keys: from ADES_SIGN_PASSPHRASE, which is taken out of the environment so that no
    process started later inherits it; if that is not set and ask, asked for at a terminal; or None."""
    password = os.environ.pop(core.PASSPHRASE, None)
    if password is not None or not ask or not sys.stdin.isatty():
        return password or None
    password = getpass.getpass("passphrase: ")
    if confirm and getpass.getpass("passphrase, again: ") != password:
        raise ValueError("the passphrases differ")
    return password or None


def in_years(n):
    """The date n years from today (UTC), ISO 8601; 28 February for 29 February."""
    today = datetime.datetime.now(datetime.UTC).date()
    return today.replace(year=today.year + n, day=min(today.day, 28 if today.month == 2 else 31)).isoformat()


if __name__ == "__main__":
    sys.exit(main())
