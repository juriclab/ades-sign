"""ades-sign: sign ADES PSV files, verify their signatures and make keys (X-ADES-SIG, SPEC.md)."""

import argparse
import datetime
import json
import sys
from pathlib import Path

from . import core
from .version import __version__

LIFETIME = datetime.timedelta(days=730)  # a new key expires two years after it is made, by default


def main(argv=None):
    p = argparse.ArgumentParser(prog="ades-sign", description=__doc__)
    p.add_argument("--version", action="version", version=f"ades-sign {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("sign", help="sign an ADES PSV file")
    s.add_argument("psv", help="the file to sign")
    s.add_argument("out", help="write the signed file here (it may be the same file)")
    s.add_argument("-k", "--key", action="append", required=True, metavar="KEYFILE",
                   help=f"a private key (PEM; repeat for more signatures; the passphrase of an encrypted key from "
                        f"{core.PASSPHRASE})")  # fmt: skip
    s.add_argument("--keys", help="a key list: warn if a key is not a current key of it")

    v = sub.add_parser("verify", help="check the signatures of ADES PSV files")
    v.add_argument("psv", nargs="+", help="signed ADES PSV files")
    v.add_argument("--keys", required=True, help="the key list (JSON) whose keys are trusted")
    v.add_argument("--policy", help="a JSON file naming the signatures required (default: one by any current key)")

    k = sub.add_parser("keygen", help="make a new key and print its entry for a key list")
    k.add_argument("name", help="the key's name in the key list, e.g. example-2026a")
    k.add_argument("alg", choices=list(core.ALGS), help="its algorithm")
    k.add_argument("out", help=f"write the private key here (a new file; encrypted if {core.PASSPHRASE} is set)")
    k.add_argument("--role", required=True, help="its role in the key list: who signs with it")
    expires = (datetime.datetime.now(datetime.UTC).date() + LIFETIME).isoformat()
    k.add_argument("--expires", default=expires, help="the date it expires, YYYY-MM-DD (default: in two years)")

    a = p.parse_args(argv)
    return {"sign": sign, "verify": verify, "keygen": keygen}[a.command](p, a)


def sign(p, a):
    password = core.passphrase()
    try:
        keys = [core.load_private(k, password) for k in a.key]
        listed = core.keyring(a.keys) if a.keys else None
    except (TypeError, ValueError) as e:  # no passphrase, a wrong one, or a bad key list
        p.error(str(e))
    for k in a.key:
        if core.unencrypted(k):
            print(f"ades-sign: WARNING: {k}: the private key is not encrypted", file=sys.stderr)
    for fp in core.unlisted(keys, listed) if listed is not None else []:
        print(f"ades-sign: WARNING: key {fp} is not a current key of {a.keys}", file=sys.stderr)
    try:
        signed = core.sign(Path(a.psv).read_bytes(), keys)
    except core.Malformed as e:
        print(f"ades-sign: {a.psv}: {e}", file=sys.stderr)
        return 2
    Path(a.out).write_bytes(signed)
    return 0


def verify(p, a):
    try:
        keys = core.keyring(a.keys)
        policy = core.load_policy(a.policy) if a.policy else core.POLICY
    except ValueError as e:
        p.error(str(e))
    ok = True
    for path in a.psv:
        valid, report = core.verify(Path(path).read_bytes(), keys, policy)
        ok &= valid
        print(f"{core.printable(path)}: {'VALID' if valid else 'INVALID'}")
        for line in report:
            print(f"  {line}")
    return 0 if ok else 1


def keygen(p, a):
    if not core.iso_date(a.expires):
        p.error(f"--expires {a.expires}: not a date (YYYY-MM-DD)")
    password = core.passphrase()
    if password is None:
        print(f"ades-sign: WARNING: {a.out} is not encrypted ({core.PASSPHRASE} is not set)", file=sys.stderr)
    private = core.new_key(a.alg, a.out, password)
    print(json.dumps(core.key_entry(a.name, a.role, private, a.expires), indent=2))
    public = [k.public_key() for k in core.ordered(private)]
    print(f"fingerprint: {core.fingerprint(core.spki(public))}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
