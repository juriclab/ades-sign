"""ades-sign: sign ADES PSV files, verify their signatures, find the scope a file implies, and make keys
(X-ADES-SIG, SPEC.md)."""

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import core, keylist, observations, registry, signing, verification
from .version import __version__

LIFETIME = keylist.LIFETIME  # years: a new key expires on the same date this long after it is made, by default


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        return {"sign": sign, "verify": check, "scope": scope, "keygen": keygen}[a.command](a)
    except OSError as e:
        return fail(f"{e.filename}: {e.strerror}")
    except ValueError as e:  # a malformed file, a bad key list or policy, a refused list, a wrong passphrase
        return fail(str(e))


def parser():
    p = argparse.ArgumentParser(prog="ades-sign", description=__doc__)
    p.add_argument("--version", action="version", version=f"ades-sign {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("sign", help="sign an ADES PSV file, after checking what the signature will vouch for")
    s.add_argument("psv", help="the file to sign")
    s.add_argument("out", help="write the signed file here (it may be the same file)")
    s.add_argument("-k", "--key", action="append", required=True, metavar="KEYFILE",
                   help=f"a private key (PEM; repeat for more signatures); the passphrase of an encrypted key comes "
                        f"from {core.PASSPHRASE}, or is asked for")  # fmt: skip
    s.add_argument("--claim", action="append", default=[], metavar="TOKEN",
                   help="what the signature vouches for (repeat for more claims); every signature also signs the "
                        "time it is made")  # fmt: skip
    s.add_argument(
        "--scope",
        help="the observations it vouches for: stations and stations/programs, separated by "
        "spaces (X05 W84/10), or auto (what the file implies and the signer is granted)",
    )
    s.add_argument("--dry-run", action="store_true", help="check, print what it would vouch for, sign nothing")
    s.add_argument(
        "--force",
        action="store_true",
        help="sign despite a refusal (a scope not granted, say, before the grant is made), with a warning",
    )
    lists(s)

    v = sub.add_parser("verify", help="check the signatures of ADES PSV files")
    v.add_argument("psv", nargs="+", help="signed ADES PSV files")
    v.add_argument("--policy", help="a JSON file naming the claims required (without one: a report, no verdict)")
    v.add_argument("--json", action="store_true", help="print the result as JSON")
    lists(v)

    c = sub.add_parser("scope", help="print the scope an ADES PSV file implies: its stations and programs")
    c.add_argument("psv", help="an ADES PSV file")
    c.add_argument("--offline", action="store_true", help="use only the cached list of program codes")
    c.add_argument("--json", action="store_true", help="print the result as JSON")

    k = sub.add_parser("keygen", help="make a new key and print its entry for the registry's keys.yaml")
    k.add_argument("out", help="write the private key here (a new file)")
    k.add_argument("--json", action="store_true", help="print its entry for a key list of your own, as JSON")
    k.add_argument("--name", required=True, help="the key's name: its signer's, a hyphen, more (example-2026a)")
    k.add_argument("--signer", required=True, help="its signer in the key list (example)")
    k.add_argument(
        "--alg", choices=core.ALGORITHMS, default=core.COMPOSITE, help="its algorithm (default: %(default)s)"
    )
    k.add_argument("--expires", default=keylist.in_years(core.utc_today(), LIFETIME),
                   help="the date it expires (default and latest: in two years)")  # fmt: skip
    k.add_argument("--no-passphrase", action="store_true",
                   help=f"write the key unencrypted (otherwise the passphrase comes from {core.PASSPHRASE}, or is "
                        "asked for)")  # fmt: skip
    return p


def lists(p):
    p.add_argument("--keylist", help="a key list (JSON) to trust as given, instead of the registry's")
    p.add_argument("--offline", action="store_true", help="fetch nothing: use the cached lists")


def fail(message):
    print(f"ades-sign: {core.printable(message)}", file=sys.stderr)
    return 2


def warn(message):
    print(f"WARNING: {core.printable(message)}", file=sys.stderr)


def refused(message):
    print(f"refused: {core.printable(message)}", file=sys.stderr)


# Key lists


def obtain(a, now, want=()):
    """(the KeyList to use, where it came from): --keylist, or the registry's (fetched as the rules say)."""
    if a.keylist:
        return keylist.load(a.keylist, now), a.keylist
    keys, warnings = registry.keys(now, a.offline, want)
    for w in warnings:
        warn(w)
    url = registry.registry_url()
    shown = "the registry" if url.startswith(registry.REGISTRY) else url
    return keys, f"{shown} (updated {keys.updated})"


def fingerprints(data):
    """The fingerprints of a file's signatures (none if it is malformed: verify says so)."""
    try:
        return {fp for fp, *_ in core.parse(data)[2].values()}
    except core.Malformed:
        return set()


# sign


def sign(a):
    if a.out == "-":
        return fail("sign: give a file to write, not '-'")
    if a.claim and not a.scope:
        return fail("sign: give --scope (the observations the claims vouch for), or --scope auto")
    wanted_scope = "auto" if a.scope == "auto" else (a.scope or "").split()
    core.attribute_lines({"claims": a.claim} | ({"scope": wanted_scope} if wanted_scope not in ("auto", []) else {}))
    data = Path(a.psv).read_bytes()
    keys = private_keys(a.key)
    now = core.utc_now()
    trusted, _ = obtain(a, now, {k.fingerprint for k in keys} | fingerprints(data))
    progs = program_index(a, data, wanted_scope, now)
    plans = [signing.planned(data, k.fingerprint, trusted, a.claim, wanted_scope, progs, now) for k in keys]
    for key, plan in zip(keys, plans, strict=True):
        show_plan(key, plan, trusted, a.force)
    if not all(p.allowed(a.force) for p in plans):
        return fail(
            "sign: refused; nothing signed" + ("" if a.force else " (--force overrides a refusal of steps 2-4)")
        )
    if a.dry_run:
        return 0
    for key, plan in zip(keys, plans, strict=True):
        attrs = {"time": now, "claims": a.claim} | ({"scope": list(plan.scope)} if plan.scope else {})
        data = core.sign(data, [key], attrs)
    Path(a.out).write_bytes(data)
    return 0


def program_index(a, data, wanted_scope, now):
    """The MPC's list of program codes, indexed, if the scope needs programs looked up; else None."""
    if wanted_scope != "auto" and not any("/" in i for i in wanted_scope):
        return None
    try:
        obs = observations.read(data)
    except core.Malformed:
        return None
    want = signing.wanted(obs)
    if not want:
        return None
    found, warnings = registry.programs(now, a.offline, want)
    for w in warnings:
        warn(w)
    return signing.index(found) if found is not None else None


def show_plan(key, plan, trusted, force):
    entry = trusted.get(key.fingerprint)
    print(f"key {entry['name'] if entry else key.fingerprint} ({plan.signer or 'not in the key list'}): "
          f"scope {' '.join(plan.scope) or '(none)'}")  # fmt: skip
    for item, why in plan.left_out.items():
        print(f"  left out: {item} ({why})")
    for claim, lines in plan.vouches.items():
        print(f"  vouches for: {claim}: {len(lines)} observation{'s' * (len(lines) != 1)}"
              + (f", lines {', '.join(map(str, lines))}" if lines else ""))  # fmt: skip
    for w in plan.warnings:
        warn(w)
    for r in plan.fatal:
        refused(r)
    for r in plan.refusals:
        (warn if force else refused)(r)


# verify


def check(a):
    now = core.utc_now()
    files = {path: Path(path).read_bytes() for path in a.psv}
    trusted, source = obtain(a, now, set().union(*map(fingerprints, files.values())))
    policy = verification.load_policy(a.policy) if a.policy else None
    results = {path: verification.verify(data, trusted, policy, now) for path, data in files.items()}
    if a.json:
        print(json.dumps({"keylist": source, "files": [{"file": p, **r.as_json()} for p, r in results.items()]},
                         indent=2))  # fmt: skip
    else:
        print(f"key list: {core.printable(source)}")
        for path, r in results.items():
            verdict = "INVALID" if r.error else {True: "VALID", False: "INVALID", None: "REPORT"}[r.valid]
            print(f"{core.printable(path)}: {verdict}")
            for line in r.report():
                print(f"  {line}")
    return 1 if any(r.error or r.valid is False for r in results.values()) else 0


# scope


def scope(a):
    data = Path(a.psv).read_bytes()
    core.parse(data)
    obs = observations.read(data)
    found, warnings = registry.programs(core.utc_now(), a.offline, signing.wanted(obs))
    for w in warnings:
        warn(w)
    implied = signing.implied(obs, signing.index(found) if found is not None else None)
    if a.json:
        print(json.dumps({"scope": list(implied.items), "bare": implied.bare}, indent=2))
        return 0
    print(" ".join(implied.items))
    for station, why in implied.bare.items():
        print(f"  {station}: bare ({why})")
    return 0


# keygen


def keygen(a):
    latest = keylist.in_years(core.utc_today(), LIFETIME)
    if not core.iso_date(a.expires) or not core.utc_today() < a.expires <= latest:
        return fail(f"keygen: --expires {a.expires}: not a date (YYYY-MM-DD) after today, and at most {LIFETIME} "
                    "years ahead")  # fmt: skip
    if not keylist.SIGNER.fullmatch(a.signer) or not a.name.startswith(a.signer + "-"):
        return fail(f"keygen: --signer {a.signer}, --name {a.name}: not a signer (a-z, 0-9, -) and a name that "
                    "starts with it and a hyphen")  # fmt: skip
    password = passphrase(ask=not a.no_passphrase, confirm=True)
    if a.no_passphrase:
        password = None
    elif password is None:
        return fail(f"keygen: no passphrase: set {core.PASSPHRASE}, run at a terminal, or give --no-passphrase")
    key = core.new_key(a.out, a.alg, password)
    e = keylist.entry(key, a.name, a.signer, a.expires)
    print(json.dumps(e, indent=2) if a.json else registry_entry(e), end="\n" if a.json else "")
    print(f"fingerprint: {key.fingerprint}", file=sys.stderr)
    if a.json:
        print("Add the entry to your key list, with its added and active times.", file=sys.stderr)
    else:
        print(f"Add the entry at the end of signers/{a.signer}/keys.yaml in the registry, by pull request (its CI "
              "sets added and active).", file=sys.stderr)  # fmt: skip
    return 0


def registry_entry(e):
    """A key's entry in the registry's keys.yaml, indented to add at the end of its list."""
    public = "".join(f"      {line}\n" for line in e["public"].splitlines())
    return f"  - name: {e['name']}\n    alg: {e['alg']}\n    public: |\n{public}    expires: {e['expires']}\n"


def private_keys(paths):
    """The PrivateKeys in files: if any is encrypted, with the passphrase (passphrase()). Warns of any that is not
    encrypted. For tools that sign, such as this one."""
    password = passphrase(ask=any(core.encrypted_file(p) for p in paths))
    keys = [core.load_private(p, password) for p in paths]
    for path, key in zip(paths, keys, strict=True):
        if not key.encrypted:
            warn(f"{path}: the private key is not encrypted")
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


if __name__ == "__main__":
    sys.exit(main())
