"""Key lists (SPEC.md, Keys): the keys a verifier trusts, their signers, and what each signer is granted."""

import base64
import datetime
import json
import re
from dataclasses import dataclass

from . import core

FORMAT = 1  # the key list format this package reads
STATION = r"[A-Za-z0-9]{3,4}"
PROGRAM = r"[A-Za-z0-9]{2}"
ITEM = re.compile(rf"{STATION}(/{PROGRAM})?")  # a scope item: a station, or a station and a program
SIGNER = re.compile(r"[a-z][a-z0-9-]{0,39}")
KINDS = ("row", "file")
LIST = {"format", "claims", "signers", "keys"}  # the fields of a key list; "updated" is optional
ENTRY = {"name", "signer", "alg", "public", "added", "active", "expires"}  # "retired" is optional
MAX_KEYS = 4  # keys of a signer neither expired nor retired
LIFETIME = 2  # years: a key expires at most this long after it is added
# Ed25519 public keys of small order (libsodium's list), compared with the sign bit of their last byte cleared.
SMALL_ORDER = [bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
)]  # fmt: skip


@dataclass(frozen=True)
class KeyList:
    """A checked key list: its claims ({claim: {"kind", "meaning"}}), signers' grants ({signer: [{"claims",
    "scope"}]}), keys ({fingerprint: entry, with "retired" (None if not given) and its public keys, in order, as
    "keys"}) and when it was made (updated, or None)."""

    claims: dict
    grants: dict
    keys: dict
    updated: str | None = None

    def get(self, fingerprint):
        return self.keys.get(fingerprint)

    def granted(self, signer, claim, item):
        """Whether a signer is granted a claim for a scope item (SPEC.md, Observations: covers)."""
        return claim in self.claims and any(
            covers(g, item) for grant in self.grants.get(signer, []) if claim in grant["claims"] for g in grant["scope"]
        )


def covers(grant_item, item):
    """Whether a grant's scope item covers a signed scope item: *, the same station, or the same station and
    program."""
    return grant_item in ("*", item) or ("/" not in grant_item and item.split("/")[0] == grant_item)


def status(entry, now):
    """A key's status at a time (YYYY-MM-DDTHH:MM:SSZ): "current", or why not."""
    today = now[:10]
    if entry["retired"] is not None and entry["retired"] <= today:
        return f"its key was retired on {entry['retired']}"
    if entry["expires"] <= today:
        return f"its key expired on {entry['expires']}"
    if now < entry["active"]:
        return f"its key is not active until {entry['active']}"
    return "current"


def ended(entry, now):
    """Whether a key has expired or been retired at a time."""
    today = now[:10]
    return entry["expires"] <= today or (entry["retired"] is not None and entry["retired"] <= today)


def loads(text, now):
    """The KeyList in a key list's text, checked as SPEC.md, Keys, states at a time (YYYY-MM-DDTHH:MM:SSZ).
    ValueError if it is not one."""
    data = json.loads(text, object_pairs_hook=unique)
    if not (isinstance(data, dict) and LIST <= set(data) <= LIST | {"updated"}):
        raise ValueError(f"key list: not an object of {', '.join(sorted(LIST))} (and updated)")
    if data["format"] != FORMAT:
        raise ValueError(f"key list: format {data['format']!r}: this ades-sign reads format {FORMAT}")
    updated = data.get("updated")
    if updated is not None and not is_time(updated):
        raise ValueError("key list: updated is not a time (YYYY-MM-DDTHH:MM:SSZ)")
    claims = checked_claims(data["claims"])
    grants = checked_signers(data["signers"], claims)
    keys = checked_keys(data["keys"], grants, now)
    return KeyList(claims, grants, keys, updated)


def load(path, now):
    """The KeyList in a file."""
    with open(path) as f:
        return loads(f.read(), now)


def unique(pairs):
    """A JSON object, refusing a member name that appears twice."""
    names = [k for k, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError(f"key list: a member name appears twice: {next(k for k in names if names.count(k) > 1)}")
    return dict(pairs)


def checked_claims(claims):
    """The claims of a key list ({claim: {"kind", "meaning"}}), checked."""
    if not isinstance(claims, dict):
        raise ValueError("key list: claims is not an object")  # noqa: TRY004 (bad data)
    for name, c in claims.items():
        if not (re.fullmatch(core.TOKEN, name) and isinstance(c, dict) and set(c) == {"kind", "meaning"}
                and c["kind"] in KINDS and isinstance(c["meaning"], str)):  # fmt: skip
            raise ValueError(f"key list: claim {name}: not a token with a kind (row or file) and a meaning")
    return claims


def checked_signers(signers, claims):
    """The signers' grants ({signer: [{"claims", "scope"}]}), checked against the claims."""
    if not isinstance(signers, dict):
        raise ValueError("key list: signers is not an object")  # noqa: TRY004 (bad data)
    grants = {}
    for name, s in signers.items():
        if not (
            SIGNER.fullmatch(name) and isinstance(s, dict) and set(s) == {"grants"} and isinstance(s["grants"], list)
        ):
            raise ValueError(f"key list: signer {name}: not a name (a-z, 0-9, -) with a list of grants")
        for g in s["grants"]:
            if not is_grant(g):
                raise ValueError(f"key list: signer {name}: a grant is not claims and a scope of stations, "
                                 "stations/programs or *")  # fmt: skip
            if undefined := [c for c in g["claims"] if c not in claims]:
                raise ValueError(f"key list: signer {name}: a grant names a claim not defined: {undefined[0]}")
        grants[name] = s["grants"]
    return grants


def is_grant(g):
    """Whether g is a grant: a non-empty list of claims and a non-empty scope."""
    return (isinstance(g, dict) and set(g) == {"claims", "scope"}
            and isinstance(g["claims"], list) and bool(g["claims"]) and all(isinstance(c, str) for c in g["claims"])
            and isinstance(g["scope"], list) and bool(g["scope"])
            and all(isinstance(i, str) and (i == "*" or ITEM.fullmatch(i)) for i in g["scope"]))  # fmt: skip


def checked_keys(entries, grants, now):
    """The keys ({fingerprint: entry}), checked."""
    if not isinstance(entries, list):
        raise ValueError("key list: keys is not a list")  # noqa: TRY004 (bad data)
    keys, seen, names = {}, set(), set()
    for e in entries:
        e = checked_entry(e, grants)
        if e["name"] in names:
            raise ValueError(f"key list: {e['name']}: a name that appears twice")
        names.add(e["name"])
        for k in e["keys"]:
            if k.public_bytes_raw() in seen:
                raise ValueError(f"key list: {e['name']}: a public key that appears twice")
            seen.add(k.public_bytes_raw())
        keys[core.fingerprint(core.spki(e["keys"]))] = e
    for signer in grants:
        live = [e for e in keys.values() if e["signer"] == signer and not ended(e, now)]
        if len(live) > MAX_KEYS:
            raise ValueError(f"key list: signer {signer}: more than {MAX_KEYS} keys neither expired nor retired")
    return keys


def checked_entry(e, grants):
    """A key list entry, checked, with "retired" (None if not given) and its public keys, in order, as "keys"."""
    name = e.get("name", "an entry") if isinstance(e, dict) else "an entry"
    if not (isinstance(e, dict) and ENTRY <= set(e) <= ENTRY | {"retired"}
            and all(isinstance(e[f], str) for f in ("name", "signer", "alg", "public"))):  # fmt: skip
        raise ValueError(f"key list: {name}: its fields are not {', '.join(sorted(ENTRY))} (and retired)")
    e = {"retired": None, **e}
    if e["signer"] not in grants:
        raise ValueError(f"key list: {name}: its signer {e['signer']} is not in signers")
    if not name.startswith(e["signer"] + "-"):
        raise ValueError(f"key list: {name}: its name does not start with its signer's ({e['signer']}-)")
    if not (is_time(e["added"]) and is_time(e["active"])):
        raise ValueError(f"key list: {name}: added and active are not times (YYYY-MM-DDTHH:MM:SSZ)")
    if not (core.iso_date(e["expires"]) and (e["retired"] is None or core.iso_date(e["retired"]))):
        raise ValueError(f"key list: {name}: expires or retired is not a date (YYYY-MM-DD)")
    if e["expires"] > in_years(e["added"][:10], LIFETIME):
        raise ValueError(f"key list: {name}: it expires more than {LIFETIME} years after it was added")
    public = core.from_spki(base64.b64decode("".join(x for x in e["public"].splitlines() if not x.startswith("-----"))))
    if core.algorithm(public) != e["alg"]:
        raise ValueError(f"key list: {name}: its algorithm is not that of its public key")
    if any(core.kind(k) == "ed25519" and small_order(k.public_bytes_raw()) for k in public):
        raise ValueError(f"key list: {name}: an Ed25519 public key of small order")
    return {**e, "keys": public}


def small_order(raw):
    """Whether a raw Ed25519 public key is of small order."""
    cleared = raw[:31] + bytes([raw[31] & 0x7F])
    return any(cleared == s for s in SMALL_ORDER)


def is_time(value):
    """Whether value is a time, YYYY-MM-DDTHH:MM:SSZ."""
    return isinstance(value, str) and bool(core.TIME.fullmatch(value)) and core.iso_time(value)


def in_years(date, n):
    """The date (ISO 8601) n years after a date; 28 February for 29 February."""
    d = datetime.date.fromisoformat(date)
    return d.replace(year=d.year + n, day=min(d.day, 28 if d.month == 2 else 31)).isoformat()


def entry(key, name, signer, expires, added=None, active=None):
    """A key list entry for a PrivateKey (added and active, YYYY-MM-DDTHH:MM:SSZ, left out if None: the registry's
    CI sets them)."""
    public = core.pem("PUBLIC KEY", core.spki(key.public)).decode()
    e = {"name": name, "signer": signer, "alg": key.alg, "public": public}
    e |= {"added": added} if added else {}
    e |= {"active": active} if active else {}
    return e | {"expires": expires}
