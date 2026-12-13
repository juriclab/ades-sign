"""Verification (SPEC.md, Verification): which observations a file's signatures vouch for, and whether a policy is
met."""

import datetime
import hashlib
import json
from dataclasses import dataclass, field

from . import core, keylist, observations
from .core import Malformed, printable

SKEW = datetime.timedelta(minutes=5)  # how far ahead of the verifier's clock a time may be


@dataclass(frozen=True)
class Signature:
    """A signature in a file, as verified: status is "valid" (it verifies, by a current key) or why not."""

    number: int
    fingerprint: str
    alg: str  # what its alg line says
    attrs: tuple  # its attribute lines, ((name, value), ...) in file order, signed with it
    key: dict | None  # its key's entry in the key list, if listed
    status: str
    verifies: bool = False  # whether it verifies with its listed key (whatever the key's status)
    not_granted: tuple = ()  # ((claim, scope item), ...) its signer is not granted

    @property
    def claims(self):
        return tuple(t for name, value in self.attrs if name == "claims" for t in value.split())

    @property
    def scope(self):
        return tuple(t for name, value in self.attrs if name == "scope" for t in value.split())

    @property
    def time(self):
        return next((value for name, value in self.attrs if name == "time"), None)

    @property
    def signer(self):
        return self.key["signer"] if self.key else None

    @property
    def valid(self):
        return self.status == "valid"


@dataclass(frozen=True)
class Requirement:
    """A requirement of the policy, as verified: whether it is met, and the observations (line numbers) no signature
    it accepts vouches for."""

    require: dict
    kind: str
    met: bool
    unmet: tuple
    by: tuple  # the numbers of the signatures that vouch for it


@dataclass(frozen=True)
class Verification:
    """The result of verify: valid is None without a policy (a report, no verdict)."""

    valid: bool | None
    error: str | None = None  # why the file is malformed
    digest: bytes | None = None
    signatures: tuple = ()
    requirements: tuple = ()
    observations: tuple = ()
    coverage: dict = field(default_factory=dict)  # {claim: {line: (signature numbers, ...)}}, by valid signatures
    comments: tuple = ()  # the lines of the first "# comment" block before the signature block

    def signature(self, number):
        return next(s for s in self.signatures if s.number == number)

    def report(self):
        """The result as lines of text, with any text from the file escaped."""
        if self.error:
            return [f"malformed: {printable(self.error)}"]
        out = [f"comment: {printable(x)}" for x in self.comments]
        out.append(f"digest: sha512 {self.digest.hex()}")
        out.append(f"observations: {len(self.observations)} ({', '.join(stations(self.observations))})")
        out += [f"signature {s.number}: {describe(s)}: {s.status}" for s in self.signatures]
        for i, r in enumerate(self.requirements, 1):
            out.append(f"required {i}: {describe_requirement(r)}")
        if not self.requirements:
            for claim, lines in self.coverage.items():
                out.append(f"vouched for: {claim}: {counted(self.observations, lines)}")
        return out

    def as_json(self):
        """The result as an object for JSON."""
        if self.error:
            return {"valid": False, "malformed": self.error}
        return {
            "valid": self.valid,
            "digest": self.digest.hex(),
            "observations": [{"line": o.line, "station": o.station} for o in self.observations],
            "signatures": [signature_json(s) for s in self.signatures],
            "requirements": [
                {"require": r.require, "kind": r.kind, "met": r.met, "unmet": list(r.unmet), "by": list(r.by)}
                for r in self.requirements
            ],
            "coverage": {c: {str(n): list(v) for n, v in lines.items()} for c, lines in self.coverage.items()},
            "comments": list(self.comments),
        }


def verify(data, keys, policy=None, now=None):
    """The Verification of a PSV file's bytes against a KeyList and a policy (None: a report, no verdict), at a time
    (YYYY-MM-DDTHH:MM:SSZ; default now). ValueError if the policy is not one."""
    require = checked_policy(policy, keys)["require"] if policy is not None else None
    now = now or core.utc_now()
    try:
        lines, block, sigs = core.parse(data)
        obs = observations.read(data)
    except Malformed as e:
        return Verification(False, error=str(e))
    if not obs:
        return Verification(False, error="the file has no observation")
    m = core.message(data)
    signatures = tuple(checked(n, *sigs[n], m, keys, now) for n in sorted(sigs))
    coverage = vouched(signatures, obs, keys, {c for s in signatures if s.valid for c in s.claims})
    reqs = tuple(requirement(r, signatures, obs, keys, now) for r in require) if require is not None else ()
    valid = all(r.met for r in reqs) if require is not None else None
    comments = tuple(x[:-1].decode(errors="backslashreplace") for x in lines[core.comment_start(lines) + 1 : block.start]
                     ) if block else ()  # fmt: skip
    return Verification(valid, None, hashlib.sha512(m).digest(), signatures, reqs, tuple(obs), coverage, comments)


def checked(n, fp, alg, attrs, sig, m, keys, now):
    """Signature n as verified."""
    entry = keys.get(fp)
    ok, why = status(core.signed_digest(m, attrs), alg, sig, entry, now)
    s = Signature(n, fp, alg, attrs, entry, why, ok)
    if entry is None:
        return s
    gaps = tuple((c, i) for c in s.claims for i in s.scope if not keys.granted(entry["signer"], c, i))
    return Signature(n, fp, alg, attrs, entry, why, ok, gaps)


def status(d, alg, sig, entry, now):
    """(Whether a signature verifies with its key, its status: valid, or why not)."""
    if entry is None:
        return False, "unknown key (its attributes are unauthenticated)"
    if alg != entry["alg"]:
        return False, f"its alg line ({alg}) is not its key's algorithm ({entry['alg']})"
    try:
        core.verify_signature(entry["keys"], d, sig)
    except (core.InvalidSignature, ValueError):
        return False, f"{entry['alg']} does not verify"
    key = keylist.status(entry, now)
    return True, "valid" if key == "current" else f"it verifies, but {key}"


def vouches(s, claim, station, keys):
    """Whether a Signature vouches a claim for an observation of a station (SPEC.md, Verification, 3)."""
    items = [i for i in s.scope if i.split("/")[0] == station]
    return (s.valid and claim in s.claims and bool(items)
            and all(keys.granted(s.signer, claim, i) for i in items))  # fmt: skip


def vouched(signatures, obs, keys, claims):
    """{claim: {line: (the numbers of the signatures that vouch for it)}}."""
    return {c: {o.line: tuple(s.number for s in signatures if vouches(s, c, o.station, keys)) for o in obs
                if any(vouches(s, c, o.station, keys) for s in signatures)} for c in sorted(claims)}  # fmt: skip


def requirement(r, signatures, obs, keys, now):
    """A requirement of the policy, as verified (SPEC.md, Verification, 4)."""
    claim, kind = r["claim"], keys.claims[r["claim"]]["kind"]
    accepted = [s for s in signatures if accepts(r, s, now)]
    by = {o.line: [s.number for s in accepted if vouches(s, claim, o.station, keys)] for o in obs}
    unmet = tuple(n for n, v in by.items() if not v)
    if kind == "row":
        return Requirement(r, kind, not unmet, unmet, tuple(sorted({x for v in by.values() for x in v})))
    whole = [s.number for s in accepted if all(vouches(s, claim, o.station, keys) for o in obs)]
    return Requirement(r, kind, bool(whole), unmet, tuple(whole))


def accepts(r, s, now):
    """Whether a requirement accepts a valid Signature: its signer, algorithm and age."""
    if not s.valid or s.signer not in r.get("signers", [s.signer]) or s.key["alg"] not in r.get("algs", core.ALGS):
        return False
    if "max_age" not in r:
        return True
    if s.time is None:
        return False
    t, clock = (datetime.datetime.fromisoformat(x) for x in (s.time, now))
    return clock - datetime.timedelta(days=r["max_age"]) <= t <= clock + SKEW


def checked_policy(policy, keys):
    """policy, if it is one for a KeyList (SPEC.md, Verification): ValueError if not."""
    require = policy.get("require") if isinstance(policy, dict) else None
    if not (isinstance(policy, dict) and set(policy) == {"require"} and isinstance(require, list) and require
            and all(map(is_requirement, require))):  # fmt: skip
        raise ValueError("policy: not at least one requirement, each a claim, and optionally signers, algorithms "
                         f"(of {', '.join(core.ALGS)}) and a max_age in days")  # fmt: skip
    if undefined := [r["claim"] for r in require if r["claim"] not in keys.claims]:
        raise ValueError(f"policy: a claim the key list does not define: {undefined[0]}")
    return policy


def is_requirement(r):
    """Whether r is a requirement: a claim; optional signers, algs (of ALGS) and max_age (days, > 0)."""
    if not (isinstance(r, dict) and "claim" in r and set(r) <= {"claim", "signers", "algs", "max_age"}):
        return False
    algs, signers, age = r.get("algs", list(core.ALGS)), r.get("signers", ["any"]), r.get("max_age", 1)
    return (isinstance(r["claim"], str) and isinstance(algs, list) and bool(algs) and all(a in core.ALGS for a in algs)
            and isinstance(signers, list) and bool(signers) and all(isinstance(x, str) for x in signers)
            and isinstance(age, (int, float)) and not isinstance(age, bool) and age > 0)  # fmt: skip


def load_policy(path):
    """A policy from a JSON file (checked against a key list by verify)."""
    with open(path) as f:
        return json.load(f)


# Reports


def describe(s):
    """A signature, for people."""
    k = s.key
    key = f"{k['name']}, {k['signer']}, {k['alg']}" if k else f"{s.fingerprint}, alg line {s.alg}"
    shown = [f"{name} {value}" for name, value in s.attrs if name not in core.LISTS]
    shown += [f"claims {' '.join(s.claims)}"] if s.claims else []
    shown += [f"scope {' '.join(s.scope)}"] if s.scope else []
    shown += [f"not granted: {c} for {i}" for c, i in s.not_granted]
    return printable("; ".join([key, *shown]))


def describe_requirement(r):
    want = r.require["claim"] + f" ({r.kind})"
    want += f", from {' '.join(r.require['signers'])}" if "signers" in r.require else ""
    want += f", {' '.join(r.require['algs'])}" if "algs" in r.require else ""
    want += f", at most {r.require['max_age']} days old" if "max_age" in r.require else ""
    by = f" by signature {', '.join(map(str, r.by))}" if r.by else ""
    if r.met:
        return f"{want}: met{by}"
    return f"{want}: not met; no signature vouches for line{'s' * (len(r.unmet) > 1)} {', '.join(map(str, r.unmet))}" if r.unmet else (
        f"{want}: not met; no one signature vouches for every observation")  # fmt: skip


def stations(obs):
    """The stations of observations, with how many of each, in order."""
    counts = {}
    for o in obs:
        counts[o.station] = counts.get(o.station, 0) + 1
    return [f"{s} {n}" for s, n in counts.items()]


def counted(obs, lines):
    """The observations of some lines, by station."""
    chosen = [o for o in obs if o.line in lines]
    left = len(obs) - len(chosen)
    return ", ".join(stations(chosen)) + (f"; not {left} others" if left else "; all")


def signature_json(s):
    return {
        "number": s.number,
        "key": s.key["name"] if s.key else None,
        "fingerprint": s.fingerprint,
        "signer": s.signer,
        "alg": s.alg,
        "status": s.status,
        "valid": s.valid,
        "authenticated": s.key is not None,
        "time": s.time,
        "claims": list(s.claims),
        "scope": list(s.scope),
        "not_granted": [list(x) for x in s.not_granted],
    }
