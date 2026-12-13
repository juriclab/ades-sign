"""Checks before signing (SPEC.md, Signing): the scope a file implies, and what a signature would vouch for."""

from dataclasses import dataclass, field

from . import core, keylist, observations, verification
from .core import Malformed


@dataclass(frozen=True)
class Implied:
    """The scope a file implies: its items, in order, and why a station is named bare ({station: reason})."""

    items: tuple
    bare: dict


@dataclass(frozen=True)
class Plan:
    """What signing would do: the signer, the scope, the items --scope auto left out ({item: why}), refusals that
    --force may override, refusals it may not, warnings, and the observations each claim would vouch for ({claim:
    (line numbers)})."""

    signer: str | None
    scope: tuple
    left_out: dict = field(default_factory=dict)
    refusals: tuple = ()
    fatal: tuple = ()
    warnings: tuple = ()
    vouches: dict = field(default_factory=dict)

    def allowed(self, force=False):
        return not self.fatal and (force or not self.refusals)


def index(programs):
    """{(station, contact name): {programs}} of the MPC's list of program codes."""
    out = {}
    for e in programs:
        out.setdefault((e["observatory_code"], e["contact_name"]), set()).add(e["program_code_base62"])
    return out


def program(o, programs):
    """An Observation's program, or why it has none (a str starting "no " or "more than one")."""
    if o.prog:
        return o.prog if len(o.prog) == 2 else f"prog {o.prog} is not 2 letters and digits"
    if o.submitter is None:
        return "no submitter"
    if programs is None:
        return "no list of program codes"
    found = sorted(programs.get((o.station, o.submitter), ()))
    if not found:
        return "no entry"
    return found[0] if len(found) == 1 else f"more than one program: {' '.join(found)}"


def is_program(p):
    return len(p) == 2


def implied(obs, programs):
    """The Implied scope of Observations, with programs (from index(), or None if there is no list)."""
    order, progs, bare = [], {}, {}
    for o in obs:
        p = program(o, programs)
        if o.station not in order:
            order.append(o.station)
        if is_program(p):
            seen = progs.setdefault(o.station, [])
            if p not in seen:
                seen.append(p)
        else:
            bare.setdefault(o.station, p)
    items = [i for s in order for i in ([s] if s in bare else [f"{s}/{p}" for p in progs[s]])]
    return Implied(tuple(items), bare)


def wanted(obs):
    """The (station, submitter) pairs a file's observations without a prog need looked up."""
    return {(o.station, o.submitter) for o in obs if not o.prog and o.submitter is not None}


def planned(data, fingerprint, keys, claims, scope, programs=None, now=None):
    """The Plan of a signature by the key with a fingerprint, with claims and a scope (a list of items, or "auto"),
    on a PSV file's bytes, against a KeyList (SPEC.md, Signing). programs: from index(), or None."""
    now = now or core.utc_now()
    entry = keys.get(fingerprint)
    if entry is None:
        return Plan(None, (), fatal=("key not in the key list: is it registered?",))
    signer, fatal, warnings = entry["signer"], [], []
    key = keylist.status(entry, now)
    if key.startswith("its key is not active"):
        warnings.append(f"key not yet active: {key[len('its key ') :]}; its signatures count once it is")
    elif key != "current":
        fatal.append(f"key {'retired' if 'retired' in key else 'expired'}: {key}")
    try:
        core.parse(data)
        obs = observations.read(data)
    except Malformed as e:
        return Plan(signer, (), refusals=(f"malformed: {e}",), fatal=tuple(fatal), warnings=tuple(warnings))
    if not obs:
        return Plan(signer, (), refusals=("malformed: the file has no observation",), fatal=tuple(fatal))
    earlier = verification.verify(data, keys, None, now).signatures
    refusals = [f"signature {s.number} is not valid ({s.status}): the file changed since it was signed"
                for s in earlier if s.key is not None and not s.verifies]  # fmt: skip
    warnings += [f"signature {s.number}: {s.status}" for s in earlier if not s.valid and (s.key is None or s.verifies)]
    if undefined := [c for c in claims if c not in keys.claims]:
        return Plan(signer, (), refusals=(*refusals, f"claim not defined: {undefined[0]}"), fatal=tuple(fatal))
    found = implied(obs, programs)
    left_out = {}
    if scope == "auto":
        scope, left_out, more = trimmed(found, signer, claims, keys)
        refusals += more
    refusals += [f"not granted: {i} ({', '.join(c for c in claims if not keys.granted(signer, c, i))})"
                 for i in scope if not all(keys.granted(signer, c, i) for c in claims)]  # fmt: skip
    refusals += scope_refusals(scope, obs, found)
    warnings += file_claim_warnings(scope, obs, claims, keys)
    vouch = {c: tuple(o.line for o in obs if would_vouch(scope, signer, c, o.station, keys)) for c in claims}
    return Plan(signer, tuple(scope), left_out, tuple(refusals), tuple(fatal), tuple(warnings), vouch)


def trimmed(found, signer, claims, keys):
    """--scope auto: (the implied items the signer is granted every claim for, {left out: why}, refusals)."""
    kept = [i for i in found.items if all(keys.granted(signer, c, i) for c in claims)]
    left = {i: "not granted" for i in found.items if i not in kept}
    refusals = [] if kept else ["nothing granted: the file implies " + " ".join(found.items)]
    refusals += [f"would vouch for {i}, not granted" for i in left
                 if "/" in i and any(k.split("/")[0] == i.split("/")[0] for k in kept)]  # fmt: skip
    return kept, left, refusals


def scope_refusals(scope, obs, found):
    """Step 4: the scope names one of the file's stations, and exactly the programs of each station it names
    programs for."""
    stns = {o.station for o in obs}
    if not any(i.split("/")[0] in stns for i in scope):
        return ["scope names none of the file's stations"]
    out = []
    for s in dict.fromkeys(i.split("/")[0] for i in scope if "/" in i):
        named = [i for i in scope if i.split("/")[0] == s]
        have = sorted(i.split("/")[1] for i in found.items if i.startswith(s + "/"))
        if s not in found.bare and have and sorted(i.split("/")[1] for i in named if "/" in i) != have:
            out.append(f"scope names {' '.join(named)}; the file's {s} observations have programs {' '.join(have)}")
    return out


def would_vouch(scope, signer, claim, station, keys):
    items = [i for i in scope if i.split("/")[0] == station]
    return bool(items) and all(keys.granted(signer, claim, i) for i in items)


def file_claim_warnings(scope, obs, claims, keys):
    """Warnings of file claims whose scope leaves out some of the file's observations."""
    named = {i.split("/")[0] for i in scope}
    out_of = list(dict.fromkeys(o.station for o in obs if o.station not in named))
    return [f"file claim {c} leaves out {' '.join(out_of)}: it can meet no requirement"
            for c in claims if keys.claims.get(c, {}).get("kind") == "file" and out_of]  # fmt: skip
