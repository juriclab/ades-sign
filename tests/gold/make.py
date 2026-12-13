"""Writes the gold sample: test keys, key lists, policies, signed PSV files and expected.json (README.md).

Run from the repository root: python tests/gold/make.py [--new-keys] [--programs PROGRAM_CODES_JSON]

The keys are kept unless --new-keys is given, so a rerun changes only what the generator changes (and the
composite signatures, which are randomised). The expected outcomes are written by hand below, from SPEC.md: they
are not computed by the verifier they test. Line numbers are found by searching the finished files for each
observation's trkSub, not by parsing them.

programs.json is the MPC's list of program codes, cut to the stations the sample uses; it is kept unless
--programs names a copy of the whole list to cut it from again.
"""

import json
import sys
from pathlib import Path

from ades_sign import core

GOLD = Path(__file__).resolve().parent
KEYS = GOLD / "keys"
NOW = "2027-01-15T00:00:00Z"  # the verifier's clock in every case
ADDED, ACTIVE, EXPIRES = "2026-12-01T00:00:00Z", "2026-12-04T00:00:00Z", "2028-11-30"
TIME = "2027-01-10T12:00:00Z"  # when the signatures were made, unless a case says otherwise

CLAIMS = {
    "astrometry-ok": {"kind": "row", "meaning": "Test claim: the signer vouches that the astrometry is correct."},
    "photometry-ok": {"kind": "row", "meaning": "Test claim: the signer vouches that the photometry is correct."},
    "linkage-ok": {
        "kind": "file",
        "meaning": "Test claim: the signer vouches that the observations are of one object.",
    },
    "mpc-acceptable": {
        "kind": "file",
        "meaning": "Test claim: the signer vouches that the file meets the MPC's rules.",
    },
}
AP = ["astrometry-ok", "photometry-ok"]
SIGNERS = {  # signer: (algorithm, grants)
    "rubin-test": ("ed25519", [(AP, ["X05"]), (["linkage-ok", "mpc-acceptable"], ["*"])]),
    "decam-test": (core.COMPOSITE, [(AP, ["W84"])]),
    "ps-test": ("ed25519", [(AP, ["F51"])]),
    "orbit-test": ("ed25519", [(["linkage-ok"], ["*"])]),
    "orbit-x05": ("ed25519", [(["linkage-ok"], ["X05"])]),
    "orbit-w84": ("ed25519", [(["linkage-ok"], ["W84"])]),
    "prog-test": ("ed25519", [(["astrometry-ok"], ["X05/04"])]),
    "x05-prog-test": ("ed25519", [(AP, ["X05/02"])]),
    "w84-prog-test": ("ed25519", [(AP, ["W84/10"])]),
    "f51-prog-test": ("ed25519", [(AP, ["F51/00"])]),
}
STATIONS = ("X05", "W84", "F51", "260")  # the stations of programs.json
# Real submitters, as the MPC's list of program codes has them: Rubin's own program at X05, Pan-STARRS's own at
# F51, and at W84 (all of whose programs are people's) the owner of this repository, with their agreement. G. Forti
# has two programs at 260, so that name's program is ambiguous.
REAL = {"X05": "V. Rubin LSST", "W84": "M. Juric", "F51": "P. S. MOPS", "260": "G. Forti"}
STRANGER = "stranger-test"  # a key in no key list

POLICIES = {
    "sarc.json": {"require": [{"claim": c} for c in CLAIMS]},
    "app-link.json": {"require": [{"claim": c} for c in [*AP, "linkage-ok"]]},
    "astro.json": {"require": [{"claim": "astrometry-ok"}]},
    "sarc-maxage.json": {
        "require": [{"claim": c} for c in [*AP, "linkage-ok"]] + [{"claim": "mpc-acceptable", "max_age": 30}]
    },
}

HEADER = """# observatory
! mpcCode {stn}
! name {obs_name}
# submitter
! name {submitter}
# observers
! name {submitter}
# measurers
! name {submitter}
# telescope
! design Reflector
! aperture 4.0
! detector CCD
"""
COMMENT = "# comment\n! line A made-up file for testing ades-sign: the observations are not real.\n"
KEYWORD = (
    "trkSub |mode|stn |obsTime                 |ra          |dec         |rmsRA |rmsDec|astCat|mag   |rmsMag|band\n"
)
REORDERED = (
    "trkSub |mode|obsTime                 |ra          |dec         |stn |rmsRA |rmsDec|astCat|mag   |rmsMag|band\n"
)
NAMES = {"X05": "Test Rubin", "W84": "Test Blanco", "F51": "Test Pan-STARRS", "260": "Test Station 260"}


def row(trk, stn, i, reordered=False):
    """An observation: made-up values, the same object drifting slowly."""
    t = f"2026-11-{1 + i // 3:02d}T0{3 + i % 3}:00:00.000Z"
    ra, dec = f"{40 + 0.05 * i:12.8f}", f"{10 + 0.02 * i:12.8f}"
    tail = f"0.1000|0.1000| Gaia3|21.{i % 10}00|0.0500|   r"
    if reordered:
        return f"{trk:<7}| CCD|{t}|{ra}|{dec}|{stn:<4}|{tail}\n"
    return f"{trk:<7}| CCD|{stn:<4}|{t}|{ra}|{dec}|{tail}\n"


def block(stn, first, n, start, comment=False, submitter=None):
    """A block of n observations of a station, trkSubs from start; the first block of a file has the comment."""
    head = HEADER.format(stn=stn, obs_name=NAMES[stn], submitter=submitter or f"T. Submitter {stn}")
    rows = "".join(row(f"T{start + i:04d}", stn, start + i) for i in range(n))
    return ("# version=2022\n" if first else "") + head + (COMMENT if comment else "") + KEYWORD + rows


def blocks(*stns, n=3, submitters=None):
    """A file of one block per station, n observations each, with submitters ({station: name}) as given."""
    submitters = submitters or {}
    return "".join(
        block(s, i == 0, n, 1 + i * n, comment=i == 0, submitter=submitters.get(s)) for i, s in enumerate(stns)
    )


def mixed():
    """One block mixing three stations, with no observatory header or submitter, and a second keyword record with
    stn in another column (as files built by hand can be)."""
    rows = [("X05", 1), ("W84", 2), ("F51", 3), ("X05", 4)]
    later = [("W84", 5), ("F51", 6)]
    text = "# version=2022\n" + COMMENT + KEYWORD + "".join(row(f"T{i:04d}", s, i) for s, i in rows)
    return text + REORDERED + "".join(row(f"T{i:04d}", s, i, reordered=True) for s, i in later)


# Keys and key lists


def keys(new):
    """{name: PrivateKey} of every test key, made if missing (or if new)."""
    KEYS.mkdir(exist_ok=True)
    out = {}
    for signer, (alg, _) in [*SIGNERS.items(), (STRANGER, ("ed25519", []))]:
        path = KEYS / f"{signer}-2026a.pem"
        if new and path.exists():
            path.unlink()
        out[signer] = core.load_private(path) if path.exists() else core.new_key(path, alg)
    return out


def entry(key, signer, **dates):
    """A key list entry (SPEC.md, Keys)."""
    public = core.pem("PUBLIC KEY", core.spki(key.public)).decode()
    e = {
        "name": f"{signer}-2026a",
        "signer": signer,
        "alg": key.alg,
        "public": public,
        "added": ADDED,
        "active": ACTIVE,
        "expires": EXPIRES,
    }
    return e | dates


def keylist(ks, grants=None, dates=None):
    """A format 1 key list of the test signers, with grants and key dates changed as given."""
    grants, dates = grants or {}, dates or {}
    signers = {
        s: {"grants": [{"claims": c, "scope": sc} for c, sc in grants.get(s, g)]} for s, (_, g) in SIGNERS.items()
    }
    return {
        "format": 1,
        "updated": "2027-01-01T00:00:00Z",
        "claims": CLAIMS,
        "signers": signers,
        "keys": [entry(ks[s], s, **dates.get(s, {})) for s in SIGNERS],
    }


# Files


def signed(text, *sigs):
    """text (a PSV file) signed in turn by each of sigs: (key, claims, scope, time), scope or time None to leave it out."""
    data = text.encode()
    for key, claims, scope, time in sigs:
        attrs = {"time": time} if time else {}
        attrs |= {"claims": claims}
        if scope:
            attrs["scope"] = scope
        data = core.sign(data, [key], attrs)
    return data


def lines_of(data, trks):
    """The line numbers (from 1) of the observations with these trkSubs, found by search."""
    found = {}
    for n, line in enumerate(data.decode().split("\n"), 1):
        first = line.split("|")[0].strip()
        if first in trks:
            found[first] = n
    assert set(found) == set(trks), (trks, found)
    return sorted(found.values())


def trks(text, *stns):
    """The trkSubs of the observations of these stations in a file's text (before signing)."""
    out = []
    for line in text.split("\n"):
        f = [x.strip() for x in line.split("|")]
        if f[0].startswith("T0") and (set(f) & set(stns)):
            out.append(f[0])
    return out


def build(ks):
    """{file name: bytes} and the expected outcomes."""
    R, D, P, O = ks["rubin-test"], ks["decam-test"], ks["ps-test"], ks["orbit-test"]
    files, cases = {}, []

    def case(name, data, keylist, policy, valid, unmet=None, not_granted=None, unknown=None, malformed=None, note=""):
        files[name] = data
        c = {"file": name, "keylist": keylist, "policy": policy, "valid": valid}
        if malformed:
            c["malformed"] = malformed
        if unmet is not None:
            c["unmet"] = {claim: lines_of(data, t) for claim, t in unmet.items()}
        if not_granted:
            c["not_granted"] = not_granted
        if unknown:
            c["unknown_signatures"] = unknown
        c["note"] = note
        cases.append(c)

    x = blocks("X05")
    all4 = list(CLAIMS)
    one = signed(x, (R, all4, "X05", TIME))
    case(
        "x05-single.psv",
        one,
        "keys.json",
        "sarc.json",
        True,
        note="Rubin's service's shape: one station, all four claims.",
    )
    case("x05-single.psv", one, "keys.json", "sarc-maxage.json", True, note="Signed 5 days before NOW: within max_age.")
    case("x05-single.psv", one, "keys.json", None, None, note="No policy: a report, no verdict.")

    xw = blocks("X05", "W84")
    serial = signed(xw, (R, AP, "X05", TIME), (D, AP, "W84", TIME), (O, ["linkage-ok"], "X05 W84", TIME))
    case(
        "x05-w84-serial.psv",
        serial,
        "keys.json",
        "app-link.json",
        True,
        note="Use case 1: each observatory vouches for its own rows; orbit-test for the linkage.",
    )
    case(
        "x05-w84-serial.psv",
        serial,
        "keys-states.json",
        "app-link.json",
        False,
        unmet={c: trks(xw, "X05", "W84") for c in [*AP, "linkage-ok"]},
        note="rubin-test's key retired, decam-test's not yet active, orbit-test's expired: none vouches.",
    )

    nodecam = signed(xw, (R, AP, "X05", TIME), (O, ["linkage-ok"], "X05 W84", TIME))
    case(
        "x05-w84-no-decam.psv",
        nodecam,
        "keys.json",
        "app-link.json",
        False,
        unmet={c: trks(xw, "W84") for c in AP},
        note="No one vouches for the W84 astrometry and photometry.",
    )

    over = signed(xw, (D, AP, "W84 X05", TIME), (O, ["linkage-ok"], "X05 W84", TIME))
    case(
        "x05-w84-overreach.psv",
        over,
        "keys.json",
        "app-link.json",
        False,
        unmet={c: trks(xw, "X05") for c in AP},
        note="decam-test names X05 in its scope, but is not granted it: X05 is not vouched for.",
    )
    case(
        "x05-w84-overreach.psv",
        over,
        "keys-widened.json",
        "app-link.json",
        True,
        note="With decam-test granted X05 too, its signed scope did name X05: vouched.",
    )

    widen = signed(xw, (D, AP, "W84", TIME), (O, ["linkage-ok"], "X05 W84", TIME))
    case(
        "x05-w84-widen.psv",
        widen,
        "keys-widened.json",
        "app-link.json",
        False,
        unmet={c: trks(xw, "X05") for c in AP},
        note="decam-test signed for W84 only: widening its grant later does not extend the signature.",
    )

    split = signed(
        xw,
        (R, AP, "X05", TIME),
        (D, AP, "W84", TIME),
        (ks["orbit-x05"], ["linkage-ok"], "X05", TIME),
        (ks["orbit-w84"], ["linkage-ok"], "W84", TIME),
    )
    case(
        "x05-w84-split-linkage.psv",
        split,
        "keys.json",
        "app-link.json",
        False,
        unmet={"linkage-ok": []},
        note="Every row has a linkage-ok, but from two signatures: a file claim needs one that covers all.",
    )

    for name, key, scope, ok, note in [
        ("a", ks["prog-test"], "X05/04", True, "A program grant covers the same signed program."),
        ("b", ks["prog-test"], "X05", False, "A program grant does not cover a bare signed station."),
        ("c", R, "X05/04", True, "A bare station grant covers any signed program at it."),
        ("d", ks["prog-test"], "X05/04 X05/07", False, "Every program named for a station must be granted."),
    ]:
        x4 = block("X05", True, 3, 1, comment=True, submitter="T. Programme Four")
        data = signed(x4, (key, ["astrometry-ok"], scope, TIME))
        case(
            f"x05-programs-{name}.psv",
            data,
            "keys.json",
            "astro.json",
            ok,
            unmet=None if ok else {"astrometry-ok": trks(x4, "X05")},
            note=note,
        )

    m = mixed()
    mix = signed(
        m, (R, AP, "X05", TIME), (D, AP, "W84", TIME), (P, AP, "F51", TIME), (O, ["linkage-ok"], "X05 W84 F51", TIME)
    )
    case(
        "mixed-block-noheader.psv",
        mix,
        "keys.json",
        "app-link.json",
        True,
        note="One block of three stations, no observatory header or submitter; a second keyword record moves stn.",
    )

    xwf = blocks("X05", "W84", "F51")
    three = [(R, AP, "X05", TIME), (D, AP, "W84", TIME), (P, AP, "F51", TIME)]
    case(
        "x05-w84-f51-serial.psv",
        signed(xwf, *three, (O, ["linkage-ok"], "X05 W84 F51", TIME)),
        "keys.json",
        "app-link.json",
        True,
        note="Three observatories, each for its own rows; orbit-test for the linkage.",
    )
    short = signed(xwf, *three, (O, ["linkage-ok"], "X05 W84", TIME))
    case(
        "x05-w84-f51-linkage-short.psv",
        short,
        "keys.json",
        "app-link.json",
        False,
        unmet={"linkage-ok": trks(xwf, "F51")},
        note="orbit-test's scope leaves out F51: linkage-ok is not met.",
    )
    nops = signed(xwf, three[0], three[1], (O, ["linkage-ok"], "X05 W84 F51", TIME))
    case(
        "x05-w84-f51-no-ps.psv",
        nops,
        "keys.json",
        "app-link.json",
        False,
        unmet={c: trks(xwf, "F51") for c in AP},
        note="No one vouches for the F51 astrometry and photometry.",
    )
    twice = signed(
        xwf,
        (R, AP, "X05", TIME),
        (D, AP, "W84", TIME),
        (P, AP, "F51", TIME),
        (R, ["linkage-ok", "mpc-acceptable"], "X05 W84 F51", TIME),
    )
    case(
        "x05-w84-f51-rubin-twice.psv",
        twice,
        "keys.json",
        "sarc.json",
        True,
        note="rubin-test signs twice: its row claims for X05, and its * file claims for all three stations.",
    )
    reach = signed(xwf, (R, AP, "X05", TIME), (D, AP, "W84 F51", TIME), (O, ["linkage-ok"], "X05 W84 F51", TIME))
    case(
        "x05-w84-f51-decam-reach.psv",
        reach,
        "keys.json",
        "app-link.json",
        False,
        unmet={c: trks(xwf, "F51") for c in AP},
        note="decam-test names F51, which it is not granted, and ps-test does not sign: F51 is not vouched for.",
    )

    tampered = one.replace(b"21.200|", b"21.300|", 1)
    assert tampered != one
    case(
        "tamper-row.psv",
        tampered,
        "keys.json",
        "sarc.json",
        False,
        unmet={c: trks(x, "X05") for c in CLAIMS},
        note="A magnitude changed after signing: the signature fails.",
    )
    stranger = signed(x, (R, all4, "X05", TIME), (ks[STRANGER], all4, "X05", TIME))
    case(
        "tamper-unknown-key.psv",
        stranger,
        "keys.json",
        "sarc.json",
        True,
        unknown=[2],
        note="A signature by a key in no list changes nothing, and is reported as unauthenticated.",
    )
    noscope = signed(x, (R, all4, None, TIME))
    case(
        "tamper-no-scope.psv",
        noscope,
        "keys.json",
        "sarc.json",
        False,
        unmet={c: trks(x, "X05") for c in CLAIMS},
        note="Claims with no scope vouch for nothing.",
    )

    for name, time, note in [
        ("old", "2025-06-01T00:00:00Z", "Signed 19 months before NOW: beyond max_age."),
        ("future", "2027-01-16T00:00:00Z", "Signed a day after NOW: ahead of the clock."),
    ]:
        data = signed(x, (R, all4, "X05", time))
        case(
            f"time-{name}.psv",
            data,
            "keys.json",
            "sarc-maxage.json",
            False,
            unmet={"mpc-acceptable": trks(x, "X05")},
            note=note,
        )

    base = blocks("X05")
    bad = {
        "crlf": (base.replace("|   r\n", "|   r\r\n"), "carriage return"),
        "blank-line": (base.replace(KEYWORD, KEYWORD + "\n"), "blank line"),
        "field-count": (base.replace("|   r\n", "\n", 1), "field count"),
        "duplicate-stn": (base.replace("|band\n", "|stn\n").replace("|   r\n", "|X05\n"), "stn twice"),
        "radar": (
            base.replace(KEYWORD, KEYWORD.replace("stn ", "trx |rcv ")).replace("|X05 |", "|X05 |X05 |"),
            "radar: no stn",
        ),
        "data-first": (base.replace(KEYWORD, row("T0099", "X05", 9) + KEYWORD), "data record before keyword record"),
        "bad-station": (base.replace("|X05 |", "|X5  |"), "station not 3 or 4 letters and digits"),
    }
    for name, (text, reason) in bad.items():
        case(
            f"malformed-{name}.psv",
            signed(text, (R, all4, "X05", TIME)),
            "keys.json",
            "sarc.json",
            False,
            malformed=reason,
            note=f"Malformed: {reason}.",
        )
    lower = base.replace("|X05 |", "|x05 |")
    case(
        "malformed-lowercase.psv",
        signed(lower, (R, all4, "X05", TIME)),
        "keys.json",
        "sarc.json",
        False,
        unmet={c: trks(lower, "x05") for c in CLAIMS},
        note="Not malformed: x05 is a station, but not X05.",
    )

    real = blocks("X05", "W84", "F51", submitters=REAL)
    progs = signed(
        real,
        (ks["x05-prog-test"], AP, "X05/02", TIME),
        (ks["w84-prog-test"], AP, "W84/10", TIME),
        (ks["f51-prog-test"], AP, "F51/00", TIME),
        (O, ["linkage-ok"], "X05 W84 F51", TIME),
    )
    case(
        "x05-w84-f51-programs.psv",
        progs,
        "keys.json",
        "app-link.json",
        True,
        note="Real submitters' programs (X05/02, W84/10, F51/00), each vouched for by a signer granted only it.",
    )
    return files, cases


def unsigned():
    """{file name: text} of the unsigned files the scope and signing cases start from."""
    return {
        "x05-single.psv": blocks("X05"),
        "x05-w84.psv": blocks("X05", "W84"),
        "x05-w84-f51.psv": blocks("X05", "W84", "F51"),
        "x05-w84-f51-programs.psv": blocks("X05", "W84", "F51", submitters=REAL),
        "x05-programme-four.psv": block("X05", True, 3, 1, comment=True, submitter="T. Programme Four"),
        "x05-260-ambiguous.psv": blocks("X05", "260", submitters=REAL),
        "x05-two-programs.psv": block("X05", True, 3, 1, comment=True, submitter="V. Rubin LSST")
        + block("X05", False, 3, 4, submitter="V. Rubin PreopsComCam"),
        "mixed-block-noheader.psv": mixed(),
        "malformed-blank-line.psv": blocks("X05").replace(KEYWORD, KEYWORD + "\n"),
    }


def scopes():
    """What ades-sign scope must print for each unsigned file: the scope, and why a station is bare."""

    def sc(file, scope, bare=None, note=""):
        return {"file": f"unsigned/{file}", "scope": scope, "bare": bare or {}, "note": note}

    return [
        sc("x05-w84-f51-programs.psv", ["X05/02", "W84/10", "F51/00"], note="Each submitter has one program."),
        sc("x05-programme-four.psv", ["X05"], {"X05": "no entry"}, "An invented submitter: no program."),
        sc("x05-single.psv", ["X05"], {"X05": "no entry"}, "An invented submitter: no program."),
        sc(
            "mixed-block-noheader.psv",
            ["X05", "W84", "F51"],
            {s: "no submitter" for s in ("X05", "W84", "F51")},
            "No header, so no submitter: bare stations.",
        ),
        sc(
            "x05-260-ambiguous.psv",
            ["X05/02", "260"],
            {"260": "more than one program: 09 0I"},
            "G. Forti has two programs at 260.",
        ),
        sc("x05-two-programs.psv", ["X05/02", "X05/01"], note="Two blocks of X05, with different programs."),
    ]


def signings(files, plain):
    """What ades-sign sign must do (SPEC.md, Signing), at NOW: refuse, or sign with the scope and warnings given,
    vouching for the observations listed (line numbers in the file before signing)."""

    def sg(
        file,
        signer,
        claims,
        scope,
        result,
        keylist="keys.json",
        force=False,
        signed_scope=None,
        vouches=None,
        left_out=None,
        warn=None,
        refuse=None,
        note="",
    ):
        text = plain[file[9:]] if file.startswith("unsigned/") else files[file].decode()
        c = {
            "file": file,
            "signer": signer,
            "claims": claims,
            "scope": scope,
            "keylist": keylist,
            "force": force,
            "result": result,
        }
        if signed_scope:
            c["signed_scope"] = signed_scope
        if vouches:
            c["vouches"] = {claim: lines_of(text.encode(), trks(text, *stns)) for claim, stns in vouches.items()}
        if left_out:
            c["left_out"] = left_out
        if warn:
            c["warn"] = warn
        if refuse:
            c["refuse"] = refuse
        c["note"] = note
        return c

    u = "unsigned/"
    return [
        sg(
            f"{u}x05-w84.psv",
            "decam-test",
            AP,
            "W84 X05",
            "refused",
            refuse="not granted: X05",
            note="An explicit scope with a station the signer is not granted.",
        ),
        sg(
            f"{u}x05-w84.psv",
            "decam-test",
            AP,
            "W84 X05",
            "signed",
            force=True,
            signed_scope="W84 X05",
            vouches={c: ["W84"] for c in AP},
            warn=["not granted: X05"],
            note="--force signs anyway (before a grant is made, say); it vouches for W84 only, for now.",
        ),
        sg(
            f"{u}x05-w84.psv",
            "decam-test",
            AP,
            "auto",
            "signed",
            signed_scope="W84",
            vouches={c: ["W84"] for c in AP},
            left_out={"X05": "not granted"},
            note="--scope auto keeps what the signer is granted.",
        ),
        sg(
            f"{u}x05-w84-f51.psv",
            "orbit-test",
            ["linkage-ok"],
            "X05 W84",
            "signed",
            signed_scope="X05 W84",
            vouches={"linkage-ok": ["X05", "W84"]},
            warn=["file claim linkage-ok leaves out F51"],
            note="A file claim whose scope leaves out observations can meet no requirement: warned.",
        ),
        sg(
            f"{u}x05-w84-f51-programs.psv",
            "x05-prog-test",
            AP,
            "auto",
            "signed",
            signed_scope="X05/02",
            vouches={c: ["X05"] for c in AP},
            left_out={"W84/10": "not granted", "F51/00": "not granted"},
            note="The program comes from the submitter and the MPC's list.",
        ),
        sg(
            f"{u}x05-w84-f51-programs.psv",
            "prog-test",
            ["astrometry-ok"],
            "auto",
            "refused",
            refuse="nothing granted",
            note="prog-test is granted X05/04; the file's X05 program is 02.",
        ),
        sg(
            f"{u}x05-single.psv",
            "rubin-test",
            ["foo-ok"],
            "X05",
            "refused",
            refuse="claim not defined: foo-ok",
            note="A claim the key list does not define.",
        ),
        sg(
            f"{u}x05-single.psv",
            STRANGER,
            AP,
            "X05",
            "refused",
            refuse="key not in the key list",
            note="A key in no key list.",
        ),
        sg(
            f"{u}x05-single.psv",
            "rubin-test",
            AP,
            "X05",
            "refused",
            keylist="keys-states.json",
            refuse="key retired",
            note="A retired key.",
        ),
        sg(
            f"{u}x05-w84.psv",
            "decam-test",
            AP,
            "W84",
            "signed",
            keylist="keys-states.json",
            signed_scope="W84",
            vouches={c: ["W84"] for c in AP},
            warn=["key not yet active"],
            note="A key not yet active signs, warned: its signatures count once it is.",
        ),
        sg(
            f"{u}malformed-blank-line.psv",
            "rubin-test",
            AP,
            "X05",
            "refused",
            refuse="malformed: blank line",
            note="A file a verifier would call malformed.",
        ),
        sg(
            f"{u}x05-single.psv",
            "decam-test",
            AP,
            "W84",
            "refused",
            refuse="scope names none of the file's stations",
            note="A scope that covers no observation.",
        ),
        sg(
            f"{u}x05-two-programs.psv",
            "x05-prog-test",
            AP,
            "auto",
            "refused",
            refuse="would vouch for X05/01, not granted",
            note="Keeping X05/02 and leaving out X05/01 would vouch for all X05 observations: refused.",
        ),
        sg(
            f"{u}x05-two-programs.psv",
            "x05-prog-test",
            AP,
            "X05/02",
            "refused",
            refuse="scope names X05/02; the file's X05 observations have programs 01 02",
            note="An explicit scope naming fewer programs than the station's observations have.",
        ),
        sg(
            "tamper-row.psv",
            "rubin-test",
            AP,
            "X05",
            "refused",
            refuse="signature 1 is not valid",
            note="A file changed since an earlier signer signed it.",
        ),
        sg(
            f"{u}x05-260-ambiguous.psv",
            "rubin-test",
            AP,
            "auto",
            "signed",
            signed_scope="X05/02",
            vouches={c: ["X05"] for c in AP},
            left_out={"260": "not granted"},
            note="rubin-test's bare X05 grant covers X05/02; 260 is not granted.",
        ),
    ]


def programs():
    """Writes programs.json, cut from the whole list if --programs names it; keeps it otherwise."""
    if "--programs" in sys.argv:
        whole = json.loads(Path(sys.argv[sys.argv.index("--programs") + 1]).read_text())
        cut = [e for e in whole if e["observatory_code"] in STATIONS]
        (GOLD / "programs.json").write_text(json.dumps(cut, indent=1) + "\n")
    assert (GOLD / "programs.json").exists(), "programs.json is missing: give --programs"


def main():
    programs()
    ks = keys("--new-keys" in sys.argv)
    lists = {
        "keys.json": keylist(ks),
        "keys-widened.json": keylist(ks, grants={"decam-test": [(AP, ["W84", "X05"])]}),
        "keys-states.json": keylist(
            ks,
            dates={
                "rubin-test": {"retired": "2027-01-12"},
                "decam-test": {"active": "2027-02-01T00:00:00Z"},
                "orbit-test": {"expires": "2027-01-01"},
            },
        ),
    }
    for name, value in {**lists, **{f"policies/{k}": v for k, v in POLICIES.items()}}.items():
        (GOLD / name).parent.mkdir(exist_ok=True)
        (GOLD / name).write_text(json.dumps(value, indent=2) + "\n")
    files, cases = build(ks)
    (GOLD / "psv").mkdir(exist_ok=True)
    for old in (GOLD / "psv").glob("*.psv"):
        old.unlink()
    for name, data in files.items():
        (GOLD / "psv" / name).write_bytes(data)
    plain = unsigned()
    (GOLD / "psv" / "unsigned").mkdir(exist_ok=True)
    for old in (GOLD / "psv" / "unsigned").glob("*.psv"):
        old.unlink()
    for name, text in plain.items():
        (GOLD / "psv" / "unsigned" / name).write_text(text)
    expected = {
        "now": NOW,
        "programs": "programs.json",
        "cases": cases,
        "scopes": scopes(),
        "signings": signings(files, plain),
    }
    (GOLD / "expected.json").write_text(json.dumps(expected, indent=2) + "\n")
    print(f"{len(files)} files, {len(cases)} cases")


if __name__ == "__main__":
    main()
