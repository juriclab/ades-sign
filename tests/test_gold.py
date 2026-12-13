"""The gold sample (tests/gold): every case of expected.json, checked with the library and through the command."""

import json
from pathlib import Path

import pytest

import ades_sign
from ades_sign import cli, core, registry

GOLD = Path(__file__).parent / "gold"
EXPECTED = json.loads((GOLD / "expected.json").read_text())
NOW = EXPECTED["now"]
PROGRAMS = json.loads((GOLD / EXPECTED["programs"]).read_text())
AP = ["astrometry-ok", "photometry-ok"]


def keys(name):
    return ades_sign.load_keylist(GOLD / name, NOW)


def policy(name):
    return json.loads((GOLD / "policies" / name).read_text()) if name else None


def private(signer):
    return ades_sign.load_private(GOLD / "keys" / f"{signer}-2026a.pem")


@pytest.mark.parametrize("case", EXPECTED["cases"], ids=lambda c: f"{c['file']}:{c['keylist']}:{c['policy']}")
def test_verification(case):
    r = ades_sign.verify((GOLD / "psv" / case["file"]).read_bytes(), keys(case["keylist"]), policy(case["policy"]), NOW)
    if "malformed" in case:
        assert r.error and r.valid is False
        return
    assert r.error is None and r.valid == case["valid"]
    assert {q.require["claim"]: list(q.unmet) for q in r.requirements if not q.met} == case.get("unmet", {})
    for n in case.get("unknown_signatures", []):
        assert r.signature(n).key is None and "unauthenticated" in r.signature(n).status


@pytest.mark.parametrize("case", EXPECTED["scopes"], ids=lambda c: c["file"])
def test_scope(case):
    found = ades_sign.implied(ades_sign.read_observations((GOLD / "psv" / case["file"]).read_bytes()),
                              ades_sign.program_index(PROGRAMS))  # fmt: skip
    assert list(found.items) == case["scope"] and found.bare == case["bare"]


@pytest.mark.parametrize("case", EXPECTED["signings"], ids=lambda c: f"{c['file']}:{c['signer']}:{c['scope']}")
def test_signing(case):
    scope = "auto" if case["scope"] == "auto" else case["scope"].split()
    data = (GOLD / "psv" / case["file"]).read_bytes()
    plan = ades_sign.planned(data, private(case["signer"]).fingerprint, keys(case["keylist"]), case["claims"], scope,
                             ades_sign.program_index(PROGRAMS), NOW)  # fmt: skip
    assert ("signed" if plan.allowed(case["force"]) else "refused") == case["result"]
    if "refuse" in case:
        assert any(case["refuse"] in m for m in plan.refusals + plan.fatal), plan
    for w in case.get("warn", []):
        assert any(w in m for m in plan.refusals + plan.warnings), plan
    assert " ".join(plan.scope) == case.get("signed_scope", " ".join(plan.scope))
    assert {c: list(v) for c, v in plan.vouches.items()} == case.get(
        "vouches", {c: list(v) for c, v in plan.vouches.items()}
    )
    assert plan.left_out == case.get("left_out", plan.left_out)


@pytest.fixture
def frozen(monkeypatch, tmp_path):
    """The command at the gold sample's NOW, with an empty cache, and the MPC's list of program codes served from
    the sample (nothing is fetched from the network)."""
    monkeypatch.setattr(core, "utc_now", lambda: NOW)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    served = []

    def download(url, etag=None):
        served.append(url)
        assert url == registry.PROGRAMS
        return json.dumps(PROGRAMS).encode(), '"v1"'

    monkeypatch.setattr(registry, "download", download)
    return served


def run(capsys, *args):
    rc = cli.main([str(x) for x in args])
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_use_case_one(frozen, tmp_path, capsys):
    """Rubin and DECam each vouch for their own observations, signing one after the other, and orbit-test for the
    linkage; a third party verifies all three claims. Signing refuses what a signer is not granted."""
    unsigned, kl = GOLD / "psv" / "unsigned" / "x05-w84.psv", GOLD / "keys.json"
    f = tmp_path / "linkage.psv"

    def sign(signer, *args, src=f):
        return run(capsys, "sign", src, f, "-k", GOLD / "keys" / f"{signer}-2026a.pem", "--keylist", kl, *args)

    rc, _, err = sign("decam-test", "--claim", "astrometry-ok", "--scope", "W84 X05", src=unsigned)
    assert rc == 2 and "refused: not granted: X05" in err and not f.exists()
    rc, out, _ = sign("rubin-test", "--claim", AP[0], "--claim", AP[1], "--scope", "auto", "--dry-run", src=unsigned)
    assert rc == 0 and "scope X05" in out and "left out: W84 (not granted)" in out and not f.exists()
    assert sign("rubin-test", "--claim", AP[0], "--claim", AP[1], "--scope", "auto", src=unsigned)[0] == 0
    assert sign("decam-test", "--claim", AP[0], "--claim", AP[1], "--scope", "auto")[0] == 0
    rc, out, err = sign("orbit-test", "--claim", "linkage-ok", "--scope", "X05 W84")
    assert rc == 0 and "vouches for: linkage-ok: 6 observations" in out
    rc, out, _ = run(capsys, "verify", f, "--keylist", kl, "--policy", GOLD / "policies" / "app-link.json")
    assert rc == 0 and ": VALID" in out and "linkage-ok (file): met by signature 3" in out
    rc, out, _ = run(capsys, "verify", f, "--keylist", kl, "--json")
    result = json.loads(out)["files"][0]
    assert (
        rc == 0
        and result["valid"] is None
        and [s["scope"] for s in result["signatures"]] == [["X05"], ["W84"], ["X05", "W84"]]
    )
    assert frozen == [registry.PROGRAMS]  # --scope auto looks up programs: fetched once, then cached
    # A file changed after it was signed: the next signer is refused.
    f.write_bytes(f.read_bytes().replace(b"21.200|", b"21.300|"))
    rc, _, err = sign("ps-test", "--claim", AP[0], "--scope", "F51")
    assert rc == 2 and "signature 1 is not valid" in err


def test_scope_command(frozen, capsys):
    rc, out, _ = run(capsys, "scope", GOLD / "psv" / "unsigned" / "x05-w84-f51-programs.psv")
    assert rc == 0 and out.splitlines()[0] == "X05/02 W84/10 F51/00" and frozen == [registry.PROGRAMS]
    rc, out, _ = run(capsys, "scope", GOLD / "psv" / "unsigned" / "x05-260-ambiguous.psv", "--json")
    assert json.loads(out) == {"scope": ["X05/02", "260"], "bare": {"260": "more than one program: 09 0I"}}
    assert len(frozen) == 1  # cached: fetched once


def test_sign_programs(frozen, tmp_path, capsys):
    """--scope auto finds a block's program from its submitter; a signer granted one program signs only it."""
    f = tmp_path / "out.psv"
    args = ["sign", GOLD / "psv" / "unsigned" / "x05-w84-f51-programs.psv", f, "-k",
            GOLD / "keys" / "w84-prog-test-2026a.pem", "--keylist", GOLD / "keys.json", "--claim", AP[0]]  # fmt: skip
    rc, out, _ = run(capsys, *args, "--scope", "auto")
    assert rc == 0 and "scope W84/10" in out and b"! line X-ADES-SIG:1:a:scope:W84/10\n" in f.read_bytes()
    rc, _, err = run(capsys, *args, "--scope", "W84/11")
    assert rc == 2 and "not granted: W84/11" in err and "the file's W84 observations have programs 10" in err
