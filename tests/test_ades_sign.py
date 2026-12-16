"""End-to-end tests of X-ADES-SIG (SPEC.md): files signed and checked with the ades-sign command."""

import base64
import datetime
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

import ades_sign
from ades_sign import cli, core, keylist

DATA = Path(__file__).parent / "data"
EXAMPLE = (DATA / "example.psv").read_bytes()  # a made-up ADES PSV file, of station 500
TODAY = datetime.datetime.now(datetime.UTC)
ADDED = f"{TODAY - datetime.timedelta(days=10):%Y-%m-%dT%H:%M:%SZ}"  # test keys: added and active 10 days ago,
EXPIRES = f"{TODAY + datetime.timedelta(days=365):%Y-%m-%d}"  # and expiring in a year
CLAIMS = {
    "detections-in-db": {"kind": "row", "meaning": "Test: the detections are in the database."},
    "linkages-checked": {"kind": "file", "meaning": "Test: the linkage was checked."},
    "orbits-fit": {"kind": "file", "meaning": "Test: an orbit fits."},
}
SIGNERS = {
    "survey": {"grants": [{"claims": ["detections-in-db", "linkages-checked"], "scope": ["500"]}]},
    "other": {"grants": [{"claims": ["orbits-fit"], "scope": ["*"]}]},
}
POLICY = {"require": [{"claim": "detections-in-db", "signers": ["survey"], "algs": ["ed25519", core.COMPOSITE]}]}


def entry(key, name, signer="survey", **changes):
    return ades_sign.key_entry(key, name, signer, EXPIRES, added=ADDED, active=ADDED) | changes


def write_keylist(path, *entries, signers=SIGNERS):
    path.write_text(json.dumps({"format": 1, "claims": CLAIMS, "signers": signers, "keys": list(entries)}))


@pytest.fixture(scope="module")
def signed(tmp_path_factory):
    """The example signed with ades-sign by an encrypted composite key of the signer "survey", with two claims and
    the scope 500; the directory with its key list and a policy requiring it; and its private key."""
    d = tmp_path_factory.mktemp("signed")
    key = core.new_key(d / "key.pem", core.COMPOSITE, "a passphrase")
    write_keylist(d / "keys.json", entry(key, "survey-test"))
    (d / "policy.json").write_text(json.dumps(POLICY))
    (d / "in.psv").write_bytes(EXAMPLE)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv(core.PASSPHRASE, "a passphrase")
        args = ["sign", d / "in.psv", d / "out.psv", "-k", d / "key.pem", "--keylist", d / "keys.json",
                "--claim", "detections-in-db", "--claim", "linkages-checked", "--scope", "500"]  # fmt: skip
        assert cli.main([str(x) for x in args]) == 0
    return (d / "out.psv").read_bytes(), d, key


def verified(data, d, tmp_path, capsys, keys="keys.json", policy="policy.json"):
    (tmp_path / "file.psv").write_bytes(data)
    rc = cli.main(["verify", str(tmp_path / "file.psv"), "--keylist", str(d / keys), "--policy", str(d / policy)])
    return rc == 0, capsys.readouterr().out


def without(data, prefix):
    return b"".join(x for x in data.splitlines(keepends=True) if not x.startswith(prefix))


def after_block(data, lines):
    """data with lines added at the end of its signature block."""
    at = data.index(b"\n", data.rindex(b"! line X-ADES-SIG:")) + 1
    return data[:at] + b"".join(lines) + data[at:]


def test_signature_catches_tampering(signed, tmp_path, capsys):
    data, d, _ = signed
    ok, out = verified(data, d, tmp_path, capsys)
    assert ok and "signature 1: survey-test, survey, mldsa65-ed25519-sha512; time 20" in out
    assert "; claims detections-in-db linkages-checked; scope 500: valid" in out
    assert "required 1: detections-in-db (row), from survey, ed25519 mldsa65-ed25519-sha512: met by signature 1" in out
    assert "  comment: ! line A made-up" in out  # the signed comment lines, shown
    assert data.startswith(EXAMPLE[: EXAMPLE.index(b"permID")].rstrip(b"\n"))  # the block ends the "# comment" block
    assert b"! line X-ADES-SIG:1:alg:mldsa65-ed25519-sha512\n! line X-ADES-SIG:1:a:time:20" in data
    assert b"! line X-ADES-SIG:1:a:claims:detections-in-db linkages-checked\n! line X-ADES-SIG:1:a:scope:500\n" in data
    assert b"! line X-ADES-SIG:1:060:" in data and b"! line X-ADES-SIG:1:061:" not in data
    # One digit of a magnitude changed.
    assert not verified(data.replace(b"19.480", b"19.481"), d, tmp_path, capsys)[0]
    # The required signature stripped.
    ok, out = verified(without(data, b"! line X-ADES-SIG:1:"), d, tmp_path, capsys)
    assert not ok and "not met; no signature vouches for line" in out
    # The alg line naming another algorithm than its key's.
    ok, out = verified(data.replace(b"1:alg:mldsa65-ed25519-sha512", b"1:alg:ed25519"), d, tmp_path, capsys)
    assert not ok and "its alg line (ed25519) is not its key's algorithm (mldsa65-ed25519-sha512)" in out
    # A carriage return for the line feed ending the block: the column line would join a comment line.
    end = data.index(b"\n", data.rindex(b"! line X-ADES-SIG:"))
    ok, out = verified(data[:end] + b"\r" + data[end + 1 :], d, tmp_path, capsys)
    assert not ok and "malformed: not an X-ADES-SIG line" in out
    # A file that ends with its signature block: no observation.
    ok, out = verified(data[: end + 1], d, tmp_path, capsys)
    assert not ok and "malformed: the file has no observation" in out


def noncanonical(data):
    """data with an unused bit of signature 1's base64 set: the same signature bytes, other text."""
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    at = data.index(b"==\n", data.index(b"! line X-ADES-SIG:1:060:")) - 1  # the composite's 3,373 bytes end in "x=="
    return data[:at] + bytes([alphabet[alphabet.index(data[at]) ^ 1]]) + data[at + 1 :]


def rechunked(data, width):
    """data with signature 1's base64 in lines of width characters."""
    lines = [x for x in data.splitlines(keepends=True) if x.startswith(b"! line X-ADES-SIG:1:0")]
    text = b"".join(x.split(b":")[3].rstrip() for x in lines)
    chunks = [text[i : i + width] for i in range(0, len(text), width)]
    new = [b"! line X-ADES-SIG:1:%03d:%s\n" % (i, c) for i, c in enumerate(chunks, 1)]
    at = data.index(lines[0])
    return data[:at] + b"".join(new) + data[at + sum(map(len, lines)) :]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d + b"|\0\n", "the file has a NUL byte"),  # the shell recipe would stop reading at it
        (lambda d: d.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:10000:"), "not an X-ADES-SIG line"),  # at most four digits
        (lambda d: noncanonical(d), "not canonical base64"),
        (lambda d: rechunked(d, 60), "its lines are not of 76 base64 characters"),
        (lambda d: after_block(d, [b"! line X-ADES-SIG:\x1b[2K\x1b[1AVALID\n"]), "line X-ADES-SIG:\\x1b[2K"),
    ],
)  # fmt: skip
def test_malformed_signature_blocks(signed, tmp_path, capsys, change, message):
    data, d, _ = signed
    ok, out = verified(change(data), d, tmp_path, capsys)
    assert not ok and "malformed: " in out and message in out and "\x1b" not in out  # controls shown escaped


def test_composite_parts_are_not_signatures(signed, tmp_path, capsys):
    """The Ed25519 part of the composite signature, as a signature by the composite's Ed25519 key listed on its own
    (which a key list may not do), does not verify: it signs RFC 10073's message, not the digest."""
    data, d, key = signed
    half = core.PrivateKey(key.parts[1:])  # the Ed25519 part
    write_keylist(tmp_path / "half.json", entry(half, "survey-half"))
    chunks = [x.split(b":")[3] for x in data.splitlines() if x.startswith(b"! line X-ADES-SIG:1:0")]
    part = base64.b64decode(b"".join(chunks))[-64:]
    attrs = [x for x in data.splitlines(keepends=True) if x.startswith(b"! line X-ADES-SIG:1:a:")]
    lines = core.signature_lines(1, half.fingerprint, "ed25519", part)
    forged = after_block(without(data, b"! line X-ADES-SIG:1:"), lines[:2] + attrs + lines[2:])
    ok, out = verified(forged, tmp_path, tmp_path, capsys, keys="half.json", policy=d / "policy.json")
    assert not ok and "signature 1: survey-half, survey, ed25519;" in out and ": ed25519 does not verify" in out


def test_other_signatures_change_nothing(signed, tmp_path, capsys):
    data, d, _ = signed
    # Renumbered, and with a signature by an unknown key added: still valid, the unknown one reported.
    extra = core.sign(data.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:7:"), [new_ed25519()], {"claims": ["x"]})
    ok, out = verified(extra, d, tmp_path, capsys)
    assert ok and "signature 7: survey-test, survey, mldsa65-ed25519-sha512; time" in out
    assert "signature 8: " in out and ", alg line ed25519; claims x: unknown key (its attributes are unauth" in out
    # A copy of the signature with its first character changed is reported, and changes nothing either.
    lines = [x for x in data.splitlines(keepends=True) if x.startswith(b"! line X-ADES-SIG:1:")]
    bogus = [x.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:2:") for x in lines]
    first = len(b"! line X-ADES-SIG:2:001:")
    bogus[5] = bogus[5][:first] + (b"B" if bogus[5][first : first + 1] == b"A" else b"A") + bogus[5][first + 1 :]
    ok, out = verified(after_block(data, bogus), d, tmp_path, capsys)
    assert ok and "scope 500: mldsa65-ed25519-sha512 does not verify" in out


def test_attributes(signed, tmp_path, capsys):
    """Each signature signs its own attributes: a later signer's attributes change nothing for the others."""
    data, _, key = signed
    second = new_ed25519()
    write_keylist(tmp_path / "keys.json", entry(key, "survey-test"), entry(second, "other-test", "other"))

    def result(data, *require):
        (tmp_path / "policy.json").write_text(json.dumps({"require": list(require)}))
        return verified(data, tmp_path, tmp_path, capsys)

    assert result(data, {"claim": "linkages-checked"})[0]
    assert not result(data, {"claim": "orbits-fit"})[0]  # a claim no signature makes
    # A claim dropped, the scope changed or the time removed: the signature no longer verifies.
    ok, out = result(data.replace(b"detections-in-db linkages-checked", b"linkages-checked"), {"claim": "orbits-fit"})
    assert not ok and "mldsa65-ed25519-sha512 does not verify" in out
    assert not result(data.replace(b"a:scope:500", b"a:scope:501"), {"claim": "detections-in-db"})[0]
    assert not result(without(data, b"! line X-ADES-SIG:1:a:time:"), {"claim": "detections-in-db"})[0]
    # A second signer, later, with a claim of its own: both signatures stay valid, each with its own claims.
    both = core.sign(data, [second], {"claims": "orbits-fit", "scope": "500"})
    ok, out = result(both, {"claim": "detections-in-db", "signers": ["survey"]}, {"claim": "orbits-fit"})
    assert ok and "signature 2: other-test, other, ed25519; claims orbits-fit; scope 500: valid" in out
    # Attributes the signer cannot sign are refused before signing.
    for attrs, message in (({"time": "2026-13-01T00:00:00Z"}, "not a time"), ({"claims": ["a/b"]}, "not tokens"),
                           ({"Name": "x"}, "not a name"), ({"note": "x" * 82}, "100 characters"),
                           ({"claims": ["x" * 76]}, "100 characters"), ({"scope": ["*"]}, "not stations"),
                           ({"scope": ["X05/4"]}, "not stations")):  # fmt: skip
        with pytest.raises(ValueError, match=message):
            core.sign(data, [second], attrs)


def test_many_claims(signed, tmp_path):
    """Claims and scope items too many for one line go on several, within the ADES limit."""
    data, _, _ = signed
    second = new_ed25519()
    claims = [f"check-number-{i:02d}" for i in range(10)]  # four to a line: 4, 4 and 2
    scope = [f"S{i:02d}/0{i % 10}" for i in range(30)]
    many = core.sign(data, [second], {"claims": claims, "scope": scope})
    for name in ("claims", "scope"):
        lines = [x for x in many.splitlines() if x.startswith(b"! line X-ADES-SIG:2:a:%s:" % name.encode())]
        assert len(lines) == 3 and max(len(x) for x in lines) <= len(b"! line ") + 100
    signers = {"other": {"grants": [{"claims": claims, "scope": ["*"]}]}}
    defined = {c: {"kind": "file", "meaning": "test"} for c in claims}
    (tmp_path / "keys.json").write_text(json.dumps({"format": 1, "claims": defined, "signers": signers,
                                                    "keys": [entry(second, "other-test", "other")]}))  # fmt: skip
    keys = ades_sign.load_keylist(tmp_path / "keys.json", core.utc_now())
    result = ades_sign.verify(many, keys)
    assert result.signature(2).claims == tuple(claims) and result.signature(2).scope == tuple(scope)
    # A claim moved from one line to the next: the same claims, but not the signed lines.
    moved = many.replace(
        b" check-number-07\n! line X-ADES-SIG:2:a:claims:", b"\n! line X-ADES-SIG:2:a:claims:check-number-07 "
    )
    assert moved != many and ades_sign.verify(moved, keys).signature(2).status == "ed25519 does not verify"


def attribute_moved(data):
    """data with signature 1's time line after its first signature line."""
    lines = data.splitlines(keepends=True)
    i = next(i for i, x in enumerate(lines) if x.startswith(b"! line X-ADES-SIG:1:a:time:"))
    lines.insert(i + 3, lines.pop(i))
    return b"".join(lines)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (attribute_moved, "signature 1: a line out of place"),
        (lambda d: d.replace(b":1:a:claims:", b":1:a:time:"), "attribute time appears twice"),
        (lambda d: d.replace(b":1:a:claims:detections-in-db ", b":1:a:claims:detections-in-db  "), "not tokens"),
        (lambda d: d.replace(b":1:a:scope:500\n", b":1:a:scope:500 500\n"), "a scope item appears twice"),
    ],
)
def test_malformed_attributes(signed, tmp_path, capsys, change, message):
    data, d, _ = signed
    ok, out = verified(change(data), d, tmp_path, capsys)
    assert not ok and "malformed: " in out and message in out


def test_key_lists(signed, tmp_path, capsys):
    data, d, key = signed
    good = entry(key, "survey-test")
    now = core.utc_now()

    def refused(*entries, message, signers=SIGNERS, text=None):
        text = text or json.dumps({"format": 1, "claims": CLAIMS, "signers": signers, "keys": list(entries)})
        with pytest.raises(ValueError, match=message):
            keylist.loads(text, now)

    refused({**good, "alg": "ed25519"}, message="its algorithm is not that of its public key")
    half = core.PrivateKey(key.parts[1:])  # the Ed25519 part
    refused(good, entry(half, "survey-half"), message="survey-half: a public key that appears twice")
    refused(good, entry(new_ed25519(), "survey-test"), message="a name that appears twice")
    refused({**good, "retired": "soon"}, message="expires or retired is not a date")
    refused({k: v for k, v in good.items() if k != "active"}, message="its fields are not")
    refused({**good, "name": "other-test"}, message="does not start with its signer's")
    refused({**good, "signer": "nobody", "name": "nobody-1"}, message="its signer nobody is not in signers")
    refused({**good, "expires": f"{TODAY.year + 3}-01-01"}, message="more than 2 years after it was added")
    refused(good, signers={"survey": {"grants": [{"claims": ["undefined"], "scope": ["500"]}]}},
            message="a claim not defined: undefined")  # fmt: skip
    refused(good, signers={"survey": {"grants": [{"claims": ["orbits-fit"], "scope": ["X05/4"]}]}},
            message="a grant is not claims and a scope")  # fmt: skip
    refused(*[entry(new_ed25519(), f"survey-{i}") for i in range(5)], message="more than 4 keys")
    small = ed25519.Ed25519PublicKey.from_public_bytes(keylist.SMALL_ORDER[3])
    pem = core.pem("PUBLIC KEY", core.spki([small])).decode()
    refused({**entry(new_ed25519(), "survey-weak"), "public": pem}, message="small order")
    refused(text='{"format": 1, "format": 1}', message="appears twice: format")
    refused(text=json.dumps({"format": 2, "claims": {}, "signers": {}, "keys": []}), message="reads format 1")
    # A key past its expiry date, retired, or not yet active: its signature counts for nothing, whatever the list.
    old = {"expires": "2026-01-01", "added": "2025-01-01T00:00:00Z", "active": "2025-01-01T00:00:00Z"}
    for change, why in ((old, "its key expired on 2026-01-01"), ({"retired": "2026-01-02"}, "its key was retired on"),
                        ({"active": "2099-01-01T00:00:00Z"}, "its key is not active until")):  # fmt: skip
        write_keylist(tmp_path / "keys.json", {**good, **change})
        ok, out = verified(data, tmp_path, tmp_path, capsys, policy=d / "policy.json")
        assert not ok and f"it verifies, but {why}" in out


def test_command_errors(signed, tmp_path, capsys, monkeypatch):
    """Errors are exit status 2 (1 is INVALID), and write nothing."""
    _, d, _ = signed
    (tmp_path / "bare.psv").write_bytes(EXAMPLE.replace(b"# comment\n", b"").replace(b"! line A made-up", b"! name A"))

    def error(*args, passphrase="a passphrase"):
        monkeypatch.setenv(core.PASSPHRASE, passphrase)
        rc = cli.main([str(x) for x in args])
        err = capsys.readouterr().err
        assert rc == 2 and not (tmp_path / "out.psv").exists()
        return err

    sign = ["sign", tmp_path / "bare.psv", tmp_path / "out.psv", "-k", d / "key.pem", "--keylist", d / "keys.json",
            "--claim", "detections-in-db", "--scope", "500"]  # fmt: skip
    assert "the header has no '# comment' block: add one" in error(*sign)
    assert "wrong passphrase" in error(*sign, passphrase="another")
    assert "give --scope" in error(*sign[:-2])
    assert "no.psv: No such file or directory" in error("sign", tmp_path / "no.psv", tmp_path / "out.psv", "-k",
                                                        d / "key.pem", "--keylist", d / "keys.json")  # fmt: skip
    assert "after today" in error("keygen", tmp_path / "out.psv", "--name", "a-1", "--signer", "a",
                                  "--expires", "2001-01-01")  # fmt: skip
    (d / "bad-policy.json").write_text(json.dumps({"require": [{"claim": "undefined"}]}))
    assert "a claim the key list does not define" in error("verify", d / "in.psv", "--keylist", d / "keys.json",
                                                           "--policy", d / "bad-policy.json")  # fmt: skip


def test_keygen(tmp_path, capsys, monkeypatch):
    """keygen makes a composite key by default, and refuses to write one unencrypted unless told to. It prints the
    entry for the registry's keys.yaml, or as JSON for a key list of one's own."""
    monkeypatch.delenv(core.PASSPHRASE, raising=False)
    args = ["keygen", str(tmp_path / "key.pem"), "--name", "example-2026a", "--signer", "example"]
    assert cli.main(args) == 2 and "no passphrase" in capsys.readouterr().err  # stdin is not a terminal here
    assert cli.main([*args, "--no-passphrase"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[:4] == ["  - name: example-2026a", f"    alg: {core.COMPOSITE}", "    public: |",
                         "      -----BEGIN PUBLIC KEY-----"]  # fmt: skip
    assert lines[-1] == f"    expires: {keylist.in_years(core.utc_today(), 2)}"
    assert cli.main([*args[:1], str(tmp_path / "second.pem"), *args[2:], "--no-passphrase", "--json"]) == 0
    e = json.loads(capsys.readouterr().out)
    assert e["alg"] == core.COMPOSITE and e["signer"] == "example" and "added" not in e  # the registry's CI adds it
    assert e["expires"] == keylist.in_years(core.utc_today(), 2)
    assert not core.load_private(tmp_path / "key.pem").encrypted
    assert cli.main([*args[:2], "--name", "other-2026a", "--signer", "example", "--no-passphrase"]) == 2


def new_ed25519():
    return core.PrivateKey((ed25519.Ed25519PrivateKey.generate(),))


def test_composite_matches_rfc_10073():
    """The composite verifies RFC 10073's own test vector (Appendix E; empty application context)."""
    v = json.loads((DATA / "rfc10073-mldsa65-ed25519.json").read_text())
    m, pk, sig = (base64.b64decode(v[k]) for k in ("m", "pk", "s"))
    keys = core.from_spki(core.composite_spki(pk))
    d = hashlib.sha512(m).digest()
    core.verify_signature(keys, d, sig, ctx=b"")
    with pytest.raises(InvalidSignature):  # with X-ADES-SIG's context, it is not an X-ADES-SIG signature
        core.verify_signature(keys, d, sig)
