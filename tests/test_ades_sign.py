"""End-to-end tests of X-ADES-SIG (SPEC.md): files signed and checked with the ades-sign command."""

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from ades_sign import cli, core

DATA = Path(__file__).parent / "data"
EXAMPLE = (DATA / "example.psv").read_bytes()  # a made-up ADES PSV file
EXPIRES = "2099-01-01"  # test keys expire after the tests
ACCEPTED = "a current survey key (ed25519, mldsa65-ed25519-sha512, ml-dsa-65)"
POLICY = {"require": [{"role": "survey", "algs": ["ed25519", core.COMPOSITE, "ml-dsa-65"]}]}


@pytest.fixture(scope="module")
def signed(tmp_path_factory):
    """The example signed with ades-sign by an encrypted composite key of the role "survey", with two claims; the
    path of a key list holding that key and of a policy requiring it; and its private keys."""
    d = tmp_path_factory.mktemp("signed")
    key = core.new_key(d / "key.pem", core.COMPOSITE, "a passphrase")
    (d / "keys.json").write_text(json.dumps({"keys": [core.key_entry(key, "survey-test", "survey", EXPIRES)]}))
    (d / "policy.json").write_text(json.dumps(POLICY))
    (d / "in.psv").write_bytes(EXAMPLE)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv(core.PASSPHRASE, "a passphrase")
        args = [
            "sign",
            str(d / "in.psv"),
            str(d / "out.psv"),
            "-k",
            str(d / "key.pem"),
            "--keylist",
            str(d / "keys.json"),
            "--claim",
            "detections-in-db",
            "--claim",
            "linkages-checked",
        ]
        assert cli.main(args) == 0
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
    assert ok and f"required 1, {ACCEPTED}: signature 1 (survey-test, survey, mldsa65-ed25519-sha512; time 20" in out
    assert "; claims detections-in-db linkages-checked)" in out
    assert "  comment: ! line A made-up" in out  # the signed comment lines, shown
    assert data.startswith(EXAMPLE[: EXAMPLE.index(b"permID")].rstrip(b"\n"))  # the block ends the "# comment" block
    assert b"! line X-ADES-SIG:1:alg:mldsa65-ed25519-sha512\n! line X-ADES-SIG:1:a:time:20" in data
    assert b"! line X-ADES-SIG:1:a:claims:detections-in-db linkages-checked\n! line X-ADES-SIG:1:001:" in data
    assert b"! line X-ADES-SIG:1:060:" in data and b"! line X-ADES-SIG:1:061:" not in data
    # One digit of a magnitude changed.
    assert not verified(data.replace(b"19.480", b"19.481"), d, tmp_path, capsys)[0]
    # The required signature stripped.
    ok, out = verified(without(data, b"! line X-ADES-SIG:1:"), d, tmp_path, capsys)
    assert not ok and f"{ACCEPTED}: none" in out
    # The alg line naming another algorithm than its key's.
    ok, out = verified(data.replace(b"1:alg:mldsa65-ed25519-sha512", b"1:alg:ed25519"), d, tmp_path, capsys)
    assert not ok and "its alg line (ed25519) is not its key's algorithm (mldsa65-ed25519-sha512)" in out
    # A carriage return for the line feed ending the block: the column line would join a comment line.
    end = data.index(b"\n", data.rindex(b"! line X-ADES-SIG:"))
    ok, out = verified(data[:end] + b"\r" + data[end + 1 :], d, tmp_path, capsys)
    assert not ok and "malformed: not an X-ADES-SIG line" in out
    # A file that ends with its signature block: reported, not a crash.
    ok, out = verified(data[: end + 1], d, tmp_path, capsys)
    assert not ok and f"required 1, {ACCEPTED}: none" in out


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
    (tmp_path / "half.json").write_text(json.dumps({"keys": [core.key_entry(half, "half", "survey", EXPIRES)]}))
    chunks = [x.split(b":")[3] for x in data.splitlines() if x.startswith(b"! line X-ADES-SIG:1:0")]
    part = base64.b64decode(b"".join(chunks))[-64:]
    forged = after_block(
        without(data, b"! line X-ADES-SIG:1:"), core.signature_lines(1, half.fingerprint, "ed25519", part)
    )
    ok, out = verified(forged, tmp_path, tmp_path, capsys, keys="half.json", policy=d / "policy.json")
    assert not ok and "other: signature 1 (half, survey, ed25519): ed25519 does not verify" in out


def test_other_signatures_change_nothing(signed, tmp_path, capsys):
    data, d, _ = signed
    # Renumbered, and with a signature by an unknown key added: still valid, the unknown one reported.
    extra = core.sign(data.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:7:"), [new_ed25519()])
    ok, out = verified(extra, d, tmp_path, capsys)
    assert ok and "signature 7 (survey-test, survey, mldsa65-ed25519-sha512; time" in out
    assert "other: signature 8 (" in out and ", alg line ed25519): unknown key" in out  # what the file says it is
    # A copy of the signature with its first character changed is reported, and changes nothing either.
    lines = [x for x in data.splitlines(keepends=True) if x.startswith(b"! line X-ADES-SIG:1:")]
    bogus = [x.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:2:") for x in lines]
    first = len(b"! line X-ADES-SIG:2:001:")
    bogus[4] = bogus[4][:first] + (b"B" if bogus[4][first : first + 1] == b"A" else b"A") + bogus[4][first + 1 :]
    ok, out = verified(after_block(data, bogus), d, tmp_path, capsys)
    assert ok and "other: signature 2 (survey-test, survey, mldsa65-ed25519-sha512; time" in out
    assert "linkages-checked): mldsa65-ed25519-sha512 does not verify" in out


def test_policies(signed, tmp_path, capsys):
    data, d, _ = signed
    second = new_ed25519()
    entries = json.loads((d / "keys.json").read_text())["keys"] + [core.key_entry(second, "other", "other", EXPIRES)]
    (tmp_path / "keys.json").write_text(json.dumps({"keys": entries}))

    def valid(data, *require):
        (tmp_path / "policy.json").write_text(json.dumps({"require": list(require)}))
        return verified(data, tmp_path, tmp_path, capsys)[0]

    # The default policy: one valid signature by any current key.
    (tmp_path / "file.psv").write_bytes(data)
    assert cli.main(["verify", str(tmp_path / "file.psv"), "--keylist", str(tmp_path / "keys.json")]) == 0
    # A role no signature has.
    assert not valid(data, {"role": "other"})
    # Two signatures required: a copy of one signature is two signatures by one key, not enough; another key's is.
    copy = [x.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:2:") for x in data.splitlines(keepends=True)
            if x.startswith(b"X-ADES-SIG:1:", 7)]  # fmt: skip
    assert not valid(after_block(data, copy), {}, {})
    assert valid(core.sign(data, [second]), {"role": "survey"}, {"role": "other", "algs": ["ed25519"]})
    # A policy that requires nothing, or misspells a field, is refused, by the command and the library alike.
    for policy in ({"require": []}, {"require": [{"roles": "survey"}]}, {"require": [{}], "extra": 1}):
        (tmp_path / "policy.json").write_text(json.dumps(policy))
        args = ["verify", str(tmp_path / "file.psv"), "--keylist", str(tmp_path / "keys.json")]
        assert cli.main([*args, "--policy", str(tmp_path / "policy.json")]) == 2
        assert "policy: not at least one requirement" in capsys.readouterr().err
        with pytest.raises(ValueError, match="policy"):
            core.verify(data, core.load_keylist(tmp_path / "keys.json"), policy)


def test_attributes(signed, tmp_path, capsys):
    """Each signature signs its own attributes: a policy can require its claims, and a later signer's attributes
    change nothing for the others."""
    data, d, _ = signed
    second = new_ed25519()
    entries = json.loads((d / "keys.json").read_text())["keys"] + [core.key_entry(second, "other", "other", EXPIRES)]
    (tmp_path / "keys.json").write_text(json.dumps({"keys": entries}))

    def result(data, *require):
        (tmp_path / "policy.json").write_text(json.dumps({"require": list(require)}))
        return verified(data, tmp_path, tmp_path, capsys)

    ok, out = result(data, {"role": "survey", "claims": ["linkages-checked"]})
    assert ok and "required 1, a current survey key (any algorithm) claiming linkages-checked: signature 1" in out
    assert not result(data, {"claims": ["orbits-fit"]})[0]  # a claim no signature makes
    # A claim dropped, or the time removed: the signature no longer verifies.
    ok, out = result(data.replace(b"detections-in-db linkages-checked", b"linkages-checked"), {})
    assert not ok and "claims linkages-checked): mldsa65-ed25519-sha512 does not verify" in out
    assert not result(without(data, b"! line X-ADES-SIG:1:a:time:"), {})[0]
    # A second signer, later, with a claim of its own: both signatures stay valid, each with its own claims.
    both = core.sign(data, [second], {"claims": "orbits-fit"})
    ok, out = result(both, {"role": "survey", "claims": ["detections-in-db"]}, {"claims": ["orbits-fit"]})
    assert ok and "signature 2 (other, other, ed25519; claims orbits-fit)" in out
    # The second signature's claim moved to the first: neither verifies.
    moved = both.replace(b"! line X-ADES-SIG:2:a:claims:orbits-fit\n", b"").replace(
        b"! line X-ADES-SIG:1:a:claims:detections-in-db linkages-checked\n",
        b"! line X-ADES-SIG:1:a:claims:detections-in-db linkages-checked orbits-fit\n",
    )
    assert not result(moved, {"claims": ["orbits-fit"]})[0]
    # Attributes the signer cannot sign are refused before signing.
    for attrs, message in (({"time": "2026-13-01T00:00:00Z"}, "not a time"), ({"claims": ["a/b"]}, "not tokens"),
                           ({"Name": "x"}, "not a name"), ({"note": "x" * 82}, "100 characters"),
                           ({"claims": ["x" * 76]}, "100 characters")):  # fmt: skip
        with pytest.raises(ValueError, match=message):
            core.sign(data, [second], attrs)


def test_many_claims(signed, tmp_path, capsys):
    """Claims too many for one line go on several, within the ADES limit; the signature's claims are all of them."""
    data, d, _ = signed
    second = new_ed25519()
    entries = json.loads((d / "keys.json").read_text())["keys"] + [core.key_entry(second, "other", "other", EXPIRES)]
    (tmp_path / "keys.json").write_text(json.dumps({"keys": entries}))
    claims = [f"check-number-{i:02d}" for i in range(10)]  # four to a line: 4, 4 and 2
    many = core.sign(data, [second], {"claims": claims})
    lines = [x for x in many.splitlines() if x.startswith(b"! line X-ADES-SIG:2:a:claims:")]
    assert len(lines) == 3 and max(len(x) for x in lines) <= len(b"! line ") + 100
    (tmp_path / "policy.json").write_text(json.dumps({"require": [{"role": "other", "claims": claims[-2:]}]}))
    ok, out = verified(many, tmp_path, tmp_path, capsys)
    assert ok and f"(other, other, ed25519; claims {' '.join(claims)})" in out
    # A claim moved from one line to the next: the same claims, but not the signed lines.
    moved = many.replace(
        b" check-number-07\n! line X-ADES-SIG:2:a:claims:", b"\n! line X-ADES-SIG:2:a:claims:check-number-07 "
    )
    ok, out = verified(moved, tmp_path, tmp_path, capsys)
    assert moved != many and not ok and "ed25519 does not verify" in out


def attribute_moved(data):
    """data with signature 1's time line after its first signature line."""
    lines = data.splitlines(keepends=True)
    i = next(i for i, x in enumerate(lines) if x.startswith(b"! line X-ADES-SIG:1:a:time:"))
    lines.insert(i + 2, lines.pop(i))
    return b"".join(lines)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (attribute_moved, "signature 1: a line out of place"),
        (lambda d: d.replace(b":1:a:claims:", b":1:a:time:"), "attribute time appears twice"),
        (lambda d: d.replace(b":1:a:claims:detections-in-db ", b":1:a:claims:detections-in-db  "), "not tokens"),
    ],
)
def test_malformed_attributes(signed, tmp_path, capsys, change, message):
    data, d, _ = signed
    ok, out = verified(change(data), d, tmp_path, capsys)
    assert not ok and "malformed: " in out and message in out


def test_key_lists(signed, tmp_path, capsys):
    data, d, key = signed
    entry = json.loads((d / "keys.json").read_text())["keys"][0]

    def refused(*entries, message):
        (tmp_path / "keys.json").write_text(json.dumps({"keys": list(entries)}))
        with pytest.raises(ValueError, match=message):
            core.load_keylist(tmp_path / "keys.json")

    refused({**entry, "alg": "ed25519"}, message="its algorithm is not that of its public key")
    half = core.PrivateKey(key.parts[1:])  # the Ed25519 part
    refused(entry, core.key_entry(half, "half", "survey", EXPIRES), message="half: a public key that appears twice")
    refused(entry, core.key_entry(new_ed25519(), entry["name"], "survey", EXPIRES), message="a name that appears twice")
    refused({**entry, "retired": "soon"}, message="retired is not a date")
    refused({k: v for k, v in entry.items() if k != "expires"}, message="its fields are not")
    assert "retired" not in entry  # optional: a key list's entries need not say a key is not retired
    # A key past its expiry date: its signature is no longer enough, whatever the list's age.
    (tmp_path / "keys.json").write_text(json.dumps({"keys": [{**entry, "expires": "2026-01-01"}]}))
    ok, out = verified(data, tmp_path, tmp_path, capsys, policy=d / "policy.json")
    assert not ok and "valid, but its key expired on 2026-01-01" in out


def test_command_errors(signed, tmp_path, capsys, monkeypatch):
    """Errors are one line and exit status 2 (1 is INVALID), and write nothing."""
    _, d, _ = signed
    (tmp_path / "bare.psv").write_bytes(EXAMPLE.replace(b"# comment\n", b"").replace(b"! line A made-up", b"! name A"))

    def error(*args, passphrase="a passphrase"):
        monkeypatch.setenv(core.PASSPHRASE, passphrase)
        rc = cli.main([str(x) for x in args])
        err = capsys.readouterr().err
        assert rc == 2 and len(err.splitlines()) == 1 and not (tmp_path / "out.psv").exists()
        return err

    sign = ["sign", tmp_path / "bare.psv", tmp_path / "out.psv", "-k", d / "key.pem"]
    assert "the header has no '# comment' block: add one" in error(*sign)
    assert "wrong passphrase" in error(*sign, passphrase="another")
    assert "no.psv: No such file or directory" in error(
        "sign", tmp_path / "no.psv", tmp_path / "out.psv", "-k", d / "key.pem"
    )
    assert "not a date (YYYY-MM-DD) after today" in error("keygen", tmp_path / "out.psv", "--name", "a", "--role", "b",
                                                          "--expires", "2001-01-01")  # fmt: skip


def test_keygen(tmp_path, capsys, monkeypatch):
    """keygen makes a composite key by default, and refuses to write one unencrypted unless told to."""
    monkeypatch.delenv(core.PASSPHRASE, raising=False)
    args = ["keygen", str(tmp_path / "key.pem"), "--name", "example-2026a", "--role", "example-survey"]
    assert cli.main(args) == 2 and "no passphrase" in capsys.readouterr().err  # stdin is not a terminal here
    assert cli.main([*args, "--no-passphrase"]) == 0
    entry = json.loads(capsys.readouterr().out)
    assert entry["alg"] == core.COMPOSITE and entry["expires"] == cli.in_years(2)
    assert not core.load_private(tmp_path / "key.pem").encrypted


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
