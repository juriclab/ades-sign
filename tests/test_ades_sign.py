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
    """The example signed with ades-sign by an encrypted composite key of the role "survey"; the path of a key list
    holding that key and of a policy requiring it; and its private keys."""
    d = tmp_path_factory.mktemp("signed")
    key = core.new_key(core.COMPOSITE, d / "key.pem", "a passphrase")
    (d / "keys.json").write_text(json.dumps({"keys": [core.key_entry("survey-test", "survey", key, EXPIRES)]}))
    (d / "policy.json").write_text(json.dumps(POLICY))
    (d / "in.psv").write_bytes(EXAMPLE)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv(core.PASSPHRASE, "a passphrase")
        args = ["sign", str(d / "in.psv"), str(d / "out.psv"), "-k", str(d / "key.pem"), "--keys", str(d / "keys.json")]
        assert cli.main(args) == 0
    return (d / "out.psv").read_bytes(), d, key


def verified(data, d, tmp_path, capsys, keys="keys.json", policy="policy.json"):
    (tmp_path / "file.psv").write_bytes(data)
    rc = cli.main(["verify", str(tmp_path / "file.psv"), "--keys", str(d / keys), "--policy", str(d / policy)])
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
    assert ok and f"required 1, {ACCEPTED}: signature 1 (survey-test, survey, mldsa65-ed25519-sha512)" in out
    assert data.startswith(EXAMPLE[: EXAMPLE.index(b"permID")].rstrip(b"\n"))  # the block ends the "# comment" block
    assert b"! line X-ADES-SIG:1:alg:mldsa65-ed25519-sha512\n! line X-ADES-SIG:1:001:" in data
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
    edkey = next(k for k in key if isinstance(k, ed25519.Ed25519PrivateKey))
    (tmp_path / "half.json").write_text(json.dumps({"keys": [core.key_entry("half", "survey", [edkey], EXPIRES)]}))
    chunks = [x.split(b":")[3] for x in data.splitlines() if x.startswith(b"! line X-ADES-SIG:1:0")]
    part = base64.b64decode(b"".join(chunks))[-64:]
    fp = core.fingerprint(core.spki([edkey.public_key()]))
    forged = after_block(without(data, b"! line X-ADES-SIG:1:"), core.signature_lines(1, fp, "ed25519", part))
    ok, out = verified(forged, tmp_path, tmp_path, capsys, keys="half.json", policy=d / "policy.json")
    assert not ok and "other: signature 1 (half, survey, ed25519): ed25519 does not verify" in out


def test_other_signatures_change_nothing(signed, tmp_path, capsys):
    data, d, _ = signed
    # Renumbered, and with a signature by an unknown key added: still valid, the unknown one reported.
    extra = core.sign(data.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:7:"), [[ed25519.Ed25519PrivateKey.generate()]])
    ok, out = verified(extra, d, tmp_path, capsys)
    assert ok and "signature 7 (survey-test, survey, mldsa65-ed25519-sha512)" in out
    assert "other: signature 8 (" in out and ", alg line ed25519): unknown key" in out  # what the file says it is
    # A copy of the signature with its first character changed is reported, and changes nothing either.
    lines = [x for x in data.splitlines(keepends=True) if x.startswith(b"! line X-ADES-SIG:1:")]
    bogus = [x.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:2:") for x in lines]
    first = len(b"! line X-ADES-SIG:2:001:")
    bogus[2] = bogus[2][:first] + (b"B" if bogus[2][first : first + 1] == b"A" else b"A") + bogus[2][first + 1 :]
    ok, out = verified(after_block(data, bogus), d, tmp_path, capsys)
    assert ok and "other: signature 2 (survey-test, survey, mldsa65-ed25519-sha512): mldsa65-ed25519-sha512 does" in out


def test_policies(signed, tmp_path, capsys):
    data, d, _ = signed
    second = ed25519.Ed25519PrivateKey.generate()
    entries = json.loads((d / "keys.json").read_text())["keys"] + [core.key_entry("other", "other", [second], EXPIRES)]
    (tmp_path / "keys.json").write_text(json.dumps({"keys": entries}))

    def valid(data, *require):
        (tmp_path / "policy.json").write_text(json.dumps({"require": list(require)}))
        return verified(data, tmp_path, tmp_path, capsys)[0]

    # The default policy: one valid signature by any current key.
    (tmp_path / "file.psv").write_bytes(data)
    assert cli.main(["verify", str(tmp_path / "file.psv"), "--keys", str(tmp_path / "keys.json")]) == 0
    # A role no signature has.
    assert not valid(data, {"role": "other"})
    # Two signatures required: a copy of one signature is two signatures by one key, not enough; another key's is.
    copy = [x.replace(b"X-ADES-SIG:1:", b"X-ADES-SIG:2:") for x in data.splitlines(keepends=True)
            if x.startswith(b"X-ADES-SIG:1:", 7)]  # fmt: skip
    assert not valid(after_block(data, copy), {}, {})
    assert valid(core.sign(data, [[second]]), {"role": "survey"}, {"role": "other", "algs": ["ed25519"]})
    # A policy that requires nothing is refused (it would make any file valid).
    (tmp_path / "policy.json").write_text(json.dumps({"require": []}))
    with pytest.raises(SystemExit) as e:
        verified(data, tmp_path, tmp_path, capsys)
    assert e.value.code == 2


def test_key_lists(signed, tmp_path, capsys):
    data, d, key = signed
    entry = json.loads((d / "keys.json").read_text())["keys"][0]

    def refused(*entries, message):
        (tmp_path / "keys.json").write_text(json.dumps({"keys": list(entries)}))
        with pytest.raises(ValueError, match=message):
            core.keyring(tmp_path / "keys.json")

    refused({**entry, "alg": "ed25519"}, message="its algorithm is not that of its public key")
    edkey = next(k for k in key if isinstance(k, ed25519.Ed25519PrivateKey))
    refused(entry, core.key_entry("half", "survey", [edkey], EXPIRES), message="half: a public key that appears twice")
    refused({**entry, "retired": "soon"}, message="retired is not a date")
    refused({k: v for k, v in entry.items() if k != "expires"}, message="its fields are not")
    # A key past its expiry date: its signature is no longer enough, whatever the list's age.
    (tmp_path / "keys.json").write_text(json.dumps({"keys": [{**entry, "expires": "2026-01-01"}]}))
    ok, out = verified(data, tmp_path, tmp_path, capsys, policy=d / "policy.json")
    assert not ok and "valid, but its key expired on 2026-01-01" in out


def test_sign_needs_a_comment_block(signed, tmp_path):
    _, d, _ = signed
    (tmp_path / "bare.psv").write_bytes(EXAMPLE.replace(b"# comment\n", b"").replace(b"! line A made-up", b"! name A"))
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv(core.PASSPHRASE, "a passphrase")
        args = ["sign", str(tmp_path / "bare.psv"), str(tmp_path / "out.psv"), "-k", str(d / "key.pem")]
        assert cli.main(args) == 2 and not (tmp_path / "out.psv").exists()


def test_composite_matches_rfc_10073():
    """The composite verifies RFC 10073's own test vector (Appendix E; empty application context)."""
    v = json.loads((DATA / "rfc10073-mldsa65-ed25519.json").read_text())
    m, pk, sig = (base64.b64decode(v[k]) for k in ("m", "pk", "s"))
    keys = core.from_spki(core.composite_spki(pk))
    d = hashlib.sha512(m).digest()
    core.verify_signature(keys, d, sig, ctx=b"")
    with pytest.raises(InvalidSignature):  # with X-ADES-SIG's context, it is not an X-ADES-SIG signature
        core.verify_signature(keys, d, sig)
