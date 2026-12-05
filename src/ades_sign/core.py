"""X-ADES-SIG: signatures embedded in the "# comment" block of an ADES PSV file (SPEC.md)."""

import base64
import datetime
import hashlib
import json
import os
import re
import textwrap
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PREFIX = b"! line X-ADES-SIG:"
CHUNK = 76  # base64 characters per line (as in MIME)
CONTEXT = b"X-ADES-SIG:v1"  # binds every signature to X-ADES-SIG
COMPOSITE = "mldsa65-ed25519-sha512"  # RFC 10073's MLDSA65-Ed25519-SHA512
ALGS = {  # name: the private key classes of its parts, in the order RFC 10073 puts them
    "ed25519": (ed25519.Ed25519PrivateKey,),
    "ml-dsa-65": (mldsa.MLDSA65PrivateKey,),
    COMPOSITE: (mldsa.MLDSA65PrivateKey, ed25519.Ed25519PrivateKey),
}
# RFC 10073: what the composite's parts sign is DOMAIN || LABEL || len(ctx) || ctx || digest; ML-DSA-65 signs it
# with LABEL as its context. The composite public key's SubjectPublicKeyInfo has the algorithm OID.
DOMAIN = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
OID = bytes.fromhex("2b06010505070630")  # 1.3.6.1.5.5.7.6.48
MLDSA65_PUBLIC, MLDSA65_SIGNATURE = 1952, 3309  # bytes
# Encrypted private keys: PKCS#8 with PBES2, scrypt (N = 2^17, r = 8, p = 1; OWASP's minimum) and AES-256-CBC.
PBES2 = bytes.fromhex("2a864886f70d01050d")  # 1.2.840.113549.1.5.13
SCRYPT = bytes.fromhex("2b06010401da47040b")  # 1.3.6.1.4.1.11591.4.11
AES256_CBC = bytes.fromhex("60864801650304012a")  # 2.16.840.1.101.3.4.1.42
SCRYPT_N = 2**17
POLICY = {"require": [{}]}  # the default: one valid signature by any current key of the list
PASSPHRASE = "ADES_SIGN_PASSPHRASE"  # environment variable: the passphrase of encrypted private keys
LINE = re.compile(rb"([1-9][0-9]{0,3}):(?:key:([0-9a-f]{64})|alg:([a-z0-9-]{1,40})|([0-9]{3}):([A-Za-z0-9+/=]{1,76}))")
ENTRY = {"name", "role", "alg", "public", "expires", "retired"}  # the fields of a key list's entry


class Malformed(ValueError):
    pass


# Signing


def sign(data, keys):
    """data (a PSV file's bytes) with a signature added by each of keys (each a list of private keys, two for a
    composite) at the end of its "# comment" block. Each signature is checked once made."""
    lines, block, sigs = parse(data)
    d = digest(data)
    new = [] if block else [PREFIX + b"v1\n"]
    n = max(sigs, default=0)
    for key in keys:
        n += 1
        key = ordered(key)
        public = [k.public_key() for k in key]
        sig = signature(key, d)
        verify_signature(public, d, sig)  # a fault in signing fails here, not at the verifier
        new += signature_lines(n, fingerprint(spki(public)), algorithm(key), sig)
    at = block.stop if block else comment_end(lines)
    return b"".join(lines[:at] + new + lines[at:])


def signature(keys, d, ctx=CONTEXT):
    """The signature of a digest by a key (its private keys, in order), with a context (SPEC.md, Algorithms)."""
    if len(keys) == 2:
        m = composite_message(d, ctx)
        return keys[0].sign(m, LABEL) + keys[1].sign(m)
    if kind(keys[0]) == "ed25519":
        return keys[0].sign(ctx + b"\0" + d)
    return keys[0].sign(d, ctx)


def signature_lines(n, fp, alg, sig):
    """The lines of signature n."""
    chunks = textwrap.wrap(base64.b64encode(sig).decode(), CHUNK)
    lines = [f"{n}:key:{fp}", f"{n}:alg:{alg}"] + [f"{n}:{i:03d}:{c}" for i, c in enumerate(chunks, 1)]
    return [PREFIX + x.encode() + b"\n" for x in lines]


def passphrase():
    """The passphrase of encrypted private keys (or None), taken out of the environment so that no process started
    later inherits it."""
    return os.environ.pop(PASSPHRASE, None) or None


def load_private(path, password):
    """The private keys in a PEM file: one, or two for a composite key."""
    return [serialization.load_pem_private_key(b, password and password.encode()) for b in pem_blocks(path)]


def unencrypted(path):
    """Whether a private key file holds a key that is not encrypted."""
    return any(b.startswith(b"-----BEGIN PRIVATE KEY-----") for b in pem_blocks(path))


def new_key(alg, path, password):
    """Write a new private key of algorithm alg to path, readable by its owner only, encrypted with password (if not
    None); return its private keys."""
    keys = [c.generate() for c in ALGS[alg]]
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(b"".join(private_pem(k, password) for k in keys))
    return keys


def private_pem(key, password):
    """A private key as PKCS#8 PEM, encrypted with password (if not None) as SPEC.md, Keys, states."""
    plain = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    if password is None:
        return pem("PRIVATE KEY", plain)
    salt, iv = os.urandom(16), os.urandom(16)
    k = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(password.encode())
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()
    data = enc.update(padder.update(plain) + padder.finalize()) + enc.finalize()
    params = der(0x04, salt) + b"".join(der(0x02, n.to_bytes(n.bit_length() // 8 + 1)) for n in (SCRYPT_N, 8, 1, 32))
    kdf = der(0x30, der(0x06, SCRYPT) + der(0x30, params))
    scheme = der(0x30, der(0x06, AES256_CBC) + der(0x04, iv))
    alg = der(0x30, der(0x06, PBES2) + der(0x30, kdf + scheme))
    return pem("ENCRYPTED PRIVATE KEY", der(0x30, alg + der(0x04, data)))


def key_entry(name, role, keys, expires):
    """The key list's entry for a key (its private keys) that expires on a date (ISO 8601)."""
    public = pem("PUBLIC KEY", spki([k.public_key() for k in ordered(keys)])).decode()
    return {"name": name, "role": role, "alg": algorithm(keys), "public": public, "expires": expires, "retired": None}


def unlisted(keys, listed, today=None):
    """The fingerprints of keys (each a list of private keys) that are not current keys of a key list (from
    keyring)."""
    today = today or utc_today()
    fps = (fingerprint(spki([k.public_key() for k in ordered(key)])) for key in keys)
    return [fp for fp in fps if fp not in listed or not current(listed[fp], today)]


# Verification


def verify(data, keys, policy=POLICY, today=None):
    """(valid, report lines) of a PSV file's bytes, against a key list (from keyring) and a policy (from
    load_policy)."""
    try:
        _, _, sigs = parse(data)
    except Malformed as e:
        return False, [f"malformed: {printable(str(e))}"]
    today = today or utc_today()
    d = digest(data)
    status = {n: check(d, alg, sig, keys.get(fp), today) for n, (fp, alg, sig) in sigs.items()}
    good = [(n, sigs[n][0]) for n in sorted(sigs) if status[n] == "valid"]
    options = [[(n, fp) for n, fp in good if accepts(r, keys[fp])] for r in policy["require"]]
    met = match(options)
    report = [f"digest: sha512 {d.hex()}"]
    for i, (r, o) in enumerate(zip(policy["require"], options, strict=True)):
        want = (
            f"required {i + 1}, a current {r.get('role', 'any')} key ({', '.join(r.get('algs', ['any algorithm']))}):"
        )
        if met:
            report.append(f"{want} signature {met[i]} ({describe(keys[sigs[met[i]][0]])})")
        else:
            report.append(f"{want} {'not met: no signature of its own, by a key of its own' if o else 'none'}")
    for n, (fp, alg, _) in sorted(sigs.items()):
        if n not in (met or []):
            who = describe(keys[fp]) if fp in keys else f"{fp}, alg line {alg}"
            report.append(f"other: signature {n} ({who}): {status[n]}")
    return met is not None, report


def accepts(requirement, entry):
    """Whether a key (its key list entry) is of the role and an algorithm a policy's requirement accepts."""
    return requirement.get("role", entry["role"]) == entry["role"] and entry["alg"] in requirement.get("algs", ALGS)


def match(options, taken=()):
    """A signature number for each requirement (options: its valid (number, fingerprint)s), no key used twice; or
    None."""
    if not options:
        return []
    for n, fp in options[0]:
        if fp not in taken:
            rest = match(options[1:], (*taken, fp))
            if rest is not None:
                return [n, *rest]
    return None


def check(d, alg, sig, entry, today):
    """A signature's status (alg: its alg line; sig: its bytes): valid, or why not."""
    if entry is None:
        return "unknown key"
    if alg != entry["alg"]:
        return f"its alg line ({alg}) is not its key's algorithm ({entry['alg']})"
    try:
        verify_signature(entry["keys"], d, sig)
    except (InvalidSignature, ValueError):
        return f"{entry['alg']} does not verify"
    if entry["retired"] is not None and entry["retired"] <= today:
        return f"valid, but its key was retired on {entry['retired']}"
    if entry["expires"] <= today:
        return f"valid, but its key expired on {entry['expires']}"
    return "valid"


def current(entry, today):
    """Whether a key (its key list entry) is current on a date (ISO 8601)."""
    return today < entry["expires"] and (entry["retired"] is None or today < entry["retired"])


def verify_signature(keys, d, sig, ctx=CONTEXT):
    """Raise InvalidSignature unless sig is a key's (its public keys, in order) signature of a digest, with a
    context."""
    if len(keys) == 2:
        if len(sig) != MLDSA65_SIGNATURE + 64:
            raise InvalidSignature
        m = composite_message(d, ctx)
        keys[0].verify(sig[:MLDSA65_SIGNATURE], m, LABEL)
        return keys[1].verify(sig[MLDSA65_SIGNATURE:], m)
    if kind(keys[0]) == "ed25519":
        return keys[0].verify(sig, ctx + b"\0" + d)
    return keys[0].verify(sig, d, ctx)


def describe(entry):
    return f"{entry['name']}, {entry['role']}, {entry['alg']}"


def keyring(path):
    """The key list at path, checked (SPEC.md, Keys): {fingerprint: its entry, with its public keys, in order, as
    "keys"}."""
    keys, seen = {}, set()
    for e in json.loads(Path(path).read_text())["keys"]:
        name = e.get("name", "an entry")
        if set(e) != ENTRY or not all(isinstance(e[f], str) for f in ("name", "role", "alg", "public")):
            raise ValueError(f"key list: {name}: its fields are not {', '.join(sorted(ENTRY))}")
        for f in ("expires", "retired"):
            if not (e[f] is None and f == "retired") and not iso_date(e[f]):
                raise ValueError(f"key list: {name}: {f} is not a date (YYYY-MM-DD)")
        public = from_spki(base64.b64decode("".join(x for x in e["public"].splitlines() if not x.startswith("-----"))))
        if algorithm(public) != e["alg"]:
            raise ValueError(f"key list: {name}: its algorithm is not that of its public key")
        for k in public:
            if k.public_bytes_raw() in seen:
                raise ValueError(f"key list: {name}: a public key that appears twice")
            seen.add(k.public_bytes_raw())
        keys[fingerprint(spki(public))] = {**e, "keys": public}
    return keys


def load_policy(path):
    """A policy (SPEC.md, Verification) from a JSON file, checked."""
    policy = json.loads(Path(path).read_text())
    require = policy.get("require") if isinstance(policy, dict) else None
    if not (isinstance(require, list) and require and all(map(is_requirement, require))):
        raise ValueError(f"policy: not at least one requirement, each of a role and algorithms of {', '.join(ALGS)}")
    return policy


def is_requirement(r):
    """Whether r is a policy's requirement: an optional role, and optional algorithms (a list of ALGS)."""
    if not isinstance(r, dict) or not set(r) <= {"role", "algs"}:
        return False
    algs = r.get("algs", list(ALGS))
    return isinstance(r.get("role", ""), str) and isinstance(algs, list) and bool(algs) and all(a in ALGS for a in algs)


def iso_date(value):
    """Whether value is a date, YYYY-MM-DD."""
    try:
        return bool(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) and
                    datetime.date.fromisoformat(value))  # fmt: skip
    except ValueError:
        return False


def utc_today():
    return datetime.datetime.now(datetime.UTC).date().isoformat()


def printable(text):
    """text with its control characters escaped, so that printing it cannot control a terminal."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}" for c in text)


# Keys


def algorithm(keys):
    """The algorithm of a key (its private or public keys)."""
    kinds = tuple(kind(k) for k in ordered(keys))
    alg = {("ed25519",): "ed25519", ("ml-dsa-65",): "ml-dsa-65", ("ml-dsa-65", "ed25519"): COMPOSITE}.get(kinds)
    if alg is None:
        raise ValueError(f"not a key of X-ADES-SIG: {' + '.join(kinds)}")
    return alg


def kind(key):
    """The algorithm of a single private or public key."""
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return "ed25519"
    if isinstance(key, (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey)):
        return "ml-dsa-65"
    raise ValueError(f"not a key of X-ADES-SIG: {type(key).__name__}")


def ordered(keys):
    """A key's private or public keys in the order of its algorithm's parts: ML-DSA-65 first."""
    return sorted(keys, key=lambda k: kind(k) != "ml-dsa-65")


def spki(public):
    """A key's DER SubjectPublicKeyInfo (public: its public keys, in order); RFC 10073's for a composite."""
    if len(public) == 1:
        return public[0].public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return composite_spki(b"".join(k.public_bytes_raw() for k in public))


def from_spki(info):
    """A key's public keys, in order, from its DER SubjectPublicKeyInfo."""
    head = composite_spki(bytes(MLDSA65_PUBLIC + 32))[:-MLDSA65_PUBLIC - 32]  # fmt: skip
    if not info.startswith(head):
        return [serialization.load_der_public_key(info)]
    raw = info[len(head) :]
    if len(raw) != MLDSA65_PUBLIC + 32:
        raise ValueError("a composite public key of the wrong length")
    return [mldsa.MLDSA65PublicKey.from_public_bytes(raw[:MLDSA65_PUBLIC]),
            ed25519.Ed25519PublicKey.from_public_bytes(raw[MLDSA65_PUBLIC:])]  # fmt: skip


def composite_spki(raw):
    """RFC 10073's SubjectPublicKeyInfo of a composite key (raw: the ML-DSA-65 public key, then the Ed25519 one)."""
    return der(0x30, der(0x30, der(0x06, OID)) + der(0x03, b"\0" + raw))


def composite_message(d, ctx):
    """RFC 10073's M' for a digest and an application context."""
    return DOMAIN + LABEL + bytes([len(ctx)]) + ctx + d


def der(tag, body):
    """A DER element."""
    n = len(body)
    size = (n.bit_length() + 7) // 8
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | size]) + n.to_bytes(size)) + body


def pem(label, data):
    lines = textwrap.wrap(base64.b64encode(data).decode(), 64)
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----", ""]).encode()


def fingerprint(info):
    """SHA-256 (hex) of a DER SubjectPublicKeyInfo."""
    return hashlib.sha256(info).hexdigest()


def pem_blocks(path):
    return re.findall(rb"-----BEGIN [A-Z ]+-----.+?-----END [A-Z ]+-----\n?", Path(path).read_bytes(), re.DOTALL)


# The format


def split(data):
    """data's lines, each ending with its line feed (but the last, if data does not end with one)."""
    return re.findall(rb"[^\n]*\n|[^\n]+\Z", data)


def message(data):
    """The signed message: data without its X-ADES-SIG lines."""
    return b"".join(x for x in split(data) if not x.startswith(PREFIX))


def digest(data):
    """What every signature signs (with its context): the SHA-512 of the signed message."""
    return hashlib.sha512(message(data)).digest()


def parse(data):
    """(lines, the slice of lines holding the X-ADES-SIG block or None, {n: (fingerprint, algorithm, signature)})."""
    if not data.endswith(b"\n"):
        raise Malformed("the file does not end with a line feed")
    if b"\0" in data:
        raise Malformed("the file has a NUL byte")
    lines = split(data)
    at = [i for i, x in enumerate(lines) if x.startswith(PREFIX)]
    if not at:
        return lines, None, {}
    block = slice(at[0], at[-1] + 1)
    if at != list(range(block.start, block.stop)):
        raise Malformed("the X-ADES-SIG lines are not one block")
    if block.stop != comment_end(lines) or lines[block.start] != PREFIX + b"v1\n":
        raise Malformed(
            "the X-ADES-SIG block does not start with X-ADES-SIG:v1 at the end of the first '# comment' block"
        )
    sigs, last = {}, None
    for x in lines[block.start + 1 : block.stop]:
        m = LINE.fullmatch(x[len(PREFIX) : -1])
        if not m:
            raise Malformed(f"not an X-ADES-SIG line: {x.decode(errors='backslashreplace').strip()}")
        n, fp, alg, k, chunk = int(m[1]), m[2], m[3], m[4], m[5]
        if fp:
            if n in sigs:
                raise Malformed(f"signature {n} appears twice")
            sigs[n], last = [fp.decode(), None, []], n
            continue
        if n != last or (alg is not None) != (sigs[n][1] is None):  # one alg line, right after the key line
            raise Malformed(f"signature {n}: a line out of place")
        if alg is not None:
            sigs[n][1] = alg.decode()
            continue
        sigs[n][2].append(chunk)
        if int(k) != len(sigs[n][2]):
            raise Malformed(f"signature {n}: lines out of order")
    return lines, block, {n: (fp, alg, decoded(n, chunks)) for n, (fp, alg, chunks) in sigs.items()}


def decoded(n, chunks):
    """Signature n's bytes, from its chunks of canonical base64."""
    text = b"".join(chunks)
    if not chunks:
        raise Malformed(f"signature {n}: no signature lines")
    if any(len(c) != CHUNK for c in chunks[:-1]):
        raise Malformed(f"signature {n}: its lines are not of {CHUNK} base64 characters (but the last)")
    try:
        sig = base64.b64decode(text, validate=True)
    except ValueError:
        sig = None
    if sig is None or base64.b64encode(sig) != text:
        raise Malformed(f"signature {n}: not canonical base64")
    return sig


def opens_comment(line):
    """Whether a line (bytes) opens a "# comment" block: "#" and "comment", separated by spaces or tabs."""
    return re.fullmatch(rb"[ \t]*#[ \t]+comment[ \t\r]*\n?", line) is not None


def comment_end(lines):
    """The index of the line after the file's first "# comment" block."""
    start = next((i for i, x in enumerate(lines) if opens_comment(x)), None)
    if start is None:
        raise Malformed("the header has no '# comment' block")
    end = start + 1
    while end < len(lines) and lines[end].startswith(b"!"):
        end += 1
    return end
