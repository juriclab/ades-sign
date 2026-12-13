"""X-ADES-SIG: signatures embedded in the "# comment" block of an ADES PSV file (SPEC.md)."""

import base64
import datetime
import hashlib
import os
import re
import textwrap
from dataclasses import dataclass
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
ALGORITHMS = tuple(ALGS)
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
PASSPHRASE = "ADES_SIGN_PASSPHRASE"  # environment variable: the passphrase of encrypted private keys (the command)
LINE = re.compile(rb"([1-9][0-9]{0,3}):(?:key:([0-9a-f]{64})|alg:([a-z0-9-]{1,40})|([0-9]{3}):([A-Za-z0-9+/=]{1,76})"
                  rb"|a:([a-z][a-z0-9-]{0,39}):([!-~](?:[ -~]*[!-~])?))")  # fmt: skip
WIDTH = 100  # the ADES limit: characters in a line's value (after "! line ")
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")  # the time attribute: when the signer signed, in UTC
TOKEN = r"[A-Za-z0-9._-]+"  # a claim
CLAIMS = re.compile(rf"{TOKEN}( {TOKEN})*")  # the claims attribute: tokens, separated by single spaces
ITEM = r"[A-Za-z0-9]{3,4}(?:/[A-Za-z0-9]{2})?"  # a scope item: a station, or a station and a program
SCOPE = re.compile(rf"{ITEM}( {ITEM})*")  # the scope attribute: items, separated by single spaces
LISTS = ("claims", "scope")  # the attributes that may take several lines
AFTER = {"alg": {"key"}, "a": {"alg", "a"}, "chunk": {"alg", "a", "chunk"}}  # the kinds of line each kind may follow


class Malformed(ValueError):
    pass


@dataclass(frozen=True)
class PrivateKey:
    """A private key: its parts (one, or two for a composite: ML-DSA-65 first), and whether its file is encrypted."""

    parts: tuple
    encrypted: bool = False

    @property
    def alg(self):
        return algorithm(self.parts)

    @property
    def public(self):
        """Its public keys, in order."""
        return tuple(k.public_key() for k in self.parts)

    @property
    def fingerprint(self):
        return fingerprint(spki(self.public))


# Signing


def sign(data, keys, attrs=None):
    """data (a PSV file's bytes) with a signature added by each of keys (PrivateKeys) at the end of its "# comment"
    block, each with the attributes attrs ({name: value}, the value of claims a list of tokens; SPEC.md, Layout).
    Each signature is checked once made."""
    attrs = attribute_lines(attrs or {})
    lines, block, sigs = parse(data)
    d = signed_digest(message(data), attrs)
    new = [] if block else [PREFIX + b"v1\n"]
    n = max(sigs, default=0)
    for key in keys:
        n += 1
        sig = signature(key.parts, d)
        verify_signature(key.public, d, sig)  # a fault in signing fails here, not at the verifier
        new += signature_lines(n, key.fingerprint, key.alg, sig, attrs)
    at = block.stop if block else comment_end(lines)
    return b"".join(lines[:at] + new + lines[at:])


def signature(parts, d, ctx=CONTEXT):
    """The signature of a digest by a key (its private keys, in order), with a context (SPEC.md, Algorithms)."""
    if len(parts) == 2:
        m = composite_message(d, ctx)
        return parts[0].sign(m, LABEL) + parts[1].sign(m)
    if kind(parts[0]) == "ed25519":
        return parts[0].sign(ctx + b"\0" + d)
    return parts[0].sign(d, ctx)


def attribute_lines(attrs):
    """The attribute lines, ((name, value), ...), of attributes {name: value} (SPEC.md, Layout). The value of claims
    and of scope are lists (or strings of their tokens, separated by spaces), put on as many lines as they need. Malformed if a
    line cannot be one of any signature."""
    lines = [(name, v) for name, value in attrs.items() for v in (packed(value, name) if name in LISTS else [value])]
    for name, value in lines:
        attribute(name, value, f"9999:a:{name}:{value}")  # with the longest number a signature can have
    return tuple(lines)


def packed(tokens, name="claims"):
    """Claims or scope items (a list, or a string of them separated by spaces), in values of lines that fit any
    signature."""
    width = WIDTH - len(f"X-ADES-SIG:9999:a:{name}:")
    values = []
    for t in tokens.split() if isinstance(tokens, str) else tokens:
        if values and len(values[-1]) + 1 + len(t) <= width:
            values[-1] += " " + t
        else:
            values.append(t)
    return values


def signature_lines(n, fp, alg, sig, attrs=()):
    """The lines of signature n, with its attribute lines ((name, value), ...)."""
    chunks = textwrap.wrap(base64.b64encode(sig).decode(), CHUNK)
    lines = [f"{n}:key:{fp}", f"{n}:alg:{alg}", *(f"{n}:a:{k}:{v}" for k, v in attrs)]
    lines += [f"{n}:{i:03d}:{c}" for i, c in enumerate(chunks, 1)]
    return [PREFIX + x.encode() + b"\n" for x in lines]


def load_private(path, passphrase=None):
    """The PrivateKey in a PEM file (SPEC.md, Keys). ValueError if it is encrypted and the passphrase is missing or
    wrong."""
    blocks = pem_blocks(path)
    encrypted = encrypted_file(path)
    if encrypted and passphrase is None:
        raise ValueError(f"{path}: the private key is encrypted, and no passphrase was given")
    try:
        parts = [serialization.load_pem_private_key(b, passphrase.encode() if encrypted else None) for b in blocks]
    except ValueError:
        raise ValueError(f"{path}: wrong passphrase" if encrypted else f"{path}: not a private key") from None
    key = PrivateKey(tuple(ordered(parts)), encrypted)
    key.alg  # noqa: B018 (refuses keys that are not of X-ADES-SIG)
    return key


def encrypted_file(path):
    """Whether a private key file is encrypted."""
    return any(b.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") for b in pem_blocks(path))


def new_key(path, alg=COMPOSITE, passphrase=None):
    """A new PrivateKey of algorithm alg, written to path (a new file, readable by its owner only), encrypted with
    the passphrase unless it is None."""
    key = PrivateKey(tuple(c.generate() for c in ALGS[alg]), passphrase is not None)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(b"".join(private_pem(k, passphrase) for k in key.parts))
    return key


def private_pem(key, passphrase):
    """A private key as PKCS#8 PEM, encrypted with the passphrase (if not None) as SPEC.md, Keys, states."""
    plain = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    if passphrase is None:
        return pem("PRIVATE KEY", plain)
    salt, iv = os.urandom(16), os.urandom(16)
    k = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(passphrase.encode())
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()
    data = enc.update(padder.update(plain) + padder.finalize()) + enc.finalize()
    params = der(0x04, salt) + b"".join(der(0x02, n.to_bytes(n.bit_length() // 8 + 1)) for n in (SCRYPT_N, 8, 1, 32))
    kdf = der(0x30, der(0x06, SCRYPT) + der(0x30, params))
    scheme = der(0x30, der(0x06, AES256_CBC) + der(0x04, iv))
    alg = der(0x30, der(0x06, PBES2) + der(0x30, kdf + scheme))
    return pem("ENCRYPTED PRIVATE KEY", der(0x30, alg + der(0x04, data)))


# Verification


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


def iso_date(value):
    """Whether value is a date, YYYY-MM-DD."""
    try:
        return bool(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) and
                    datetime.date.fromisoformat(value))  # fmt: skip
    except ValueError:
        return False


def utc_today():
    return utc_now()[:10]


def utc_now():
    """The time now, in UTC: YYYY-MM-DDTHH:MM:SSZ."""
    return f"{datetime.datetime.now(datetime.UTC):%Y-%m-%dT%H:%M:%SZ}"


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
    """The file's digest, which names it: the SHA-512 of the signed message."""
    return hashlib.sha512(message(data)).digest()


def signed_digest(m, attrs):
    """What a signature with the attribute lines attrs ((name, value), ...) signs (with its context): the SHA-512 of
    the signed message m followed by its attribute lines, without their number."""
    return hashlib.sha512(m + b"".join(PREFIX + f"a:{k}:{v}\n".encode() for k, v in attrs)).digest()


def attribute(name, value, line):
    """Raise Malformed unless name and value make an attribute line (line: its text after "X-ADES-SIG:"; SPEC.md,
    Layout)."""
    m = LINE.fullmatch(line.encode())
    if not m or m[6] is None or len("X-ADES-SIG:" + line) > WIDTH:
        raise Malformed(f"attribute {name}: not a name (a-z, 0-9, -) and a value of printable ASCII, in a line of "
                        f"{WIDTH} characters")  # fmt: skip
    if name == "time" and not (TIME.fullmatch(value) and iso_time(value)):
        raise Malformed(f"attribute time: {value}: not a time YYYY-MM-DDTHH:MM:SSZ")
    if name == "claims" and not CLAIMS.fullmatch(value):
        raise Malformed(f"attribute claims: {value}: not tokens (A-Z, a-z, 0-9, ., _, -) separated by single spaces")
    if name == "scope" and not SCOPE.fullmatch(value):
        raise Malformed(f"attribute scope: {value}: not stations (X05) or stations and programs (X05/04), "
                        "separated by single spaces")  # fmt: skip


def iso_time(value):
    """Whether value (YYYY-MM-DDTHH:MM:SSZ) is a time."""
    try:
        return bool(datetime.datetime.fromisoformat(value))
    except ValueError:
        return False


def parse(data):
    """(lines, the slice of lines holding the X-ADES-SIG block or None, {n: (fingerprint, algorithm, attributes,
    signature)})."""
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
    sigs, last = {}, None  # sigs: {n: [fingerprint, algorithm, attributes, chunks, the kind of its last line]}
    for x in lines[block.start + 1 : block.stop]:
        m = LINE.fullmatch(x[len(PREFIX) : -1])
        if not m:
            raise Malformed(f"not an X-ADES-SIG line: {x.decode(errors='backslashreplace').strip()}")
        n, fp, alg, k, chunk, name, value = int(m[1]), m[2], m[3], m[4], m[5], m[6], m[7]
        if fp:
            if n in sigs:
                raise Malformed(f"signature {n} appears twice")
            sigs[n], last = [fp.decode(), None, [], [], "key"], n
            continue
        line = "alg" if alg else "a" if name else "chunk"
        if n != last or sigs[n][4] not in AFTER[line]:  # in order: key, alg, attributes, signature lines
            raise Malformed(f"signature {n}: a line out of place")
        sigs[n][4] = line
        if alg:
            sigs[n][1] = alg.decode()
        elif name:
            name, value = name.decode(), value.decode()
            if name not in LISTS and any(k == name for k, _ in sigs[n][2]):
                raise Malformed(f"signature {n}: attribute {name} appears twice")
            attribute(name, value, x[len(PREFIX) : -1].decode())
            sigs[n][2].append((name, value))
        else:
            sigs[n][3].append(chunk)
            if int(k) != len(sigs[n][3]):
                raise Malformed(f"signature {n}: lines out of order")
    for n, (_, _, attrs, _, _) in sigs.items():
        items = [i for k, v in attrs if k == "scope" for i in v.split()]
        if len(items) != len(set(items)):
            raise Malformed(f"signature {n}: a scope item appears twice")
    return lines, block, {n: (fp, alg, tuple(attrs), decoded(n, chunks))
                          for n, (fp, alg, attrs, chunks, _) in sigs.items()}  # fmt: skip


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


def comment_start(lines):
    """The index of the line that opens the file's first "# comment" block."""
    start = next((i for i, x in enumerate(lines) if opens_comment(x)), None)
    if start is None:
        raise Malformed("the header has no '# comment' block: add one (a line '# comment') to sign the file")
    return start


def comment_end(lines):
    """The index of the line after the file's first "# comment" block."""
    end = comment_start(lines) + 1
    while end < len(lines) and lines[end].startswith(b"!"):
        end += 1
    return end
