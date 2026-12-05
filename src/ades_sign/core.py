"""X-ADES-SIG: signatures embedded in the "# comment" block of an ADES PSV file (SPEC.md)."""

import base64
import datetime
import hashlib
import json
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
DEFAULT_POLICY = {"require": [{}]}  # one valid signature by any current key of the list
PASSPHRASE = "ADES_SIGN_PASSPHRASE"  # environment variable: the passphrase of encrypted private keys (the command)
LINE = re.compile(rb"([1-9][0-9]{0,3}):(?:key:([0-9a-f]{64})|alg:([a-z0-9-]{1,40})|([0-9]{3}):([A-Za-z0-9+/=]{1,76})"
                  rb"|a:([a-z][a-z0-9-]{0,39}):([!-~](?:[ -~]*[!-~])?))")  # fmt: skip
WIDTH = 100  # the ADES limit: characters in a line's value (after "! line ")
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")  # the time attribute: when the signer signed, in UTC
TOKEN = r"[A-Za-z0-9._-]+"  # a claim
CLAIMS = re.compile(rf"{TOKEN}( {TOKEN})*")  # the claims attribute: tokens, separated by single spaces
AFTER = {"alg": {"key"}, "a": {"alg", "a"}, "chunk": {"alg", "a", "chunk"}}  # the kinds of line each kind may follow
ENTRY = {"name", "role", "alg", "public", "expires"}  # the fields every key list entry has; "retired" is optional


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


@dataclass(frozen=True)
class Signature:
    """A signature in a file, as verified."""

    number: int
    fingerprint: str
    alg: str  # what its alg line says
    attrs: tuple  # its attribute lines, ((name, value), ...) in file order, signed with it
    key: dict | None  # its key's entry in the key list, if listed
    status: str  # "valid", or why not

    @property
    def claims(self):
        """The tokens of all its claims lines."""
        return tuple(t for name, value in self.attrs if name == "claims" for t in value.split())


@dataclass(frozen=True)
class Requirement:
    """A requirement of the policy, as verified."""

    require: dict  # the requirement: its role, algorithms and claims, if given
    candidates: tuple  # the numbers of the valid signatures it accepts
    met_by: int | None  # the number of the signature that meets it, if the file is valid


@dataclass(frozen=True)
class Verification:
    """The result of verify."""

    valid: bool
    error: str | None = None  # why the file is malformed
    digest: bytes | None = None  # what its signatures sign
    signatures: tuple = ()
    requirements: tuple = ()
    comments: tuple = ()  # the lines of the first "# comment" block before the signature block (str, no line feed)

    def report(self):
        """The result as lines of text, with any text from the file escaped (printable)."""
        if self.error:
            return [f"malformed: {printable(self.error)}"]
        report = [f"comment: {printable(x)}" for x in self.comments]  # what the signer had to say, signed
        report.append(f"digest: sha512 {self.digest.hex()}")
        for i, r in enumerate(self.requirements, 1):
            role = f"a current {r.require['role']} key" if "role" in r.require else "any current key"
            want = f"required {i}, {role} ({', '.join(r.require.get('algs', ['any algorithm']))})"
            want += f" claiming {' '.join(r.require['claims'])}" if "claims" in r.require else ""
            if r.met_by is not None:
                got = f"signature {r.met_by} ({describe(self.signature(r.met_by))})"
            else:
                got = "not met: no signature of its own, by a key of its own" if r.candidates else "none"
            report.append(f"{want}: {got}")
        met = {r.met_by for r in self.requirements}
        report += [f"other: signature {s.number} ({describe(s)}): {s.status}" for s in self.signatures
                   if s.number not in met]  # fmt: skip
        return report

    def signature(self, number):
        return next(s for s in self.signatures if s.number == number)


def describe(s):
    """A signature, for people: its key's name, role and algorithm (or, if unknown, what the file says), then its
    attributes."""
    k = s.key
    key = f"{k['name']}, {k['role']}, {k['alg']}" if k else f"{s.fingerprint}, alg line {s.alg}"
    shown = [f"{name} {value}" for name, value in s.attrs if name != "claims"]
    shown += [f"claims {' '.join(s.claims)}"] if s.claims else []
    return printable("; ".join([key, *shown]))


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
    is a list of tokens (or a string of them, separated by spaces), put on as many lines as it needs. Malformed if a
    line cannot be one of any signature."""
    lines = [(name, v) for name, value in attrs.items() for v in (packed(value) if name == "claims" else [value])]
    for name, value in lines:
        attribute(name, value, f"9999:a:{name}:{value}")  # with the longest number a signature can have
    return tuple(lines)


def packed(tokens):
    """Claims (a list of tokens, or a string of them), in values of claims lines that fit any signature."""
    width = WIDTH - len("X-ADES-SIG:9999:a:claims:")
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


def key_entry(key, name, role, expires):
    """The key list's entry for a PrivateKey that expires on a date (ISO 8601)."""
    public = pem("PUBLIC KEY", spki(key.public)).decode()
    return {"name": name, "role": role, "alg": key.alg, "public": public, "expires": expires}


# Verification


def verify(data, keylist, policy=DEFAULT_POLICY, today=None):
    """The Verification of a PSV file's bytes against a key list (from load_keylist) and a policy (SPEC.md,
    Verification). ValueError if the policy is not one."""
    require = checked_policy(policy)["require"]
    try:
        lines, block, sigs = parse(data)
    except Malformed as e:
        return Verification(False, error=str(e))
    today = today or utc_today()
    m = message(data)
    signatures = tuple(Signature(n, fp, alg, attrs, keylist.get(fp),
                                 check(signed_digest(m, attrs), alg, sig, keylist.get(fp), today))
                       for n, (fp, alg, attrs, sig) in sorted(sigs.items()))  # fmt: skip
    options = [[s for s in signatures if s.status == "valid" and accepts(r, s)] for r in require]
    met = match(options)
    requirements = tuple(Requirement(r, tuple(s.number for s in o), met[i] if met else None)
                         for i, (r, o) in enumerate(zip(require, options, strict=True)))  # fmt: skip
    comments = tuple(x[:-1].decode(errors="backslashreplace") for x in lines[comment_start(lines) + 1 : block.start]
                     ) if block else ()  # fmt: skip
    return Verification(met is not None, None, hashlib.sha512(m).digest(), signatures, requirements, comments)


def accepts(requirement, s):
    """Whether a valid Signature is by a key of the role and an algorithm a policy's requirement accepts, and claims
    all it requires."""
    role, alg = s.key["role"], s.key["alg"]
    return (requirement.get("role", role) == role and alg in requirement.get("algs", ALGS)
            and set(requirement.get("claims", [])) <= set(s.claims))  # fmt: skip


def match(options, taken=()):
    """A signature number for each requirement (options: the valid Signatures it accepts), no key used twice; or
    None."""
    if not options:
        return []
    for s in options[0]:
        if s.fingerprint not in taken:
            rest = match(options[1:], (*taken, s.fingerprint))
            if rest is not None:
                return [s.number, *rest]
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


def current(entry, today=None):
    """Whether a key (its key list entry) is current on a date (ISO 8601; default: today, in UTC)."""
    today = today or utc_today()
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


def load_keylist(path):
    """The key list at path, checked (SPEC.md, Keys): {fingerprint: its entry, with "retired" (None if not given)
    and its public keys, in order, as "keys"}."""
    data = json.loads(Path(path).read_text())
    if not (isinstance(data, dict) and isinstance(data.get("keys"), list)):
        raise ValueError(f"key list: {path}: not an object with a list of keys")  # noqa: TRY004 (bad data)
    keys, seen, names = {}, set(), set()
    for e in data["keys"]:
        name = e.get("name", "an entry") if isinstance(e, dict) else "an entry"
        if not (isinstance(e, dict) and ENTRY <= set(e) <= ENTRY | {"retired"}
                and all(isinstance(e[f], str) for f in ("name", "role", "alg", "public"))):  # fmt: skip
            raise ValueError(f"key list: {name}: its fields are not {', '.join(sorted(ENTRY))} (and retired)")
        e = {"retired": None, **e}
        if e["name"] in names:
            raise ValueError(f"key list: {name}: a name that appears twice")
        names.add(e["name"])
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
    return checked_policy(json.loads(Path(path).read_text()))


def checked_policy(policy):
    """policy, if it is one (SPEC.md, Verification): ValueError if not."""
    require = policy.get("require") if isinstance(policy, dict) else None
    if not (isinstance(policy, dict) and set(policy) == {"require"} and isinstance(require, list) and require
            and all(map(is_requirement, require))):  # fmt: skip
        raise ValueError(
            f"policy: not at least one requirement, each of a role, algorithms of {', '.join(ALGS)} and claims"
        )
    return policy


def is_requirement(r):
    """Whether r is a policy's requirement: an optional role, optional algorithms (a list of ALGS) and optional
    claims (a list of tokens)."""
    if not isinstance(r, dict) or not set(r) <= {"role", "algs", "claims"}:
        return False
    algs, claims = r.get("algs", list(ALGS)), r.get("claims", ["any"])
    return (isinstance(r.get("role", ""), str) and isinstance(algs, list) and bool(algs) and all(a in ALGS for a in algs)
            and isinstance(claims, list) and bool(claims)
            and all(isinstance(c, str) and re.fullmatch(TOKEN, c) for c in claims))  # fmt: skip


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
            if name != "claims" and any(k == name for k, _ in sigs[n][2]):
                raise Malformed(f"signature {n}: attribute {name} appears twice")
            attribute(name, value, x[len(PREFIX) : -1].decode())
            sigs[n][2].append((name, value))
        else:
            sigs[n][3].append(chunk)
            if int(k) != len(sigs[n][3]):
                raise Malformed(f"signature {n}: lines out of order")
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
