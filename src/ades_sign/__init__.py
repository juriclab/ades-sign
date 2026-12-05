"""ades-sign: X-ADES-SIG signatures embedded in ADES PSV files (SPEC.md).

The library: sign(data, [load_private(path, passphrase)], {"claims": ...}) adds signatures, each with its own
signed attributes, to a file's bytes;
verify(data, load_keylist(path), policy) checks them and returns a Verification.
"""

from .core import (
    ALGORITHMS,
    COMPOSITE,
    DEFAULT_POLICY,
    PASSPHRASE,
    Malformed,
    PrivateKey,
    Verification,
    current,
    digest,
    key_entry,
    load_keylist,
    load_policy,
    load_private,
    new_key,
    opens_comment,
    printable,
    sign,
    verify,
)
from .version import __version__

__all__ = [
    "ALGORITHMS",
    "COMPOSITE",
    "DEFAULT_POLICY",
    "PASSPHRASE",
    "Malformed",
    "PrivateKey",
    "Verification",
    "__version__",
    "current",
    "digest",
    "key_entry",
    "load_keylist",
    "load_policy",
    "load_private",
    "new_key",
    "opens_comment",
    "printable",
    "sign",
    "verify",
]
