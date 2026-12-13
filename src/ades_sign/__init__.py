"""ades-sign: X-ADES-SIG signatures embedded in ADES PSV files (SPEC.md).

The library: sign(data, [load_private(path, passphrase)], {"claims": [...], "scope": [...]}) adds signatures, each
with its own signed attributes, to a file's bytes, unchecked; planned(...) says first what a signature would vouch
for, and what signing would refuse. verify(data, load_keylist(path, now), policy) checks a file's signatures and
returns a Verification: which observations they vouch for, and whether the policy is met.
"""

from .core import (
    ALGORITHMS,
    COMPOSITE,
    PASSPHRASE,
    Malformed,
    PrivateKey,
    digest,
    load_private,
    new_key,
    opens_comment,
    printable,
    sign,
    utc_now,
)
from .keylist import KeyList
from .keylist import entry as key_entry
from .keylist import load as load_keylist
from .keylist import loads as loads_keylist
from .observations import Observation
from .observations import read as read_observations
from .signing import Implied, Plan, implied, planned
from .signing import index as program_index
from .verification import Signature, Verification, load_policy, verify
from .version import __version__

__all__ = [
    "ALGORITHMS",
    "COMPOSITE",
    "PASSPHRASE",
    "Implied",
    "KeyList",
    "Malformed",
    "Observation",
    "Plan",
    "PrivateKey",
    "Signature",
    "Verification",
    "__version__",
    "digest",
    "implied",
    "key_entry",
    "load_keylist",
    "load_policy",
    "load_private",
    "loads_keylist",
    "new_key",
    "opens_comment",
    "planned",
    "printable",
    "program_index",
    "read_observations",
    "sign",
    "utc_now",
    "verify",
]
