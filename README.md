# ades-sign

Signatures embedded in [ADES](https://minorplanetcenter.net/iau/info/ADES.html) PSV files. A signed file carries its
signatures in its own header, as ordinary ADES comment lines, so it stays valid ADES. Anyone with the signer's public
key can check that the file is byte for byte the one that was signed, and which observations each signer vouches for.

[SPEC.md](SPEC.md) states the format, X-ADES-SIG version 1. It supports three algorithms:
- Ed25519;
- ML-DSA-65 (post-quantum);
- the hybrid of the two standardised in RFC 10073, which stays secure as long as either part is.

You can check a signature by hand with `grep` and `openssl`; SPEC.md shows how.

## Install

```sh
uv tool install ades-sign    # or: pipx install ades-sign, or pip install ades-sign
```

It needs Python 3.11 or later and pyca `cryptography` 47 or later. Install the command in an environment of its own
(as `uv tool` and `pipx` do), not in one shared with many other packages: any package installed there could run code
in a process that holds your private key.

## Use

### Verify

```sh
ades-sign verify obs.signed.psv [--policy policy.json] [--json]
```

ades-sign checks every signature against the public keys of the registry,
[juriclab/ades-keys-registry](https://github.com/juriclab/ades-keys-registry). It fetches the registry's list and
caches it; it fetches it again when the copy is an hour old, or when a file is signed by a key the copy doesn't
have. `--offline` uses the cached list only. `--keylist keys.json` trusts a list of your own instead.

For each file it prints the comment lines just before the signature block (signed by every signer), the file's
digest, its observations by station, and each signature: its key and signer, time, claims and scope, and whether it
is valid.

A signature vouches for its claims only for the observations of the stations its scope names, and only where the
registry grants its signer those claims for that scope. Without a policy you get this report and no verdict. A policy
names the claims you require, and optionally from which signers, with which algorithms and how recently (SPEC.md,
Verification):

```json
{"require": [{"claim": "astrometry-ok"}, {"claim": "linkage-ok", "signers": ["rubin"], "max_age": 30}]}
```

With a policy it prints `VALID` or `INVALID`, and for each claim not met, the lines no signature vouches for.

Exit status:
- 1 if a file is invalid or malformed;
- 2 on an error, such as a missing file, a bad policy, or a registry list it refuses.

A signed file must travel as unchanged bytes. Converting its line endings breaks every signature.

### Sign

```sh
ades-sign sign obs.psv obs.psv -k example-2026a.pem --claim astrometry-ok --claim photometry-ok --scope auto
```

The file must have a `# comment` block, and the signatures go at its end. Each signature signs, along with the file:
- the time it was made;
- its claims (`--claim`, repeated as needed), as defined by the registry;
- its scope: the stations, or stations with their programs (`X05`, `W84/10`), whose observations it vouches for.

`--scope auto` takes the stations and programs found in the file and keeps the ones your signer is granted. A
station's program comes from its observations' `prog` field, or else from the MPC's list of program codes, matched by
station and submitter name. `ades-sign scope obs.psv` prints what the file implies.

Before signing, ades-sign checks the file and your grants. It refuses, and signs nothing, when:
- your key is not in the list, or has expired or been retired;
- the file is malformed, or an earlier signature in it no longer verifies;
- a claim is not defined, or not granted to your signer for every item of the scope;
- the scope names none of the file's stations, or names programs other than those the file has for a station.

`--dry-run` shows what the signature would vouch for and signs nothing. `--force` signs despite the last three
refusals; use it, for example, before a new grant has reached the registry.

When several organisations vouch for one file, each signs in turn, with its own key, claims and scope. A signature
covers the whole file, including the signatures before it, so the file must not change between signers.

### Keys

Make a key. This writes the private key, encrypted, and prints its entry for the registry:

```sh
ades-sign keygen example-2026a.pem --name example-2026a --signer example
```

The key is RFC 10073's composite (`mldsa65-ed25519-sha512`) unless `--alg` names another (`ed25519` or `ml-dsa-65`).
It expires in two years, at most, unless `--expires` gives an earlier date. The passphrase comes from
`ADES_SIGN_PASSPHRASE` or is asked for; `--no-passphrase` writes the key unencrypted.

keygen prints the entry for your signer's `keys.yaml` in the registry (`--json` prints it for a key list of your
own). Add it there by pull request. The registry's CI records when the key was added, and the key becomes current
three days later. Keep two keys, one of them offline, so that losing one leaves you able
to sign.

### The cache

The lists are cached in `$XDG_CACHE_HOME/ades-sign` (by default `~/.cache/ades-sign`). ades-sign refuses a fetched
list that is older than the cached one, or that drops a retirement whose date has passed. If the registry is in fact
right (after a reset, say), delete the cache file named in the error and run again.

## Library

```python
import ades_sign

keys = ades_sign.load_keylist("keys.json", ades_sign.utc_now())
key = ades_sign.load_private("example-2026a.pem", passphrase)
data = open("obs.psv", "rb").read()
plan = ades_sign.planned(data, key.fingerprint, keys, ["astrometry-ok"], "auto")
if plan.allowed(force=False):
    data = ades_sign.sign(data, [key], {"time": ades_sign.utc_now(), "claims": ["astrometry-ok"],
                                        "scope": list(plan.scope)})
result = ades_sign.verify(data, keys, {"require": [{"claim": "astrometry-ok"}]})
print(result.valid, *result.report(), sep="\n")
```

`planned` runs the checks that the command runs before signing. `sign` checks nothing and adds only the attributes it
is given. `verify` returns a `Verification`, which holds:
- `valid`: true, false, or none without a policy;
- `error`: why a file is malformed;
- the file's `digest`;
- the `observations`;
- each signature, with its claims, scope, key-list entry and status;
- the `coverage`: the lines each claim is vouched for;
- each requirement and whether it is met;
- the `comments`.

`report()` returns them as lines of text and `as_json()` as a dictionary.

## Development

```sh
uv venv && uv pip install -e ".[test]"
.venv/bin/python -m pytest
uvx ruff check && uvx ruff format --check
```

CI (`.github/workflows/ci.yml`) runs the tests on Python 3.11 to 3.14 (and on macOS and Windows), ruff, and a build
check, on every push to `main` and every pull request.

The version comes from git: the latest tag `vX.Y.Z` (between tags, a development version after it). To release,
tag the commit and push the tag: `git tag -a vX.Y.Z -m "ades-sign X.Y.Z" && git push origin vX.Y.Z`. Any tag of
`v` and a digit starts the release workflow: it runs the tests, builds (the version is the tag's), checks that, and
publishes to PyPI through trusted publishing: no token is stored anywhere.

Change SPEC.md first, then the code: `core.py` (the format), `keylist.py`, `observations.py`, `verification.py`, `signing.py` and `registry.py` implement it. `tests/gold` is a sample of signed files with the expected results; `tests/gold/make.py` regenerates it. The tests include RFC 10073's own test
vector for the composite (`tests/data/rfc10073-mldsa65-ed25519.json`).

ades-sign started as the signing code of [rubin-sarc-check](https://github.com/lsst-ssp/sarc-guidance), which
signs the files Rubin Observatory returns for submission to the Minor Planet Center.

## License

BSD 3-Clause; see [LICENSE](LICENSE).
