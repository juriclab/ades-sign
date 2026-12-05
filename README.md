# ades-sign

Signatures embedded in [ADES](https://minorplanetcenter.net/iau/info/ADES.html) PSV files. A signed file carries its
signatures in its own header, as ordinary ADES comment lines, so it stays valid ADES. Anyone with the signer's public
key can check, offline, that the file is byte for byte the one that was signed.

[SPEC.md](SPEC.md) states the format, X-ADES-SIG version 1. It supports three algorithms:
- Ed25519;
- ML-DSA-65 (post-quantum);
- the hybrid of the two standardised in RFC 10073, which stays secure as long as either part is.

You can check a signature by hand with `grep` and `openssl`; SPEC.md shows how.

## Install

```sh
pip install "ades-sign @ git+https://github.com/juriclab/ades-sign@v0.3.0"
```

It needs Python 3.11 or later and pyca `cryptography` 47 or later.

## Use

Make a key. This writes the private key, encrypted, and prints its entry for a key list:

```sh
ades-sign keygen example-2026a.pem --name example-2026a --role example-survey
```

The key is RFC 10073's composite (`mldsa65-ed25519-sha512`) unless `--alg` names another (`ed25519` or
`ml-dsa-65`), and expires in two years unless `--expires` says when. The passphrase comes from
`ADES_SIGN_PASSPHRASE` or is asked for; `--no-passphrase` writes the key unencrypted.

Put the printed entry in a key list, `keys.json`:

```json
{"keys": [ ...the entry... ]}
```

Sign a file. The passphrase comes from `ADES_SIGN_PASSPHRASE` or is asked for:

```sh
ades-sign sign obs.psv obs.signed.psv -k example-2026a.pem --keylist keys.json
```

The file must have a `# comment` block; the signatures go at its end. Repeat `-k` for more signatures.

Verify a file:

```sh
ades-sign verify obs.signed.psv --keylist keys.json [--policy policy.json]
```

It prints `VALID` or `INVALID` with the comment lines just before the signature block (where a signer puts what
it wants signed: who signed, when, with what settings), the digest the signatures sign, which identifies the signed
file, and every signature found. It exits with status 1 if a file is not valid, and 2 on an error (a missing file, a bad key list or
policy). By default a file is valid if a current key of the list
signed it. A policy can name the signers required instead (SPEC.md, Verification).

A signed file must travel as unchanged bytes. Converting its line endings breaks the signature.

## Library

```python
import ades_sign

key = ades_sign.load_private("example-2026a.pem", passphrase)
signed = ades_sign.sign(open("obs.psv", "rb").read(), [key])
result = ades_sign.verify(signed, ades_sign.load_keylist("keys.json"))  # the default policy
print(result.valid, *result.report(), sep="\n")
```

`verify` returns a `Verification`: `valid`; `error` (why a file is malformed); the `digest`; each signature, with
its key list entry and status; each requirement of the policy and the signature that met it; and the `comments`,
the lines of the first `# comment` block before the signature block. `report()` gives them as lines of text.

## Development

```sh
uv venv && uv pip install -e ".[test]"
.venv/bin/python -m pytest
uvx ruff check && uvx ruff format --check
```

Change SPEC.md first, then the code: `src/ades_sign/core.py` implements it. The tests include RFC 10073's own test
vector for the composite (`tests/data/rfc10073-mldsa65-ed25519.json`).

ades-sign started as the signing code of [rubin-sarc-check](https://github.com/lsst-ssp/sarc-guidance), which
signs the files Rubin Observatory returns for submission to the Minor Planet Center.

## License

BSD 3-Clause; see [LICENSE](LICENSE).
