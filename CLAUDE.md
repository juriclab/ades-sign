# ades-sign: notes for AI-assisted work

- `SPEC.md` is the exact statement of the signature format (X-ADES-SIG); `src/ades_sign/core.py` implements it.
  Keep the two in step, and change SPEC.md first.
- `src/ades_sign/cli.py` is the `ades-sign` command (sign, verify, keygen); `README.md` is for its users.
- The package is generic: nothing in it is specific to one survey or signer, except the default key registry
  (`juriclab/ades-keys-registry`), which serves every signer. Policies, other key lists and any signed notes (who signed,
  with what settings) belong to the programs that use it.
- Code style: assume inputs are well formed and fail fast; no workarounds for malformed data. Keep functions small
  and simple. Line length 120 (ruff).
- Tests: a few end-to-end tests of likely real problems and attacks, not exhaustive per-function unit tests.
- A change to what is signed, or to the layout, is a change to the format: before the first release it is free; after
  it, it needs a new version (`X-ADES-SIG:v2`).
