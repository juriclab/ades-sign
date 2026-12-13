# Gold sample

Made-up signed PSV files, with the key lists and policies they are checked against and the outcome SPEC.md says
each check must have (`expected.json`). The observations and observatories' names are invented, and so are most
submitters; the station codes are real, and so are the submitters of the program cases, as the MPC's list of program
codes has them ("V. Rubin LSST" at X05, "P. S. MOPS" at F51, G. Forti at 260, and at W84 this repository's owner,
with their agreement). No observation here is real.

- `keys/`: the test signers' private keys, **unencrypted and for tests only**, and a key in no list
  (`stranger-test`).
- `keys.json`: the test key list (format 1). `keys-widened.json` grants `decam-test` X05 as well;
  `keys-states.json` retires `rubin-test`'s key, makes `decam-test`'s not yet active and `orbit-test`'s expired.
- `policies/`: the policies the cases use.
- `psv/`: the signed files; `psv/unsigned/`: the files the scope and signing cases start from.
- `programs.json`: the MPC's list of program codes (`program_codes.json`), cut to X05, W84, F51 and 260.
- `expected.json`: `now` (the verifier's clock in every case) and, for each case, the file, key list and policy
  (`null`: a report, no verdict), whether the file is valid, and as the case needs: the observations no signature
  vouches for, by claim and line number (`unmet`), why the file is malformed (`malformed`), the signatures by
  unknown keys, and a note. `scopes`: the scope `ades-sign scope` must print for each unsigned file, and why a
  station is bare. `signings`: what `ades-sign sign` must do (SPEC.md, Signing): refuse, or sign with the scope,
  warnings and observations given.

The expected outcomes are written by hand in `make.py`, from SPEC.md; they are not computed by the verifier. To
write the sample again (the keys are kept unless `--new-keys` is given; composite signatures are randomised, so
those files change):

```sh
PYTHONPATH=src python tests/gold/make.py
```

`programs.json` is kept; `--programs program_codes.json` cuts it again from a fresh copy of the MPC's list.
