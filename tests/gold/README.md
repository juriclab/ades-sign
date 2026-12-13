# Gold sample

Made-up signed PSV files, with the key lists and policies they are checked against and the outcome SPEC.md says
each check must have (`expected.json`). The observations, observatories' names and submitters are invented; only
the station codes are real. Nothing here is real data.

- `keys/`: the test signers' private keys, **unencrypted and for tests only**, and a key in no list
  (`stranger-test`).
- `keys.json`: the test key list (format 1). `keys-widened.json` grants `decam-test` X05 as well;
  `keys-states.json` retires `rubin-test`'s key, makes `decam-test`'s not yet active and `orbit-test`'s expired.
- `policies/`: the policies the cases use.
- `psv/`: the signed files.
- `expected.json`: `now` (the verifier's clock in every case) and, for each case, the file, key list and policy
  (`null`: a report, no verdict), whether the file is valid, and as the case needs: the observations no signature
  vouches for, by claim and line number (`unmet`), why the file is malformed (`malformed`), the signatures by
  unknown keys, and a note.

The expected outcomes are written by hand in `make.py`, from SPEC.md; they are not computed by the verifier. To
write the sample again (the keys are kept unless `--new-keys` is given; composite signatures are randomised, so
those files change):

```sh
PYTHONPATH=src python tests/gold/make.py
```
