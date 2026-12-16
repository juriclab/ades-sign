# X-ADES-SIG: signatures embedded in ADES PSV files

A signed ADES PSV file carries its signatures in its own header, as ordinary ADES comment lines: readers that do
not know them see comments, and the file stays valid ADES. Anyone with the signers' public keys can check, offline,
that the file is byte for byte the one that was signed. This is version 1 of the format; `src/ades_sign/core.py`
implements this statement.

## Signed message

A line is everything up to and including a line feed (`\n`); a carriage return (`\r`) is an ordinary byte of its
line. The signed message is the file's exact bytes, with every line that starts `! line X-ADES-SIG:` removed. Nothing
else is changed: there is no normalisation of line endings or white space. The file must end with a line feed and
contain no NUL byte.

The **digest** of the file is the 64 bytes of the SHA-512 of the signed message. It names the signed file: every
signature covers it.

A signature may also have **attribute** lines of its own (see Layout): what that signer states, such as when it
signed and what it vouches for. Signature *n* signs the SHA-512 of the signed message followed by its attribute
lines, in file order, each with its number removed (`! line X-ADES-SIG:a:<name>:<value>` and its line feed). A
signature without attribute lines signs the file's digest itself. The 64 bytes a signature signs are bound to
X-ADES-SIG by the context `X-ADES-SIG:v1` (see Algorithms); below, "the digest" a signature signs means them.
Signing a digest of fixed size lets a signer that takes only short messages, such as a hardware key store, sign
files of any size.

The signed message never holds a line that starts `! line X-ADES-SIG:`, as those are what was removed, so no line
can pass from the file to the attributes or back. Each signature's attributes are signed by it alone: a signer can
add a signature with attributes of its own to a file already signed, without changing the others.

Anything every signer signs (who made the file, with what settings) can also go in ordinary comment lines before
the first signature, at the end of the first `# comment` block, so they are just before the signature block. They
are part of the signed message like any other line, and a verifier shows the lines of the first `# comment` block
before the signature block.

## Algorithms

The context `X-ADES-SIG:v1` (13 ASCII bytes) ties every signature to X-ADES-SIG, so that a signature made by the
same key for any other purpose is not an X-ADES-SIG signature.

- `ed25519`: Ed25519 (RFC 8032; plain Ed25519, not Ed25519ph) over `"X-ADES-SIG:v1" || 0x00 || digest` (78 bytes).
  64 bytes.
- `ml-dsa-65`: ML-DSA-65 (FIPS 204; pure ML-DSA, not HashML-DSA) over the digest, with the context `X-ADES-SIG:v1`.
  3,309 bytes.
- `mldsa65-ed25519-sha512`: the composite (hybrid) MLDSA65-Ed25519-SHA512 of RFC 10073, with the application context
  `X-ADES-SIG:v1`, valid only if both of its parts verify. As that RFC states, both parts sign

  ```
  M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512" || 0x0d || "X-ADES-SIG:v1" || digest
  ```

  (0x0d is the length of the context), ML-DSA-65 with the context `COMPSIG-MLDSA65-Ed25519-SHA512` and Ed25519
  plainly. The signature is the ML-DSA-65 signature followed by the Ed25519 one, 3,373 bytes. Its parts sign `M'`,
  never the digest itself, so neither is a signature of the file by a key of its own. In the RFC's terms the
  composite signs the signed message followed by the signature's attribute lines (as above), with the context
  `X-ADES-SIG:v1`: an implementation of RFC 10073 checks it given those bytes (it computes the digest itself), or
  given the digest through a prehash interface.

The prehashed variants Ed25519ph and HashML-DSA are not used: RFC 8032 advises against Ed25519ph, and RFC 10073
does its own hashing with pure ML-DSA, as X-ADES-SIG does.

## Layout

The signature lines form one block at the end of the first `# comment` block in the file. (A file of several
ADES blocks is signed whole, all its headers and data included; its signature block is in the first `# comment`
block.)

```
# version=2022
...
# comment
! line Signed by the Example Survey's pipeline, release 3.2
! line X-ADES-SIG:v1
! line X-ADES-SIG:1:key:<fingerprint>
! line X-ADES-SIG:1:alg:ed25519
! line X-ADES-SIG:1:a:time:2026-12-05T18:00:00Z
! line X-ADES-SIG:1:a:claims:astrometry-ok photometry-ok
! line X-ADES-SIG:1:a:scope:X05
! line X-ADES-SIG:1:001:<base64>
! line X-ADES-SIG:1:002:<base64>
! line X-ADES-SIG:2:key:<fingerprint>
! line X-ADES-SIG:2:alg:mldsa65-ed25519-sha512
! line X-ADES-SIG:2:001:<base64>
...
! line X-ADES-SIG:2:060:<base64>
# observers
...
```

- `X-ADES-SIG:v1` opens the block, once. The first `# comment` block is the first line that is `#` and `comment`
  separated by spaces or tabs, and the `!` lines after it. A file to be signed must have one.
- `<n>` numbers a signature: a positive integer of at most four digits, unique in the file. It is not signed, so
  signatures can be renumbered, removed, added or merged from other copies of the file freely.
- Each signature is a `key` line, an `alg` line, its attribute lines (any number, or none), then its signature
  lines. A signature's lines are contiguous.
- An attribute line is `X-ADES-SIG:<n>:a:<name>:<value>`. `<name>` is a lowercase letter, then up to 39 lowercase
  letters, digits and hyphens, and appears once in a signature, but `claims` and `scope`, which may appear on any number
  of lines. `<value>` is printable ASCII (space to `~`, colons included) that neither starts nor ends with a space.
  Three names are defined; any other is shown and not checked:
  - `time`: when the signer signed, by its own clock, in UTC: `YYYY-MM-DDTHH:MM:SSZ`.
  - `claims`: what the signer vouches for, as tokens (letters, digits, `.`, `_` and `-`) separated by single
    spaces. The signature's claims are the tokens of all its `claims` lines, so a list too long for one line goes
    on several. The key list says what each claim means and who may make it (Keys).
  - `scope`: the observations the signer vouches for, as items separated by single spaces: stations (`X05`) or
    stations and programs (`X05/04`), each once (Keys, Observations). The signature's scope is the items of all its
    `scope` lines. A signature with claims and no scope vouches for nothing.
- `<fingerprint>`: 64 hex digits, the SHA-256 of the key's DER SubjectPublicKeyInfo. For a composite key, that of
  RFC 10073 (algorithm `1.3.6.1.5.5.7.6.48`, no parameters; the ML-DSA-65 public key followed by the Ed25519 one).
- `alg` names the signature's algorithm, so that people reading the file can see it. It is not signed, and it must
  name the algorithm of the signature's key in the key list: a signature whose `alg` line names another is
  invalid.
- The signature, in canonical standard base64 (RFC 4648, with padding, and unused bits zero), in chunks of 76
  characters (as in MIME, RFC 2045) but the last, numbered `001`, `002`, ... in order with no gaps.
- Each line of the block is exactly as shown, ending in a bare line feed: no carriage return, no other white space (but the
  spaces inside an attribute's value).
- Every `X-ADES-SIG` line must be in this block. A line elsewhere, a broken block, a file not ending with a line
  feed, or a NUL byte anywhere makes the file malformed, and invalid.

Every value is within the ADES limit of 100 characters (`X-ADES-SIG:9999:001:` and 76 characters is 96); a longer
attribute line makes the file malformed. An Ed25519 signature takes 2 lines, an ML-DSA-65 signature 59, a composite
60 (plus the `key` and `alg` lines, and any attribute lines).

Attribute lines were added to version 1 in ades-sign 0.5.0. A file without them is exactly as before; a verifier
older than that calls a file with them malformed.

## Keys

Keys are dedicated to X-ADES-SIG and sign nothing else. A verifier trusts the keys of a **key list**, a JSON file
that also says what each claim means, and which claims each signer may make for which observations:

```json
{"format": 1, "updated": "2026-12-13T18:00:00Z",
 "claims": {"astrometry-ok": {"kind": "row", "meaning": "The signer vouches that the astrometry is correct."},
            "linkage-ok": {"kind": "file", "meaning": "The signer vouches that the observations are of one object."}},
 "signers": {"example-survey": {"grants": [{"claims": ["astrometry-ok"], "scope": ["X05"]},
                                           {"claims": ["linkage-ok"], "scope": ["*"]}]}},
 "keys": [{"name": "example-survey-2026a", "signer": "example-survey", "alg": "mldsa65-ed25519-sha512",
           "public": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
           "added": "2026-12-13T18:00:00Z", "active": "2026-12-16T18:00:00Z", "expires": "2028-12-05"}]}
```

- `format` is 1, the format this statement describes. (ades-sign 0.5 and earlier read an older format, with a
  `role` in each key entry and no signers.)
- `updated` is when the list was made (UTC, `YYYY-MM-DDTHH:MM:SSZ`, as all times here). A registry's list has it
  (Key registry); any other list may leave it out.
- `claims` defines every claim a grant can name: its `kind`, `row` (a statement about each observation it is made
  for) or `file` (a statement about all the file's observations together), and its `meaning`, for people. A claim
  is a token as in Layout. A claim's kind and meaning never change: a new meaning is a new claim
  (`linkage-ok.2`), so a list cannot change what a signature already made asserts.
- `signers` names each signer (a lowercase letter, then up to 39 lowercase letters, digits and hyphens) and its
  `grants`: each grant lists claims and the **scope** they may be made for. A scope item is a station (`X05`),
  which covers that station with any program; a station and a program (`X05/04`); or `*`, any station.
- `keys` has an entry for each key: its `name`, which starts with its signer's name and a hyphen; the `signer` it
  belongs to; `alg`; `public` key (its SubjectPublicKeyInfo, in PEM); when it was `added` to the list, and from
  when it is `active` (trusted); the date it `expires` (fixed when the key is made, at most two years after it was
  added); and, once its retirement is set, the date it is `retired` (absent or null until then). Dates are ISO 8601
  (`2028-12-05`), in UTC.

A **station** is 3 or 4 letters and digits, compared exactly (`568a` is not `568A`); a **program** is 2 letters
and digits, the base-62 value ADES `prog` uses (`04`).

Each object has exactly the fields shown (`updated` and `retired` optional), and no field twice: a verifier
refuses JSON with a duplicate member name. A verifier refuses a key list that is not so; with a claim that a grant
names but `claims` does not define; with a key whose signer is not in `signers`, whose name does not start with
its signer's, whose algorithm is not that of its public key, or whose Ed25519 public key (or part) is of small
order; with a signer that has more than 4 keys neither expired nor retired; or with a name that appears twice, or a
public key that appears twice (as a key, or as a part of a composite key). So the parts of a composite key are
never keys of their own, each fingerprint names one entry, and each name one key.

A key is **current** from its `active` time until the day it expires or is retired, whichever comes first: a key
list, however old, stops trusting a key when it expires.

A private key is kept in a PEM file: a PKCS#8 key, or two (ML-DSA-65 first) for a composite. It is encrypted with
a passphrase (PBES2: scrypt with N = 2^17, r = 8, p = 1, and AES-256-CBC), unless made without one. A signer
should have two current keys: one in use, and one held offline to take over if the first is lost or retired.

## Key registry

A **key registry** publishes one key list for many signers, kept apart from the software that verifies with it.
ades-sign's is `juriclab/ades-keys-registry`, a git repository on GitHub. People write its source files, in
YAML:

- `claims.yaml`: the claims, as in the key list.
- `signers/<signer>/signer.yaml`: the signer's `grants`, as in the key list, and its `managers`, the GitHub
  accounts that keep its keys, by login.
- `signers/<signer>/keys.yaml`: the signer's key entries, without `signer` (the directory says it), `added` or
  `active` (CI sets them).
- `MAINTAINERS.yaml`: the registry's maintainers, by login.

The source files are read with no implicit types: every value is a string (`033` is a station, not a number, and
`2028-12-05` a date's text), and maps, lists and strings are the only values. A file with an anchor, an alias, a
tag or a key that appears twice is refused. (`*` alone starts an alias: a scope of any station is written `"*"`.)

CI compiles the source files into `compiled/`, which only CI writes:

- `compiled/keys.v<format>.json`: the key list, as published.
- `compiled/accounts.json`: the numeric id of each maintainer's and manager's account, recorded when its login
  first appears.

CI compiles after every change to `main`. A key already in the compiled list keeps its `added` and `active`. A new
key, or one whose public key changed, gets `added` set to the time of the compile and `active` to 3 days later, or
to the same time if its entry has `active: merge`. The list's `updated` changes only when the rest of it does. CI
refuses a list that a verifier holding the previous one would refuse (Fetching and the cache), such as one that
drops a retirement whose date has passed.

### Changes

The registry's **maintainers** decide the claims, the signers, their grants and their managers: a change to
`claims.yaml`, a `signer.yaml` or `MAINTAINERS.yaml` needs a maintainer's review. A maintainer adds a manager by
login; CI records its id, and refuses a change to a `signer.yaml` or `MAINTAINERS.yaml` that names a login whose
account is no longer the one recorded for it (a maintainer replaces it with the account's new login). CI also refuses a change to a claim's kind or meaning, or the removal
of a claim.

A signer's **managers** keep its keys, by pull requests that change only `signers/<signer>/keys.yaml`:

- **Adding a key.** A manager adds the entry, without `added` or `active`. CI sets `added` to the time of the merge
  and `active` to 3 days later: until then no verifier trusts the key, and anyone who sees it should not be there
  can stop it, by retiring it or by telling a maintainer.
- **Retiring a key, routinely.** A manager sets `retired` to a date at least 3 days after the day of the merge.
  Until that date the retirement can be moved or withdrawn, by the same kind of change.
- **Retiring a key in an emergency** (a key lost or compromised). A manager sets `retired` to the day of the merge
  or earlier. It takes effect at once and is permanent.

Such a change is merged by CI, without a maintainer, if

- its author is one of the signer's managers (by `id`), and, if the signer has two or more managers, another of
  them approves it in a GitHub review;
- it is one of the changes above, and leaves every entry otherwise as it was: entries are never removed, and a
  `retired` date is changed only while it is still ahead, and only to another date at least 3 days ahead, or none;
- it is not an emergency retirement, unless another manager approved it;
- the signer has at least one key already, holds no `*` grant, and keeps at least one key that is neither retired
  nor expired; and
- the key list it makes is valid (Keys).

Any other change needs a maintainer's review: a signer's first key; any change for a signer with a `*` grant; an
emergency retirement for a signer with one manager; a change that leaves a signer no key; and a key that must be
trusted at once (bootstrapping a signer, or replacing a compromised key), which a maintainer merges with
`active: merge`.

CI reads the managers and the replaced file from the base branch, merges the commit it checked, and refuses a
change that renames a file, adds a link, changes a file's mode or changes `compiled/`. It reads the pull request's
files as data and never runs them. On every merge it notifies the signer's managers and the maintainers (an
emergency retirement at once), compiles, and publishes `compiled/keys.v<format>.json` at
`https://juriclab.github.io/ades-keys-registry/keys.v<format>.json`: `keys.v1.json` for this format. When the
format changes, the registry publishes the list in each format it still supports, side by side, and a verifier
fetches the one it reads. A format no longer published stops: a verifier that reads only it fails with an error
saying to update it.

A registry is trusted as a whole: whoever can merge to it, or change what its host serves, can add a key or widen a
grant. The list is not signed; its trust rests on the maintainers, the review rules, GitHub and HTTPS. A recipient
that wants a smaller trust base, such as the MPC, can verify with its own copy of the list (`--keylist`), updated by
reviewing the registry's changes.

### Fetching and the cache

Without `--keylist`, `ades-sign verify` uses the registry built into it, unless `ADES_SIGN_REGISTRY` names
another (the `https` URL its `keys.v<format>.json` files are under). It keeps, for each registry URL, a cache
(under `$XDG_CACHE_HOME/ades-sign/`, by default `~/.cache/ades-sign/`): the list it last accepted, when it last
fetched it successfully, and every retirement whose date has passed. It writes the cache atomically, so that
verifiers running at once never read half of it.

It fetches the list (asking whether it changed, with the cached copy's `ETag`), at most once a run:

- when it has no cache for the URL, or its last successful fetch was an hour ago or more;
- when a signature's fingerprint is not in the cached list, if it last tried to fetch it 5 minutes ago or more.
  So a key a maintainer made active at once is trusted within minutes, and a file cannot make it fetch on every
  run.

A fetched list replaces the cached one only if it is a valid key list, its `updated` is not older than the cached
list's nor more than 5 minutes ahead of the verifier's clock, and every retirement in the cache whose date has
passed is in it, on the same date. Otherwise the verifier keeps the cached list and fails with an error: the
registry, or something between, served an old, future-dated or altered list. A retirement whose date is still
ahead can change; once its date has passed, no list brings the key back.

If the fetch fails (no network, the host is down), the verifier uses the cached list and warns that it could not
refresh. If it has no cache, or its last successful fetch was 30 days ago or more, it fails with an error instead.

With `--offline` it never fetches: it verifies with the cached list, and fails with an error if there is none.
It warns if its last successful fetch was 30 days ago or more, but verifies.

To recover from a cache that refuses a correct list (after a registry error, say), delete that URL's cache: the
next run fetches the list afresh, trusting it as given.

`ades-sign verify` reports which list it used (the registry's URL, if it is not the default, or the `--keylist`
file) and, for a registry's, its `updated`. With `--keylist` nothing is fetched, the cache is neither read nor
written, and the list is trusted as given.

## Observations

A grant's scope is checked against the file's **observations**, which a verifier reads as follows. Any doubt makes
the file malformed: two programs reading a file must never disagree on its observations.

- A **context record** is a line that starts with `#` or `!`. A **keyword record** is any other line whose
  `|`-separated fields all start with a lowercase letter; every other line is a **data record**. A field is what
  lies between `|`s, with leading and trailing spaces (0x20, and no other byte) removed.
- Each data record belongs to the last keyword record before it, and has exactly as many fields as it. A data
  record before any keyword record makes the file malformed.
- A keyword record names `stn` exactly once, and no field twice; one that does not (radar, with `trx` and `rcv`)
  makes the file malformed: this version does not cover it.
- An observation is a data record. Its **station** is its `stn` field, which must be a station (Keys).
- A file that is not UTF-8, or has a carriage return, or an empty or blank line, is malformed.

Observations may be in one block or several, and need not match their block's `mpcCode`: the verifier uses `stn`,
and never the header. A recipient that files observations by `mpcCode` should check they agree.

A signature's **scope** attribute (Layout) names the observations it vouches for: a station item (`X05`) or a
station-and-program item (`X05/04`) names the observations of that station. A grant item **covers** a scope item
if it is `*`, the same station (a grant of `X05` covers `X05` and `X05/04`), or the same station and program (a
grant of `X05/04` covers `X05/04`, and not `X05`).

The program is the signer's word, as the `stn` is the file's maker's: no verifier looks a program up. A signer
works it out when it signs (Signing) and names it in the scope. A recipient can compare it with its own
assignment.

## Signing

`ades-sign sign` checks a signature before it makes it, so that a signer does not sign by mistake what it does not
mean to, or what will not count. It uses the key list as `ades-sign verify` does (the registry, with its cache and
fetch rules, or `--keylist`; `--offline`), and refuses, signing nothing, unless:

1. the key is in the key list, and not expired or retired. (A key not yet active is signed with, and warned of:
   its signatures count once it is.)
2. the file is not malformed (Observations), and every signature already in it is valid: one that is not means the
   file changed since it was signed, and the earlier signers would have to sign again.
3. every claim is defined in the key list, and the signer is granted each claim for each scope item (Observations:
   covers).
4. the scope names at least one of the file's stations, and, for each station it names programs for, exactly the
   programs the file's observations of that station have (below), where they are known: a signature vouches for all
   of a station's observations, whatever their program, so naming fewer would vouch for observations of a program
   the signer did not mean.

It warns, and signs, if a `file` claim's scope leaves out some of the file's observations (such a claim can meet no
requirement), naming them. It prints what the signature will vouch for: for each claim, the observations, by
station. `--dry-run` does all of this and signs nothing. `--force` signs despite a refusal of steps 2 to 4, with a
warning: to sign before a grant is made (the scope is signed, so the signature counts once it is), say.

`--scope` gives the scope. `--scope auto` takes the scope the file implies (below), keeps the items the signer's
grants cover, and prints the others, with why they were left out; it refuses if none is left, or if it would keep
some of a station's programs and leave out others (step 4). A scope given explicitly is never trimmed.

`ades-sign scope FILE` prints the scope a file implies, and why: for each block's station, the program of its
observations. That is the observations' `prog` field, where they have one that is not blank; otherwise the program
the MPC's list of program codes gives for the block's station and the `name` of its `submitter`, matched exactly
against the list's `contact_name` (as the MPC assigns programs; the list's `program_code_base62` is the program). A
block's station is named bare, with why, if its block has no submitter, or the list has no entry for it, or entries
of more than one program.

The list of program codes is fetched from `https://minorplanetcenter.net/static/downloadable-files/program_codes.json`
(or the URL `ADES_SIGN_PROGRAMS` names) and cached with the key list (Fetching and the cache): at most once a run,
when it is not cached or was fetched 7 days ago or more, or when a station and submitter are not in it and it was
fetched an hour ago or more, asking whether it changed (with the cached copy's `ETag`). If it cannot be fetched, the
cached copy is used, with a warning; with none, every station is named bare. With `--offline` only the cached copy is
used. Only signing uses it: verifying never does.

The library's `sign` makes a signature without these checks (tests need signatures that would not count); a program
that signs with it should check first, as the command does, with the library's `planned`, which returns the
checks' results without signing.

## Verification

1. If the file is malformed, or has no observation, it is **invalid**.
2. Each signature is checked on its own. It is valid if its fingerprint is in the key list, its `alg` line names
   that key's algorithm, and it verifies (over the digest it signs, its attributes included) with the list's public
   key and algorithm. The algorithm used is always the list's: the `alg` line is only checked against it. Ed25519
   is checked as RFC 8032 (section 5.1.7) states, with the scalar `S` less than the group order.
3. A valid signature by a current key **vouches** a claim for an observation if it claims it; its scope names the
   observation's station; and every scope item for that station is covered by a grant of that claim to its signer.
   So a signature vouches only where what it signed and what it is granted overlap: a grant widened later does not
   extend what earlier signatures vouched for, and a signature naming programs for a station vouches for that
   station only if each of them is granted. All of a signature's claims have its one scope; a signer that vouches
   for different observations with different claims signs twice.
4. A **policy** names the claims required, each optionally from given signers, with given algorithms, or from a
   signature whose `time` is at most `max_age` days old (and not more than 5 minutes ahead of the verifier's clock; a
   signature without a `time` does not meet it). A `row` claim is met if every observation of the file is vouched for by
   some signature that meets the requirement (the same one, or different ones: an observatory's for its own
   observations, say). A `file` claim is met only if one such signature vouches for every observation.
5. The file is **valid** if and only if every requirement of the policy is met. There is no default policy: a
   verdict needs one.
6. Every claim a signature makes that no grant of its signer covers, or that the list does not define, is reported
   as not granted, and vouches for nothing. A signature by an unknown key is reported as unknown, with its
   attributes marked as unauthenticated.

One signature may meet several requirements. So stripping a signature a requirement relies on, changing any byte of
the signed message, changing its `alg` line, attribute lines or base64, or removing half of a composite makes the
file invalid; adding, removing or renumbering any other signature does not change the result. A signature vouches
only for the observations its scope and grants cover, though it signs the whole file: an observatory that signs a
file of several stations vouches for its own, and says nothing of the others.

A policy is a JSON object whose only field is `require`, a list of requirements; each has a `claim`, and optionally
`signers` (a list of signers), `algs` (a list of algorithms) and `max_age` (a positive number of days), and nothing
else:

```json
{"require": [{"claim": "astrometry-ok"}, {"claim": "photometry-ok"},
             {"claim": "linkage-ok"}, {"claim": "mpc-acceptable", "max_age": 30}]}
```

A verifier refuses a policy that is not so, that requires nothing, or that names a claim the key list does not
define.

Without a policy, a verifier gives a **report** and no verdict: each signature (its key, signer, status, time,
claims, granted or not, and scope) and, for each claim, which observations valid signatures by current keys vouch
for, and which none does. `ades-sign verify --json` gives the report, or the verdict with it, as JSON, for other
programs to read.

A verifier shows any text it takes from a file with its control characters escaped (`\x1b`), so a file cannot
rewrite what it prints.

## Checking by hand

For signature 1, an Ed25519 key whose public key is in `ed.pem` (from the key list):

```sh
LC_ALL=C grep -av '^! line X-ADES-SIG:' file.psv > msg
LC_ALL=C grep -a '^! line X-ADES-SIG:1:a:' file.psv | cut -d: -f1,3- >> msg
openssl dgst -sha512 -binary msg > digest
{ printf 'X-ADES-SIG:v1\000'; cat digest; } > m
LC_ALL=C grep -a '^! line X-ADES-SIG:1:[0-9]' file.psv | cut -d: -f4 | base64 -d > sig
openssl pkeyutl -verify -pubin -inkey ed.pem -rawin -in m -sigfile sig
```

The second line appends signature 1's attribute lines (none, if it has none) without their number: `cut` keeps
`! line X-ADES-SIG` and everything from `a:` on, colons in the value included. The colon after `1` keeps signature
1 from matching signature 10, and `[0-9]` picks its signature lines.
`LC_ALL=C` and `-a` keep grep from treating the file as binary, which would make it stop reading (at a NUL byte,
say) and drop the rest of the file. This checks the signature only, not the format (a NUL byte, the block's place,
the final line feed) nor whether the key is current: `ades-sign verify` does all of it. An ML-DSA-65 signature is
checked over `digest`, with the context `X-ADES-SIG:v1`, with OpenSSL 3.5 or later.

For the Ed25519 part of a composite signature 1, whose public key is in `composite.pem`, after the first three
lines above (the 12 bytes of `printf` before the key make it an Ed25519 public key):

```sh
{ printf 'CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-Ed25519-SHA512\015X-ADES-SIG:v1'; cat digest; } > m
LC_ALL=C grep -a '^! line X-ADES-SIG:1:[0-9]' file.psv | cut -d: -f4 | base64 -d | tail -c 64 > sig
{ printf '\060\052\060\005\006\003\053\145\160\003\041\000'; sed '1d;$d' composite.pem | base64 -d | tail -c 32; } > ed.der
openssl pkeyutl -verify -pubin -keyform DER -inkey ed.der -rawin -in m -sigfile sig
```

Its ML-DSA-65 part (the first 3,309 bytes) is checked over `m` with the context `COMPSIG-MLDSA65-Ed25519-SHA512`,
with OpenSSL 3.5 or later.

## What a valid signature means

That the signed message, with the signature's attributes, is the one a current key of the list signed (through
its digest), and no more:

- **Claims are the signer's word.** A claim says what the key's holder vouches for, not that it is so; it is
  worth what the process holding the key is worth. A grant says only that the registry lets that signer vouch for
  it, for those observations. The stations are the file's maker's word and the programs the signer's: a signer
  vouches for the observations as labelled.
- **No freshness.** A signed file stays valid for as long as its key is current: it can be sent again, any time.
  A `time` attribute is when the signer says it signed, by its own clock; a policy's `max_age` limits how old a
  signature it relies on may be, for claims about a state that changes.
- **Retiring a key retires its signatures.** Every file a retired or expired key signed becomes invalid, whenever
  it was signed. That is the point for a compromised key; for a routine change of key, re-sign any file still in
  transit. Likewise, narrowing a grant takes back what the signer's signatures vouched for outside it; widening
  one adds nothing to signatures already made, whose scope is signed.
- **The key list is trusted as given.** An old copy of a key list brings back the keys it lists, retired since or
  not, until they expire. Verify with a current list: a registry's cache is at most an hour old when it can be
  refreshed, and remembers every retirement whose date has passed (Key registry). A new key is trusted 3 days after
  it is added, unless a maintainer makes it active at once.
- **Post-quantum protection** needs a post-quantum key (`mldsa65-ed25519-sha512` or `ml-dsa-65`), and starts only
  once no current key of the signers a policy relies on is Ed25519 alone and the policy no longer accepts `ed25519`.
- **The bytes are not unique.** The attribute and signature lines of a signature a requirement relies on are fixed
  by its signature, but its number is not; other signatures can be added, removed or renumbered, and any signature
  by an unknown key carries whatever base64 it likes, unsigned. Re-signing changes the bytes too (ML-DSA signatures
  are randomised). To name a signed file, use its digest, which `ades-sign verify` prints, not a hash of the file.

## Consequences

- A signed file must travel as unchanged bytes: a conversion of line endings (CRLF), re-padding or re-wrapping
  breaks every signature. Send it as an attachment, not pasted.
- A program that rewrites a signed file should remove its signature block: the file it writes is a new one.
- Several signers sign the same bytes. Whoever assembles a file fixes it before the first signature (the
  observations, and the comment lines every signer signs); signers then add only their signature lines.
- A line such as `!  line X-ADES-SIG:` (two spaces) is an ordinary comment, signed like any other: it can mislead
  only someone reading the file by eye.
