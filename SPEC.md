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
  letters, digits and hyphens, and appears once in a signature, but `claims`, which may appear on any number of
  lines. `<value>` is printable ASCII (space to `~`, colons included) that neither starts nor ends with a space. Two
  names are defined; any other is shown and not checked:
  - `time`: when the signer signed, by its own clock, in UTC: `YYYY-MM-DDTHH:MM:SSZ`.
  - `claims`: what the signer vouches for, as tokens (letters, digits, `.`, `_` and `-`) separated by single
    spaces. The signature's claims are the tokens of all its `claims` lines, so a list too long for one line goes
    on several. The key list says what each claim means and who may make it (Keys).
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
 "keys": [{"name": "example-2026a", "signer": "example-survey", "alg": "mldsa65-ed25519-sha512",
           "public": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
           "expires": "2028-12-05"}]}
```

- `format` is 1, the format this statement describes. (ades-sign 0.5 and earlier read an older format, with a
  `role` in each key entry and no signers.)
- `updated` is when the list was made, in UTC (`YYYY-MM-DDTHH:MM:SSZ`). A registry's list has it (Key registry);
  any other list may leave it out.
- `claims` defines every claim a grant can name: its `kind`, `row` (a statement about each observation it is made
  for) or `file` (a statement about all the file's observations together), and its `meaning`, for people. A claim
  is a token as in Layout.
- `signers` names each signer (a lowercase letter, then up to 39 lowercase letters, digits and hyphens) and its
  `grants`: each grant lists claims and the **scope** they may be made for. A scope item is a station (`X05`: an
  observatory code, 3 or 4 letters and digits), which covers every program at it; a station and a program
  (`X05/04`: the program's ADES `prog` value, 2 characters, base 62); or `*`, any observation.
- `keys` has an entry for each key: its `name`, the `signer` it belongs to, `alg`, `public` key (its
  SubjectPublicKeyInfo, in PEM) and the date it `expires` (fixed when the key is made); and, once it is retired,
  the date it was `retired` (absent or null until then). Dates are ISO 8601 (`2028-12-05`), in UTC.

Each object has exactly the fields shown (`updated` and `retired` optional). A verifier refuses a key list that is
not so; with a claim that a grant names but `claims` does not define; with a key whose signer is not in `signers`,
or whose algorithm is not that of its public key; or with a name that appears twice, or a public key that appears
twice (as a key, or as a part of a composite key). So the parts of a composite key are never keys of their own,
each fingerprint names one entry, and each name one key.

A key is **current** until the day it expires or is retired, whichever comes first: a key list, however old, stops
trusting a key when it expires.

A private key is kept in a PEM file: a PKCS#8 key, or two (ML-DSA-65 first) for a composite. It is encrypted with
a passphrase (PBES2: scrypt with N = 2^17, r = 8, p = 1, and AES-256-CBC), unless made without one.

## Key registry

A **key registry** publishes one key list for many signers, kept apart from the software that verifies with it.
ades-sign's is `juriclab/ades-keys-registry`, a git repository:

- `claims.json`: the claims, as in the key list.
- `signers/<signer>/signer.json`: the signer's `grants`, as in the key list, and its `managers`, the GitHub
  accounts that may change its keys.
- `signers/<signer>/keys.json`: the signer's key entries, without `signer` (the directory says it).

The registry's maintainers decide the claims, the signers, their grants and their managers: a change to
`claims.json` or a `signer.json` needs a maintainer's review. A signer's managers keep its keys: a pull request
that changes only `signers/<signer>/keys.json` is merged without review if

- its author is one of that signer's managers;
- every entry of the file it replaces is in it, unchanged but for a `retired` date added: entries are never
  removed or edited, and a key leaves the list only by being retired; and
- the key list it makes is valid (Keys).

On every merge the registry notifies the signer's managers, builds the key list, sets its `updated`, and publishes
it at `https://juriclab.github.io/ades-keys-registry/keys.v<format>.json`: `keys.v1.json` for this format. When
the format changes, the registry publishes the list in each format it still supports, side by side, and a
verifier fetches the one it reads. A format no longer published stops: a verifier that reads only it fails with an
error saying to update it.

A registry is trusted as a whole: whoever can merge to it can add a key or widen a grant. Its trust rests on its
maintainers, its review rules, its host and HTTPS.

### Fetching and the cache

Without `--keylist`, `ades-sign verify` uses the registry built into it, unless `ADES_SIGN_REGISTRY` names
another (the URL its `keys.v<format>.json` files are under). It keeps the list it last fetched in a cache
(`$XDG_CACHE_HOME/ades-sign/`, by default `~/.cache/ades-sign/`), with the time of the last fetch and every
retirement it has seen.

It fetches the list, at most once a run:

- when the cache is empty, or its last fetch was 7 days ago or more;
- when a signature's fingerprint is not in the cached list, if the last fetch was an hour ago or more (so a
  file cannot make it fetch on every run).

A fetched list replaces the cached one only if it is a valid key list, its `updated` is not older than the cached
list's, and every key retired in the cache is retired in it, on the same date. Otherwise the verifier keeps the
cached list and fails with an error: the registry, or something between, served an old or altered list. So once a
verifier has seen a key retired, no list brings it back, and no older list brings back a wider grant.

If the fetch fails (no network, the host is down), the verifier uses the cached list, if it has one, and warns
that it could not refresh. If the cached list's `updated` is 30 days old or more, it fails with an error instead:
a stale list may still trust a key retired since.

With `--offline` it never fetches: it verifies with the cached list, and fails with an error if there is none.
It warns if that list is 30 days old or more, but verifies.

The MPC's list of program codes (Observations) is cached the same way, in the same place, from
`https://minorplanetcenter.net/static/downloadable-files/program_codes.json`. It is needed only when a scope names
a program, and fetched then, at most once a run: when it is not cached, or was fetched 7 days ago or more (asking
whether it changed, with the cached copy's `ETag`); or when a station and submitter it is looked up for are not in
it, if it was fetched an hour ago or more. If it cannot be fetched, the cached copy is used; with none, programs
are unknown (Observations). With `--offline` only the cached copy is used.

`ades-sign verify` reports which list it used (the registry's URL or the `--keylist` file) and, for the registry's,
its `updated`. With `--keylist` the key list is not fetched, nor its cache read or written, and the list is trusted
as given.

## Observations

A grant's scope is checked against the file's **observations**: its Data Records (the lines after a Keyword
Record, the line of field names), in every block of the file. An observation's **station** is its `stn` field. Its
**program** is its `prog` field, if it has one and it is not blank; otherwise the program the MPC's list of program
codes gives for its station and the `name` of its block's `submitter`, matched exactly against the list's
`contact_name`, as the MPC assigns it. A program is **unknown** if the observation has no `prog`, and its block no
submitter, or the list has no entry for them, or entries of more than one program.

A station scope (`X05`) covers every observation of that station, whatever its program; a program scope (`X05/04`)
covers those of that station whose program is known and is that one; `*` covers every observation.

A file with no observation is invalid.

## Verification

1. If the file is malformed, or has no observation, it is **invalid**.
2. Each signature is checked on its own. It is valid if its fingerprint is in the key list, its `alg` line names
   that key's algorithm, and it verifies (over the digest it signs, its attributes included) with the list's public
   key and algorithm. The algorithm used is always the list's: the `alg` line is only checked against it.
3. A valid signature by a current key **vouches** a claim for an observation if it claims it and its signer has a
   grant of that claim whose scope covers the observation. A claim a signature makes that no grant of its signer
   covers (or that the list does not define) is reported as not granted, and vouches for nothing.
4. A **policy** names the claims required, each optionally from given signers and with given algorithms. A `row`
   claim is met if every observation of the file is vouched for by some signature (the same one, or different
   ones: an observatory's for its own observations, say). A `file` claim is met only if one signature vouches for
   every observation of the file.
5. The file is **valid** if and only if every requirement of the policy is met. The default policy requires one
   valid signature by a current key of the list, whatever it claims.
6. The verifier reports each signature, and for each requirement whether it is met and, if it is not, the
   observations no signature vouches for (by line number).

One signature may meet several requirements. So stripping a signature a requirement relies on, changing any byte of
the signed message, changing its `alg` line, attribute lines or base64, or removing half of a composite makes the
file invalid; adding, removing or renumbering any other signature does not change the result. A signature vouches
only for the observations its grants cover, though it signs the whole file: an observatory that signs a file of
several stations vouches for its own, and says nothing of the others.

A policy is a JSON object whose only field is `require`, a list of requirements; each has a `claim`, and optionally
`signers` (a list of signers) and `algs` (a list of algorithms), and nothing else:

```json
{"require": [{"claim": "astrometry-ok"}, {"claim": "photometry-ok"},
             {"claim": "linkage-ok"}, {"claim": "mpc-acceptable", "algs": ["mldsa65-ed25519-sha512"]}]}
```

A verifier refuses a policy that is not so, that requires nothing, or that names a claim the key list does not
define.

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
  it, for those observations.
- **No freshness.** A signed file stays valid for as long as its key is current: it can be sent again, any time.
  A `time` attribute is when the signer says it signed, by its own clock.
- **Retiring a key retires its signatures.** Every file a retired or expired key signed becomes invalid, whenever
  it was signed. That is the point for a compromised key; for a routine change of key, re-sign any file still in
  transit. Likewise, narrowing a grant takes back what the signer's signatures vouched for outside it.
- **The key list is trusted as given.** An old copy of a key list brings back the keys it lists, retired since or
  not, until they expire. Verify with a current list: a registry's cache is at most 7 days old when it can be
  refreshed, and remembers every retirement it has seen (Key registry). A key retired in the registry stays trusted
  by a verifier until its next fetch, up to 7 days later.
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
