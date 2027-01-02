# SEILX Evidence CLI v0.2.0

Builds and verifies a synthetic evidence packet: two JSON artifacts, a signed
association that links them, and RFC 3161 timestamps.

**Synthetic reference implementation. Not a production system.** It makes no
claim about legal admissibility or whether the content is true.

## Requirements

- Node.js 22.6 or later
- `openssl` on `PATH`, for timestamps
- GNU tar on `PATH`, only for `package` and the regression suite. On Windows,
  Git for Windows includes both in `C:\Program Files\Git\usr\bin`.

```sh
npm ci --ignore-scripts
```

## Verify the sample packet

Timestamps are checked against a certificate authority (CA) file that **you**
supply from outside the packet. The sample uses FreeTSA:

1. Download the CA from FreeTSA: <https://freetsa.org/files/cacert.pem>
2. Establish its SHA-256 from a source you trust. The copy used to test this
   release has
   `2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438`.
   A different value means a different file. Find out why before you continue.
3. Run:

```sh
npm run verify:demo -- --tsa-ca /path/to/cacert.pem --tsa-ca-sha256 <64-hex>
```

Expected result: `VERIFIED with 2 warning(s)`. The warnings say that the signing
key and the manifest have not been compared with external references. The sample
is signed with a temporary key that is not a published SEILX key.

## Commands

Run as `node bin/seilx.mjs <command>`. `--help` lists every option.

| Command | Purpose |
|---|---|
| `verify <packet>` | Verify a packet. Add `--json` for a machine-readable report |
| `build <dir>` | Build a new synthetic packet, without timestamps |
| `timestamp <packet>` | Request timestamps from a TSA, FreeTSA by default |
| `package <packet>` | Create a `.tar.gz` with a reviewer checklist |
| `keygen <dir>` | Create an Ed25519 key pair |
| `export-pubkey <packet>` | Export the public key and its fingerprint |
| `canonicalize <file>` | Print the RFC 8785 form of a JSON file |
| `test` | Run the built-in test matrix |
| `demo` | Rebuild the sample. **Overwrites the bundled sample and removes its timestamps** |

Keep private keys outside the repository and outside packets.

## External references for `verify`

| Option | Without it |
|---|---|
| `--tsa-ca <file>` and `--tsa-ca-sha256 <hex>` | FAIL, unless `--profile integrity-only` is used |
| `--external-key <file>`, `--external-key-url <https>` or `--external-fingerprint <hex>` | WARN: the signing key is not tied to a known identity |
| `--manifest-sha256 <hex>` | WARN: the manifest is only checked against the packet itself |

The tool checks that bytes match what you supply. It cannot know whether you
chose the right CA, key or digest. Never take these values from the packet you
are checking.

`--profile integrity-only` accepts a packet without timestamps. Missing
timestamps then give WARN.

## What is checked

- **File hashes.** The core files, `README.md`, `verify.md` and `manifest.json`
  must be listed in `hashes.sha256` and match. Missing, duplicate or unknown
  entries give FAIL.
- **Association.** `association.json` must reference exactly the two artifacts by
  the SHA-256 of their RFC 8785 form.
- **Signature.** Ed25519 over the RFC 8785 form of `association.json`. It does
  not cover the manifest, the documentation or the timestamps.
- **Timestamps.** All three tokens are required and checked against your CA. A
  token shows that the file existed no later than the stated time.
- **Token order.** The association token must be later than the artifact tokens.
  This does not prove the order in which the files were created.
- **Folder content.** Links and special files give FAIL. Unknown files give WARN.

## Results

| Status | Meaning |
|---|---|
| PASS | This check is met |
| WARN | A claim is not established, or something differs. Read the line |
| NOTE | A known auxiliary file that is not authenticated. Not verified evidence |
| FAIL | A requirement is not met. Reject the packet |

Exit code 0 means no FAIL. It can include warnings. Exit code 1 means FAIL or an
error.

`--json` uses schema `seilx-verify-report/0.2`. The `summary` has the counts
`pass`, `warn`, `fail` and `note`, and a `status` that is FAIL if any check
failed, otherwise WARN if any check warned, otherwise PASS.

## Timestamps and reproducible builds

`timestamp` obtains tokens and never reports better than WARN, because it uses a
CA that it downloaded itself. Run `verify` with an external CA afterwards.

With a fixed key and `--source-date`, two builds are byte-identical:

```sh
node bin/seilx.mjs build ./a --key /private/key.pem --source-date 2026-01-01T00:00:00Z
```

Timestamps come from a TSA and are not reproducible.

## JSON input

Packets use RFC 8785 with a stricter input profile: no integers outside
±(2^53−1), no exponent notation, no duplicate keys, no lone surrogates. These are
SEILX rules, not RFC 8785 requirements. `canonicalize` does not detect duplicate
keys in its input file.

## Tests

```sh
npm run test:matrix
npm run test:regression -- /path/to/cacert.pem <64-hex>
```

The regression suite has 23 cases and uses the same external CA as above. It
records the version, commit and whether there are uncommitted changes. A case
that the system does not permit is reported as NOT RUN. Add a file name as a third
argument to save the results as JSON.

## Changes from v0.1.0

v0.1.0 accepted packets that it should have flagged:

- timestamps from any TSA whose CA was placed inside the packet
- an empty `hashes.sha256`
- files not listed in `hashes.sha256`
- a changed `manifest.json`
- a missing artifact timestamp

Verify again with v0.2.0 if you relied on a v0.1.0 result for any of these.

v0.2.0 is a breaking change. Timestamp verification needs an external CA, the
report schema is 0.2, unknown options are rejected, and packets built with v0.1.0
fail because `hashes.sha256` lacks three required entries. Do not convert
existing evidence packets. Keep them unchanged and build new ones.

The bundled sample was migrated for this release. Its artifacts, association,
signature, key and timestamp tokens are unchanged from v0.1.0. The signed
artifacts therefore still mention v0.1.

See [PUBLISHING.md](PUBLISHING.md) for a reviewer guide.
