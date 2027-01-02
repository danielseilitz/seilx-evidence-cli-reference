# Reviewer guide, v0.2.0

For a reviewer who has received a SEILX evidence packet. This is a synthetic
reference format, not a production attestation format.

## 1. Collect the external references

Get these from sources other than the packet:

- the TSA's CA file and its SHA-256
- the signing key, or its SHA-256 fingerprint over the SPKI-DER bytes
- the SHA-256 of `manifest.json`, if the sender has given it separately

A value copied from the packet is not an independent reference.

Compute a key fingerprint:

```sh
openssl pkey -pubin -in external-key.pem -outform DER | sha256sum
```

## 2. Run the verifier

```sh
node bin/seilx.mjs verify /path/to/packet \
  --tsa-ca /external/ca.pem --tsa-ca-sha256 <64-hex> \
  --external-key /external/key.pem \
  --manifest-sha256 <64-hex> --json
```

## 3. Read the result

A PASS with all three references shows that:

- the listed files match their hashes, and the manifest matches the digest you
  supplied
- the association references the two artifacts, and was signed with the key you
  supplied
- each timestamped file existed no later than the time in its token, according to
  the CA you supplied
- the association token is later than the artifact tokens

It does not show:

- that the content is true
- who controls the signing key
- the order in which the files were created
- that auxiliary files marked NOTE are authentic
- legal admissibility

A WARN is not a failure, but the claim it names is not established.

## 4. Check timestamps without this tool

```sh
openssl ts -verify -data evidence.json -in timestamps/evidence.tsr \
  -CAfile /external/ca.pem -untrusted timestamps/tsa.crt
```

Repeat with `neomundi_artifact.json` and `neomundi.tsr`, and with
`association.json` and `association.tsr`. Use the certificate in the packet only
as `-untrusted`.

`sha256sum -c hashes.sha256` checks the listed files. It does not notice missing
entries or extra files.

## 5. If something differs

Keep the packet unchanged. Report the command, the full output, the `--json`
report and the SHA-256 of the archive you received.

## Before publishing a release

1. Run the built-in matrix and the regression suite on the commit to be released.
   The suite must report no uncommitted changes.
2. Run both on Linux and Windows. List every case reported as NOT RUN.
3. Review the full diff and the documentation.
4. Leave earlier tags and releases unchanged.
