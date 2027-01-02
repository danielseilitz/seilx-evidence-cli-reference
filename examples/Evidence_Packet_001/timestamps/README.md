# Timestamps

Place RFC 3161 responses here after obtaining them from a real TSA:

- `evidence.tsr`      — timestamp of `../evidence.json`
- `neomundi.tsr`      — timestamp of `../neomundi_artifact.json`
- `association.tsr`   — timestamp of `../association.json`
- `tsa_ca.pem`        — copy of the TSA CA, for reference only

`seilx verify` never uses `tsa_ca.pem` from this folder as a trust anchor.
Supply a CA file from outside the packet with `--tsa-ca` and `--tsa-ca-sha256`.

Generate a request with:

```sh
openssl ts -query -data ../evidence.json -sha256 -cert -out evidence.tsq
curl -sS -H 'Content-Type: application/timestamp-query' \
  --data-binary @evidence.tsq https://freetsa.org/tsr > evidence.tsr
```

Token order: `association.tsr` must be later than every artifact token. The same
second gives WARN, an earlier time gives FAIL. Token order does not prove the
order in which the files were created.
