# Verify this synthetic packet

1. Check the listed raw-byte hashes and required inventory using the CLI.
2. Use an externally established signing key or SPKI-DER fingerprint for key binding.
3. For temporal verification, supply an external TSA CA file and its previously
   established exact-byte SHA-256. Never trust a CA extracted from the packet.
4. For manifest anchoring, supply a previously established manifest SHA-256.
5. Without temporal evidence, explicitly request the integrity-only profile.

Command from the repository root (replace placeholders):

    node bin/seilx.mjs verify /path/to/packet --tsa-ca /external/ca.pem --tsa-ca-sha256 <64-hex> --external-key /external/public.pem --manifest-sha256 <64-hex> --json

PASS covers applicable checks only. WARN marks an unresolved claim or mismatch
in auxiliary material. NOTE identifies auxiliary material that is not authenticated;
it does not attest those bytes. FAIL rejects the packet. Token time ordering is
not proof of creation order. Do not copy trust inputs from this packet.
