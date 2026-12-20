# ML-DSA test repositories

`ml-dsa-65`, `ml-dsa-hybrid` and `ml-dsa-hybrid-bad-sig` were written by go-tuf v2.6.0 (Go 1.26 `crypto/mldsa`), so
the tests check interoperability, not only tough against itself. Keys come from fixed seeds; metadata expires in 2100.
Regenerate with `cd ../ml-dsa-generator && go run . ..` (Go 1.26 or later); ML-DSA signing is randomized, so only the
signatures change.

- `ml-dsa-65`: every role has one ML-DSA-65 key (`"keytype": "ml-dsa"`, `"scheme": "ml-dsa-65/1"`), threshold 1.
- `ml-dsa-hybrid`: every role has an Ed25519 and an ML-DSA-65 key, threshold 2.
- `ml-dsa-hybrid-bad-sig`: as `ml-dsa-hybrid`, with one byte of the ML-DSA signature of `timestamp.json` altered.

Signatures follow TAP 21: the signed message is `"tuf" || 0x01 || SHA-512(canonical JSON of "signed")`.
