# Security Policy

## Supported Versions

`@syzygy-pqc/tee-attest-pq` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Current hardened release (`SYZ-TEE-ATTEST-PQ-V2`, real binary AMD SEV-SNP 1,184 B / Intel TDX Quote v4 / AWS Nitro CBOR COSE_Sign1 parsers, fail-closed pinned verifier keys & golden measurements, complete canonical field signing, FIPS 204 `ML-DSA-87` 4,627 B via `@noble/post-quantum`) |
| `< 1.1` | No | Upgrade to `1.1.0` or later (`1.0.0` allowed unpinned self-signed verification by default) |

## Cryptographic & Supply-Chain Guarantees

1. **Single Audited Runtime Dependency**: Strictly limited to `@noble/post-quantum` (pure-JS FIPS 204 `ML-DSA-87`) plus Node.js 22+ `node:crypto` built-ins.
2. **Fail-Closed Verification**: `verifyInferenceReceipt()` rejects receipts lacking caller-pinned `publicKeyHex` (`UNPINNED_AUTHORITY_KEY`) or caller-pinned `expectedMeasurementHex` (`UNPINNED_GOLDEN_MEASUREMENT`) unless `allowSelfSignedDemo: true` is explicitly opted in.
3. **Real Binary Hardware Quote Verification**: Supports exact binary layout parsing and ECDSA signature/chain checks for AMD SEV-SNP (1,184 B, ECDSA-P384), Intel TDX DCAP Quote v4 (ECDSA-P256), and AWS Nitro CBOR COSE_Sign1 (ES384/ES256, bounded CBOR depth/items against CBOR bombs).
4. **Honest Scope Boundaries**: `outputDigestSpotCheck` hashes sampled token indices of `outputText` and does NOT verify GPU logits offline; `provenanceMetadata` is a JSON provenance envelope, not a binary JUMBF C2PA container.

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories at `https://github.com/arrowv14342492abdoul-ship-it/syzygy-tee-attest-pq/security/advisories/new` or `security@syzygy-pqc.eu`.
