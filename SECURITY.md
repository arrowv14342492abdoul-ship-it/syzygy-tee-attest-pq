# Security Policy

## Supported Versions

`@syzygy-pqc/tee-attest-pq` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release (`SYZ-TEE-ATTEST-PQ-V1`, FIPS 204 `ML-DSA-87` 4,627 B signatures, `SHA-512\|\|SHA3-512` commitments, EU AI Act Art. 12/14/50 & C2PA v2.1 provenance) |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Supply-Chain Surface**: Runtime dependencies are strictly limited to `@noble/post-quantum` (audited pure JavaScript NIST FIPS 204 `ML-DSA-87` implementation) and Node.js 22 built-ins (`node:crypto`).
2. **Real NIST FIPS 204 ML-DSA-87 Signatures**: Every Verifiable Inference Receipt is signed with a Category 5 post-quantum `ML-DSA-87` keypair (2,592 B public key, 4,627 B signature) over a domain-separated canonical JSON transcript.
3. **Dual-Family Length-Extension-Safe Commitments (`SHA-512||SHA3-512`)**: Hardware TEE measurements (SPDM/RIM/SEV-SNP/TDX quotes), model checkpoint weight hashes, privacy-preserving prompt commitments, output commitments, and C2PA v2.1 assertion digests are bound with dual independent hash families (`SHA-2` + `SHA-3`).
4. **Constant-Time Verification**: All commitment and golden-measurement checks use `crypto.timingSafeEqual` to avoid digest comparison timing side channels.
5. **Zero-Telemetry Offline Verification**: All receipt issuance, verification, and tamper-detection workflows execute 100% locally with zero outbound network requests.

## Reporting a Vulnerability

If you discover a signature bypass, canonicalization edge case, commitment verification defect, or tamper-detection regression:

1. **Do NOT open a public GitHub issue** for unpatched vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-tee-attest-pq/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/tee-attest-pq` version and Node.js runtime version
   - Minimal sanitized receipt fixture reproducing the issue (never share production attestation signing keys)
4. We aim to acknowledge reports within **48 hours** and publish a verified patch with regression tests within **7 days** for critical findings.
