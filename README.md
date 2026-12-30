# `@syzygy-pqc/tee-attest-pq`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Ftee-attest-pq?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/tee-attest-pq)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=tee-attest-pq&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-agent-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Apache-2.0 **Real Binary Hardware TEE Quote Verifier + Fail-Closed NIST FIPS 204 `ML-DSA-87` (4,627 B) Verifiable AI Inference Receipt SDK & CLI (`v1.1.0`)** — uses Node.js 22+ `node:crypto` built-ins plus **1 audited runtime dependency (`@noble/post-quantum`)**.

## Hardened `v1.1.0` Cryptographic & Binary Verification Capabilities

1. **Real Zero-External-Dependency Binary Hardware Quote Parsers (`src/binaryQuotes.mjs`):**
   - **AMD SEV-SNP (`1,184`-byte Binary Attestation Report, ABI 1.55):** Parses exact binary offsets (`version`, `guest_svn`, `policy` incl. `debugAllowed` rejection, `vmpl`, `current_tcb`, `platform_info`, `report_data` 64 B, `measurement` 48 B, `chip_id` 64 B) and verifies real **ECDSA-P384-SHA384** signatures + `VCEK → ASK → ARK` X.509 certificate chains!
   - **Intel TDX 1.5 DCAP Quote v4 (`48 B` Header + `584 B` TD Body):** Parses `teeType === 0x81`, `tdAttributes` (`debugEnabled` rejection), `mrtd`, `rtmr0..3`, `reportData` and verifies real **ECDSA-P256-SHA256** signatures!
   - **AWS Nitro Enclave CBOR `COSE_Sign1` (RFC 8949 + RFC 9052):** Bounded pure-JS CBOR decoder + `COSE_Sign1` `Sig_structure` **ES384/ES256** verification over `module_id`, `digest`, `timestamp`, `PCR0..15`, leaf `certificate`, and `cabundle` → pinned Root CA chain!
   - **NVIDIA Blackwell / Vera Rubin CC Profiles:** Explicitly documented as external SPDM/RIM digest envelopes (accepting pre-verified RIM measurement digests).
2. **Fail-Closed Verification (Zero Self-Signed Forgery Bypass):**
   - `verifyInferenceReceipt(receipt, publicKeyHex, { expectedMeasurementHex })` **FAILS CLOSED** (`UNPINNED_AUTHORITY_KEY` / `UNPINNED_GOLDEN_MEASUREMENT`) unless the verifier explicitly pins BOTH a trusted authority public key AND expected golden measurement (or explicitly passes `--allow-self-signed-demo` for offline testing).
3. **Complete Canonical Signing, Honest Provenance & SARIF/CBOM:**
   - Signs EVERY mutable receipt field (`packageName`, `packageVersion`, `hardwareAttestation.*`, `provenanceMetadata.*`, `authorityId`) and enforces `issuedAtIso` freshness and `payloadDualDigest` verification.
   - Honestly scopes `outputDigestSpotCheck` (deterministic SHA3-512 token-index digest over `outputText` — does NOT claim offline GPU logit verification) and `provenanceMetadata` (JSON assertion envelope for external JUMBF/COSE C2PA packagers — not a binary JUMBF box).
   - Ships native **SARIF 2.1.0**, **CycloneDX 1.6 CBOM**, and **GitHub Actions (`action.yml`)**.

## Installation & CLI Quickstart (`yarn` / `node`)

```bash
# Install (1 audited runtime dependency: @noble/post-quantum)
yarn add @syzygy-pqc/tee-attest-pq

# 1. Run binary hardware quote (SEV-SNP / TDX v4 / Nitro) + fail-closed ML-DSA-87 selftest
yarn tee-attest-pq selftest

# 2. Generate persistent FIPS 204 ML-DSA-87 authority keypair
yarn tee-attest-pq keygen --out ./authority.json

# 3. Inspect & verify a real binary hardware TEE quote
yarn tee-attest-pq inspect-quote ./sev_snp_report.bin --format sev-snp --vcek-pub ./vcek.pem

# 4. Issue a receipt signed by your persisted authority (supports --flag value or --flag=value)
yarn tee-attest-pq issue --profile=AMD_SEV_SNP --authority ./authority.json --out receipt.json

# 5. Fail-closed verification (requires pinned --pubkey AND --expected-measurement)
yarn tee-attest-pq verify receipt.json --pubkey ./authority.json --expected-measurement <96-or-128-hex> --sarif
```

## License

Apache-2.0 — Copyright 2026 Syzygy Holdings B.V. (`LICENSE` & `NOTICE`).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions (`action.yml`), SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/tee-attest-pq` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €399/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=tee-attest-pq&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-agent-starter-mo) |
| **Enterprise Suite (`SYZ-AIGF Confidential AI`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=tee-attest-pq&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-agent-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
