# `@syzygy-pqc/tee-attest-pq`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Ftee-attest-pq?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/tee-attest-pq)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=tee-attest-pq&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-brightgreen.svg)](https://nodejs.org)
[![FIPS 204 ML-DSA-87](https://img.shields.io/badge/NIST-FIPS%20204%20ML--DSA--87-cyan.svg)](https://csrc.nist.gov/pubs/fips/204/final)

Apache-2.0 **Confidential GPU & CPU TEE Attestation + Post-Quantum Verifiable AI Inference Receipt SDK & CLI** engineered for sovereign European **EuroHPC AI Gigafactories** and **Regulation (EU) 2024/1689 (EU AI Act Articles 12, 14 & 50)** compliance.

## Why Post-Quantum Verifiable Inference Receipts?

As confidential AI workloads scale across liquid-cooled multi-megawatt sovereign clusters, enterprises and regulators need cryptographic proof that a specific AI response was computed:
1. Inside an untampered **Confidential GPU / CPU Trusted Execution Environment (TEE)** matching an approved Reference Integrity Manifest (RIM / SPDM / SEV-SNP / TDX measurement),
2. Using exact, unmodified **model weights** (`SHA-512` checkpoint commitment),
3. Bound to a **C2PA v2.1** synthetic-content provenance assertion, **EU AI Act Art. 12/14/50** traceability metadata, and a **Proof-of-Sampling** challenge nonce,
4. Signed with a real NIST **FIPS 204 `ML-DSA-87`** (4,627 B) post-quantum digital signature verifiable 100% offline.

## Supported Confidential Hardware Profiles

| Profile ID | Silicon Platform | Attestation Standard | Memory & Fabric Encryption |
| :--- | :--- | :--- | :--- |
| `NVIDIA_BLACKWELL_CC` | NVIDIA Blackwell B200 / GB200 NVL72 | DMTF SPDM 1.2 + RIM Golden Measurement | HBM3e AES-XTS-256 + NVLink 5 Line-Rate AES-GCM-256 |
| `NVIDIA_VERA_RUBIN_NVL72_CC` | NVIDIA Vera CPU + 72x Rubin GPUs NVL72 | DMTF SPDM 1.3 + Rack-Scale Dual-RIM + NVLink Switch Attestation | HBM4 Line-Rate AES-256-GCM + NVLink 6 Encrypted Coherent Fabric |
| `AMD_SEV_SNP_INTEL_TDX` | AMD EPYC 9005 SEV-SNP / Intel Xeon 6 TDX 1.5 | AMD SEV-SNP ABI 1.55 / Intel DCAP TD Quote v4 + RFC 9334 RATS | Multi-Key Total Memory Encryption (AES-256-XTS / MKTME) |

## Installation

```bash
npm install @syzygy-pqc/tee-attest-pq
```

## CLI Quickstart

```bash
# 1. Run full cryptographic selftest across all 3 TEE profiles + 1-byte tamper checks
node bin/tee-attest-pq.mjs selftest

# 2. Issue a real FIPS 204 ML-DSA-87 Verifiable Inference Receipt
node bin/tee-attest-pq.mjs issue \
  --profile NVIDIA_VERA_RUBIN_NVL72_CC \
  --model eurohpc-sovereign-llm-70b-fp8 \
  --prompt "Summarize EU AI Act Article 50 provenance obligations for synthetic outputs." \
  --output "Article 50 requires providers to mark AI-generated outputs in a machine-readable format with verifiable origin." \
  --risk-tier GPAI_SYSTEMIC \
  --out receipt.json

# 3. Verify offline (exit 0 = ATTESTATION_VERIFIED)
node bin/tee-attest-pq.mjs verify receipt.json

# 4. Simulate 1-byte GPU quote tamper (exit 1 = TEE_MEASUREMENT_MISMATCH)
node bin/tee-attest-pq.mjs verify receipt.json --tamper-quote

# 5. Simulate 1-byte model weights tamper (exit 1 = MODEL_WEIGHTS_TAMPERED)
node bin/tee-attest-pq.mjs verify receipt.json --tamper-weights
```

## Docker Quickstart

```bash
docker build -t syzygy-tee-attest-pq:1.0.0 .
docker run --rm syzygy-tee-attest-pq:1.0.0 selftest
```

## JavaScript (ESM) SDK Usage

```js
import {
  createTeeAttestationAuthority,
  issueVerifiableInferenceReceipt,
  verifyInferenceReceipt,
} from '@syzygy-pqc/tee-attest-pq';

const authority = createTeeAttestationAuthority({
  name: 'EuroHPC Sovereign Inference Attester',
  jurisdiction: 'EU-SOVEREIGN-EUROHPC',
});

const receipt = issueVerifiableInferenceReceipt(
  {
    profile: 'NVIDIA_VERA_RUBIN_NVL72_CC',
    modelId: 'eurohpc-sovereign-llm-70b-fp8',
    modelWeightsSha512: 'a'.repeat(128),
    promptText: 'Evaluate clinical trial eligibility criteria under GDPR Art. 9.',
    outputText: 'Structured cohort screening completed inside confidential Vera Rubin enclave.',
    euAiActRiskTier: 'HIGH_RISK',
  },
  authority,
);

const result = verifyInferenceReceipt(receipt, authority.publicKeyHex);
console.log(result.valid, result.status, result.reason);
// true 'ATTESTATION_VERIFIED' 'VALID'
```

## Exact Tamper Reason Codes

`verifyInferenceReceipt(receipt, publicKeyHex)` executes constant-time `SHA-512||SHA3-512` commitment checks and real FIPS 204 `ML-DSA-87` signature verification, returning deterministic forensic rejection reasons:

- `TEE_MEASUREMENT_MISMATCH` — Hardware quote / RIM / MRTD measurement altered or deviates from golden reference.
- `MODEL_WEIGHTS_TAMPERED` — Checkpoint SHA-512 weight digest altered after enclave sealing.
- `OUTPUT_COMMITMENT_MISMATCH` — Inference output text or dual-family output commitment altered.
- `ML_DSA_87_SIGNATURE_INVALID` — FIPS 204 `ML-DSA-87` signature invalid or public key mismatch.

## License

Apache-2.0 — Copyright 2026 Syzygy Holdings B.V.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/tee-attest-pq` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €299/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=tee-attest-pq&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Enterprise Suite (`SYZ-AIGF Confidential AI`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=tee-attest-pq&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
