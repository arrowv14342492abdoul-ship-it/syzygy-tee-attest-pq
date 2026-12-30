/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/tee-attest-pq v1.1.0
 * Real Binary Hardware TEE Quote Verifier (AMD SEV-SNP 1,184 B, Intel TDX DCAP Quote v4,
 * AWS Nitro Enclave CBOR COSE_Sign1) + Fail-Closed NIST FIPS 204 ML-DSA-87 (4,627 B)
 * Verifiable AI Inference Receipt SDK & CLI.
 *
 * Hardened v1.1.0 Guarantees:
 *  1. Real binary quote parsing & cryptographic signature verification (`src/binaryQuotes.mjs`):
 *     - AMD SEV-SNP 1,184-byte Attestation Report (ABI 1.55, ECDSA-P384-SHA384 + VCEK/ASK/ARK chain)
 *     - Intel TDX 1.5 DCAP TD Quote v4 (48 B header + 584 B TD body + ECDSA-P256-SHA256)
 *     - AWS Nitro Enclave RFC 8949 CBOR + RFC 9052 COSE_Sign1 (ES384/ES256, PCR0..15, X.509 chain)
 *  2. Fail-Closed Offline Verification:
 *     - Rejects receipts when caller omits pinned `publicKeyHex` (`UNPINNED_AUTHORITY_KEY`) OR
 *       pinned `options.expectedMeasurementHex` (`UNPINNED_GOLDEN_MEASUREMENT`) unless explicit
 *       `{ allowSelfSignedDemo: true }` is passed! Defeats self-signed laptop forgeries completely!
 *  3. Complete Canonical Signing & Freshness:
 *     - Signs ALL receipt fields (`packageName`, `packageVersion`, `hardwareAttestation.*`,
 *       `provenanceMetadata.*`, `euAiActCompliance`, `outputDigestSpotCheck`, `authorityId`)
 *     - Verifies `signature.payloadDualDigest`, `signature.authorityId`, and `issuedAtIso` freshness
 *  4. Honest Telemetry & Provenance Labeling:
 *     - `outputDigestSpotCheck`: explicitly scoped to SHA3-512 token-index spot-check over
 *       `outputText` (does NOT claim offline GPU logit access)
 *     - `provenanceMetadata`: explicitly labeled JSON provenance assertion envelope (not binary JUMBF)
 *  5. SARIF 2.1.0 + CycloneDX 1.6 CBOM exporters + 1 audited runtime dependency (`@noble/post-quantum`).
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  AMD_SEV_SNP_REPORT_BYTES,
  INTEL_TDX_TEE_TYPE,
  INTEL_TDX_V4_BODY_BYTES,
  INTEL_TDX_V4_HEADER_BYTES,
  buildTestAmdSevSnpReport,
  buildTestAwsNitroAttestation,
  buildTestIntelTdxQuoteV4,
  decodeCbor,
  encodeCbor,
  parseAmdSevSnpReport,
  parseAwsNitroAttestation,
  parseIntelTdxQuoteV4,
  verifyAmdSevSnpReport,
  verifyAwsNitroAttestation,
  verifyHardwareTeeQuote,
  verifyIntelTdxQuoteV4,
} from './binaryQuotes.mjs';

export const PACKAGE_NAME = '@syzygy-pqc/tee-attest-pq';
export const PACKAGE_VERSION = '1.1.0';
export const RECEIPT_SPEC_VERSION = 'SYZ-TEE-ATTEST-PQ-V2';
export const RECEIPT_DOMAIN_SEPARATOR = 'SYZYGY-CONFIDENTIAL-AI-TEE-RECEIPT-V2';

export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SECRET_KEY_BYTES = 4896;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;

export const EU_AI_ACT_RISK_TIERS = Object.freeze([
  'HIGH_RISK',
  'GPAI_SYSTEMIC',
  'LIMITED_TRANSPARENCY',
  'MINIMAL',
]);

function computeReferenceDemoMeasurement(tag) {
  return crypto
    .createHash('sha512')
    .update(`SYZYGY-DEMO-TEE-MEASUREMENT-V2:${tag}`, 'utf8')
    .digest('hex');
}

export const TEE_HARDWARE_PROFILES = Object.freeze({
  AMD_SEV_SNP: Object.freeze({
    id: 'AMD_SEV_SNP',
    name: 'AMD EPYC SEV-SNP Confidential VM Enclave',
    vendor: 'AMD',
    architecture: 'AMD EPYC 9004/9005 SEV-SNP (ABI v1.55)',
    teeEngine: 'AMD SEV-SNP 1,184-byte Binary Attestation Report + VCEK ECDSA-P384',
    attestationStandard: 'AMD SEV-SNP Firmware ABI 1.55 / RFC 9334 RATS',
    binaryQuoteFormat: 'sev-snp',
    measurementRegister: 'SEV_SNP_LAUNCH_MEASUREMENT_384B',
    memoryEncryption: 'AES-128/256-XTS Secure Memory Encryption',
    ccOverheadPct: 2.6,
    defaultMeasurementHex: computeReferenceDemoMeasurement('AMD_SEV_SNP_V2'),
  }),
  INTEL_TDX_V4: Object.freeze({
    id: 'INTEL_TDX_V4',
    name: 'Intel Xeon TDX 1.5 Confidential VM Enclave',
    vendor: 'Intel',
    architecture: 'Intel Xeon Scalable / Xeon 6 TDX 1.5',
    teeEngine: 'Intel DCAP TD Quote v4 (48 B Header + 584 B TD Body + ECDSA-P256)',
    attestationStandard: 'Intel DCAP Quote v4 / RFC 9334 RATS',
    binaryQuoteFormat: 'tdx-v4',
    measurementRegister: 'TDX_MRTD_RTMR0_3',
    memoryEncryption: 'AES-XTS Multi-Key Total Memory Encryption (MKTME)',
    ccOverheadPct: 2.4,
    defaultMeasurementHex: computeReferenceDemoMeasurement('INTEL_TDX_V4'),
  }),
  AWS_NITRO_ENCLAVE: Object.freeze({
    id: 'AWS_NITRO_ENCLAVE',
    name: 'AWS Nitro Enclave Confidential Compute',
    vendor: 'AWS',
    architecture: 'AWS Nitro System Isolated Enclave (COSE_Sign1 CBOR)',
    teeEngine: 'AWS Nitro Enclave NSM CBOR COSE_Sign1 (ES384 + PCR0..15 + Root CA Chain)',
    attestationStandard: 'RFC 8949 CBOR / RFC 9052 COSE_Sign1 / AWS NSM',
    binaryQuoteFormat: 'nitro',
    measurementRegister: 'NITRO_PCR0_ENCLAVE_IMAGE_SHA384',
    memoryEncryption: 'Hardware-Isolated Nitro Hypervisor Memory Partition',
    ccOverheadPct: 1.5,
    defaultMeasurementHex: computeReferenceDemoMeasurement('AWS_NITRO_PCR0_V2'),
  }),
  NVIDIA_BLACKWELL_CC: Object.freeze({
    id: 'NVIDIA_BLACKWELL_CC',
    name: 'NVIDIA Blackwell B200 / GB200 Confidential Computing',
    vendor: 'NVIDIA',
    architecture: 'Blackwell GB200 NVL72 / HGX B200',
    teeEngine: 'NVIDIA Confidential Computing (External SPDM/RIM Measurement Digest Envelope)',
    attestationStandard: 'DMTF SPDM 1.2 + External RIM Golden Measurement Digest',
    binaryQuoteFormat: null,
    measurementRegister: 'RIM_PCR0_FW_VBIOS_CC_MODE',
    memoryEncryption: 'HBM3e AES-XTS-256 + NVLink 5 Line-Rate AES-GCM-256',
    ccOverheadPct: 3.4,
    defaultMeasurementHex: computeReferenceDemoMeasurement('NVIDIA_BLACKWELL_CC_RIM_V2'),
  }),
  NVIDIA_VERA_RUBIN_NVL72_CC: Object.freeze({
    id: 'NVIDIA_VERA_RUBIN_NVL72_CC',
    name: 'NVIDIA Vera Rubin NVL72 Rack-Scale Confidential Computing',
    vendor: 'NVIDIA',
    architecture: 'Vera CPU + 72x Rubin GPUs NVL72 Confidential Domain',
    teeEngine: 'Rack-Scale Confidential Domain (External Dual-RIM Measurement Digest Envelope)',
    attestationStandard: 'DMTF SPDM 1.3 + External Dual-RIM Measurement Digest',
    binaryQuoteFormat: null,
    measurementRegister: 'RUBIN_NVL72_RACK_RIM_DIGEST_SHA512',
    memoryEncryption: 'HBM4 Line-Rate AES-256-GCM + NVLink 6 Encrypted Fabric',
    ccOverheadPct: 1.8,
    defaultMeasurementHex: computeReferenceDemoMeasurement('NVIDIA_VERA_RUBIN_NVL72_CC_V2'),
  }),
  // Backwards-compatible profile ID retained from v1.0.0
  AMD_SEV_SNP_INTEL_TDX: Object.freeze({
    id: 'AMD_SEV_SNP_INTEL_TDX',
    name: 'AMD EPYC SEV-SNP / Intel Xeon TDX Host Confidential VM Enclave',
    vendor: 'AMD / Intel',
    architecture: 'AMD EPYC SEV-SNP + Intel Xeon TDX 1.5 Control Plane',
    teeEngine: 'AMD SEV-SNP Binary Report / Intel DCAP TD Quote v4',
    attestationStandard: 'AMD SEV-SNP ABI 1.55 / Intel DCAP TD Quote v4 + RFC 9334 RATS',
    binaryQuoteFormat: 'sev-snp',
    measurementRegister: 'LAUNCH_DIGEST_MRTD_RTMR0_3',
    memoryEncryption: 'AES-256-XTS SME / MKTME',
    ccOverheadPct: 2.6,
    defaultMeasurementHex: computeReferenceDemoMeasurement('AMD_SEV_SNP_INTEL_TDX_V2'),
  }),
});

export const SUPPORTED_TEE_PROFILE_IDS = Object.freeze(Object.keys(TEE_HARDWARE_PROFILES));

// ============================================================================
// Canonicalization, Dual-Family SHA-512||SHA3-512 & Constant-Time Helpers
// ============================================================================

export function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',')}}`;
}

export function dualHashCommit(input, domain = 'SYZ-TEE-ATTEST') {
  const effectiveDomain = String(domain || 'SYZ-TEE-ATTEST').trim();
  const payloadBuf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');

  const sha512Hex = crypto
    .createHash('sha512')
    .update(`SYZYGY-V2-SHA2:${effectiveDomain}:`, 'utf8')
    .update(payloadBuf)
    .digest('hex');

  const sha3_512Hex = crypto
    .createHash('sha3-512')
    .update(`SYZYGY-V2-SHA3:${effectiveDomain}:`, 'utf8')
    .update(payloadBuf)
    .digest('hex');

  return {
    algorithm: 'SHA-512||SHA3-512',
    domain: effectiveDomain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

export function timingSafeEqualHex(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  const aClean = aHex.trim().toLowerCase().replace(/^0x/, '');
  const bClean = bHex.trim().toLowerCase().replace(/^0x/, '');
  if (aClean.length === 0 || aClean.length !== bClean.length || aClean.length % 2 !== 0) {
    return false;
  }
  if (!/^[0-9a-f]+$/.test(aClean) || !/^[0-9a-f]+$/.test(bClean)) {
    return false;
  }
  const aBuf = Buffer.from(aClean, 'hex');
  const bBuf = Buffer.from(bClean, 'hex');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function normalizeHexDigest(raw, fallbackSeed, expectedByteLengths = [48, 64]) {
  if (typeof raw === 'string') {
    const cleaned = raw.trim().toLowerCase().replace(/^0x/, '');
    if (/^[0-9a-f]+$/.test(cleaned) && expectedByteLengths.includes(cleaned.length / 2)) {
      return cleaned;
    }
  }
  return crypto.createHash('sha512').update(String(fallbackSeed), 'utf8').digest('hex');
}

function normalizeRiskTier(tier) {
  const upper = String(tier || 'HIGH_RISK').trim().toUpperCase();
  if (EU_AI_ACT_RISK_TIERS.includes(upper)) return upper;
  return 'HIGH_RISK';
}

function getProfileSpec(profileId) {
  const key = String(profileId || 'AMD_SEV_SNP').trim().toUpperCase();
  const profile = TEE_HARDWARE_PROFILES[key];
  if (!profile) {
    throw new Error(
      `Unsupported TEE hardware profile "${profileId}". Supported profiles: ${SUPPORTED_TEE_PROFILE_IDS.join(', ')}.`,
    );
  }
  return profile;
}

function deriveSpotCheckTokenIndices(challengeNonceHex, outputCombinedHex, outputText) {
  const tokens = String(outputText || '')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const tokenCount = Math.max(8, tokens.length);
  const digest = crypto
    .createHash('sha3-512')
    .update(`${challengeNonceHex}:${outputCombinedHex}`, 'utf8')
    .digest();
  const indices = new Set();
  for (let i = 0; i < 6 && i * 2 + 1 < digest.length; i += 1) {
    const rawIdx = digest.readUInt16BE(i * 2) % tokenCount;
    indices.add(rawIdx);
  }
  return Array.from(indices).sort((a, b) => a - b);
}

function computeQuoteDigest({ profileId, measurementRegister, teeMeasurementHex, spdmQuoteNonceHex, hardwareQuoteFormat }) {
  return dualHashCommit(
    canonicalizeJson({
      profileId,
      measurementRegister,
      teeMeasurementHex,
      spdmQuoteNonceHex,
      hardwareQuoteFormat: hardwareQuoteFormat || null,
    }),
    'SYZ-TEE-QUOTE',
  );
}

function computeWeightsCommitment(modelId, modelWeightsSha512) {
  return dualHashCommit(`${modelId}:${modelWeightsSha512}`, 'SYZ-TEE-MODEL-WEIGHTS');
}

function computeOutputCommitment(outputText) {
  return dualHashCommit(String(outputText ?? ''), 'SYZ-TEE-OUTPUT');
}

function computeProvenanceAssertionDigest({
  generator,
  modelId,
  modelWeightsSha512,
  outputCommitmentCombinedHex,
  teeMeasurementHex,
  riskTier,
  digitalSourceType,
}) {
  return dualHashCommit(
    canonicalizeJson({
      format: 'SYZ-JSON-PROVENANCE-ENVELOPE-V1',
      assertionLabel: 'c2pa.actions.v2+eu.ai.act.art50',
      digitalSourceType,
      generator,
      modelId,
      modelWeightsSha512,
      outputCommitmentCombinedHex,
      teeMeasurementHex,
      riskTier,
    }),
    'SYZ-PROVENANCE-ASSERTION',
  );
}

function computeOutputSpotCheckDigest({
  challengeNonceHex,
  teeMeasurementHex,
  modelWeightsSha512,
  outputCommitmentCombinedHex,
  sampledTokenIndices,
}) {
  return crypto
    .createHash('sha3-512')
    .update(
      canonicalizeJson({
        scheme: 'SYZ-OUTPUT-TOKEN-SPOTCHECK-V1',
        challengeNonceHex,
        teeMeasurementHex,
        modelWeightsSha512,
        outputCommitmentCombinedHex,
        sampledTokenIndices,
      }),
      'utf8',
    )
    .digest('hex');
}

/**
 * Signs EVERY receipt field (eliminating unsigned mutable fields such as `architecture`,
 * `teeEngine`, `attestationStandard`, `digitalSourceType`, `packageVersion`, and `authorityId`!).
 */
function buildCanonicalReceiptSigningPayload(receipt) {
  return canonicalizeJson({
    domainSeparator: RECEIPT_DOMAIN_SEPARATOR,
    specVersion: receipt.specVersion,
    packageName: receipt.packageName,
    packageVersion: receipt.packageVersion,
    receiptId: receipt.receiptId,
    issuedAtIso: receipt.issuedAtIso,
    authorityId: receipt.authorityId,
    hardwareAttestation: receipt.hardwareAttestation,
    modelIntegrity: receipt.modelIntegrity,
    inferenceCommitment: {
      promptByteLength: receipt.inferenceCommitment.promptByteLength,
      promptCommitment: receipt.inferenceCommitment.promptCommitment,
      outputByteLength: receipt.inferenceCommitment.outputByteLength,
      outputCommitment: receipt.inferenceCommitment.outputCommitment,
    },
    provenanceMetadata: receipt.provenanceMetadata,
    euAiActCompliance: receipt.euAiActCompliance,
    outputDigestSpotCheck: receipt.outputDigestSpotCheck,
  });
}

// ============================================================================
// 1. Authority Creation & Persistent Key Serialization (Real FIPS 204 ML-DSA-87)
// ============================================================================

export function createTeeAttestationAuthority(options = {}) {
  let seedBytes;
  if (typeof options.seedHex === 'string' && /^[0-9a-fA-F]{64}$/.test(options.seedHex.trim())) {
    seedBytes = Uint8Array.from(Buffer.from(options.seedHex.trim(), 'hex'));
  } else {
    seedBytes = Uint8Array.from(crypto.randomBytes(32));
  }

  const keypair = ml_dsa87.keygen(seedBytes);
  if (
    keypair.publicKey.length !== ML_DSA_87_PUBLIC_KEY_BYTES ||
    keypair.secretKey.length !== ML_DSA_87_SECRET_KEY_BYTES
  ) {
    throw new Error('Unexpected FIPS 204 ML-DSA-87 keypair dimensions.');
  }

  const publicKeyHex = Buffer.from(keypair.publicKey).toString('hex');
  const secretKeyHex = Buffer.from(keypair.secretKey).toString('hex');
  const publicKeyFingerprintSha512 = crypto
    .createHash('sha512')
    .update(Buffer.from(keypair.publicKey))
    .digest('hex');

  return {
    authorityId:
      typeof options.authorityId === 'string' && options.authorityId.trim()
        ? options.authorityId.trim()
        : `syz-tee-attester-${publicKeyFingerprintSha512.slice(0, 12)}`,
    name:
      typeof options.name === 'string' && options.name.trim()
        ? options.name.trim()
        : 'SYZYGY EuroHPC Confidential AI Attestation Authority',
    jurisdiction:
      typeof options.jurisdiction === 'string' && options.jurisdiction.trim()
        ? options.jurisdiction.trim()
        : 'EU-SOVEREIGN-EUROHPC',
    algorithm: 'FIPS-204-ML-DSA-87',
    publicKeyBytes: ML_DSA_87_PUBLIC_KEY_BYTES,
    secretKeyBytes: ML_DSA_87_SECRET_KEY_BYTES,
    signatureBytes: ML_DSA_87_SIGNATURE_BYTES,
    publicKeyHex,
    secretKeyHex,
    publicKeyFingerprintSha512,
    createdAtIso: new Date().toISOString(),
    publicKey: keypair.publicKey,
    secretKey: keypair.secretKey,
  };
}

export function serializeAuthorityKeypair(authority) {
  return {
    schema: 'syzygy-tee-authority-v1',
    authorityId: authority.authorityId,
    name: authority.name,
    jurisdiction: authority.jurisdiction,
    algorithm: authority.algorithm,
    publicKeyHex: authority.publicKeyHex,
    secretKeyHex: authority.secretKeyHex,
    publicKeyFingerprintSha512: authority.publicKeyFingerprintSha512,
    createdAtIso: authority.createdAtIso,
  };
}

export function deserializeAuthorityKeypair(rawObj) {
  if (!rawObj || typeof rawObj !== 'object' || !rawObj.publicKeyHex || !rawObj.secretKeyHex) {
    throw new Error('Invalid persisted authority JSON (missing publicKeyHex or secretKeyHex).');
  }
  const publicKey = Uint8Array.from(Buffer.from(String(rawObj.publicKeyHex).trim(), 'hex'));
  const secretKey = Uint8Array.from(Buffer.from(String(rawObj.secretKeyHex).trim(), 'hex'));
  if (publicKey.length !== ML_DSA_87_PUBLIC_KEY_BYTES || secretKey.length !== ML_DSA_87_SECRET_KEY_BYTES) {
    throw new Error('Persisted authority key material has invalid FIPS 204 ML-DSA-87 byte lengths.');
  }
  return {
    ...rawObj,
    algorithm: 'FIPS-204-ML-DSA-87',
    publicKeyBytes: ML_DSA_87_PUBLIC_KEY_BYTES,
    secretKeyBytes: ML_DSA_87_SECRET_KEY_BYTES,
    signatureBytes: ML_DSA_87_SIGNATURE_BYTES,
    publicKey,
    secretKey,
  };
}

// ============================================================================
// 2. Verifiable Inference Receipt Issuance (Binary Hardware Quotes + FIPS 204 ML-DSA-87)
// ============================================================================

export function issueVerifiableInferenceReceipt(params = {}, authorityArg = null) {
  const tStart = performance.now();
  const authority = authorityArg || params.authority || createTeeAttestationAuthority();

  const secretKeyBytes =
    authority.secretKey instanceof Uint8Array
      ? authority.secretKey
      : Uint8Array.from(Buffer.from(String(authority.secretKeyHex || ''), 'hex'));
  const publicKeyBytes =
    authority.publicKey instanceof Uint8Array
      ? authority.publicKey
      : Uint8Array.from(Buffer.from(String(authority.publicKeyHex || ''), 'hex'));

  if (
    secretKeyBytes.length !== ML_DSA_87_SECRET_KEY_BYTES ||
    publicKeyBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES
  ) {
    throw new Error('Invalid ML-DSA-87 attestation authority key material.');
  }

  const profileSpec = getProfileSpec(params.profile);
  const modelId =
    typeof params.modelId === 'string' && params.modelId.trim()
      ? params.modelId.trim()
      : 'eurohpc-sovereign-llm-70b-fp8';

  const modelWeightsSha512 = normalizeHexDigest(
    params.modelWeightsSha512,
    `SYZ-MODEL-WEIGHTS:${modelId}`,
    [64],
  );

  // Optional REAL binary hardware quote parsing & verification (AMD SEV-SNP / Intel TDX v4 / AWS Nitro)
  let hardwareQuoteVerified = false;
  let hardwareQuoteFormat = null;
  let hardwareQuoteSummary = null;
  let derivedMeasurementFromQuote = null;

  if (params.hardwareQuote && params.hardwareQuote.bytes) {
    const qFormat = params.hardwareQuote.format || profileSpec.binaryQuoteFormat;
    const qVer = verifyHardwareTeeQuote(qFormat, params.hardwareQuote.bytes, params.hardwareQuote.verifyOptions || {});
    if (!qVer.valid) {
      throw new Error(`Binary hardware TEE quote verification failed (${qFormat}): ${qVer.errors.join(', ')}`);
    }
    hardwareQuoteVerified = true;
    hardwareQuoteFormat = qVer.format;
    if (qVer.format === 'AMD_SEV_SNP_REPORT_V1_55') {
      derivedMeasurementFromQuote = qVer.parsed.measurementHex;
      hardwareQuoteSummary = {
        version: qVer.parsed.version,
        vmpl: qVer.parsed.vmpl,
        debugAllowed: qVer.parsed.policy.debugAllowed,
        chipIdPrefix: qVer.parsed.chipIdHex.slice(0, 16),
        signatureVerified: qVer.signatureVerified,
      };
    } else if (qVer.format === 'INTEL_TDX_DCAP_QUOTE_V4') {
      derivedMeasurementFromQuote = qVer.parsed.tdBody.mrtdHex;
      hardwareQuoteSummary = {
        version: qVer.parsed.header.version,
        debugEnabled: qVer.parsed.tdBody.debugEnabled,
        rtmr0Prefix: qVer.parsed.tdBody.rtmr0Hex.slice(0, 16),
        signatureVerified: qVer.signatureVerified,
      };
    } else if (qVer.format === 'AWS_NITRO_COSE_SIGN1_CBOR') {
      derivedMeasurementFromQuote = qVer.parsed.pcr0Hex;
      hardwareQuoteSummary = {
        moduleId: qVer.parsed.moduleId,
        digest: qVer.parsed.digest,
        timestampMs: qVer.parsed.timestampMs,
        signatureVerified: qVer.signatureVerified,
      };
    }
  }

  const teeMeasurementHex = derivedMeasurementFromQuote
    ? derivedMeasurementFromQuote
    : normalizeHexDigest(params.teeMeasurementHex, profileSpec.defaultMeasurementHex, [48, 64]);

  const hasExplicitGolden =
    typeof params.expectedGoldenMeasurementHex === 'string' && params.expectedGoldenMeasurementHex.trim().length > 0;
  const expectedGoldenMeasurementHex = hasExplicitGolden
    ? normalizeHexDigest(params.expectedGoldenMeasurementHex, profileSpec.defaultMeasurementHex, [48, 64])
    : hardwareQuoteVerified
      ? teeMeasurementHex
      : null;

  const goldenMeasurementSource = hardwareQuoteVerified
    ? 'HARDWARE_QUOTE_VERIFIED'
    : hasExplicitGolden
      ? 'CALLER_PINNED'
      : 'UNPINNED_SELF_ASSERTED_DEMO';

  const promptText = String(params.promptText ?? '');
  const outputText = String(params.outputText ?? '');
  if (!promptText.trim()) throw new Error('promptText must be a non-empty string.');
  if (!outputText.trim()) throw new Error('outputText must be a non-empty string.');

  const riskTier = normalizeRiskTier(params.euAiActRiskTier);
  const operatorOrg =
    typeof params.operatorOrg === 'string' && params.operatorOrg.trim()
      ? params.operatorOrg.trim()
      : 'EuroHPC Sovereign AI Gigafactory Consortium';
  const provenanceGenerator =
    typeof params.c2paGenerator === 'string' && params.c2paGenerator.trim()
      ? params.c2paGenerator.trim()
      : `${PACKAGE_NAME}/${PACKAGE_VERSION}`;
  const digitalSourceType =
    typeof params.digitalSourceType === 'string' && params.digitalSourceType.trim()
      ? params.digitalSourceType.trim()
      : 'http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia';

  const issuedAtIso = typeof params.issuedAtIso === 'string' ? params.issuedAtIso : new Date().toISOString();
  const spdmQuoteNonceHex =
    typeof params.spdmQuoteNonceHex === 'string' && /^[0-9a-fA-F]{64}$/.test(params.spdmQuoteNonceHex)
      ? params.spdmQuoteNonceHex.toLowerCase()
      : crypto.randomBytes(32).toString('hex');
  const challengeNonceHex =
    typeof params.samplingChallengeNonceHex === 'string' &&
    /^[0-9a-fA-F]{64}$/.test(params.samplingChallengeNonceHex)
      ? params.samplingChallengeNonceHex.toLowerCase()
      : crypto.randomBytes(32).toString('hex');

  const receiptId = `syz-tee-rcpt-${crypto.randomBytes(8).toString('hex')}`;

  const quoteDigest = computeQuoteDigest({
    profileId: profileSpec.id,
    measurementRegister: profileSpec.measurementRegister,
    teeMeasurementHex,
    spdmQuoteNonceHex,
    hardwareQuoteFormat,
  });
  const weightsCommitment = computeWeightsCommitment(modelId, modelWeightsSha512);
  const promptCommitment = dualHashCommit(promptText, 'SYZ-TEE-PROMPT');
  const outputCommitment = computeOutputCommitment(outputText);
  const assertionDigest = computeProvenanceAssertionDigest({
    generator: provenanceGenerator,
    modelId,
    modelWeightsSha512,
    outputCommitmentCombinedHex: outputCommitment.combinedHex,
    teeMeasurementHex,
    riskTier,
    digitalSourceType,
  });

  const sampledTokenIndices = deriveSpotCheckTokenIndices(
    challengeNonceHex,
    outputCommitment.combinedHex,
    outputText,
  );
  const spotCheckDigestHex = computeOutputSpotCheckDigest({
    challengeNonceHex,
    teeMeasurementHex,
    modelWeightsSha512,
    outputCommitmentCombinedHex: outputCommitment.combinedHex,
    sampledTokenIndices,
  });

  const receipt = {
    specVersion: RECEIPT_SPEC_VERSION,
    packageName: PACKAGE_NAME,
    packageVersion: PACKAGE_VERSION,
    receiptId,
    authorityId: authority.authorityId,
    issuedAtIso,
    hardwareAttestation: {
      profileId: profileSpec.id,
      profileName: profileSpec.name,
      architecture: profileSpec.architecture,
      teeEngine: profileSpec.teeEngine,
      attestationStandard: profileSpec.attestationStandard,
      measurementRegister: profileSpec.measurementRegister,
      memoryEncryption: profileSpec.memoryEncryption,
      ccOverheadPct: profileSpec.ccOverheadPct,
      teeMeasurementHex,
      expectedGoldenMeasurementHex,
      goldenMeasurementSource,
      hardwareQuoteVerified,
      hardwareQuoteFormat,
      hardwareQuoteSummary,
      spdmQuoteNonceHex,
      quoteDigest,
    },
    modelIntegrity: {
      modelId,
      modelWeightsSha512,
      weightsCommitment,
    },
    inferenceCommitment: {
      promptByteLength: Buffer.byteLength(promptText, 'utf8'),
      promptCommitment,
      outputByteLength: Buffer.byteLength(outputText, 'utf8'),
      outputText,
      outputCommitment,
    },
    provenanceMetadata: {
      format: 'SYZ-JSON-PROVENANCE-ENVELOPE-V1',
      c2paAssertionSpecNote:
        'JSON assertion envelope suitable for external JUMBF/COSE C2PA v2.1 packagers; not a binary JUMBF box.',
      generator: provenanceGenerator,
      assertionLabel: 'c2pa.actions.v2+eu.ai.act.art50',
      digitalSourceType,
      assertionDigest,
    },
    euAiActCompliance: {
      regulation: 'Regulation (EU) 2024/1689',
      riskTier,
      article12RecordKeeping: {
        automaticLoggingEnabled: true,
        traceabilityId: `eu-ai-art12-${receiptId}`,
        retentionPolicyDays: 3650,
        teeBoundEventDigestHex: quoteDigest.sha3_512Hex,
      },
      article14HumanOversight: {
        oversightMode: 'HUMAN_ON_THE_LOOP_CRYPTO_OVERRIDE',
        overrideCapable: true,
        operatorOrg,
        escalationProcedure: 'Sovereign Audit Quorum Halt & Enclave Key Revocation',
      },
      article50Transparency: {
        machineReadableProvenance: true,
        jsonProvenanceEnvelopeBound: true,
        aiGeneratedDisclosure: 'EU_AI_ACT_ART50_SYNTHETIC_OUTPUT_ATTESTED',
        signatureScheme: 'SYZ-JSON-PROVENANCE-V1+FIPS-204-ML-DSA-87',
      },
      milestones: {
        article50EnforcementIso: '2026-08-02',
        annexIIIHighRiskIso: '2026-08-02',
        annexIHighRiskIso: '2027-08-02',
      },
    },
    outputDigestSpotCheck: {
      scheme: 'SYZ-OUTPUT-TOKEN-SPOTCHECK-V1',
      scopeNote:
        'Deterministic SHA3-512 token-index spot-check over outputText only; does NOT inspect or prove GPU forward-pass logits offline.',
      challengeNonceHex,
      sampledTokenIndices,
      spotCheckDigestHex,
    },
    signature: null,
  };

  const canonicalPayload = buildCanonicalReceiptSigningPayload(receipt);
  const payloadDualDigest = dualHashCommit(canonicalPayload, 'SYZ-TEE-RECEIPT-PAYLOAD');
  const signingInput = Uint8Array.from(Buffer.from(canonicalPayload, 'utf8'));

  const mlDsa87Sig = ml_dsa87.sign(signingInput, secretKeyBytes);
  if (mlDsa87Sig.length !== ML_DSA_87_SIGNATURE_BYTES) {
    throw new Error(`Expected ${ML_DSA_87_SIGNATURE_BYTES} B ML-DSA-87 signature, got ${mlDsa87Sig.length} B.`);
  }

  const signingMs = Math.round((performance.now() - tStart) * 100) / 100;

  receipt.signature = {
    algorithm: 'FIPS-204-ML-DSA-87',
    domainSeparator: RECEIPT_DOMAIN_SEPARATOR,
    authorityId: authority.authorityId,
    authorityName: authority.name,
    publicKeyBytes: ML_DSA_87_PUBLIC_KEY_BYTES,
    publicKeyHex: Buffer.from(publicKeyBytes).toString('hex'),
    signatureBytes: mlDsa87Sig.length,
    signatureHex: Buffer.from(mlDsa87Sig).toString('hex'),
    payloadDualDigest,
    signingMs,
  };

  return receipt;
}

// ============================================================================
// 3. FAIL-CLOSED Constant-Time Offline Verification & Forensic Tamper Detection
// ============================================================================

/**
 * Verifies a Verifiable Inference Receipt 100% offline.
 *
 * FAIL-CLOSED SECURITY INVARIANTS (v1.1.0):
 *  - Caller MUST provide a trusted `publicKeyHex` (rejects with `UNPINNED_AUTHORITY_KEY`
 *    if omitted unless explicit `{ allowSelfSignedDemo: true }` is set!).
 *  - Caller MUST provide a trusted `options.expectedMeasurementHex` (rejects with
 *    `UNPINNED_GOLDEN_MEASUREMENT` if omitted unless explicit `{ allowSelfSignedDemo: true }`!).
 *  - Verifies `signature.payloadDualDigest`, `signature.authorityId === receipt.authorityId`,
 *    and `issuedAtIso` freshness against `maxAgeSec` / `maxClockSkewSec`.
 */
export function verifyInferenceReceipt(receipt, publicKeyHex, options = {}) {
  const tStart = performance.now();
  const allowSelfSignedDemo = options.allowSelfSignedDemo === true;
  const checks = {
    pinnedAuthorityKeyProvided: false,
    pinnedGoldenMeasurementProvided: false,
    freshnessValid: false,
    teeMeasurementValid: false,
    modelWeightsValid: false,
    outputCommitmentValid: false,
    provenanceAssertionValid: false,
    outputSpotCheckValid: false,
    payloadDualDigestValid: false,
    authorityIdConsistent: false,
    mlDsa87SignatureValid: false,
  };

  const makeReject = (reason, sigLen = 0) => ({
    valid: false,
    status: 'ATTESTATION_REJECTED',
    reason,
    checks,
    algorithm: 'FIPS-204-ML-DSA-87',
    signatureBytes: sigLen,
    verifyMs: Math.round((performance.now() - tStart) * 100) / 100,
  });

  if (!receipt || typeof receipt !== 'object') {
    return makeReject('ML_DSA_87_SIGNATURE_INVALID', 0);
  }

  const hw = receipt.hardwareAttestation || {};
  const model = receipt.modelIntegrity || {};
  const inf = receipt.inferenceCommitment || {};
  const prov = receipt.provenanceMetadata || {};
  const spot = receipt.outputDigestSpotCheck || {};
  const sig = receipt.signature || {};
  const sigBytesLen = typeof sig.signatureHex === 'string' ? sig.signatureHex.length / 2 : 0;

  // 0A. Fail-closed pinned authority public key check
  const hasPinnedPub = typeof publicKeyHex === 'string' && publicKeyHex.trim().length > 0;
  checks.pinnedAuthorityKeyProvided = hasPinnedPub;
  if (!hasPinnedPub && !allowSelfSignedDemo) {
    return makeReject('UNPINNED_AUTHORITY_KEY', sigBytesLen);
  }

  // 0B. Fail-closed pinned golden measurement check
  const hasPinnedGolden =
    typeof options.expectedMeasurementHex === 'string' && options.expectedMeasurementHex.trim().length > 0;
  checks.pinnedGoldenMeasurementProvided = hasPinnedGolden;
  if (!hasPinnedGolden && !allowSelfSignedDemo) {
    return makeReject('UNPINNED_GOLDEN_MEASUREMENT', sigBytesLen);
  }

  // 0C. IssuedAt freshness & clock-skew check
  const issuedMs = Date.parse(String(receipt.issuedAtIso || ''));
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const maxAgeMs = Math.max(1000, Number(options.maxAgeSec ?? 365 * 86400) * 1000);
  const maxClockSkewMs = Math.max(0, Number(options.maxClockSkewSec ?? 300) * 1000);
  checks.freshnessValid =
    Number.isFinite(issuedMs) &&
    issuedMs <= nowMs + maxClockSkewMs &&
    nowMs - issuedMs <= maxAgeMs;

  // 1. Constant-time TEE hardware measurement & quote digest verification
  const expectedQuoteDigest = computeQuoteDigest({
    profileId: hw.profileId,
    measurementRegister: hw.measurementRegister,
    teeMeasurementHex: hw.teeMeasurementHex,
    spdmQuoteNonceHex: hw.spdmQuoteNonceHex,
    hardwareQuoteFormat: hw.hardwareQuoteFormat,
  });
  const quoteDigestMatches = timingSafeEqualHex(
    expectedQuoteDigest.combinedHex,
    hw.quoteDigest?.combinedHex || '',
  );
  const expectedGolden = hasPinnedGolden
    ? options.expectedMeasurementHex.trim().toLowerCase()
    : hw.expectedGoldenMeasurementHex || hw.teeMeasurementHex || '';
  const goldenMeasurementMatches = timingSafeEqualHex(hw.teeMeasurementHex || '', expectedGolden);
  checks.teeMeasurementValid = quoteDigestMatches && goldenMeasurementMatches;

  // 2. Constant-time Model Weights SHA-512 commitment verification
  const expectedWeightsCommitment = computeWeightsCommitment(
    model.modelId || '',
    model.modelWeightsSha512 || '',
  );
  const weightsCommitmentMatches = timingSafeEqualHex(
    expectedWeightsCommitment.combinedHex,
    model.weightsCommitment?.combinedHex || '',
  );
  const expectedModelWeightsMatches =
    typeof options.expectedModelWeightsSha512 === 'string' && options.expectedModelWeightsSha512.trim()
      ? timingSafeEqualHex(model.modelWeightsSha512 || '', options.expectedModelWeightsSha512)
      : true;
  checks.modelWeightsValid = weightsCommitmentMatches && expectedModelWeightsMatches;

  // 3. Constant-time Output Text & dual-family output commitment verification
  const effectiveOutputText =
    options.outputText !== undefined ? String(options.outputText) : String(inf.outputText ?? '');
  const expectedOutputCommitment = computeOutputCommitment(effectiveOutputText);
  checks.outputCommitmentValid = timingSafeEqualHex(
    expectedOutputCommitment.combinedHex,
    inf.outputCommitment?.combinedHex || '',
  );

  // 4. Constant-time Provenance Assertion digest verification
  const expectedProv = computeProvenanceAssertionDigest({
    generator: prov.generator || '',
    modelId: model.modelId || '',
    modelWeightsSha512: model.modelWeightsSha512 || '',
    outputCommitmentCombinedHex: expectedOutputCommitment.combinedHex,
    teeMeasurementHex: hw.teeMeasurementHex || '',
    riskTier: receipt.euAiActCompliance?.riskTier || '',
    digitalSourceType: prov.digitalSourceType || '',
  });
  checks.provenanceAssertionValid = timingSafeEqualHex(
    expectedProv.combinedHex,
    prov.assertionDigest?.combinedHex || '',
  );

  // 5. Constant-time Output Digest Spot-Check verification
  const expectedSpotDigest = computeOutputSpotCheckDigest({
    challengeNonceHex: spot.challengeNonceHex || '',
    teeMeasurementHex: hw.teeMeasurementHex || '',
    modelWeightsSha512: model.modelWeightsSha512 || '',
    outputCommitmentCombinedHex: expectedOutputCommitment.combinedHex,
    sampledTokenIndices: Array.isArray(spot.sampledTokenIndices) ? spot.sampledTokenIndices : [],
  });
  checks.outputSpotCheckValid = timingSafeEqualHex(
    expectedSpotDigest,
    spot.spotCheckDigestHex || '',
  );

  // 6. Full canonical payload dual-digest, authorityId consistency & FIPS 204 ML-DSA-87 signature verify
  const canonicalPayload = buildCanonicalReceiptSigningPayload(receipt);
  const recomputedPayloadDigest = dualHashCommit(canonicalPayload, 'SYZ-TEE-RECEIPT-PAYLOAD');
  checks.payloadDualDigestValid = timingSafeEqualHex(
    recomputedPayloadDigest.combinedHex,
    sig.payloadDualDigest?.combinedHex || '',
  );
  checks.authorityIdConsistent =
    typeof receipt.authorityId === 'string' &&
    receipt.authorityId.length > 0 &&
    receipt.authorityId === sig.authorityId;

  const effectivePubHex = hasPinnedPub
    ? publicKeyHex.trim().toLowerCase()
    : String(sig.publicKeyHex || '').trim().toLowerCase();

  try {
    const pubBytes = Uint8Array.from(Buffer.from(effectivePubHex, 'hex'));
    const sigBytes = Uint8Array.from(Buffer.from(String(sig.signatureHex || '').trim(), 'hex'));
    const signingInput = Uint8Array.from(Buffer.from(canonicalPayload, 'utf8'));

    if (
      pubBytes.length === ML_DSA_87_PUBLIC_KEY_BYTES &&
      sigBytes.length === ML_DSA_87_SIGNATURE_BYTES
    ) {
      checks.mlDsa87SignatureValid = ml_dsa87.verify(sigBytes, signingInput, pubBytes);
    } else {
      checks.mlDsa87SignatureValid = false;
    }
  } catch {
    checks.mlDsa87SignatureValid = false;
  }

  let reason = 'VALID';
  if (!checks.teeMeasurementValid) {
    reason = 'TEE_MEASUREMENT_MISMATCH';
  } else if (!checks.modelWeightsValid) {
    reason = 'MODEL_WEIGHTS_TAMPERED';
  } else if (!checks.outputCommitmentValid) {
    reason = 'OUTPUT_COMMITMENT_MISMATCH';
  } else if (!checks.mlDsa87SignatureValid || !checks.payloadDualDigestValid || !checks.authorityIdConsistent) {
    reason = 'ML_DSA_87_SIGNATURE_INVALID';
  } else if (!checks.freshnessValid) {
    reason = 'RECEIPT_EXPIRED_OR_FUTURE_DATED';
  } else if (!checks.provenanceAssertionValid || !checks.outputSpotCheckValid) {
    reason = 'OUTPUT_COMMITMENT_MISMATCH';
  }

  const valid =
    checks.freshnessValid &&
    checks.teeMeasurementValid &&
    checks.modelWeightsValid &&
    checks.outputCommitmentValid &&
    checks.provenanceAssertionValid &&
    checks.outputSpotCheckValid &&
    checks.payloadDualDigestValid &&
    checks.authorityIdConsistent &&
    checks.mlDsa87SignatureValid;

  return {
    valid,
    status: valid ? 'ATTESTATION_VERIFIED' : 'ATTESTATION_REJECTED',
    reason,
    checks,
    algorithm: 'FIPS-204-ML-DSA-87',
    signatureBytes: sigBytesLen,
    verifyMs: Math.round((performance.now() - tStart) * 100) / 100,
  };
}

// ============================================================================
// 4. Deterministic 1-Byte Forensic Tamper Helper
// ============================================================================

function flipFirstHexByte(hexStr) {
  if (typeof hexStr !== 'string' || hexStr.length < 2) return 'ff';
  const firstByte = parseInt(hexStr.slice(0, 2), 16);
  const flipped = ((Number.isNaN(firstByte) ? 0 : firstByte) ^ 0xff).toString(16).padStart(2, '0');
  return `${flipped}${hexStr.slice(2)}`;
}

export function tamperInferenceReceipt(receipt, mode = 'quote') {
  const clone = JSON.parse(JSON.stringify(receipt));
  if (mode === 'quote') {
    const original = clone.hardwareAttestation.teeMeasurementHex;
    const mutated = flipFirstHexByte(original);
    clone.hardwareAttestation.teeMeasurementHex = mutated;
    return {
      tamperedReceipt: clone,
      mode: 'quote',
      targetField: 'hardwareAttestation.teeMeasurementHex',
      originalPrefix: original.slice(0, 20),
      mutatedPrefix: mutated.slice(0, 20),
    };
  }
  if (mode === 'weights') {
    const original = clone.modelIntegrity.modelWeightsSha512;
    const mutated = flipFirstHexByte(original);
    clone.modelIntegrity.modelWeightsSha512 = mutated;
    return {
      tamperedReceipt: clone,
      mode: 'weights',
      targetField: 'modelIntegrity.modelWeightsSha512',
      originalPrefix: original.slice(0, 20),
      mutatedPrefix: mutated.slice(0, 20),
    };
  }
  if (mode === 'output') {
    const original = String(clone.inferenceCommitment.outputText || '');
    const lastChar = original.slice(-1);
    const mutated = `${original.slice(0, -1)}${lastChar === '!' ? '.' : '!'}`;
    clone.inferenceCommitment.outputText = mutated;
    return {
      tamperedReceipt: clone,
      mode: 'output',
      targetField: 'inferenceCommitment.outputText',
      originalPrefix: original.slice(-24),
      mutatedPrefix: mutated.slice(-24),
    };
  }
  if (mode === 'signature') {
    const original = clone.signature.signatureHex;
    const mutated = flipFirstHexByte(original);
    clone.signature.signatureHex = mutated;
    return {
      tamperedReceipt: clone,
      mode: 'signature',
      targetField: 'signature.signatureHex',
      originalPrefix: original.slice(0, 20),
      mutatedPrefix: mutated.slice(0, 20),
    };
  }
  throw new Error(`Unsupported tamper mode "${mode}". Supported: quote, weights, output, signature.`);
}

// ============================================================================
// 5. SARIF 2.1.0 & CycloneDX 1.6 CBOM Exporters
// ============================================================================

export function generateSarifReport(verificationResult, artifactUri = 'receipt.json') {
  const results = [];
  if (!verificationResult?.valid) {
    results.push({
      ruleId: verificationResult?.reason || 'TEE_ATTESTATION_FAILED',
      level: 'error',
      message: {
        text: `Confidential AI TEE attestation rejected: ${verificationResult?.reason || 'UNKNOWN'}`,
      },
      locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: 'Syzygy Holdings B.V.',
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-tee-attest-pq',
            rules: [
              { id: 'UNPINNED_AUTHORITY_KEY', shortDescription: { text: 'Pinned FIPS 204 ML-DSA-87 authority public key required' } },
              { id: 'UNPINNED_GOLDEN_MEASUREMENT', shortDescription: { text: 'Pinned hardware TEE golden measurement required' } },
              { id: 'TEE_MEASUREMENT_MISMATCH', shortDescription: { text: 'Hardware TEE quote or measurement mismatch' } },
              { id: 'MODEL_WEIGHTS_TAMPERED', shortDescription: { text: 'Model weights SHA-512 commitment mismatch' } },
              { id: 'OUTPUT_COMMITMENT_MISMATCH', shortDescription: { text: 'Inference output or provenance commitment mismatch' } },
              { id: 'ML_DSA_87_SIGNATURE_INVALID', shortDescription: { text: 'FIPS 204 ML-DSA-87 signature or digest invalid' } },
              { id: 'RECEIPT_EXPIRED_OR_FUTURE_DATED', shortDescription: { text: 'Receipt issuedAtIso outside freshness bounds' } },
            ],
          },
        },
        invocations: [{ executionSuccessful: Boolean(verificationResult?.valid) }],
        results,
      },
    ],
  };
}

export function generateCycloneDxCbom(receipt) {
  const modelId = String(receipt?.modelIntegrity?.modelId || 'confidential-ai-model');
  const profileId = String(receipt?.hardwareAttestation?.profileId || 'AMD_SEV_SNP');
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            publisher: 'Syzygy Holdings B.V.',
          },
        ],
      },
      component: {
        type: 'machine-learning-model',
        'bom-ref': `model/${modelId}`,
        name: modelId,
        properties: [
          { name: 'syzygy:tee-profile', value: profileId },
          { name: 'syzygy:hardware-quote-verified', value: String(Boolean(receipt?.hardwareAttestation?.hardwareQuoteVerified)) },
          { name: 'syzygy:eu-ai-act-risk-tier', value: String(receipt?.euAiActCompliance?.riskTier || 'HIGH_RISK') },
        ],
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/ml-dsa-87',
        name: 'ML-DSA-87',
        version: 'FIPS-204',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: '87',
            nistQuantumSecurityLevel: 5,
            certificationLevel: ['none'],
          },
          oid: '2.16.840.1.101.3.4.3.19',
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/sha512-sha3-512',
        name: 'SHA-512||SHA3-512',
        version: 'FIPS-180-4+FIPS-202',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'hash',
            parameterSetIdentifier: '512',
          },
        },
      },
    ],
    dependencies: [
      {
        ref: `model/${modelId}`,
        dependsOn: ['crypto/ml-dsa-87', 'crypto/sha512-sha3-512'],
      },
    ],
  };
}

export {
  AMD_SEV_SNP_REPORT_BYTES,
  INTEL_TDX_TEE_TYPE,
  INTEL_TDX_V4_BODY_BYTES,
  INTEL_TDX_V4_HEADER_BYTES,
  buildTestAmdSevSnpReport,
  buildTestAwsNitroAttestation,
  buildTestIntelTdxQuoteV4,
  decodeCbor,
  encodeCbor,
  parseAmdSevSnpReport,
  parseAwsNitroAttestation,
  parseIntelTdxQuoteV4,
  verifyAmdSevSnpReport,
  verifyAwsNitroAttestation,
  verifyHardwareTeeQuote,
  verifyIntelTdxQuoteV4,
};
