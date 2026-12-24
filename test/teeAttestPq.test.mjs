/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Node 22 native test suite for @syzygy-pqc/tee-attest-pq@1.0.0.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  PACKAGE_VERSION,
  RECEIPT_SPEC_VERSION,
  SUPPORTED_TEE_PROFILE_IDS,
  TEE_HARDWARE_PROFILES,
  createTeeAttestationAuthority,
  issueVerifiableInferenceReceipt,
  tamperInferenceReceipt,
  verifyInferenceReceipt,
} from '../src/index.mjs';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'bin', 'tee-attest-pq.mjs');

test('1. Authority generation produces valid FIPS 204 ML-DSA-87 dimensions across all 3 TEE profiles', () => {
  const authority = createTeeAttestationAuthority({ name: 'EuroHPC Test Authority' });
  assert.equal(authority.algorithm, 'FIPS-204-ML-DSA-87');
  assert.equal(authority.publicKeyBytes, ML_DSA_87_PUBLIC_KEY_BYTES);
  assert.equal(authority.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);
  assert.equal(authority.publicKeyHex.length, ML_DSA_87_PUBLIC_KEY_BYTES * 2);

  assert.deepEqual(SUPPORTED_TEE_PROFILE_IDS, [
    'NVIDIA_BLACKWELL_CC',
    'NVIDIA_VERA_RUBIN_NVL72_CC',
    'AMD_SEV_SNP_INTEL_TDX',
  ]);

  for (const profileId of SUPPORTED_TEE_PROFILE_IDS) {
    const receipt = issueVerifiableInferenceReceipt(
      {
        profile: profileId,
        modelId: 'eurohpc-sovereign-llm-70b-fp8',
        promptText: `Run confidential inference on ${profileId}.`,
        outputText: `Verified enclave response generated on ${TEE_HARDWARE_PROFILES[profileId].name}.`,
        euAiActRiskTier: 'HIGH_RISK',
      },
      authority,
    );
    assert.equal(receipt.specVersion, RECEIPT_SPEC_VERSION);
    assert.equal(receipt.hardwareAttestation.profileId, profileId);
    assert.equal(receipt.signature.algorithm, 'FIPS-204-ML-DSA-87');
    assert.equal(receipt.signature.signatureBytes, 4627);
    assert.equal(receipt.signature.signatureHex.length, 4627 * 2);
    assert.equal(receipt.inferenceCommitment.promptCommitment.algorithm, 'SHA-512||SHA3-512');
    assert.equal(receipt.inferenceCommitment.outputCommitment.algorithm, 'SHA-512||SHA3-512');

    const verified = verifyInferenceReceipt(receipt, authority.publicKeyHex);
    assert.equal(verified.valid, true);
    assert.equal(verified.status, 'ATTESTATION_VERIFIED');
    assert.equal(verified.reason, 'VALID');
    assert.equal(verified.checks.teeMeasurementValid, true);
    assert.equal(verified.checks.modelWeightsValid, true);
    assert.equal(verified.checks.outputCommitmentValid, true);
    assert.equal(verified.checks.c2paAssertionValid, true);
    assert.equal(verified.checks.proofOfSamplingValid, true);
    assert.equal(verified.checks.mlDsa87SignatureValid, true);
  }
});

test('2. EU AI Act Art. 12/14/50 provenance, C2PA v2.1 assertion & Proof-of-Sampling challenge nonce are bound', () => {
  const authority = createTeeAttestationAuthority();
  const receipt = issueVerifiableInferenceReceipt(
    {
      profile: 'NVIDIA_VERA_RUBIN_NVL72_CC',
      modelId: 'sovereign-clinical-genomics-v4',
      modelWeightsSha512: 'ab'.repeat(64),
      promptText: 'Summarize oncology biomarker stratification protocol under GDPR Art. 9.',
      outputText: 'Cohort stratification completed inside Vera Rubin NVL72 confidential computing domain.',
      euAiActRiskTier: 'GPAI_SYSTEMIC',
      operatorOrg: 'Benelux Sovereign Medical AI Hub',
    },
    authority,
  );

  assert.equal(receipt.euAiActCompliance.regulation, 'Regulation (EU) 2024/1689');
  assert.equal(receipt.euAiActCompliance.riskTier, 'GPAI_SYSTEMIC');
  assert.equal(receipt.euAiActCompliance.article12RecordKeeping.automaticLoggingEnabled, true);
  assert.equal(receipt.euAiActCompliance.article14HumanOversight.overrideCapable, true);
  assert.equal(receipt.euAiActCompliance.article14HumanOversight.operatorOrg, 'Benelux Sovereign Medical AI Hub');
  assert.equal(receipt.euAiActCompliance.article50Transparency.machineReadableProvenance, true);
  assert.equal(receipt.euAiActCompliance.article50Transparency.c2paAssertionBound, true);
  assert.equal(receipt.euAiActCompliance.milestones.article50EnforcementIso, '2026-08-02');
  assert.equal(receipt.euAiActCompliance.milestones.annexIHighRiskIso, '2027-08-02');

  assert.equal(receipt.c2paProvenance.c2paSpec, 'C2PA-2.1');
  assert.equal(receipt.c2paProvenance.c2paAssertionDigest.algorithm, 'SHA-512||SHA3-512');
  assert.equal(receipt.c2paProvenance.c2paAssertionDigest.combinedHex.length, 256);

  assert.equal(receipt.proofOfSampling.scheme, 'SYZ-POS-LOGIT-CHALLENGE-V1');
  assert.equal(receipt.proofOfSampling.challengeNonceHex.length, 64);
  assert.ok(receipt.proofOfSampling.sampledTokenIndices.length >= 1);
  assert.equal(receipt.proofOfSampling.samplingVerificationDigestHex.length, 128);
});

test('3. 1-byte GPU measurement tamper triggers exact TEE_MEASUREMENT_MISMATCH rejection', () => {
  const authority = createTeeAttestationAuthority();
  const receipt = issueVerifiableInferenceReceipt(
    {
      profile: 'NVIDIA_BLACKWELL_CC',
      modelId: 'eurozone-clearing-risk-32b',
      promptText: 'Evaluate liquidity stress vector across SEPA instant clearing nodes.',
      outputText: 'Liquidity buffers remain above threshold across all sovereign EU clearing pools.',
    },
    authority,
  );

  const { tamperedReceipt } = tamperInferenceReceipt(receipt, 'quote');
  const res = verifyInferenceReceipt(tamperedReceipt, authority.publicKeyHex);
  assert.equal(res.valid, false);
  assert.equal(res.status, 'ATTESTATION_REJECTED');
  assert.equal(res.reason, 'TEE_MEASUREMENT_MISMATCH');
  assert.equal(res.checks.teeMeasurementValid, false);
  assert.equal(res.checks.mlDsa87SignatureValid, false);
});

test('4. 1-byte model weights tamper & output text tamper return exact forensic reasons', () => {
  const authority = createTeeAttestationAuthority();
  const receipt = issueVerifiableInferenceReceipt(
    {
      profile: 'AMD_SEV_SNP_INTEL_TDX',
      modelId: 'eu-regulatory-compliance-14b',
      modelWeightsSha512: 'cd'.repeat(64),
      promptText: 'Verify EU Energy Efficiency Directive Article 12 reporting obligations.',
      outputText: 'Datacenter operators above 500 kW must publish PUE and waste heat recovery metrics.',
    },
    authority,
  );

  const tamperedWeights = tamperInferenceReceipt(receipt, 'weights').tamperedReceipt;
  const weightsRes = verifyInferenceReceipt(tamperedWeights, authority.publicKeyHex);
  assert.equal(weightsRes.valid, false);
  assert.equal(weightsRes.status, 'ATTESTATION_REJECTED');
  assert.equal(weightsRes.reason, 'MODEL_WEIGHTS_TAMPERED');
  assert.equal(weightsRes.checks.modelWeightsValid, false);

  const tamperedOutput = tamperInferenceReceipt(receipt, 'output').tamperedReceipt;
  const outputRes = verifyInferenceReceipt(tamperedOutput, authority.publicKeyHex);
  assert.equal(outputRes.valid, false);
  assert.equal(outputRes.status, 'ATTESTATION_REJECTED');
  assert.equal(outputRes.reason, 'OUTPUT_COMMITMENT_MISMATCH');
  assert.equal(outputRes.checks.outputCommitmentValid, false);
});

test('5. 1-byte ML-DSA-87 signature tamper & wrong public key return ML_DSA_87_SIGNATURE_INVALID', () => {
  const authorityA = createTeeAttestationAuthority();
  const authorityB = createTeeAttestationAuthority();
  const receipt = issueVerifiableInferenceReceipt(
    {
      profile: 'NVIDIA_VERA_RUBIN_NVL72_CC',
      modelId: 'eurohpc-climate-forecast-120b',
      promptText: 'Compute 48-hour North Sea wind generation forecast.',
      outputText: 'Expected offshore wind output averages 84.2 MW across connected sovereign feeders.',
    },
    authorityA,
  );

  const tamperedSig = tamperInferenceReceipt(receipt, 'signature').tamperedReceipt;
  const sigRes = verifyInferenceReceipt(tamperedSig, authorityA.publicKeyHex);
  assert.equal(sigRes.valid, false);
  assert.equal(sigRes.status, 'ATTESTATION_REJECTED');
  assert.equal(sigRes.reason, 'ML_DSA_87_SIGNATURE_INVALID');
  assert.equal(sigRes.checks.mlDsa87SignatureValid, false);

  const wrongKeyRes = verifyInferenceReceipt(receipt, authorityB.publicKeyHex);
  assert.equal(wrongKeyRes.valid, false);
  assert.equal(wrongKeyRes.status, 'ATTESTATION_REJECTED');
  assert.equal(wrongKeyRes.reason, 'ML_DSA_87_SIGNATURE_INVALID');
});

test('6. CLI selftest, issue, and verify (--tamper-quote / --tamper-weights) work end-to-end', () => {
  const selftestOut = execFileSync(process.execPath, [BIN_PATH, 'selftest'], { encoding: 'utf8' });
  assert.ok(selftestOut.includes(`@syzygy-pqc/tee-attest-pq v${PACKAGE_VERSION} selftest PASSED`));

  const tmpFile = path.join(os.tmpdir(), `tee-attest-pq-test-${Date.now()}.json`);
  try {
    const issueOut = execFileSync(
      process.execPath,
      [
        BIN_PATH,
        'issue',
        '--profile',
        'NVIDIA_BLACKWELL_CC',
        '--model',
        'cli-sovereign-model-v1',
        '--prompt',
        'CLI confidential prompt',
        '--output',
        'CLI attested output',
        '--out',
        tmpFile,
      ],
      { encoding: 'utf8' },
    );
    assert.ok(issueOut.includes('[ISSUED]'));

    const cleanVerifyOut = execFileSync(process.execPath, [BIN_PATH, 'verify', tmpFile], {
      encoding: 'utf8',
    });
    const cleanJson = JSON.parse(cleanVerifyOut);
    assert.equal(cleanJson.verification.valid, true);
    assert.equal(cleanJson.verification.status, 'ATTESTATION_VERIFIED');

    let quoteExitedNonZero = false;
    try {
      execFileSync(process.execPath, [BIN_PATH, 'verify', tmpFile, '--tamper-quote'], {
        encoding: 'utf8',
      });
    } catch (err) {
      quoteExitedNonZero = true;
      const parsed = JSON.parse(String(err.stdout || '{}'));
      assert.equal(parsed.verification.valid, false);
      assert.equal(parsed.verification.reason, 'TEE_MEASUREMENT_MISMATCH');
    }
    assert.equal(quoteExitedNonZero, true);

    let weightsExitedNonZero = false;
    try {
      execFileSync(process.execPath, [BIN_PATH, 'verify', tmpFile, '--tamper-weights'], {
        encoding: 'utf8',
      });
    } catch (err) {
      weightsExitedNonZero = true;
      const parsed = JSON.parse(String(err.stdout || '{}'));
      assert.equal(parsed.verification.valid, false);
      assert.equal(parsed.verification.reason, 'MODEL_WEIGHTS_TAMPERED');
    }
    assert.equal(weightsExitedNonZero, true);
  } finally {
    fs.rmSync(tmpFile, { force: true });
  }
});
