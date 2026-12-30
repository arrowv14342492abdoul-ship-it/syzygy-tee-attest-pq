#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'tee-attest-pq', starterSkuId: 'syz-airs-mcp-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/tee-attest-pq CLI — Confidential GPU/CPU TEE Attestation + FIPS 204 ML-DSA-87
 *
 * Commands:
 *   tee-attest-pq selftest
 *   tee-attest-pq issue [--profile NVIDIA_VERA_RUBIN_NVL72_CC] [--model <id>] [--weights <sha512>]
 *                       [--prompt <text>] [--output <text>] [--measurement <hex>]
 *                       [--risk-tier HIGH_RISK|GPAI_SYSTEMIC|LIMITED_TRANSPARENCY|MINIMAL] [--out receipt.json]
 *   tee-attest-pq verify <receipt.json> [--pubkey <hex>] [--tamper-quote] [--tamper-weights] [--tamper-output] [--tamper-sig]
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ML_DSA_87_SIGNATURE_BYTES,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  RECEIPT_SPEC_VERSION,
  SUPPORTED_TEE_PROFILE_IDS,
  TEE_HARDWARE_PROFILES,
  createTeeAttestationAuthority,
  issueVerifiableInferenceReceipt,
  tamperInferenceReceipt,
  verifyInferenceReceipt,
} from '../src/index.mjs';

const args = process.argv.slice(2);
const cmd = args[0] || '--help';

function readFlag(name, fallback = null) {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return fallback;
  return args[idx + 1];
}

function hasFlag(name) {
  return args.includes(name);
}

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === 'selftest') {
  console.log(`=== ${PACKAGE_NAME} v${PACKAGE_VERSION} (${RECEIPT_SPEC_VERSION}) Selftest ===`);
  console.log('[1/4] Generating NIST FIPS 204 ML-DSA-87 TEE Attestation Authority (2,592 B pk / 4,627 B sig)...');
  const authority = createTeeAttestationAuthority({
    name: 'SYZYGY EuroHPC Selftest Attester',
    jurisdiction: 'EU-SOVEREIGN-EUROHPC',
  });

  console.log('[2/4] Issuing & verifying live FIPS 204 ML-DSA-87 receipts across all 3 TEE hardware profiles...');
  const receiptsByProfile = {};
  for (const profileId of SUPPORTED_TEE_PROFILE_IDS) {
    const profile = TEE_HARDWARE_PROFILES[profileId];
    const receipt = issueVerifiableInferenceReceipt(
      {
        profile: profileId,
        modelId: `eurohpc-sovereign-${profileId.toLowerCase()}-70b`,
        promptText: `Run EU AI Act Art. 12/14/50 confidential attestation benchmark on ${profile.name}.`,
        outputText: `Attested sovereign inference output sealed inside ${profile.architecture} enclave.`,
        euAiActRiskTier: 'HIGH_RISK',
      },
      authority,
    );
    const verified = verifyInferenceReceipt(receipt, authority.publicKeyHex);
    if (!verified.valid || receipt.signature.signatureBytes !== ML_DSA_87_SIGNATURE_BYTES) {
      console.error(`[FAIL] Profile ${profileId} verification failed:`, verified);
      process.exit(1);
    }
    receiptsByProfile[profileId] = receipt;
    console.log(
      `  [OK] ${profileId}: sig=${receipt.signature.signatureBytes} B, ` +
        `sign=${receipt.signature.signingMs}ms, verify=${verified.verifyMs}ms, ` +
        `C2PA=${receipt.c2paProvenance.c2paSpec}, EU-AI-Act=${receipt.euAiActCompliance.riskTier}`,
    );
  }

  console.log('[3/4] Running 1-byte forensic tamper rejection checks (quote, weights, output, signature)...');
  const baseReceipt = receiptsByProfile.NVIDIA_VERA_RUBIN_NVL72_CC;
  const quoteTamper = tamperInferenceReceipt(baseReceipt, 'quote');
  const quoteReject = verifyInferenceReceipt(quoteTamper.tamperedReceipt, authority.publicKeyHex);

  const weightsTamper = tamperInferenceReceipt(baseReceipt, 'weights');
  const weightsReject = verifyInferenceReceipt(weightsTamper.tamperedReceipt, authority.publicKeyHex);

  const outputTamper = tamperInferenceReceipt(baseReceipt, 'output');
  const outputReject = verifyInferenceReceipt(outputTamper.tamperedReceipt, authority.publicKeyHex);

  const sigTamper = tamperInferenceReceipt(baseReceipt, 'signature');
  const sigReject = verifyInferenceReceipt(sigTamper.tamperedReceipt, authority.publicKeyHex);

  console.log(`  [OK] 1-byte GPU quote tamper      -> ${quoteReject.status} (${quoteReject.reason})`);
  console.log(`  [OK] 1-byte model weights tamper  -> ${weightsReject.status} (${weightsReject.reason})`);
  console.log(`  [OK] 1-byte output text tamper    -> ${outputReject.status} (${outputReject.reason})`);
  console.log(`  [OK] 1-byte ML-DSA-87 sig tamper  -> ${sigReject.status} (${sigReject.reason})`);

  console.log('[4/4] Checking strict cryptographic assertions...');
  const allRejectedAccurately =
    !quoteReject.valid &&
    quoteReject.reason === 'TEE_MEASUREMENT_MISMATCH' &&
    !weightsReject.valid &&
    weightsReject.reason === 'MODEL_WEIGHTS_TAMPERED' &&
    !outputReject.valid &&
    outputReject.reason === 'OUTPUT_COMMITMENT_MISMATCH' &&
    !sigReject.valid &&
    sigReject.reason === 'ML_DSA_87_SIGNATURE_INVALID';

  if (allRejectedAccurately) {
    console.log(
      `\n[PASS] ${PACKAGE_NAME} v${PACKAGE_VERSION} selftest PASSED ` +
        `(3 TEE profiles verified, FIPS 204 ML-DSA-87 4,627 B sig, SHA-512||SHA3-512 commitments, 4/4 tamper rejections exact).`,
    );
    process.exit(0);
  }

  console.error('[FAIL] Tamper assertions failed:', {
    quoteReject,
    weightsReject,
    outputReject,
    sigReject,
  });
  process.exit(1);
}

if (cmd === 'issue') {
  const profile = readFlag('--profile', 'NVIDIA_VERA_RUBIN_NVL72_CC');
  const modelId = readFlag('--model', 'eurohpc-sovereign-llm-70b-fp8');
  const modelWeightsSha512 = readFlag('--weights', undefined);
  const promptText = readFlag(
    '--prompt',
    'Generate EU AI Act Article 50 compliant clinical genomics cohort eligibility summary.',
  );
  const outputText = readFlag(
    '--output',
    'Confidential enclave inference completed with zero plaintext exposure outside TEE.',
  );
  const teeMeasurementHex = readFlag('--measurement', undefined);
  const euAiActRiskTier = readFlag('--risk-tier', 'HIGH_RISK');
  const outPath = readFlag('--out', null);

  const authority = createTeeAttestationAuthority();
  const receipt = issueVerifiableInferenceReceipt(
    {
      profile,
      modelId,
      modelWeightsSha512,
      promptText,
      outputText,
      teeMeasurementHex,
      euAiActRiskTier,
    },
    authority,
  );

  const bundle = {
    receipt,
    publicKeyHex: authority.publicKeyHex,
    authorityId: authority.authorityId,
  };
  const json = JSON.stringify(bundle, null, 2);

  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.writeFileSync(resolved, json, 'utf8');
    console.log(
      `[ISSUED] ${receipt.receiptId} (${receipt.hardwareAttestation.profileId}) -> ${resolved} ` +
        `(ML-DSA-87 ${receipt.signature.signatureBytes} B, ${receipt.signature.signingMs}ms)`,
    );
  } else {
    console.log(json);
  }
  process.exit(0);
}

if (cmd === 'verify') {
  const filePath = args[1];
  if (!filePath || filePath.startsWith('--')) {
    console.error(
      'Usage: tee-attest-pq verify <receipt.json> [--pubkey <hex>] [--tamper-quote] [--tamper-weights] [--tamper-output] [--tamper-sig]',
    );
    process.exit(1);
  }

  const raw = fs.readFileSync(path.resolve(filePath), 'utf8');
  const parsed = JSON.parse(raw);
  let targetReceipt = parsed.receipt || parsed;
  const publicKeyHex = readFlag('--pubkey', parsed.publicKeyHex || targetReceipt.signature?.publicKeyHex);

  let tamperInfo = null;
  if (hasFlag('--tamper-quote')) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'quote');
    targetReceipt = tamperInfo.tamperedReceipt;
  } else if (hasFlag('--tamper-weights')) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'weights');
    targetReceipt = tamperInfo.tamperedReceipt;
  } else if (hasFlag('--tamper-output')) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'output');
    targetReceipt = tamperInfo.tamperedReceipt;
  } else if (hasFlag('--tamper-sig')) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'signature');
    targetReceipt = tamperInfo.tamperedReceipt;
  }

  const verification = verifyInferenceReceipt(targetReceipt, publicKeyHex);
  console.log(
    JSON.stringify(
      {
        tamperApplied: tamperInfo
          ? {
              mode: tamperInfo.mode,
              targetField: tamperInfo.targetField,
              originalPrefix: tamperInfo.originalPrefix,
              mutatedPrefix: tamperInfo.mutatedPrefix,
            }
          : null,
        verification,
      },
      null,
      2,
    ),
  );
  process.exit(verification.valid ? 0 : 1);
}

console.log(`${PACKAGE_NAME} v${PACKAGE_VERSION} (${RECEIPT_SPEC_VERSION}, Apache-2.0)

Usage:
  tee-attest-pq selftest                                          Verify all 3 TEE profiles + 4 tamper rejection checks
  tee-attest-pq issue [--profile <id>] [--model <id>]             Issue FIPS 204 ML-DSA-87 Verifiable Inference Receipt
                      [--weights <sha512>] [--prompt <text>]
                      [--output <text>] [--risk-tier <tier>] [--out receipt.json]
  tee-attest-pq verify <receipt.json> [--pubkey <hex>]            Offline verify receipt (optional 1-byte tamper drill)
                       [--tamper-quote | --tamper-weights | --tamper-output | --tamper-sig]
  tee-attest-pq --version                                         Print package version

Supported TEE profiles: ${SUPPORTED_TEE_PROFILE_IDS.join(', ')}
`);
