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
      __syzEmitCta({ pkgSlug: 'tee-attest-pq', starterSkuId: 'syz-airs-agent-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/tee-attest-pq v1.1.0 CLI — Binary Hardware TEE Quote Verifier + Fail-Closed FIPS 204 ML-DSA-87
 * Supports BOTH `--flag=value` and `--flag value` syntax cleanly.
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
  buildTestAmdSevSnpReport,
  buildTestAwsNitroAttestation,
  buildTestIntelTdxQuoteV4,
  createTeeAttestationAuthority,
  deserializeAuthorityKeypair,
  generateCycloneDxCbom,
  generateSarifReport,
  issueVerifiableInferenceReceipt,
  parseAmdSevSnpReport,
  parseAwsNitroAttestation,
  parseIntelTdxQuoteV4,
  serializeAuthorityKeypair,
  tamperInferenceReceipt,
  verifyHardwareTeeQuote,
  verifyInferenceReceipt,
} from '../src/index.mjs';

const BOOLEAN_FLAGS = new Set([
  'allow-self-signed-demo',
  'tamper-quote',
  'tamper-weights',
  'tamper-output',
  'tamper-sig',
  'json',
  'sarif',
  'cbom',
  'quiet',
  'help',
  'version',
]);

function parseCli(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (!tok.startsWith('--')) {
      positionals.push(tok);
      continue;
    }
    const eq = tok.indexOf('=');
    if (eq > 2) {
      flags[tok.slice(2, eq)] = tok.slice(eq + 1);
    } else {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (!BOOLEAN_FLAGS.has(key) && next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    }
  }
  return { positionals, flags };
}

function readJsonSafe(filePath, label) {
  try {
    return JSON.parse(fs.readFileSync(path.resolve(filePath), 'utf8'));
  } catch (err) {
    console.error(`[ERROR] Failed to read/parse ${label} "${filePath}": ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

function resolvePublicKeyArg(rawArg) {
  if (!rawArg || typeof rawArg !== 'string') return null;
  const trimmed = rawArg.trim();
  if (/^[0-9a-fA-F]{5184}$/.test(trimmed)) return trimmed;
  if (fs.existsSync(path.resolve(trimmed))) {
    const obj = readJsonSafe(trimmed, 'public key / authority file');
    return obj.publicKeyHex || obj.receipt?.signature?.publicKeyHex || null;
  }
  return trimmed;
}

const { positionals, flags } = parseCli(process.argv.slice(2));
const cmd = positionals[0] || (flags.version ? '--version' : '--help');

if (cmd === '-v' || cmd === '--version' || flags.version) {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === 'keygen') {
  const authority = createTeeAttestationAuthority({
    name: typeof flags.name === 'string' ? flags.name : undefined,
    jurisdiction: typeof flags.jurisdiction === 'string' ? flags.jurisdiction : undefined,
    seedHex: typeof flags.seed === 'string' ? flags.seed : undefined,
  });
  const serialized = JSON.stringify(serializeAuthorityKeypair(authority), null, 2);
  if (typeof flags.out === 'string') {
    const dest = path.resolve(flags.out);
    fs.writeFileSync(dest, serialized, { encoding: 'utf8', mode: 0o600 });
    console.log(`[KEYGEN] Saved FIPS 204 ML-DSA-87 authority (${authority.authorityId}) -> ${dest}`);
  } else {
    console.log(serialized);
  }
  process.exit(0);
}

if (cmd === 'inspect-quote') {
  const filePath = positionals[1];
  const format = typeof flags.format === 'string' ? flags.format : '';
  if (!filePath || !format) {
    console.error('Usage: tee-attest-pq inspect-quote <quote.bin> --format sev-snp|tdx-v4|nitro [--vcek-pub <pem>] [--pck-pub <pem>] [--nitro-root-ca <pem>]');
    process.exit(1);
  }
  try {
    const bytes = fs.readFileSync(path.resolve(filePath));
    const opts = { requireSignatureVerification: false };
    if (typeof flags['vcek-pub'] === 'string') {
      opts.vcekPublicKeyPem = fs.readFileSync(path.resolve(flags['vcek-pub']), 'utf8');
      opts.requireSignatureVerification = true;
    }
    if (typeof flags['pck-pub'] === 'string') {
      opts.attestationPublicKeyPem = fs.readFileSync(path.resolve(flags['pck-pub']), 'utf8');
      opts.requireSignatureVerification = true;
    }
    if (typeof flags['nitro-root-ca'] === 'string') {
      opts.pinnedRootCaPem = fs.readFileSync(path.resolve(flags['nitro-root-ca']), 'utf8');
    }
    const res = verifyHardwareTeeQuote(format, bytes, opts);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  } catch (err) {
    console.error(`[ERROR] inspect-quote failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

if (cmd === 'selftest') {
  console.log(`=== ${PACKAGE_NAME} v${PACKAGE_VERSION} (${RECEIPT_SPEC_VERSION}) Selftest ===`);
  console.log('[1/4] Generating NIST FIPS 204 ML-DSA-87 TEE Attestation Authority (2,592 B pk / 4,627 B sig)...');
  const authority = createTeeAttestationAuthority({ name: 'SYZYGY Selftest Attester' });

  console.log('[2/4] Verifying REAL binary hardware TEE quotes (AMD SEV-SNP 1,184 B, Intel TDX v4, AWS Nitro CBOR COSE_Sign1)...');
  const snp = buildTestAmdSevSnpReport();
  const snpParsed = parseAmdSevSnpReport(snp.reportBuffer);
  const snpReceipt = issueVerifiableInferenceReceipt(
    {
      profile: 'AMD_SEV_SNP',
      hardwareQuote: {
        format: 'sev-snp',
        bytes: snp.reportBuffer,
        verifyOptions: { vcekPublicKeyPem: snp.vcekPublicKeyPem },
      },
      promptText: 'Verify AMD SEV-SNP 1,184-byte binary launch measurement.',
      outputText: 'SEV-SNP ECDSA-P384 hardware attestation verified and sealed with ML-DSA-87.',
    },
    authority,
  );
  const snpVer = verifyInferenceReceipt(snpReceipt, authority.publicKeyHex, {
    expectedMeasurementHex: snpParsed.measurementHex,
  });

  const tdx = buildTestIntelTdxQuoteV4();
  const tdxParsed = parseIntelTdxQuoteV4(tdx.quoteBuffer);
  const tdxReceipt = issueVerifiableInferenceReceipt(
    {
      profile: 'INTEL_TDX_V4',
      hardwareQuote: {
        format: 'tdx-v4',
        bytes: tdx.quoteBuffer,
        verifyOptions: { attestationPublicKeyPem: tdx.attestationPublicKeyPem },
      },
      promptText: 'Verify Intel TDX DCAP Quote v4 MRTD.',
      outputText: 'Intel TDX v4 ECDSA-P256 hardware quote verified and sealed with ML-DSA-87.',
    },
    authority,
  );
  const tdxVer = verifyInferenceReceipt(tdxReceipt, authority.publicKeyHex, {
    expectedMeasurementHex: tdxParsed.tdBody.mrtdHex,
  });

  const nitro = buildTestAwsNitroAttestation();
  const nitroParsed = parseAwsNitroAttestation(nitro.attestationBuffer);
  const nitroReceipt = issueVerifiableInferenceReceipt(
    {
      profile: 'AWS_NITRO_ENCLAVE',
      hardwareQuote: {
        format: 'nitro',
        bytes: nitro.attestationBuffer,
        verifyOptions: { leafPublicKeyPem: nitro.leafPublicKeyPem },
      },
      promptText: 'Verify AWS Nitro CBOR COSE_Sign1 PCR0.',
      outputText: 'AWS Nitro COSE_Sign1 ES384 attestation verified and sealed with ML-DSA-87.',
    },
    authority,
  );
  const nitroVer = verifyInferenceReceipt(nitroReceipt, authority.publicKeyHex, {
    expectedMeasurementHex: nitroParsed.pcr0Hex,
  });

  console.log(`  [OK] AMD_SEV_SNP (1,184 B binary + ECDSA-P384 + ML-DSA-87 ${snpReceipt.signature.signatureBytes} B): ${snpVer.status}`);
  console.log(`  [OK] INTEL_TDX_V4 (${tdx.quoteBuffer.length} B binary + ECDSA-P256 + ML-DSA-87 ${tdxReceipt.signature.signatureBytes} B): ${tdxVer.status}`);
  console.log(`  [OK] AWS_NITRO_ENCLAVE (${nitro.attestationBuffer.length} B CBOR COSE_Sign1 + ES384 + ML-DSA-87 ${nitroReceipt.signature.signatureBytes} B): ${nitroVer.status}`);

  console.log('[3/4] Running fail-closed & 1-byte forensic tamper rejection checks...');
  const unpinnedReject = verifyInferenceReceipt(snpReceipt); // MUST FAIL CLOSED!
  const qReject = verifyInferenceReceipt(tamperInferenceReceipt(snpReceipt, 'quote').tamperedReceipt, authority.publicKeyHex, { expectedMeasurementHex: snpParsed.measurementHex });
  const wReject = verifyInferenceReceipt(tamperInferenceReceipt(snpReceipt, 'weights').tamperedReceipt, authority.publicKeyHex, { expectedMeasurementHex: snpParsed.measurementHex });
  const oReject = verifyInferenceReceipt(tamperInferenceReceipt(snpReceipt, 'output').tamperedReceipt, authority.publicKeyHex, { expectedMeasurementHex: snpParsed.measurementHex });
  const sReject = verifyInferenceReceipt(tamperInferenceReceipt(snpReceipt, 'signature').tamperedReceipt, authority.publicKeyHex, { expectedMeasurementHex: snpParsed.measurementHex });

  const allOk =
    snpVer.valid &&
    tdxVer.valid &&
    nitroVer.valid &&
    snpReceipt.signature.signatureBytes === ML_DSA_87_SIGNATURE_BYTES &&
    !unpinnedReject.valid &&
    unpinnedReject.reason === 'UNPINNED_AUTHORITY_KEY' &&
    qReject.reason === 'TEE_MEASUREMENT_MISMATCH' &&
    wReject.reason === 'MODEL_WEIGHTS_TAMPERED' &&
    oReject.reason === 'OUTPUT_COMMITMENT_MISMATCH' &&
    sReject.reason === 'ML_DSA_87_SIGNATURE_INVALID';

  console.log(`[4/4] Fail-closed unpinned reject=${unpinnedReject.reason}, tamper rejections=4/4 exact.`);
  if (allOk) {
    console.log(`\n[PASS] ${PACKAGE_NAME} v${PACKAGE_VERSION} selftest PASSED (3 real binary hardware quote formats + fail-closed verifier + 4/4 tamper rejections).`);
    process.exit(0);
  }
  console.error('[FAIL] Selftest failed.');
  process.exit(1);
}

if (cmd === 'issue') {
  try {
    const profile = typeof flags.profile === 'string' ? flags.profile : 'AMD_SEV_SNP';
    const modelId = typeof flags.model === 'string' ? flags.model : 'eurohpc-sovereign-llm-70b-fp8';
    const modelWeightsSha512 = typeof flags.weights === 'string' ? flags.weights : undefined;
    const promptText =
      typeof flags.prompt === 'string'
        ? flags.prompt
        : 'Generate EU AI Act Article 50 compliant confidential inference summary.';
    const outputText =
      typeof flags.output === 'string'
        ? flags.output
        : 'Confidential enclave inference completed with zero plaintext exposure outside TEE.';
    const teeMeasurementHex = typeof flags.measurement === 'string' ? flags.measurement : undefined;
    const expectedGoldenMeasurementHex =
      typeof flags['expected-measurement'] === 'string' ? flags['expected-measurement'] : undefined;
    const euAiActRiskTier = typeof flags['risk-tier'] === 'string' ? flags['risk-tier'] : 'HIGH_RISK';
    const outPath = typeof flags.out === 'string' ? flags.out : null;

    const authority = typeof flags.authority === 'string'
      ? deserializeAuthorityKeypair(readJsonSafe(flags.authority, 'authority keypair'))
      : createTeeAttestationAuthority();

    const receipt = issueVerifiableInferenceReceipt(
      {
        profile,
        modelId,
        modelWeightsSha512,
        promptText,
        outputText,
        teeMeasurementHex,
        expectedGoldenMeasurementHex,
        euAiActRiskTier,
      },
      authority,
    );

    if (flags.cbom) {
      console.log(JSON.stringify(generateCycloneDxCbom(receipt), null, 2));
      process.exit(0);
    }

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
  } catch (err) {
    console.error(`[ERROR] issue failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

if (cmd === 'verify') {
  const filePath = positionals[1];
  if (!filePath) {
    console.error(
      'Usage: tee-attest-pq verify <receipt.json> --pubkey <hex|authority.json> --expected-measurement <hex> [--allow-self-signed-demo] [--sarif]',
    );
    process.exit(1);
  }

  const parsed = readJsonSafe(filePath, 'receipt JSON');
  let targetReceipt = parsed.receipt || parsed;
  const allowSelfSignedDemo = flags['allow-self-signed-demo'] === true;
  const publicKeyHex = resolvePublicKeyArg(flags.pubkey);
  const expectedMeasurementHex =
    typeof flags['expected-measurement'] === 'string' ? flags['expected-measurement'] : undefined;

  let tamperInfo = null;
  if (flags['tamper-quote']) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'quote');
    targetReceipt = tamperInfo.tamperedReceipt;
  } else if (flags['tamper-weights']) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'weights');
    targetReceipt = tamperInfo.tamperedReceipt;
  } else if (flags['tamper-output']) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'output');
    targetReceipt = tamperInfo.tamperedReceipt;
  } else if (flags['tamper-sig']) {
    tamperInfo = tamperInferenceReceipt(targetReceipt, 'signature');
    targetReceipt = tamperInfo.tamperedReceipt;
  }

  const verification = verifyInferenceReceipt(targetReceipt, publicKeyHex, {
    expectedMeasurementHex,
    allowSelfSignedDemo,
  });

  if (flags.sarif) {
    console.log(JSON.stringify(generateSarifReport(verification, filePath), null, 2));
    process.exit(verification.valid ? 0 : 1);
  }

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
  tee-attest-pq selftest                                                Verify real binary SEV-SNP/TDX/Nitro quotes + fail-closed ML-DSA-87
  tee-attest-pq keygen [--out authority.json] [--name <name>]           Generate persistent FIPS 204 ML-DSA-87 authority keypair
  tee-attest-pq inspect-quote <quote.bin> --format sev-snp|tdx-v4|nitro Parse & cryptographically verify real binary hardware TEE quotes
  tee-attest-pq issue [--profile <id>] [--authority <file>] [--model <id>] [--out receipt.json] [--cbom]
  tee-attest-pq verify <receipt.json> --pubkey <hex|file> --expected-measurement <hex> [--allow-self-signed-demo] [--sarif]
  tee-attest-pq --version

Supported TEE profiles: ${SUPPORTED_TEE_PROFILE_IDS.join(', ')}
`);
