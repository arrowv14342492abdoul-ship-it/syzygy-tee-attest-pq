import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  AMD_SEV_SNP_REPORT_BYTES,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  PACKAGE_VERSION,
  SUPPORTED_TEE_PROFILE_IDS,
  buildTestAmdSevSnpReport,
  buildTestAwsNitroAttestation,
  buildTestIntelTdxQuoteV4,
  createTeeAttestationAuthority,
  decodeCbor,
  deserializeAuthorityKeypair,
  encodeCbor,
  generateCycloneDxCbom,
  generateSarifReport,
  issueVerifiableInferenceReceipt,
  parseAmdSevSnpReport,
  parseAwsNitroAttestation,
  parseIntelTdxQuoteV4,
  serializeAuthorityKeypair,
  tamperInferenceReceipt,
  verifyAmdSevSnpReport,
  verifyAwsNitroAttestation,
  verifyHardwareTeeQuote,
  verifyInferenceReceipt,
  verifyIntelTdxQuoteV4,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(PKG_ROOT, 'bin/tee-attest-pq.mjs');

// ── 1. AMD SEV-SNP 1,184-Byte Binary Attestation Report Parser & Verifier ──

test('01. AMD SEV-SNP parser decodes exact 1,184-byte ABI v1.55 offsets (measurement, report_data, chip_id, TCB, policy)', () => {
  const { reportBuffer } = buildTestAmdSevSnpReport({
    version: 2,
    guestSvn: 7,
    vmpl: 0,
    measurementHex: 'ab'.repeat(48),
    reportDataHex: 'cd'.repeat(64),
    chipIdHex: 'ef'.repeat(64),
  });
  assert.equal(reportBuffer.length, AMD_SEV_SNP_REPORT_BYTES);
  const parsed = parseAmdSevSnpReport(reportBuffer);
  assert.equal(parsed.version, 2);
  assert.equal(parsed.guestSvn, 7);
  assert.equal(parsed.vmpl, 0);
  assert.equal(parsed.signatureAlgo, 1);
  assert.equal(parsed.policy.debugAllowed, false);
  assert.equal(parsed.measurementHex, 'ab'.repeat(48));
  assert.equal(parsed.reportDataHex, 'cd'.repeat(64));
  assert.equal(parsed.chipIdHex, 'ef'.repeat(64));
});

test('02. AMD SEV-SNP verifies real ECDSA-P384-SHA384 signature against VCEK public key', () => {
  const { reportBuffer, vcekPublicKeyPem } = buildTestAmdSevSnpReport({ measurementHex: '42'.repeat(48) });
  const ok = verifyAmdSevSnpReport(reportBuffer, { vcekPublicKeyPem, expectedMeasurementHex: '42'.repeat(48) });
  assert.equal(ok.valid, true);
  assert.equal(ok.signatureVerified, true);
});

test('03. AMD SEV-SNP rejects 1-byte tampered report body with SEV_SNP_ECDSA_P384_SIGNATURE_INVALID', () => {
  const { reportBuffer, vcekPublicKeyPem } = buildTestAmdSevSnpReport();
  const mutated = Buffer.from(reportBuffer);
  mutated[0x90] ^= 0xff; // flip 1 byte in launch measurement
  const bad = verifyAmdSevSnpReport(mutated, { vcekPublicKeyPem });
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.includes('SEV_SNP_ECDSA_P384_SIGNATURE_INVALID'));
});

test('04. AMD SEV-SNP rejects debugAllowed=true policy by default and truncated buffers', () => {
  const { reportBuffer, vcekPublicKeyPem } = buildTestAmdSevSnpReport({ debugAllowed: true });
  const res = verifyAmdSevSnpReport(reportBuffer, { vcekPublicKeyPem });
  assert.equal(res.valid, false);
  assert.ok(res.errors.includes('SEV_SNP_DEBUG_POLICY_FORBIDDEN'));
  assert.throws(() => parseAmdSevSnpReport(Buffer.alloc(512)));
});

test('05. AMD SEV-SNP rejects missing VCEK key when requireSignatureVerification is default true', () => {
  const { reportBuffer } = buildTestAmdSevSnpReport();
  const res = verifyAmdSevSnpReport(reportBuffer);
  assert.equal(res.valid, false);
  assert.ok(res.errors.includes('SEV_SNP_VCEK_KEY_REQUIRED'));
});

// ── 2. Intel TDX 1.5 DCAP Quote v4 Binary Parser & Verifier ──

test('06. Intel TDX v4 parser decodes 48 B header + 584 B TD body (MRTD, RTMR0..3, REPORTDATA)', () => {
  const { quoteBuffer } = buildTestIntelTdxQuoteV4({
    mrtdHex: '19'.repeat(48),
    rtmr0Hex: '29'.repeat(48),
    reportDataHex: '39'.repeat(64),
  });
  const parsed = parseIntelTdxQuoteV4(quoteBuffer);
  assert.equal(parsed.header.version, 4);
  assert.equal(parsed.header.attKeyType, 2);
  assert.equal(parsed.header.isTdxTee, true);
  assert.equal(parsed.tdBody.debugEnabled, false);
  assert.equal(parsed.tdBody.mrtdHex, '19'.repeat(48));
  assert.equal(parsed.tdBody.rtmr0Hex, '29'.repeat(48));
  assert.equal(parsed.tdBody.reportDataHex, '39'.repeat(64));
});

test('07. Intel TDX v4 verifies real ECDSA-P256-SHA256 signature against pinned attestation key', () => {
  const { quoteBuffer, attestationPublicKeyPem } = buildTestIntelTdxQuoteV4({ mrtdHex: '7a'.repeat(48) });
  const ok = verifyIntelTdxQuoteV4(quoteBuffer, { attestationPublicKeyPem, expectedMrtdHex: '7a'.repeat(48) });
  assert.equal(ok.valid, true);
  assert.equal(ok.signatureVerified, true);
});

test('08. Intel TDX v4 rejects 1-byte MRTD tamper, debug TD bit, and truncated quotes', () => {
  const { quoteBuffer, attestationPublicKeyPem } = buildTestIntelTdxQuoteV4();
  const mutated = Buffer.from(quoteBuffer);
  mutated[48 + 136] ^= 0x01; // flip 1 bit in MRTD
  const badSig = verifyIntelTdxQuoteV4(mutated, { attestationPublicKeyPem });
  assert.equal(badSig.valid, false);
  assert.ok(badSig.errors.includes('TDX_ECDSA_P256_SIGNATURE_INVALID'));

  const dbg = buildTestIntelTdxQuoteV4({ debugEnabled: true });
  const badDbg = verifyIntelTdxQuoteV4(dbg.quoteBuffer, { attestationPublicKeyPem: dbg.attestationPublicKeyPem });
  assert.equal(badDbg.valid, false);
  assert.ok(badDbg.errors.includes('TDX_DEBUG_TD_FORBIDDEN'));

  assert.throws(() => parseIntelTdxQuoteV4(Buffer.alloc(300)));
});

// ── 3. AWS Nitro Enclave CBOR COSE_Sign1 Attestation Parser & Verifier ──

test('09. Zero-dep RFC 8949 CBOR encoder/decoder roundtrips nested maps/arrays/bstrs and rejects deeply nested CBOR bombs', () => {
  const roundtrip = decodeCbor(encodeCbor({ module_id: 'enclave-1', pcrs: new Map([[0, Buffer.from([1, 2, 3])]]), ok: true }));
  assert.equal(roundtrip.get('module_id'), 'enclave-1');
  assert.equal(roundtrip.get('ok'), true);
  assert.deepEqual(roundtrip.get('pcrs').get(0), Buffer.from([1, 2, 3]));

  // Construct a 40-deep nested CBOR array (> MAX_CBOR_DEPTH 32)
  const bomb = Buffer.concat([Buffer.alloc(40, 0x81), Buffer.from([0x00])]);
  assert.throws(() => decodeCbor(bomb), /max nesting depth/i);
});

test('10. AWS Nitro CBOR COSE_Sign1 parser extracts module_id, digest, timestamp, PCR0..2, nonce & verifies ES384 signature', () => {
  const { attestationBuffer, leafPublicKeyPem } = buildTestAwsNitroAttestation({
    moduleId: 'i-0abcd1234-enc01',
    pcr0Hex: '5a'.repeat(48),
    nonceHex: 'd1'.repeat(32),
  });
  const parsed = parseAwsNitroAttestation(attestationBuffer);
  assert.equal(parsed.coseTag, 18);
  assert.equal(parsed.coseAlgName, 'ES384');
  assert.equal(parsed.moduleId, 'i-0abcd1234-enc01');
  assert.equal(parsed.pcr0Hex, '5a'.repeat(48));

  const ver = verifyAwsNitroAttestation(attestationBuffer, {
    leafPublicKeyPem,
    expectedPcr0Hex: '5a'.repeat(48),
    expectedNonceHex: 'd1'.repeat(32),
  });
  assert.equal(ver.valid, true);
  assert.equal(ver.signatureVerified, true);
});

test('11. AWS Nitro verifier rejects 1-byte COSE_Sign1 signature tamper and wrong PCR0', () => {
  const { attestationBuffer, leafPublicKeyPem } = buildTestAwsNitroAttestation({ pcr0Hex: 'aa'.repeat(48) });
  const badPcr = verifyAwsNitroAttestation(attestationBuffer, {
    leafPublicKeyPem,
    expectedPcr0Hex: 'bb'.repeat(48),
  });
  assert.equal(badPcr.valid, false);
  assert.ok(badPcr.errors.includes('NITRO_PCR0_MISMATCH'));

  const mutated = Buffer.from(attestationBuffer);
  mutated[mutated.length - 1] ^= 0xff;
  const badSig = verifyAwsNitroAttestation(mutated, { leafPublicKeyPem });
  assert.equal(badSig.valid, false);
  assert.ok(badSig.errors.includes('NITRO_COSE_SIGN1_SIGNATURE_INVALID'));
});

test('12. Unified verifyHardwareTeeQuote dispatches sev-snp, tdx-v4, nitro and rejects unknown formats', () => {
  const snp = buildTestAmdSevSnpReport();
  const tdx = buildTestIntelTdxQuoteV4();
  const nitro = buildTestAwsNitroAttestation();
  assert.equal(verifyHardwareTeeQuote('sev-snp', snp.reportBuffer, { vcekPublicKeyPem: snp.vcekPublicKeyPem }).valid, true);
  assert.equal(verifyHardwareTeeQuote('tdx-v4', tdx.quoteBuffer, { attestationPublicKeyPem: tdx.attestationPublicKeyPem }).valid, true);
  assert.equal(verifyHardwareTeeQuote('nitro', nitro.attestationBuffer, { leafPublicKeyPem: nitro.leafPublicKeyPem }).valid, true);
  assert.throws(() => verifyHardwareTeeQuote('unknown-tee', Buffer.alloc(16)));
});

// ── 4. P0 Fail-Closed Verifier, Complete Field Signing & Honest Semantics ──

test('13. Authority keygen & serialization preserve exact FIPS 204 ML-DSA-87 dimensions', () => {
  const auth = createTeeAttestationAuthority({ seedHex: '01'.repeat(32) });
  assert.equal(auth.publicKey.length, ML_DSA_87_PUBLIC_KEY_BYTES);
  assert.equal(auth.secretKey.length, ML_DSA_87_SECRET_KEY_BYTES);
  const restored = deserializeAuthorityKeypair(serializeAuthorityKeypair(auth));
  assert.equal(restored.publicKeyHex, auth.publicKeyHex);
  assert.equal(restored.secretKeyHex, auth.secretKeyHex);
});

test('14. P0 FIX: Self-signed laptop forgery FAILS CLOSED with UNPINNED_AUTHORITY_KEY & UNPINNED_GOLDEN_MEASUREMENT', () => {
  const attacker = createTeeAttestationAuthority({ name: 'Laptop Forger' });
  const fake = issueVerifiableInferenceReceipt(
    {
      profile: 'NVIDIA_BLACKWELL_CC',
      teeMeasurementHex: '00'.repeat(64),
      promptText: 'secret',
      outputText: 'forged without any GPU',
    },
    attacker,
  );
  // Missing pubkey -> MUST FAIL CLOSED
  const noPub = verifyInferenceReceipt(fake);
  assert.equal(noPub.valid, false);
  assert.equal(noPub.reason, 'UNPINNED_AUTHORITY_KEY');

  // Providing attacker pubkey without pinned golden measurement -> STILL FAILS CLOSED
  const noGolden = verifyInferenceReceipt(fake, attacker.publicKeyHex);
  assert.equal(noGolden.valid, false);
  assert.equal(noGolden.reason, 'UNPINNED_GOLDEN_MEASUREMENT');

  // Only explicit allowSelfSignedDemo: true permits offline demo verification
  const demo = verifyInferenceReceipt(fake, attacker.publicKeyHex, { allowSelfSignedDemo: true });
  assert.equal(demo.valid, true);
});

test('15. End-to-end receipt issuance binding REAL binary AMD SEV-SNP quote verifies with pinned authority & measurement', () => {
  const auth = createTeeAttestationAuthority();
  const snp = buildTestAmdSevSnpReport({ measurementHex: '55'.repeat(48) });
  const receipt = issueVerifiableInferenceReceipt(
    {
      profile: 'AMD_SEV_SNP',
      hardwareQuote: {
        format: 'sev-snp',
        bytes: snp.reportBuffer,
        verifyOptions: { vcekPublicKeyPem: snp.vcekPublicKeyPem },
      },
      promptText: 'Audit clinical trial cohort.',
      outputText: 'Verified SEV-SNP confidential output.',
    },
    auth,
  );
  assert.equal(receipt.hardwareAttestation.hardwareQuoteVerified, true);
  assert.equal(receipt.hardwareAttestation.hardwareQuoteFormat, 'AMD_SEV_SNP_REPORT_V1_55');
  assert.equal(receipt.hardwareAttestation.teeMeasurementHex, '55'.repeat(48));
  assert.equal(receipt.signature.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);

  const ver = verifyInferenceReceipt(receipt, auth.publicKeyHex, { expectedMeasurementHex: '55'.repeat(48) });
  assert.equal(ver.valid, true);
  assert.equal(ver.reason, 'VALID');
});

test('16. End-to-end receipt issuance binding REAL binary Intel TDX v4 & AWS Nitro quotes', () => {
  const auth = createTeeAttestationAuthority();
  const tdx = buildTestIntelTdxQuoteV4({ mrtdHex: '66'.repeat(48) });
  const rTdx = issueVerifiableInferenceReceipt(
    {
      profile: 'INTEL_TDX_V4',
      hardwareQuote: { format: 'tdx-v4', bytes: tdx.quoteBuffer, verifyOptions: { attestationPublicKeyPem: tdx.attestationPublicKeyPem } },
      promptText: 'TDX prompt',
      outputText: 'TDX output',
    },
    auth,
  );
  assert.equal(verifyInferenceReceipt(rTdx, auth.publicKeyHex, { expectedMeasurementHex: '66'.repeat(48) }).valid, true);

  const nitro = buildTestAwsNitroAttestation({ pcr0Hex: '77'.repeat(48) });
  const rNitro = issueVerifiableInferenceReceipt(
    {
      profile: 'AWS_NITRO_ENCLAVE',
      hardwareQuote: { format: 'nitro', bytes: nitro.attestationBuffer, verifyOptions: { leafPublicKeyPem: nitro.leafPublicKeyPem } },
      promptText: 'Nitro prompt',
      outputText: 'Nitro output',
    },
    auth,
  );
  assert.equal(verifyInferenceReceipt(rNitro, auth.publicKeyHex, { expectedMeasurementHex: '77'.repeat(48) }).valid, true);
});

test('17. Issuing receipt with tampered binary hardware quote throws immediately before signing', () => {
  const auth = createTeeAttestationAuthority();
  const snp = buildTestAmdSevSnpReport();
  snp.reportBuffer[0x90] ^= 0x01;
  assert.throws(() =>
    issueVerifiableInferenceReceipt(
      {
        profile: 'AMD_SEV_SNP',
        hardwareQuote: { format: 'sev-snp', bytes: snp.reportBuffer, verifyOptions: { vcekPublicKeyPem: snp.vcekPublicKeyPem } },
        promptText: 'p',
        outputText: 'o',
      },
      auth,
    ),
  );
});

test('18. P1 FIX: Mutating previously unsigned fields (architecture, teeEngine, digitalSourceType, payloadDualDigest, authorityId) is REJECTED', () => {
  const auth = createTeeAttestationAuthority();
  const meas = '88'.repeat(48);
  const receipt = issueVerifiableInferenceReceipt(
    { profile: 'AMD_SEV_SNP', teeMeasurementHex: meas, expectedGoldenMeasurementHex: meas, promptText: 'p', outputText: 'o' },
    auth,
  );

  for (const mutate of [
    (r) => { r.hardwareAttestation.architecture = 'FORGED_ARCH'; },
    (r) => { r.hardwareAttestation.teeEngine = 'FORGED_ENGINE'; },
    (r) => { r.provenanceMetadata.digitalSourceType = 'FORGED_DST'; },
    (r) => { r.signature.payloadDualDigest.combinedHex = '00'.repeat(128); },
    (r) => { r.signature.authorityId = 'evil-attester'; },
  ]) {
    const clone = JSON.parse(JSON.stringify(receipt));
    mutate(clone);
    const v = verifyInferenceReceipt(clone, auth.publicKeyHex, { expectedMeasurementHex: meas });
    assert.equal(v.valid, false, 'Mutated metadata field MUST invalidate receipt');
  }
});

test('19. P1 FIX: Freshness check rejects expired or future-dated receipts', () => {
  const auth = createTeeAttestationAuthority();
  const meas = '99'.repeat(48);
  const oldReceipt = issueVerifiableInferenceReceipt(
    {
      profile: 'AMD_SEV_SNP',
      teeMeasurementHex: meas,
      issuedAtIso: '2020-01-01T00:00:00.000Z',
      promptText: 'p',
      outputText: 'o',
    },
    auth,
  );
  const res = verifyInferenceReceipt(oldReceipt, auth.publicKeyHex, { expectedMeasurementHex: meas, maxAgeSec: 3600 });
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'RECEIPT_EXPIRED_OR_FUTURE_DATED');
});

test('20. Honest naming: receipt exposes outputDigestSpotCheck & JSON provenanceMetadata (no fake JUMBF/GPU-logit claims)', () => {
  const auth = createTeeAttestationAuthority();
  const r = issueVerifiableInferenceReceipt({ profile: 'AMD_SEV_SNP', promptText: 'p', outputText: 'hello world test' }, auth);
  assert.equal(r.outputDigestSpotCheck.scheme, 'SYZ-OUTPUT-TOKEN-SPOTCHECK-V1');
  assert.match(r.outputDigestSpotCheck.scopeNote, /does NOT inspect or prove GPU forward-pass logits/i);
  assert.equal(r.provenanceMetadata.format, 'SYZ-JSON-PROVENANCE-ENVELOPE-V1');
  assert.match(r.provenanceMetadata.c2paAssertionSpecNote, /not a binary JUMBF box/i);
});

test('21. 1-byte forensic tamper checks return exact reason codes (quote, weights, output, signature)', () => {
  const auth = createTeeAttestationAuthority();
  const meas = 'aa'.repeat(48);
  const r = issueVerifiableInferenceReceipt({ profile: 'AMD_SEV_SNP', teeMeasurementHex: meas, promptText: 'p', outputText: 'valid output.' }, auth);
  assert.equal(verifyInferenceReceipt(tamperInferenceReceipt(r, 'quote').tamperedReceipt, auth.publicKeyHex, { expectedMeasurementHex: meas }).reason, 'TEE_MEASUREMENT_MISMATCH');
  assert.equal(verifyInferenceReceipt(tamperInferenceReceipt(r, 'weights').tamperedReceipt, auth.publicKeyHex, { expectedMeasurementHex: meas }).reason, 'MODEL_WEIGHTS_TAMPERED');
  assert.equal(verifyInferenceReceipt(tamperInferenceReceipt(r, 'output').tamperedReceipt, auth.publicKeyHex, { expectedMeasurementHex: meas }).reason, 'OUTPUT_COMMITMENT_MISMATCH');
  assert.equal(verifyInferenceReceipt(tamperInferenceReceipt(r, 'signature').tamperedReceipt, auth.publicKeyHex, { expectedMeasurementHex: meas }).reason, 'ML_DSA_87_SIGNATURE_INVALID');
});

test('22. Wrong authority public key is rejected with ML_DSA_87_SIGNATURE_INVALID', () => {
  const authA = createTeeAttestationAuthority();
  const authB = createTeeAttestationAuthority();
  const meas = 'bb'.repeat(48);
  const r = issueVerifiableInferenceReceipt({ profile: 'AMD_SEV_SNP', teeMeasurementHex: meas, promptText: 'p', outputText: 'o' }, authA);
  const v = verifyInferenceReceipt(r, authB.publicKeyHex, { expectedMeasurementHex: meas });
  assert.equal(v.valid, false);
  assert.equal(v.reason, 'ML_DSA_87_SIGNATURE_INVALID');
});

test('23. SARIF 2.1.0 & CycloneDX 1.6 CBOM exporters emit valid schema payloads', () => {
  const auth = createTeeAttestationAuthority();
  const meas = 'cc'.repeat(48);
  const r = issueVerifiableInferenceReceipt({ profile: 'AMD_SEV_SNP', teeMeasurementHex: meas, promptText: 'p', outputText: 'o' }, auth);
  const okVer = verifyInferenceReceipt(r, auth.publicKeyHex, { expectedMeasurementHex: meas });
  const sarifOk = generateSarifReport(okVer, 'r.json');
  assert.equal(sarifOk.version, '2.1.0');
  assert.equal(sarifOk.runs[0].results.length, 0);

  const badVer = verifyInferenceReceipt(r);
  const sarifBad = generateSarifReport(badVer, 'r.json');
  assert.equal(sarifBad.runs[0].results[0].ruleId, 'UNPINNED_AUTHORITY_KEY');

  const cbom = generateCycloneDxCbom(r);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.components.some((c) => c.name === 'ML-DSA-87'));
});

test('24. All 6 supported TEE profiles issue & verify cleanly with pinned keys', () => {
  const auth = createTeeAttestationAuthority();
  assert.equal(SUPPORTED_TEE_PROFILE_IDS.length, 6);
  for (const profile of SUPPORTED_TEE_PROFILE_IDS) {
    const meas = 'dd'.repeat(48);
    const r = issueVerifiableInferenceReceipt({ profile, teeMeasurementHex: meas, promptText: 'p', outputText: 'o' }, auth);
    const v = verifyInferenceReceipt(r, auth.publicKeyHex, { expectedMeasurementHex: meas });
    assert.equal(v.valid, true, `Profile ${profile} failed`);
  }
});

// ── 5. CLI End-to-End Tests (--flag=value, keygen, inspect-quote, fail-closed verify, SARIF, CBOM) ──

test('25. P1 FIX: CLI parses --profile=NVIDIA_BLACKWELL_CC (= syntax previously silently ignored!)', () => {
  const out = execFileSync(process.execPath, [BIN_PATH, 'issue', '--profile=NVIDIA_BLACKWELL_CC', '--quiet'], { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assert.equal(parsed.receipt.hardwareAttestation.profileId, 'NVIDIA_BLACKWELL_CC');
});

test('26. CLI keygen -> issue --authority -> fail-closed verify -> verify --pubkey --expected-measurement --sarif', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-tee-v11-'));
  try {
    const authPath = path.join(tmpDir, 'auth.json');
    const rcptPath = path.join(tmpDir, 'rcpt.json');
    const meas = 'ee'.repeat(48);
    execFileSync(process.execPath, [BIN_PATH, 'keygen', '--out', authPath, '--quiet']);
    execFileSync(process.execPath, [BIN_PATH, 'issue', '--profile', 'AMD_SEV_SNP', '--authority', authPath, '--measurement', meas, '--out', rcptPath, '--quiet']);

    // Verify WITHOUT --pubkey MUST fail closed (exit 1)
    assert.throws(() => execFileSync(process.execPath, [BIN_PATH, 'verify', rcptPath, '--quiet'], { stdio: 'pipe' }));

    // Verify WITH pinned --pubkey & --expected-measurement passes and emits valid SARIF 2.1.0
    const sarifOut = execFileSync(
      process.execPath,
      [BIN_PATH, 'verify', rcptPath, '--pubkey', authPath, '--expected-measurement', meas, '--sarif', '--quiet'],
      { encoding: 'utf8' },
    );
    const sarif = JSON.parse(sarifOut);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('27. CLI inspect-quote verifies real binary AMD SEV-SNP & Intel TDX v4 quote files on disk', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-quote-cli-'));
  try {
    const snp = buildTestAmdSevSnpReport();
    const qPath = path.join(tmpDir, 'snp.bin');
    const kPath = path.join(tmpDir, 'vcek.pem');
    fs.writeFileSync(qPath, snp.reportBuffer);
    fs.writeFileSync(kPath, snp.vcekPublicKeyPem);
    const out = execFileSync(
      process.execPath,
      [BIN_PATH, 'inspect-quote', qPath, '--format', 'sev-snp', '--vcek-pub', kPath, '--quiet'],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.signatureVerified, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('28. CLI issue --cbom and --version work cleanly', () => {
  const ver = execFileSync(process.execPath, [BIN_PATH, '--version', '--quiet'], { encoding: 'utf8' }).trim();
  assert.equal(ver, PACKAGE_VERSION);
  const cbom = JSON.parse(execFileSync(process.execPath, [BIN_PATH, 'issue', '--cbom', '--quiet'], { encoding: 'utf8' }));
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
});

test('29. CLI selftest executes cleanly and exits 0', () => {
  const out = execFileSync(process.execPath, [BIN_PATH, 'selftest', '--quiet'], { encoding: 'utf8' });
  assert.match(out, /selftest PASSED/);
});

test('30. Supply-chain, SKU & packaging hygiene: deps=1, fixed syz-airs-agent-starter-mo (€399/mo), action.yml exists, zero bare npx', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '1.1.0');
  assert.deepEqual(Object.keys(pkg.dependencies), ['@noble/post-quantum']);
  assert.equal(fs.existsSync(path.join(PKG_ROOT, 'action.yml')), true);
  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  const cli = fs.readFileSync(BIN_PATH, 'utf8');
  assert.ok(readme.includes('syz-airs-agent-starter-mo'));
  assert.ok(cli.includes('syz-airs-agent-starter-mo'));
  assert.equal(readme.includes('syz-airs-mcp-starter-mo'), false);
  assert.equal(cli.includes('syz-airs-mcp-starter-mo'), false);
  assert.ok(readme.includes('€399/mo'));
  assert.equal(/\bnpx\b/i.test(readme), false);
});
