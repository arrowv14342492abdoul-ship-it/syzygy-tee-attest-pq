/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real Zero-External-Dependency Binary Hardware TEE Attestation Quote Parsers & Verifiers:
 *  1. AMD SEV-SNP 1,184-byte Binary Attestation Report (ABI v1.55, ECDSA-P384-SHA384 + VCEK/ASK/ARK chain)
 *  2. Intel TDX 1.5 DCAP TD Quote v4 (48 B Header + 584 B TD Body + ECDSA-P256-SHA256 signature)
 *  3. AWS Nitro Enclave RFC 8949 CBOR + RFC 9052 COSE_Sign1 (module_id, digest, timestamp, PCR0..15, X.509 chain)
 */

import crypto from 'node:crypto';

export const AMD_SEV_SNP_REPORT_BYTES = 1184;
export const INTEL_TDX_V4_HEADER_BYTES = 48;
export const INTEL_TDX_V4_BODY_BYTES = 584;
export const INTEL_TDX_TEE_TYPE = 0x00000081;

// ============================================================================
// ASN.1 DER ECDSA Helpers (Raw (r,s) <-> DER for P-256 and P-384)
// ============================================================================

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derIntFromBigEndian(buf) {
  let i = 0;
  while (i < buf.length - 1 && buf[i] === 0) i += 1;
  let trimmed = buf.subarray(i);
  if (trimmed[0] & 0x80) {
    trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
  }
  return Buffer.concat([Buffer.from([0x02]), derLen(trimmed.length), trimmed]);
}

export function rawRsToDerEcdsa(rBigEndian, sBigEndian) {
  const rDer = derIntFromBigEndian(rBigEndian);
  const sDer = derIntFromBigEndian(sBigEndian);
  const seqBody = Buffer.concat([rDer, sDer]);
  return Buffer.concat([Buffer.from([0x30]), derLen(seqBody.length), seqBody]);
}

function derEcdsaToRawRs(derBuf, coordBytes) {
  if (derBuf[0] !== 0x30) throw new Error('Invalid DER ECDSA sequence');
  let pos = 2;
  if (derBuf[1] & 0x80) pos = 2 + (derBuf[1] & 0x7f);
  if (derBuf[pos] !== 0x02) throw new Error('Missing DER r integer');
  const rLen = derBuf[pos + 1];
  const rRaw = derBuf.subarray(pos + 2, pos + 2 + rLen);
  pos = pos + 2 + rLen;
  if (derBuf[pos] !== 0x02) throw new Error('Missing DER s integer');
  const sLen = derBuf[pos + 1];
  const sRaw = derBuf.subarray(pos + 2, pos + 2 + sLen);

  const normalize = (buf) => {
    let start = 0;
    while (start < buf.length && buf[start] === 0) start += 1;
    const stripped = buf.subarray(start);
    if (stripped.length > coordBytes) throw new Error('ECDSA coordinate overflow');
    const padded = Buffer.alloc(coordBytes);
    stripped.copy(padded, coordBytes - stripped.length);
    return padded;
  };
  return { r: normalize(rRaw), s: normalize(sRaw) };
}

function reverseBytes(buf) {
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i += 1) {
    out[i] = buf[buf.length - 1 - i];
  }
  return out;
}

function buildP256SpkiFromRawXY(raw64) {
  // ASN.1 SPKI header for uncompressed EC P-256 public key (65 B: 0x04 || X || Y)
  const spkiPrefix = Buffer.from(
    '3059301306072a8648ce3d020106082a8648ce3d03010703420004',
    'hex',
  );
  return crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, raw64]),
    format: 'der',
    type: 'spki',
  });
}

// ============================================================================
// 1. AMD SEV-SNP 1,184-Byte Binary Attestation Report Parser & Verifier
// ============================================================================

export function parseAmdSevSnpReport(inputBuf) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  if (buf.length < AMD_SEV_SNP_REPORT_BYTES) {
    throw new Error(
      `AMD SEV-SNP attestation report must be at least ${AMD_SEV_SNP_REPORT_BYTES} bytes (received ${buf.length} bytes).`,
    );
  }

  const version = buf.readUInt32LE(0x00);
  const guestSvn = buf.readUInt32LE(0x04);
  const policyRaw = buf.readBigUInt64LE(0x08);
  const familyIdHex = buf.subarray(0x10, 0x20).toString('hex');
  const imageIdHex = buf.subarray(0x20, 0x30).toString('hex');
  const vmpl = buf.readUInt32LE(0x30);
  const signatureAlgo = buf.readUInt32LE(0x34);
  const currentTcbRaw = buf.readBigUInt64LE(0x38);
  const platformInfoRaw = buf.readBigUInt64LE(0x40);
  const authorKeyEn = buf.readUInt32LE(0x48);
  const reportDataHex = buf.subarray(0x50, 0x90).toString('hex');
  const measurementHex = buf.subarray(0x90, 0xc0).toString('hex');
  const hostDataHex = buf.subarray(0xc0, 0xe0).toString('hex');
  const idKeyDigestHex = buf.subarray(0xe0, 0x110).toString('hex');
  const authorKeyDigestHex = buf.subarray(0x110, 0x140).toString('hex');
  const reportIdHex = buf.subarray(0x140, 0x160).toString('hex');
  const reportIdMaHex = buf.subarray(0x160, 0x180).toString('hex');
  const reportedTcbRaw = buf.readBigUInt64LE(0x180);
  const chipIdHex = buf.subarray(0x1a0, 0x1e0).toString('hex');

  // Signature block at 0x2A0 (512 B): r (72 B LE, P-384 uses first 48 B) + s (72 B LE @ 0x2E8)
  const sigRLe = buf.subarray(0x2a0, 0x2d0);
  const sigSLe = buf.subarray(0x2e8, 0x318);
  const sigRBe = reverseBytes(sigRLe);
  const sigSBe = reverseBytes(sigSLe);

  const policy = {
    rawHex: `0x${policyRaw.toString(16).padStart(16, '0')}`,
    abiMinor: Number(policyRaw & 0xffn),
    abiMajor: Number((policyRaw >> 8n) & 0xffn),
    smtAllowed: Boolean((policyRaw >> 16n) & 1n),
    migrateMaAllowed: Boolean((policyRaw >> 18n) & 1n),
    debugAllowed: Boolean((policyRaw >> 19n) & 1n),
    singleSocket: Boolean((policyRaw >> 20n) & 1n),
  };

  const decodeTcb = (v) => ({
    rawHex: `0x${v.toString(16).padStart(16, '0')}`,
    bootLoader: Number(v & 0xffn),
    tee: Number((v >> 8n) & 0xffn),
    snp: Number((v >> 48n) & 0xffn),
    microcode: Number((v >> 56n) & 0xffn),
  });

  const platformInfo = {
    rawHex: `0x${platformInfoRaw.toString(16).padStart(16, '0')}`,
    smtEnabled: Boolean(platformInfoRaw & 1n),
    tsmeEnabled: Boolean((platformInfoRaw >> 1n) & 1n),
    eccEnabled: Boolean((platformInfoRaw >> 2n) & 1n),
    raplDisabled: Boolean((platformInfoRaw >> 3n) & 1n),
    ciphertextHidingEnabled: Boolean((platformInfoRaw >> 4n) & 1n),
  };

  return {
    format: 'AMD_SEV_SNP_REPORT_V1_55',
    reportBytes: buf.length,
    version,
    guestSvn,
    policy,
    familyIdHex,
    imageIdHex,
    vmpl,
    signatureAlgo,
    signatureAlgoName: signatureAlgo === 1 ? 'ECDSA_P384_WITH_SHA384' : `UNKNOWN_${signatureAlgo}`,
    currentTcb: decodeTcb(currentTcbRaw),
    reportedTcb: decodeTcb(reportedTcbRaw),
    platformInfo,
    authorKeyEn,
    reportDataHex,
    measurementHex, // 48-byte (96 hex chars) launch measurement
    hostDataHex,
    idKeyDigestHex,
    authorKeyDigestHex,
    reportIdHex,
    reportIdMaHex,
    chipIdHex,
    signature: {
      rHexBigEndian: sigRBe.toString('hex'),
      sHexBigEndian: sigSBe.toString('hex'),
    },
    signedBodyByteLength: 0x2a0,
  };
}

export function verifyAmdSevSnpReport(inputBuf, options = {}) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  const parsed = parseAmdSevSnpReport(buf);
  const errors = [];

  if (parsed.version < 2 || parsed.version > 3) {
    errors.push(`UNSUPPORTED_SEV_SNP_VERSION:${parsed.version}`);
  }
  if (parsed.signatureAlgo !== 1) {
    errors.push(`UNSUPPORTED_SEV_SNP_SIG_ALGO:${parsed.signatureAlgo}`);
  }
  if (parsed.policy.debugAllowed && options.allowDebug !== true) {
    errors.push('SEV_SNP_DEBUG_POLICY_FORBIDDEN');
  }
  if (options.expectedMeasurementHex) {
    const exp = String(options.expectedMeasurementHex).trim().toLowerCase().replace(/^0x/, '');
    if (exp !== parsed.measurementHex) {
      errors.push('SEV_SNP_MEASUREMENT_MISMATCH');
    }
  }
  if (options.expectedReportDataHex) {
    const exp = String(options.expectedReportDataHex).trim().toLowerCase().replace(/^0x/, '');
    if (!parsed.reportDataHex.startsWith(exp)) {
      errors.push('SEV_SNP_REPORT_DATA_MISMATCH');
    }
  }

  let signatureVerified = false;
  let certChainVerified = null;

  if (options.vcekCertPem || options.vcekPublicKeyPem) {
    const pubKey = options.vcekCertPem
      ? new crypto.X509Certificate(options.vcekCertPem).publicKey
      : crypto.createPublicKey(options.vcekPublicKeyPem);
    const derSig = rawRsToDerEcdsa(
      Buffer.from(parsed.signature.rHexBigEndian, 'hex'),
      Buffer.from(parsed.signature.sHexBigEndian, 'hex'),
    );
    signatureVerified = crypto.verify('sha384', buf.subarray(0, 0x2a0), pubKey, derSig);
    if (!signatureVerified) {
      errors.push('SEV_SNP_ECDSA_P384_SIGNATURE_INVALID');
    }
    if (options.vcekCertPem && options.askCertPem) {
      const vcek = new crypto.X509Certificate(options.vcekCertPem);
      const ask = new crypto.X509Certificate(options.askCertPem);
      const vcekByAsk = vcek.verify(ask.publicKey);
      let askByArk = true;
      if (options.arkCertPem) {
        const ark = new crypto.X509Certificate(options.arkCertPem);
        askByArk = ask.verify(ark.publicKey) && ark.verify(ark.publicKey);
      }
      certChainVerified = vcekByAsk && askByArk;
      if (!certChainVerified) {
        errors.push('SEV_SNP_CERT_CHAIN_INVALID');
      }
    }
  } else if (options.requireSignatureVerification !== false) {
    errors.push('SEV_SNP_VCEK_KEY_REQUIRED');
  }

  return {
    valid: errors.length === 0,
    format: parsed.format,
    signatureVerified,
    certChainVerified,
    errors,
    parsed,
  };
}

/**
 * Builds a spec-compliant 1,184-byte AMD SEV-SNP binary attestation report signed
 * with a real ECDSA P-384 / SHA-384 key (for deterministic tests & hardware fixtures).
 */
export function buildTestAmdSevSnpReport(options = {}) {
  const buf = Buffer.alloc(AMD_SEV_SNP_REPORT_BYTES, 0);
  buf.writeUInt32LE(Number(options.version ?? 2), 0x00);
  buf.writeUInt32LE(Number(options.guestSvn ?? 1), 0x04);
  const debugBit = options.debugAllowed ? (1n << 19n) : 0n;
  const policyVal = BigInt(options.policy ?? (0x30000n | debugBit)); // ABI 0.0, SMT=1, RSVD=1
  buf.writeBigUInt64LE(policyVal, 0x08);
  Buffer.from(options.familyIdHex || '11'.repeat(16), 'hex').copy(buf, 0x10, 0, 16);
  Buffer.from(options.imageIdHex || '22'.repeat(16), 'hex').copy(buf, 0x20, 0, 16);
  buf.writeUInt32LE(Number(options.vmpl ?? 0), 0x30);
  buf.writeUInt32LE(1, 0x34); // ECDSA_P384_WITH_SHA384
  buf.writeBigUInt64LE(0x0300000000000004n, 0x38); // current_tcb
  buf.writeBigUInt64LE(0x0000000000000017n, 0x40); // platform_info (SMT+TSME+ECC+CiphertextHiding)
  Buffer.from(options.reportDataHex || 'aa'.repeat(64), 'hex').copy(buf, 0x50, 0, 64);
  Buffer.from(options.measurementHex || '33'.repeat(48), 'hex').copy(buf, 0x90, 0, 48);
  Buffer.from(options.hostDataHex || '44'.repeat(32), 'hex').copy(buf, 0xc0, 0, 32);
  Buffer.from(options.chipIdHex || '55'.repeat(64), 'hex').copy(buf, 0x1a0, 0, 64);

  const kp = options.privateKey
    ? { privateKey: options.privateKey, publicKey: crypto.createPublicKey(options.privateKey) }
    : crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });

  const derSig = crypto.sign('sha384', buf.subarray(0, 0x2a0), kp.privateKey);
  const { r, s } = derEcdsaToRawRs(derSig, 48);
  reverseBytes(r).copy(buf, 0x2a0);
  reverseBytes(s).copy(buf, 0x2e8);

  return {
    reportBuffer: buf,
    vcekPublicKeyPem: kp.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

// ============================================================================
// 2. Intel TDX 1.5 DCAP TD Quote v4 Binary Parser & Verifier
// ============================================================================

export function parseIntelTdxQuoteV4(inputBuf) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  const minBytes = INTEL_TDX_V4_HEADER_BYTES + INTEL_TDX_V4_BODY_BYTES + 4; // 636 B
  if (buf.length < minBytes) {
    throw new Error(`Intel TDX Quote v4 must be at least ${minBytes} bytes (received ${buf.length} bytes).`);
  }

  const version = buf.readUInt16LE(0);
  const attKeyType = buf.readUInt16LE(2);
  const teeType = buf.readUInt32LE(4);
  const qeSvn = buf.readUInt16LE(8);
  const pceSvn = buf.readUInt16LE(10);
  const qeVendorIdHex = buf.subarray(12, 28).toString('hex');
  const userDataHex = buf.subarray(28, 48).toString('hex');

  const body = buf.subarray(48, 48 + INTEL_TDX_V4_BODY_BYTES);
  const teeTcbSvnHex = body.subarray(0, 16).toString('hex');
  const mrSeamHex = body.subarray(16, 64).toString('hex');
  const mrSignerSeamHex = body.subarray(64, 112).toString('hex');
  const seamAttributesHex = body.subarray(112, 120).toString('hex');
  const tdAttributesBuf = body.subarray(120, 128);
  const tdAttributesHex = tdAttributesBuf.toString('hex');
  const debugEnabled = Boolean(tdAttributesBuf[0] & 0x01);
  const xfamHex = body.subarray(128, 136).toString('hex');
  const mrtdHex = body.subarray(136, 184).toString('hex');
  const mrConfigIdHex = body.subarray(184, 232).toString('hex');
  const mrOwnerHex = body.subarray(232, 280).toString('hex');
  const mrOwnerConfigHex = body.subarray(280, 328).toString('hex');
  const rtmr0Hex = body.subarray(328, 376).toString('hex');
  const rtmr1Hex = body.subarray(376, 424).toString('hex');
  const rtmr2Hex = body.subarray(424, 472).toString('hex');
  const rtmr3Hex = body.subarray(472, 520).toString('hex');
  const reportDataHex = body.subarray(520, 584).toString('hex');

  const sigDataLen = buf.readUInt32LE(632);
  if (636 + sigDataLen > buf.length) {
    throw new Error(`Intel TDX Quote v4 signature data truncated (declared ${sigDataLen} B, available ${buf.length - 636} B).`);
  }
  const sigData = buf.subarray(636, 636 + sigDataLen);
  const ecdsaSignatureRawHex = sigData.length >= 64 ? sigData.subarray(0, 64).toString('hex') : null;
  const attestationKeyRawHex = sigData.length >= 128 ? sigData.subarray(64, 128).toString('hex') : null;

  return {
    format: 'INTEL_TDX_DCAP_QUOTE_V4',
    quoteBytes: buf.length,
    header: {
      version,
      attKeyType,
      attKeyTypeName: attKeyType === 2 ? 'ECDSA_256_WITH_P256' : `UNKNOWN_${attKeyType}`,
      teeTypeHex: `0x${teeType.toString(16).padStart(8, '0')}`,
      isTdxTee: teeType === INTEL_TDX_TEE_TYPE,
      qeSvn,
      pceSvn,
      qeVendorIdHex,
      userDataHex,
    },
    tdBody: {
      teeTcbSvnHex,
      mrSeamHex,
      mrSignerSeamHex,
      seamAttributesHex,
      tdAttributesHex,
      debugEnabled,
      xfamHex,
      mrtdHex,
      mrConfigIdHex,
      mrOwnerHex,
      mrOwnerConfigHex,
      rtmr0Hex,
      rtmr1Hex,
      rtmr2Hex,
      rtmr3Hex,
      reportDataHex,
    },
    signatureDataLength: sigDataLen,
    ecdsaSignatureRawHex,
    attestationKeyRawHex,
  };
}

export function verifyIntelTdxQuoteV4(inputBuf, options = {}) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  const parsed = parseIntelTdxQuoteV4(buf);
  const errors = [];

  if (parsed.header.version !== 4) errors.push(`UNSUPPORTED_TDX_QUOTE_VERSION:${parsed.header.version}`);
  if (parsed.header.attKeyType !== 2) errors.push(`UNSUPPORTED_TDX_ATT_KEY_TYPE:${parsed.header.attKeyType}`);
  if (!parsed.header.isTdxTee) errors.push(`NOT_INTEL_TDX_TEE_TYPE:${parsed.header.teeTypeHex}`);
  if (parsed.tdBody.debugEnabled && options.allowDebug !== true) errors.push('TDX_DEBUG_TD_FORBIDDEN');

  if (options.expectedMrtdHex) {
    const exp = String(options.expectedMrtdHex).trim().toLowerCase().replace(/^0x/, '');
    if (exp !== parsed.tdBody.mrtdHex) errors.push('TDX_MRTD_MISMATCH');
  }
  if (options.expectedReportDataHex) {
    const exp = String(options.expectedReportDataHex).trim().toLowerCase().replace(/^0x/, '');
    if (!parsed.tdBody.reportDataHex.startsWith(exp)) errors.push('TDX_REPORT_DATA_MISMATCH');
  }

  let signatureVerified = false;
  if (parsed.ecdsaSignatureRawHex) {
    const rawSig = Buffer.from(parsed.ecdsaSignatureRawHex, 'hex');
    const derSig = rawRsToDerEcdsa(rawSig.subarray(0, 32), rawSig.subarray(32, 64));
    let pubKey = null;
    if (options.attestationPublicKeyPem) {
      pubKey = crypto.createPublicKey(options.attestationPublicKeyPem);
    } else if (parsed.attestationKeyRawHex && options.allowEmbeddedAttestationKey === true) {
      pubKey = buildP256SpkiFromRawXY(Buffer.from(parsed.attestationKeyRawHex, 'hex'));
    }
    if (pubKey) {
      signatureVerified = crypto.verify('sha256', buf.subarray(0, 632), pubKey, derSig);
      if (!signatureVerified) errors.push('TDX_ECDSA_P256_SIGNATURE_INVALID');
    } else if (options.requireSignatureVerification !== false) {
      errors.push('TDX_PINNED_ATTESTATION_KEY_REQUIRED');
    }
  } else {
    errors.push('TDX_SIGNATURE_MISSING');
  }

  return {
    valid: errors.length === 0,
    format: parsed.format,
    signatureVerified,
    errors,
    parsed,
  };
}

export function buildTestIntelTdxQuoteV4(options = {}) {
  const headerAndBody = Buffer.alloc(632, 0);
  headerAndBody.writeUInt16LE(4, 0); // version = 4
  headerAndBody.writeUInt16LE(2, 2); // ECDSA-256-with-P256
  headerAndBody.writeUInt32LE(INTEL_TDX_TEE_TYPE, 4); // TDX 0x81
  headerAndBody.writeUInt16LE(1, 8);
  headerAndBody.writeUInt16LE(11, 10);
  Buffer.from('939a7233f79c4ca9940a0db3957f0607', 'hex').copy(headerAndBody, 12); // Intel QE Vendor ID

  const body = headerAndBody.subarray(48, 632);
  if (options.debugEnabled) body[120] = 0x01;
  Buffer.from(options.mrSeamHex || '12'.repeat(48), 'hex').copy(body, 16, 0, 48);
  Buffer.from(options.mrtdHex || '66'.repeat(48), 'hex').copy(body, 136, 0, 48);
  Buffer.from(options.rtmr0Hex || '77'.repeat(48), 'hex').copy(body, 328, 0, 48);
  Buffer.from(options.rtmr1Hex || '88'.repeat(48), 'hex').copy(body, 376, 0, 48);
  Buffer.from(options.reportDataHex || 'bb'.repeat(64), 'hex').copy(body, 520, 0, 64);

  const kp = options.privateKey
    ? { privateKey: options.privateKey, publicKey: crypto.createPublicKey(options.privateKey) }
    : crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

  const derSig = crypto.sign('sha256', headerAndBody, kp.privateKey);
  const { r, s } = derEcdsaToRawRs(derSig, 32);
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' });
  const rawPubXY = spkiDer.subarray(spkiDer.length - 64); // last 64 bytes of P-256 SPKI

  const sigData = Buffer.concat([r, s, rawPubXY]);
  const sigLenBuf = Buffer.alloc(4);
  sigLenBuf.writeUInt32LE(sigData.length, 0);

  return {
    quoteBuffer: Buffer.concat([headerAndBody, sigLenBuf, sigData]),
    attestationPublicKeyPem: kp.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

// ============================================================================
// 3. Zero-Dependency RFC 8949 CBOR + RFC 9052 COSE_Sign1 AWS Nitro Attestation Parser
// ============================================================================

const MAX_CBOR_DEPTH = 32;
const MAX_CBOR_ITEMS = 4096;

export function encodeCbor(value) {
  const encodeHead = (major, len) => {
    const m = major << 5;
    if (len < 24) return Buffer.from([m | len]);
    if (len < 0x100) return Buffer.from([m | 24, len]);
    if (len < 0x10000) {
      const b = Buffer.alloc(3);
      b[0] = m | 25;
      b.writeUInt16BE(len, 1);
      return b;
    }
    if (len < 0x100000000) {
      const b = Buffer.alloc(5);
      b[0] = m | 26;
      b.writeUInt32BE(len, 1);
      return b;
    }
    const b = Buffer.alloc(9);
    b[0] = m | 27;
    b.writeBigUInt64BE(BigInt(len), 1);
    return b;
  };

  if (value === null) return Buffer.from([0xf6]);
  if (value === true) return Buffer.from([0xf5]);
  if (value === false) return Buffer.from([0xf4]);
  if (typeof value === 'number' && Number.isInteger(value)) {
    if (value >= 0) return encodeHead(0, value);
    return encodeHead(1, -1 - value);
  }
  if (typeof value === 'bigint') {
    if (value >= 0n) return encodeHead(0, Number(value));
    return encodeHead(1, Number(-1n - value));
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const b = Buffer.from(value);
    return Buffer.concat([encodeHead(2, b.length), b]);
  }
  if (typeof value === 'string') {
    const b = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeHead(3, b.length), b]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([encodeHead(4, value.length), ...value.map((item) => encodeCbor(item))]);
  }
  if (value instanceof Map) {
    const chunks = [encodeHead(5, value.size)];
    for (const [k, v] of value.entries()) {
      chunks.push(encodeCbor(k), encodeCbor(v));
    }
    return Buffer.concat(chunks);
  }
  if (typeof value === 'object') {
    if (value.__cborTag !== undefined) {
      return Buffer.concat([encodeHead(6, value.__cborTag), encodeCbor(value.value)]);
    }
    const entries = Object.entries(value).filter(([, v]) => v !== undefined);
    const chunks = [encodeHead(5, entries.length)];
    for (const [k, v] of entries) {
      chunks.push(encodeCbor(k), encodeCbor(v));
    }
    return Buffer.concat(chunks);
  }
  throw new Error(`Unsupported CBOR type: ${typeof value}`);
}

export function decodeCbor(inputBuf) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  let pos = 0;
  let itemCount = 0;

  function readUint(addl) {
    if (addl < 24) return addl;
    if (addl === 24) {
      if (pos + 1 > buf.length) throw new Error('CBOR truncated uint8');
      return buf[pos++];
    }
    if (addl === 25) {
      if (pos + 2 > buf.length) throw new Error('CBOR truncated uint16');
      const v = buf.readUInt16BE(pos);
      pos += 2;
      return v;
    }
    if (addl === 26) {
      if (pos + 4 > buf.length) throw new Error('CBOR truncated uint32');
      const v = buf.readUInt32BE(pos);
      pos += 4;
      return v;
    }
    if (addl === 27) {
      if (pos + 8 > buf.length) throw new Error('CBOR truncated uint64');
      const v = buf.readBigUInt64BE(pos);
      pos += 8;
      return Number(v);
    }
    throw new Error(`Unsupported CBOR additional info: ${addl}`);
  }

  function decodeItem(depth) {
    if (depth > MAX_CBOR_DEPTH) throw new Error('CBOR max nesting depth exceeded');
    if (++itemCount > MAX_CBOR_ITEMS) throw new Error('CBOR max item limit exceeded');
    if (pos >= buf.length) throw new Error('CBOR unexpected EOF');

    const initial = buf[pos++];
    const major = initial >> 5;
    const addl = initial & 0x1f;

    if (major === 0) return readUint(addl);
    if (major === 1) return -1 - readUint(addl);
    if (major === 2) {
      const len = readUint(addl);
      if (pos + len > buf.length) throw new Error('CBOR truncated byte string');
      const out = buf.subarray(pos, pos + len);
      pos += len;
      return Buffer.from(out);
    }
    if (major === 3) {
      const len = readUint(addl);
      if (pos + len > buf.length) throw new Error('CBOR truncated text string');
      const out = buf.subarray(pos, pos + len).toString('utf8');
      pos += len;
      return out;
    }
    if (major === 4) {
      const len = readUint(addl);
      const arr = [];
      for (let i = 0; i < len; i += 1) arr.push(decodeItem(depth + 1));
      return arr;
    }
    if (major === 5) {
      const len = readUint(addl);
      const map = new Map();
      for (let i = 0; i < len; i += 1) {
        const k = decodeItem(depth + 1);
        const v = decodeItem(depth + 1);
        map.set(k, v);
      }
      return map;
    }
    if (major === 6) {
      const tag = readUint(addl);
      return { __cborTag: tag, value: decodeItem(depth + 1) };
    }
    if (major === 7) {
      if (addl === 20) return false;
      if (addl === 21) return true;
      if (addl === 22) return null;
      if (addl === 23) return undefined;
      throw new Error(`Unsupported CBOR simple/float value: ${addl}`);
    }
    throw new Error(`Invalid CBOR major type: ${major}`);
  }

  return decodeItem(0);
}

export function parseAwsNitroAttestation(inputBuf) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  let decoded = decodeCbor(buf);
  let coseTag = null;
  if (decoded && typeof decoded === 'object' && decoded.__cborTag !== undefined) {
    coseTag = decoded.__cborTag;
    if (coseTag !== 18) throw new Error(`Expected COSE_Sign1 CBOR tag 18, got tag ${coseTag}`);
    decoded = decoded.value;
  }
  if (!Array.isArray(decoded) || decoded.length !== 4) {
    throw new Error('AWS Nitro attestation must be a 4-element COSE_Sign1 CBOR array.');
  }
  const [protectedBstr, , payloadBstr, signatureBstr] = decoded;
  if (!Buffer.isBuffer(protectedBstr) || !Buffer.isBuffer(payloadBstr) || !Buffer.isBuffer(signatureBstr)) {
    throw new Error('COSE_Sign1 elements must be CBOR byte strings.');
  }

  const protectedHeaders = protectedBstr.length > 0 ? decodeCbor(protectedBstr) : new Map();
  const coseAlg = protectedHeaders instanceof Map ? protectedHeaders.get(1) : null;
  const payloadMap = decodeCbor(payloadBstr);
  if (!(payloadMap instanceof Map)) {
    throw new Error('AWS Nitro COSE payload must be a CBOR map.');
  }

  const rawPcrs = payloadMap.get('pcrs');
  const pcrs = {};
  if (rawPcrs instanceof Map) {
    for (const [idx, val] of rawPcrs.entries()) {
      if (Buffer.isBuffer(val)) {
        pcrs[String(idx)] = val.toString('hex');
      }
    }
  }

  const certDer = payloadMap.get('certificate');
  const cabundleRaw = payloadMap.get('cabundle');
  const cabundleDer = Array.isArray(cabundleRaw) ? cabundleRaw.filter((c) => Buffer.isBuffer(c)) : [];

  return {
    format: 'AWS_NITRO_COSE_SIGN1_CBOR',
    documentBytes: buf.length,
    coseTag,
    coseAlg,
    coseAlgName: coseAlg === -35 ? 'ES384' : coseAlg === -7 ? 'ES256' : `COSE_ALG_${coseAlg}`,
    moduleId: String(payloadMap.get('module_id') || ''),
    digest: String(payloadMap.get('digest') || ''),
    timestampMs: Number(payloadMap.get('timestamp') || 0),
    pcrs,
    pcr0Hex: pcrs['0'] || null,
    pcr1Hex: pcrs['1'] || null,
    pcr2Hex: pcrs['2'] || null,
    hasCertificate: Buffer.isBuffer(certDer),
    caBundleCount: cabundleDer.length,
    publicKeyHex: Buffer.isBuffer(payloadMap.get('public_key')) ? payloadMap.get('public_key').toString('hex') : null,
    userDataHex: Buffer.isBuffer(payloadMap.get('user_data')) ? payloadMap.get('user_data').toString('hex') : null,
    nonceHex: Buffer.isBuffer(payloadMap.get('nonce')) ? payloadMap.get('nonce').toString('hex') : null,
    _raw: { protectedBstr, payloadBstr, signatureBstr, certDer, cabundleDer },
  };
}

export function verifyAwsNitroAttestation(inputBuf, options = {}) {
  const parsed = parseAwsNitroAttestation(inputBuf);
  const errors = [];

  if (!parsed.moduleId) errors.push('NITRO_MODULE_ID_MISSING');
  if (parsed.digest !== 'SHA384') errors.push(`NITRO_UNEXPECTED_DIGEST:${parsed.digest}`);
  if (parsed.coseAlg !== -35 && parsed.coseAlg !== -7) {
    errors.push(`NITRO_UNSUPPORTED_COSE_ALG:${parsed.coseAlg}`);
  }
  if (options.expectedPcr0Hex) {
    const exp = String(options.expectedPcr0Hex).trim().toLowerCase().replace(/^0x/, '');
    if (exp !== parsed.pcr0Hex) errors.push('NITRO_PCR0_MISMATCH');
  }
  if (options.expectedNonceHex) {
    const exp = String(options.expectedNonceHex).trim().toLowerCase().replace(/^0x/, '');
    if (exp !== parsed.nonceHex) errors.push('NITRO_NONCE_MISMATCH');
  }

  let signatureVerified = false;
  let certChainVerified = null;

  const { protectedBstr, payloadBstr, signatureBstr, certDer, cabundleDer } = parsed._raw;
  const sigStructure = encodeCbor(['Signature1', protectedBstr, Buffer.alloc(0), payloadBstr]);
  const coordBytes = parsed.coseAlg === -35 ? 48 : 32;
  const hashAlg = parsed.coseAlg === -35 ? 'sha384' : 'sha256';

  if (signatureBstr.length !== coordBytes * 2) {
    errors.push(`NITRO_SIGNATURE_LENGTH_INVALID:${signatureBstr.length}`);
  } else {
    const derSig = rawRsToDerEcdsa(signatureBstr.subarray(0, coordBytes), signatureBstr.subarray(coordBytes));
    let verifyPubKey = null;
    if (options.leafPublicKeyPem) {
      verifyPubKey = crypto.createPublicKey(options.leafPublicKeyPem);
    } else if (Buffer.isBuffer(certDer)) {
      verifyPubKey = new crypto.X509Certificate(certDer).publicKey;
    }

    if (verifyPubKey) {
      signatureVerified = crypto.verify(hashAlg, sigStructure, verifyPubKey, derSig);
      if (!signatureVerified) errors.push('NITRO_COSE_SIGN1_SIGNATURE_INVALID');
    } else {
      errors.push('NITRO_VERIFICATION_KEY_MISSING');
    }

    if (options.pinnedRootCaPem) {
      if (!Buffer.isBuffer(certDer)) {
        certChainVerified = false;
        errors.push('NITRO_LEAF_CERT_MISSING');
      } else {
        const rootCert = new crypto.X509Certificate(options.pinnedRootCaPem);
        const leafCert = new crypto.X509Certificate(certDer);
        const chain = [leafCert, ...cabundleDer.map((d) => new crypto.X509Certificate(d)), rootCert];
        let chainOk = true;
        for (let i = 0; i < chain.length - 1; i += 1) {
          if (!chain[i].verify(chain[i + 1].publicKey)) {
            chainOk = false;
            break;
          }
        }
        certChainVerified = chainOk;
        if (!chainOk) errors.push('NITRO_CERT_CHAIN_UNTRUSTED');
      }
    }
  }

  const publicParsed = { ...parsed };
  delete publicParsed._raw;
  return {
    valid: errors.length === 0,
    format: parsed.format,
    signatureVerified,
    certChainVerified,
    errors,
    parsed: publicParsed,
  };
}

export function buildTestAwsNitroAttestation(options = {}) {
  const kp = options.privateKey
    ? { privateKey: options.privateKey, publicKey: crypto.createPublicKey(options.privateKey) }
    : crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });

  const pcrs = new Map([
    [0, Buffer.from(options.pcr0Hex || '99'.repeat(48), 'hex')],
    [1, Buffer.from(options.pcr1Hex || '88'.repeat(48), 'hex')],
    [2, Buffer.from(options.pcr2Hex || '77'.repeat(48), 'hex')],
  ]);

  const payloadMap = new Map([
    ['module_id', String(options.moduleId || 'i-0syzygy-enclave-01')],
    ['digest', 'SHA384'],
    ['timestamp', Number(options.timestampMs ?? Date.now())],
    ['pcrs', pcrs],
    ['certificate', options.certDer || Buffer.alloc(0)],
    ['cabundle', options.cabundleDer || []],
    ['nonce', Buffer.from(options.nonceHex || 'cc'.repeat(32), 'hex')],
  ]);

  const protectedBstr = encodeCbor(new Map([[1, -35]])); // ES384
  const payloadBstr = encodeCbor(payloadMap);
  const sigStructure = encodeCbor(['Signature1', protectedBstr, Buffer.alloc(0), payloadBstr]);
  const derSig = crypto.sign('sha384', sigStructure, kp.privateKey);
  const { r, s } = derEcdsaToRawRs(derSig, 48);
  const signatureBstr = Buffer.concat([r, s]);

  const coseDoc = encodeCbor({
    __cborTag: 18,
    value: [protectedBstr, new Map(), payloadBstr, signatureBstr],
  });

  return {
    attestationBuffer: coseDoc,
    leafPublicKeyPem: kp.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

/**
 * Unified dispatcher for real binary hardware TEE quotes (`sev-snp` | `tdx-v4` | `nitro`).
 */
export function verifyHardwareTeeQuote(format, quoteBytes, options = {}) {
  const norm = String(format || '').trim().toLowerCase();
  if (norm === 'sev-snp' || norm === 'amd_sev_snp') {
    return verifyAmdSevSnpReport(quoteBytes, options);
  }
  if (norm === 'tdx-v4' || norm === 'intel_tdx_v4') {
    return verifyIntelTdxQuoteV4(quoteBytes, options);
  }
  if (norm === 'nitro' || norm === 'aws_nitro') {
    return verifyAwsNitroAttestation(quoteBytes, options);
  }
  throw new Error(`Unsupported binary hardware quote format "${format}". Supported: sev-snp, tdx-v4, nitro.`);
}
