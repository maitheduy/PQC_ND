// Lõi mật mã của PQC_ND: ký và kiểm tra Signature Evidence Package
// theo hồ sơ ML-DSA-65 (NIST FIPS 204) + SHA-384.
// Module này thuần JavaScript, chạy được cả trong trình duyệt lẫn Node >= 20.
// Tác giả: Dr.rer.nat Mai Thế Duy (S.S DUYMT)

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const FORMAT = 'PQC_ND-evidence/1';
export const POLICY = 'PQC_ND-DEMO-1';
export const ALGORITHM = 'ML-DSA-65';
export const DIGEST = 'SHA-384';
// Context string của ML-DSA (FIPS 204, mục 5.2): tách miền chữ ký của ứng dụng này.
export const CONTEXT = 'PQC_ND/evidence/v1';

const enc = new TextEncoder();
const ctxBytes = () => enc.encode(CONTEXT);

// ---------- tiện ích mã hóa ----------
export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function b64urlEncode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new Error('Chuỗi base64url không hợp lệ');
  }
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// JSON chuẩn tắc: khóa sắp xếp đệ quy, không khoảng trắng.
// Đây là chuỗi byte thực sự được ký, nên verifier dựng lại được y hệt.
export function canonicalJSON(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJSON).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJSON(value[k])).join(',') + '}';
}

export async function sha384(bytes) {
  const buf = await crypto.subtle.digest('SHA-384', bytes);
  return new Uint8Array(buf);
}

export function detectMediaType(bytes, fileName = '') {
  const png = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (png.every((b, i) => bytes[i] === b)) return 'image/png';
  if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return 'application/pdf'; // %PDF
  }
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.png') || lower.endsWith('.pdf')) return 'invalid';
  return null;
}

// ---------- khóa ----------
// Khóa demo sinh từ seed 32 byte (FIPS 204 ML-DSA.KeyGen_internal(ξ)).
export function generateKeyPair(seed) {
  const s = seed ?? crypto.getRandomValues(new Uint8Array(32));
  const { publicKey, secretKey } = ml_dsa65.keygen(s);
  return { seed: s, publicKey, secretKey };
}

export async function keyFingerprint(publicKey) {
  return toHex(await sha384(publicKey));
}

// Chuỗi ngắn để con người so khớp bằng mắt: 4 nhóm × 4 ký tự hex.
export function shortFingerprint(hex) {
  return hex.slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
}

// ---------- ký ----------
export async function signArtifact({ bytes, fileName, signer, keyPair, now = new Date(), embedding = null }) {
  const mediaType = detectMediaType(bytes, fileName);
  if (mediaType !== 'image/png' && mediaType !== 'application/pdf') {
    throw new Error('Chỉ hỗ trợ tệp PNG hoặc PDF hợp lệ (kiểm tra theo chữ ký byte đầu tệp).');
  }
  const digest = toHex(await sha384(bytes));
  const fingerprint = await keyFingerprint(keyPair.publicKey);

  const tbs = {
    format: FORMAT,
    policy: POLICY,
    profile: mediaType === 'application/pdf' ? 'PDF-PQ-EVIDENCE' : 'PNG-DETACHED-PQSIG',
    artifact: {
      file_name: fileName,
      media_type: mediaType,
      size_bytes: bytes.length,
      digest_algorithm: DIGEST,
      sha384: digest,
      ...(embedding ? { embedding, digest_scope: 'file bytes with the embedded evidence block removed' } : {}),
    },
    signer: {
      subject: signer.subject?.trim() || '',
      role: signer.role?.trim() || '',
      authority_id: signer.authority_id?.trim() || '',
      identity_assurance: 'self-asserted',
    },
    key: {
      algorithm: ALGORITHM,
      public_key: b64urlEncode(keyPair.publicKey),
      fingerprint_sha384: fingerprint,
      custody: 'browser-ephemeral-demo',
    },
    time: {
      signed_at: now.toISOString(),
      clock_source: 'signer-local-clock',
      timestamp_ref: null,
    },
    status_ref: null,
  };

  const message = enc.encode(canonicalJSON(tbs));
  const sig = ml_dsa65.sign(message, keyPair.secretKey, { context: ctxBytes() });

  return {
    ...tbs,
    signature: {
      algorithm: ALGORITHM,
      context: CONTEXT,
      signed_content: 'canonical-json(evidence without signature)',
      encoding: 'base64url',
      value: b64urlEncode(sig),
    },
  };
}

// ---------- kiểm tra ----------
// Trả về một trong các trạng thái của Skill §8 kèm danh sách kiểm tra chi tiết.
export async function verifyArtifact({ bytes, evidence, pinnedFingerprint = null }) {
  const checks = [];
  const add = (id, label, ok, detail = '') => checks.push({ id, label, ok, detail });
  const result = (status, summary) => ({
    status,
    summary,
    checks,
    verified_at: new Date().toISOString(),
    verifier: 'PQC_ND web verifier 1.0',
    evidence_policy: evidence?.policy ?? null,
  });

  // 1. Cấu trúc evidence
  const required = [
    evidence?.format, evidence?.artifact?.sha384, evidence?.key?.public_key,
    evidence?.signature?.value, evidence?.time?.signed_at,
  ];
  if (!evidence || typeof evidence !== 'object' || required.some((v) => !v)) {
    add('structure', 'Cấu trúc evidence đầy đủ', false, 'Thiếu trường bắt buộc.');
    return result('INCOMPLETE_EVIDENCE', 'Gói bằng chứng thiếu thành phần cần thiết.');
  }
  if (evidence.format !== FORMAT) {
    add('structure', 'Định dạng evidence được hỗ trợ', false, `Định dạng: ${evidence.format}`);
    return result('INCOMPLETE_EVIDENCE', 'Định dạng gói bằng chứng không được verifier này hỗ trợ.');
  }
  add('structure', 'Cấu trúc evidence đầy đủ', true, FORMAT);

  // 2. Thuật toán và policy
  if (evidence.key.algorithm !== ALGORITHM || evidence.signature.algorithm !== ALGORITHM ||
      evidence.artifact.digest_algorithm !== DIGEST || evidence.signature.context !== CONTEXT) {
    add('algorithm', 'Thuật toán ML-DSA-65 + SHA-384', false, 'Tham số không khớp hồ sơ.');
    return result('UNTRUSTED_POLICY', 'Thuật toán hoặc tham số không thuộc hồ sơ được chấp nhận.');
  }
  if (evidence.policy !== POLICY) {
    add('algorithm', 'Policy được tin cậy', false, `Policy: ${evidence.policy}`);
    return result('UNTRUSTED_POLICY', 'Verifier không tin policy của gói bằng chứng này.');
  }
  add('algorithm', 'Thuật toán ML-DSA-65 (FIPS 204) + SHA-384', true, `Policy ${POLICY}`);

  // 3. Băm lại artifact
  const digest = toHex(await sha384(bytes));
  if (digest !== evidence.artifact.sha384) {
    add('digest', 'SHA-384 của tệp khớp bản đã ký', false,
      `Tính được ${digest.slice(0, 24)}… ≠ ${evidence.artifact.sha384.slice(0, 24)}…`);
    return result('TAMPERED', 'Tệp không phải đúng bản đã ký: chỉ cần đổi 1 byte là hash thay đổi.');
  }
  add('digest', 'SHA-384 của tệp khớp bản đã ký', true, digest.slice(0, 32) + '…');

  // 4. Khóa công khai và fingerprint
  let publicKey;
  try {
    publicKey = b64urlDecode(evidence.key.public_key);
  } catch {
    add('key', 'Khóa công khai đọc được', false);
    return result('INCOMPLETE_EVIDENCE', 'Không đọc được khóa công khai.');
  }
  const fp = await keyFingerprint(publicKey);
  if (publicKey.length !== 1952 || fp !== evidence.key.fingerprint_sha384) {
    add('key', 'Khóa công khai khớp fingerprint', false);
    return result('BAD_SIGNATURE', 'Khóa công khai không khớp fingerprint khai báo.');
  }
  add('key', 'Khóa công khai khớp fingerprint', true, shortFingerprint(fp));

  // 5. Chữ ký ML-DSA trên JSON chuẩn tắc
  const { signature, ...tbs } = evidence;
  let ok = false;
  try {
    const sig = b64urlDecode(signature.value);
    ok = ml_dsa65.verify(sig, enc.encode(canonicalJSON(tbs)), publicKey, { context: ctxBytes() });
  } catch {
    ok = false;
  }
  if (!ok) {
    add('signature', 'Chữ ký ML-DSA-65 hợp lệ', false,
      'Chữ ký không khớp: evidence đã bị sửa hoặc chữ ký sai.');
    return result('BAD_SIGNATURE', 'Chữ ký hậu lượng tử không xác thực được.');
  }
  add('signature', 'Chữ ký ML-DSA-65 hợp lệ', true,
    'Bảo vệ cả hash tệp, danh tính khai báo, thời điểm và policy.');

  // 6. Danh tính: so với fingerprint người kiểm tra tin cậy (nếu có)
  const pin = pinnedFingerprint?.replace(/[^0-9a-f]/gi, '').toLowerCase();
  if (pin) {
    const match = fp.startsWith(pin) && pin.length >= 16;
    add('identity', 'Khóa khớp fingerprint bạn tin cậy', match,
      match ? 'Khớp fingerprint đã ghim.' : 'Fingerprint đã ghim không khớp (cần ≥ 16 ký tự hex).');
    if (!match) {
      return result('UNKNOWN_SIGNER',
        'Chữ ký đúng về mật mã nhưng khóa không thuộc người ký bạn tin cậy.');
    }
  } else {
    add('identity', 'Danh tính người ký được xác minh', false,
      'Danh tính chỉ là tự khai; chưa ghim fingerprint tin cậy.');
  }

  // 7. Các thành phần pháp lý/tin cậy mà bản demo không có
  add('authority', 'Thẩm quyền ký (authority) được xác minh', false,
    'Bản demo không có registry thẩm quyền.');
  add('timestamp', 'Dấu thời gian từ TSA (RFC 3161)', false,
    'Thời điểm lấy từ đồng hồ máy người ký.');
  add('status', 'Trạng thái thu hồi khóa', false, 'Khóa demo không có nguồn trạng thái thu hồi.');

  return result('VALID_BUT_LEGAL_STATUS_UNRESOLVED',
    'Mật mã đúng: tệp nguyên vẹn và chữ ký ML-DSA-65 hợp lệ. Danh tính, thẩm quyền và hiệu lực pháp lý chưa được xác lập.');
}
