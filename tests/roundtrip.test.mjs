// Kiểm thử vòng ký → kiểm tra, và các trường hợp giả mạo.
import assert from 'node:assert/strict';
import { generateKeyPair, signArtifact, verifyArtifact, keyFingerprint } from '../src/pqc.js';

const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5]);
const pdf = new TextEncoder().encode('%PDF-1.7\n%test\n');
const signer = { subject: 'Đại học X', role: 'Hiệu trưởng', authority_id: 'DHX-001' };
const kp = generateKeyPair();

let n = 0;
const ok = (name) => console.log(`  ✓ ${++n}. ${name}`);

for (const [label, bytes, fileName] of [['PNG', png, 'vanbang.png'], ['PDF', pdf, 'hopdong.pdf']]) {
  const ev = await signArtifact({ bytes, fileName, signer, keyPair: kp });
  const r = await verifyArtifact({ bytes, evidence: ev });
  assert.equal(r.status, 'VALID_BUT_LEGAL_STATUS_UNRESOLVED');
  ok(`${label}: chữ ký hợp lệ → VALID_BUT_LEGAL_STATUS_UNRESOLVED`);

  const tampered = bytes.slice(); tampered[tampered.length - 1] ^= 1;
  assert.equal((await verifyArtifact({ bytes: tampered, evidence: ev })).status, 'TAMPERED');
  ok(`${label}: sửa 1 bit tệp → TAMPERED`);

  const forged = structuredClone(ev); forged.signer.subject = 'Kẻ mạo danh';
  assert.equal((await verifyArtifact({ bytes, evidence: forged })).status, 'BAD_SIGNATURE');
  ok(`${label}: sửa danh tính trong evidence → BAD_SIGNATURE`);

  const otherKp = generateKeyPair();
  const swapped = await signArtifact({ bytes, fileName, signer, keyPair: otherKp });
  const pin = await keyFingerprint(kp.publicKey);
  assert.equal((await verifyArtifact({ bytes, evidence: swapped, pinnedFingerprint: pin })).status, 'UNKNOWN_SIGNER');
  ok(`${label}: khóa khác fingerprint đã ghim → UNKNOWN_SIGNER`);
}

const seed = generateKeyPair().seed;
assert.deepEqual(generateKeyPair(seed).publicKey, generateKeyPair(seed).publicKey);
ok('Seed 32 byte tái tạo đúng cặp khóa');

await assert.rejects(signArtifact({ bytes: new Uint8Array([1, 2, 3]), fileName: 'x.txt', signer, keyPair: kp }));
ok('Từ chối tệp không phải PNG/PDF');

const ev = await signArtifact({ bytes: png, fileName: 'a.png', signer, keyPair: kp });
delete ev.signature;
assert.equal((await verifyArtifact({ bytes: png, evidence: ev })).status, 'INCOMPLETE_EVIDENCE');
ok('Thiếu chữ ký → INCOMPLETE_EVIDENCE');

console.log(`\nTất cả ${n} kiểm thử đạt.`);
