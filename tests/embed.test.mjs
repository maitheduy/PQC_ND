import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKeyPair } from '../src/pqc.js';
import { signToFile, verifyFile, extractEmbedded } from '../src/embed.js';

const kp = generateKeyPair();
const signer = { subject: 'Trường ĐH ABC', role: 'Hiệu trưởng', authority_id: 'ABC-01' };
let n = 0; const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);

for (const [path, name] of [[process.argv[2], 'a.png'], [process.argv[3], 'b.pdf']]) {
  const orig = new Uint8Array(readFileSync(path));
  const { signedBytes, evidence, mediaType } = await signToFile({ bytes: orig, fileName: name, signer, keyPair: kp });
  const { content } = extractEmbedded(signedBytes, mediaType);
  assert.deepEqual(content, orig); ok(`${mediaType}: tách khối nhúng khôi phục đúng tệp gốc`);
  assert.equal((await verifyFile({ bytes: signedBytes, fileName: name })).status, 'VALID_BUT_LEGAL_STATUS_UNRESOLVED');
  ok(`${mediaType}: tệp đã ký tự kiểm tra được (không cần JSON)`);
  assert.equal((await verifyFile({ bytes: orig, fileName: name, evidence })).status, 'VALID_BUT_LEGAL_STATUS_UNRESOLVED');
  ok(`${mediaType}: JSON rời + tệp gốc vẫn hợp lệ`);
  const t = signedBytes.slice(); t[100] ^= 1;
  assert.equal((await verifyFile({ bytes: t, fileName: name })).status, 'TAMPERED'); ok(`${mediaType}: sửa 1 bit → TAMPERED`);
  assert.equal((await verifyFile({ bytes: orig, fileName: name })).status, 'INCOMPLETE_EVIDENCE'); ok(`${mediaType}: tệp chưa ký → INCOMPLETE_EVIDENCE`);
  const again = await signToFile({ bytes: signedBytes, fileName: name, signer, keyPair: kp });
  assert.deepEqual(extractEmbedded(again.signedBytes, mediaType).content, orig); ok(`${mediaType}: ký lại thay thế bằng chứng cũ`);
  if (process.argv[4]) (await import('node:fs')).writeFileSync(`${process.argv[4]}/signed-${name}`, signedBytes);
}
console.log(`\nTất cả ${n} kiểm thử nhúng đạt.`);
