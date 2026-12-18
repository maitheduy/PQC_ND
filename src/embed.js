// Nhúng / tách gói bằng chứng PQ vào chính tệp PNG hoặc PDF.
//
// Nguyên tắc: chữ ký luôn được tính trên "nội dung" = tệp KHÔNG kèm khối bằng chứng.
// Khối bằng chứng được chèn vào sau khi ký và bị loại bỏ trước khi băm lại,
// nên tách ra luôn khôi phục đúng chuỗi byte đã ký.
//
// PNG: chunk iTXt, keyword "pqc-nd-evidence", chèn ngay trước IEND.
// PDF: dòng chú thích "%PQC_ND-EVIDENCE <base64url>" nối sau %%EOF,
//      kèm lặp lại khối "startxref … %%EOF" gốc để trình đọc PDF vẫn tìm thấy bảng xref.
// Tác giả: Dr.rer.nat Mai Thế Duy (S.S DUYMT)

import { b64urlEncode, b64urlDecode } from './pqc.js';

export const PNG_KEYWORD = 'pqc-nd-evidence';
export const PNG_EMBEDDING = 'png-iTXt:pqc-nd-evidence';
export const PDF_EMBEDDING = 'pdf-trailer-comment:PQC_ND-EVIDENCE';

const enc = new TextEncoder();
const dec = new TextDecoder();
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

// ---------- CRC32 (PNG) ----------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const u32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// ---------- PNG ----------
function pngChunks(bytes) {
  if (!PNG_SIG.every((v, i) => bytes[i] === v)) throw new Error('Không phải PNG hợp lệ');
  const chunks = [];
  let o = 8;
  while (o + 12 <= bytes.length) {
    const len = u32(bytes, o);
    const type = String.fromCharCode(...bytes.subarray(o + 4, o + 8));
    const end = o + 12 + len;
    if (end > bytes.length) throw new Error('PNG bị cắt cụt');
    chunks.push({ type, start: o, end, data: bytes.subarray(o + 8, o + 8 + len) });
    o = end;
    if (type === 'IEND') break;
  }
  if (!chunks.length || chunks[chunks.length - 1].type !== 'IEND') throw new Error('PNG thiếu IEND');
  return chunks;
}

function isEvidenceChunk(c) {
  if (c.type !== 'iTXt') return false;
  const kw = enc.encode(PNG_KEYWORD);
  return kw.every((v, i) => c.data[i] === v) && c.data[kw.length] === 0;
}

function makeItxt(keyword, text) {
  // keyword \0 compression_flag(0) compression_method(0) language_tag \0 translated_keyword \0 text
  const data = concat(enc.encode(keyword), new Uint8Array([0, 0, 0, 0, 0]), enc.encode(text));
  const type = enc.encode('iTXt');
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, data.length);
  const crc = new Uint8Array(4);
  new DataView(crc.buffer).setUint32(0, crc32(concat(type, data)));
  return concat(len, type, data, crc);
}

function pngExtract(bytes) {
  const chunks = pngChunks(bytes);
  const ev = chunks.filter(isEvidenceChunk);
  if (!ev.length) return { content: bytes, evidence: null };
  const parts = [bytes.subarray(0, 8)];
  for (const c of chunks) if (!isEvidenceChunk(c)) parts.push(bytes.subarray(c.start, c.end));
  const last = ev[ev.length - 1];
  const text = dec.decode(last.data.subarray(PNG_KEYWORD.length + 5));
  return { content: concat(...parts), evidence: JSON.parse(text) };
}

function pngEmbed(content, evidence) {
  const chunks = pngChunks(content);
  const iend = chunks[chunks.length - 1];
  return concat(
    content.subarray(0, iend.start),
    makeItxt(PNG_KEYWORD, JSON.stringify(evidence)),
    content.subarray(iend.start),
  );
}

// ---------- PDF ----------
const PDF_BEGIN = '\n%PQC_ND-EVIDENCE ';

function lastIndexOfBytes(hay, needle) {
  outer: for (let i = hay.length - needle.length; i >= 0; i--) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

function pdfExtract(bytes) {
  // Chỉ xét phần đuôi để không quét cả tệp lớn.
  const tailStart = Math.max(0, bytes.length - 2 * 1024 * 1024);
  const idx = lastIndexOfBytes(bytes.subarray(tailStart), enc.encode(PDF_BEGIN));
  if (idx < 0) return { content: bytes, evidence: null };
  const at = tailStart + idx;
  const rest = dec.decode(bytes.subarray(at + PDF_BEGIN.length));
  const line = rest.split('\n')[0].trim();
  // Phần sau khối bằng chứng chỉ được phép là khối startxref…%%EOF lặp lại.
  const after = rest.slice(rest.indexOf('\n') + 1);
  if (!/^startxref\r?\n\d+\r?\n%%EOF\r?\n?$/.test(after)) return { content: bytes, evidence: null };
  try {
    return { content: bytes.subarray(0, at), evidence: JSON.parse(dec.decode(b64urlDecode(line))) };
  } catch {
    return { content: bytes, evidence: null };
  }
}

function pdfEmbed(content, evidence) {
  const tail = dec.decode(content.subarray(Math.max(0, content.length - 2048)));
  const m = [...tail.matchAll(/startxref\s+(\d+)/g)].pop();
  if (!m) throw new Error('Không tìm thấy startxref trong PDF');
  const block = `${PDF_BEGIN}${b64urlEncode(enc.encode(JSON.stringify(evidence)))}\nstartxref\n${m[1]}\n%%EOF\n`;
  return concat(content, enc.encode(block));
}

// ---------- API chung ----------
export function extractEmbedded(bytes, mediaType) {
  if (mediaType === 'image/png') return pngExtract(bytes);
  if (mediaType === 'application/pdf') return pdfExtract(bytes);
  return { content: bytes, evidence: null };
}

export function embedEvidence(content, evidence, mediaType) {
  if (mediaType === 'image/png') return pngEmbed(content, evidence);
  if (mediaType === 'application/pdf') return pdfEmbed(content, evidence);
  throw new Error('Định dạng không hỗ trợ nhúng');
}

export function embeddingLabel(mediaType) {
  return mediaType === 'image/png' ? PNG_EMBEDDING : PDF_EMBEDDING;
}

// ---------- ký ra tệp đã ký / kiểm tra tệp đã ký ----------
import { signArtifact, verifyArtifact, detectMediaType } from './pqc.js';

// Ký `bytes` và trả về tệp đã nhúng bằng chứng. Nếu tệp đã mang bằng chứng cũ, gỡ ra rồi ký lại.
export async function signToFile({ bytes, fileName, signer, keyPair, now }) {
  const mediaType = detectMediaType(bytes, fileName);
  const { content } = extractEmbedded(bytes, mediaType);
  const evidence = await signArtifact({
    bytes: content, fileName, signer, keyPair, now, embedding: embeddingLabel(mediaType),
  });
  return { evidence, mediaType, signedBytes: embedEvidence(content, evidence, mediaType) };
}

// Kiểm tra một tệp; bằng chứng lấy từ tệp JSON rời nếu có, nếu không thì từ khối nhúng.
export async function verifyFile({ bytes, fileName = '', evidence = null, pinnedFingerprint = null }) {
  const mediaType = detectMediaType(bytes, fileName);
  let extracted = { content: bytes, evidence: null };
  try {
    extracted = extractEmbedded(bytes, mediaType);
  } catch {
    // tệp hỏng cấu trúc: để verifyArtifact so hash trên nguyên tệp
  }
  const ev = evidence ?? extracted.evidence;
  const source = evidence ? 'detached-json' : extracted.evidence ? 'embedded' : 'none';
  const res = await verifyArtifact({ bytes: extracted.content, evidence: ev, pinnedFingerprint });
  return { ...res, evidence_source: source, evidence: ev };
}
