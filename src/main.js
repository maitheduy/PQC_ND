import '@fontsource/be-vietnam-pro/400.css';
import '@fontsource/be-vietnam-pro/500.css';
import '@fontsource/be-vietnam-pro/600.css';
import '@fontsource/be-vietnam-pro/700.css';
import '@fontsource/lora/600.css';
import '@fontsource/lora/500-italic.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import './style.css';
import {
  generateKeyPair, keyFingerprint, shortFingerprint,
  b64urlEncode, b64urlDecode, detectMediaType,
} from './pqc.js';
import { signToFile, verifyFile } from './embed.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
const MAX_SIZE = 50 * 1024 * 1024;

const state = { keyPair: null, fp: '', signFile: null, vFile: null, vEvidence: null, lastSigned: null };

// ---------- tabs ----------
function showTab(name) {
  document.querySelectorAll('.tab').forEach((t) => {
    const on = t.dataset.tab === name;
    t.classList.toggle('active', on);
    t.setAttribute('aria-selected', on);
  });
  document.querySelectorAll('.panel').forEach((p) => {
    const on = p.id === `panel-${name}`;
    p.classList.toggle('active', on);
    p.hidden = !on;
  });
}
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => showTab(t.dataset.tab)));

// ---------- tải xuống ----------
function download(name, data, type = 'application/json') {
  const blob = new Blob([data], { type });
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------- khóa ----------
async function setKey(kp) {
  state.keyPair = kp;
  state.fp = await keyFingerprint(kp.publicKey);
  $('key-fp').textContent = shortFingerprint(state.fp);
  $('key-fp').title = state.fp;
  updateSignButton();
}

$('key-new').addEventListener('click', () => setKey(generateKeyPair()));
$('key-export').addEventListener('click', () => {
  if (!state.keyPair) return;
  const data = {
    warning: 'KHÓA DEMO – CHỨA BÍ MẬT. Không dùng cho hồ sơ thật, không chia sẻ tệp này.',
    algorithm: 'ML-DSA-65',
    seed: b64urlEncode(state.keyPair.seed),
    public_key: b64urlEncode(state.keyPair.publicKey),
    fingerprint_sha384: state.fp,
  };
  download(`pqc-nd-demo-key-${state.fp.slice(0, 8)}.json`, JSON.stringify(data, null, 2));
});
$('key-import').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (!f) return;
  try {
    const data = JSON.parse(await f.text());
    const seed = b64urlDecode(data.seed);
    if (data.algorithm !== 'ML-DSA-65' || seed.length !== 32) throw new Error();
    await setKey(generateKeyPair(seed));
    toast('Đã nạp khóa demo.');
  } catch {
    toast('Tệp khóa không hợp lệ.', true);
  }
});

// ---------- kéo thả ----------
function wireDrop(dropId, inputId, onFile) {
  const drop = $(dropId), input = $(inputId);
  input.addEventListener('change', () => { if (input.files[0]) onFile(input.files[0]); input.value = ''; });
  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', (e) => { const f = e.dataTransfer.files[0]; if (f) onFile(f); });
}

async function readFile(file) {
  if (file.size > MAX_SIZE) throw new Error('Tệp lớn hơn 50 MB.');
  return { name: file.name, bytes: new Uint8Array(await file.arrayBuffer()) };
}

// ---------- KÝ ----------
wireDrop('sign-drop', 'sign-file', async (file) => {
  try {
    const f = await readFile(file);
    const type = detectMediaType(f.bytes, f.name);
    if (type !== 'image/png' && type !== 'application/pdf') {
      toast('Chỉ nhận PDF hoặc PNG hợp lệ.', true);
      return;
    }
    state.signFile = { ...f, type };
    const pv = $('sign-preview');
    pv.classList.remove('hidden');
    const thumb = type === 'image/png'
      ? `<img src="${URL.createObjectURL(new Blob([f.bytes], { type }))}" alt="Xem trước" />`
      : '<div class="pdf-icon">PDF</div>';
    pv.innerHTML = `${thumb}<div><b>${esc(f.name)}</b><span>${type === 'image/png' ? 'Ảnh PNG' : 'Tài liệu PDF'} · ${fmtBytes(f.bytes.length)}</span></div>`;
    $('sign-result').classList.add('hidden');
    $('stamp-opt').classList.toggle('hidden', type !== 'image/png');
    updateSignButton();
  } catch (err) {
    toast(err.message, true);
  }
});

function updateSignButton() {
  $('do-sign').disabled = !(state.signFile && state.keyPair);
}

// Vẽ dải xác nhận ở mép dưới ảnh. Dải này nằm trong vùng được ký, nhưng tự nó không phải chữ ký.
async function stampPng(bytes, { signer, fp, when }) {
  await document.fonts.ready;
  const bmp = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
  const W = bmp.width;
  const H = Math.round(Math.min(Math.max(W * 0.085, 96), 300));
  const cv = Object.assign(document.createElement('canvas'), { width: W, height: bmp.height + H });
  const g = cv.getContext('2d');
  g.drawImage(bmp, 0, 0);
  const y0 = bmp.height;
  const grad = g.createLinearGradient(0, y0, W, y0);
  grad.addColorStop(0, '#14213d'); grad.addColorStop(1, '#3a1f3a');
  g.fillStyle = grad; g.fillRect(0, y0, W, H);
  g.fillStyle = '#b8893b'; g.fillRect(0, y0, W, Math.max(2, Math.round(H * 0.035)));
  const pad = Math.round(H * 0.22);
  const fit = (text, max) => {
    if (g.measureText(text).width <= max) return text;
    while (text.length > 1 && g.measureText(text + '…').width > max) text = text.slice(0, -1);
    return text + '…';
  };
  const maxW = W - 2 * pad;
  const who = [signer.subject, signer.role].map((v) => v.trim()).filter(Boolean).join(' — ') || 'Người ký chưa khai danh tính';
  const lines = [
    [`600 ${Math.round(H * 0.2)}px "Be Vietnam Pro", sans-serif`, '#e8c88a', '✓ ĐÃ KÝ HẬU LƯỢNG TỬ · ML-DSA-65 (NIST FIPS 204)'],
    [`500 ${Math.round(H * 0.16)}px "Be Vietnam Pro", sans-serif`, '#ffffff', `Người ký (tự khai): ${who}`],
    [`400 ${Math.round(H * 0.13)}px "JetBrains Mono", monospace`, '#cfc8ba',
      `Fingerprint ${shortFingerprint(fp)} · ${when.toLocaleString('vi-VN')} · Kiểm tra: ${location.host}`],
  ];
  g.textBaseline = 'alphabetic';
  let y = y0 + pad + H * 0.17;
  for (const [font, color, text] of lines) {
    g.font = font; g.fillStyle = color;
    g.fillText(fit(text, maxW), pad, y);
    y += H * 0.25;
  }
  const blob = await new Promise((r) => cv.toBlob(r, 'image/png'));
  return new Uint8Array(await blob.arrayBuffer());
}

function signedName(name) {
  const m = name.match(/^(.*?)(\.(png|pdf))?$/i);
  return `${m[1]}-pq-signed${(m[2] || '').toLowerCase()}`;
}

$('do-sign').addEventListener('click', async () => {
  const btn = $('do-sign');
  btn.disabled = true; btn.textContent = 'Đang ký…';
  try {
    const signer = {
      subject: $('f-subject').value,
      role: $('f-role').value,
      authority_id: $('f-authority').value,
    };
    const now = new Date();
    const isPng = state.signFile.type === 'image/png';
    let bytes = state.signFile.bytes;
    if (isPng && $('f-stamp').checked) bytes = await stampPng(bytes, { signer, fp: state.fp, when: now });
    const outName = signedName(state.signFile.name);

    const t0 = performance.now();
    const { evidence, signedBytes, mediaType } = await signToFile({
      bytes, fileName: outName, signer, keyPair: state.keyPair, now,
    });
    const ms = performance.now() - t0;
    state.lastSigned = { name: outName, bytes: signedBytes, type: mediaType };
    const evName = `${outName}.pq-evidence.json`;
    const sigLen = b64urlDecode(evidence.signature.value).length;
    const url = URL.createObjectURL(new Blob([signedBytes], { type: mediaType }));
    const out = $('sign-result');
    out.classList.remove('hidden');
    out.innerHTML = `
      <div class="banner ok"><b>Đã ký xong</b> trong ${ms.toFixed(0)} ms</div>
      ${isPng ? `<a href="${url}" target="_blank" rel="noopener" class="signed-preview"><img src="${url}" alt="Ảnh đã ký" /></a>` : ''}
      <button class="btn primary big" id="dl-signed">⬇ Tải ${isPng ? 'ảnh' : 'PDF'} đã ký</button>
      <p class="note center"><b>${esc(outName)}</b> · ${fmtBytes(signedBytes.length)} · chữ ký nằm sẵn bên trong tệp</p>
      <dl class="kv">
        <dt>SHA-384 nội dung</dt><dd class="mono">${evidence.artifact.sha384.slice(0, 48)}…</dd>
        <dt>Fingerprint khóa</dt><dd class="mono">${shortFingerprint(state.fp)}</dd>
        <dt>Chữ ký ML-DSA-65</dt><dd>${sigLen.toLocaleString('vi-VN')} byte</dd>
        <dt>Thời điểm ký</dt><dd>${now.toLocaleString('vi-VN')}</dd>
      </dl>
      <div class="btnrow">
        <button class="btn ghost" id="go-verify">Kiểm tra ngay →</button>
        <button class="btn ghost" id="copy-fp">Sao chép fingerprint</button>
        <button class="btn ghost" id="dl-ev">Tải bằng chứng JSON riêng</button>
      </div>
      <p class="note">Chỉ cần gửi người nhận tệp <b>${esc(outName)}</b>. Gửi fingerprint qua một kênh khác (tin nhắn, điện thoại) để họ đối chiếu.
        Đừng mở rồi lưu lại ảnh bằng phần mềm chỉnh ảnh: lưu lại sẽ làm mất khối chữ ký.</p>`;
    $('dl-signed').onclick = () => download(outName, signedBytes, mediaType);
    $('dl-ev').onclick = () => download(evName, JSON.stringify(evidence, null, 2));
    $('copy-fp').onclick = async () => {
      try { await navigator.clipboard.writeText(state.fp); toast('Đã sao chép fingerprint.'); }
      catch { toast(state.fp); }
    };
    $('go-verify').onclick = () => {
      state.vFile = { name: outName, bytes: signedBytes };
      state.vEvidence = null;
      $('v-file-label').innerHTML = `✓ ${esc(outName)}`;
      $('v-file-drop').classList.add('filled');
      $('v-ev-label').textContent = 'Không cần: bằng chứng đã nhúng trong tệp';
      $('v-ev-drop').classList.remove('filled');
      updateVerifyButton();
      showTab('verify');
    };
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.textContent = 'Ký hậu lượng tử';
    updateSignButton();
  }
});

// ---------- KIỂM TRA ----------
wireDrop('v-file-drop', 'v-file', async (file) => {
  try {
    state.vFile = await readFile(file);
    $('v-file-label').innerHTML = `✓ ${esc(file.name)} <small>(${fmtBytes(file.size)})</small>`;
    $('v-file-drop').classList.add('filled');
    updateVerifyButton();
  } catch (err) { toast(err.message, true); }
});

wireDrop('v-ev-drop', 'v-ev', async (file) => {
  try {
    if (file.size > 1024 * 1024) throw new Error('Tệp bằng chứng quá lớn.');
    const data = JSON.parse(await file.text());
    state.vEvidence = { name: file.name, data };
    $('v-ev-label').innerHTML = `✓ ${esc(file.name)}`;
    $('v-ev-drop').classList.add('filled');
    updateVerifyButton();
  } catch {
    toast('Không đọc được tệp JSON bằng chứng.', true);
  }
});

function updateVerifyButton() {
  $('do-verify').disabled = !state.vFile;
}

const STATUS_UI = {
  VALID_BUT_LEGAL_STATUS_UNRESOLVED: ['ok', 'Chữ ký hậu lượng tử hợp lệ'],
  VALID: ['ok', 'Hợp lệ'],
  TAMPERED: ['bad', 'Tệp đã bị thay đổi'],
  BAD_SIGNATURE: ['bad', 'Chữ ký không hợp lệ'],
  UNKNOWN_SIGNER: ['warn', 'Không phải người ký bạn tin cậy'],
  UNTRUSTED_POLICY: ['warn', 'Policy không được tin cậy'],
  INCOMPLETE_EVIDENCE: ['warn', 'Bằng chứng không đầy đủ'],
};

$('do-verify').addEventListener('click', async () => {
  const { evidence: ev, ...res } = await verifyFile({
    bytes: state.vFile.bytes,
    fileName: state.vFile.name,
    evidence: state.vEvidence?.data ?? null,
    pinnedFingerprint: $('v-pin').value || null,
  });
  if (res.evidence_source === 'none') {
    res.summary = 'Tệp này không có bằng chứng nhúng. Hãy dùng tệp -pq-signed tải về sau khi ký, hoặc nạp thêm tệp .pq-evidence.json.';
  }
  const report = { artifact_file: state.vFile.name, evidence_file: state.vEvidence?.name ?? null, ...res };
  const [tone, title] = STATUS_UI[res.status] ?? ['warn', res.status];
  const sourceLabel = { embedded: 'nhúng trong tệp', 'detached-json': 'tệp JSON riêng', none: 'không tìm thấy' }[res.evidence_source];
  const signer = ev?.signer && res.status !== 'TAMPERED' && res.status !== 'BAD_SIGNATURE' && res.status !== 'INCOMPLETE_EVIDENCE'
    ? `<dl class="kv">
        <dt>Chủ thể (tự khai)</dt><dd>${esc(ev.signer.subject) || '<i>trống</i>'}</dd>
        <dt>Vai trò</dt><dd>${esc(ev.signer.role) || '<i>trống</i>'}</dd>
        <dt>Mã thẩm quyền</dt><dd>${esc(ev.signer.authority_id) || '<i>trống</i>'}</dd>
        <dt>Thời điểm ký</dt><dd>${esc(new Date(ev.time.signed_at).toLocaleString('vi-VN'))}</dd>
      </dl>` : '';
  $('verify-out').innerHTML = `
    <div class="banner ${tone}">
      <b>${title}</b>
      <code class="status">${res.status}</code>
      <span>${esc(res.summary)}</span>
      <small class="src">Nguồn bằng chứng: ${sourceLabel}</small>
    </div>
    ${signer}
    <ul class="checks">
      ${res.checks.map((c) => `<li class="${c.ok ? 'pass' : 'fail'}"><span class="mark">${c.ok ? '✓' : '✗'}</span>
        <div><b>${esc(c.label)}</b>${c.detail ? `<small>${esc(c.detail)}</small>` : ''}</div></li>`).join('')}
    </ul>
    <button class="btn ghost" id="dl-report">Tải báo cáo kiểm tra (.json)</button>`;
  $('dl-report').onclick = () => download(
    `${state.vFile.name.replace(/\.(pdf|png)$/i, '')}.verification.json`, JSON.stringify(report, null, 2));
});

// ---------- thông báo ----------
let toastTimer;
function toast(msg, bad = false) {
  let t = document.querySelector('.toast');
  if (!t) { t = document.createElement('div'); t.className = 'toast'; document.body.appendChild(t); }
  t.textContent = msg;
  t.classList.toggle('bad', bad);
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 3200);
}

setKey(generateKeyPair());
