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
  generateKeyPair, keyFingerprint, shortFingerprint, signArtifact, verifyArtifact,
  b64urlEncode, b64urlDecode, detectMediaType,
} from './pqc.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
const MAX_SIZE = 50 * 1024 * 1024;

const state = { keyPair: null, fp: '', signFile: null, vFile: null, vEvidence: null, lastEvidence: null };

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
    updateSignButton();
  } catch (err) {
    toast(err.message, true);
  }
});

function updateSignButton() {
  $('do-sign').disabled = !(state.signFile && state.keyPair);
}

$('do-sign').addEventListener('click', async () => {
  const btn = $('do-sign');
  btn.disabled = true; btn.textContent = 'Đang ký…';
  try {
    const t0 = performance.now();
    const evidence = await signArtifact({
      bytes: state.signFile.bytes,
      fileName: state.signFile.name,
      keyPair: state.keyPair,
      signer: {
        subject: $('f-subject').value,
        role: $('f-role').value,
        authority_id: $('f-authority').value,
      },
    });
    const ms = performance.now() - t0;
    state.lastEvidence = evidence;
    const evName = `${state.signFile.name}.pq-evidence.json`;
    const sigLen = b64urlDecode(evidence.signature.value).length;
    const out = $('sign-result');
    out.classList.remove('hidden');
    out.innerHTML = `
      <div class="banner ok"><b>Đã ký xong</b> trong ${ms.toFixed(0)} ms</div>
      <dl class="kv">
        <dt>SHA-384 của tệp</dt><dd class="mono">${evidence.artifact.sha384.slice(0, 48)}…</dd>
        <dt>Fingerprint khóa</dt><dd class="mono">${shortFingerprint(state.fp)}</dd>
        <dt>Chữ ký ML-DSA-65</dt><dd>${sigLen.toLocaleString('vi-VN')} byte</dd>
        <dt>Thời điểm ký</dt><dd>${new Date(evidence.time.signed_at).toLocaleString('vi-VN')}</dd>
      </dl>
      <div class="btnrow">
        <button class="btn primary" id="dl-ev">Tải gói bằng chứng</button>
        <button class="btn ghost" id="go-verify">Kiểm tra ngay →</button>
        <button class="btn ghost" id="copy-fp">Sao chép fingerprint</button>
      </div>
      <p class="note">Gửi người nhận <b>tệp gốc</b> + <b>${esc(evName)}</b>. Gửi fingerprint qua một kênh khác (tin nhắn, điện thoại) để họ đối chiếu.</p>`;
    $('dl-ev').onclick = () => download(evName, JSON.stringify(evidence, null, 2));
    $('copy-fp').onclick = async () => {
      try { await navigator.clipboard.writeText(state.fp); toast('Đã sao chép fingerprint.'); }
      catch { toast(state.fp); }
    };
    $('go-verify').onclick = () => {
      state.vFile = { name: state.signFile.name, bytes: state.signFile.bytes };
      state.vEvidence = { name: evName, data: evidence };
      $('v-file-label').innerHTML = `✓ ${esc(state.signFile.name)}`;
      $('v-ev-label').innerHTML = `✓ ${esc(evName)}`;
      $('v-file-drop').classList.add('filled'); $('v-ev-drop').classList.add('filled');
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
  $('do-verify').disabled = !(state.vFile && state.vEvidence);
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
  const res = await verifyArtifact({
    bytes: state.vFile.bytes,
    evidence: state.vEvidence.data,
    pinnedFingerprint: $('v-pin').value || null,
  });
  const report = { artifact_file: state.vFile.name, evidence_file: state.vEvidence.name, ...res };
  const [tone, title] = STATUS_UI[res.status] ?? ['warn', res.status];
  const ev = state.vEvidence.data;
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
