if (top !== self) { document.documentElement.remove(); throw new Error('AdamsRemote does not run inside other sites'); }
const $ = id => document.getElementById(id);
const TESTRELAY = location.hostname === '127.0.0.1' ? new URLSearchParams(location.search).get('relay') : null;
const store = { get: (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } }, set: (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch { return false; } } };
let pcs = [], cur = null, ses = null, wake = null;
const coarse = matchMedia('(pointer:coarse)').matches;
const APPLE = /Mac|iPhone|iPad/.test(navigator.platform); let hostMac = false;
let mode = store.get('ar.mode', 'pad');

/* ---------- password lock ----------
   Saved computers are encrypted with the password. It is never stored or sent, so it can't be recovered. */
const Vault = {
  key: null, meta: null, invite: null, last: Date.now(), wrong: 0, IDLE: 15 * 60000, ITER: 600000,
  b(u) { return btoa(String.fromCharCode(...new Uint8Array(u))); }, u(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); },
  async derive(pw, salt, iter) { const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']); return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); },
  queue: Promise.resolve(),
  save() { const key = this.key, meta = this.meta, data = JSON.stringify(pcs); if (!key) return; return this.queue = this.queue.then(async () => { const iv = crypto.getRandomValues(new Uint8Array(12)), ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(data)); if (!store.set('ar.vault', { v: 1, ...meta, iv: this.b(iv), ct: this.b(ct) })) alert("This browser won't let the site remember computers. You'll need to add them again next time."); }); },
  async create(pw) { const salt = crypto.getRandomValues(new Uint8Array(16)); this.key = await this.derive(pw, salt, this.ITER); this.meta = { salt: this.b(salt), iter: this.ITER }; pcs = store.get('ar.pcs', []); await this.save(); try { localStorage.removeItem('ar.pcs'); } catch {} },
  async open(pw) { const v = store.get('ar.vault'), key = await this.derive(pw, this.u(v.salt), v.iter); const d = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: this.u(v.iv) }, key, this.u(v.ct)); pcs = JSON.parse(new TextDecoder().decode(d)); this.key = key; this.meta = { salt: v.salt, iter: v.iter }; },
  screen(msg = '') {
    const isNew = !store.get('ar.vault'); form(false); $('listwrap').hidden = true; $('lockb').hidden = true; $('lock').hidden = false; $('list').replaceChildren(); $('k').value = $('n').value = '';
    $('lt').textContent = isNew ? 'Create a password' : 'Enter your password'; $('lp').textContent = msg || (isNew ? 'It protects the computers you save on this device. Use at least 10 characters.' : 'Your computers stay hidden until you unlock this page.');
    $('lw2').hidden = !isNew; $('l2').required = isNew; $('l1').autocomplete = isNew ? 'new-password' : 'current-password'; $('lgo').textContent = isNew ? 'Create password' : 'Unlock'; $('lforgot').hidden = isNew; $('l1').value = $('l2').value = ''; $('lerr').textContent = '';
  },
  start() { this.screen(); const mark = () => { this.last = Date.now(); }; for (const e of ['pointerdown', 'keydown']) addEventListener(e, () => { this.check(); mark(); }, true); setInterval(() => { if (ses) mark(); this.check(); }, 10000); document.addEventListener('visibilitychange', () => this.check()); addEventListener('storage', e => { if (e.key === 'ar.vault' && this.key) this.close('Something changed in another tab. Unlock again.'); }); },
  check() { if (this.key && !ses && Date.now() - this.last > this.IDLE) this.close('Locked after 15 minutes without use.'); },
  close(msg) { if (!$('sess').hidden) leave(); this.key = this.meta = null; pcs = []; cur = null; this.screen(msg); },
  shown() { $('lock').hidden = true; $('listwrap').hidden = false; $('lockb').hidden = false; $('l1').value = $('l2').value = ''; this.last = Date.now(); this.wrong = 0; list(); if (this.invite) { fill(this.invite); this.invite = null; } },
};
$('lock').onsubmit = async e => {
  e.preventDefault(); const pw = $('l1').value, isNew = !store.get('ar.vault'); $('lerr').textContent = '';
  if (isNew && pw.length < 10) return $('lerr').textContent = 'Use at least 10 characters.';
  if (isNew && (/^(.)\1+$/.test(pw) || /^(password|1234567890|qwertyuiop|adamsremote)/i.test(pw))) return $('lerr').textContent = 'That password is too easy to guess.';
  if (isNew && pw !== $('l2').value) return $('lerr').textContent = "The two passwords don't match.";
  $('lgo').disabled = true;
  try { if (isNew) await Vault.create(pw); else { if (Vault.wrong >= 3) await new Promise(r => setTimeout(r, Math.min(30000, 1000 * 2 ** (Vault.wrong - 2)))); await Vault.open(pw); } Vault.shown(); }
  catch { Vault.wrong++; $('l1').value = ''; $('lerr').textContent = "That password isn't right."; }
  $('lgo').disabled = false;
};
$('lforgot').onclick = () => { if (!confirm('Nobody can recover this password. You can erase the saved computers on this device and add them again. Erase them now?')) return; try { localStorage.removeItem('ar.vault'); localStorage.removeItem('ar.pcs'); } catch {} Vault.wrong = 0; Vault.screen(); };
$('lockb').onclick = () => Vault.close();

/* ---------- home ---------- */
function list() {
  $('list').replaceChildren(...(pcs.length ? pcs.map(p => {
    const li = document.createElement('li'), go = document.createElement('button'), rm = document.createElement('button');
    go.className = 'go'; go.textContent = p.name; go.onclick = () => connect(p);
    rm.className = 'rm'; rm.textContent = 'Remove'; rm.onclick = () => { if (confirm('Remove ' + p.name + ' from this device?')) { pcs = pcs.filter(x => x !== p); Vault.save(); list(); } };
    li.append(go, rm); return li;
  }) : [Object.assign(document.createElement('li'), { innerHTML: '<p>None yet. Install AdamsRemote on your computer, then add it here.</p>' })]));
}
function form(on) { $('addform').hidden = !on; $('listwrap').hidden = on; $('err').textContent = ''; if (!on) stopCam(); }
$('add').onclick = () => form(true); $('cancel').onclick = () => form(false);
$('k').oninput = e => { const at = e.target.selectionStart === e.target.value.length; if (at) e.target.value = AR.format(e.target.value); };
function parse(text) { const m = /[#&]k=([^&]+)/.exec(text); if (!m) return null; const n = /[#&]n=([^&]+)/.exec(text); let name = ''; try { name = decodeURIComponent(n?.[1] || ''); } catch {} return { key: AR.format(m[1]), name: name.slice(0, 40) }; }
$('addform').onsubmit = e => {
  e.preventDefault(); const key = AR.format($('k').value);
  if (!AR.valid(key)) { $('err').textContent = 'That key isn\'t right. It has 25 letters and numbers, and never uses 0, 1, I or O.'; return; }
  const p = { key, name: $('n').value.trim() || 'My computer' };
  if ($('rem').checked) { pcs = pcs.filter(x => x.key !== key); pcs.push(p); Vault.save(); }
  $('k').value = $('n').value = ''; form(false); list(); connect(p);
};
let cam = null;
$('scan').onclick = async () => {
  try {
    if (!window.jsQR) await new Promise((ok, no) => { const s = document.createElement('script'); s.src = 'jsqr.js'; s.onload = ok; s.onerror = no; document.head.append(s); });
    cam = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    $('cam').hidden = false; $('scan').hidden = true; const v = $('camv'); v.srcObject = cam; await v.play();
    const c = document.createElement('canvas'), x = c.getContext('2d', { willReadFrequently: true });
    const tick = () => {
      if (!cam) return;
      if (v.videoWidth) { const s = Math.min(1, 640 / v.videoWidth); c.width = v.videoWidth * s; c.height = v.videoHeight * s; x.drawImage(v, 0, 0, c.width, c.height); const r = jsQR(x.getImageData(0, 0, c.width, c.height).data, c.width, c.height), p = r && parse(r.data); if (p && AR.valid(p.key)) { stopCam(); fill(p); return; } }
      setTimeout(tick, 150);
    }; tick();
  } catch { stopCam(); $('err').textContent = "The camera isn't available. Type the key instead."; }
};
function stopCam() { cam?.getTracks().forEach(t => t.stop()); cam = null; $('cam').hidden = true; $('scan').hidden = false; }
$('camx').onclick = stopCam;
function fill(p) { form(true); $('k').value = p.key; $('n').value = p.name; $('err').textContent = ''; }

/* ---------- connection ---------- */
const send = m => { if (ses?.ready && ses.ctl.readyState === 'open') ses.ctl.send(JSON.stringify(m)); };
function show(t, p, o = {}) { $('msg').hidden = false; $('mt').textContent = t; $('mp').textContent = p; $('retry').hidden = !o.retry; $('pinf').hidden = !o.pin; if (o.pin) setTimeout(() => $('pin').focus(), 50); }
let nt; function note(s) { $('note').textContent = s; $('note').className = 'on'; clearTimeout(nt); nt = setTimeout(() => $('note').className = '', 4000); }
function close() { const s = ses; ses = null; if (!s) return; clearInterval(s.hello); clearTimeout(s.limit); clearTimeout(s.lost); clearInterval(s.ping); s.link?.close(); s.pc?.close(); $('v').srcObject = null; }
const WHY = { ended: ['Disconnected', 'The session was ended on the computer.'], off: ['Remote access is off', 'Turn it on in AdamsRemote on the computer.'], declined: ['Not allowed', 'The connection was declined on the computer.'], newkey: ['The key changed', 'Go back and connect again. If that fails, remove this computer and add it again.'], timeout: ['Timed out', 'Try connecting again.'] };

let lastPin = ''; // kept only while this session is open, so signing in to Windows doesn't ask for it again
function connect(p, quiet) {
  close(); cur = p; $('home').hidden = true; $('sess').hidden = false; menu(false); setKeys(false);
  show(quiet ? 'Reconnecting' : 'Connecting to ' + p.name, 'This usually takes a few seconds.');
  const newSid = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), x => x.toString(16).padStart(2, '0')).join('');
  const s = ses = { sid: newSid(), queue: [], ready: false, quiet, tries: 0 };
  const alive = () => ses === s;
  s.link = new AR.Link({
    key: p.key, role: 'view', relays: TESTRELAY ? [TESTRELAY] : undefined,
    onState: n => { if (alive() && n && !s.pc) s.link.send({ t: 'hello', sid: s.sid }); },
    onMessage: async m => {
      if (!alive() || m.sid !== s.sid) return;
      if (m.t === 'busy') return end('The computer is busy', 'Three devices are already connected.');
      if (m.t === 'ice') s.there = (s.there || new Set()).add(/ typ (\w+)/.exec(m.c?.candidate)?.[1] || '?');
      if (m.t === 'offer' && !s.pc && !s.offered) {
        s.offered = true;
        clearInterval(s.hello); show('Found ' + p.name, 'Setting up the screen.');
        const relay = window.RELAY ? await Promise.race([RELAY().catch(() => []), new Promise(r => setTimeout(r, 3000, []))]) : []; if (!alive()) return;
        const c = s.pc = new RTCPeerConnection({ iceServers: TESTRELAY ? [] : [...AR.ICE, ...relay] }); const ms = new MediaStream();
        c.ontrack = e => { ms.addTrack(e.track); if (e.receiver.jitterBufferTarget !== undefined) e.receiver.jitterBufferTarget = 0; $('v').srcObject = ms; $('v').play().catch(() => {}); };
        c.onicecandidate = e => { if (!e.candidate) return; s.here = (s.here || new Set()).add(e.candidate.type || '?'); s.link.send({ t: 'ice', sid: s.sid, c: e.candidate.toJSON() }); };
        c.ondatachannel = e => { if (e.channel.label === 'ctl') { s.ctl = e.channel; s.ctl.onmessage = x => alive() && onCtl(s, JSON.parse(x.data)); s.ctl.onclose = () => alive() && again(); } else { s.fch = e.channel; } };
        c.onconnectionstatechange = () => {
          if (!alive()) return; clearTimeout(s.lost);
          if (c.connectionState === 'connected') clearTimeout(s.limit);
          if (c.connectionState === 'failed') s.ready || (!p.help && ++blocked < 3) ? again() : end("Couldn't get through", 'The computer answered, but the two networks would not connect after three tries. Try again in a minute, or use other Wi-Fi or mobile data. (Phone: ' + [...s.here || ['none']].join(', ') + '. Computer: ' + [...s.there || ['none']].join(', ') + '.)');
          if (c.connectionState === 'disconnected') { note('Weak connection'); s.lost = setTimeout(() => alive() && again(), 6000); }
        };
        await c.setRemoteDescription({ type: 'offer', sdp: m.sdp }); for (const i of s.queue) c.addIceCandidate(i).catch(() => {});
        await c.setLocalDescription(await c.createAnswer()); s.link.send({ t: 'answer', sid: s.sid, sdp: c.localDescription.sdp });
      } else if (m.t === 'ice') s.pc?.remoteDescription ? s.pc.addIceCandidate(m.c).catch(() => {}) : s.queue.push(m.c);
    },
  });
  s.link.open(); let asks = 0;
  s.hello = setInterval(() => {
    // Version 2.3.0 and older answer each session number once. If that answer got lost, ask under a new number.
    if (++asks === 2 && !p.help && !s.pc) { s.sid = newSid(); s.queue = []; }
    s.link.send({ t: 'hello', sid: s.sid });
  }, 2500);
  s.limit = setTimeout(() => alive() && (quiet && retries < 8 ? again() : end("Can't reach " + p.name, s.link.count() ? p.help ? 'Check the code with them. It works once and lasts 30 minutes.' : "Check that it's on, awake and online, that AdamsRemote says Ready, and that its key hasn't changed." : "This device can't reach the internet, or the network blocks AdamsRemote.")), 25000);
}
function end(t, p) { lastPin = ''; blocked = 0; close(); show(t, p, { retry: true }); }
let blocked = 0; let retries = 0; function again() { if (cur?.help) return end('The help session ended', 'Help codes work once. Ask for a new code to connect again.'); if (retries++ < 8 && cur) connect(cur, true); else end('Connection lost', 'Check your internet, then try again.'); }
$('retry').onclick = () => { retries = blocked = 0; connect(cur); };
function leave() { send({ t: 'bye' }); const s = ses; ses = null; setTimeout(() => { s?.link?.close(); s?.pc?.close(); }, 200); if (s) { clearInterval(s.hello); clearTimeout(s.limit); clearTimeout(s.lost); clearInterval(s.ping); } $('v').srcObject = null; $('sess').hidden = true; $('home').hidden = false; $('ta').blur(); lastPin = ''; wake?.release().catch(() => {}); wake = null; retries = 0; }
$('back').onclick = $('end').onclick = leave;
$('pinf').onsubmit = e => { e.preventDefault(); lastPin = $('pin').value; ses?.ctl?.send(JSON.stringify({ t: 'pin', pin: lastPin })); $('pin').value = ''; $('mp').textContent = 'Checking. If the computer asks for approval, someone needs to allow it there.'; };

function onCtl(s, m) {
  if (m.t === 'wait') { clearTimeout(s.limit); show('Waiting for them to allow you', 'Ask them to press Allow on their computer.'); }
  else if (m.t === 'pin' && s.quiet && lastPin && !m.bad && !m.wait) { s.ctl.send(JSON.stringify({ t: 'pin', pin: lastPin })); s.quiet = false; }
  else if (m.t === 'pin') show('Enter your PIN', m.wait ? `Too many wrong tries. Wait ${m.wait} minutes.` : m.bad ? "That PIN isn't right." : 'This computer asks for a PIN on every connection.', { pin: true });
  else if (m.t === 'state') {
    s.ready = true; platform(m.platform === 'darwin'); retries = blocked = 0; clearTimeout(s.limit);
    if (!s.ping) s.ping = setInterval(() => send({ t: 'ping', n: Date.now() }), 10000);
    if (m.locked) show('The computer is locked', hostMac ? "AdamsRemote can't unlock a Mac yet. Unlock it there, and this screen comes back by itself." : "Turn on Work when locked in AdamsRemote on that computer to unlock it from here. Once it's unlocked, this screen comes back by itself."); else $('msg').hidden = true; if (m.signin && !s.signin) note('This is the Windows sign-in screen. Click it, then type your Windows PIN or password.'); s.signin = m.signin;
    $('scr').replaceChildren(...(m.displays.length > 1 ? m.displays.map(d => Object.assign(document.createElement('button'), { textContent: d.label, className: d.id === m.display ? 'on' : '', onclick: () => { send({ t: 'display', id: d.id }); menu(false); } })) : []));
    navigator.wakeLock?.request('screen').then(w => wake = w).catch(() => {}); layout();
  } else if (m.t === 'bye') { const w = WHY[m.why] || WHY.ended; end(...w); }
  else if (m.t === 'note' || m.t === 'filedone') note(m.s);
  else if (m.t === 'clip') ask("Copied on the computer", m.s || '', 'Copy to this device', async t => { try { await navigator.clipboard.writeText(t); note('Copied'); } catch { note('Select the text and copy it'); } });
}

function platform(mac) {
  hostMac = mac; const t = (q, x) => { document.querySelector(q).textContent = x; };
  t('[data-m="91"]', mac ? 'Cmd' : 'Win'); t('[data-m="18"]', mac ? 'Option' : 'Alt');
  const c = { copy: '67', paste: '86', undo: '90' }; for (const k in c) document.querySelector(`[data-q=${k}]`).dataset.c = (mac ? '91,' : '17,') + c[k];
  document.querySelector('[data-q=switch]').dataset.c = mac ? '91,9' : '18,9';
  const d = document.querySelector('[data-q=desk]'); d.dataset.c = mac ? '91,32' : '91,68'; d.textContent = mac ? 'Spotlight' : 'Desktop';
  const x = document.querySelector('[data-q=task]'); x.dataset.c = mac ? '91,18,27' : '17,16,27'; x.textContent = mac ? 'Force quit' : 'Task Manager';
}
// Shortcuts feel native: Cmd on a Mac keyboard acts as Ctrl on Windows, and the other way round.
const real = k => APPLE && !hostMac ? (k === 91 || k === 92 ? 162 : k) : !APPLE && hostMac ? (k === 162 || k === 163 ? 91 : k === 91 || k === 92 ? 162 : k) : k;

/* ---------- picture, zoom, pointer ---------- */
const st = $('stage'), v = $('v'); let z = 1, ox = 0, oy = 0, base = 1, W = 1, H = 1, cx = .5, cy = .5;
function layout() {
  if (!v.videoWidth) return; W = st.clientWidth; H = st.clientHeight; base = Math.min(W / v.videoWidth, H / v.videoHeight);
  const s = base * z, w = v.videoWidth * s, h = v.videoHeight * s;
  ox = w <= W ? (W - w) / 2 : Math.min(0, Math.max(W - w, ox)); oy = h <= H ? (H - h) / 2 : Math.min(0, Math.max(H - h, oy));
  v.style.width = v.videoWidth + 'px'; v.style.height = v.videoHeight + 'px'; v.style.transform = `translate(${ox}px,${oy}px) scale(${s})`;
  $('cur').style.transform = `translate(${ox + cx * w}px,${oy + cy * h}px)`;
}
v.onresize = v.onloadedmetadata = layout; new ResizeObserver(layout).observe(st);
const size = () => [v.videoWidth * base * z, v.videoHeight * base * z];
const at = (x, y) => { const r = st.getBoundingClientRect(), [w, h] = size(); return [Math.min(1, Math.max(0, (x - r.left - ox) / w)), Math.min(1, Math.max(0, (y - r.top - oy) / h))]; };
let dirty = false; function flush() { if (dirty) { dirty = false; send({ t: 'move', x: cx, y: cy }); } }
function moveTo(x, y) { cx = Math.min(1, Math.max(0, x)); cy = Math.min(1, Math.max(0, y)); if (!dirty) { dirty = true; requestAnimationFrame(flush); } }
const btn = (b, d) => { flush(); send({ t: 'btn', b, d }); };
const click = b => { btn(b, 1); btn(b, 0); };
function follow() { const [w, h] = size(), px = ox + cx * w, py = oy + cy * h, m = 50; if (w > W) { if (px < m) ox += m - px; if (px > W - m) ox -= px - W + m; } if (h > H) { if (py < m) oy += m - py; if (py > H - m) oy -= py - H + m; } layout(); }

const T = new Map(); let g = null, lastTap = 0, lp = 0;
st.addEventListener('pointerdown', e => {
  if (!ses?.ready) return; e.preventDefault(); menu(false); try { st.setPointerCapture(e.pointerId); } catch {}
  if (e.pointerType === 'mouse') { $('cur').hidden = true; moveTo(...at(e.clientX, e.clientY)); btn(['left', 'middle', 'right'][e.button] || 'left', 1); if (!kbd) st.focus(); return; }
  T.set(e.pointerId, { x: e.clientX, y: e.clientY });
  if (T.size === 1) {
    g = { x: e.clientX, y: e.clientY, t: Date.now(), moved: false, drag: false, max: 1 }; $('cur').hidden = mode !== 'pad';
    if (mode === 'pad' && Date.now() - lastTap < 280) { g.drag = true; btn('left', 1); }
    if (mode === 'touch') { moveTo(...at(e.clientX, e.clientY)); lp = setTimeout(() => { if (g && !g.moved && g.max === 1) { click('right'); g.done = true; navigator.vibrate?.(20); } }, 550); }
  } else if (T.size === 2 && g) { clearTimeout(lp); if (g.drag) { btn('left', 0); g.drag = false; } g.max = 2; const [a, b] = [...T.values()]; g.two = { d: Math.hypot(a.x - b.x, a.y - b.y), x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, kind: '' }; }
});
st.addEventListener('pointermove', e => {
  if (!ses?.ready) return;
  if (e.pointerType === 'mouse') { moveTo(...at(e.clientX, e.clientY)); return; }
  const p = T.get(e.pointerId); if (!p || !g) return; const dx = e.clientX - p.x, dy = e.clientY - p.y; p.x = e.clientX; p.y = e.clientY;
  if (T.size === 1 && g.max === 1) {
    if (!g.moved && Math.hypot(e.clientX - g.x, e.clientY - g.y) < 8) return;
    if (!g.moved) { g.moved = true; clearTimeout(lp); if (mode === 'touch' && !g.done) { g.drag = true; btn('left', 1); } }
    if (g.done) return;
    if (mode === 'pad') { const [w, h] = size(), k = 1.2 + Math.min(2, Math.hypot(dx, dy) / 12); moveTo(cx + dx * k / w, cy + dy * k / h); follow(); } else moveTo(...at(e.clientX, e.clientY));
  } else if (T.size === 2 && g.two) {
    const [a, b] = [...T.values()], d = Math.hypot(a.x - b.x, a.y - b.y), mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2, q = g.two;
    if (!q.kind) { if (Math.abs(d - q.d) > 18) q.kind = 'zoom'; else if (Math.hypot(mx - q.x, my - q.y) > 10) q.kind = 'scroll'; else return; g.moved = true; q.d = d; q.x = mx; q.y = my; }
    if (q.kind === 'zoom') { const r = st.getBoundingClientRect(), nz = Math.min(8, Math.max(1, z * d / q.d)), f = nz / z; ox = mx - r.left - (q.x - r.left - ox) * f; oy = my - r.top - (q.y - r.top - oy) * f; z = nz; layout(); }
    else send({ t: 'wheel', x: -(mx - q.x) * 4, y: (my - q.y) * 4 });
    q.d = d; q.x = mx; q.y = my;
  }
});
function up(e) {
  if (e.pointerType === 'mouse') { btn(['left', 'middle', 'right'][e.button] || 'left', 0); return; }
  if (!T.delete(e.pointerId) || !g) return; clearTimeout(lp); if (T.size) return;
  const quick = Date.now() - g.t < 350;
  if (g.drag) { btn('left', 0); if (!g.moved && quick) lastTap = 0; }
  else if (!g.moved && !g.done && quick && e.type === 'pointerup') { if (g.max === 2) click('right'); else { click('left'); lastTap = Date.now(); } }
  g = null;
}
st.addEventListener('pointerup', up); st.addEventListener('pointercancel', up);
st.addEventListener('wheel', e => { e.preventDefault(); const k = e.deltaMode === 1 ? 40 : 1.2; send({ t: 'wheel', x: e.deltaX * k, y: -e.deltaY * k }); }, { passive: false });
st.addEventListener('contextmenu', e => e.preventDefault()); document.addEventListener('gesturestart', e => e.preventDefault());

/* ---------- keyboard ---------- */
const VK = { Backspace: 8, Tab: 9, Enter: 13, NumpadEnter: 13, ShiftLeft: 160, ShiftRight: 161, ControlLeft: 162, ControlRight: 163, AltLeft: 164, AltRight: 165, Pause: 19, CapsLock: 20, Escape: 27, Space: 32, PageUp: 33, PageDown: 34, End: 35, Home: 36, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, PrintScreen: 44, Insert: 45, Delete: 46, MetaLeft: 91, MetaRight: 92, ContextMenu: 93, Semicolon: 186, Equal: 187, Comma: 188, Minus: 189, Period: 190, Slash: 191, Backquote: 192, BracketLeft: 219, Backslash: 220, BracketRight: 221, Quote: 222, NumpadMultiply: 106, NumpadAdd: 107, NumpadSubtract: 109, NumpadDecimal: 110, NumpadDivide: 111 };
for (let i = 0; i < 26; i++) VK['Key' + String.fromCharCode(65 + i)] = 65 + i; for (let i = 0; i < 10; i++) { VK['Digit' + i] = 48 + i; VK['Numpad' + i] = 96 + i; } for (let i = 1; i < 13; i++) VK['F' + i] = 111 + i;
const mods = new Set(), down = new Set(); let kbd = false;
const tap = k => { for (const m of mods) send({ t: 'key', k: m, d: 1 }); send({ t: 'key', k, d: 1 }); send({ t: 'key', k, d: 0 }); for (const m of [...mods].reverse()) send({ t: 'key', k: m, d: 0 }); clearMods(); };
function clearMods() { mods.clear(); document.querySelectorAll('[data-m]').forEach(b => { b.classList.remove('on'); b.setAttribute('aria-pressed', 'false'); }); }
const ta = $('ta'), PADT = '          '; const reset = () => { ta.value = PADT; try { ta.setSelectionRange(10, 10); } catch {} };
function setKeys(on) { kbd = on; $('keys').hidden = !on; $('bkey').setAttribute('aria-pressed', on); if (on) { reset(); ta.focus(); } else { ta.blur(); clearMods(); } }
$('bkey').onclick = () => { menu(false); setKeys(!kbd); };
function type(s) {
  for (const part of s.split(/(\n)/)) { if (!part) continue; if (part === '\n') tap(13); else if (mods.size && part.length === 1 && VK['Key' + part.toUpperCase()]) tap(VK['Key' + part.toUpperCase()]); else if (mods.size && /^[0-9]$/.test(part)) tap(48 + +part); else { send({ t: 'text', s: part }); clearMods(); } }
}
ta.addEventListener('input', e => {
  if (e.isComposing) return; const val = ta.value;
  let i = 0; while (i < PADT.length && val[i] === ' ' && i < val.length) i++;
  // Compare against the padding: anything missing was deleted, anything after it was typed.
  if (val.startsWith(PADT)) type(val.slice(10)); else { for (let n = 10 - i; n > 0; n--) tap(8); if (val.length > i) type(val.slice(i)); }
  reset();
});
ta.addEventListener('compositionend', () => { const x = ta.value; if (x.startsWith(PADT) && x.length > 10) type(x.slice(10)); reset(); });
const typing = () => !$('sess').hidden && ses?.ready && $('msg').hidden && !$('dlg').open;
addEventListener('keydown', e => {
  if (!typing()) return; const raw = VK[e.code], k = raw && real(raw);
  if (coarse && document.activeElement === ta && (!k || (!e.ctrlKey && !e.metaKey && !e.altKey && (e.key.length === 1 || e.key === 'Backspace' || e.key === 'Enter' || e.key === 'Shift')))) return; // phone keyboard: handled as text
  if (e.target.closest?.('button') && (e.key === 'Enter' || e.key === ' ')) e.target.blur();
  if (!k || e.isComposing) return; e.preventDefault(); send({ t: 'key', k, d: 1 });
  if (APPLE && e.metaKey && raw !== 91 && raw !== 92) send({ t: 'key', k, d: 0 }); else down.add(k); // Macs never report the key coming up while Cmd is held
});
addEventListener('keyup', e => { const k = VK[e.code] && real(VK[e.code]); if (!k || !down.has(k)) return; e.preventDefault(); down.delete(k); send({ t: 'key', k, d: 0 });
  if (e.code.startsWith('Meta')) letgo(); });
function letgo() { for (const k of down) send({ t: 'key', k, d: 0 }); down.clear(); }
addEventListener('blur', letgo);
document.querySelectorAll('#keys button').forEach(b => { b.addEventListener('mousedown', e => e.preventDefault()); b.onclick = () => {
  if (b.dataset.m) { const m = +b.dataset.m, on = !mods.has(m); on ? mods.add(m) : mods.delete(m); b.classList.toggle('on', on); b.setAttribute('aria-pressed', on); }
  else if (b.dataset.c) { const c = b.dataset.c.split(',').map(Number); for (const k of c) send({ t: 'key', k, d: 1 }); for (const k of c.reverse()) send({ t: 'key', k, d: 0 }); } else tap(+b.dataset.k); if (kbd) ta.focus(); }; });
$('bright').onclick = () => { menu(false); click('right'); };

/* ---------- menu ---------- */
function menu(on) { $('menu').hidden = !on; $('bmenu').setAttribute('aria-expanded', on); $('bmenu').classList.toggle('on', on); }
$('bmenu').onclick = () => menu($('menu').hidden);
function setMode(m) { mode = m; store.set('ar.mode', m); $('mpad').className = m === 'pad' ? 'on' : ''; $('mtouch').className = m === 'touch' ? 'on' : ''; $('cur').hidden = m !== 'pad' || !coarse;
  $('mhelp').textContent = m === 'pad' ? 'Slide to move the pointer. Tap to click, tap twice and hold to drag. Two fingers scroll, right-click or zoom.' : 'Tap where you want to click. Hold for right-click. Slide to drag. Two fingers scroll or zoom.'; }
$('mpad').onclick = () => setMode('pad'); $('mtouch').onclick = () => setMode('touch');
$('fit').onclick = () => { z = 1; layout(); menu(false); };
$('snd').onclick = () => { v.muted = !v.muted; $('snd').textContent = v.muted ? 'Turn sound on' : 'Turn sound off'; v.play().catch(() => {}); };
function ask(t, text, ok, f) { $('dt').textContent = t; $('dtext').value = text; $('dok').textContent = ok; const d = $('dlg'); d.returnValue = ''; d.onclose = () => { if (d.returnValue === 'ok') f($('dtext').value); }; d.showModal(); }
$('paste').onclick = () => { menu(false); ask('Send text to the computer', '', 'Send', s => s && send({ t: 'clipset', s: s.slice(0, 50000) })); };
$('copy').onclick = () => { menu(false); send({ t: 'clipget' }); };
$('filebtn').onclick = () => { menu(false); $('file').click(); };
$('file').onchange = async e => {
  const f = e.target.files[0], s = ses; e.target.value = ''; if (!f || !s?.ready || s.sending) return; if (f.size > 2 ** 30) return note('That file is over the 1 GB limit'); s.sending = true;
  try {
    const c = s.fch; c.bufferedAmountLowThreshold = 262144; c.send(JSON.stringify({ start: 1, name: f.name, size: f.size })); let last = 0;
    for (let o = 0; o < f.size; o += 65536) { const buf = new Uint8Array(await f.slice(o, o + 65536).arrayBuffer());
      for (let i = 0; i < buf.length; i += 16384) c.send(buf.subarray(i, i + 16384)); 
      if (c.bufferedAmount > 1048576) await new Promise((r, j) => { c.onbufferedamountlow = r; c.onclose = j; }); if (Date.now() - last > 700) { last = Date.now(); note('Sending ' + f.name + ' ' + Math.round(o / f.size * 100) + '%'); } }
    c.send(JSON.stringify({ end: 1 }));
  } catch { note('The file didn\'t finish sending. Try again.'); } s.sending = false;
};

/* ---------- start ---------- */
const vv = window.visualViewport; if (vv) { const fix = () => { $('sess').style.height = vv.height + 'px'; $('sess').style.top = vv.offsetTop + 'px'; $('sess').style.bottom = 'auto'; }; vv.onresize = vv.onscroll = fix; fix(); }
document.addEventListener('visibilitychange', () => { if (!document.hidden && ses?.ready) { v.play().catch(() => {}); navigator.wakeLock?.request('screen').then(w => wake = w).catch(() => {}); } });
st.tabIndex = -1; setMode(mode); const HOSTED = !!window.AR_CONFIG?.url; $('listwrap').hidden = true;
const inv = parse(location.hash); if (inv && !HOSTED) { history.replaceState(null, '', location.pathname + location.search); if (AR.valid(inv.key)) Vault.invite = inv; }
if (!HOSTED) Vault.start();
