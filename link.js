// Encrypted signalling shared by the Windows app and the website.
// The access key never leaves the devices. Relays only see a hashed topic and ciphertext.
(function (root) {
  const RELAYS = ['wss://broker.emqx.io:8084/mqtt', 'wss://broker.hivemq.com:8884/mqtt', 'wss://test.mosquitto.org:8081/mqtt'];
  const ICE = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }];
  const ALPHA = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // 32 symbols, no 0 1 I O
  const te = new TextEncoder(), td = new TextDecoder();

  function newKey() {
    const b = crypto.getRandomValues(new Uint8Array(25));
    return format(Array.from(b, x => ALPHA[x & 31]).join(''));
  }
  const clean = k => String(k || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const format = k => clean(k).replace(/(.{5})(?=.)/g, '$1-');
  const valid = k => { k = clean(k); return k.length === 25 && [...k].every(c => ALPHA.includes(c)); };
  const b64 = u => { let s = ''; for (const x of u) s += String.fromCharCode(x); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

  async function derive(key) {
    const ikm = await crypto.subtle.importKey('raw', te.encode(clean(key)), 'HKDF', false, ['deriveBits', 'deriveKey']);
    const p = info => ({ name: 'HKDF', hash: 'SHA-256', salt: te.encode('adamsremote-v1'), info: te.encode(info) });
    const t = new Uint8Array(await crypto.subtle.deriveBits(p('topic'), ikm, 128));
    const aes = await crypto.subtle.deriveKey(p('aes'), ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    return { topic: 'adamsremote/v1/' + Array.from(t, x => x.toString(16).padStart(2, '0')).join(''), aes };
  }

  // role: 'pc' or 'view'. Messages from your own role are ignored.
  class Link {
    constructor({ key, role, onMessage, onState, relays }) {
      Object.assign(this, { key, role, onMessage, onState: onState || (() => {}) });
      this.relays = relays || RELAYS; this.clients = []; this.seen = new Set(); this.closed = false;
    }
    async open() {
      const d = await derive(this.key); if (this.closed) return;
      this.topic = d.topic; this.aes = d.aes;
      const other = this.role === 'pc' ? 'view' : 'pc';
      for (const url of this.relays) {
        const c = root.mqtt.connect(url, { clean: true, reconnectPeriod: 5000, connectTimeout: 10000, keepalive: 30, timerVariant: 'native', clientId: 'ar' + b64(crypto.getRandomValues(new Uint8Array(12))).replace(/\W/g, '') });
        c.ready = false;
        c.on('connect', () => c.subscribe(this.topic + '/' + other, { qos: 0 }, e => { c.ready = !e; this.state(); }));
        c.on('close', () => { c.ready = false; this.state(); });
        c.on('error', () => {});
        c.on('message', (_, buf) => this.receive(buf));
        this.clients.push(c);
      }
    }
    count() { return this.clients.filter(c => c.ready).length; }
    state() { if (!this.closed) this.onState(this.count()); }
    async receive(buf) {
      if (this.closed || buf.length > 100000) return;
      try {
        const raw = unb64(typeof buf === 'string' ? buf : td.decode(buf));
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: te.encode(this.role === 'pc' ? 'view' : 'pc') }, this.aes, raw.slice(12));
        const m = JSON.parse(td.decode(plain));
        if (this.seen.has(m.id)) return;
        this.seen.add(m.id); if (this.seen.size > 500) this.seen.delete(this.seen.values().next().value);
        this.onMessage(m);
      } catch (e) { /* wrong key or noise: ignore */ }
    }
    async send(m) {
      if (this.closed) return;
      m.id = b64(crypto.getRandomValues(new Uint8Array(9)));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(this.role) }, this.aes, te.encode(JSON.stringify(m))));
      const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
      const s = b64(out);
      for (const c of this.clients) if (c.ready) c.publish(this.topic + '/' + this.role, s, { qos: 0 });
    }
    close() { this.closed = true; for (const c of this.clients) c.end(true); this.clients = []; }
  }
  root.AR = { Link, ICE, RELAYS, newKey, clean, format, valid };
})(typeof window !== 'undefined' ? window : globalThis);
