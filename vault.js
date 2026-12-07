// MyComics vault client: the owner's private collection, read from their Cloudflare R2 bucket with a read-only key.
// Shared by index.html and scan.html (published as vault.js). Plain script, no build step; exposes window.MCVault.
//
// The connection (account, bucket, read-only key id and secret) arrives once, from the QR code or the text on
// Collectr's Connect a phone page, and is kept in this app's localStorage (a Home Screen app has its own, apart from
// Safari's). Every file is fetched by a presigned URL (AWS Signature V4, query form), signed here synchronously so a
// card's <img src> can be set at once. URLs are signed from the start of the current week (UTC Monday) for 7 days,
// so the same picture keeps the same address all week and the browser's cache serves it.
(function () {
  'use strict';
  const KEY = 'mycomics.vault';
  const PREFIX = 'mycomics1:';

  // --- SHA-256 and HMAC, synchronous (crypto.subtle is async, and an <img src> cannot wait) ---
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const utf8 = s => new TextEncoder().encode(s);
  function sha256(bytes) {
    const n = bytes.length, total = ((n + 9 + 63) >> 6) << 6, m = new Uint8Array(total);
    m.set(bytes); m[n] = 0x80;
    const bits = n * 8, dv = new DataView(m.buffer);
    dv.setUint32(total - 8, Math.floor(bits / 2 ** 32)); dv.setUint32(total - 4, bits >>> 0);
    const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const W = new Uint32Array(64);
    const r = (x, k) => (x >>> k) | (x << (32 - k));
    for (let o = 0; o < total; o += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + 4 * i);
      for (let i = 16; i < 64; i++) {
        const s0 = r(W[i - 15], 7) ^ r(W[i - 15], 18) ^ (W[i - 15] >>> 3), s1 = r(W[i - 2], 17) ^ r(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) >>> 0;
        const t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    const out = new Uint8Array(32), ov = new DataView(out.buffer);
    H.forEach((x, i) => ov.setUint32(4 * i, x));
    return out;
  }
  function hmac(key, msg) {
    if (key.length > 64) key = sha256(key);
    const k = new Uint8Array(64); k.set(key);
    const inner = new Uint8Array(64 + msg.length), outer = new Uint8Array(96);
    for (let i = 0; i < 64; i++) { inner[i] = k[i] ^ 0x36; outer[i] = k[i] ^ 0x5c; }
    inner.set(msg, 64); outer.set(sha256(inner), 64);
    return sha256(outer);
  }
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  // RFC 3986 encoding, as SigV4 wants it (encodeURIComponent leaves !'()* alone).
  const enc = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());

  // The start of the week (Monday 00:00 UTC) a URL is signed from, as SigV4's YYYYMMDDTHHMMSSZ.
  function weekStart(now) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
    return d.toISOString().replace(/[-:]/g, '').replace(/\.\d+/, '');
  }

  // A presigned GET URL for key (a path in the bucket), valid 7 days from amzDate.
  function presign(conn, key, amzDate) {
    const ds = amzDate.slice(0, 8), host = `${conn.a}.r2.cloudflarestorage.com`, scope = `${ds}/auto/s3/aws4_request`;
    const uri = '/' + [conn.b, ...key.split('/')].map(enc).join('/');
    const q = [['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'], ['X-Amz-Credential', `${conn.k}/${scope}`], ['X-Amz-Date', amzDate],
               ['X-Amz-Expires', '604800'], ['X-Amz-SignedHeaders', 'host']]
      .map(([k, v]) => `${enc(k)}=${enc(v)}`).sort().join('&');
    const creq = `GET\n${uri}\n${q}\nhost:${host}\n\nhost\nUNSIGNED-PAYLOAD`;
    const sts = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${hex(sha256(utf8(creq)))}`;
    let sk = utf8('AWS4' + conn.s);
    for (const part of [ds, 'auto', 's3', 'aws4_request']) sk = hmac(sk, utf8(part));
    return `https://${host}${uri}?${q}&X-Amz-Signature=${hex(hmac(sk, utf8(sts)))}`;
  }

  // --- The connection ---
  // The text Collectr shows (and the QR code holds): "mycomics1:" + base64url of {v, a, b, k, s}.
  function parse(text) {
    text = (text || '').trim();
    const m = text.match(/#connect=([A-Za-z0-9_-]+)/);
    let b64 = m ? m[1] : text.startsWith(PREFIX) ? text.slice(PREFIX.length) : null;
    if (!b64) return null;
    try {
      const json = atob(b64.replace(/-/g, '+').replace(/_/g, '/'));
      const c = JSON.parse(json);
      return c && c.v === 1 && c.a && c.b && c.k && c.s ? { v: 1, a: c.a, b: c.b, k: c.k, s: c.s } : null;
    } catch (e) { return null; }
  }
  function load() { try { return parse(localStorage.getItem(KEY)); } catch (e) { return null; } }
  function save(c) {
    const text = PREFIX + btoa(JSON.stringify(c)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    try { localStorage.setItem(KEY, text); return true; } catch (e) { return false; }
  }
  // When this phone last heard from the vault and had its newest collection (ms), for the Settings screen; null before.
  const SYNCED = KEY + '.synced';
  function synced() { try { return +localStorage.getItem(SYNCED) || null; } catch (e) { return null; } }
  function markSynced() { try { localStorage.setItem(SYNCED, Date.now()); } catch (e) { /* shown as not yet */ } }
  function forget() { try { localStorage.removeItem(KEY); localStorage.removeItem(SYNCED); } catch (e) { /* nothing kept */ } }

  // A connection arriving in the address ("#connect=..." from the QR code opened by the Camera app): kept, then taken
  // out of the address so it is not left in history or a shared link.
  function fromAddress() {
    const c = parse(location.hash);
    if (!c) return null;
    save(c);
    history.replaceState(null, '', location.pathname + location.search);
    return c;
  }

  const conn = () => load();
  const url = (key, now = new Date()) => presign(conn(), key, weekStart(now));
  // A path the page shows: the vault's when connected (my covers, my missing list's pictures), else as published.
  const asset = p => (conn() && /^(t|f|m)\//.test(p) ? url(p) : p);

  // The collection: collection.json, kept in the browser's cache store under the vault's version (version.json), so the
  // app opens at once (and without signal) and downloads only when a newer vault was pushed. Returns {data, version, fresh}.
  async function collection(onStatus = () => {}) {
    const c = conn(), store = 'caches' in window ? await caches.open('mycomics-vault') : null;
    const cached = store && await store.match('collection.json');
    let version = null;
    try {
      onStatus('Checking your collection…');
      const m = await fetch(url('version.json'), { cache: 'no-store' });
      if (!m.ok) throw new Error(`the vault answered ${m.status}`);
      version = (await m.json()).version;
    } catch (e) {
      if (cached) return { data: await cached.json(), version: cached.headers.get('x-version'), fresh: false, offline: String(e) };
      throw e;
    }
    if (cached && cached.headers.get('x-version') === version) { markSynced(); return { data: await cached.json(), version, fresh: false }; }
    onStatus('Loading your collection…');
    const r = await fetch(url('collection.json'), { cache: 'no-store' });
    if (!r.ok) throw new Error(`the vault answered ${r.status} for collection.json`);
    const text = await r.text();
    if (store) await store.put('collection.json', new Response(text, { headers: { 'content-type': 'application/json', 'x-version': version } }));
    markSynced();
    return { data: JSON.parse(text), version, fresh: true, connId: c.k };
  }

  // --- The Connect panel: scan Collectr's QR code with this app's own camera, or paste its text ---
  function connectPanel(onConnected) {
    const d = document.createElement('dialog');
    d.className = 'vault-connect';
    d.innerHTML = `<form method="dialog">
      <h2>Connect your collection</h2>
      <p>On your Mac, open Collectr's <b>Tools › Connect the phone app</b>, then scan its code here, or copy its text and paste it.</p>
      <div class="vc-cam" hidden><video playsinline muted></video><p class="vc-hint" role="status">Point at the code…</p></div>
      <p><button type="button" class="vc-scan">Scan the code</button></p>
      <label>Or paste the text<textarea rows="3" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="mycomics1:…"></textarea></label>
      <p class="vc-msg" role="alert"></p>
      <p class="vc-row"><button type="button" class="vc-use">Connect</button><button value="cancel" class="vc-cancel">Not now</button></p>
    </form>`;
    document.body.appendChild(d);
    const msg = d.querySelector('.vc-msg'), ta = d.querySelector('textarea'), cam = d.querySelector('.vc-cam'), video = d.querySelector('video');
    let stream = null, timer = 0;
    const stop = () => { clearInterval(timer); if (stream) stream.getTracks().forEach(t => t.stop()); stream = null; cam.hidden = true; };
    const use = text => {
      const c = parse(text);
      if (!c) { msg.textContent = 'That is not a MyComics connection. Copy the text from Collectr\'s Connect a phone page.'; return; }
      save(c); stop(); d.close(); d.remove(); onConnected(c);
    };
    d.querySelector('.vc-use').addEventListener('click', () => use(ta.value));
    d.querySelector('.vc-cancel').addEventListener('click', () => { stop(); d.remove(); });
    d.querySelector('.vc-scan').addEventListener('click', async () => {
      msg.textContent = '';
      try {
        if (!window.jsQR) await new Promise((ok, bad) => {
          const s = document.createElement('script');
          s.src = 'https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js'; s.onload = ok; s.onerror = () => bad(new Error('the code reader did not load'));
          document.head.appendChild(s);
        });
        stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
        video.srcObject = stream; cam.hidden = false; await video.play();
        const cv = document.createElement('canvas'), cx = cv.getContext('2d', { willReadFrequently: true });
        timer = setInterval(() => {
          if (!video.videoWidth) return;
          cv.width = video.videoWidth; cv.height = video.videoHeight; cx.drawImage(video, 0, 0);
          const found = window.jsQR(cx.getImageData(0, 0, cv.width, cv.height).data, cv.width, cv.height);
          if (found && found.data) use(found.data);
        }, 250);
      } catch (e) {
        stop();
        msg.textContent = `The camera could not be used (${e.message || e}). Paste the text instead.`;
      }
    });
    d.showModal();
    return d;
  }

  window.MCVault = { parse, load, save, forget, synced, fromAddress, presign, weekStart, sha256, hmac, hex, url, asset, collection, connectPanel };
})();
