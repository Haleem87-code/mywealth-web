// First-party helpers for the MyWealth web spike. No libraries. All object results are returned as JSON strings.
// Nothing here logs, and nothing persists secrets or tokens. Error messages thrown here start with "mw:" and are safe to display.

const ITER = 600000;
const AAD_CLOUD = new TextEncoder().encode('MyWealth-Delta-1');
const AAD_LOCAL = new TextEncoder().encode('MyWealth-Spike-Cache-1');
const STATE_KEY = 'mw.oauth.state';
const START_KEY = 'mw.oauth.startedAt';
const enc = new TextEncoder();
const dec = new TextDecoder();

let secretBytes = null;          // UTF-8 bytes of the sync passphrase, zeroed by endRun()
let keyCache = new Map();        // saltB64 -> Promise<CryptoKey> (non-extractable)
let deriveMs = 0, deriveCount = 0;

const fail = m => { throw new Error('mw:' + m); };

function b64(s) {
    try {
        const bin = atob(s); const u = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
        return u;
    } catch { fail('Invalid base64 in envelope'); }
}

export function bootMs() { return Math.round(performance.now()); }

export function env() {
    const ua = navigator.userAgent || '';
    let family = 'Other';
    if (/iPhone|iPad|iPod/.test(ua)) family = 'iOS Safari/WebKit';
    else if (/Android/.test(ua)) family = 'Android browser';
    else if (/Edg\//.test(ua)) family = 'Edge';
    else if (/Chrome\//.test(ua)) family = 'Chrome';
    else if (/Firefox\//.test(ua)) family = 'Firefox';
    else if (/Safari\//.test(ua)) family = 'Safari';
    return JSON.stringify({
        family,
        displayModeStandalone: !!(window.matchMedia && matchMedia('(display-mode: standalone)').matches),
        navigatorStandalone: navigator.standalone === true,
        online: navigator.onLine,
        subtle: !!(window.crypto && crypto.subtle),
        idb: !!window.indexedDB
    });
}

// ---------- Google sign-in (implicit grant, full-page redirect) ----------
export function beginAuth(clientId, redirectUri) {
    const a = new Uint8Array(16); crypto.getRandomValues(a);
    const state = Array.from(a, x => x.toString(16).padStart(2, '0')).join('');
    try { sessionStorage.setItem(STATE_KEY, state); } catch { }
    try { localStorage.setItem(STATE_KEY, state); } catch { }
    try { localStorage.setItem(START_KEY, String(Date.now())); } catch { }
    const q = new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: 'token',
        scope: 'https://www.googleapis.com/auth/drive.appdata',
        include_granted_scopes: 'true',
        state
    });
    window.location.assign('https://accounts.google.com/o/oauth2/v2/auth?' + q.toString());
}

// Parses and removes the URL fragment. Returns JSON; token is handed to .NET memory only.
export function consumeAuth() {
    const h = (window.mwTakeFragment ? window.mwTakeFragment() : '') || window.location.hash || '';
    const res = { hasFragment: false, token: null, expiresIn: 0, error: null, stateOk: false, stateSession: 'n/a', stateLocal: 'n/a', roundTripMs: 0 };
    if (h.length > 1 && /(^#|&)(access_token|error)=/.test(h)) {
        res.hasFragment = true;
        const p = new URLSearchParams(h.substring(1));
        const st = p.get('state');
        let ss = null, ls = null;
        try { ss = sessionStorage.getItem(STATE_KEY); } catch { }
        try { ls = localStorage.getItem(STATE_KEY); } catch { }
        res.stateSession = ss ? (ss === st ? 'kept+match' : 'kept+MISMATCH') : 'lost';
        res.stateLocal = ls ? (ls === st ? 'kept+match' : 'kept+MISMATCH') : 'lost';
        res.stateOk = !!st && (ss === st || ls === st);
        let t0 = 0; try { t0 = Number(localStorage.getItem(START_KEY)) || 0; } catch { }
        res.roundTripMs = t0 ? Date.now() - t0 : 0;
        if (p.get('error')) res.error = 'Google returned: ' + String(p.get('error')).substring(0, 60);
        else if (!res.stateOk) res.error = 'OAuth state check failed';
        else { res.token = p.get('access_token'); res.expiresIn = Number(p.get('expires_in')) || 0; }
        // Strip the fragment right away so the token never stays in the address bar / history.
        history.replaceState(null, '', window.location.pathname + window.location.search);
        try { sessionStorage.removeItem(STATE_KEY); localStorage.removeItem(STATE_KEY); localStorage.removeItem(START_KEY); } catch { }
    }
    return JSON.stringify(res);
}

// ---------- Cloud batch decryption ----------
export function beginRun(secret) {
    endRun();
    secretBytes = enc.encode(secret);
    deriveMs = 0; deriveCount = 0;
}
export function endRun() {
    if (secretBytes) secretBytes.fill(0);
    secretBytes = null; keyCache = new Map();
}
export function deriveStats() { return JSON.stringify({ ms: Math.round(deriveMs), count: deriveCount }); }

async function pbkdf2Key(passBytes, salt, usage) {
    const t0 = performance.now();
    const baseKey = await crypto.subtle.importKey('raw', passBytes, 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
        { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER },
        baseKey, { name: 'AES-GCM', length: 256 }, false, usage);
    deriveMs += performance.now() - t0; deriveCount++;
    return key;
}

// envelopeText = {"Version":1,"Salt":b64,"Nonce":b64,"Cipher":b64(ciphertext||16-byte tag)}; returns plaintext JSON text.
export async function decryptEnvelope(envelopeText) {
    if (!secretBytes) fail('No active run');
    let e; try { e = JSON.parse(envelopeText); } catch { fail('Batch file is not valid JSON'); }
    if (!e || e.Version !== 1) fail('Unsupported batch version (update the apps)');
    const salt = b64(e.Salt), nonce = b64(e.Nonce), cipher = b64(e.Cipher);
    if (salt.length !== 16 || nonce.length !== 12 || cipher.length < 16) fail('Malformed envelope');
    let kp = keyCache.get(e.Salt);
    if (!kp) { kp = pbkdf2Key(secretBytes, salt, ['decrypt']); keyCache.set(e.Salt, kp); }
    const key = await kp;
    try {
        // WebCrypto AES-GCM input/output layout is ciphertext||tag, same as the C# writer.
        const clear = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: AAD_CLOUD, tagLength: 128 }, key, cipher);
        return dec.decode(clear);
    } catch { fail('Decryption failed (wrong key or damaged batch)'); }
}

// ---------- Local encrypted cache in IndexedDB ----------
function idb() {
    return new Promise((res, rej) => {
        const r = indexedDB.open('mywealth-spike', 1);
        r.onupgradeneeded = () => r.result.createObjectStore('kv');
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(new Error('mw:IndexedDB unavailable'));
    });
}
async function idbOp(mode, fn) {
    const db = await idb();
    try {
        return await new Promise((res, rej) => {
            const tx = db.transaction('kv', mode);
            const rq = fn(tx.objectStore('kv'));
            tx.oncomplete = () => res(rq ? rq.result : undefined);
            tx.onerror = () => rej(new Error('mw:IndexedDB operation failed'));
            tx.onabort = () => rej(new Error('mw:IndexedDB transaction aborted'));
        });
    } finally { db.close(); }
}

async function pinKey(pin, salt, usage) {
    const t0 = performance.now();
    const pb = enc.encode(pin);
    try {
        const baseKey = await crypto.subtle.importKey('raw', pb, 'PBKDF2', false, ['deriveKey']);
        return await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER },
            baseKey, { name: 'AES-GCM', length: 256 }, false, usage);
    } finally { pb.fill(0); pinKey.lastMs = performance.now() - t0; }
}

export async function saveLocal(pin, json) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await pinKey(pin, salt, ['encrypt']);
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD_LOCAL, tagLength: 128 }, key, enc.encode(json)));
    const cachedAt = new Date().toISOString();
    await idbOp('readwrite', s => s.put({ v: 1, salt, iv, cipher, cachedAt }, 'snapshot'));
    return JSON.stringify({ cipherBytes: cipher.length, cachedAt, deriveMs: Math.round(pinKey.lastMs) });
}

export async function hasLocal() {
    const rec = await idbOp('readonly', s => s.getKey('snapshot'));
    return rec !== undefined;
}

// Returns JSON {found:false} or {found:true,json,cachedAt,deriveMs}
export async function loadLocal(pin) {
    const rec = await idbOp('readonly', s => s.get('snapshot'));
    if (!rec) return JSON.stringify({ found: false });
    const key = await pinKey(pin, rec.salt, ['decrypt']);
    try {
        const clear = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv, additionalData: AAD_LOCAL, tagLength: 128 }, key, rec.cipher);
        return JSON.stringify({ found: true, json: dec.decode(clear), cachedAt: rec.cachedAt, deriveMs: Math.round(pinKey.lastMs) });
    } catch { fail('Wrong PIN or damaged local cache'); }
}

export async function clearLocal() {
    await idbOp('readwrite', s => s.clear());
}

export async function storageInfo(requestPersist) {
    const r = { persistSupported: false, persisted: null, usage: null, quota: null };
    const s = navigator.storage;
    if (s) {
        try {
            if (s.persisted) { r.persistSupported = true; r.persisted = await s.persisted(); }
            if (requestPersist && s.persist) r.persisted = await s.persist();
            if (s.estimate) { const e = await s.estimate(); r.usage = e.usage ?? null; r.quota = e.quota ?? null; }
        } catch { }
    }
    return JSON.stringify(r);
}

export async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return true; } catch { }
    try {
        const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select(); const ok = document.execCommand('copy'); ta.remove(); return ok;
    } catch { return false; }
}
