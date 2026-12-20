// First-party helpers for the MyWealth web viewer. No libraries, no third-party code. All object results are returned as JSON strings.
// Nothing here logs. Tokens, the sync secret, the PIN and the data key live only in this module's memory (never in storage).
// Errors thrown from here start with "mw:" + a short lowercase code (badpin, damaged, storage, decrypt, envelope, norun, locked).

const ITER = 600000;
const AAD_CLOUD = new TextEncoder().encode('MyWealth-Delta-1');
const AAD_WRAP_PIN = new TextEncoder().encode('MyWealth-Web-Wrap-PIN-1');
const AAD_WRAP_DEV = new TextEncoder().encode('MyWealth-Web-Wrap-Device-1');
const AAD_BATCH = 'MyWealth-Web-Batch-1|';
const STATE_KEY = 'mw.oauth.state';
const START_KEY = 'mw.oauth.startedAt';
const DB_NAME = 'mywealth-web';
const LEGACY_DB = 'mywealth-spike';
const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = () => { if (!(window.crypto && crypto.subtle)) fail('storage'); return crypto.subtle; };

const fail = code => { throw new Error('mw:' + code); };

function b64(s) {
    try {
        const bin = atob(s); const u = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
        return u;
    } catch { fail('envelope'); }
}

// ---------------------------------------------------------------------------------------------------------------------
// Environment / preferences
// ---------------------------------------------------------------------------------------------------------------------
export function isOnline() { return navigator.onLine !== false; }
export function setInputValue(el, v) { if (el) el.value = v; }
export function releaseCover() { if (window.mwReleaseCover) window.mwReleaseCover(); }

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
        idb: !!window.indexedDB,
        tzOffsetMinutes: -new Date().getTimezoneOffset()
    });
}

export function getPref(key) { try { return localStorage.getItem('mw.pref.' + key); } catch { return null; } }
export function setPref(key, value) { try { localStorage.setItem('mw.pref.' + key, value); } catch { } }

export function setLanguage(lang) {
    const de = document.documentElement;
    de.lang = lang === 'en' ? 'en' : 'ar';
    de.dir = lang === 'en' ? 'ltr' : 'rtl';
}

// Removes the old spike database (it held an encrypted snapshot protected by a different scheme).
export function cleanupLegacy() {
    return new Promise(res => {
        try {
            const r = indexedDB.deleteDatabase(LEGACY_DB);
            r.onsuccess = r.onerror = r.onblocked = () => res();
            setTimeout(res, 1500);
        } catch { res(); }
    });
}

export async function storageInfo(requestPersist) {
    const r = { persistSupported: false, persisted: null, usage: null, quota: null };
    const s = navigator.storage;
    if (s) {
        try {
            if (s.persisted) { r.persistSupported = true; r.persisted = await s.persisted(); }
            if (requestPersist && s.persist && r.persisted !== true) r.persisted = await s.persist();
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

// ---------------------------------------------------------------------------------------------------------------------
// Google sign-in (implicit grant, full-page redirect). Read-only Drive appData scope.
// ---------------------------------------------------------------------------------------------------------------------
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

// Parses and removes the URL fragment (boot.js already moved it out of the address bar). The token goes to .NET memory only.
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
        if (p.get('error')) res.error = 'google';
        else if (!res.stateOk) res.error = 'state';
        else { res.token = p.get('access_token'); res.expiresIn = Number(p.get('expires_in')) || 0; }
        history.replaceState(null, '', window.location.pathname + window.location.search);
        try { sessionStorage.removeItem(STATE_KEY); localStorage.removeItem(STATE_KEY); localStorage.removeItem(START_KEY); } catch { }
    }
    return JSON.stringify(res);
}

// ---------------------------------------------------------------------------------------------------------------------
// Cloud batch decryption (shared sync secret, PBKDF2 per distinct salt). The secret exists only between beginRun and endRun.
// ---------------------------------------------------------------------------------------------------------------------
let secretBytes = null;
let keyCache = new Map();        // saltB64 -> Promise<CryptoKey> (non-extractable)
let deriveMs = 0, deriveCount = 0;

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
    const baseKey = await subtle().importKey('raw', passBytes, 'PBKDF2', false, ['deriveKey']);
    const key = await subtle().deriveKey(
        { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER },
        baseKey, { name: 'AES-GCM', length: 256 }, false, usage);
    deriveMs += performance.now() - t0; deriveCount++;
    return key;
}

// envelopeText = {"Version":1,"Salt":b64,"Nonce":b64,"Cipher":b64(ciphertext||16-byte tag)}; returns plaintext JSON text.
export async function decryptEnvelope(envelopeText) {
    if (!secretBytes) fail('norun');
    let e; try { e = JSON.parse(envelopeText); } catch { fail('envelope'); }
    if (!e || e.Version !== 1) fail('envelope');
    const salt = b64(e.Salt), nonce = b64(e.Nonce), cipher = b64(e.Cipher);
    if (salt.length !== 16 || nonce.length !== 12 || cipher.length < 16) fail('envelope');
    let kp = keyCache.get(e.Salt);
    if (!kp) { kp = pbkdf2Key(secretBytes, salt, ['decrypt']); keyCache.set(e.Salt, kp); }
    const key = await kp;
    try {
        // WebCrypto AES-GCM input/output layout is ciphertext||tag, same as the C# writer.
        const clear = await subtle().decrypt({ name: 'AES-GCM', iv: nonce, additionalData: AAD_CLOUD, tagLength: 128 }, key, cipher);
        return dec.decode(clear);
    } catch { fail('decrypt'); }
}

// ---------------------------------------------------------------------------------------------------------------------
// Local vault (IndexedDB 'mywealth-web')
//   meta:    'vault'     {v, iter, salt, iv1, iv2, wrapped}  data key wrapped TWICE: inner by the PIN-derived key, outer by the device key
//            'deviceKey' non-extractable AES-GCM CryptoKey generated here and never exportable
//            'attempts'  {failures, lockedUntil}
//            'lastSync'  ISO text
//   batches: {id, digest, iv, cipher}  decrypted cloud batch JSON, AES-GCM with the data key, AAD = purpose + batch id
// Opening the vault needs BOTH the PIN and the device key. The raw data key is imported as non-extractable and the bytes are zeroed.
// ---------------------------------------------------------------------------------------------------------------------
let dataKey = null;
// Generation counter: every lock/wipe bumps it. An unlock/create that STARTED before the bump must never install its key afterwards.
let gen = 0;

function openDb() {
    return new Promise((res, rej) => {
        if (!window.indexedDB) { rej(new Error('mw:storage')); return; }
        let r;
        try { r = indexedDB.open(DB_NAME, 1); } catch { rej(new Error('mw:storage')); return; }
        r.onupgradeneeded = () => {
            const db = r.result;
            if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta');
            if (!db.objectStoreNames.contains('batches')) db.createObjectStore('batches', { keyPath: 'id' });
        };
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(new Error('mw:storage'));
        r.onblocked = () => rej(new Error('mw:storage'));
    });
}

// Runs fn(stores) inside ONE transaction; resolves with fn's result after the transaction COMMITS.
async function withStores(names, mode, fn) {
    const db = await openDb();
    try {
        return await new Promise((res, rej) => {
            const t = db.transaction(names, mode);
            const stores = {}; for (const n of names) stores[n] = t.objectStore(n);
            let out;
            try { out = fn(stores); } catch { try { t.abort(); } catch { } rej(new Error('mw:storage')); return; }
            t.oncomplete = () => res(out && out.__req ? out.__req.result : out);
            t.onerror = () => rej(new Error('mw:storage'));
            t.onabort = () => rej(new Error('mw:storage'));
        });
    } finally { db.close(); }
}
const req = r => ({ __req: r });
const metaGet = key => withStores(['meta'], 'readonly', s => req(s.meta.get(key)));
const metaPut = (key, value) => withStores(['meta'], 'readwrite', s => { s.meta.put(value, key); });

async function pinKey(pin, salt) {
    const pb = enc.encode(pin);
    try {
        const baseKey = await subtle().importKey('raw', pb, 'PBKDF2', false, ['deriveKey']);
        return await subtle().deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER },
            baseKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    } finally { pb.fill(0); }
}

async function wrapDataKey(pin, deviceKey, raw) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv1 = crypto.getRandomValues(new Uint8Array(12));
    const iv2 = crypto.getRandomValues(new Uint8Array(12));
    const pk = await pinKey(pin, salt);
    const inner = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: iv1, additionalData: AAD_WRAP_PIN, tagLength: 128 }, pk, raw));
    const outer = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: iv2, additionalData: AAD_WRAP_DEV, tagLength: 128 }, deviceKey, inner));
    return { v: 1, iter: ITER, salt, iv1, iv2, wrapped: outer };
}

// Returns the raw data key bytes (caller zeroes them). badpin = right device, wrong PIN; damaged = device key / record unusable.
async function unwrapDataKey(pin, vault, deviceKey) {
    if (!vault || vault.v !== 1 || !deviceKey) fail('damaged');
    const pk = await pinKey(pin, vault.salt);
    let inner;
    try { inner = new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: vault.iv2, additionalData: AAD_WRAP_DEV, tagLength: 128 }, deviceKey, vault.wrapped)); }
    catch { fail('damaged'); }
    try { return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: vault.iv1, additionalData: AAD_WRAP_PIN, tagLength: 128 }, pk, inner)); }
    catch { fail('badpin'); }
    finally { inner.fill(0); }
}

async function importDataKey(raw) {
    try { return await subtle().importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); }
    finally { raw.fill(0); }
}

export async function vaultInfo() {
    const vault = await metaGet('vault');
    const batchCount = vault ? await withStores(['batches'], 'readonly', s => req(s.batches.count())) : 0;
    const last = vault ? await metaGet('lastSync') : null;
    const hasDb = vault ? !!(await metaGet('db')) : false;
    return JSON.stringify({ exists: !!vault, batchCount, lastSyncUtc: last || null, hasDb });
}

export async function vaultCreate(pin) {
    if (!/^\d{6}$/.test(pin)) fail('badpin');
    const g = gen;
    const deviceKey = await subtle().generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const wrapped = await wrapDataKey(pin, deviceKey, raw);
    if (g !== gen) { raw.fill(0); fail('locked'); }
    await withStores(['meta', 'batches'], 'readwrite', s => {
        s.batches.clear();
        s.meta.put(deviceKey, 'deviceKey');
        s.meta.put(wrapped, 'vault');
        s.meta.put({ failures: 0, lockedUntil: 0 }, 'attempts');
        s.meta.delete('lastSync');
        s.meta.delete('db'); s.meta.delete('dbPrev');
    });
    const key = await importDataKey(raw);
    if (g !== gen) fail('locked');
    dataKey = key;
}

export async function vaultUnlock(pin) {
    const t0 = performance.now();
    const g = gen;
    const [vault, deviceKey] = await Promise.all([metaGet('vault'), metaGet('deviceKey')]);
    const raw = await unwrapDataKey(pin, vault, deviceKey);
    const key = await importDataKey(raw);
    if (g !== gen) fail('locked');                    // a lock or wipe happened while we were checking: do not resurrect the key
    dataKey = key;
    return JSON.stringify({ pinMs: Math.round(performance.now() - t0), decryptMs: 0 });
}

export function vaultLock() { gen++; dataKey = null; dropReports(); }

export async function vaultChangePin(oldPin, newPin) {
    if (!/^\d{6}$/.test(newPin)) fail('badpin');
    const [vault, deviceKey] = await Promise.all([metaGet('vault'), metaGet('deviceKey')]);
    const raw = await unwrapDataKey(oldPin, vault, deviceKey);
    try {
        const wrapped = await wrapDataKey(newPin, deviceKey, raw);
        await metaPut('vault', wrapped);
    } finally { raw.fill(0); }
}

export async function vaultAttempts() {
    const a = (await metaGet('attempts')) || { failures: 0, lockedUntil: 0 };
    return JSON.stringify({ failures: a.failures | 0, lockedUntil: Number(a.lockedUntil) || 0, now: Date.now() });
}
export async function vaultSetAttempts(failures, lockedUntilMs) { await metaPut('attempts', { failures: failures | 0, lockedUntil: Number(lockedUntilMs) || 0 }); }
export async function vaultSetLastSync(iso) { await metaPut('lastSync', String(iso)); }

export async function vaultListBatches() {
    const all = await withStores(['batches'], 'readonly', s => req(s.batches.getAll()));
    return JSON.stringify((all || []).map(r => ({ id: r.id, digest: r.digest ?? null })));
}

// All cached batches, decrypted, as ONE JSON array text. The clear text is the batch JSON stored earlier, so it is valid JSON.
export async function vaultReadBatches() {
    if (!dataKey) fail('locked');
    const all = await withStores(['batches'], 'readonly', s => req(s.batches.getAll()));
    const parts = await Promise.all((all || []).map(async r => {
        try {
            const clear = await subtle().decrypt({ name: 'AES-GCM', iv: r.iv, additionalData: enc.encode(AAD_BATCH + r.id), tagLength: 128 }, dataKey, r.cipher);
            return dec.decode(clear);
        } catch { fail('damaged'); }
    }));
    return '[' + parts.join(',') + ']';
}

// jsonText = [{id, digest, json}]. Everything is encrypted first, then written in ONE transaction: all or nothing.
export async function vaultPutBatches(jsonText) {
    if (!dataKey) fail('locked');
    const g = gen, keyAtStart = dataKey;
    const items = JSON.parse(jsonText);
    const records = [];
    for (const it of items) {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const cipher = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(AAD_BATCH + it.id), tagLength: 128 }, dataKey, enc.encode(it.json)));
        records.push({ id: it.id, digest: it.digest ?? null, iv, cipher });
    }
    if (g !== gen || dataKey !== keyAtStart) fail('locked');
    // Write only if the vault still exists (a wipe in between must not leave batches in a recreated, vault-less database).
    await withStores(['meta', 'batches'], 'readwrite', s => {
        const chk = s.meta.get('vault');
        chk.onsuccess = () => {
            if (!chk.result) { s.batches.transaction.abort(); return; }
            for (const r of records) s.batches.put(r);
        };
    });
}

export async function vaultClearBatches() {
    await withStores(['meta', 'batches'], 'readwrite', s => { s.batches.clear(); s.meta.delete('lastSync'); });
}

// Erases the vault. Throws mw:storage unless the data is really gone (stores emptied or database deleted).
export async function vaultWipe() {
    gen++;
    dataKey = null;
    let cleared = false;
    try { await withStores(['meta', 'batches'], 'readwrite', s => { s.meta.clear(); s.batches.clear(); }); cleared = true; } catch { }
    const deleted = await new Promise(res => {
        let done = false;
        const end = v => { if (!done) { done = true; res(v); } };
        try {
            const r = indexedDB.deleteDatabase(DB_NAME);
            r.onsuccess = () => end(true);
            r.onerror = () => end(false);
            setTimeout(() => end(false), 3000);       // onblocked alone is not a result: keep waiting for success until the timeout
        } catch { end(false); }
    });
    if (!cleared && !deleted) fail('storage');
}

// ---------------------------------------------------------------------------------------------------------------------
// Writing to the cloud: same envelope as DeltaModel.Seal (PBKDF2-SHA256, AES-256-GCM, AAD "MyWealth-Delta-1").
// ---------------------------------------------------------------------------------------------------------------------
function toB64(u) { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); }

export async function encryptEnvelope(clearText, secret) {
    const pass = enc.encode(secret);
    try {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const key = await pbkdf2Key(pass, salt, ['encrypt']);
        const cipher = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: nonce, additionalData: AAD_CLOUD, tagLength: 128 }, key, enc.encode(clearText)));
        return JSON.stringify({ Version: 1, Salt: toB64(salt), Nonce: toB64(nonce), Cipher: toB64(cipher) });
    } finally { pass.fill(0); }
}

// The 32 bytes DeltaModel.VerifyPassword keeps to notice a different passphrase.
export async function deriveVerifier(secret, saltB64) {
    const pass = enc.encode(secret);
    try {
        const base = await subtle().importKey('raw', pass, 'PBKDF2', false, ['deriveBits']);
        const bits = await subtle().deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(saltB64), iterations: ITER }, base, 256);
        return toB64(new Uint8Array(bits));
    } finally { pass.fill(0); }
}

// ---------------------------------------------------------------------------------------------------------------------
// The app database: encrypted with the data key; the previous copy is kept. Both are written in ONE transaction.
// ---------------------------------------------------------------------------------------------------------------------
const AAD_DB = enc.encode('MyWealth-Web-Db-1');

export async function vaultPutDb(bytes) {
    if (!dataKey) fail('locked');
    const g = gen, key = dataKey;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: AAD_DB, tagLength: 128 }, key, bytes));
    if (g !== gen || dataKey !== key) fail('locked');
    let written = false;
    await withStores(['meta'], 'readwrite', s => {
        const chk = s.meta.get('vault');
        chk.onsuccess = () => {
            if (!chk.result) { s.meta.transaction.abort(); return; }
            const cur = s.meta.get('db');
            cur.onsuccess = () => {
                if (cur.result) s.meta.put(cur.result, 'dbPrev');
                s.meta.put({ iv, cipher }, 'db');
                written = true;
            };
        };
    });
    if (!written) fail('storage');
}

export async function vaultGetDb(previous) {
    if (!dataKey) fail('locked');
    const r = await metaGet(previous ? 'dbPrev' : 'db');
    if (!r) return null;
    try { return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: r.iv, additionalData: AAD_DB, tagLength: 128 }, dataKey, r.cipher)); }
    catch { fail('damaged'); }
}

// Hands a generated report to the user: the share sheet where it exists (iPhone: "Save to Files"), else a download.
let pendingShare = null;
export async function shareFile(name, mime, bytes) {
    pendingShare = new File([bytes], name, { type: mime });
    return await sharePending();
}
export async function sharePending() {
    const file = pendingShare;
    if (!file) return true;
    if (navigator.canShare && navigator.canShare({ files: [file] })) {
        try { await navigator.share({ files: [file] }); pendingShare = null; return true; }
        catch (e) {
            if (e && e.name === 'AbortError') { pendingShare = null; return true; }
            if (e && e.name === 'NotAllowedError') return false;      // building the file outlived the tap: ask for another one
        }
    }
    pendingShare = null;
    const url = URL.createObjectURL(file);
    const a = document.createElement('a'); a.href = url; a.download = file.name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    return true;
}
// A lock must not leave a report behind in the page or in memory.
function dropReports() { pendingShare = null; document.getElementById('print-area')?.remove(); }

// Prints only the report (iPhone: "Print" then pinch out to save a PDF). Built with textContent: data is never parsed as HTML.
export function printTable(title, head, rows) {
    document.getElementById('print-area')?.remove();
    const area = document.createElement('div'); area.id = 'print-area';
    const h = document.createElement('h1'); h.textContent = title; area.appendChild(h);
    const table = document.createElement('table');
    for (const [i, cells] of [head, ...rows].entries()) {
        const tr = table.insertRow();
        for (const c of cells) { const td = document.createElement(i ? 'td' : 'th'); td.textContent = c; td.dir = 'auto'; tr.appendChild(td); }
    }
    area.appendChild(table); document.body.appendChild(area);
    const done = () => { area.remove(); window.removeEventListener('afterprint', done); };
    window.addEventListener('afterprint', done);
    window.print();
}

export async function vaultDeleteDb() {
    await withStores(['meta', 'batches'], 'readwrite', s => { s.meta.delete('db'); s.meta.delete('dbPrev'); s.meta.delete('lastSync'); s.batches.clear(); });
}

// One writer: a second tab of this app must not overwrite what the first one saved. Held until the page closes.
let tabLock = null;
export function acquireTabLock() {
    if (tabLock !== null) return Promise.resolve(tabLock);
    if (!navigator.locks) return Promise.resolve(true);
    return new Promise(res => {
        navigator.locks.request('mywealth-web-writer', { ifAvailable: true }, l => {
            if (!l) { res(false); return; }
            tabLock = true; res(true);
            return new Promise(() => { });
        }).catch(() => res(false));
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// Page lifecycle: idle lock, hidden lock (privacy cover itself is CSS driven from boot.js), app updates
// ---------------------------------------------------------------------------------------------------------------------
let lc = null;

export function startLifecycle(ref, idleMs, hiddenMs) {
    stopLifecycle();
    const st = { ref, idleMs, hiddenMs, last: Date.now(), hiddenAt: 0, timer: 0, fired: false, handlers: [] };
    const on = (target, ev, fn, opts) => { target.addEventListener(ev, fn, opts); st.handlers.push([target, ev, fn, opts]); };
    // An overdue idle limit wins: the first touch after a suspend must not cancel a lock that is already due.
    const bump = () => { if (Date.now() - st.last > st.idleMs) { fire('idle'); return; } st.last = Date.now(); };
    const fire = reason => {
        if (st.fired) return;
        st.fired = true;
        dataKey = null;                       // the key goes first, even if .NET cannot be reached
        dropReports();
        gen++;
        stopLifecycle();
        // Keep the privacy cover (boot.js) until the lock screen has been rendered; boot.js also releases it by itself after a short fallback.
        ref.invokeMethodAsync('OnAutoLock', reason).catch(() => { })
            .then(() => requestAnimationFrame(() => requestAnimationFrame(() => releaseCover())));
    };
    const check = () => { if (Date.now() - st.last > st.idleMs) fire('idle'); };
    for (const ev of ['pointerdown', 'touchstart', 'keydown', 'input'])
        on(document, ev, bump, { capture: true, passive: true });
    on(document, 'scroll', bump, { capture: true, passive: true });
    on(document, 'visibilitychange', () => {
        if (document.visibilityState === 'hidden') { st.hiddenAt = Date.now(); return; }
        if (st.hiddenAt && Date.now() - st.hiddenAt > st.hiddenMs) { fire('hidden'); return; }
        st.hiddenAt = 0;
        check();
    });
    st.timer = setInterval(check, 10000);
    lc = st;
}

export function stopLifecycle() {
    if (!lc) return;
    clearInterval(lc.timer);
    for (const [t, ev, fn, opts] of lc.handlers) t.removeEventListener(ev, fn, opts);
    lc = null;
}

let updateRef = null;
export function watchUpdate(ref) {
    updateRef = ref;
    const notify = () => { if (updateRef) updateRef.invokeMethodAsync('OnUpdateReady').catch(() => { }); };
    if (window.mwUpdateReady) notify();
    window.addEventListener('mw-update', notify);
}

export function applyUpdate() {
    const reg = window.mwReg;
    if (reg && reg.waiting && navigator.serviceWorker) {
        let reloaded = false;
        navigator.serviceWorker.addEventListener('controllerchange', () => { if (!reloaded) { reloaded = true; window.location.reload(); } });
        reg.waiting.postMessage({ type: 'SKIP_WAITING' });
        setTimeout(() => { if (!reloaded) { reloaded = true; window.location.reload(); } }, 4000);
    } else window.location.reload();
}
