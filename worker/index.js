// Serveur de l'app « Commandes » : connexion, sauvegarde des données et des photos dans D1.
// Les fichiers de l'app (index.html, icônes…) sont servis directement par Cloudflare (dossier public/).

const COOKIE = "gc_s";
const SESSION_DAYS = 365;
let ready = false;

async function setup(db) {
  if (ready) return;
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, pass_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, device TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS app_state (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, data TEXT NOT NULL, updated_at INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS photos (id TEXT PRIMARY KEY, type TEXT NOT NULL, bytes INTEGER NOT NULL, data BLOB NOT NULL, created_at INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS login_fails (id INTEGER PRIMARY KEY, count INTEGER NOT NULL, last_at INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS state_backups (day TEXT PRIMARY KEY, data TEXT NOT NULL, saved_at INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS recovery_codes (code_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS push_subs (ep_hash TEXT PRIMARY KEY, endpoint TEXT NOT NULL, created_at INTEGER NOT NULL, last_ok INTEGER, device TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS push_log (k TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL, at INTEGER NOT NULL)")
  ]);
  ready = true;
}

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100000 }, key, 256);
  return hex(bits);
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: Object.assign({ "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }, headers) });
}

function readCookie(req) {
  const c = req.headers.get("cookie") || "";
  const m = c.match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([a-f0-9]{64})"));
  return m ? m[1] : null;
}

async function currentSession(req, db) {
  const tok = readCookie(req);
  if (!tok) return null;
  const row = await db.prepare("SELECT token_hash, expires_at FROM sessions WHERE token_hash = ?").bind(await sha256(tok)).first();
  if (!row || row.expires_at < Date.now()) return null;
  return row;
}

async function newSession(req, db) {
  const tok = randomHex(32);
  const now = Date.now();
  const device = (req.headers.get("user-agent") || "").slice(0, 200);
  await db.prepare("INSERT INTO sessions (token_hash, expires_at, created_at, device) VALUES (?, ?, ?, ?)").bind(await sha256(tok), now + SESSION_DAYS * 864e5, now, device).run();
  return COOKIE + "=" + tok + "; Path=/; Max-Age=" + SESSION_DAYS * 86400 + "; HttpOnly; Secure; SameSite=Lax";
}

const CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function newCode() { const b = crypto.getRandomValues(new Uint8Array(8)); let c = ""; for (let i = 0; i < 8; i++) c += CODE_CHARS[b[i] % CODE_CHARS.length]; return c.slice(0, 4) + "-" + c.slice(4); }
const normCode = (c) => String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
async function makeCodes(db) {
  const codes = Array.from({ length: 8 }, newCode);
  const now = Date.now();
  await db.batch([db.prepare("DELETE FROM recovery_codes")].concat(await Promise.all(codes.map(async (c) => db.prepare("INSERT INTO recovery_codes (code_hash, created_at) VALUES (?, ?)").bind(await sha256("rc:" + normCode(c)), now)))));
  return codes;
}
async function tooManyFails(db) {
  const f = await db.prepare("SELECT count, last_at FROM login_fails WHERE id = 1").first();
  return { f, blocked: !!(f && f.count >= 5 && Date.now() - f.last_at < 5 * 60e3) };
}
async function addFail(db, f) {
  const c = f && Date.now() - f.last_at < 5 * 60e3 ? f.count + 1 : 1;
  await db.prepare("INSERT INTO login_fails (id, count, last_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET count = excluded.count, last_at = excluded.last_at").bind(c, Date.now()).run();
}


// ——— Rappels sur iPhone (Web Push, sans contenu chiffré : l'app va chercher le texte elle-même) ———
const b64u = (buf) => { let b = ""; new Uint8Array(buf).forEach((x) => { b += String.fromCharCode(x); }); return btoa(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const b64uStr = (str) => b64u(enc.encode(str));
async function kvGet(db, k) { const r = await db.prepare("SELECT v FROM kv WHERE k = ?").bind(k).first(); return r ? r.v : null; }
async function kvSet(db, k, v) { await db.prepare("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(k, v).run(); }
async function vapid(db) {
  let raw = await kvGet(db, "vapid");
  if (!raw) {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const pub = b64u(await crypto.subtle.exportKey("raw", kp.publicKey));
    const priv = await crypto.subtle.exportKey("jwk", kp.privateKey);
    raw = JSON.stringify({ pub, priv });
    await kvSet(db, "vapid", raw);
  }
  return JSON.parse(raw);
}
async function pushSettings(db) {
  const r = await kvGet(db, "push_settings");
  return Object.assign({ morning: 9, evening: 20, on: true }, r ? JSON.parse(r) : {});
}
async function sendPush(db, endpoint) {
  const V = await vapid(db);
  const key = await crypto.subtle.importKey("jwk", V.priv, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const aud = new URL(endpoint).origin;
  const head = b64uStr(JSON.stringify({ typ: "JWT", alg: "ES256" }));
  const claims = b64uStr(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "mailto:rappels@blvcksanapp.dpdns.org" }));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(head + "." + claims));
  const jwt = head + "." + claims + "." + b64u(sig);
  return fetch(endpoint, { method: "POST", headers: { Authorization: "vapid t=" + jwt + ", k=" + V.pub, TTL: "86400", Urgency: "high", "Content-Length": "0" } });
}
async function notifyAll(db, title, body, logKey) {
  if (logKey) {
    const done = await db.prepare("SELECT k FROM push_log WHERE k = ?").bind(logKey).first();
    if (done) return { skipped: true };
  }
  await db.prepare("INSERT INTO push_log (k, title, body, at) VALUES (?, ?, ?, ?) ON CONFLICT(k) DO UPDATE SET title = excluded.title, body = excluded.body, at = excluded.at").bind(logKey || "manual:" + Date.now(), title, body, Date.now()).run();
  const subs = (await db.prepare("SELECT ep_hash, endpoint FROM push_subs").all()).results || [];
  let sent = 0;
  for (const s of subs) {
    try {
      const r = await sendPush(db, s.endpoint);
      if (r.status === 404 || r.status === 410) await db.prepare("DELETE FROM push_subs WHERE ep_hash = ?").bind(s.ep_hash).run();
      else if (r.ok) { sent++; await db.prepare("UPDATE push_subs SET last_ok = ? WHERE ep_hash = ?").bind(Date.now(), s.ep_hash).run(); }
    } catch (e) {}
  }
  await db.prepare("DELETE FROM push_log WHERE at < ?").bind(Date.now() - 40 * 864e5).run();
  return { sent, subs: subs.length };
}
function cnDate(offsetDays) { return new Date(Date.now() + 8 * 3600e3 + (offsetDays || 0) * 864e5).toISOString().slice(0, 10); }
function summary(data, kind) {
  const orders = ((data && data.orders) || []).filter((o) => !o.deleted);
  const sups = {}; ((data && data.sups) || []).forEach((x) => { sups[x.key] = x.name; });
  const who = (list) => { const n = [...new Set(list.map((o) => sups[o.supKey] || "fournisseur"))]; return n.slice(0, 3).join(", ") + (n.length > 3 ? "…" : ""); };
  const today = cnDate(0), tomorrow = cnDate(1);
  const p = (n, one, many) => n + " " + (n > 1 ? many : one);
  if (kind === "evening") {
    const t = orders.filter((o) => o.status === "ordered" && o.pickup === tomorrow);
    if (!t.length) return null;
    return { title: "Demain : " + p(t.length, "récupération", "récupérations"), body: "Chez " + who(t) + "." };
  }
  const late = orders.filter((o) => o.status === "ordered" && o.pickup && o.pickup < today);
  const tod = orders.filter((o) => o.status === "ordered" && o.pickup === today);
  const dep = orders.filter((o) => o.status === "picked");
  const later = orders.filter((o) => o.missLater && (o.missing || []).length && !o.missRefunded && o.status !== "ordered");
  const parts = [];
  if (tod.length) parts.push(p(tod.length, "à récupérer aujourd'hui", "à récupérer aujourd'hui") + " (" + who(tod) + ")");
  if (late.length) parts.push(p(late.length, "en retard", "en retard") + " (" + who(late) + ")");
  if (dep.length) parts.push(p(dep.length, "commande à déposer au cargo", "commandes à déposer au cargo"));
  if (later.length) parts.push(p(later.length, "commande avec des pièces à récupérer", "commandes avec des pièces à récupérer"));
  if (!parts.length) return null;
  return { title: late.length ? "⚠️ Commandes en retard" : "Tes commandes du jour", body: parts.join(" · ") + "." };
}

// ——— Taux de change et heures de prière, vérifiés en ligne toutes les 30 minutes ———
async function refreshRate(db) {
  const out = { at: Date.now() };
  // 1) Taux moyen du marché en direct : Wise (demandé par le propriétaire), puis Yahoo en secours.
  try {
    const r = await fetch("https://wise.com/rates/live?source=EUR&target=CNY", { headers: { "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", Accept: "application/json" } });
    const j = await r.json();
    const v = Number(j && (j.value !== undefined ? j.value : j.rate));
    if (v > 1 && v < 20) { out.market = v; out.marketAt = j.time ? Number(j.time) : Date.now(); out.marketSrc = "Wise"; }
  } catch (e) {}
  for (const host of ["query1", "query2"]) {
    if (out.market) break;
    try {
      const r = await fetch("https://" + host + ".finance.yahoo.com/v8/finance/chart/EURCNY=X?interval=1m&range=1d", { headers: { "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", Accept: "application/json" } });
      const j = await r.json();
      const m = j && j.chart && j.chart.result && j.chart.result[0] && j.chart.result[0].meta;
      if (m && m.regularMarketPrice > 1 && m.regularMarketPrice < 20) { out.market = Number(m.regularMarketPrice); out.marketAt = m.regularMarketTime ? m.regularMarketTime * 1000 : Date.now(); out.marketSrc = "Yahoo"; }
    } catch (e) {}
  }
  // 2) Secours : taux du jour publié une fois par jour.
  try {
    const r = await fetch("https://open.er-api.com/v6/latest/EUR");
    const j = await r.json();
    if (j && j.result === "success" && j.rates && j.rates.CNY) { out.live = Number(j.rates.CNY); out.liveAt = j.time_last_update_unix ? j.time_last_update_unix * 1000 : null; }
  } catch (e) {}
  try {
    const r = await fetch("https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml");
    const t = await r.text();
    const m = t.match(/currency=['"]CNY['"]\s+rate=['"]([\d.]+)['"]/);
    const d = t.match(/time=['"](\d{4}-\d{2}-\d{2})['"]/);
    if (m) { out.ecb = Number(m[1]); out.ecbDate = d ? d[1] : null; }
  } catch (e) {}
  const prev = JSON.parse((await kvGet(db, "rate")) || "{}");
  if (out.market && out.ecb && Math.abs(out.market - out.ecb) / out.ecb > 0.05) delete out.market; // valeur aberrante
  const next = Object.assign({}, prev, out, { ok: !!(out.market || out.live || out.ecb), checkedAt: Date.now() });
  if (!out.market) { delete next.market; delete next.marketAt; delete next.marketSrc; }
  if (out.market || out.live || out.ecb) next.at = Date.now();
  else next.at = prev.at || null;
  await kvSet(db, "rate", JSON.stringify(next));
  return next;
}
async function prayerFor(db, lat, lng, date) {
  const key = "pray:" + lat.toFixed(2) + "," + lng.toFixed(2) + ":" + date;
  const c = await kvGet(db, key);
  if (c) { const o = JSON.parse(c); if (Date.now() - o.at < 30 * 60e3) return o; }
  try {
    const [y, m, d] = date.split("-");
    const r = await fetch("https://api.aladhan.com/v1/timings/" + d + "-" + m + "-" + y + "?latitude=" + lat + "&longitude=" + lng + "&method=3&school=0");
    const j = await r.json();
    if (!j || j.code !== 200 || !j.data || !j.data.timings) throw new Error("aladhan");
    const T = j.data.timings, pick = (k) => String(T[k] || "").slice(0, 5);
    const o = { at: Date.now(), date, lat, lng, tz: (j.data.meta && j.data.meta.timezone) || "", method: (j.data.meta && j.data.meta.method && j.data.meta.method.name) || "Muslim World League",
      times: { Fajr: pick("Fajr"), Dhuhr: pick("Dhuhr"), Asr: pick("Asr"), Maghrib: pick("Maghrib"), Isha: pick("Isha") } };
    if (!/^\d\d:\d\d$/.test(o.times.Fajr)) throw new Error("format");
    await kvSet(db, key, JSON.stringify(o));
    return o;
  } catch (e) {
    return c ? JSON.parse(c) : null;
  }
}
async function refreshInfo(db) {
  await refreshRate(db);
  const last = JSON.parse((await kvGet(db, "pray_last")) || '{"lat":23.13,"lng":113.26}');
  const t0 = new Date(Date.now() + 8 * 3600e3).toISOString().slice(0, 10), t1 = new Date(Date.now() + 8 * 3600e3 + 864e5).toISOString().slice(0, 10);
  await prayerFor(db, last.lat, last.lng, t0);
  await prayerFor(db, last.lat, last.lng, t1);
  const old = new Date(Date.now() + 8 * 3600e3 - 2 * 864e5).toISOString().slice(0, 10);
  await db.prepare("DELETE FROM kv WHERE k LIKE 'pray:%' AND substr(k, -10) < ?").bind(old).run();
}

async function hourly(env) {
  const db = env.DB;
  await setup(db);
  const S = await pushSettings(db);
  if (!S.on) return;
  const hour = new Date(Date.now() + 8 * 3600e3).getUTCHours();
  const row = await db.prepare("SELECT data FROM app_state WHERE id = 1").first();
  if (!row) return;
  const data = JSON.parse(row.data);
  if (hour === Number(S.morning)) { const m = summary(data, "morning"); if (m) await notifyAll(db, m.title, m.body, cnDate(0) + "|morning"); }
  if (hour === Number(S.evening)) { const m = summary(data, "evening"); if (m) await notifyAll(db, m.title, m.body, cnDate(0) + "|evening"); }
}

async function readJson(req) { try { return await req.json(); } catch (e) { return {}; } }

async function api(req, env, url) {
  const db = env.DB;
  await setup(db);
  const path = url.pathname;
  const method = req.method;

  if (path === "/api/me" && method === "GET") {
    const user = await db.prepare("SELECT id FROM users WHERE id = 1").first();
    const s = user ? await currentSession(req, db) : null;
    return json({ server: true, setup: !user, logged: !!s });
  }

  if (path === "/api/setup" && method === "POST") {
    const body = await readJson(req);
    const pw = String(body.password || "");
    if (pw.length < 6) return json({ error: "Le mot de passe doit faire au moins 6 caractères." }, 400);
    const salt = randomHex(16);
    const res = await db.prepare("INSERT OR IGNORE INTO users (id, pass_hash, salt, created_at) VALUES (1, ?, ?, ?)").bind(await hashPassword(pw, salt), salt, Date.now()).run();
    if (!res.meta || !res.meta.changes) return json({ error: "Un mot de passe existe déjà." }, 409);
    const codes = await makeCodes(db);
    return json({ ok: true, codes }, 200, { "set-cookie": await newSession(req, db) });
  }

  if (path === "/api/login" && method === "POST") {
    const user = await db.prepare("SELECT pass_hash, salt FROM users WHERE id = 1").first();
    if (!user) return json({ error: "Aucun mot de passe n'a encore été choisi." }, 400);
    const f = await db.prepare("SELECT count, last_at FROM login_fails WHERE id = 1").first();
    if (f && f.count >= 5 && Date.now() - f.last_at < 5 * 60e3) return json({ error: "Trop d'essais. Réessaie dans 5 minutes." }, 429);
    const body = await readJson(req);
    const ok = (await hashPassword(String(body.password || ""), user.salt)) === user.pass_hash;
    if (!ok) {
      const c = f && Date.now() - f.last_at < 5 * 60e3 ? f.count + 1 : 1;
      await db.prepare("INSERT INTO login_fails (id, count, last_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET count = excluded.count, last_at = excluded.last_at").bind(c, Date.now()).run();
      return json({ error: "Mot de passe incorrect." }, 401);
    }
    await db.prepare("DELETE FROM login_fails WHERE id = 1").run();
    return json({ ok: true }, 200, { "set-cookie": await newSession(req, db) });
  }

  if (path === "/api/recover" && method === "POST") {
    const { f, blocked } = await tooManyFails(db);
    if (blocked) return json({ error: "Trop d'essais. Réessaie dans 5 minutes." }, 429);
    const body = await readJson(req);
    const pw = String(body.password || "");
    if (pw.length < 6) return json({ error: "Le nouveau mot de passe doit faire au moins 6 caractères." }, 400);
    const h = await sha256("rc:" + normCode(body.code));
    const row = await db.prepare("SELECT code_hash FROM recovery_codes WHERE code_hash = ?").bind(h).first();
    if (!row) { await addFail(db, f); return json({ error: "Code de secours incorrect ou déjà utilisé." }, 401); }
    const salt = randomHex(16);
    await db.batch([
      db.prepare("DELETE FROM recovery_codes WHERE code_hash = ?").bind(h),
      db.prepare("UPDATE users SET pass_hash = ?, salt = ? WHERE id = 1").bind(await hashPassword(pw, salt), salt),
      db.prepare("DELETE FROM sessions"),
      db.prepare("DELETE FROM login_fails WHERE id = 1")
    ]);
    const left = await db.prepare("SELECT COUNT(*) AS n FROM recovery_codes").first();
    return json({ ok: true, left: left ? left.n : 0 }, 200, { "set-cookie": await newSession(req, db) });
  }

  if (path === "/api/info" && method === "GET") {
    let R = JSON.parse((await kvGet(db, "rate")) || "null");
    if (!R || !R.checkedAt || Date.now() - R.checkedAt > 5 * 60e3) R = await refreshRate(db);
    const num = (v, lo, hi) => { const n = Number(v); return isFinite(n) && n >= lo && n <= hi ? Math.round(n * 100) / 100 : null; };
    const lat = num(url.searchParams.get("lat"), -90, 90), lng = num(url.searchParams.get("lng"), -180, 180);
    const okDate = (d) => (/^\d{4}-\d{2}-\d{2}$/.test(d || "") ? d : null);
    const d1 = okDate(url.searchParams.get("d1")), d2 = okDate(url.searchParams.get("d2"));
    let P = null;
    if (lat != null && lng != null && d1) {
      await kvSet(db, "pray_last", JSON.stringify({ lat, lng }));
      P = { today: await prayerFor(db, lat, lng, d1), tomorrow: d2 ? await prayerFor(db, lat, lng, d2) : null };
    }
    return json({ rate: R, prayer: P });
  }

  {
    const pmg = path.match(/^\/api\/photo\/([a-f0-9]{64})$/);
    if (pmg && method === "GET") { const pm = pmg;
    const row = await db.prepare("SELECT type, data FROM photos WHERE id = ?").bind(pm[1]).first();
    if (!row) return new Response("Photo introuvable", { status: 404 });
    // D1 peut rendre un BLOB sous forme de tableau de nombres : on le remet toujours en octets.
    const d = row.data;
    const bytes = d instanceof ArrayBuffer ? new Uint8Array(d) : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : Array.isArray(d) ? Uint8Array.from(d) : typeof d === "string" ? Uint8Array.from(atob(d), (c) => c.charCodeAt(0)) : new Uint8Array(0);
    if (!bytes.length) return new Response("Photo vide", { status: 404 });
    return new Response(bytes, { headers: { "content-type": row.type, "content-length": String(bytes.length), "cache-control": "private, no-cache" } });
    }
  }

  if (path === "/api/selftest" && method === "GET") {
    // Vérifie qu'une photo écrite dans la base revient à l'identique (sans toucher aux vraies données).
    const bytes = new Uint8Array(256); for (let i = 0; i < 256; i++) bytes[i] = i;
    const id = "selftest";
    await db.prepare("INSERT OR REPLACE INTO photos (id, type, bytes, data, created_at) VALUES (?, ?, ?, ?, ?)").bind(id, "image/jpeg", 256, bytes.buffer, Date.now()).run();
    const row = await db.prepare("SELECT data FROM photos WHERE id = ?").bind(id).first();
    await db.prepare("DELETE FROM photos WHERE id = ?").bind(id).run();
    const d = row && row.data;
    const kind = d instanceof ArrayBuffer ? "ArrayBuffer" : ArrayBuffer.isView(d) ? "TypedArray" : Array.isArray(d) ? "Array" : typeof d;
    const back = d instanceof ArrayBuffer ? new Uint8Array(d) : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : Array.isArray(d) ? Uint8Array.from(d) : new Uint8Array(0);
    let same = back.length === 256; for (let i = 0; same && i < 256; i++) same = back[i] === i;
    const hid = "f".repeat(64);
    await db.prepare("INSERT OR REPLACE INTO photos (id, type, bytes, data, created_at) VALUES (?, ?, ?, ?, ?)").bind(hid, "image/jpeg", 256, bytes.buffer, Date.now()).run();
    const hr = await api(new Request(url.origin + "/api/photo/" + hid + "?r=3"), env, new URL(url.origin + "/api/photo/" + hid + "?r=3"));
    const hb = new Uint8Array(await hr.arrayBuffer());
    await db.prepare("DELETE FROM photos WHERE id = ?").bind(hid).run();
    let httpOk = hr.status === 200 && hb.length === 256; for (let i = 0; httpOk && i < 256; i++) httpOk = hb[i] === i;
    const n = await db.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(bytes), 0) AS b FROM photos").first();
    return json({ blobKind: kind, roundTripOk: same, httpOk, httpType: hr.headers.get("content-type"), httpCache: hr.headers.get("cache-control"), photos: n ? n.n : 0, photoBytes: n ? n.b : 0 });
  }

  if (path === "/api/push/last" && method === "GET") {
    const ep = url.searchParams.get("ep") || "";
    const ok = ep && (await db.prepare("SELECT ep_hash FROM push_subs WHERE ep_hash = ?").bind(await sha256(ep)).first());
    if (!ok) return json({ title: "Commandes", body: "Ouvre l'app pour voir ton rappel." });
    const m = await db.prepare("SELECT title, body FROM push_log ORDER BY at DESC LIMIT 1").first();
    return json(m || { title: "Commandes", body: "" });
  }

  // Tout le reste demande d'être connecté.
  const sess = await currentSession(req, db);
  if (!sess) return json({ error: "Non connecté." }, 401);

  if (path === "/api/push/key" && method === "GET") {
    const V = await vapid(db);
    const S = await pushSettings(db);
    const n = await db.prepare("SELECT COUNT(*) AS n FROM push_subs").first();
    return json({ key: V.pub, settings: S, devices: n ? n.n : 0 });
  }
  if (path === "/api/push/subscribe" && method === "POST") {
    const body = await readJson(req);
    const ep = String(body.endpoint || "");
    if (!/^https:\/\//.test(ep)) return json({ error: "Abonnement invalide." }, 400);
    await db.prepare("INSERT INTO push_subs (ep_hash, endpoint, created_at, device) VALUES (?, ?, ?, ?) ON CONFLICT(ep_hash) DO UPDATE SET endpoint = excluded.endpoint").bind(await sha256(ep), ep, Date.now(), (req.headers.get("user-agent") || "").slice(0, 200)).run();
    return json({ ok: true });
  }
  if (path === "/api/push/unsubscribe" && method === "POST") {
    const body = await readJson(req);
    await db.prepare("DELETE FROM push_subs WHERE ep_hash = ?").bind(await sha256(String(body.endpoint || ""))).run();
    return json({ ok: true });
  }
  if (path === "/api/push/settings" && method === "POST") {
    const body = await readJson(req);
    const S = await pushSettings(db);
    const h = (v, d) => { const n = Number(v); return Number.isInteger(n) && n >= 0 && n <= 23 ? n : d; };
    const next = { morning: h(body.morning, S.morning), evening: h(body.evening, S.evening), on: body.on === undefined ? S.on : !!body.on };
    await kvSet(db, "push_settings", JSON.stringify(next));
    return json({ ok: true, settings: next });
  }
  if (path === "/api/push/test" && method === "POST") {
    const row = await db.prepare("SELECT data FROM app_state WHERE id = 1").first();
    const m = (row && summary(JSON.parse(row.data), "morning")) || { title: "Rappels activés ✓", body: "Tu recevras ici tes récupérations du jour, les retards et les dépôts au cargo." };
    const r = await notifyAll(db, m.title, m.body, null);
    return json(r);
  }

  if (path === "/api/recovery" && method === "GET") {
    const r = await db.prepare("SELECT COUNT(*) AS n FROM recovery_codes").first();
    return json({ left: r ? r.n : 0 });
  }
  if (path === "/api/recovery" && method === "POST") {
    return json({ codes: await makeCodes(db) });
  }
  if (path === "/api/password" && method === "POST") {
    const body = await readJson(req);
    const user = await db.prepare("SELECT pass_hash, salt FROM users WHERE id = 1").first();
    if ((await hashPassword(String(body.old || ""), user.salt)) !== user.pass_hash) return json({ error: "Ancien mot de passe incorrect." }, 401);
    const pw = String(body.password || "");
    if (pw.length < 6) return json({ error: "Au moins 6 caractères." }, 400);
    const salt = randomHex(16);
    await db.prepare("UPDATE users SET pass_hash = ?, salt = ? WHERE id = 1").bind(await hashPassword(pw, salt), salt).run();
    return json({ ok: true });
  }

  if (path === "/api/logout" && method === "POST") {
    await db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(sess.token_hash).run();
    return json({ ok: true }, 200, { "set-cookie": COOKIE + "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" });
  }

  if (path === "/api/state" && method === "GET") {
    const row = await db.prepare("SELECT version, data, updated_at FROM app_state WHERE id = 1").first();
    if (!row) return json({ version: 0, data: null });
    const known = Number(url.searchParams.get("since") || -1);
    if (known === row.version) return json({ version: row.version, same: true });
    return json({ version: row.version, data: JSON.parse(row.data), updated_at: row.updated_at });
  }

  if (path === "/api/state" && method === "PUT") {
    const text = await req.text();
    if (text.length > 1900000) return json({ error: "Données trop grandes." }, 413);
    let body;
    try { body = JSON.parse(text); } catch (e) { return json({ error: "Données illisibles." }, 400); }
    if (!body || typeof body.data !== "object" || body.data === null) return json({ error: "Données manquantes." }, 400);
    const data = JSON.stringify(body.data);
    const now = Date.now();
    const row = await db.prepare("INSERT INTO app_state (id, version, data, updated_at) VALUES (1, 1, ?, ?) ON CONFLICT(id) DO UPDATE SET version = app_state.version + 1, data = excluded.data, updated_at = excluded.updated_at RETURNING version").bind(data, now).first();
    // Une copie par jour, gardée 30 jours, pour pouvoir revenir en arrière.
    const day = new Date(now + 8 * 3600e3).toISOString().slice(0, 10);
    await db.batch([
      db.prepare("INSERT INTO state_backups (day, data, saved_at) VALUES (?, ?, ?) ON CONFLICT(day) DO UPDATE SET data = excluded.data, saved_at = excluded.saved_at").bind(day, data, now),
      db.prepare("DELETE FROM state_backups WHERE saved_at < ?").bind(now - 30 * 864e5)
    ]);
    return json({ version: row.version });
  }

  const pm = path.match(/^\/api\/photo\/([a-f0-9]{64})$/);
  if (pm && method === "PUT") {
    const type = (req.headers.get("content-type") || "image/jpeg").split(";")[0];
    if (!/^image\/(jpeg|png|webp)$/.test(type)) return json({ error: "Type de photo refusé." }, 415);
    const buf = await req.arrayBuffer();
    if (buf.byteLength > 1800000) return json({ error: "Photo trop grande." }, 413);
    if (hex(await crypto.subtle.digest("SHA-256", buf)) !== pm[1]) return json({ error: "Photo abîmée pendant l'envoi." }, 400);
    await db.prepare("INSERT OR IGNORE INTO photos (id, type, bytes, data, created_at) VALUES (?, ?, ?, ?, ?)").bind(pm[1], type, buf.byteLength, buf, Date.now()).run();
    return json({ ok: true, url: "/api/photo/" + pm[1] });
  }

  return json({ error: "Introuvable." }, 404);
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => { try { await setup(env.DB); await refreshInfo(env.DB); } catch (e) {} await hourly(env); })());
  },
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      try { return await api(req, env, url); }
      catch (e) { return json({ error: "Erreur du serveur.", detail: String(e && e.message || e) }, 500); }
    }
    return env.ASSETS.fetch(req);
  }
};
