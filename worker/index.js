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
    db.prepare("CREATE TABLE IF NOT EXISTS recovery_codes (code_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL)")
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

  // Tout le reste demande d'être connecté.
  const sess = await currentSession(req, db);
  if (!sess) return json({ error: "Non connecté." }, 401);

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
  if (pm && method === "GET") {
    const row = await db.prepare("SELECT type, data FROM photos WHERE id = ?").bind(pm[1]).first();
    if (!row) return new Response("Photo introuvable", { status: 404 });
    return new Response(row.data, { headers: { "content-type": row.type, "cache-control": "private, max-age=31536000, immutable" } });
  }

  return json({ error: "Introuvable." }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      try { return await api(req, env, url); }
      catch (e) { return json({ error: "Erreur du serveur.", detail: String(e && e.message || e) }, 500); }
    }
    return env.ASSETS.fetch(req);
  }
};
