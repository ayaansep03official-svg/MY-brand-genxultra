const COOKIE = "__Host-gx_super_admin";
const SESSION_SECONDS = 8 * 60 * 60;
const PBKDF2_ITERATIONS = 310000;

const enc = value => new TextEncoder().encode(value);
const toB64 = bytes => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
};
const fromB64 = value => {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
};

export function validPathSecret(params, env) {
  const expected = env.SUPER_ADMIN_PATH_SECRET;
  return typeof expected === "string" && expected.length >= 20 &&
    typeof params?.secret === "string" &&
    params.secret.length === expected.length &&
    params.secret === expected;
}

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers }
  });
}

export async function hashPassword(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey("raw", enc(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, key, 256);
  return { salt: toB64(salt), hash: toB64(new Uint8Array(bits)) };
}

export async function verifyPassword(password, saltText, expectedHash) {
  try {
    const result = await hashPassword(password, fromB64(saltText));
    const a = fromB64(result.hash), b = fromB64(expectedHash);
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  } catch { return false; }
}

async function sha256(value) {
  return toB64(new Uint8Array(await crypto.subtle.digest("SHA-256", enc(value))));
}

function cookieValue(request) {
  const cookies = request.headers.get("Cookie") || "";
  const part = cookies.split(";").map(v => v.trim()).find(v => v.startsWith(COOKIE + "="));
  return part ? part.slice(COOKIE.length + 1) : "";
}

export function sessionCookie(token, maxAge = SESSION_SECONDS) {
  return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

export async function getAdminSession(request, env) {
  if (!env.SUPER_ADMIN_DB) return null;
  const token = cookieValue(request);
  if (!/^[A-Za-z0-9_-]{40,100}$/.test(token)) return null;
  const tokenHash = await sha256(token);
  const row = await env.SUPER_ADMIN_DB.prepare(
    "SELECT s.id AS session_id, s.admin_id, a.email, a.display_name, a.role FROM super_admin_sessions s JOIN super_admins a ON a.id=s.admin_id WHERE s.token_hash=? AND s.expires_at > datetime('now') AND a.is_active=1 LIMIT 1"
  ).bind(tokenHash).first();
  if (row) {
    await env.SUPER_ADMIN_DB.prepare("UPDATE super_admin_sessions SET last_seen_at=CURRENT_TIMESTAMP WHERE id=?").bind(row.session_id).run();
  }
  return row || null;
}

export async function requireAdmin(request, env) {
  const session = await getAdminSession(request, env);
  return session ? { session } : { response: json({ error: "Authentication required." }, 401) };
}

export async function createAdminSession(env, adminId) {
  const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
  const token = toB64(tokenBytes);
  const tokenHash = await sha256(token);
  const id = crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare(
    "INSERT INTO super_admin_sessions (id, admin_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+8 hours'))"
  ).bind(id, adminId, tokenHash).run();
  return sessionCookie(token);
}

export async function checkLoginRateLimit(request, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = await sha256(ip);
  const row = await env.SUPER_ADMIN_DB.prepare("SELECT attempts, window_started_at, locked_until FROM super_admin_login_attempts WHERE ip_hash=?").bind(key).first();
  const now = Math.floor(Date.now() / 1000);
  if (row?.locked_until && Math.floor(new Date(row.locked_until + " UTC").getTime() / 1000) > now) {
    return { blocked: true };
  }
  return { blocked: false, key, row };
}

export async function recordLoginFailure(env, state) {
  const now = Math.floor(Date.now() / 1000);
  const start = state.row?.window_started_at ? Math.floor(new Date(state.row.window_started_at + " UTC").getTime() / 1000) : 0;
  const stillInWindow = start && now - start < 900;
  const attempts = stillInWindow ? Number(state.row.attempts) + 1 : 1;
  const lockedUntil = attempts >= 6 ? "datetime('now', '+15 minutes')" : "NULL";
  await env.SUPER_ADMIN_DB.prepare(
    `INSERT INTO super_admin_login_attempts (ip_hash, attempts, window_started_at, locked_until) VALUES (?, ?, CURRENT_TIMESTAMP, ${lockedUntil}) ON CONFLICT(ip_hash) DO UPDATE SET attempts=excluded.attempts, window_started_at=CASE WHEN ? THEN super_admin_login_attempts.window_started_at ELSE CURRENT_TIMESTAMP END, locked_until=${lockedUntil}`
  ).bind(state.key, attempts, stillInWindow ? 1 : 0).run();
}

export async function clearLoginFailures(env, key) {
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM super_admin_login_attempts WHERE ip_hash=?").bind(key).run();
}

export function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  return !origin || origin === new URL(request.url).origin;
}

export function secureHeaders(extra = {}) {
  return {
    "Cache-Control": "no-store, private, max-age=0",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    ...extra
  };
}
