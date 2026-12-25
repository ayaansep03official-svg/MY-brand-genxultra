const COOKIE = "__Host-gx_super_admin";
const SESSION_SECONDS = 8 * 60 * 60;
const PBKDF2_ITERATIONS = 310000;
const enc = value => new TextEncoder().encode(value);
const toB64 = bytes => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
const fromB64 = value => {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
};
export function validPathSecret(params, env) {
  const expected = env.SUPER_ADMIN_PATH_SECRET;
  if (typeof expected !== "string" || expected.length < 20 || typeof params?.secret !== "string" || params.secret.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ params.secret.charCodeAt(i);
  return diff === 0;
}
export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers } });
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
    let diff = 0; for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  } catch { return false; }
}
export async function hashSessionToken(value) {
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
  const tokenHash = await hashSessionToken(token);
  const row = await env.SUPER_ADMIN_DB.prepare("SELECT s.id AS session_id, s.admin_id, a.email, a.display_name, a.role FROM super_admin_sessions s JOIN super_admins a ON a.id=s.admin_id WHERE s.token_hash=? AND s.expires_at > datetime('now') AND a.is_active=1 LIMIT 1").bind(tokenHash).first();
  if (row) await env.SUPER_ADMIN_DB.prepare("UPDATE super_admin_sessions SET last_seen_at=CURRENT_TIMESTAMP WHERE id=?").bind(row.session_id).run();
  return row || null;
}
export async function requireAdmin(request, env) {
  const session = await getAdminSession(request, env);
  return session ? { session } : { response: json({ error: "Authentication required." }, 401) };
}
export async function createAdminSession(env, adminId) {
  const token = toB64(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await hashSessionToken(token);
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO super_admin_sessions (id, admin_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+8 hours'))").bind(crypto.randomUUID(), adminId, tokenHash).run();
  return sessionCookie(token);
}
export async function checkLoginRateLimit(request, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = await hashSessionToken(ip);
  const row = await env.SUPER_ADMIN_DB.prepare("SELECT attempts, window_started_at, locked_until FROM super_admin_login_attempts WHERE ip_hash=?").bind(key).first();
  const now = Math.floor(Date.now() / 1000);
  return { blocked: Boolean(row?.locked_until && Number(row.locked_until) > now), key, row };
}
export async function recordLoginFailure(env, state) {
  const now = Math.floor(Date.now() / 1000);
  const lockExpired = Boolean(state.row?.locked_until && Number(state.row.locked_until) <= now);
  const stillInWindow = !lockExpired && Number(state.row?.window_started_at || 0) > now - 900;
  const attempts = stillInWindow ? Number(state.row.attempts) + 1 : 1;
  const windowStarted = stillInWindow ? Number(state.row.window_started_at) : now;
  const lockedUntil = attempts >= 6 ? now + 900 : null;
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO super_admin_login_attempts (ip_hash, attempts, window_started_at, locked_until) VALUES (?, ?, ?, ?) ON CONFLICT(ip_hash) DO UPDATE SET attempts=excluded.attempts, window_started_at=excluded.window_started_at, locked_until=excluded.locked_until").bind(state.key, attempts, windowStarted, lockedUntil).run();
}
export async function clearLoginFailures(env, key) {
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM super_admin_login_attempts WHERE ip_hash=?").bind(key).run();
}
export function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try { return new URL(origin).origin === new URL(request.url).origin; } catch { return false; }
}
export function secureHeaders(extra = {}) {
  return { "Cache-Control": "no-store, private, max-age=0", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin", "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' https:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", ...extra };
}
