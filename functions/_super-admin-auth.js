const COOKIE = "__Host-gx_super_admin";
const SESSION_SECONDS = 8 * 60 * 60;
const PBKDF2_ITERATIONS = 100000;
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
const RATE_WINDOW_SECONDS = 15 * 60;
const accountDelay = attempts => attempts < 3 ? 0 : [2, 5, 10, 20, 30][Math.min(attempts - 3, 4)];
const ipDelay = attempts => attempts < 8 ? 0 : [2, 4, 8, 12, 15][Math.min(attempts - 8, 4)];
async function readAttempt(db, scope, keyHash) {
  return db.prepare("SELECT attempts, window_started_at, last_attempt_at FROM super_admin_login_throttles WHERE scope=? AND key_hash=?").bind(scope, keyHash).first();
}
function activeAttempt(row, now) {
  return row && Number(row.window_started_at) > now - RATE_WINDOW_SECONDS ? row : null;
}
export async function checkLoginRateLimit(request, env, email) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipKey = await hashSessionToken("ip:" + ip);
  const accountKey = await hashSessionToken("account:" + String(email || "").trim().toLowerCase());
  const now = Math.floor(Date.now() / 1000);
  const [rawIp, rawAccount] = await Promise.all([
    readAttempt(env.SUPER_ADMIN_DB, "ip", ipKey),
    readAttempt(env.SUPER_ADMIN_DB, "account", accountKey)
  ]);
  const ipRow = activeAttempt(rawIp, now);
  const accountRow = activeAttempt(rawAccount, now);
  const remaining = (row, delay) => row ? Math.max(0, delay(Number(row.attempts)) - (now - Number(row.last_attempt_at))) : 0;
  const retryAfter = Math.max(remaining(ipRow, ipDelay), remaining(accountRow, accountDelay));
  return { blocked: retryAfter > 0, retryAfter, ipKey, accountKey, ipRow, accountRow, now };
}
async function recordAttempt(env, scope, keyHash, now) {
  // Increment inside SQLite so concurrent failures cannot overwrite a stale read.
  await env.SUPER_ADMIN_DB.prepare(
    "INSERT INTO super_admin_login_throttles (scope,key_hash,attempts,window_started_at,last_attempt_at) VALUES (?,?,1,?,?) " +
    "ON CONFLICT(scope,key_hash) DO UPDATE SET " +
    "attempts=CASE WHEN super_admin_login_throttles.window_started_at > ? THEN super_admin_login_throttles.attempts+1 ELSE 1 END, " +
    "window_started_at=CASE WHEN super_admin_login_throttles.window_started_at > ? THEN super_admin_login_throttles.window_started_at ELSE excluded.window_started_at END, " +
    "last_attempt_at=excluded.last_attempt_at"
  ).bind(scope,keyHash,now,now,now-RATE_WINDOW_SECONDS,now-RATE_WINDOW_SECONDS).run();
}
export async function recordLoginFailure(env, state) {
  await Promise.all([
    recordAttempt(env, "ip", state.ipKey, state.now),
    recordAttempt(env, "account", state.accountKey, state.now)
  ]);
}
export async function clearLoginFailures(env, state) {
  await env.SUPER_ADMIN_DB.batch([
    env.SUPER_ADMIN_DB.prepare("DELETE FROM super_admin_login_throttles WHERE scope='ip' AND key_hash=?").bind(state.ipKey),
    env.SUPER_ADMIN_DB.prepare("DELETE FROM super_admin_login_throttles WHERE scope='account' AND key_hash=?").bind(state.accountKey)
  ]);
}
export function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try { return new URL(origin).origin === new URL(request.url).origin; } catch { return false; }
}
export function secureHeaders(extra = {}) {
  return { "Cache-Control": "no-store, private, max-age=0", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin", "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' https:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", ...extra };
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export function generateTotpSecret() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  let bits = 0, value = 0, out = "";
  for (const byte of bytes) { value = (value << 8) | byte; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function decodeBase32(text) {
  let bits = 0, value = 0; const out = [];
  for (const ch of text.toUpperCase().replace(/=+$/,"")) { const n=B32.indexOf(ch); if(n<0) throw new Error("Invalid TOTP secret"); value=(value<<5)|n; bits+=5; if(bits>=8){out.push((value >>> (bits-8))&255);bits-=8;} }
  return new Uint8Array(out);
}
async function totpEncryptionKey(env) {
  if (typeof env.SUPER_ADMIN_TOTP_ENCRYPTION_KEY !== "string" || env.SUPER_ADMIN_TOTP_ENCRYPTION_KEY.length < 32) throw new Error("TOTP encryption key is not configured.");
  const digest=await crypto.subtle.digest("SHA-256",enc(env.SUPER_ADMIN_TOTP_ENCRYPTION_KEY));
  return crypto.subtle.importKey("raw",digest,{name:"AES-GCM"},false,["encrypt","decrypt"]);
}
export async function encryptTotpSecret(secret, env) {
  const iv=crypto.getRandomValues(new Uint8Array(12)), key=await totpEncryptionKey(env);
  const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,enc(secret));
  return toB64(new Uint8Array([...iv,...new Uint8Array(encrypted)]));
}
export async function decryptTotpSecret(ciphertext, env) {
  const raw=fromB64(ciphertext), iv=raw.slice(0,12), data=raw.slice(12), key=await totpEncryptionKey(env);
  const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv},key,data);
  return new TextDecoder().decode(plain);
}
async function totpAt(secret, timeStep) {
  const key=await crypto.subtle.importKey("raw",decodeBase32(secret),{name:"HMAC",hash:"SHA-1"},false,["sign"]);
  const counter=new Uint8Array(8); let n=BigInt(timeStep);
  for(let i=7;i>=0;i--){counter[i]=Number(n&255n);n>>=8n;}
  const mac=new Uint8Array(await crypto.subtle.sign("HMAC",key,counter));
  const offset=mac[mac.length-1]&15;
  const binary=((mac[offset]&127)<<24)|(mac[offset+1]<<16)|(mac[offset+2]<<8)|mac[offset+3];
  return String(binary%1000000).padStart(6,"0");
}
export async function verifyTotpStep(secret, code) {
  if(typeof code!=="string" || !/^\d{6}$/.test(code)) return null;
  const step=Math.floor(Date.now()/30000);
  for(let drift=-1;drift<=1;drift++) {
    const matchedStep=step+drift;
    if(matchedStep>=0 && await totpAt(secret,matchedStep)===code) return matchedStep;
  }
  return null;
}
export async function verifyTotp(secret, code) {
  return (await verifyTotpStep(secret,code)) !== null;
}
export async function consumeTotpStep(db, adminId, matchedStep) {
  if(!Number.isSafeInteger(matchedStep) || matchedStep<0) return false;
  const result=await db.prepare(
    "UPDATE super_admins SET last_totp_step=? WHERE id=? AND (last_totp_step IS NULL OR last_totp_step < ?)"
  ).bind(matchedStep,adminId,matchedStep).run();
  return Number(result.meta?.changes||0)===1;
}
