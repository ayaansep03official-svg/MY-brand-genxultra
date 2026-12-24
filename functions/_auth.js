const COOKIE_NAME = "__Host-gxws_admin";
const SESSION_SECONDS = 8 * 60 * 60;

function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function signature(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  const signed = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return bytesToBase64Url(new Uint8Array(signed));
}

export async function createSessionCookie(env) {
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const payload = `genxultra-web-studio-admin:${expires}`;
  const signed = await signature(env.WEBSTUDIO_ADMIN_PASSWORD, payload);
  return `${COOKIE_NAME}=${expires}.${signed}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`;
}

export async function hasValidSession(request, env) {
  const cookieHeader = request.headers.get("Cookie") || "";
  const match = cookieHeader.split(";").map(part => part.trim()).find(part => part.startsWith(COOKIE_NAME + "="));
  if (!match || !env.WEBSTUDIO_ADMIN_PASSWORD) return false;

  const value = match.slice(COOKIE_NAME.length + 1);
  const separator = value.indexOf(".");
  if (separator < 1) return false;

  const expiresText = value.slice(0, separator);
  const suppliedSignature = value.slice(separator + 1);
  if (!/^\d+$/.test(expiresText) || !suppliedSignature) return false;

  const expires = Number(expiresText);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expires) || expires <= now || expires > now + SESSION_SECONDS + 60) return false;

  const payload = `genxultra-web-studio-admin:${expires}`;
  const expected = await signature(env.WEBSTUDIO_ADMIN_PASSWORD, payload);
  try {
    const a = base64UrlToBytes(suppliedSignature);
    const b = base64UrlToBytes(expected);
    if (a.length !== b.length) return false;
    return await crypto.subtle.verify(
      "HMAC",
      await crypto.subtle.importKey("raw", new TextEncoder().encode(env.WEBSTUDIO_ADMIN_PASSWORD), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]),
      a,
      new TextEncoder().encode(payload)
    );
  } catch {
    return false;
  }
}

export async function passwordMatches(input, expected) {
  if (typeof input !== "string" || typeof expected !== "string" || input.length > 1024) return false;
  const encoder = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(input)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected))
  ]);
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  let difference = 0;
  for (let i = 0; i < x.length; i++) difference |= x[i] ^ y[i];
  return difference === 0;
}

export function expiredSessionCookie() {
  return `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}
