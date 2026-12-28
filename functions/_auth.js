const COOKIE_NAME = "__Host-gxws_admin";
const ATTEMPT_COOKIE_NAME = "__Host-gxws_attempts";
const DEVICE_COOKIE_NAME = "__Host-gxws_device";
const SESSION_SECONDS = 8 * 60 * 60;
const ATTEMPT_WINDOW_SECONDS = 15 * 60;
const DEVICE_COOKIE_SECONDS = 365 * 24 * 60 * 60;
const MAX_LOGIN_ATTEMPTS = 5;
const FAILED_ATTEMPT_DELAY_SECONDS = 7;
const COOKIE_FALLBACK_ATTEMPTS = 3;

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

async function verifySignature(secret, message, supplied) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify("HMAC", key, base64UrlToBytes(supplied), new TextEncoder().encode(message));
  } catch {
    return false;
  }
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

  return verifySignature(
    env.WEBSTUDIO_ADMIN_PASSWORD,
    `genxultra-web-studio-admin:${expires}`,
    suppliedSignature
  );
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  const item = header.split(";").map(part => part.trim()).find(part => part.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : "";
}

async function getDeviceIdentity(request, env) {
  const value = readCookie(request, DEVICE_COOKIE_NAME);
  if (value && env.WEBSTUDIO_ADMIN_PASSWORD) {
    const [token, suppliedSignature] = value.split(".");
    if (token && suppliedSignature && await verifySignature(
      env.WEBSTUDIO_ADMIN_PASSWORD,
      `admin-device:${token}`,
      suppliedSignature
    )) {
      return { token, setCookie: null };
    }
  }

  const bytes = crypto.getRandomValues(new Uint8Array(24));
  const token = bytesToBase64Url(bytes);
  const signed = await signature(env.WEBSTUDIO_ADMIN_PASSWORD, `admin-device:${token}`);
  return {
    token,
    setCookie: `${DEVICE_COOKIE_NAME}=${token}.${signed}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${DEVICE_COOKIE_SECONDS}`
  };
}

async function getRateLimitKey(request, deviceToken) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`${ip}|device:${deviceToken}`)
  );
  return `admin-login:${bytesToBase64Url(new Uint8Array(digest))}`;
}

export async function getLoginAttemptState(request, env) {
  const device = await getDeviceIdentity(request, env);

  if (env.LOGIN_RATE_LIMITS) {
    const key = await getRateLimitKey(request, device.token);
    const record = await env.LOGIN_RATE_LIMITS.get(key, "json");
    const count = Number(record?.count) || 0;
    const until = Number(record?.until) || 0;
    const nextAttemptAt = Number(record?.nextAttemptAt) || 0;
    const now = Math.floor(Date.now() / 1000);
    const active = until > now;
    return {
      count: active ? count : 0,
      locked: active && count >= MAX_LOGIN_ATTEMPTS,
      until,
      cooldownSeconds: active && count < MAX_LOGIN_ATTEMPTS && nextAttemptAt > now ? nextAttemptAt - now : 0,
      serverSide: true,
      key,
      deviceCookie: device.setCookie
    };
  }

  const value = readCookie(request, ATTEMPT_COOKIE_NAME);
  if (!value || !env.WEBSTUDIO_ADMIN_PASSWORD) {
    return { count: 0, locked: false, serverSide: false, deviceCookie: device.setCookie };
  }
  const parts = value.split(".");
  if (parts.length !== 3) return { count: 0, locked: false, serverSide: false, deviceCookie: device.setCookie };
  const [countText, untilText, suppliedSignature] = parts;
  const count = Number(countText);
  const until = Number(untilText);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isInteger(count) || count < 1 || count > COOKIE_FALLBACK_ATTEMPTS || !Number.isSafeInteger(until) || !suppliedSignature || until <= now) {
    return { count: 0, locked: false, serverSide: false, deviceCookie: device.setCookie };
  }
  const valid = await verifySignature(env.WEBSTUDIO_ADMIN_PASSWORD, `login-attempts:${count}:${until}`, suppliedSignature);
  return valid
    ? { count, locked: count >= COOKIE_FALLBACK_ATTEMPTS, until, serverSide: false, deviceCookie: device.setCookie }
    : { count: 0, locked: false, serverSide: false, deviceCookie: device.setCookie };
}

export async function recordFailedLoginAttempt(request, env, attemptState) {
  if (attemptState.serverSide && env.LOGIN_RATE_LIMITS) {
    const count = attemptState.count + 1;
    const now = Math.floor(Date.now() / 1000);
    const locked = count >= MAX_LOGIN_ATTEMPTS;
    const until = now + ATTEMPT_WINDOW_SECONDS;
    const nextAttemptAt = locked ? 0 : now + FAILED_ATTEMPT_DELAY_SECONDS;
    await env.LOGIN_RATE_LIMITS.put(attemptState.key, JSON.stringify({ count, until, nextAttemptAt }), {
      expirationTtl: ATTEMPT_WINDOW_SECONDS
    });
    return { count, locked, cooldownSeconds: locked ? 0 : FAILED_ATTEMPT_DELAY_SECONDS, serverSide: true, deviceCookie: attemptState.deviceCookie };
  }

  const count = Math.min(COOKIE_FALLBACK_ATTEMPTS, attemptState.count + 1);
  return {
    count,
    locked: count >= COOKIE_FALLBACK_ATTEMPTS,
    serverSide: false,
    cookie: await createFailedAttemptCookie(env, attemptState.count),
    deviceCookie: attemptState.deviceCookie
  };
}

export async function clearLoginAttemptState(request, env, attemptState) {
  if (attemptState.serverSide && env.LOGIN_RATE_LIMITS) {
    await env.LOGIN_RATE_LIMITS.delete(attemptState.key);
    return null;
  }
  return clearLoginAttemptCookie();
}

async function createFailedAttemptCookie(env, previousCount) {
  const count = Math.min(COOKIE_FALLBACK_ATTEMPTS, previousCount + 1);
  const until = Math.floor(Date.now() / 1000) + ATTEMPT_WINDOW_SECONDS;
  const signed = await signature(env.WEBSTUDIO_ADMIN_PASSWORD, `login-attempts:${count}:${until}`);
  return `${ATTEMPT_COOKIE_NAME}=${count}.${until}.${signed}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ATTEMPT_WINDOW_SECONDS}`;
}

export function clearLoginAttemptCookie() {
  return `${ATTEMPT_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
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
