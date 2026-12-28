import {
  createSessionCookie,
  passwordMatches,
  getLoginAttemptState,
  recordFailedLoginAttempt,
  clearLoginAttemptState
} from "../_auth.js";

function jsonResponse(data, status, extraHeaders = {}) {
  const headers = new Headers({
    "Content-Type": "application/json",
    "Cache-Control": "no-store"
  });
  for (const [name, value] of Object.entries(extraHeaders)) {
    if (Array.isArray(value)) value.forEach(item => headers.append(name, item));
    else headers.set(name, value);
  }
  return new Response(JSON.stringify(data), { status, headers });
}

export async function onRequestPost({ request, env }) {
  const origin = request.headers.get("Origin");
  const url = new URL(request.url);

  if (origin && origin !== url.origin) {
    return jsonResponse({ error: "Request not allowed." }, 403);
  }

  if (!env.WEBSTUDIO_ADMIN_PASSWORD) {
    return jsonResponse({ error: "Login is not configured. Check the Pages Secret binding." }, 503);
  }

  const attemptState = await getLoginAttemptState(request, env);
  if (attemptState.locked || attemptState.cooldownSeconds > 0) {
    const retryAfter = attemptState.locked ? 900 : attemptState.cooldownSeconds;
    const headers = { "Retry-After": String(retryAfter) };
    if (attemptState.deviceCookie) headers["Set-Cookie"] = attemptState.deviceCookie;
    return jsonResponse({
      error: attemptState.locked
        ? "Too many incorrect attempts. Login is temporarily locked. Please try again in 15 minutes."
        : "Please wait " + retryAfter + " seconds before trying again."
    }, 429, headers);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid request." }, 400);
  }

  const valid = await passwordMatches(body?.password, env.WEBSTUDIO_ADMIN_PASSWORD);
  if (!valid) {
    const failure = await recordFailedLoginAttempt(request, env, attemptState);
    const remaining = Math.max(0, (failure.serverSide ? 5 : 3) - failure.count);
    const headers = {};
    if (failure.cookie) headers["Set-Cookie"] = failure.cookie;
    if (failure.deviceCookie) headers["Set-Cookie"] = headers["Set-Cookie"]
      ? [headers["Set-Cookie"], failure.deviceCookie]
      : failure.deviceCookie;
    if (failure.locked) headers["Retry-After"] = "900";

    return jsonResponse({
      error: failure.locked
        ? "Too many incorrect attempts. Login is temporarily locked for 15 minutes."
        : "Incorrect password. " + remaining + " attempt(s) remaining. Please wait 7 seconds before trying again.",
      attemptsRemaining: remaining,
      retryAfter: failure.locked ? 900 : 7
    }, failure.locked ? 429 : 401, headers);
  }

  const headers = new Headers({
    "Content-Type": "application/json",
    "Cache-Control": "no-store"
  });
  headers.append("Set-Cookie", await createSessionCookie(env));
  const clearedCookie = await clearLoginAttemptState(request, env, attemptState);
  if (clearedCookie) headers.append("Set-Cookie", clearedCookie);
  if (attemptState.deviceCookie) headers.append("Set-Cookie", attemptState.deviceCookie);
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

export async function onRequest(context) {
  if (context.request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
  }
  return onRequestPost(context);
}
