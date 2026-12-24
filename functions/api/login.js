import {
  createSessionCookie,
  passwordMatches,
  getLoginAttemptState,
  createFailedAttemptCookie,
  clearLoginAttemptCookie
} from "../_auth.js";

function jsonResponse(data, status, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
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
  if (attemptState.locked) {
    return jsonResponse({
      error: "Too many incorrect attempts. Login is locked for 15 minutes."
    }, 429);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid request." }, 400);
  }

  const valid = await passwordMatches(body?.password, env.WEBSTUDIO_ADMIN_PASSWORD);
  if (!valid) {
    const count = attemptState.count + 1;
    const locked = count >= 3;
    return jsonResponse({
      error: locked
        ? "Three incorrect attempts. Login is locked for 15 minutes."
        : `Incorrect password. ${3 - count} attempt(s) remaining.`,
      attemptsRemaining: Math.max(0, 3 - count)
    }, locked ? 429 : 401, {
      "Set-Cookie": await createFailedAttemptCookie(env, attemptState.count)
    });
  }

  const headers = new Headers({
    "Content-Type": "application/json",
    "Cache-Control": "no-store"
  });
  headers.append("Set-Cookie", await createSessionCookie(env));
  headers.append("Set-Cookie", clearLoginAttemptCookie());
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

export async function onRequest(context) {
  if (context.request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
  }
  return onRequestPost(context);
}
