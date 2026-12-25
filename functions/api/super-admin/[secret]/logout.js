import { validPathSecret, json, sameOrigin, sessionCookie, hashSessionToken } from "../../../_super-admin-auth.js";
export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const header = request.headers.get("Cookie") || "";
  const item = header.split(";").map(v => v.trim()).find(v => v.startsWith("__Host-gx_super_admin="));
  if (item && env.SUPER_ADMIN_DB) {
    const token = item.slice("__Host-gx_super_admin=".length);
    if (/^[A-Za-z0-9_-]{40,100}$/.test(token)) {
      const hash = await hashSessionToken(token);
      await env.SUPER_ADMIN_DB.prepare("DELETE FROM super_admin_sessions WHERE token_hash=?").bind(hash).run();
    }
  }
  return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
}
