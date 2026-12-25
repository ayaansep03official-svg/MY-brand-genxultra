import { validPathSecret, json, sameOrigin, sessionCookie } from "../../../_super-admin-auth.js";
export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const header = request.headers.get("Cookie") || "";
  const item = header.split(";").map(v=>v.trim()).find(v=>v.startsWith("__Host-gx_super_admin="));
  if (item) {
    const token = item.slice("__Host-gx_super_admin=".length);
    const bytes = new TextEncoder().encode(token);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
    let binary="";for(const b of digest)binary+=String.fromCharCode(b);
    const hash=btoa(binary).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/g,"");
    await env.SUPER_ADMIN_DB.prepare("DELETE FROM super_admin_sessions WHERE token_hash=?").bind(hash).run();
  }
  return json({ ok: true },200,{"Set-Cookie":sessionCookie("",0)});
}
export function onRequest({request}) { return request.method === "POST" ? onRequestPost : new Response("Method Not Allowed",{status:405,headers:{Allow:"POST"}}); }
