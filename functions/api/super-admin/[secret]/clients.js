import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";
export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." },404);
  const auth = await requireAdmin(request,env); if (auth.response) return auth.response;
  const result = await env.SUPER_ADMIN_DB.prepare("SELECT id,name,email,company_name,status,created_at FROM clients ORDER BY created_at DESC LIMIT 100").all();
  return json({ clients: result.results || [] });
}
export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." },404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." },403);
  const auth = await requireAdmin(request,env); if (auth.response) return auth.response;
  let body; try { body=await request.json(); } catch { return json({error:"Invalid request."},400); }
  const name=typeof body.name==="string"?body.name.trim():"";
  const email=typeof body.email==="string"?body.email.trim().toLowerCase():"";
  if (!name || name.length>120 || email.length>254) return json({error:"Enter a valid client name and email."},400);
  const id=crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO clients (id,name,email) VALUES (?,?,?)").bind(id,name,email||null).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,"client.created","client",id,JSON.stringify({name})).run();
  return json({ok:true,id},201);
}
export function onRequest({request}) {
  if(request.method==="GET") return onRequestGet;
  if(request.method==="POST") return onRequestPost;
  return new Response("Method Not Allowed",{status:405,headers:{Allow:"GET, POST"}});
}
