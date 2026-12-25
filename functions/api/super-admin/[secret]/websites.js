import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";

export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  const result = await env.SUPER_ADMIN_DB.prepare(
    "SELECT w.id,w.client_id,w.name,w.site_type,w.primary_domain,w.status,w.created_at,c.name AS client_name FROM websites w LEFT JOIN clients c ON c.id=w.client_id ORDER BY w.created_at DESC LIMIT 100"
  ).all();
  return json({ websites: result.results || [] });
}

export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const clientId = typeof body.client_id === "string" && body.client_id ? body.client_id : null;
  const siteType = typeof body.site_type === "string" ? body.site_type.trim() : "business";
  const domain = typeof body.primary_domain === "string" ? body.primary_domain.trim().toLowerCase() : "";
  const allowedTypes = ["business", "portfolio", "ecommerce", "restaurant", "service", "other"];
  if (!name || name.length > 140 || !allowedTypes.includes(siteType) || domain.length > 253) {
    return json({ error: "Enter a valid website name, type, and domain." }, 400);
  }
  if (clientId) {
    const client = await env.SUPER_ADMIN_DB.prepare("SELECT id FROM clients WHERE id=? LIMIT 1").bind(clientId).first();
    if (!client) return json({ error: "Selected client was not found." }, 404);
  }
  const id = crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare(
    "INSERT INTO websites (id,client_id,name,site_type,primary_domain,status) VALUES (?,?,?,?,?,'draft')"
  ).bind(id, clientId, name, siteType, domain || null).run();
  await env.SUPER_ADMIN_DB.prepare(
    "INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)"
  ).bind(crypto.randomUUID(), auth.session.admin_id, id, clientId, "website.created", "website", id, JSON.stringify({ name, siteType })).run();
  return json({ ok: true, id }, 201);
}
