import { validPathSecret, json, requireAdmin } from "../../../_super-admin-auth.js";

export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  const url = new URL(request.url);
  const limit = Math.min(100, Math.max(1, Number.parseInt(url.searchParams.get("limit") || "50", 10) || 50));
  const offset = Math.max(0, Math.min(10000, Number.parseInt(url.searchParams.get("offset") || "0", 10) || 0));
  const websiteId = url.searchParams.get("website_id");
  const clientId = url.searchParams.get("client_id");
  const action = url.searchParams.get("action");
  const conditions = [];
  const values = [];
  if (websiteId) { conditions.push("l.website_id=?"); values.push(websiteId); }
  if (clientId) { conditions.push("l.client_id=?"); values.push(clientId); }
  if (action && /^[a-z0-9._-]{1,80}$/i.test(action)) { conditions.push("l.action=?"); values.push(action); }
  const where = conditions.length ? "WHERE " + conditions.join(" AND ") : "";
  const rows = await env.SUPER_ADMIN_DB.prepare(`SELECT l.id,l.admin_id,l.website_id,l.client_id,l.action,l.entity_type,l.entity_id,l.details_json,l.created_at,a.email AS admin_email,w.name AS website_name,c.name AS client_name FROM activity_logs l LEFT JOIN super_admins a ON a.id=l.admin_id LEFT JOIN websites w ON w.id=l.website_id LEFT JOIN clients c ON c.id=l.client_id ${where} ORDER BY l.created_at DESC,l.rowid DESC LIMIT ? OFFSET ?`).bind(...values,limit,offset).all();
  return json({ logs: rows.results || [], limit, offset, next_offset: (rows.results || []).length === limit ? offset + limit : null });
}
