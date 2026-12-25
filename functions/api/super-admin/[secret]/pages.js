import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";

export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  const websiteId = new URL(request.url).searchParams.get("website_id");
  if (!websiteId) return json({ error: "website_id is required." }, 400);
  const website = await env.SUPER_ADMIN_DB.prepare("SELECT id FROM websites WHERE id=?").bind(websiteId).first();
  if (!website) return json({ error: "Website not found." }, 404);
  const result = await env.SUPER_ADMIN_DB.prepare(
    "SELECT id,website_id,title,path,page_type,status,seo_title,seo_description,sort_order,created_at,updated_at FROM pages WHERE website_id=? ORDER BY sort_order ASC, created_at DESC"
  ).bind(websiteId).all();
  return json({ pages: result.results || [] });
}

export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const websiteId = typeof body.website_id === "string" ? body.website_id : "";
  const title = typeof body.title === "string" ? body.title.trim() : "";
  let path = typeof body.path === "string" ? body.path.trim() : "/";
  const pageType = typeof body.page_type === "string" ? body.page_type.trim() : "standard";
  if (!websiteId || !title || title.length > 140 || !["standard","landing","contact","about"].includes(pageType)) return json({ error: "Enter a valid website, title, and page type." }, 400);
  if (!path.startsWith("/")) path = "/" + path;
  if (path.length > 180 || /[?#\\s]/.test(path) || path.includes("..") || !/^\/[a-zA-Z0-9/_-]*$/.test(path)) return json({ error: "Use a simple page path such as /about." }, 400);
  const website = await env.SUPER_ADMIN_DB.prepare("SELECT id,client_id FROM websites WHERE id=?").bind(websiteId).first();
  if (!website) return json({ error: "Website not found." }, 404);
  const id = crypto.randomUUID();
  try {
    await env.SUPER_ADMIN_DB.prepare("INSERT INTO pages (id,website_id,title,path,page_type) VALUES (?,?,?,?,?)").bind(id,websiteId,title,path,pageType).run();
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "This website already has a page with that path." }, 409);
    throw error;
  }
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,websiteId,website.client_id,"page.created","page",id,JSON.stringify({title,path})).run();
  return json({ ok: true, id }, 201);
}
