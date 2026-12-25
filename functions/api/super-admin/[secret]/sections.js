import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";

export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  const pageId = new URL(request.url).searchParams.get("page_id");
  if (!pageId) return json({ error: "page_id is required." }, 400);
  const page = await env.SUPER_ADMIN_DB.prepare("SELECT id FROM pages WHERE id=?").bind(pageId).first();
  if (!page) return json({ error: "Page not found." }, 404);
  const result = await env.SUPER_ADMIN_DB.prepare("SELECT id,page_id,section_type,label,content_json,sort_order,is_visible,created_at,updated_at FROM page_sections WHERE page_id=? ORDER BY sort_order ASC,created_at ASC").bind(pageId).all();
  return json({ sections: result.results || [] });
}

export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const pageId = typeof body.page_id === "string" ? body.page_id : "";
  const type = typeof body.section_type === "string" ? body.section_type.trim() : "";
  const label = typeof body.label === "string" ? body.label.trim() : "";
  const content = body.content_json === undefined ? {} : body.content_json;
  if (!pageId || !["hero","text","image","gallery","features","testimonials","contact","custom"].includes(type) || label.length > 100) return json({ error: "Enter a valid page, section type, and label." }, 400);
  let contentText;
  try { contentText = JSON.stringify(content); } catch { return json({ error: "Section content must be valid JSON." }, 400); }
  if (contentText.length > 20000) return json({ error: "Section content is too large (20 KB maximum)." }, 413);
  const page = await env.SUPER_ADMIN_DB.prepare("SELECT p.id,p.website_id,w.client_id FROM pages p JOIN websites w ON w.id=p.website_id WHERE p.id=?").bind(pageId).first();
  if (!page) return json({ error: "Page not found." }, 404);
  const id = crypto.randomUUID();
  const max = await env.SUPER_ADMIN_DB.prepare("SELECT COALESCE(MAX(sort_order),0)+1 AS next_order FROM page_sections WHERE page_id=?").bind(pageId).first();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO page_sections (id,page_id,section_type,label,content_json,sort_order) VALUES (?,?,?,?,?,?)").bind(id,pageId,type,label,contentText,Number(max?.next_order||1)).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,page.website_id,page.client_id,"section.created","page_section",id,JSON.stringify({type,label})).run();
  return json({ ok: true, id }, 201);
}

export async function onRequestPatch({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const id = typeof body.id === "string" ? body.id : "";
  const current = await env.SUPER_ADMIN_DB.prepare("SELECT s.id,s.page_id,p.website_id,w.client_id FROM page_sections s JOIN pages p ON p.id=s.page_id JOIN websites w ON w.id=p.website_id WHERE s.id=?").bind(id).first();
  if (!current) return json({ error: "Section not found." }, 404);
  const type = typeof body.section_type === "string" ? body.section_type.trim() : "";
  const label = typeof body.label === "string" ? body.label.trim() : "";
  const content = body.content_json === undefined ? {} : body.content_json;
  if (!["hero","text","image","gallery","features","testimonials","contact","custom"].includes(type) || label.length > 100) return json({ error: "Invalid section type or label." }, 400);
  let contentText;
  try { contentText = JSON.stringify(content); } catch { return json({ error: "Section content must be valid JSON." }, 400); }
  if (contentText.length > 20000) return json({ error: "Section content is too large (20 KB maximum)." }, 413);
  const visible = body.is_visible === false || body.is_visible === 0 ? 0 : 1;
  const sort = Number.isInteger(body.sort_order) ? Math.max(0,Math.min(body.sort_order,10000)) : 0;
  await env.SUPER_ADMIN_DB.prepare("UPDATE page_sections SET section_type=?,label=?,content_json=?,is_visible=?,sort_order=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(type,label,contentText,visible,sort,id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,current.website_id,current.client_id,"section.updated","page_section",id,JSON.stringify({type,label})).run();
  return json({ ok: true });
}

export async function onRequestDelete({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const id = typeof body.id === "string" ? body.id : "";
  const current = await env.SUPER_ADMIN_DB.prepare("SELECT s.id,p.website_id,w.client_id FROM page_sections s JOIN pages p ON p.id=s.page_id JOIN websites w ON w.id=p.website_id WHERE s.id=?").bind(id).first();
  if (!current) return json({ error: "Section not found." }, 404);
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM page_sections WHERE id=?").bind(id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,current.website_id,current.client_id,"section.deleted","page_section",id).run();
  return json({ ok: true });
}
