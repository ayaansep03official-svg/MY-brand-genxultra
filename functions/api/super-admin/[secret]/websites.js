import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";

export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  const result = await env.SUPER_ADMIN_DB.prepare(
    "SELECT w.id,w.client_id,w.name,w.site_type,w.primary_domain,w.preview_url,w.repository_url,w.deployment_url,w.status,w.created_at,c.name AS client_name FROM websites w LEFT JOIN clients c ON c.id=w.client_id ORDER BY w.created_at DESC LIMIT 100"
  ).all();
  return json({ websites: result.results || [] });
}
export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env);
  if (auth.response) return auth.response;
  let body; try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const clientId = typeof body.client_id === "string" && body.client_id ? body.client_id : null;
  const siteType = typeof body.site_type === "string" ? body.site_type.trim() : "business";
  const domain = typeof body.primary_domain === "string" ? body.primary_domain.trim().toLowerCase() : "";
  const allowedTypes = ["business", "portfolio", "ecommerce", "restaurant", "service", "other"];
  if (!name || name.length > 140 || !allowedTypes.includes(siteType) || domain.length > 253) return json({ error: "Enter a valid website name, type, and domain." }, 400);
  if (clientId) { const client = await env.SUPER_ADMIN_DB.prepare("SELECT id FROM clients WHERE id=? LIMIT 1").bind(clientId).first(); if (!client) return json({ error: "Selected client was not found." }, 404); }
  const id = crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO websites (id,client_id,name,site_type,primary_domain,status) VALUES (?,?,?,?,?,'draft')").bind(id, clientId, name, siteType, domain || null).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(), auth.session.admin_id, id, clientId, "website.created", "website", id, JSON.stringify({ name, siteType })).run();
  return json({ ok: true, id }, 201);
}
export async function onRequestPatch({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." },404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." },403);
  const auth=await requireAdmin(request,env); if(auth.response)return auth.response;
  let body;try{body=await request.json()}catch{return json({error:"Invalid request."},400)}
  const id=typeof body.id==="string"?body.id:"";
  const name=typeof body.name==="string"?body.name.trim():"";
  const clientId=typeof body.client_id==="string"&&body.client_id?body.client_id:null;
  const siteType=typeof body.site_type==="string"?body.site_type:"business";
  const domain=typeof body.primary_domain==="string"?body.primary_domain.trim().toLowerCase():"";
  const preview=typeof body.preview_url==="string"?body.preview_url.trim().slice(0,500):"";
  const repository=typeof body.repository_url==="string"?body.repository_url.trim().slice(0,500):"";
  const deployment=typeof body.deployment_url==="string"?body.deployment_url.trim().slice(0,500):"";
  const status=typeof body.status==="string"?body.status:"draft";
  if(!id||!name||name.length>140||!["business","portfolio","ecommerce","restaurant","service","other"].includes(siteType)||domain.length>253||!["draft","live","maintenance","archived"].includes(status))return json({error:"Enter valid website details."},400);
  if(clientId){const client=await env.SUPER_ADMIN_DB.prepare("SELECT id FROM clients WHERE id=?").bind(clientId).first();if(!client)return json({error:"Selected client was not found."},404)}
  const current=await env.SUPER_ADMIN_DB.prepare("SELECT id FROM websites WHERE id=?").bind(id).first();if(!current)return json({error:"Website not found."},404);
  await env.SUPER_ADMIN_DB.prepare("UPDATE websites SET client_id=?,name=?,site_type=?,primary_domain=?,preview_url=?,repository_url=?,deployment_url=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(clientId,name,siteType,domain||null,preview||null,repository||null,deployment||null,status,id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,id,clientId,"website.updated","website",id,JSON.stringify({name,siteType,status})).run();
  return json({ok:true});
}
export async function onRequestDelete({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." },404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." },403);
  const auth=await requireAdmin(request,env);if(auth.response)return auth.response;
  let body;try{body=await request.json()}catch{return json({error:"Invalid request."},400)}
  const id=typeof body.id==="string"?body.id:"";
  const current=await env.SUPER_ADMIN_DB.prepare("SELECT id,name FROM websites WHERE id=?").bind(id).first();if(!current)return json({error:"Website not found."},404);
  const mediaRows=await env.SUPER_ADMIN_DB.prepare("SELECT object_key FROM media WHERE website_id=?").bind(id).all();
  const supabaseKeys=(mediaRows.results||[]).map(row=>row.object_key).filter(key=>typeof key==="string"&&key.startsWith("supabase:")).map(key=>key.slice("supabase:".length));
  if(supabaseKeys.length){
    const base=typeof env.SUPABASE_URL==="string"?env.SUPABASE_URL.replace(/\\/+$/,""):"";
    const secret=env.SUPABASE_SECRET_KEY||env.SUPABASE_SERVICE_ROLE_KEY;
    let parsed;try{parsed=new URL(base)}catch{return json({error:"Supabase Storage configuration is missing. Website record was kept."},503)}
    if(parsed.protocol!=="https:"||!parsed.hostname.endsWith(".supabase.co")||!secret)return json({error:"Supabase Storage configuration is missing. Website record was kept."},503);
    try{
      const response=await fetch(base+"/storage/v1/object/genxultra-public-media",{method:"DELETE",headers:{apikey:secret,Authorization:"Bearer "+secret,"Content-Type":"application/json"},body:JSON.stringify({prefixes:supabaseKeys})});
      if(!response.ok)return json({error:"Supabase could not delete this website's images. Website record was kept."},503);
    }catch{return json({error:"Supabase could not delete this website's images. Website record was kept."},503)}
  }
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,"website.deleted","website",id,JSON.stringify({name:current.name,removed_supabase_objects:supabaseKeys.length})).run();
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM websites WHERE id=?").bind(id).run();
  return json({ok:true,removed_supabase_objects:supabaseKeys.length});
}
