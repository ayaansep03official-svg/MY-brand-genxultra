import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";
export async function onRequestGet({request,env,params}) {
  if(!validPathSecret(params,env))return json({error:"Not found."},404);
  const auth=await requireAdmin(request,env);if(auth.response)return auth.response;
  const rows=await env.SUPER_ADMIN_DB.prepare("SELECT r.id,r.client_id,r.website_id,r.title,r.details,r.status,r.created_at,r.updated_at,c.name AS client_name,w.name AS website_name FROM client_requests r LEFT JOIN clients c ON c.id=r.client_id LEFT JOIN websites w ON w.id=r.website_id ORDER BY r.created_at DESC LIMIT 200").all();
  return json({requests:rows.results||[]});
}
export async function onRequestPost({request,env,params}) {
  if(!validPathSecret(params,env))return json({error:"Not found."},404);
  if(!sameOrigin(request))return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env);if(auth.response)return auth.response;
  let b;try{b=await request.json()}catch{return json({error:"Invalid request."},400)}
  const clientId=typeof b.client_id==="string"&&b.client_id?b.client_id:null;
  const websiteId=typeof b.website_id==="string"&&b.website_id?b.website_id:null;
  const title=typeof b.title==="string"?b.title.trim():"";
  const details=typeof b.details==="string"?b.details.trim().slice(0,2000):"";
  if(!title||title.length>140)return json({error:"Enter a request title."},400);
  if(clientId&&!await env.SUPER_ADMIN_DB.prepare("SELECT id FROM clients WHERE id=?").bind(clientId).first())return json({error:"Client not found."},404);
  if(websiteId&&!await env.SUPER_ADMIN_DB.prepare("SELECT id FROM websites WHERE id=?").bind(websiteId).first())return json({error:"Website not found."},404);
  const id=crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO client_requests (id,client_id,website_id,title,details) VALUES (?,?,?,?,?)").bind(id,clientId,websiteId,title,details).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,client_id,website_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,clientId,websiteId,"client_request.created","client_request",id,JSON.stringify({title})).run();
  return json({ok:true,id},201);
}
export async function onRequestPatch({request,env,params}) {
  if(!validPathSecret(params,env))return json({error:"Not found."},404);
  if(!sameOrigin(request))return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env);if(auth.response)return auth.response;
  let b;try{b=await request.json()}catch{return json({error:"Invalid request."},400)}
  const id=typeof b.id==="string"?b.id:"",status=typeof b.status==="string"?b.status:"";
  if(!id||!["new","in_progress","completed","cancelled"].includes(status))return json({error:"Invalid request status."},400);
  const item=await env.SUPER_ADMIN_DB.prepare("SELECT id,title,client_id,website_id FROM client_requests WHERE id=?").bind(id).first();
  if(!item)return json({error:"Request not found."},404);
  await env.SUPER_ADMIN_DB.prepare("UPDATE client_requests SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(status,id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,client_id,website_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,item.client_id,item.website_id,"client_request.updated","client_request",id,JSON.stringify({status})).run();
  return json({ok:true});
}
export async function onRequestDelete({request,env,params}) {
  if(!validPathSecret(params,env))return json({error:"Not found."},404);
  if(!sameOrigin(request))return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env);if(auth.response)return auth.response;
  let b;try{b=await request.json()}catch{return json({error:"Invalid request."},400)}
  const id=typeof b.id==="string"?b.id:"";
  const item=await env.SUPER_ADMIN_DB.prepare("SELECT id FROM client_requests WHERE id=?").bind(id).first();
  if(!item)return json({error:"Request not found."},404);
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM client_requests WHERE id=?").bind(id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,"client_request.deleted","client_request",id).run();
  return json({ok:true});
}
