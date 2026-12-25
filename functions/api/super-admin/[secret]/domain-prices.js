import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";
export async function onRequestGet({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  const auth=await requireAdmin(request,env); if(auth.response)return auth.response;
  const rows=await env.SUPER_ADMIN_DB.prepare("SELECT id,extension,price,description,is_active,updated_at FROM domain_prices ORDER BY extension").all();
  return json({prices:rows.results||[]});
}
export async function onRequestPost({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  if(!sameOrigin(request)) return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env); if(auth.response)return auth.response;
  let b;try{b=await request.json()}catch{return json({error:"Invalid request."},400)}
  const extension=typeof b.extension==="string"?b.extension.trim().toLowerCase():"";
  const price=Number(b.price),description=typeof b.description==="string"?b.description.trim().slice(0,240):"";
  const active=b.is_active===0||b.is_active===false?0:1;
  if(!/^\.[a-z0-9-]{2,15}$/.test(extension)||!Number.isFinite(price)||price<0||price>100000000)return json({error:"Enter a valid extension and price."},400);
  const id=crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO domain_prices (id,extension,price,description,is_active) VALUES (?,?,?,?,?) ON CONFLICT(extension) DO UPDATE SET price=excluded.price,description=excluded.description,is_active=excluded.is_active,updated_at=CURRENT_TIMESTAMP").bind(id,extension,price,description,active).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,"domain_price.saved","domain_price",extension,JSON.stringify({extension,price,is_active:active})).run();
  return json({ok:true},201);
}
export async function onRequestDelete({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  if(!sameOrigin(request)) return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env); if(auth.response)return auth.response;
  let b;try{b=await request.json()}catch{return json({error:"Invalid request."},400)}
  const id=typeof b.id==="string"?b.id:"";
  const item=await env.SUPER_ADMIN_DB.prepare("SELECT extension FROM domain_prices WHERE id=?").bind(id).first();
  if(!item)return json({error:"Price not found."},404);
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM domain_prices WHERE id=?").bind(id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,"domain_price.deleted","domain_price",id,JSON.stringify({extension:item.extension})).run();
  return json({ok:true});
}
