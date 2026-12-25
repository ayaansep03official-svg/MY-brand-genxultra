import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";

const MAX_NAME=180, MAX_ALT=500;
const ALLOWED_MIME=new Set(["image/jpeg","image/png","image/webp","image/gif","video/mp4","video/webm","application/pdf"]);
const safeHttpsUrl=value=>{try{const u=new URL(value);return u.protocol==="https:"&&!u.username&&!u.password&&u.href.length<=2048?u.href:null}catch{return null}};

export async function onRequestGet({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  const auth=await requireAdmin(request,env); if(auth.response) return auth.response;
  const url=new URL(request.url), websiteId=url.searchParams.get("website_id");
  if(websiteId&&!await env.SUPER_ADMIN_DB.prepare("SELECT id FROM websites WHERE id=?").bind(websiteId).first()) return json({error:"Website not found."},404);
  const limit=Math.min(100,Math.max(1,Number.parseInt(url.searchParams.get("limit")||"50",10)||50));
  const rows=websiteId
    ? await env.SUPER_ADMIN_DB.prepare("SELECT id,website_id,file_name,public_url,mime_type,size_bytes,alt_text,created_at FROM media WHERE website_id=? ORDER BY created_at DESC LIMIT ?").bind(websiteId,limit).all()
    : await env.SUPER_ADMIN_DB.prepare("SELECT id,website_id,file_name,public_url,mime_type,size_bytes,alt_text,created_at FROM media ORDER BY created_at DESC LIMIT ?").bind(limit).all();
  return json({media:rows.results||[]});
}

export async function onRequestPost({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  if(!sameOrigin(request)) return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env); if(auth.response) return auth.response;
  let body; try{body=await request.json()}catch{return json({error:"Invalid JSON request."},400);}
  const websiteId=typeof body.website_id==="string"?body.website_id:"";
  const fileName=typeof body.file_name==="string"?body.file_name.trim():"";
  const publicUrl=typeof body.public_url==="string"?safeHttpsUrl(body.public_url.trim()):null;
  const mime=typeof body.mime_type==="string"?body.mime_type.toLowerCase():"";
  const size=body.size_bytes===""||body.size_bytes===undefined||body.size_bytes===null?0:Number(body.size_bytes);
  const alt=typeof body.alt_text==="string"?body.alt_text.trim():"";
  if(!websiteId||!fileName||fileName.length>MAX_NAME||!publicUrl||!ALLOWED_MIME.has(mime)||!Number.isSafeInteger(size)||size<0||size>50*1024*1024||alt.length>MAX_ALT)
    return json({error:"Enter a file name, HTTPS media URL, approved file type, and valid optional size (up to 50 MB)."},400);
  const website=await env.SUPER_ADMIN_DB.prepare("SELECT id,client_id FROM websites WHERE id=?").bind(websiteId).first();
  if(!website) return json({error:"Website not found."},404);
  const id=crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO media (id,website_id,uploaded_by,file_name,object_key,public_url,mime_type,size_bytes,alt_text) VALUES (?,?,?,?,?,?,?,?,?)")
    .bind(id,websiteId,auth.session.admin_id,fileName,"external:"+publicUrl,publicUrl,mime,size,alt).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)")
    .bind(crypto.randomUUID(),auth.session.admin_id,websiteId,website.client_id,"media.registered","media",id,JSON.stringify({file_name:fileName,mime_type:mime,size_bytes:size})).run();
  return json({ok:true,id},201);
}

export async function onRequestDelete({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  if(!sameOrigin(request)) return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env); if(auth.response) return auth.response;
  let body; try{body=await request.json()}catch{return json({error:"Invalid request."},400);}
  const id=typeof body.id==="string"?body.id:"";
  const item=await env.SUPER_ADMIN_DB.prepare("SELECT m.id,m.website_id,m.file_name,w.client_id FROM media m JOIN websites w ON w.id=m.website_id WHERE m.id=?").bind(id).first();
  if(!item) return json({error:"Media item not found."},404);
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM media WHERE id=?").bind(id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)")
    .bind(crypto.randomUUID(),auth.session.admin_id,item.website_id,item.client_id,"media.unregistered","media",id,JSON.stringify({file_name:item.file_name})).run();
  return json({ok:true,removed_storage_file:false});
}
