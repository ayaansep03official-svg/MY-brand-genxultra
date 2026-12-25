import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";

const MAX_NAME=180, MAX_ALT=500, ALLOWED_MIME=new Set(["image/jpeg","image/png","image/webp","image/gif","video/mp4","video/webm","application/pdf"]);
const safeName=value=>String(value||"file").replace(/[^a-zA-Z0-9._-]/g,"_").slice(0,MAX_NAME);

export async function onRequestGet({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  const auth=await requireAdmin(request,env); if(auth.response) return auth.response;
  const url=new URL(request.url), mediaId=url.searchParams.get("id");
  if(mediaId){
    if(!env.SUPER_ADMIN_R2) return json({error:"R2 storage is not configured."},503);
    const record=await env.SUPER_ADMIN_DB.prepare("SELECT m.object_key,m.file_name,m.mime_type,m.website_id,w.client_id FROM media m JOIN websites w ON w.id=m.website_id WHERE m.id=?").bind(mediaId).first();
    if(!record) return json({error:"Media not found."},404);
    const object=await env.SUPER_ADMIN_R2.get(record.object_key);
    if(!object) return json({error:"Stored file not found."},404);
    const disposition=record.mime_type==="application/pdf"?"attachment":"inline";
    await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,record.website_id,record.client_id,"media.opened","media",mediaId,JSON.stringify({file_name:record.file_name})).run();
    const headers=new Headers({"Content-Type":record.mime_type,"Content-Disposition":disposition+'; filename="'+safeName(record.file_name)+'"',"X-Content-Type-Options":"nosniff","Cache-Control":"private, no-store","Content-Security-Policy":"default-src 'none'; sandbox"});
    object.writeHttpMetadata(headers);
    return new Response(object.body,{headers});
  }
  const websiteId=url.searchParams.get("website_id");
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
  if(request.headers.get("Content-Type")?.includes("multipart/form-data")){
    if(!env.SUPER_ADMIN_R2) return json({error:"Configure the SUPER_ADMIN_R2 R2 binding first."},503);
    let form; try{form=await request.formData()}catch{return json({error:"Invalid upload form."},400);}
    const websiteId=String(form.get("website_id")||""), file=form.get("file");
    if(!(file instanceof File)||!file.size||file.size>25*1024*1024) return json({error:"Choose a file up to 25 MB."},400);
    const website=await env.SUPER_ADMIN_DB.prepare("SELECT id,client_id FROM websites WHERE id=?").bind(websiteId).first();
    if(!website) return json({error:"Website not found."},404);
    const mime=String(file.type||"").toLowerCase(), bytes=new Uint8Array(await file.arrayBuffer());
    const text=(start,end)=>String.fromCharCode(...bytes.slice(start,end));
    const signature =
      (mime==="image/jpeg"&&bytes[0]===255&&bytes[1]===216&&bytes[2]===255)||
      (mime==="image/png"&&bytes.slice(0,8).join(",")==="137,80,78,71,13,10,26,10")||
      (mime==="image/gif"&&/^GIF8[79]a$/.test(text(0,6)))||
      (mime==="image/webp"&&text(0,4)==="RIFF"&&text(8,12)==="WEBP")||
      (mime==="application/pdf"&&text(0,5)==="%PDF-")||
      (mime==="video/mp4"&&text(4,8)==="ftyp")||
      (mime==="video/webm"&&bytes.slice(0,4).join(",")==="26,69,223,163");
    if(!ALLOWED_MIME.has(mime)||!signature) return json({error:"File type is not allowed or its content signature does not match."},415);
    const ext={"image/jpeg":"jpg","image/png":"png","image/gif":"gif","image/webp":"webp","application/pdf":"pdf","video/mp4":"mp4","video/webm":"webm"}[mime];
    const id=crypto.randomUUID(), objectKey="super-admin/"+website.id+"/"+id+"."+ext, fileName=safeName(file.name);
    try{
      await env.SUPER_ADMIN_R2.put(objectKey,bytes,{httpMetadata:{contentType:mime,cacheControl:"private, no-store"},customMetadata:{websiteId:website.id,mediaId:id,uploadedBy:auth.session.admin_id}});
      const alt=String(form.get("alt_text")||"").trim().slice(0,MAX_ALT);
      await env.SUPER_ADMIN_DB.prepare("INSERT INTO media (id,website_id,uploaded_by,file_name,object_key,public_url,mime_type,size_bytes,alt_text) VALUES (?,?,?,?,?,NULL,?,?,?)").bind(id,website.id,auth.session.admin_id,fileName,objectKey,mime,file.size,alt).run();
      await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,website.id,website.client_id,"media.uploaded","media",id,JSON.stringify({file_name:fileName,mime_type:mime,size_bytes:file.size})).run();
      return json({ok:true,id,file_name:fileName,mime_type:mime,size_bytes:file.size},201);
    }catch(error){await env.SUPER_ADMIN_R2.delete(objectKey).catch(()=>{});return json({error:"Upload could not be saved. Check R2 and database configuration."},500);}
  }
  let body; try{body=await request.json()}catch{return json({error:"Invalid request."},400);}
  const websiteId=typeof body.website_id==="string"?body.website_id:"";
  const fileName=typeof body.file_name==="string"?body.file_name.trim():"";
  const objectKey=typeof body.object_key==="string"?body.object_key.trim():"";
  let publicUrl=null; try{const u=new URL(body.public_url);if(u.protocol==="https:"&&!u.username&&!u.password)publicUrl=u.toString()}catch{}
  const mime=typeof body.mime_type==="string"&&ALLOWED_MIME.has(body.mime_type.toLowerCase())?body.mime_type.toLowerCase():"";
  const size=Number(body.size_bytes),alt=typeof body.alt_text==="string"?body.alt_text.trim():"";
  if(!websiteId||!fileName||fileName.length>MAX_NAME||!objectKey||objectKey.length>512||!publicUrl||!mime||!Number.isSafeInteger(size)||size<0||size>50*1024*1024||alt.length>MAX_ALT) return json({error:"Enter valid media metadata. Use HTTPS URLs and approved file types."},400);
  const website=await env.SUPER_ADMIN_DB.prepare("SELECT id,client_id FROM websites WHERE id=?").bind(websiteId).first();
  if(!website) return json({error:"Website not found."},404);
  const id=crypto.randomUUID();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO media (id,website_id,uploaded_by,file_name,object_key,public_url,mime_type,size_bytes,alt_text) VALUES (?,?,?,?,?,?,?,?,?)").bind(id,websiteId,auth.session.admin_id,fileName,objectKey,publicUrl,mime,size,alt).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,websiteId,website.client_id,"media.registered","media",id,JSON.stringify({file_name:fileName,mime_type:mime,size_bytes:size})).run();
  return json({ok:true,id},201);
}

export async function onRequestDelete({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  if(!sameOrigin(request)) return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env); if(auth.response) return auth.response;
  let body; try{body=await request.json()}catch{return json({error:"Invalid request."},400);}
  const id=typeof body.id==="string"?body.id:"";
  const item=await env.SUPER_ADMIN_DB.prepare("SELECT m.id,m.website_id,m.file_name,m.object_key,w.client_id FROM media m JOIN websites w ON w.id=m.website_id WHERE m.id=?").bind(id).first();
  if(!item) return json({error:"Media item not found."},404);
  const isPrivateR2Object=typeof item.object_key==="string"&&item.object_key.startsWith("super-admin/"+item.website_id+"/");
  if(isPrivateR2Object&&!env.SUPER_ADMIN_R2)return json({error:"R2 storage is not configured; media record was kept."},503);
  if(isPrivateR2Object){try{await env.SUPER_ADMIN_R2.delete(item.object_key)}catch{return json({error:"Stored file could not be deleted; media record was kept."},503);}}
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM media WHERE id=?").bind(id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,item.website_id,item.client_id,"media.deleted","media",id,JSON.stringify({file_name:item.file_name})).run();
  return json({ok:true});
}
