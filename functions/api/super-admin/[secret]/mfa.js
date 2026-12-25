import { validPathSecret, json, sameOrigin, requireAdmin, generateTotpSecret, encryptTotpSecret, decryptTotpSecret, verifyTotp } from "../../../_super-admin-auth.js";

export async function onRequestPost({request,env,params}) {
  if(!validPathSecret(params,env)) return json({error:"Not found."},404);
  if(!sameOrigin(request)) return json({error:"Request not allowed."},403);
  const auth=await requireAdmin(request,env); if(auth.response) return auth.response;
  let body; try{body=await request.json()}catch{return json({error:"Invalid request."},400);}
  if(body.action==="start"){
    if(typeof env.SUPER_ADMIN_TOTP_ENCRYPTION_KEY!=="string" || env.SUPER_ADMIN_TOTP_ENCRYPTION_KEY.length<32) return json({error:"MFA encryption is not configured. Ask the site administrator to configure it."},503);
    const admin=await env.SUPER_ADMIN_DB.prepare("SELECT email,totp_enabled FROM super_admins WHERE id=?").bind(auth.session.admin_id).first();
    if(admin?.totp_enabled) return json({error:"Two-factor authentication is already enabled."},409);
    const secret=generateTotpSecret(), encrypted=await encryptTotpSecret(secret,env);
    await env.SUPER_ADMIN_DB.prepare("UPDATE super_admins SET totp_secret_ciphertext=? WHERE id=?").bind(encrypted,auth.session.admin_id).run();
    const issuer="GenXultra%20Super%20Admin";
    const label=encodeURIComponent(admin.email);
    const uri="otpauth://totp/"+issuer+":"+label+"?secret="+secret+"&issuer="+issuer+"&algorithm=SHA1&digits=6&period=30";
    return json({ok:true,secret,otpauth_uri:uri});
  }
  if(body.action==="verify"){
    const admin=await env.SUPER_ADMIN_DB.prepare("SELECT totp_secret_ciphertext,totp_enabled FROM super_admins WHERE id=?").bind(auth.session.admin_id).first();
    if(!admin?.totp_secret_ciphertext || admin.totp_enabled) return json({error:"Start MFA setup first."},409);
    let secret; try{secret=await decryptTotpSecret(admin.totp_secret_ciphertext,env)}catch{return json({error:"Unable to decrypt MFA setup. Check the configured encryption key."},503);}
    if(!await verifyTotp(secret,body.code)) return json({error:"Invalid authenticator code. Try the current 6-digit code."},400);
    await env.SUPER_ADMIN_DB.prepare("UPDATE super_admins SET totp_enabled=1 WHERE id=?").bind(auth.session.admin_id).run();
    await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,"security.mfa_enabled","super_admin",auth.session.admin_id,"{}").run();
    return json({ok:true,enabled:true});
  }
  return json({error:"Unknown MFA action."},400);
}
