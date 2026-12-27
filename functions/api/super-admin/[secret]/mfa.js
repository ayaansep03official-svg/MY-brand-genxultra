import { validPathSecret, json, sameOrigin, requireAdmin, generateTotpSecret, encryptTotpSecret, decryptTotpSecret, verifyTotpStep, consumeTotpStep, verifyPassword, hashSessionToken } from "../../../_super-admin-auth.js";

function makeRecoveryCodes() {
  return Array.from({length:10}, () => {
    const bytes=crypto.getRandomValues(new Uint8Array(16));
    const hex=Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("").toUpperCase();
    return hex.match(/.{1,8}/g).join("-");
  });
}
async function saveRecoveryCodes(env, adminId, codes) {
  const statements=[env.SUPER_ADMIN_DB.prepare("DELETE FROM mfa_recovery_codes WHERE admin_id=?").bind(adminId)];
  for(const code of codes) statements.push(env.SUPER_ADMIN_DB.prepare("INSERT INTO mfa_recovery_codes (id,admin_id,code_hash) VALUES (?,?,?)").bind(crypto.randomUUID(),adminId,await hashSessionToken(code.replaceAll("-",""))));
  await env.SUPER_ADMIN_DB.batch(statements);
}
async function logSecurityEvent(env, adminId, action) {
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)")
    .bind(crypto.randomUUID(),adminId,action,"super_admin",adminId,"{}").run();
}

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
    const matchedStep=await verifyTotpStep(secret,body.code);
    if(matchedStep===null || !await consumeTotpStep(env.SUPER_ADMIN_DB,auth.session.admin_id,matchedStep)) return json({error:"Invalid or already-used authenticator code. Wait for a new code and try again."},400);
    const codes=makeRecoveryCodes();
    const statements=[
      env.SUPER_ADMIN_DB.prepare("UPDATE super_admins SET totp_enabled=1 WHERE id=?").bind(auth.session.admin_id),
      env.SUPER_ADMIN_DB.prepare("DELETE FROM mfa_recovery_codes WHERE admin_id=?").bind(auth.session.admin_id)
    ];
    for(const code of codes) statements.push(env.SUPER_ADMIN_DB.prepare("INSERT INTO mfa_recovery_codes (id,admin_id,code_hash) VALUES (?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,await hashSessionToken(code.replaceAll("-",""))));
    statements.push(env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),auth.session.admin_id,"security.mfa_enabled","super_admin",auth.session.admin_id,"{}"));
    await env.SUPER_ADMIN_DB.batch(statements);
    return json({ok:true,enabled:true,recovery_codes:codes});
  }
  if(body.action==="regenerate_recovery_codes"){
    const admin=await env.SUPER_ADMIN_DB.prepare("SELECT password_hash,password_salt,totp_enabled,totp_secret_ciphertext FROM super_admins WHERE id=?").bind(auth.session.admin_id).first();
    if(!admin?.totp_enabled) return json({error:"Enable two-factor authentication first."},409);
    if(typeof body.password!=="string" || body.password.length>1024 || !await verifyPassword(body.password,admin.password_salt,admin.password_hash)) return json({error:"Current password is incorrect."},401);
    let secret; try{secret=await decryptTotpSecret(admin.totp_secret_ciphertext,env)}catch{return json({error:"MFA verification is unavailable. Check the encryption configuration."},503);}
    const matchedStep=await verifyTotpStep(secret,body.code);
    if(matchedStep===null || !await consumeTotpStep(env.SUPER_ADMIN_DB,auth.session.admin_id,matchedStep)) return json({error:"Enter a new, unused authenticator code."},401);
    const codes=makeRecoveryCodes();
    await saveRecoveryCodes(env,auth.session.admin_id,codes);
    await logSecurityEvent(env,auth.session.admin_id,"security.mfa_recovery_codes_regenerated");
    return json({ok:true,recovery_codes:codes});
  }
  return json({error:"Unknown MFA action."},400);
}
