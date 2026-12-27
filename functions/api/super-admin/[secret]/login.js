import { validPathSecret, json, sameOrigin, hashPassword, verifyPassword, createAdminSession, checkLoginRateLimit, recordLoginFailure, clearLoginFailures, decryptTotpSecret, verifyTotpStep, consumeTotpStep, hashSessionToken } from "../../../_super-admin-auth.js";

export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  if (!env.SUPER_ADMIN_DB || !env.SUPER_ADMIN_EMAIL || !env.SUPER_ADMIN_PASSWORD || !env.SUPER_ADMIN_TURNSTILE_SECRET || !env.SUPER_ADMIN_TURNSTILE_SITE_KEY) return json({ error: "Super Admin is not configured. Check D1 and required Cloudflare secrets." }, 503);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const turnstileToken = typeof body.turnstile_token === "string" ? body.turnstile_token : "";
  if (!turnstileToken || turnstileToken.length > 2048) return json({ error: "Complete the security check." }, 400);
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body.password === "string" ? body.password : "";
  const limit = await checkLoginRateLimit(request, env, email);
  if (limit.blocked) return json({ error: `Please wait ${limit.retryAfter} seconds before trying again.` }, 429, { "Retry-After": String(limit.retryAfter) });
  const verifyForm = new FormData();
  verifyForm.set("secret", env.SUPER_ADMIN_TURNSTILE_SECRET);
  verifyForm.set("response", turnstileToken);
  verifyForm.set("remoteip", request.headers.get("CF-Connecting-IP") || "");
  let challenge;
  try {
    const check = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: verifyForm });
    challenge = await check.json();
  } catch { return json({ error: "Security verification is temporarily unavailable." }, 503); }
  const expectedHostname = new URL(request.url).hostname.toLowerCase();
  if (!challenge.success || typeof challenge.hostname !== "string" || challenge.hostname.toLowerCase() !== expectedHostname) return json({ error: "Security verification failed. Please try again." }, 403);
  if (!email || !password || email.length > 254 || password.length > 1024) {
    await recordLoginFailure(env, limit);
    return json({ error: "Incorrect email or password." }, 401);
  }
  let admin = await env.SUPER_ADMIN_DB.prepare("SELECT id,email,password_hash,password_salt,display_name,role,is_active,totp_enabled,totp_secret_ciphertext FROM super_admins WHERE email=? COLLATE NOCASE LIMIT 1").bind(email).first();
  if (!admin) {
    const validBootstrap = email === env.SUPER_ADMIN_EMAIL.trim().toLowerCase() && password === env.SUPER_ADMIN_PASSWORD;
    if (!validBootstrap) {
      await recordLoginFailure(env, limit);
      return json({ error: "Incorrect email or password." }, 401);
    }
    const credentials = await hashPassword(password);
    const id = crypto.randomUUID();
    await env.SUPER_ADMIN_DB.prepare("INSERT INTO super_admins (id,email,password_hash,password_salt,display_name,role,is_active,last_login_at) VALUES (?,?,?,?,?,'super_admin',1,CURRENT_TIMESTAMP)").bind(id,email,credentials.hash,credentials.salt,"Studio Owner").run();
    admin = { id,email,password_hash:credentials.hash,password_salt:credentials.salt,display_name:"Studio Owner",role:"super_admin",is_active:1,totp_enabled:0 };
  }
  const valid = admin.is_active === 1 && await verifyPassword(password, admin.password_salt, admin.password_hash);
  if (!valid) {
    await recordLoginFailure(env, limit);
    return json({ error: "Incorrect email or password." }, 401);
  }
  if (admin.totp_enabled) {
    let secret;
    try { secret = await decryptTotpSecret(admin.totp_secret_ciphertext, env); }
    catch { return json({ error: "MFA verification is unavailable. Check the encryption configuration." }, 503); }
    const submittedCode=typeof body.totp_code==="string"?body.totp_code.trim():"";
    const matchedTotpStep=await verifyTotpStep(secret,submittedCode);
    let secondFactorValid=false;
    if(matchedTotpStep!==null) {
      secondFactorValid=await consumeTotpStep(env.SUPER_ADMIN_DB,admin.id,matchedTotpStep);
    }
    let usedRecoveryCode=false;
    if(!secondFactorValid && /^[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{8}){3}$/.test(submittedCode)){
      const normalized=submittedCode.replaceAll("-","").toUpperCase();
      const codeHash=await hashSessionToken(normalized);
      const recovery=await env.SUPER_ADMIN_DB.prepare("SELECT id FROM mfa_recovery_codes WHERE admin_id=? AND code_hash=? AND used_at IS NULL LIMIT 1").bind(admin.id,codeHash).first();
      if(recovery){
        const consumed=await env.SUPER_ADMIN_DB.prepare("UPDATE mfa_recovery_codes SET used_at=CURRENT_TIMESTAMP WHERE id=? AND used_at IS NULL").bind(recovery.id).run();
        usedRecoveryCode=Number(consumed.meta?.changes||0)===1;
      }
    }
    if(!secondFactorValid && !usedRecoveryCode){
      await recordLoginFailure(env, limit);
      return json({ error: "Incorrect email, password, or authenticator/recovery code." }, 401);
    }
    if(usedRecoveryCode){
      await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?)").bind(crypto.randomUUID(),admin.id,"security.mfa_recovery_code_used","super_admin",admin.id,"{}").run();
    }
  }
  await clearLoginFailures(env, limit);
  await env.SUPER_ADMIN_DB.prepare("UPDATE super_admins SET last_login_at=CURRENT_TIMESTAMP WHERE id=?").bind(admin.id).run();
  const cookie = await createAdminSession(env, admin.id);
  return json({ ok: true, admin: { email: admin.email, display_name: admin.display_name, role: admin.role } }, 200, { "Set-Cookie": cookie });
}
