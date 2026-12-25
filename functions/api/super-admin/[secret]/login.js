import { validPathSecret, json, sameOrigin, hashPassword, verifyPassword, createAdminSession, checkLoginRateLimit, recordLoginFailure, clearLoginFailures, decryptTotpSecret, verifyTotp } from "../../../_super-admin-auth.js";

export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  if (!env.SUPER_ADMIN_DB || !env.SUPER_ADMIN_EMAIL || !env.SUPER_ADMIN_PASSWORD || !env.SUPER_ADMIN_TURNSTILE_SECRET || !env.SUPER_ADMIN_TURNSTILE_SITE_KEY) {
    return json({ error: "Super Admin is not configured. Set the required Cloudflare secrets and D1 binding." }, 503);
  }
  let body;\n  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }\n  const turnstileToken = typeof body.turnstile_token === "string" ? body.turnstile_token : "";\n  if (!turnstileToken || turnstileToken.length > 2048) return json({ error: "Complete the security check." }, 400);\n  const verifyForm = new FormData(); verifyForm.set("secret", env.SUPER_ADMIN_TURNSTILE_SECRET); verifyForm.set("response", turnstileToken); verifyForm.set("remoteip", request.headers.get("CF-Connecting-IP") || "");\n  let challenge; try { const check = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: verifyForm }); challenge = await check.json(); } catch { return json({ error: "Security verification is temporarily unavailable." }, 503); }\n  if (!challenge.success || (challenge.hostname && challenge.hostname !== new URL(request.url).hostname)) return json({ error: "Security verification failed. Please try again." }, 403);\n  const limit = await checkLoginRateLimit(request, env);
  if (limit.blocked) return json({ error: "Too many login attempts. Try again in 15 minutes." }, 429);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!email || !password || email.length > 254 || password.length > 1024) {
    await recordLoginFailure(env, limit);
    return json({ error: "Incorrect email or password." }, 401);
  }
  let admin = await env.SUPER_ADMIN_DB.prepare("SELECT id,email,password_hash,password_salt,display_name,role,is_active FROM super_admins WHERE email=? COLLATE NOCASE LIMIT 1").bind(email).first();
  if (!admin) {
    const configuredEmail = env.SUPER_ADMIN_EMAIL.trim().toLowerCase();
    const validBootstrap = email === configuredEmail && password === env.SUPER_ADMIN_PASSWORD;
    if (!validBootstrap) {
      await recordLoginFailure(env, limit);
      return json({ error: "Incorrect email or password." }, 401);
    }
    const credentials = await hashPassword(password);
    const id = crypto.randomUUID();
    await env.SUPER_ADMIN_DB.prepare("INSERT INTO super_admins (id,email,password_hash,password_salt,display_name,role,is_active,last_login_at) VALUES (?,?,?,?,?,'super_admin',1,CURRENT_TIMESTAMP)").bind(id,email,credentials.hash,credentials.salt,"Studio Owner").run();
    admin = { id,email,password_hash:credentials.hash,password_salt:credentials.salt,display_name:"Studio Owner",role:"super_admin",is_active:1 };
  }
  const valid = admin.is_active === 1 && await verifyPassword(password, admin.password_salt, admin.password_hash);
  if (!valid) {
    await recordLoginFailure(env, limit);
    return json({ error: "Incorrect email or password." }, 401);
  }
  if (admin.totp_enabled) {\n    let secret; try { secret = await decryptTotpSecret(admin.totp_secret_ciphertext, env); } catch { return json({ error: "MFA verification is unavailable. Check the encryption configuration." }, 503); }\n    if (!await verifyTotp(secret, body.totp_code)) { await recordLoginFailure(env, limit); return json({ error: "Incorrect email, password, or authenticator code." }, 401); }\n  }\n  await clearLoginFailures(env, limit.key);
  await env.SUPER_ADMIN_DB.prepare("UPDATE super_admins SET last_login_at=CURRENT_TIMESTAMP WHERE id=?").bind(admin.id).run();
  const cookie = await createAdminSession(env, admin.id);
  return json({ ok: true, admin: { email: admin.email, display_name: admin.display_name, role: admin.role } }, 200, { "Set-Cookie": cookie });
}
