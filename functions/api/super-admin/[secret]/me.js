import { validPathSecret, json, getAdminSession } from "../../../_super-admin-auth.js";
export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const admin = await getAdminSession(request, env);
  if (!admin) return json({ error: "Authentication required." }, 401);
  const security = await env.SUPER_ADMIN_DB.prepare("SELECT totp_enabled FROM super_admins WHERE id=?").bind(admin.admin_id).first();
  return json({ admin: { email: admin.email, display_name: admin.display_name, role: admin.role, mfa_enabled: Boolean(security?.totp_enabled) } });
}
