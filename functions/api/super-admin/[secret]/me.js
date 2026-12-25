import { validPathSecret, json, getAdminSession } from "../../../_super-admin-auth.js";
export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const admin = await getAdminSession(request, env);
  return admin ? json({ admin: { email: admin.email, display_name: admin.display_name, role: admin.role } }) : json({ error: "Authentication required." }, 401);
}
