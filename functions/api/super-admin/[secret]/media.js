import { validPathSecret, json, sameOrigin, requireAdmin } from "../../../_super-admin-auth.js";

const BUCKET = "genxultra-public-media";
const MAX_FILE_BYTES = 6 * 1024 * 1024;
const MAX_ALT = 500;
const TYPES = {
  "image/jpeg": { ext: "jpg", check: b => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  "image/png": { ext: "png", check: b => b.length >= 8 && [137,80,78,71,13,10,26,10].every((v,i) => b[i] === v) },
  "image/webp": { ext: "webp", check: b => b.length >= 12 && String.fromCharCode(...b.slice(0,4)) === "RIFF" && String.fromCharCode(...b.slice(8,12)) === "WEBP" },
  "image/gif": { ext: "gif", check: b => b.length >= 6 && ["GIF87a","GIF89a"].includes(String.fromCharCode(...b.slice(0,6))) }
};

function storageConfig(env) {
  const base = typeof env.SUPABASE_URL === "string" ? env.SUPABASE_URL.replace(/\/+$/, "") : "";
  const key = env.SUPABASE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY;
  let parsed;
  try { parsed = new URL(base); } catch { return null; }
  if (parsed.protocol !== "https:" || !parsed.hostname.endsWith(".supabase.co") || !key || typeof key !== "string") return null;
  return { base, key };
}
async function storageDelete(config, keys) {
  if (!keys.length) return true;
  const response = await fetch(config.base + "/storage/v1/object/" + BUCKET, {
    method: "DELETE",
    headers: { apikey: config.key, Authorization: "Bearer " + config.key, "Content-Type": "application/json" },
    body: JSON.stringify({ prefixes: keys })
  });
  return response.ok;
}

export async function onRequestGet({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  const auth = await requireAdmin(request, env); if (auth.response) return auth.response;
  const url = new URL(request.url), websiteId = url.searchParams.get("website_id");
  if (websiteId && !await env.SUPER_ADMIN_DB.prepare("SELECT id FROM websites WHERE id=?").bind(websiteId).first()) return json({ error: "Website not found." }, 404);
  const limit = Math.min(100, Math.max(1, Number.parseInt(url.searchParams.get("limit") || "50", 10) || 50));
  const rows = websiteId
    ? await env.SUPER_ADMIN_DB.prepare("SELECT id,website_id,file_name,public_url,mime_type,size_bytes,alt_text,created_at FROM media WHERE website_id=? ORDER BY created_at DESC LIMIT ?").bind(websiteId, limit).all()
    : await env.SUPER_ADMIN_DB.prepare("SELECT id,website_id,file_name,public_url,mime_type,size_bytes,alt_text,created_at FROM media ORDER BY created_at DESC LIMIT ?").bind(limit).all();
  return json({ media: rows.results || [] });
}

export async function onRequestPost({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env); if (auth.response) return auth.response;
  const config = storageConfig(env);
  if (!config) return json({ error: "Supabase Storage is not configured. Ask the administrator to complete the server-side setup." }, 503);
  let form;
  try { form = await request.formData(); } catch { return json({ error: "Invalid upload form." }, 400); }
  const websiteId = typeof form.get("website_id") === "string" ? form.get("website_id") : "";
  const file = form.get("file");
  const alt = typeof form.get("alt_text") === "string" ? form.get("alt_text").trim() : "";
  if (!websiteId || !file || typeof file.arrayBuffer !== "function" || !file.size || file.size > MAX_FILE_BYTES || alt.length > MAX_ALT)
    return json({ error: "Choose an image up to 6 MB and a valid website." }, 400);
  const website = await env.SUPER_ADMIN_DB.prepare("SELECT id,client_id FROM websites WHERE id=?").bind(websiteId).first();
  if (!website) return json({ error: "Website not found." }, 404);
  const mime = String(file.type || "").toLowerCase(), type = TYPES[mime];
  if (!type) return json({ error: "Only JPEG, PNG, WebP and GIF images are allowed. SVG and other file types are blocked." }, 415);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!type.check(bytes)) return json({ error: "The file content does not match its declared image type." }, 415);
  const cleanName = String(file.name || "image").replace(/[\\/\\\\\u0000-\u001f\u007f]/g, "_").trim().slice(0, 140) || "image";
  const objectPath = "websites/" + websiteId + "/" + crypto.randomUUID() + "." + type.ext;
  const upload = await fetch(config.base + "/storage/v1/object/" + BUCKET + "/" + objectPath.split("/").map(encodeURIComponent).join("/"), {
    method: "POST",
    headers: { apikey: config.key, Authorization: "Bearer " + config.key, "Content-Type": mime, "Cache-Control": "public, max-age=31536000, immutable", "x-upsert": "false" },
    body: bytes
  });
  if (!upload.ok) return json({ error: "Supabase could not store the image. Check the bucket and server configuration." }, 502);
  const publicUrl = config.base + "/storage/v1/object/public/" + BUCKET + "/" + objectPath.split("/").map(encodeURIComponent).join("/");
  const id = crypto.randomUUID();
  try {
    await env.SUPER_ADMIN_DB.prepare("INSERT INTO media (id,website_id,uploaded_by,file_name,object_key,public_url,mime_type,size_bytes,alt_text) VALUES (?,?,?,?,?,?,?,?,?)")
      .bind(id, websiteId, auth.session.admin_id, cleanName, "supabase:" + objectPath, publicUrl, mime, file.size, alt).run();
    await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)")
      .bind(crypto.randomUUID(), auth.session.admin_id, websiteId, website.client_id, "media.uploaded", "media", id, JSON.stringify({ file_name: cleanName, mime_type: mime, size_bytes: file.size, provider: "supabase" })).run();
  } catch {
    await storageDelete(config, [objectPath]).catch(() => false);
    return json({ error: "Image upload completed but the media record could not be saved. Please retry after checking the library." }, 500);
  }
  return json({ ok: true, id, public_url: publicUrl }, 201);
}

export async function onRequestDelete({ request, env, params }) {
  if (!validPathSecret(params, env)) return json({ error: "Not found." }, 404);
  if (!sameOrigin(request)) return json({ error: "Request not allowed." }, 403);
  const auth = await requireAdmin(request, env); if (auth.response) return auth.response;
  let body; try { body = await request.json(); } catch { return json({ error: "Invalid request." }, 400); }
  const id = typeof body.id === "string" ? body.id : "";
  const item = await env.SUPER_ADMIN_DB.prepare("SELECT m.id,m.website_id,m.file_name,m.object_key,w.client_id FROM media m JOIN websites w ON w.id=m.website_id WHERE m.id=?").bind(id).first();
  if (!item) return json({ error: "Media item not found." }, 404);
  if (typeof item.object_key === "string" && item.object_key.startsWith("supabase:")) {
    const config = storageConfig(env);
    if (!config) return json({ error: "Supabase Storage is not configured; the record was kept." }, 503);
    const removed = await storageDelete(config, [item.object_key.slice("supabase:".length)]).catch(() => false);
    if (!removed) return json({ error: "Supabase could not delete the image; the media record was kept." }, 502);
  }
  await env.SUPER_ADMIN_DB.prepare("DELETE FROM media WHERE id=?").bind(id).run();
  await env.SUPER_ADMIN_DB.prepare("INSERT INTO activity_logs (id,admin_id,website_id,client_id,action,entity_type,entity_id,details_json) VALUES (?,?,?,?,?,?,?,?)")
    .bind(crypto.randomUUID(), auth.session.admin_id, item.website_id, item.client_id, "media.deleted", "media", id, JSON.stringify({ file_name: item.file_name, provider: "supabase" })).run();
  return json({ ok: true });
}
