import { hasValidSession } from "../_auth.js";
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });
async function ensureTable(db) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS website_builder_projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE, data_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
}
function text(value, max, fallback = "") { return typeof value === "string" ? value.trim().slice(0, max) : fallback; }
function normalize(body) {
  const d = body && body.data && typeof body.data === "object" ? body.data : {};
  const sections = Array.isArray(d.sections) ? d.sections.slice(0, 20).map((s, i) => ({ id: text(s.id, 64, "section-" + (i + 1)), title: text(s.title, 100, "Section"), body: text(s.body, 1200), visible: s.visible !== false })) : [];
  const sourceHtml = text(d.sourceHtml, 500000);
  const sourceUrl = text(d.sourceUrl, 2048);
  const textEdits = Array.isArray(d.textEdits) ? d.textEdits.slice(0, 300).map(x => ({ index: Math.max(0, Math.min(20000, Number(x.index) || 0)), value: text(x.value, 500) })) : [];
  const visualStyles = d.visualStyles && typeof d.visualStyles === "object" ? Object.fromEntries(Object.entries(d.visualStyles).slice(0, 500).map(([key, value]) => { const v = value && typeof value === "object" ? value : {}; const clean = {}; for (const prop of ["color","backgroundColor"]) if (/^#[0-9a-fA-F]{6}$/.test(v[prop] || "")) clean[prop] = v[prop]; for (const prop of ["fontSize","padding","width","height"]) if (typeof v[prop] === "string" && /^[0-9.]+(px|%)$/.test(v[prop])) clean[prop] = v[prop]; for (const prop of ["textAlign"]) if (["left","center","right","justify"].includes(v[prop])) clean[prop] = v[prop]; for (const prop of ["x","y","zIndex"]) if (Number.isFinite(Number(v[prop]))) clean[prop] = Math.max(prop === "zIndex" ? 0 : -1000, Math.min(prop === "zIndex" ? 99 : 1000, Number(v[prop]))); return [text(key, 120), clean]; }).filter(([key]) => key)) : {};
  const layerTree = Array.isArray(d.layerTree) ? d.layerTree.slice(0, 800).map(n => ({ id: text(n.id, 80), parentId: text(n.parentId, 80), order: Math.max(0, Math.min(2000, Number(n.order) || 0)), group: n.group === true, tag: text(n.tag, 20), label: text(n.label, 64) })).filter((n, i, a) => n.id && a.findIndex(x => x.id === n.id) === i) : [];
  const layerIds = new Set(layerTree.map(n => n.id));
  const layerMap = new Map(layerTree.map(n => [n.id, n]));
  layerTree.forEach(n => { if (!layerIds.has(n.parentId) || n.parentId === n.id) n.parentId = ""; const seen = new Set([n.id]); let parentId = n.parentId, depth = 0; while (parentId && layerMap.has(parentId) && depth++ < 40) { if (seen.has(parentId)) { n.parentId = ""; break; } seen.add(parentId); parentId = layerMap.get(parentId).parentId; } if (depth >= 40) n.parentId = ""; });
  return { name: text(body.name, 80, "Untitled website") || "Untitled website", data: { businessName: text(d.businessName, 80, "Your Business"), tagline: text(d.tagline, 100), headline: text(d.headline, 120), description: text(d.description, 500), buttonText: text(d.buttonText, 40, "Contact us"), buttonUrl: text(d.buttonUrl, 300, "#contact"), themeColor: /^#[0-9a-fA-F]{6}$/.test(d.themeColor) ? d.themeColor : "#d94b43", background: ["#ffffff","#f6f7f8","#fff8f1","#101820"].includes(d.background) ? d.background : "#ffffff", sections, sourceHtml, sourceUrl, textEdits, visualStyles, layerTree } };
}
export async function onRequest({ request, env }) {
  if (!["GET","POST","PUT","DELETE"].includes(request.method)) return json({error:"Method not allowed."},405);
  const origin = request.headers.get("Origin"); if (origin && origin !== new URL(request.url).origin) return json({error:"Request not allowed."},403);
  if (!await hasValidSession(request, env)) return json({error:"Your admin session has expired. Please log in again."},401);
  if (!env.WEBSTUDIO_DB) return json({error:"Database binding WEBSTUDIO_DB is missing."},503);
  try {
    const db = env.WEBSTUDIO_DB; await ensureTable(db);
    if (request.method === "GET") { const {results} = await db.prepare("SELECT id,name,slug,data_json,created_at,updated_at FROM website_builder_projects ORDER BY updated_at DESC").all(); return json({projects:(results||[]).map(r=>({id:r.id,name:r.name,slug:r.slug,data:JSON.parse(r.data_json),created_at:r.created_at,updated_at:r.updated_at}))}); }
    let body; try { body = await request.json(); } catch { return json({error:"Invalid JSON request."},400); }
    if (request.method === "POST") { const {results} = await db.prepare("SELECT COUNT(*) AS count FROM website_builder_projects").all(); if (Number(results?.[0]?.count||0)>=100) return json({error:"Workspace limit reached (100 websites)."},409); const p=normalize(body); const id=crypto.randomUUID(); const slug=(p.name.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"").slice(0,45)||"website")+"-"+id.slice(0,8); await db.prepare("INSERT INTO website_builder_projects (id,name,slug,data_json) VALUES (?,?,?,?)").bind(id,p.name,slug,JSON.stringify(p.data)).run(); return json({ok:true,project:{id,...p,slug}},201); }
    const id = text(body.id,64); if (!id) return json({error:"Project ID is required."},400);
    if (request.method === "DELETE") { const result=await db.prepare("DELETE FROM website_builder_projects WHERE id=?").bind(id).run(); return result.meta?.changes ? json({ok:true}) : json({error:"Project not found."},404); }
    const p=normalize(body); const result=await db.prepare("UPDATE website_builder_projects SET name=?,data_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(p.name,JSON.stringify(p.data),id).run(); if (!result.meta?.changes) return json({error:"Project not found."},404); const saved=await db.prepare("SELECT slug,created_at,updated_at FROM website_builder_projects WHERE id=?").bind(id).first(); return json({ok:true,project:{id,...p,...saved}});
  } catch(error) { console.error("Website projects API error:",error); return json({error:"Could not access website projects. Check the WEBSTUDIO_DB binding."},500); }
}