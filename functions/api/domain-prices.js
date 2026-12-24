import { hasValidSession } from "../_auth.js";

async function ensureDomainPricesTable(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS domain_prices (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      extension TEXT NOT NULL UNIQUE,
      price REAL NOT NULL DEFAULT 0,
      description TEXT NOT NULL DEFAULT '',
      is_active INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  const columns = await db.prepare("PRAGMA table_info(domain_prices)").all();
  const names = (columns.results || []).map(column => column.name);
  if (!names.includes("description")) {
    await db.prepare("ALTER TABLE domain_prices ADD COLUMN description TEXT NOT NULL DEFAULT ''").run();
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequest({ request, env }) {
  if (!["GET", "POST", "DELETE"].includes(request.method)) {
    return json({ error: "Method not allowed." }, 405);
  }

  const origin = request.headers.get("Origin");
  const url = new URL(request.url);
  if (origin && origin !== url.origin) {
    return json({ error: "Request not allowed." }, 403);
  }

  if (!await hasValidSession(request, env)) {
    return json({ error: "Your admin session has expired. Please log in again." }, 401);
  }

  if (!env.WEBSTUDIO_DB) {
    return json({ error: "Database binding WEBSTUDIO_DB is missing. Check the Pages D1 binding." }, 503);
  }

  try {
    await ensureDomainPricesTable(env.WEBSTUDIO_DB);

    if (request.method === "GET") {
      const { results } = await env.WEBSTUDIO_DB
        .prepare("SELECT id, extension, price, description, is_active, updated_at FROM domain_prices ORDER BY extension")
        .all();
      return json({ prices: results || [] });
    }

    if (request.method === "DELETE") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "Invalid JSON request." }, 400); }
      const extension = typeof body?.extension === "string" ? body.extension.trim().toLowerCase() : "";
      if (!/^\\.[a-z0-9-]{2,15}$/.test(extension)) return json({ error: "Enter a valid domain extension." }, 400);
      const result = await env.WEBSTUDIO_DB.prepare("DELETE FROM domain_prices WHERE extension = ?").bind(extension).run();
      if (!result.meta?.changes) return json({ error: "Domain extension not found." }, 404);
      return json({ ok: true, deleted: extension });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid JSON request." }, 400);
    }

    const extension = typeof body?.extension === "string" ? body.extension.trim().toLowerCase() : "";
    const price = Number(body?.price);
    const description = typeof body?.description === "string" ? body.description.trim().slice(0, 240) : "";

    if (!/^\\.[a-z0-9-]{2,15}$/.test(extension)) {
      return json({ error: "Enter a valid domain extension, for example .com." }, 400);
    }
    if (!Number.isFinite(price) || price < 0 || price > 100000000) {
      return json({ error: "Enter a valid price between 0 and 100,000,000." }, 400);
    }

    const isActive = body?.is_active === false || body?.is_active === 0 ? 0 : 1;

    await env.WEBSTUDIO_DB.prepare(
      "INSERT INTO domain_prices (extension, price, description, is_active, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(extension) DO UPDATE SET price = excluded.price, description = excluded.description, is_active = excluded.is_active, updated_at = CURRENT_TIMESTAMP"
    ).bind(extension, price, description, isActive).run();

    const saved = await env.WEBSTUDIO_DB.prepare(
      "SELECT id, extension, price, description, is_active, updated_at FROM domain_prices WHERE extension = ?"
    ).bind(extension).first();

    return json({ ok: true, price: saved });
  } catch (error) {
    console.error("Domain prices API error:", error);
    return json({ error: "Could not access domain prices. Check the WEBSTUDIO_DB binding and domain_prices table." }, 500);
  }
}
