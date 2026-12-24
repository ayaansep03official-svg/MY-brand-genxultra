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
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}

export async function onRequest({ request, env }) {
  if (request.method !== "GET") return json({ error: "Method not allowed." }, 405);
  if (!env.WEBSTUDIO_DB) return json({ error: "Domain prices are temporarily unavailable. Check the WEBSTUDIO_DB binding." }, 503);

  try {
    await ensureDomainPricesTable(env.WEBSTUDIO_DB);
    const { results } = await env.WEBSTUDIO_DB
      .prepare("SELECT extension, price, description, is_active FROM domain_prices WHERE is_active = 1 ORDER BY extension")
      .all();
    return json({ prices: results || [] });
  } catch (error) {
    console.error("Public domain prices API error:", error);
    return json({ error: "Could not load domain prices. Check the WEBSTUDIO_DB binding and domain_prices table." }, 500);
  }
}
