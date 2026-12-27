import { hasValidSession } from "../_auth.js";

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
});

function isPublicHostname(hostname) {
  const host = hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
      host === "metadata.google.internal" || host.endsWith(".internal")) return false;
  // This importer accepts DNS hostnames only, not IP literals or unusual numeric forms.
  if (host.includes(":") || /^[0-9.]+$/.test(host)) return false;
  return host.includes(".") && !host.startsWith(".") && !host.endsWith(".");
}

export async function onRequest({ request, env }) {
  if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return json({ error: "Request not allowed." }, 403);
  if (!await hasValidSession(request, env)) return json({ error: "Your admin session has expired. Please log in again." }, 401);

  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid JSON request." }, 400); }
  let url;
  try { url = new URL(body.url); } catch { return json({ error: "Enter a valid website address." }, 400); }

  if (url.protocol !== "https:" || url.username || url.password ||
      (url.port && url.port !== "443") || !isPublicHostname(url.hostname)) {
    return json({ error: "Only public HTTPS websites on the standard port can be imported." }, 400);
  }

  try {
    const response = await fetch(url.href, {
      redirect: "manual",
      headers: { "Accept": "text/html" },
      signal: AbortSignal.timeout(12000)
    });
    if (response.status >= 300 && response.status < 400) {
      return json({ error: "This website redirects. Enter its final HTTPS address and try again." }, 400);
    }
    if (!response.ok) return json({ error: "The website returned HTTP " + response.status + "." }, 502);
    if (!(response.headers.get("content-type") || "").toLowerCase().includes("text/html")) {
      return json({ error: "The address did not return an HTML webpage." }, 415);
    }
    const length = Number(response.headers.get("content-length") || 0);
    if (length > 500000) return json({ error: "The webpage is larger than the 500 KB import limit." }, 413);
    const html = await response.text();
    if (new TextEncoder().encode(html).length > 500000) {
      return json({ error: "The webpage is larger than the 500 KB import limit." }, 413);
    }
    const lowerHtml = html.toLowerCase();
    const titleStart = lowerHtml.indexOf("<title");
    const titleOpenEnd = titleStart >= 0 ? lowerHtml.indexOf(">", titleStart) : -1;
    const titleEnd = titleOpenEnd >= 0 ? lowerHtml.indexOf("</title>", titleOpenEnd) : -1;
    const title = titleEnd > titleOpenEnd
      ? html.slice(titleOpenEnd + 1, titleEnd).replace(/<[^>]*>/g, " ").split(/\\s+/).filter(Boolean).join(" ").slice(0, 80)
      : url.hostname;
    return json({ ok: true, url: url.href, html, title });
  } catch (error) {
    console.error("Website import failed:", error);
    return json({ error: "Could not fetch this website. It may block imports or take too long." }, 502);
  }
}
