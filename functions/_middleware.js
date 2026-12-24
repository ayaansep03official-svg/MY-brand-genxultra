import { hasValidSession } from "./_auth.js";

export async function onRequest(context) {
  const url = new URL(context.request.url);

  if (url.pathname === "/admin-dashboard.html") {
    if (!(await hasValidSession(context.request, context.env))) {
      return new Response(null, { status: 302, headers: { "Location": new URL("/admin-login.html", url.origin).toString(), "Cache-Control": "no-store, private", "Pragma": "no-cache" } });
    }

    const response = await context.next();
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "no-store, private");
    headers.set("Pragma", "no-cache");
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }

  return context.next();
}
