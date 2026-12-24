import { hasValidSession } from "./_auth.js";

export async function onRequest(context) {
  const url = new URL(context.request.url);

  // Never send the protected dashboard HTML to an unauthenticated visitor.
  if (url.pathname === "/admin-dashboard.html") {
    if (!await hasValidSession(context.request, context.env)) {
      return Response.redirect(new URL("/admin-login.html?next=/admin-dashboard.html", url), 302);
    }

    const response = await context.next();
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "no-store, private");
    headers.set("Pragma", "no-cache");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("X-Frame-Options", "DENY");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }

  return context.next();
}
