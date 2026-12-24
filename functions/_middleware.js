import { hasValidSession } from "./_auth.js";

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const pathname = url.pathname.replace(/\\/+$/, "") || "/";

  // Cloudflare Pages clean URLs can serve admin-dashboard.html at
  // /admin-dashboard too. Protect every supported URL form.
  const isDashboard =
    pathname === "/admin-dashboard" ||
    pathname === "/admin-dashboard.html";

  if (isDashboard) {
    if (!await hasValidSession(context.request, context.env)) {
      const loginUrl = new URL("/admin-login.html", url);
      loginUrl.searchParams.set("next", "/admin-dashboard.html");
      return Response.redirect(loginUrl, 302);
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
