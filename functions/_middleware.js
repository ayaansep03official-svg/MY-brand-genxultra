import { hasValidSession } from "./_auth.js";
import { onRequest as superAdminPage } from "./_super-admin-page.js";

function normalizedPath(pathname) {
  while (pathname.endsWith("/") && pathname.length > 1) pathname = pathname.slice(0, -1);
  return pathname;
}

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const pathname = normalizedPath(url.pathname);

  // The new Super Admin URL is intercepted here so the secret is checked
  // before any page content is returned. The old Admin Panel stays separate.
  const superAdminPrefix = "/super-admin-panel-";
  if (pathname.startsWith(superAdminPrefix)) {
    let secret = "";
    try { secret = decodeURIComponent(pathname.slice(superAdminPrefix.length)); } catch { return new Response("Not Found", { status: 404 }); }
    if (!secret || secret.includes("/")) return new Response("Not Found", { status: 404 });
    return superAdminPage({ ...context, params: { secret } });
  }

  const isAdminDashboard = pathname === "/admin-dashboard" || pathname === "/admin-dashboard.html";
  if (!isAdminDashboard) return context.next();

  if (!await hasValidSession(context.request, context.env)) {
    const loginUrl = new URL("/admin-login.html", url);
    loginUrl.searchParams.set("next", "/admin-dashboard.html");
    return Response.redirect(loginUrl, 302);
  }

  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "no-store, private, max-age=0");
  headers.set("Pragma", "no-cache");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Content-Security-Policy", "frame-ancestors 'none'");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
