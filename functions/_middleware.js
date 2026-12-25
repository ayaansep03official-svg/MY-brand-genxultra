import { hasValidSession } from "./_auth.js";
import { onRequest as superAdminPage } from "./_super-admin-page.js";

function normalizedPath(pathname) {
  while (pathname.endsWith("/") && pathname.length > 1) pathname = pathname.slice(0, -1);
  return pathname;
}

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const pathname = normalizedPath(url.pathname);

  // Short, memorable entry point. The secret stays server-side and is still
  // validated by the Super Admin page handler; login, Turnstile and MFA remain required.
  if (pathname === "/gx-admin") {
    const secret = context.env.SUPER_ADMIN_PATH_SECRET || "";
    if (!secret) return new Response("Not Found", { status: 404 });
    return superAdminPage({ ...context, params: { secret } });
  }

  // Keep the path secret internal: rewrite the clean API URL to the existing
  // secret-validated route before Cloudflare resolves the API Function.
  const publicSuperAdminApi = "/api/super-admin";
  if (pathname === publicSuperAdminApi || pathname.startsWith(publicSuperAdminApi + "/")) {
    const secret = context.env.SUPER_ADMIN_PATH_SECRET || "";
    if (secret.length < 20) return new Response("Not Found", { status: 404 });
    const suffix = pathname.slice(publicSuperAdminApi.length);
    const rewritten = new URL(url);
    rewritten.pathname = publicSuperAdminApi + "/" + encodeURIComponent(secret) + suffix;
    return context.next({ request: new Request(rewritten.toString(), context.request) });
  }

  // Retired: the Super Admin is now entered only through /gx-admin.
  if (pathname.startsWith("/super-admin-panel-")) return new Response("Not Found", { status: 404 });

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
