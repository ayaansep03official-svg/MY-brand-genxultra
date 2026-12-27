import { hasValidSession } from "./_auth.js";

function normalizedPath(pathname) {
  // Cloudflare Pages serves .html files through clean URLs and accepts trailing slashes.
  return pathname.replace(/\/+$/, "") || "/";
}

export async function onRequest(context) {
  const url = new URL(context.request.url);
  const pathname = normalizedPath(url.pathname);
  const protectedPages = new Set(["/admin-dashboard", "/admin-dashboard.html", "/website-builder", "/website-builder.html"]);

  if (!protectedPages.has(pathname)) {
    return context.next();
  }

  // Fail closed: if the secret is missing, the session check returns false.
  if (!await hasValidSession(context.request, context.env)) {
    const loginUrl = new URL("/admin-login.html", url);
    loginUrl.searchParams.set("next", pathname.startsWith("/website-builder") ? "/website-builder.html" : "/admin-dashboard.html");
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

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
