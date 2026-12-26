import * as login from "./[secret]/login.js";
import * as logout from "./[secret]/logout.js";
import * as me from "./[secret]/me.js";
import * as mfa from "./[secret]/mfa.js";
import * as clients from "./[secret]/clients.js";
import * as websites from "./[secret]/websites.js";
import * as pages from "./[secret]/pages.js";
import * as sections from "./[secret]/sections.js";
import * as media from "./[secret]/media.js";
import * as domainPrices from "./[secret]/domain-prices.js";
import * as requests from "./[secret]/requests.js";
import * as activityLogs from "./[secret]/activity-logs.js";

const routes = {
  login,
  logout,
  me,
  mfa,
  clients,
  websites,
  pages,
  sections,
  media,
  "domain-prices": domainPrices,
  requests,
  "activity-logs": activityLogs,
};

export async function onRequest(context) {
  const secret = context.env.SUPER_ADMIN_PATH_SECRET || "";
  if (secret.length < 20) {
    return Response.json({ error: "Not found." }, { status: 404 });
  }

  const endpoint = context.params?.endpoint;
  const route = routes[endpoint];
  const method = context.request.method.toUpperCase();
  const handler = route?.["onRequest" + method.charAt(0) + method.slice(1).toLowerCase()];

  if (!handler) {
    return Response.json({ error: "Not found." }, { status: 404 });
  }

  return handler({
    ...context,
    params: { ...context.params, secret },
  });
}
