import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { join } from "node:path";

const root = process.cwd();
const apiDir = join(root, "functions", "api", "super-admin", "[secret]");
const apiFiles = (await readdir(apiDir)).filter(name => name.endsWith(".js")).map(name => join(apiDir, name));
const moduleFiles = [
  join(root, "functions", "_super-admin-auth.js"),
  join(root, "functions", "_super-admin-page.js"),
  join(root, "functions", "_middleware.js"),
  ...apiFiles
];

for (const file of moduleFiles) {
  const source = await readFile(file, "utf8");
  execFileSync(process.execPath, ["--check", "--input-type=module"], { input: source, stdio: ["pipe", "pipe", "pipe"] });
}
console.log(`PASS: syntax checked ${moduleFiles.length} Super Admin modules.`);

const pagePath = join(root, "functions", "_super-admin-page.js");
const pageSource = (await readFile(pagePath, "utf8"))
  .replace(/^import .*;\\s*$/gm, "")
  .replace(/\\bexport\\s+(?=(async\\s+)?function\\b)/g, "");
const buildHandler = new Function(
  "validPathSecret",
  "getAdminSession",
  "secureHeaders",
  pageSource + "; return onRequest;"
);

const unauthorizedHandler = buildHandler(() => true, async () => null, headers => headers);
const unauthorizedResponse = await unauthorizedHandler({
  request: { url: "https://studio.example/super-admin-panel-test" },
  env: { SUPER_ADMIN_TURNSTILE_SITE_KEY: "test-site-key" },
  params: { secret: "test" }
});
const unauthorizedHtml = await unauthorizedResponse.text();
assert.match(unauthorizedHtml, /Super Admin/);
assert.doesNotMatch(unauthorizedHtml, /Client Management|id="clientForm"|id="websiteForm"/);

const authorizedHandler = buildHandler(
  () => true,
  async () => ({ display_name: "Test Admin", email: "admin@example.test" }),
  headers => headers
);
const authorizedResponse = await authorizedHandler({
  request: { url: "https://studio.example/super-admin-panel-test" },
  env: { SUPER_ADMIN_TURNSTILE_SITE_KEY: "test-site-key" },
  params: { secret: "test" }
});
const authorizedHtml = await authorizedResponse.text();
assert.match(authorizedHtml, /Client Management/);
assert.match(authorizedHtml, /Generate new recovery codes/);
const inlineScripts = [...authorizedHtml.matchAll(/<script>([\\s\\S]*?)<\\/script>/g)].map(match => match[1]);
assert.ok(inlineScripts.length > 0, "Expected an authenticated dashboard script.");
for (const script of inlineScripts) new Function(script);
console.log("PASS: unauthenticated response contains login only; authenticated dashboard scripts parse.");
