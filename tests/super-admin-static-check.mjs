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
  join(root, "functions", "api", "public-domain-prices.js"),
  ...apiFiles
];

for (const file of moduleFiles) {
  const source = await readFile(file, "utf8");
  execFileSync(process.execPath, ["--check", "--input-type=module"], { input: source, stdio: ["pipe", "pipe", "pipe"] });
}
console.log("PASS: syntax checked " + moduleFiles.length + " Super Admin modules.");

const pagePath = join(root, "functions", "_super-admin-page.js");
const pageSource = (await readFile(pagePath, "utf8"))
  .replace(/^import .*;\s*$/gm, "")
  .replace(/\bexport\s+(?=(async\s+)?function\b)/g, "");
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
const inlineScripts = [...authorizedHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(match => match[1]);
assert.ok(inlineScripts.length > 0, "Expected an authenticated dashboard script.");
for (const script of inlineScripts) new Function(script);
console.log("PASS: unauthenticated response contains login only; authenticated dashboard scripts parse.");
const authSource = await readFile(join(root, "functions", "_super-admin-auth.js"), "utf8");
const auth = await import("data:text/javascript;base64," + Buffer.from(authSource).toString("base64"));
const pathSecret = "a".repeat(32);
assert.equal(auth.validPathSecret({ secret: pathSecret }, { SUPER_ADMIN_PATH_SECRET: pathSecret }), true);
assert.equal(auth.validPathSecret({ secret: "b".repeat(32) }, { SUPER_ADMIN_PATH_SECRET: pathSecret }), false);
assert.equal(auth.validPathSecret({ secret: "short" }, { SUPER_ADMIN_PATH_SECRET: "short" }), false);

const passwordRecord = await auth.hashPassword("Test-only-password-42!");
assert.equal(await auth.verifyPassword("Test-only-password-42!", passwordRecord.salt, passwordRecord.hash), true);
assert.equal(await auth.verifyPassword("wrong-password", passwordRecord.salt, passwordRecord.hash), false);
assert.ok(auth.sessionCookie("x".repeat(43)).includes("Path=/; HttpOnly; Secure; SameSite=Strict"));
assert.equal(auth.sameOrigin(new Request("https://studio.example/api", { method: "POST", headers: { Origin: "https://studio.example" } })), true);
assert.equal(auth.sameOrigin(new Request("https://studio.example/api", { method: "POST", headers: { Origin: "https://evil.example" } })), false);

function decodeBase32(value) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, buffer = 0;
  const output = [];
  for (const char of value) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      output.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}
async function currentTotp(secret) {
  const step = Math.floor(Date.now() / 30000);
  const key = await crypto.subtle.importKey("raw", decodeBase32(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const counter = new Uint8Array(8);
  let value = BigInt(step);
  for (let i = 7; i >= 0; i--) {
    counter[i] = Number(value & 255n);
    value >>= 8n;
  }
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = mac[mac.length - 1] & 15;
  const binary = ((mac[offset] & 127) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(binary % 1000000).padStart(6, "0");
}
const totpSecret = auth.generateTotpSecret();
assert.match(totpSecret, /^[A-Z2-7]{32}$/);
const validCode=await currentTotp(totpSecret);
assert.equal(await auth.verifyTotp(totpSecret, validCode), true);
assert.equal(await auth.verifyTotp(totpSecret, "not-a-code"), false);
const matchedStep=await auth.verifyTotpStep(totpSecret, validCode);
assert.equal(Number.isSafeInteger(matchedStep), true);
let storedStep=null;
const fakeDb={prepare(sql){return {bind(step,id,guard){return {async run(){if(storedStep===null||storedStep<guard){storedStep=step;return {meta:{changes:1}};}return {meta:{changes:0}};}};}};}};
assert.equal(await auth.consumeTotpStep(fakeDb,"admin-test",matchedStep),true);
assert.equal(await auth.consumeTotpStep(fakeDb,"admin-test",matchedStep),false,"A TOTP step must not be accepted twice");
const encryptionEnv = { SUPER_ADMIN_TOTP_ENCRYPTION_KEY: "test-only-encryption-key-that-is-long-enough" };
const encryptedTotp = await auth.encryptTotpSecret(totpSecret, encryptionEnv);
assert.equal(await auth.decryptTotpSecret(encryptedTotp, encryptionEnv), totpSecret);
console.log("PASS: password hashing, path secret, origin check, secure cookie, TOTP, and encrypted TOTP checks.");

