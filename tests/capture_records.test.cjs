const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const env = vm.createContext({ URL });
vm.runInContext(fs.readFileSync("extension/records.js", "utf8"), env);
const project = new URL("https://demo.test:443/");
assert.equal(env.captureURL("https://demo.test/", project, false), "https://demo.test/");
assert.equal(env.captureURL("https://demo.test/api/users", project, false), null);
assert.equal(env.captureURL("https://demo.test/?secret=VALUE", project, false), null);
assert.equal(env.captureURL("https://demo.test/api/users?secret=VALUE", project, true), "https://demo.test/api/users");
assert.equal(env.captureURL("https://demo.test:444/api/users", project, true), null);
assert.equal(env.captureURL("http://demo.test/api/users", project, true), null);
assert.equal(env.captureURL("https://outside.test/", project, true), null);

const headers = env.captureHeaders([
  { name: "Set-Cookie", value: "sid=SECRET; Secure; HttpOnly; SameSite=Lax; Path=/SECRET\nrefresh=SECRET; SameSite=None; Expires=Wed, 21 Oct 2030 07:28:00 GMT" },
  { name: "X-Token", value: "SECRET" },
  { name: "Content-Security-Policy", value: "script-src 'nonce-SECRET'" },
]);
assert.equal(JSON.stringify(headers), JSON.stringify([
  { name: "set-cookie", value: "cookie=redacted; secure; httponly; samesite=lax" },
  { name: "set-cookie", value: "cookie=redacted; samesite=none" },
  { name: "content-security-policy", value: "script-src 'nonce-redacted'" },
]));
assert.equal(env.captureCookie("sid=SECRET; something=SECRET, refresh=SECRET"), "cookie=redacted; invalid,");
console.log("Recorder scope normalization, secret stripping, and repeated headers passed.");
