const evaluatorHeaders = new Set([
  "strict-transport-security", "x-content-type-options", "content-type", "content-security-policy",
  "content-security-policy-report-only", "x-frame-options", "set-cookie", "referrer-policy", "cache-control",
]);

function captureURL(raw, project, sameOrigin) {
  const url = new URL(raw);
  if (url.origin !== project.origin) return null;
  if (!sameOrigin && (url.href !== project.href || !/^[a-zA-Z0-9/_.~-]+$/.test(url.pathname))) return null;
  return url.origin + url.pathname;
}

function captureCookie(raw) {
  const [pair, ...attributes] = raw.split(";");
  const equals = pair.indexOf("=");
  if (equals <= 0 || !/^[!#$%&'*+.\^_`|~0-9a-zA-Z-]+$/.test(pair.slice(0, equals).trim())) return "redacted";
  const value = pair.slice(equals + 1).trim().replace(/^"([^"]*)"$/, "$1");
  if (!/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/.test(value)) return "cookie=invalid,";
  const safe = ["cookie=redacted"];
  for (const attribute of attributes) {
    const [rawName, ...valueParts] = attribute.trim().split("=");
    const name = rawName.trim().toLowerCase();
    const setting = valueParts.join("=").trim().toLowerCase();
    if (attribute.includes(",") && !(name === "expires" && !setting.includes("=") && setting.split(",").length === 2)) {
      return "cookie=redacted; invalid,";
    }
    if (name === "secure" || name === "httponly") safe.push(name);
    if (name === "samesite") safe.push("samesite=" + (["lax", "strict", "none"].includes(setting) ? setting : "invalid"));
  }
  return safe.join("; ");
}

function captureHeaders(fields) {
  return fields.flatMap(field => {
    const name = field.name.toLowerCase();
    if (!evaluatorHeaders.has(name) || typeof field.value !== "string") return [];
    let value = field.value;
    // Firefox can expose repeated Set-Cookie fields as a newline-separated value.
    if (name === "set-cookie") return value.split(/\r?\n/).map(cookie => ({ name, value: captureCookie(cookie) }));
    if (name.startsWith("content-security-policy")) {
      value = value.replace(/'nonce-[a-z0-9+/_=-]+'/gi, "'nonce-redacted'");
    }
    return [{ name, value }];
  });
}
