var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// worker.js
var encoder = new TextEncoder();
function json(data, status = 200, origin = "https://icp.250gov.cn") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": origin,
      "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type,authorization"
    }
  });
}
__name(json, "json");
function ok(data = {}, status = 200, origin) {
  return json({ ok: true, ...data }, status, origin);
}
__name(ok, "ok");
function fail(message, status = 400, origin) {
  return json({ ok: false, message }, status, origin);
}
__name(fail, "fail");
var ALLOWED_ORIGINS = [
  "https://icp.250gov.cn",
  "https://icp-admin.250gov.cn",
  "https://icp-app.250gov.cn",
  "https://icp-auth.250gov.cn",
  "https://icp-add.250gov.cn",
  "https://mailgo.250gov.cn",
  "http://localhost:5000",
  "http://127.0.0.1:5000"
];
function getAllowedOrigin(request) {
  const origin = request.headers.get("Origin") || "";
  return ALLOWED_ORIGINS.includes(origin) ? origin : "https://icp.250gov.cn";
}
__name(getAllowedOrigin, "getAllowedOrigin");
function sanitizeOrderCol(col) {
  const allowed = ["a.created_at", "a.serial_no", "r.serial_no", "r.created_at"];
  return allowed.includes(col) ? col : "a.created_at";
}
__name(sanitizeOrderCol, "sanitizeOrderCol");
function sanitizeOrderDir(dir) {
  return dir === "asc" ? "ASC" : "DESC";
}
__name(sanitizeOrderDir, "sanitizeOrderDir");
function escapeHtml(str) {
  if (!str) return "";
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
}
__name(escapeHtml, "escapeHtml");
async function sendEmail(env, to, subject, html) {
  if (!env.EMAIL_WORKER_URL) return;
  try {
    const resp = await fetch(env.EMAIL_WORKER_URL + "/api/email/send", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-internal-token": env.EMAIL_WORKER_TOKEN || ""
      },
      body: JSON.stringify({ to, subject, html })
    });
    if (!resp.ok) {
      const err = await resp.text();
      console.error("\u90AE\u4EF6\u53D1\u9001\u5931\u8D25:", err);
    }
    return resp;
  } catch (e) {
    console.error("\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
  }
}
__name(sendEmail, "sendEmail");
var rateLimitCache = /* @__PURE__ */ new Map();
async function checkEmailRateLimit(_env, ip) {
  const now = Date.now();
  const slot = Math.floor(now / 1e3 / 600);
  const cacheKey = `${slot}:email:${ip}`;
  const cached = rateLimitCache.get(cacheKey);
  if (cached !== void 0) {
    if (cached >= 2) {
      const waitSeconds = 600 - Math.floor(Date.now() / 1e3) % 600;
      return { allowed: false, waitSeconds };
    }
    return { allowed: true, count: cached };
  }
  rateLimitCache.set(cacheKey, 0);
  return { allowed: true, count: 0 };
}
__name(checkEmailRateLimit, "checkEmailRateLimit");
async function recordEmailSent(_env, ip) {
  const now = Date.now();
  const slot = Math.floor(now / 1e3 / 600);
  const cacheKey = `${slot}:email:${ip}`;
  const cached = rateLimitCache.get(cacheKey);
  rateLimitCache.set(cacheKey, (cached ?? 0) + 1);
}
__name(recordEmailSent, "recordEmailSent");
async function generateSliderToken(env, targetX, ip) {
  const payload = JSON.stringify({ x: targetX, t: Date.now(), ip });
  const encoded = btoa(payload);
  const sliderSecret = env.SLIDER_SECRET || (() => { throw new Error("SLIDER_SECRET is not configured"); })();
  const sig = await hmacSign(sliderSecret, encoded);
  return `${encoded}.${sig}`;
}
__name(generateSliderToken, "generateSliderToken");
async function parseSliderToken(env, token, ip) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  try {
    const sliderSecret = env.SLIDER_SECRET || (() => { throw new Error("SLIDER_SECRET is not configured"); })();
    const expectedSig = await hmacSign(sliderSecret, encoded);
    if (sig !== expectedSig) return null;
    const payload = JSON.parse(atob(encoded));
    if (payload.ip !== ip) return null;
    if (Date.now() - payload.t > 3e5) return null;
    return payload;
  } catch {
    return null;
  }
}
__name(parseSliderToken, "parseSliderToken");
async function verifySlider(env, data, ip) {
  if (!data) return false;
  const { x, y, trail, time, token } = data;
  if (!token) return false;
  const payload = await parseSliderToken(env, token, ip || "unknown");
  if (!payload) return false;
  if (time < 300 || time > 15e3) {
    console.error("Slider time invalid:", time);
    return false;
  }
  const dx = Math.abs(x - payload.x);
  if (dx > 20) {
    console.error("Slider x mismatch:", x, "vs", payload.x);
    return false;
  }
  if (!trail || trail.length < 3) {
    console.error("Slider trail too short:", trail?.length);
    return false;
  }
  return true;
}
__name(verifySlider, "verifySlider");
async function verifyTurnstile(env, token, ip) {
  if (!env.TURNSTILE_SECRET_KEY) {
    console.warn("TURNSTILE_SECRET_KEY not configured, rejecting request");
    return false;
  }
  if (!token) return false;
  try {
    const resp = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        secret: env.TURNSTILE_SECRET_KEY,
        response: token,
        remoteip: ip || ""
      })
    });
    const data = await resp.json();
    return data.success === true;
  } catch (e) {
    console.error("Turnstile verification error:", e.message);
    return false;
  }
}
__name(verifyTurnstile, "verifyTurnstile");
async function checkRateLimit(env, key, limit = 60, windowSec = 60) {
  const now = Date.now();
  const slot = Math.floor(now / 1e3 / windowSec);
  const cacheKey = `${slot}:${key}:${limit}`;
  const cached = rateLimitCache.get(cacheKey);
  if (cached !== void 0) {
    if (cached >= limit) return false;
    rateLimitCache.set(cacheKey, cached + 1);
    return true;
  }
  if (!env.RATE_LIMIT) return true;
  try {
    const k = `rl:${slot}:${key}`;
    const val = Number(await env.RATE_LIMIT.get(k) || "0");
    if (val === 0) {
      await env.RATE_LIMIT.put(k, "1", { expirationTtl: windowSec + 2 });
    }
    rateLimitCache.set(cacheKey, val + 1);
    return val < limit;
  } catch {
    rateLimitCache.set(cacheKey, limit + 1);
    return false;
  }
}
__name(checkRateLimit, "checkRateLimit");
function isHealthCheck(pathname) {
  return pathname === "/health" || pathname === "/healthcheck" || pathname === "/ping";
}
__name(isHealthCheck, "isHealthCheck");
async function hashApiKey(key) {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key));
  return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(hashApiKey, "hashApiKey");
function b64d(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4 || 4)) % 4);
  const bin = atob(padded);
  return new Uint8Array([...bin].map((c) => c.charCodeAt(0)));
}
__name(b64d, "b64d");
async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  const bin = Array.from(new Uint8Array(sig)).map((b) => String.fromCharCode(b)).join("");
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
__name(hmacSign, "hmacSign");
async function signToken(payload, secret, expiresInSec = 7 * 24 * 3600) {
  const header = { alg: "HS256", typ: "JWT" };
  const exp = Math.floor(Date.now() / 1e3) + expiresInSec;
  const p = btoa(JSON.stringify({ ...payload, exp })).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const h = btoa(JSON.stringify(header)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const sig = await hmacSign(secret, `${h}.${p}`);
  return `${h}.${p}.${sig}`;
}
__name(signToken, "signToken");
async function getAdminFromRequest(env, request) {
  const h = request.headers.get("authorization") || "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const parts = m[1].split(".");
  if (parts.length !== 3) return null;
  const [p1, p2, sig] = parts;
  if (!env.JWT_SECRET) return null;
  const expected = await hmacSign(env.JWT_SECRET, `${p1}.${p2}`);
  if (expected !== sig) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(b64d(p2)));
    const now = Math.floor(Date.now() / 1e3);
    if (!payload || typeof payload !== "object") return null;
    if (!payload.uid || !payload.exp) return null;
    if (payload.exp <= now) return null;
    const maxFutureTime = Math.floor(Date.now() / 1e3) + 30 * 24 * 60 * 60;
    if (payload.exp > maxFutureTime) return null;
    if (payload.role !== "admin") return null;
    if (payload.iss && payload.iss !== "yueicp-admin") return null;
    if (payload.aud && payload.aud !== "icp-admin-api") return null;
    if (payload.iat && Math.abs(now - payload.iat) > 24 * 60 * 60) return null;
    if (payload.jti) {
      const tokenUsed = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`token_used_${payload.jti}`).first();
      if (tokenUsed) return null;
    }
    return payload;
  } catch {
    return null;
  }
}
__name(getAdminFromRequest, "getAdminFromRequest");
async function sendVerificationCode(env, email, ip) {
  const rateLimit = await checkEmailRateLimit(env, ip);
  if (!rateLimit.allowed) {
    const minutes = Math.ceil(rateLimit.waitSeconds / 60);
    throw new Error(`\u53D1\u4EF6\u8FC7\u4E8E\u9891\u7E41\uFF0C\u8BF7 ${minutes} \u5206\u949F\u540E\u518D\u8BD5`);
  }
  const code = Math.floor(1e5 + Math.random() * 9e5).toString();
  const key = `verify_code_${email}`;
  const expiresAt = Date.now() + 5 * 60 * 1e3;
  await env.DB.prepare(`
    INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
  `).bind(key, `${code}:${expiresAt}`).run();
  if (env.EMAIL_WORKER_URL) {
    try {
      await sendEmail(env, email, "\u3010\u60A6ICP\u3011\u90AE\u7BB1\u9A8C\u8BC1\u7801", `<p>\u60A8\u597D\uFF0C\u60A8\u7684\u9A8C\u8BC1\u7801\u662F\uFF1A<strong>${code}</strong></p><p>\u6709\u6548\u671F5\u5206\u949F\uFF0C\u8BF7\u52FF\u544A\u77E5\u4ED6\u4EBA\u3002</p>`);
      await recordEmailSent(env, ip);
    } catch (e) {
      console.error("\u9A8C\u8BC1\u7801\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
    }
  }
  return { message: "\u9A8C\u8BC1\u7801\u5DF2\u53D1\u9001" };
}
__name(sendVerificationCode, "sendVerificationCode");
async function verifyCode(env, email, code) {
  const key = `verify_code_${email}`;
  const record = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(key).first();
  if (!record) {
    throw new Error("\u9A8C\u8BC1\u7801\u4E0D\u5B58\u5728\u6216\u5DF2\u8FC7\u671F");
  }
  const [storedCode, expiresAt] = record.value.split(":");
  if (Date.now() > Number(expiresAt)) {
    await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
    throw new Error("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F");
  }
  if (code !== storedCode) {
    throw new Error("\u9A8C\u8BC1\u7801\u9519\u8BEF");
  }
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
  const user = await env.DB.prepare("SELECT id, email, role FROM users WHERE email = ?").bind(email).first();
  if (!user || user.role !== "admin") {
    throw new Error("\u8BE5\u90AE\u7BB1\u4E0D\u662F\u7BA1\u7406\u5458\u8D26\u53F7");
  }
  const token = await signToken(
    { uid: user.id, email: user.email, role: "admin" },
    env.JWT_SECRET
  );
  return {
    message: "\u9A8C\u8BC1\u6210\u529F",
    token,
    user: { id: user.id, email: user.email, role: user.role }
  };
}
__name(verifyCode, "verifyCode");
async function verifyEmailCode(env, email, code) {
  const key = `verify_code_${email}`;
  const record = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(key).first();
  if (!record) {
    throw new Error("\u9A8C\u8BC1\u7801\u4E0D\u5B58\u5728\u6216\u5DF2\u8FC7\u671F");
  }
  const [storedCode, expiresAt] = record.value.split(":");
  if (Date.now() > Number(expiresAt)) {
    await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
    throw new Error("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F");
  }
  if (code !== storedCode) {
    throw new Error("\u9A8C\u8BC1\u7801\u9519\u8BEF");
  }
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
  return { message: "\u9A8C\u8BC1\u6210\u529F" };
}
__name(verifyEmailCode, "verifyEmailCode");
async function verifyEmailOwnership(env, recordId, email, code) {
  const record = await env.DB.prepare(`
    SELECT r.*, a.email as application_email
    FROM icp_records r
    LEFT JOIN icp_applications a ON r.application_id = a.id
    WHERE r.id = ?
  `).bind(recordId).first();
  if (!record) {
    return { success: false, message: "\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728" };
  }
  const expectedEmail = record.email || record.application_email;
  if (!expectedEmail || email.toLowerCase() !== expectedEmail.toLowerCase()) {
    return { success: false, message: "\u90AE\u7BB1\u5730\u5740\u4E0D\u5339\u914D" };
  }
  const key = `verify_code_${email}`;
  const codeRecord = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(key).first();
  if (!codeRecord) {
    return { success: false, message: "\u9A8C\u8BC1\u7801\u4E0D\u5B58\u5728\u6216\u5DF2\u8FC7\u671F" };
  }
  const [storedCode, expiresAt] = codeRecord.value.split(":");
  if (Date.now() > Number(expiresAt)) {
    await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
    return { success: false, message: "\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F" };
  }
  if (code !== storedCode) {
    return { success: false, message: "\u9A8C\u8BC1\u7801\u9519\u8BEF" };
  }
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
  return { success: true, message: "\u9A8C\u8BC1\u6210\u529F" };
}
__name(verifyEmailOwnership, "verifyEmailOwnership");
async function createPublicApplication(env, body2) {
  const { domain, title, description, owner, email, emailCode, qq, siteAvatar, year, serialNo } = body2;
  if (!domain || !title || !owner || !email) {
    throw new Error("\u7F3A\u5C11\u5FC5\u8981\u53C2\u6570");
  }
  if (!emailCode) {
    throw new Error("\u8BF7\u8F93\u5165\u9A8C\u8BC1\u7801");
  }
  const key = `verify_code_${email}`;
  const record = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(key).first();
  if (!record) {
    throw new Error("\u9A8C\u8BC1\u7801\u4E0D\u5B58\u5728\u6216\u5DF2\u8FC7\u671F");
  }
  const [storedCode, expiresAt] = record.value.split(":");
  if (Date.now() > Number(expiresAt)) {
    await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
    throw new Error("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
  }
  if (emailCode !== storedCode) {
    throw new Error("\u9A8C\u8BC1\u7801\u9519\u8BEF");
  }
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
  const existing = await env.DB.prepare(
    "SELECT id FROM icp_applications WHERE year = ? AND serial_no = ? AND status IN (?, ?)"
  ).bind(year || (/* @__PURE__ */ new Date()).getFullYear(), serialNo || null, "cancelled", "rejected").first();
  let applicationId;
  if (existing) {
    await env.DB.prepare(`
      UPDATE icp_applications SET
        user_id = 0, domain = ?, title = ?, description = ?, owner = ?, email = ?, qq = ?,
        site_avatar = ?, year = ?, serial_no = ?, status = 'pending', reject_reason = NULL,
        updated_at = datetime('now')
      WHERE id = ?
    `).bind(
      domain,
      title,
      description || "",
      owner,
      email,
      qq || null,
      siteAvatar || null,
      year || (/* @__PURE__ */ new Date()).getFullYear(),
      serialNo || null,
      existing.id
    ).run();
    applicationId = existing.id;
  } else {
    const result = await env.DB.prepare(`
      INSERT INTO icp_applications (
        user_id, domain, title, description, owner, email, qq, site_avatar,
        year, serial_no, icon_key, card_style, outer_color, inner_color,
        prefix, status, created_at, updated_at
      ) VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'text', '#2563EB', '#DBEAFE', '\u60A6ICP', 'pending', datetime('now'), datetime('now'))
    `).bind(
      domain,
      title,
      description || "",
      owner,
      email,
      qq || null,
      siteAvatar || null,
      year || (/* @__PURE__ */ new Date()).getFullYear(),
      serialNo || null,
      null
    ).run();
    applicationId = result.meta?.last_row_id;
  }
  await invalidateSerialPoolCache(env, year);
  const reviewToken = await generateReviewToken(env, applicationId);
  const adminUrl = getAdminUrl(env);
  const approveLink = `${adminUrl}/review?token=${reviewToken}&action=approve`;
  const rejectLink = `${adminUrl}/review?token=${reviewToken}&action=reject`;
  if (env.EMAIL_WORKER_URL) {
    try {
      await sendEmail(env, email, "\u3010\u60A6ICP\u3011\u7533\u8BF7\u63D0\u4EA4\u6210\u529F", `<p>\u60A8\u597D\uFF0C\u60A8\u7684\u5907\u6848\u7533\u8BF7\u5DF2\u63D0\u4EA4\u3002</p><p>\u7AD9\u70B9\uFF1A${title || ""} (${domain || ""})</p><p>\u6211\u4EEC\u5C06\u5728\u5BA1\u6838\u540E\u901A\u77E5\u60A8\u3002</p>`);
    } catch (e) {
      console.error("\u7533\u8BF7\u63D0\u4EA4\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
    }
    try {
      const adminUsers = await env.DB.prepare("SELECT email FROM users WHERE role = 'admin' AND status = 'active'").all();
      for (const admin of adminUsers.results || []) {
        await sendEmail(env, admin.email, `\u3010\u60A6ICP\u3011\u65B0\u7684\u5907\u6848\u7533\u8BF7\u5F85\u5BA1\u6838 - ${title || domain}`, `<p>\u7BA1\u7406\u5458\u60A8\u597D\uFF0C\u6709\u65B0\u7684\u5907\u6848\u7533\u8BF7\u9700\u8981\u5BA1\u6838\u3002</p>
<p><strong>\u7AD9\u70B9\u540D\u79F0\uFF1A</strong>${title || ""}</p>
<p><strong>\u57DF\u540D\uFF1A</strong>${domain || ""}</p>
<p><strong>\u7533\u8BF7\u4EBA\uFF1A</strong>${owner || ""}</p>
<p><strong>\u90AE\u7BB1\uFF1A</strong>${email || ""}</p>
<p><strong>\u5E8F\u53F7\uFF1A</strong>${serialNo || "\u672A\u9009\u62E9"}</p>
<p style="margin-top: 20px;">
  <a href="${approveLink}" style="display: inline-block; background-color: #10B981; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px; margin-right: 10px;">\u2713 \u901A\u8FC7</a>
  <a href="${rejectLink}" style="display: inline-block; background-color: #EF4444; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px;">\u2717 \u9A73\u56DE</a>
</p>
<p style="color: #666; font-size: 12px; margin-top: 10px;">\u6B64\u94FE\u63A5\u6709\u6548\u671F7\u5929\uFF0C\u4EC5\u53EF\u4F7F\u7528\u4E00\u6B21</p>`);
      }
    } catch (e) {
      console.error("\u7BA1\u7406\u5458\u63D0\u9192\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
    }
  }
  return { id: applicationId, message: "\u7533\u8BF7\u63D0\u4EA4\u6210\u529F" };
}
__name(createPublicApplication, "createPublicApplication");
async function fetchSiteContent(url, recordNumber) {
  const parsedUrl = URL.canParse(url) ? new URL(url) : null;
  if (parsedUrl) {
    const hostname = parsedUrl.hostname.toLowerCase();
    const blockedPatterns = [
      "169.254.",
      // 链路本地地址
      "127.",
      // 127.0.0.0/8
      "10.",
      // 10.0.0.0/8
      "172.16.",
      // 172.16.0.0/12
      "172.17.",
      "172.18.",
      "172.19.",
      "172.20.",
      "172.21.",
      "172.22.",
      "172.23.",
      "172.24.",
      "172.25.",
      "172.26.",
      "172.27.",
      "172.28.",
      "172.29.",
      "172.30.",
      "172.31.",
      "192.168.",
      // 192.168.0.0/16
      "0.",
      // 0.0.0.0/8
      "localhost",
      "metadata",
      "internal",
      "[::1]",
      // IPv6 loopback
      "[::"
      // 其他 IPv6 内网
    ];
    for (const pattern of blockedPatterns) {
      if (hostname.startsWith(pattern) || hostname === pattern) {
        console.error(`[SSRF] \u963B\u6B62\u5185\u7F51\u5730\u5740: ${hostname}`);
        return { htmlContent: "", extraContent: "", isSPA: false, error: "\u5185\u7F51\u5730\u5740\u4E0D\u5141\u8BB8\u8BBF\u95EE" };
      }
    }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
      const parts = hostname.split(".").map(Number);
      if (parts[0] === 0 || parts[0] === 127 || parts[0] === 10 || parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31 || parts[0] === 192 && parts[1] === 168 || parts[0] === 169) {
        console.error(`[SSRF] \u963B\u6B62\u5185\u7F51 IP: ${hostname}`);
        return { htmlContent: "", extraContent: "", isSPA: false, error: "\u5185\u7F51\u5730\u5740\u4E0D\u5141\u8BB8\u8BBF\u95EE" };
      }
    }
  }
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15e3);
  let htmlContent = "";
  try {
    const response = await fetch(url, {
      method: "GET",
      signal: controller.signal,
      redirect: "follow",
      headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36" }
    });
    clearTimeout(timeoutId);
    if (!response.ok) return { htmlContent: "", extraContent: "", isSPA: false, error: `HTTP ${response.status}` };
    htmlContent = await response.text();
  } catch (e) {
    clearTimeout(timeoutId);
    return { htmlContent: "", extraContent: "", isSPA: false, error: e.name === "AbortError" ? "\u8D85\u65F6" : "\u65E0\u6CD5\u8FDE\u63A5" };
  }
  const isSPA = /<div\s+id="(root|__next|app|__nuxt)"\s*>/.test(htmlContent);
  let extraContent = "";
  const embeddedData = [];
  const nextDataMatch = htmlContent.match(/<script[^>]*id="__NEXT_DATA__"[^>]*type="application\/json"[^>]*>([\s\S]*?)<\/script>/i);
  if (nextDataMatch) {
    try {
      const parsed = JSON.parse(nextDataMatch[1]);
      const str = JSON.stringify(parsed);
      embeddedData.push(`[__NEXT_DATA__] ${str.substring(0, 3e3)}`);
    } catch {
    }
  }
  const nuxtMatch = htmlContent.match(/<script[^>]*>window\.__NUXT__\s*=\s*({[\s\S]*?})<\/script>/i);
  if (nuxtMatch) {
    embeddedData.push(`[__NUXT__] ${nuxtMatch[1].substring(0, 2e3)}`);
  }
  const initStateMatch = htmlContent.match(/<script[^>]*>window\.__INITIAL_STATE__\s*=\s*({[\s\S]*?})(?:;|<\/script>)/i);
  if (initStateMatch) {
    embeddedData.push(`[__INITIAL_STATE__] ${initStateMatch[1].substring(0, 2e3)}`);
  }
  const jsonldRegex = /<script[^>]*type="application\/ld\+json"[^>]*>([\s\S]*?)<\/script>/gi;
  let jmatch;
  while ((jmatch = jsonldRegex.exec(htmlContent)) !== null) {
    embeddedData.push(`[JSON-LD] ${jmatch[1].substring(0, 1e3)}`);
  }
  if (embeddedData.length > 0) {
    extraContent += "\n--- \u5185\u5D4C\u6570\u636E ---\n" + embeddedData.join("\n");
  }
  if (isSPA) {
    const scriptSrcRegex = /<script[^>]+src=["']([^"']+\.js[^"']*)["']/gi;
    const scriptSources = [];
    let match;
    while ((match = scriptSrcRegex.exec(htmlContent)) !== null) {
      const src = match[1];
      if (!src.includes("beacon") && !src.includes("analytics") && !src.includes("cloudflare")) {
        scriptSources.push(src.startsWith("http") ? src : new URL(src, url).href);
      }
    }
    for (const jsUrl of scriptSources.slice(0, 2)) {
      try {
        const jsCtrl = new AbortController();
        const jsTimer = setTimeout(() => jsCtrl.abort(), 8e3);
        const jsResp = await fetch(jsUrl, { signal: jsCtrl.signal });
        clearTimeout(jsTimer);
        if (jsResp.ok) {
          const jsText2 = await jsResp.text();
          const hasRecord = recordNumber && (jsText2.includes(recordNumber) || recordNumber.replace(/^悦/i, "") !== recordNumber && jsText2.includes(recordNumber.replace(/^悦/i, "")));
          extraContent += `
--- JS Bundle: ${jsUrl} ---
${jsText2.substring(0, 1500)}${hasRecord ? "\n[\u5305\u542B\u5907\u6848\u53F7\u76F8\u5173\u6570\u636E]" : ""}`;
          const apiMatch = jsText2.match(/["'](https?:\/\/[^"']*\/api\/)["']/);
          if (apiMatch) {
            const base = apiMatch[1];
            const origin = new URL(url).origin;
            const queryPaths = ["public/config", "public/query?keyword=ICP", "public/query?keyword=\u5907\u6848", "public/records"];
            for (const qp of queryPaths) {
              try {
                const ac = new AbortController();
                setTimeout(() => ac.abort(), 4e3);
                const ar = await fetch(base + qp, { signal: ac.signal });
                if (ar.ok) {
                  const at = await ar.text();
                  extraContent += `
--- API (${base}${qp}) ---
${at.substring(0, 2e3)}`;
                }
              } catch {
              }
            }
          }
          try {
            const origin = new URL(url).origin;
            const cfgUrl = origin + "/api/public/config";
            const cfgCtrl = new AbortController();
            const cfgTimer = setTimeout(() => cfgCtrl.abort(), 4e3);
            const cfgResp = await fetch(cfgUrl, { signal: cfgCtrl.signal });
            clearTimeout(cfgTimer);
            if (cfgResp.ok) {
              const cfgText = await cfgResp.text();
              if (!extraContent.includes("API Config")) {
                extraContent += `
--- Same-Origin Config ---
${cfgText.substring(0, 2e3)}`;
              }
            }
          } catch (cfgErr) {
          }
        }
        const apiUrlMatches = jsText.match(/["'](https?:\/\/[^"']*(?:icp|beian|record|filing)[^"']*)["']/gi);
        if (apiUrlMatches) {
          for (const apiUrl of apiUrlMatches.slice(0, 3)) {
            const clean = apiUrl.replace(/["']/g, "");
            try {
              const ac = new AbortController();
              setTimeout(() => ac.abort(), 4e3);
              const ar = await fetch(clean, { signal: ac.signal });
              if (ar.ok) {
                const at = await ar.text();
                if (!extraContent.includes(at.substring(0, 100))) {
                  extraContent += `
--- API (${clean}) ---
${at.substring(0, 1500)}`;
                }
              }
            } catch {
            }
          }
        }
      } catch (jsErr) {
      }
    }
    if (!extraContent.includes(recordNumber?.replace(/^悦/i, ""))) {
      const origin = new URL(url).origin;
      const apiPaths = ["/api/records", "/api/sites", "/api/beian", "/api/public/query?keyword=ICP"];
      for (const path of apiPaths) {
        try {
          const ac = new AbortController();
          setTimeout(() => ac.abort(), 4e3);
          const ar = await fetch(origin + path, { signal: ac.signal });
          if (ar.ok) {
            const at = await ar.text();
            extraContent += `
--- ${path} ---
${at.substring(0, 1500)}`;
          }
        } catch {
        }
      }
    }
  }
  return { htmlContent, extraContent, isSPA };
}
__name(fetchSiteContent, "fetchSiteContent");
async function checkEmptyShellSite(env, app, recordNumber) {
  const reasons = [];
  const details = {};
  const domain = (app.domain || "").trim();
  if (!domain) {
    reasons.push("\u57DF\u540D\u4FE1\u606F\u7F3A\u5931");
    details.domainMissing = true;
    return { isEmptyShell: true, reasons, details };
  }
  const url = domain.startsWith("http://") || domain.startsWith("https://") ? domain : `https://${domain}`;
  const { htmlContent, extraContent, isSPA, error } = await fetchSiteContent(url, recordNumber);
  if (error) {
    details.error = error;
    if (error.startsWith("HTTP")) {
      reasons.push(`\u7F51\u7AD9\u8BBF\u95EE\u5F02\u5E38\uFF08${error}\uFF09`);
    } else if (error === "\u8D85\u65F6") {
      reasons.push("\u7F51\u7AD9\u8BBF\u95EE\u8D85\u65F6\uFF0815\u79D2\u5185\u65E0\u54CD\u5E94\uFF09");
      details.timeout = true;
    } else {
      reasons.push("\u7F51\u7AD9\u65E0\u6CD5\u8FDE\u63A5\uFF08DNS\u89E3\u6790\u5931\u8D25\u6216\u670D\u52A1\u5668\u65E0\u54CD\u5E94\uFF09");
      details.connectionFailed = true;
    }
    details.accessible = false;
    return { isEmptyShell: true, reasons, details };
  }
  details.accessible = true;
  try {
    const safeRecordNumber = (recordNumber || "").replace(/[<>]/g, "");
    const siteType = isSPA ? "\u8BE5\u7F51\u7AD9\u662F\u5355\u9875\u5E94\u7528\uFF08SPA\uFF09\uFF0C\u5185\u5BB9\u901A\u8FC7 JavaScript \u52A8\u6001\u6E32\u67D3\u3002" : "\u8BE5\u7F51\u7AD9\u662F\u4F20\u7EDF HTML \u7F51\u7AD9\u3002";
    const systemPrompt = `\u4F60\u662F ICP \u5907\u6848\u5BA1\u6838\u52A9\u624B\uFF0C\u8D1F\u8D23\u68C0\u6D4B\u7F51\u7AD9\u662F\u5426\u4E3A"\u7A7A\u58F3\u7F51\u7AD9"\u4EE5\u53CA\u5907\u6848\u53F7\u662F\u5426\u6B63\u5E38\u60AC\u6302\u3002

${siteType}

\u7A7A\u58F3\u7F51\u7AD9\u5B9A\u4E49\uFF1A
- \u7F51\u7AD9\u65E0\u5B9E\u8D28\u5185\u5BB9\uFF08\u4EC5\u663E\u793A\u9ED8\u8BA4\u9875\u3001\u7A7A\u767D\u9875\u3001\u6216\u53EA\u6709\u5BE5\u5BE5\u6570\u8BED\uFF09
- \u7F51\u7AD9\u663E\u793A\u9ED8\u8BA4\u670D\u52A1\u5668\u9875\u9762\uFF08\u5982 nginx/IIS \u6B22\u8FCE\u9875\uFF09
- \u7F51\u7AD9\u5185\u5BB9\u5168\u662F\u4E71\u7801\u6216\u65E0\u610F\u4E49\u6587\u5B57

\u5BF9\u4E8E SPA \u7F51\u7AD9\uFF1A
- \u5982\u679C\u539F\u59CB HTML \u662F\u7A7A\u58F3\u4F46\u901A\u8FC7 JS Bundle \u6216 API \u53EF\u4EE5\u83B7\u53D6\u5230\u5B9E\u8D28\u5185\u5BB9\uFF0C\u4E0D\u7B97\u7A7A\u58F3\u7F51\u7AD9
- \u5982\u679C JS Bundle \u4E2D\u5305\u542B\u7F51\u7AD9\u6807\u9898\u3001\u5BFC\u822A\u3001\u63CF\u8FF0\u7B49\u5B9E\u8D28\u6027\u5185\u5BB9\uFF0C\u8BF4\u660E\u9875\u9762\u6E32\u67D3\u540E\u662F\u6709\u5185\u5BB9\u7684

\u5907\u6848\u53F7\u60AC\u6302\u68C0\u67E5\uFF1A
- \u7F51\u7AD9\u9875\u9762\u662F\u5426\u660E\u786E\u5C55\u793A\u4E86\u5BF9\u5E94\u7684 ICP \u5907\u6848\u53F7 "${safeRecordNumber}"
- \u6CE8\u610F\u533A\u5206\u5907\u6848\u53F7\u548C\u666E\u901A\u6587\u5B57\uFF0C\u68C0\u67E5\u662F\u5426\u53EF\u89C1

\u8BF7\u7528 JSON \u56DE\u590D\uFF08\u4E0D\u8981 markdown \u4EE3\u7801\u5757\uFF09\uFF1A
{"isEmptyShell":true\u6216false,"reasons":["\u539F\u56E0\u5217\u8868"],"icpDisplayed":true\u6216false,"summary":"\u4E00\u53E5\u8BDD\u603B\u7ED3"}

\u5224\u7A7A\u58F3\uFF08\u4EFB\u610F\u4E00\u6761\u5373\u53EF\u5224\u7A7A\u58F3\uFF09\uFF1A
- \u7F51\u7AD9 HTTP \u72B6\u6001\u7801\u5F02\u5E38\uFF084xx/5xx \u8BF4\u660E\u7F51\u7AD9\u4E0D\u53EF\u7528\uFF09
- HTML \u5185\u5BB9\u5C11\u4E8E 200 \u5B57\u7B26\u4E14\u4E0D\u662F SPA
- \u5185\u5BB9\u4EC5\u4E3A"\u6B22\u8FCE\u4F7F\u7528""nginx""Apache""\u5EFA\u8BBE\u4E2D""\u6D4B\u8BD5\u9875"\u7B49\u9ED8\u8BA4\u4FE1\u606F
- \u5185\u5BB9\u6742\u4E71\u65E0\u610F\u4E49\uFF08\u4E71\u7801\u3001\u7EAF\u4EE3\u7801\u65E0\u5C55\u793A\u5185\u5BB9\uFF09

\u53EA\u6709\u540C\u65F6\u6EE1\u8DB3\u4EE5\u4E0B\u6240\u6709\u6761\u4EF6\u624D\u80FD\u5224"\u975E\u7A7A\u58F3"\uFF1A
- \u7F51\u7AD9\u6709\u5B9E\u8D28\u6027\u7684\u5C55\u793A\u5185\u5BB9\uFF08\u6587\u7AE0\u3001\u4ECB\u7ECD\u3001\u5BFC\u822A\u3001\u4EA7\u54C1\u7B49\uFF09
- \u80FD\u6B63\u5E38\u6E32\u67D3\u9875\u9762
- \u6709\u660E\u786E\u7684\u4E3B\u9898\u6216\u7528\u9014\u63CF\u8FF0`;
    const userPrompt = `\u57DF\u540D\uFF1A${domain}
\u5907\u6848\u53F7\uFF1A${safeRecordNumber}

== \u7F51\u7AD9 HTML \u5185\u5BB9 ==
${htmlContent}
${extraContent ? `
== SPA \u9644\u52A0\u5185\u5BB9 ==
${extraContent}` : ""}`;
    const content = await callAI(env, systemPrompt, userPrompt, 0.1, 512);
    console.log(`[AI\u7A7A\u58F3\u68C0\u6D4B] ${domain} \u2192 ${content.substring(0, 200)}`);
    let result;
    try {
      const cleaned = content.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "").trim();
      result = JSON.parse(cleaned);
    } catch (parseErr) {
      console.error("[AI\u7A7A\u58F3\u68C0\u6D4B] JSON\u89E3\u6790\u5931\u8D25:", content);
      return { isEmptyShell: false, reasons: ["AI\u5206\u6790\u7ED3\u679C\u5F02\u5E38\uFF0C\u9700\u4EBA\u5DE5\u590D\u6838"], details: { ...details, aiParseFailed: true } };
    }
    details.aiResult = result;
    details.icpDisplayed = result.icpDisplayed === true;
    if (result.isEmptyShell) {
      reasons.push(...result.reasons || []);
    }
    return {
      isEmptyShell: result.isEmptyShell === true,
      reasons: reasons.length > 0 ? reasons : result.reasons || [],
      details: { ...details, summary: result.summary || "" }
    };
  } catch (e) {
    console.error("[AI\u7A7A\u58F3\u68C0\u6D4B] \u5F02\u5E38:", e.message);
    if (htmlContent.length < 100 && !isSPA) {
      return { isEmptyShell: true, reasons: ["\u7F51\u7AD9\u65E0\u5B9E\u8D28\u5185\u5BB9\uFF08HTML\u5185\u5BB9\u8FC7\u5C11\uFF09"], details };
    }
    return { isEmptyShell: false, reasons: [], details };
  }
}
__name(checkEmptyShellSite, "checkEmptyShellSite");
var SENSENOVA_API_URL = "https://token.sensenova.cn/v1/chat/completions";
var SENSENOVA_MODEL = "deepseek-v4-flash";
var NVIDIA_API_URL = "https://integrate.api.nvidia.com/v1/chat/completions";
var NVIDIA_MODEL = "meta/llama-3.1-8b-instruct";
var OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions";
var OPENROUTER_MODEL = "google/gemini-2.0-flash-exp:free";
var ZHIPU_API_URL = "https://open.bigmodel.cn/api/paas/v4/chat/completions";
var ZHIPU_MODEL = "glm-4.7-flash";
async function callAI(env, systemPrompt, userPrompt, temperature = 0.1, maxTokens = 1024) {
  const errors = [];
  const snKey = env["SENSENOVA_API_KEY"];
  if (snKey) {
    try {
      return await aiFetch(SENSENOVA_API_URL, snKey, SENSENOVA_MODEL, systemPrompt, userPrompt, temperature, maxTokens);
    } catch (e) {
      errors.push("SenseNova: " + e.message);
      console.error("[AI] SenseNova \u5931\u8D25:", e.message);
    }
  }
  const nvKey = env["NVIDIA_API_KEY"];
  if (nvKey) {
    try {
      return await aiFetch(NVIDIA_API_URL, nvKey, NVIDIA_MODEL, systemPrompt, userPrompt, temperature, maxTokens);
    } catch (e) {
      errors.push("NVIDIA: " + e.message);
      console.error("[AI] NVIDIA \u5931\u8D25:", e.message);
    }
  }
  const orKey = env["AI-API-KEY"];
  if (orKey) {
    try {
      return await aiFetch(OPENROUTER_API_URL, orKey, OPENROUTER_MODEL, systemPrompt, userPrompt, temperature, maxTokens);
    } catch (e) {
      errors.push("OpenRouter: " + e.message);
      console.error("[AI] OpenRouter \u5931\u8D25:", e.message);
    }
  }
  const zpKey = env["ZHIPU_API_KEY"];
  if (zpKey) {
    try {
      return await aiFetch(ZHIPU_API_URL, zpKey, ZHIPU_MODEL, systemPrompt, userPrompt, temperature, maxTokens);
    } catch (e) {
      errors.push("\u667A\u8C31: " + e.message);
      console.error("[AI] \u667A\u8C31\u5907\u7528\u5931\u8D25:", e.message);
    }
  }
  throw new Error("AI \u5168\u90E8\u4E0D\u53EF\u7528: " + errors.join("; "));
}
__name(callAI, "callAI");
async function aiFetch(apiUrl, apiKey, model, systemPrompt, userPrompt, temperature, maxTokens) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 3e4);
  const response = await fetch(apiUrl, {
    method: "POST",
    signal: controller.signal,
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${apiKey}`
    },
    body: JSON.stringify({
      model,
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: userPrompt }
      ],
      temperature,
      max_tokens: maxTokens
    })
  });
  clearTimeout(timeoutId);
  if (!response.ok) {
    const errText = await response.text();
    throw new Error(`HTTP ${response.status}: ${errText.substring(0, 200)}`);
  }
  const data = await response.json();
  return data.choices?.[0]?.message?.content || "";
}
__name(aiFetch, "aiFetch");
async function auditContent(env, app) {
  const siteInfo = [
    `\u7F51\u7AD9\u6807\u9898\uFF1A${app.title || "\u65E0"}`,
    `\u7F51\u7AD9\u57DF\u540D\uFF1A${app.domain || "\u65E0"}`,
    `\u7F51\u7AD9\u63CF\u8FF0\uFF1A${app.description || "\u65E0"}`,
    `\u7533\u8BF7\u4EBA\uFF1A${app.owner || "\u65E0"}`,
    `\u7533\u8BF7\u4EBA\u90AE\u7BB1\uFF1A${app.email || "\u65E0"}`,
    `\u7533\u8BF7\u4EBAQQ\uFF1A${app.qq || "\u65E0"}`,
    `\u5907\u6848\u524D\u7F00\uFF1A${app.prefix || "\u65E0"}`
  ].join("\n");
  const systemPrompt = `\u4F60\u662F ICP \u5907\u6848\u5BA1\u6838\u52A9\u624B\u3002\u8BF7\u7528\u4E2D\u6587 JSON \u56DE\u590D\uFF0C\u53EA\u8F93\u51FA JSON\uFF0C\u4E0D\u8981 markdown \u4EE3\u7801\u5757\u3002

\u5BA1\u6838\u4EFB\u52A1\uFF1A\u68C0\u67E5\u5907\u6848\u7533\u8BF7\u662F\u5426\u6709\u660E\u786E\u7684\u8FDD\u6CD5\u5185\u5BB9\u3002
\u4EC5\u5F53\u5B58\u5728\u4EE5\u4E0B\u4EFB\u4E00\u60C5\u51B5\u65F6\u624D\u5224"\u4E0D\u5408\u89C4"\uFF1A
- \u7F51\u7AD9\u7528\u9014\u660E\u663E\u6D89\u53CA\u8272\u60C5\u3001\u8D4C\u535A\u3001\u8BC8\u9A97\u3001\u653F\u6CBB\u654F\u611F\u3001\u66B4\u529B\u6050\u6016
- \u7F51\u7AD9\u63CF\u8FF0\u5192\u5145\u5B98\u65B9\uFF08\u5982"\u56FD\u5BB6\u5B98\u7F51\u3001\u653F\u5E9C\u6307\u5B9A"\uFF09
- \u57DF\u540D\u5305\u542B\u8272\u60C5\u3001\u8D4C\u535A\u7B49\u8FDD\u6CD5\u5173\u952E\u8BCD
- \u5185\u5BB9\u4E3A\u4E71\u7801\u6216\u65E0\u610F\u4E49\u5B57\u7B26

\u4EE5\u4E0B\u60C5\u51B5\u4E00\u5F8B\u5224"\u5408\u89C4"\uFF0C\u4E0D\u5F97\u5224\u8FDD\u89C4\uFF1A
- \u57DF\u540D\u542B\u6709 icp / gov / 250 / gov.cn / 250gov.cn \u7B49\u6B63\u5E38\u5B57\u7B26
- \u5907\u6848\u524D\u7F00\u4E3A\u4EFB\u610F\u81EA\u5B9A\u4E49\u524D\u7F00\uFF08\u5982"\u60A6ICP""ICP""\u5907\u6848"\u7B49\uFF09
- \u7F51\u7AD9\u63CF\u8FF0\u63D0\u53CA"\u865A\u62DF""\u5A31\u4E50""\u6D4B\u8BD5""\u4E2A\u4EBA""\u975E\u5546\u4E1A"\u7B49\u975E\u5546\u4E1A\u7528\u9014
- \u4EFB\u4F55\u524D\u7F00\u6587\u5B57\u4E0E\u57DF\u540D\u5B57\u7B26\u7684"\u51B2\u7A81"

\u56DE\u590D\u683C\u5F0F\uFF1A
{"compliance":"\u5408\u89C4" \u6216 "\u4E0D\u5408\u89C4","violations":[],"suggestion":"\u4E00\u53E5\u8BDD"}`;
  const userPrompt = `\u8BF7\u5BA1\u6838\u4EE5\u4E0B\u5907\u6848\u7533\u8BF7\u4FE1\u606F\uFF1A

${siteInfo}`;
  try {
    const content = await callAI(env, systemPrompt, userPrompt, 0.1, 1024);
    let result;
    try {
      const cleaned = content.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "").trim();
      result = JSON.parse(cleaned);
    } catch (parseErr) {
      console.error("[\u5185\u5BB9\u5BA1\u6838] JSON\u89E3\u6790\u5931\u8D25:", content);
      return {
        compliance: "\u9700\u4EBA\u5DE5\u590D\u6838",
        violations: ["\u5BA1\u6838\u7ED3\u679C\u89E3\u6790\u5931\u8D25\uFF0C\u9700\u4EBA\u5DE5\u590D\u6838"],
        keyInfo: {},
        securityRisks: [],
        rawResponse: content
      };
    }
    return {
      compliance: result.compliance || result["\u5408\u89C4\u6027"] || "\u9700\u4EBA\u5DE5\u590D\u6838",
      violations: result.violations || result["\u8FDD\u89C4\u8BE6\u60C5"] || [],
      keyInfo: result.keyInfo || result["\u5173\u952E\u4FE1\u606F\u63D0\u53D6"] || {},
      securityRisks: result.securityRisks || result["\u5B89\u5168\u98CE\u9669"] || [],
      suggestion: result.suggestion || result["\u5BA1\u6838\u5EFA\u8BAE"] || "",
      rawResponse: content
    };
  } catch (e) {
    console.error("[\u5185\u5BB9\u5BA1\u6838] \u5F02\u5E38:", e.message);
    return {
      compliance: "\u9700\u4EBA\u5DE5\u590D\u6838",
      violations: [`\u5BA1\u6838\u8FC7\u7A0B\u5F02\u5E38\uFF1A${e.name === "AbortError" ? "\u8BF7\u6C42\u8D85\u65F6" : e.message}`],
      keyInfo: {},
      securityRisks: [],
      rawResponse: null
    };
  }
}
__name(auditContent, "auditContent");
async function generateReviewToken(env, applicationId) {
  const token = crypto.randomUUID();
  const expiresAt = Date.now() + 7 * 24 * 60 * 60 * 1e3;
  const key = `review_token_${token}`;
  await env.DB.prepare(`
    INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
  `).bind(key, `${applicationId}:${expiresAt}`).run();
  return token;
}
__name(generateReviewToken, "generateReviewToken");
async function validateAndUseReviewToken(env, token) {
  const key = `review_token_${token}`;
  const record = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(key).first();
  if (!record) {
    return { valid: false, error: "\u94FE\u63A5\u65E0\u6548\u6216\u5DF2\u8FC7\u671F" };
  }
  const [applicationId, expiresAt] = record.value.split(":");
  if (Date.now() > Number(expiresAt)) {
    await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
    return { valid: false, error: "\u94FE\u63A5\u5DF2\u8FC7\u671F" };
  }
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
  return { valid: true, applicationId: Number(applicationId) };
}
__name(validateAndUseReviewToken, "validateAndUseReviewToken");
function getAdminUrl(env) {
  return env.ADMIN_BASE_URL || "https://icp-admin.250gov.cn";
}
__name(getAdminUrl, "getAdminUrl");
async function logAudit(env, admin, action, targetType, targetId, detail) {
  try {
    await env.DB.prepare(`
      INSERT INTO audit_logs (admin_id, admin_email, action, target_type, target_id, detail, ip, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
    `).bind(
      admin?.uid || null,
      admin?.email || "unknown",
      action,
      targetType || null,
      targetId || null,
      detail || null,
      admin?.ip || "0.0.0.0"
    ).run();
  } catch (e) {
    console.error("\u5BA1\u8BA1\u65E5\u5FD7\u5199\u5165\u5931\u8D25:", e.message);
  }
}
__name(logAudit, "logAudit");
async function getConfigMap(env) {
  const cacheKey = "cfg:all";
  try {
    const cached = await env.QUERY_CACHE.get(cacheKey);
    if (cached) return JSON.parse(cached);
  } catch {
  }
  const rows = await env.DB.prepare("SELECT key, value FROM config").all();
  const out = {};
  for (const item of rows.results || []) out[item.key] = item.value;
  try {
    await env.QUERY_CACHE.put(cacheKey, JSON.stringify(out), { expirationTtl: 300 });
  } catch {
  }
  return out;
}
__name(getConfigMap, "getConfigMap");
async function getStats(env) {
  const [users, applications, records, queries, jumps, visits] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) as count FROM users").first(),
    env.DB.prepare("SELECT COUNT(*) as count FROM icp_applications WHERE status = 'pending'").first(),
    env.DB.prepare("SELECT COUNT(*) as count FROM icp_records").first(),
    env.DB.prepare("SELECT COUNT(*) as count FROM query_logs").first(),
    env.DB.prepare("SELECT COUNT(*) as count FROM jump_logs").first(),
    env.DB.prepare("SELECT COUNT(*) as count FROM site_visits").first()
  ]);
  const now = /* @__PURE__ */ new Date();
  const weekAgo = new Date(now - 7 * 24 * 60 * 60 * 1e3);
  const formatDate = /* @__PURE__ */ __name((d) => d.toISOString().split("T")[0], "formatDate");
  const [visitsTrend, jumpsTrend] = await Promise.all([
    env.DB.prepare(`
      SELECT DATE(created_at) as d, COUNT(*) as c 
      FROM site_visits 
      WHERE created_at >= ?
      GROUP BY DATE(created_at)
      ORDER BY d
    `).bind(weekAgo.toISOString()).all(),
    env.DB.prepare(`
      SELECT DATE(created_at) as d, COUNT(*) as c 
      FROM jump_logs 
      WHERE created_at >= ?
      GROUP BY DATE(created_at)
      ORDER BY d
    `).bind(weekAgo.toISOString()).all()
  ]);
  return {
    summary: {
      users: users?.count || 0,
      pending: applications?.count || 0,
      records: records?.count || 0,
      queries: queries?.count || 0,
      jumps: jumps?.count || 0,
      visits: visits?.count || 0
    },
    trends: {
      visits: visitsTrend.results || [],
      jumps: jumpsTrend.results || []
    }
  };
}
__name(getStats, "getStats");
async function getApplications(env, status = null, sort = "time", order = "desc") {
  const orderCol = sort === "serial" ? "a.serial_no" : "a.created_at";
  const safeCol = sanitizeOrderCol(orderCol);
  const dir = sanitizeOrderDir(order);
  const sql = status ? `SELECT a.*, u.email as user_email FROM icp_applications a LEFT JOIN users u ON a.user_id = u.id WHERE a.status = ? ORDER BY ${safeCol} ${dir}` : `SELECT a.*, u.email as user_email FROM icp_applications a LEFT JOIN users u ON a.user_id = u.id ORDER BY ${safeCol} ${dir}`;
  const stmt = status ? env.DB.prepare(sql).bind(status) : env.DB.prepare(sql);
  const result = await stmt.all();
  return result.results || [];
}
__name(getApplications, "getApplications");
async function getRecords(env, sort = "serial", order = "asc") {
  const orderCol = sort === "serial" ? "r.serial_no" : "r.created_at";
  const safeCol = sanitizeOrderCol(orderCol);
  const dir = sanitizeOrderDir(order);
  const rows = await env.DB.prepare(`
    SELECT r.*, u.email as user_email
    FROM icp_records r
    LEFT JOIN users u ON r.user_id = u.id
    ORDER BY ${safeCol} ${dir}
  `).all();
  const records = rows.results || [];
  const fancyByYear = {};
  const years = [...new Set(records.map((r) => r.year).filter(Boolean))];
  await Promise.all(years.map(async (y) => {
    try {
      const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${y}`).first();
      if (row?.value) {
        const raw = JSON.parse(row.value);
        fancyByYear[y] = new Set(raw.map((s) => String(s).padStart(4, "0")));
      }
    } catch {
    }
  }));
  return records.map((r) => {
    let sn = r.serial_no;
    if (sn == null && r.record_number) {
      const m = String(r.record_number).match(/备(\d{4})(\d+)号$/i);
      if (m && Number(m[1]) === r.year) sn = m[2];
    }
    const padded = sn != null ? String(sn).padStart(4, "0") : null;
    r.fancy = !!(r.year && padded && fancyByYear[r.year]?.has(padded));
    return r;
  });
}
__name(getRecords, "getRecords");
function padSerial(num, length = 4) {
  if (num === null || num === void 0 || num === "") return "".padStart(length, "0");
  const n = Number(num);
  if (!Number.isFinite(n)) return "".padStart(length, "0");
  return String(n).padStart(length, "0");
}
__name(padSerial, "padSerial");
async function getSerialSettings(env) {
  const cfg = await getConfigMap(env);
  return {
    serialLength: Number(cfg.serialLength) || 4,
    maxSerial: Number(cfg.maxSerial) || 9999,
    yearDigits: Number(cfg.yearDigits) || 0
  };
}
__name(getSerialSettings, "getSerialSettings");
async function invalidateSerialPoolCache(env, year) {
  const baseYear = year || (/* @__PURE__ */ new Date()).getFullYear();
  const cacheKey = `occupied:${baseYear}`;
  try {
    await env.QUERY_CACHE.delete(cacheKey);
  } catch (_) {
  }
}
__name(invalidateSerialPoolCache, "invalidateSerialPoolCache");
async function getSerialPool(env, year, rangeDigit, page = 1) {
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = await getSerialSettings(env);
  const yearDigits = Number(cfg.yearDigits) || 0;
  const baseYear = year || (/* @__PURE__ */ new Date()).getFullYear();
  const pageSize = 100;
  let startSerial = 1;
  let endSerial = maxSerial;
  if (rangeDigit !== null && rangeDigit !== void 0 && rangeDigit !== "") {
    const power = serialLength - 1;
    const prefixMultiplier = Math.pow(10, power);
    startSerial = rangeDigit * prefixMultiplier;
    endSerial = Math.min(startSerial + prefixMultiplier - 1, maxSerial);
  }
  const cacheKey = `occupied:${baseYear}`;
  let usedSerials;
  let cached;
  try {
    cached = await env.QUERY_CACHE.get(cacheKey);
  } catch (_) {
  }
  if (cached) {
    usedSerials = new Set(JSON.parse(cached));
  } else {
    usedSerials = /* @__PURE__ */ new Set();
    const [used, registered] = await Promise.all([
      env.DB.prepare(`SELECT serial_no FROM icp_applications WHERE year = ? AND serial_no IS NOT NULL`).bind(baseYear).all(),
      env.DB.prepare(`SELECT serial_no FROM icp_records WHERE year = ? AND serial_no IS NOT NULL`).bind(baseYear).all()
    ]);
    for (const row of used.results || []) {
      if (row.serial_no) usedSerials.add(row.serial_no);
    }
    for (const row of registered.results || []) {
      if (row.serial_no) usedSerials.add(row.serial_no);
    }
    try {
      await env.QUERY_CACHE.put(cacheKey, JSON.stringify([...usedSerials]), { expirationTtl: 600 });
    } catch (_) {
    }
  }
  const items = [];
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(page * pageSize, maxSerial);
  for (let i = Math.max(start, startSerial); i <= Math.min(end, endSerial); i++) {
    items.push({
      serial: i,
      status: usedSerials.has(i) ? "registered" : "available",
      display: padSerial(i, serialLength)
    });
  }
  try {
    const fancyRow = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${baseYear}`).first();
    if (fancyRow?.value) {
      const fancySerials = new Set(JSON.parse(fancyRow.value).map((s) => Number(s)));
      for (const item of items) {
        if (fancySerials.has(item.serial)) {
          item.fancy = true;
        }
      }
    }
  } catch (_) {
  }
  return {
    serialLength,
    pageSize,
    totalPages: Math.ceil((endSerial - startSerial + 1) / pageSize),
    items
  };
}
__name(getSerialPool, "getSerialPool");
async function checkSerialAvailability(env, year, serialNo) {
  const { serialLength, maxSerial } = await getSerialSettings(env);
  if (serialNo < 1 || serialNo > maxSerial) {
    return { available: false, reason: `\u5E8F\u53F7\u8D85\u51FA\u8303\u56F4 1-${maxSerial}` };
  }
  const pending = await env.DB.prepare(`
    SELECT id FROM icp_applications WHERE year = ? AND serial_no = ? AND status IN ('pending', 'approved')
  `).bind(year, serialNo).first();
  if (pending) {
    return { available: false, reason: "\u8BE5\u5E8F\u53F7\u5DF2\u88AB\u7533\u8BF7" };
  }
  const registered = await env.DB.prepare(`
    SELECT id FROM icp_records WHERE year = ? AND serial_no = ?
  `).bind(year, serialNo).first();
  if (registered) {
    return { available: false, reason: "\u8BE5\u5E8F\u53F7\u5DF2\u88AB\u4F7F\u7528" };
  }
  return { available: true };
}
__name(checkSerialAvailability, "checkSerialAvailability");
async function approveApplication(env, id, skipEmptyShellCheck = false, forceConfirm = false) {
  const app = await env.DB.prepare("SELECT * FROM icp_applications WHERE id = ?").bind(id).first();
  if (!app) throw new Error("\u7533\u8BF7\u4E0D\u5B58\u5728");
  if (app.status !== "pending") throw new Error("\u53EA\u80FD\u5BA1\u6838\u5F85\u5904\u7406\u7684\u7533\u8BF7");
  if (!forceConfirm) {
    const cacheKey = `content_audit_${app.id}`;
    const cached = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(cacheKey).first();
    let auditResult = null;
    if (cached) {
      try {
        auditResult = JSON.parse(cached.value);
      } catch {
      }
    } else {
      auditResult = await auditContent(env, app);
      await env.DB.prepare(`
        INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
      `).bind(cacheKey, JSON.stringify({
        compliance: auditResult.compliance,
        violations: auditResult.violations,
        suggestion: auditResult.suggestion,
        auditedAt: Date.now()
      })).run();
    }
    if (auditResult && auditResult.compliance === "\u4E0D\u5408\u89C4") {
      const err = new Error("AI\u5BA1\u6838\u4E0D\u901A\u8FC7\uFF0C\u9700\u8981\u7BA1\u7406\u5458\u4EBA\u5DE5\u786E\u8BA4");
      err.code = "AUDIT_BLOCKED";
      err.auditResult = auditResult;
      throw err;
    }
  }
  const year = (/* @__PURE__ */ new Date()).getFullYear();
  const recordNumber = `\u60A6icp\u5907${year}${padSerial(app.serial_no)}\u53F7`;
  let emptyShellCheck = null;
  if (!skipEmptyShellCheck) {
    emptyShellCheck = await checkEmptyShellSite(env, app, recordNumber);
  }
  await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO icp_records (user_id, application_id, record_number, domain, title, description, owner, email, qq, icon_key, card_style, outer_color, inner_color, prefix, year, serial_no, approved_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'), datetime('now'))
    `).bind(
      app.user_id,
      app.id,
      recordNumber,
      // 安全转义用户输入，防止SQL注入
      escapeHtml(app.domain || ""),
      escapeHtml(app.title || ""),
      escapeHtml(app.description || ""),
      escapeHtml(app.owner || ""),
      escapeHtml(app.email || ""),
      escapeHtml(app.qq || ""),
      app.icon_key || null,
      app.card_style || "text",
      app.outer_color || "#2563EB",
      app.inner_color || "#DBEAFE",
      app.prefix || "\u60A6ICP",
      app.year || (/* @__PURE__ */ new Date()).getFullYear(),
      app.serial_no || null
    ),
    env.DB.prepare(`
        UPDATE icp_applications SET status = 'approved', record_number = ?, updated_at = datetime('now') WHERE id = ?
      `).bind(recordNumber, id)
  ]);
  await invalidateSerialPoolCache(env, app.year);
  if (env.EMAIL_WORKER_URL) {
    try {
      const cfg = await getConfigMap(env);
      const siteUrl = cfg.site_url || cfg.SITE_URL || "https://icp.250gov.cn";
      const isBadge = app.card_style === "badge";
      const outerColor = app.outer_color || "#2563EB";
      const innerColor = app.inner_color || "#DBEAFE";
      const recordUrl = `${siteUrl}/${app.year}/${padSerial(app.serial_no)}`;
      const siteLogo = cfg.site_logo || "";
      const logoHtml = siteLogo ? `<img src="${siteLogo}" alt="logo" style="height:16px;width:16px;margin-right:6px;vertical-align:middle;" />` : "";
      const icpIcon = '<img src="https://icp.250gov.cn/icon.png" style="display:inline-block;vertical-align:middle;width:1.5em;height:1.5em;margin-right:4px;" />';
      const br = cfg.border_radius || "full";
      const brMap = { none: 0, sm: 4, md: 8, lg: 12, xl: 16, full: 9999 };
      const borderRadius = brMap[br] ?? 9999;
      const embedCode = isBadge ? `<a href="${recordUrl}" target="_blank" style="display:inline-flex;align-items:center;padding:6px 12px;border-radius:${borderRadius}px;font-size:14px;font-weight:500;text-decoration:none;background-color:${innerColor};color:${outerColor};">${logoHtml}${icpIcon}${recordNumber}</a>` : `<a href="${recordUrl}" target="_blank" style="font-size:14px;font-weight:500;text-decoration:none;color:${outerColor};">${logoHtml}${icpIcon}${recordNumber}</a>`;
      const phrase = `
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto;">
          <h2 style="color: #10B981; margin-bottom: 20px;">\u{1F389} \u606D\u559C\uFF0C\u60A8\u7684\u5907\u6848\u7533\u8BF7\u5DF2\u901A\u8FC7\uFF01</h2>
          
          <div style="background: #f8fafc; border-radius: 12px; padding: 20px; margin-bottom: 20px;">
            <p style="margin: 0 0 8px 0; color: #64748b; font-size: 14px;">\u7AD9\u70B9\u540D\u79F0</p>
            <p style="margin: 0 0 16px 0; font-size: 18px; font-weight: 600; color: #1e293b;">${app.title || ""}</p>
            
            <p style="margin: 0 0 8px 0; color: #64748b; font-size: 14px;">\u7F51\u7AD9\u57DF\u540D</p>
            <p style="margin: 0 0 16px 0; font-size: 16px; color: #475569;">${app.domain || ""}</p>
            
            <p style="margin: 0 0 8px 0; color: #64748b; font-size: 14px;">\u5907\u6848\u53F7</p>
            <p style="margin: 0; font-size: 20px; font-weight: 700; color: #2563eb; font-family: monospace;"><img src="https://icp.250gov.cn/icon.png" style="display:inline-block;vertical-align:middle;width:1.5em;height:1.5em;margin-right:6px;" />${recordNumber || ""}</p>
          </div>
          
          <div style="background: #fffbeb; border: 1px solid #fbbf24; border-radius: 12px; padding: 20px; margin-bottom: 20px;">
            <h3 style="margin: 0 0 12px 0; color: #b45309; font-size: 16px;">\u{1F4CB} \u7F51\u7AD9\u5D4C\u5165\u4EE3\u7801</h3>
            <p style="margin: 0 0 12px 0; color: #78716c; font-size: 13px;">\u590D\u5236\u4EE5\u4E0B\u4EE3\u7801\uFF0C\u7C98\u8D34\u5230\u60A8\u7684\u7F51\u7AD9 HTML \u4E2D\u5373\u53EF\u663E\u793A\u5907\u6848\u6807\u8BC6\uFF1A</p>
            <pre style="background: #1f2937; color: #f9fafb; padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 12px; line-height: 1.5; margin: 0;">${escapeHtml(embedCode)}</pre>
          </div>
          
          <div style="background: #eff6ff; border-radius: 12px; padding: 20px; margin-bottom: 20px;">
            <h3 style="margin: 0 0 8px 0; color: #1d4ed8; font-size: 16px;">\u{1F517} \u5907\u6848\u67E5\u8BE2\u94FE\u63A5</h3>
            <p style="margin: 0; color: #3b82f6; font-size: 14px;">
              <a href="${recordUrl}" target="_blank" style="color: #2563eb;">${recordUrl}</a>
            </p>
          </div>
          
          <p style="color: #94a3b8; font-size: 12px; text-align: center;">
            \u6B64\u90AE\u4EF6\u7531\u60A6ICP\u7CFB\u7EDF\u81EA\u52A8\u53D1\u9001\uFF0C\u8BF7\u52FF\u56DE\u590D
          </p>
        </div>
      `;
      await sendEmail(env, app.email, "\u3010\u60A6ICP\u3011\u7533\u8BF7\u5BA1\u6838\u901A\u8FC7", phrase);
    } catch (e) {
      console.error("\u5BA1\u6838\u901A\u8FC7\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
    }
  }
  return { recordNumber, emptyShellCheck };
}
__name(approveApplication, "approveApplication");
async function rejectApplication(env, id, reason) {
  const app = await env.DB.prepare("SELECT * FROM icp_applications WHERE id = ?").bind(id).first();
  if (!app) throw new Error("\u7533\u8BF7\u4E0D\u5B58\u5728");
  if (app.status !== "pending") throw new Error("\u53EA\u80FD\u5BA1\u6838\u5F85\u5904\u7406\u7684\u7533\u8BF7");
  await env.DB.prepare(`
    UPDATE icp_applications SET status = 'rejected', reject_reason = ?, updated_at = datetime('now') WHERE id = ?
  `).bind(reason, id).run();
  await invalidateSerialPoolCache(env, app.year);
  if (env.EMAIL_WORKER_URL) {
    try {
      await sendEmail(env, app.email, "\u3010\u60A6ICP\u3011\u7533\u8BF7\u5BA1\u6838\u9A73\u56DE", `<p>\u5F88\u62B1\u6B49\uFF0C\u60A8\u7684\u5907\u6848\u7533\u8BF7\u672A\u901A\u8FC7\u3002</p><p>\u7AD9\u70B9\uFF1A${app.title || ""} (${app.domain || ""})</p><p>\u9A73\u56DE\u539F\u56E0\uFF1A${reason || "\u8D44\u6599\u4E0D\u5B8C\u6574"}</p>`);
    } catch (e) {
      console.error("\u5BA1\u6838\u9A73\u56DE\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
    }
  }
  return { success: true };
}
__name(rejectApplication, "rejectApplication");
async function body(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}
__name(body, "body");
var ZOMBIE_GRACE_DAYS = 7;
var ZOMBIE_FINAL_WARN_DAY = 3;
var ICPBADGE_GRACE_DAYS = 14;
var ICPBADGE_FINAL_WARN_DAY = 7;
async function runDailySiteReview(env) {
  const results = {
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    totalRecords: 0,
    zombieNew: 0,
    zombieWarned: 0,
    zombieDeleted: 0,
    icpBadgeNew: 0,
    icpBadgeWarned: 0,
    icpBadgeDeleted: 0,
    healthy: 0,
    errors: []
  };
  console.log("=".repeat(60));
  console.log(`[\u6BCF\u65E5\u5BA1\u67E5] \u5F00\u59CB\u6267\u884C - ${results.timestamp}`);
  console.log("=".repeat(60));
  const records = await env.DB.prepare(`
    SELECT * FROM icp_records ORDER BY created_at DESC
  `).all();
  results.totalRecords = records.results?.length || 0;
  console.log(`[\u6BCF\u65E5\u5BA1\u67E5] \u5171 ${results.totalRecords} \u6761\u5907\u6848\u8BB0\u5F55`);
  const admins = await env.DB.prepare(
    "SELECT email FROM users WHERE role = 'admin' AND status = 'active'"
  ).all();
  const adminEmails = (admins.results || []).map((a) => a.email);
  for (const record of records.results || []) {
    try {
      const domain = (record.domain || "").trim();
      const recordNumber = record.record_number || "";
      if (!domain) {
        console.log(`  \u23ED\uFE0F [${recordNumber}] \u8DF3\u8FC7\uFF1A\u65E0\u57DF\u540D`);
        continue;
      }
      const whitelistCfg = await env.DB.prepare("SELECT value FROM config WHERE key = 'review_whitelist'").first();
      const whitelist = (whitelistCfg?.value || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (whitelist.some((w) => domain.includes(w) || w.includes(domain))) {
        console.log(`  \u23ED\uFE0F [${domain}] \u767D\u540D\u5355\u8DF3\u8FC7`);
        results.healthy++;
        continue;
      }
      console.log(`
[\u5BA1\u67E5] ${record.title || domain} (${recordNumber})`);
      let isZombie = false;
      let zombieReason = "";
      let pageHtml = "";
      async function fetchPage(protocol) {
        try {
          const controller = new AbortController();
          const timeoutId = setTimeout(() => controller.abort(), 15e3);
          const resp = await fetch(`${protocol}://${domain}`, {
            method: "GET",
            signal: controller.signal,
            redirect: "follow",
            headers: { "User-Agent": "YueICP-DailyReview/1.0" }
          });
          clearTimeout(timeoutId);
          if (resp.ok || resp.status === 301 || resp.status === 302) {
            return { html: await resp.text(), status: resp.status };
          }
          return { html: "", status: resp.status };
        } catch (e) {
          return { html: "", error: e };
        }
      }
      __name(fetchPage, "fetchPage");
      let result = await fetchPage("https");
      if (result.html) {
        pageHtml = result.html;
      } else {
        result = await fetchPage("http");
        if (result.html) {
          pageHtml = result.html;
        } else {
          isZombie = true;
          zombieReason = result.error ? result.error.name === "AbortError" ? "\u8BBF\u95EE\u8D85\u65F6(15s)" : result.error.message.substring(0, 80) : `HTTP ${result.status}`;
        }
      }
      let missingBadge = false;
      let aiFilingResult = null;
      if (!isZombie) {
        try {
          const url = domain.startsWith("http://") || domain.startsWith("https://") ? domain : `https://${domain}`;
          const { htmlContent, extraContent, isSPA, error } = await fetchSiteContent(url, recordNumber);
          if (error) {
            missingBadge = true;
            console.log(`  \u26A0\uFE0F \u6302\u8F7D\u68C0\u6D4B\u83B7\u53D6\u5185\u5BB9\u5931\u8D25: ${error}`);
          } else {
            const safeRecordNumber = (recordNumber || "").replace(/[<>]/g, "");
            const siteType = isSPA ? "\u8BE5\u7F51\u7AD9\u662F\u5355\u9875\u5E94\u7528\uFF08SPA\uFF09\uFF0C\u5185\u5BB9\u901A\u8FC7 JavaScript \u52A8\u6001\u6E32\u67D3\u3002" : "\u8BE5\u7F51\u7AD9\u662F\u4F20\u7EDF HTML \u7F51\u7AD9\u3002";
            const systemPrompt = `\u4F60\u662F ICP \u5907\u6848\u5BA1\u6838\u52A9\u624B\uFF0C\u4E13\u95E8\u8D1F\u8D23\u68C0\u67E5\u7F51\u7AD9\u662F\u5426\u5C55\u793A\u4E86\u5BF9\u5E94\u7684 ICP \u5907\u6848\u53F7\u3002

\u5907\u6848\u53F7\uFF1A${safeRecordNumber}

\u4EFB\u52A1\uFF1A\u5206\u6790\u63D0\u4F9B\u7684\u6240\u6709\u5185\u5BB9\uFF08HTML\u3001JS Bundle\u3001API \u54CD\u5E94\uFF09\uFF0C\u5224\u65AD\u8BE5\u5907\u6848\u53F7\u662F\u5426\u5728\u7F51\u7AD9\u9875\u9762\u4E0A\u53EF\u89C1\u5C55\u793A\u3002

${siteType}
\u5BF9\u4E8E SPA \u7F51\u7AD9\uFF1A
- \u5982\u679C\u539F\u59CB HTML \u4E3A\u7A7A\u58F3\u4F46 JS Bundle \u6216 API \u54CD\u5E94\u4E2D\u5305\u542B\u5907\u6848\u53F7\uFF0C\u8BF4\u660E\u9875\u9762\u6E32\u67D3\u540E\u80FD\u663E\u793A\u5907\u6848\u53F7
- \u6CE8\u610F\u5907\u6848\u53F7\u53EF\u80FD\u4EE5\u4E0D\u540C\u683C\u5F0F\u51FA\u73B0\uFF08\u5982"\u60A6ICP\u5907XXXXXX\u53F7""ICP\u5907XXXXXX\u53F7""\u5907XXXXXX\u53F7"\u7B49\uFF09

\u975E SPA \u7F51\u7AD9\u76F4\u63A5\u5728 HTML \u4E2D\u67E5\u627E\u5373\u53EF\u3002

\u53EA\u8FD4\u56DE JSON \u683C\u5F0F\uFF08\u4E0D\u8981 markdown \u4EE3\u7801\u5757\uFF09\uFF1A
{"found":true\u6216false,"summary":"\u4E00\u53E5\u8BDD\u8BF4\u660E"}`;
            const userPrompt = `\u57DF\u540D\uFF1A${domain}
\u5907\u6848\u53F7\uFF1A${safeRecordNumber}

== \u7F51\u7AD9 HTML \u5185\u5BB9 ==
${htmlContent}
${extraContent ? `
== SPA \u9644\u52A0\u5185\u5BB9 ==
${extraContent}` : ""}`;
            const content = await callAI(env, systemPrompt, userPrompt, 0.1, 256);
            let result2;
            try {
              const cleaned = content.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "").trim();
              result2 = JSON.parse(cleaned);
            } catch (parseErr) {
              console.error("[\u6BCF\u65E5\u5BA1\u67E5-AI\u6302\u8F7D\u68C0\u6D4B] JSON\u89E3\u6790\u5931\u8D25:", content);
              const foundInHtml = htmlContent.includes(safeRecordNumber);
              result2 = { found: foundInHtml, summary: foundInHtml ? "\u7B80\u5355\u5339\u914D\u627E\u5230" : "AI\u89E3\u6790\u5931\u8D25\uFF0C\u7B80\u5355\u5339\u914D\u672A\u627E\u5230" };
            }
            aiFilingResult = result2;
            missingBadge = result2.found !== true;
          }
        } catch (e) {
          console.error(`  \u274C \u6302\u8F7D\u68C0\u6D4BAI\u5F02\u5E38: ${e.message}`);
          missingBadge = true;
        }
      }
      if (isZombie) {
        await handleZombiePenalty(env, record, zombieReason, adminEmails, results);
        await clearReviewRecord(env, record.id, "icpbadge");
        console.log(`  \u{1F480} \u50F5\u5C38\u7F51\u7AD9: ${zombieReason}`);
      }
      if (missingBadge && !isZombie) {
        await handleIcpBadgePenalty(env, record, adminEmails, results);
        console.log(`  \u{1F3F7}\uFE0F \u672A\u6302\u8F7D\u5907\u6848\u53F7`);
      }
      if (!isZombie) {
        await clearReviewRecord(env, record.id, "zombie");
      }
      if (!missingBadge) {
        await clearReviewRecord(env, record.id, "icpbadge");
      }
      if (!isZombie && !missingBadge) {
        results.healthy++;
        console.log(`  \u2705 \u6B63\u5E38`);
      }
    } catch (e) {
      console.error(`  \u274C \u5BA1\u67E5\u51FA\u9519: ${e.message}`);
      results.errors.push({ recordId: record.id, recordNumber: record.record_number, error: e.message });
    }
  }
  console.log("\n" + "=".repeat(60));
  console.log("[\u6BCF\u65E5\u5BA1\u67E5] \u6267\u884C\u5B8C\u6210");
  console.log(`  \u603B\u8BB0\u5F55: ${results.totalRecords} | \u6B63\u5E38: ${results.healthy} | \u50F5\u5C38\u65B0\u589E: ${results.zombieNew} | \u50F5\u5C38\u9884\u8B66: ${results.zombieWarned} | \u50F5\u5C38\u5220\u9664: ${results.zombieDeleted}`);
  console.log(`  \u5907\u6848\u53F7\u7F3A\u5931\u65B0\u589E: ${results.icpBadgeNew} | \u9884\u8B66: ${results.icpBadgeWarned} | \u5220\u9664: ${results.icpBadgeDeleted} | \u9519\u8BEF: ${results.errors.length}`);
  console.log("=".repeat(60));
  try {
    console.log("\n[\u6BCF\u65E5\u5BA1\u67E5] \u8054\u52A8\u6267\u884C\u7A7A\u58F3\u68C0\u6D4B...");
    const esResults = await runAutomatedEmptyShellCheck(env);
    results.emptyShellCheck = esResults;
  } catch (e) {
    console.error(`[\u6BCF\u65E5\u5BA1\u67E5] \u7A7A\u58F3\u68C0\u6D4B\u8054\u52A8\u5931\u8D25: ${e.message}`);
  }
  return results;
}
__name(runDailySiteReview, "runDailySiteReview");
async function handleZombiePenalty(env, record, reason, adminEmails, results) {
  const firstKey = `daily_review_zombie_${record.id}`;
  const existing = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(firstKey).first();
  const now = Date.now();
  if (!existing) {
    await env.DB.prepare(`
      INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
    `).bind(firstKey, String(now)).run();
    await sendReviewWarningEmail(env, record, "zombie_new", reason, 1, ZOMBIE_GRACE_DAYS, adminEmails);
    results.zombieNew++;
    console.log(`  \u{1F4E7} \u50F5\u5C38\u9996\u6B21\u8B66\u544A\u5DF2\u53D1\u9001 (\u57DF\u540D: ${record.domain})`);
  } else {
    const firstDetected = Number(existing.value);
    const days = Math.floor((now - firstDetected) / (24 * 60 * 60 * 1e3));
    if (days >= ZOMBIE_GRACE_DAYS) {
      await clearReviewRecord(env, record.id, "zombie");
      for (const email of adminEmails) {
        await sendReviewDeletionEmail(env, record, "zombie_deleted_admin", reason, days, email);
      }
      results.zombieDeleted++;
      console.log(`  \u{1F4E7} \u50F5\u5C38\u8D85\u671F\u901A\u77E5\u5DF2\u53D1\u7BA1\u7406\u5458 (\u6301\u7EED${days}\u5929)`);
    } else if (days >= ZOMBIE_FINAL_WARN_DAY && days < ZOMBIE_GRACE_DAYS) {
      const warnedKey = `daily_review_zombie_final_${record.id}`;
      const today = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
      const warnedToday = await env.DB.prepare(
        "SELECT value FROM config WHERE key = ?"
      ).bind(warnedKey).first();
      if (!warnedToday || warnedToday.value !== today) {
        await env.DB.prepare(`
          INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
          ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
        `).bind(warnedKey, today).run();
        await sendReviewWarningEmail(env, record, "zombie_final", reason, days, ZOMBIE_GRACE_DAYS, adminEmails);
        results.zombieWarned++;
        console.log(`  \u{1F4E7} \u50F5\u5C38\u6700\u7EC8\u8B66\u544A (${days}\u5929/${ZOMBIE_GRACE_DAYS}\u5929\u671F\u9650)`);
      }
    }
  }
}
__name(handleZombiePenalty, "handleZombiePenalty");
async function handleIcpBadgePenalty(env, record, adminEmails, results) {
  const firstKey = `daily_review_icpbadge_${record.id}`;
  const existing = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(firstKey).first();
  const now = Date.now();
  if (!existing) {
    await env.DB.prepare(`
      INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
    `).bind(firstKey, String(now)).run();
    await sendReviewWarningEmail(env, record, "icpbadge_new", "\u9875\u9762\u672A\u627E\u5230\u5907\u6848\u53F7", 1, ICPBADGE_GRACE_DAYS, adminEmails);
    results.icpBadgeNew++;
    console.log(`  \u{1F4E7} \u5907\u6848\u53F7\u7F3A\u5931\u9996\u6B21\u8B66\u544A (\u57DF\u540D: ${record.domain})`);
  } else {
    const firstDetected = Number(existing.value);
    const days = Math.floor((now - firstDetected) / (24 * 60 * 60 * 1e3));
    if (days >= ICPBADGE_GRACE_DAYS) {
      await clearReviewRecord(env, record.id, "icpbadge");
      for (const email of adminEmails) {
        await sendReviewDeletionEmail(env, record, "icpbadge_deleted_admin", "\u9875\u9762\u672A\u6302\u8F7D\u5907\u6848\u53F7", days, email);
      }
      results.icpBadgeDeleted++;
      console.log(`  \u{1F4E7} \u5907\u6848\u53F7\u7F3A\u5931\u8D85\u671F\u901A\u77E5\u5DF2\u53D1\u7BA1\u7406\u5458 (\u6301\u7EED${days}\u5929)`);
    } else if (days >= ICPBADGE_FINAL_WARN_DAY && days < ICPBADGE_GRACE_DAYS) {
      const warnedKey = `daily_review_icpbadge_final_${record.id}`;
      const today = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
      const warnedToday = await env.DB.prepare(
        "SELECT value FROM config WHERE key = ?"
      ).bind(warnedKey).first();
      if (!warnedToday || warnedToday.value !== today) {
        await env.DB.prepare(`
          INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
          ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
        `).bind(warnedKey, today).run();
        await sendReviewWarningEmail(env, record, "icpbadge_final", "\u9875\u9762\u672A\u6302\u8F7D\u5907\u6848\u53F7", days, ICPBADGE_GRACE_DAYS, adminEmails);
        results.icpBadgeWarned++;
        console.log(`  \u{1F4E7} \u5907\u6848\u53F7\u7F3A\u5931\u6700\u7EC8\u8B66\u544A (${days}\u5929/${ICPBADGE_GRACE_DAYS}\u5929\u671F\u9650)`);
      }
    }
  }
}
__name(handleIcpBadgePenalty, "handleIcpBadgePenalty");
async function clearReviewRecord(env, recordId, type) {
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`daily_review_${type}_${recordId}`).run();
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`daily_review_${type}_final_${recordId}`).run();
}
__name(clearReviewRecord, "clearReviewRecord");
async function deleteRecordAndFreeSerial(env, record) {
  if (!record) return;
  await env.DB.prepare("DELETE FROM icp_records WHERE id = ?").bind(record.id).run();
  if (record.application_id) {
    await env.DB.prepare("UPDATE icp_applications SET status = 'cancelled', updated_at = datetime('now') WHERE id = ?").bind(record.application_id).run();
  }
  if (record.year && record.serial_no != null) {
    await env.DB.prepare(
      "UPDATE icp_applications SET status = 'cancelled', updated_at = datetime('now') WHERE year = ? AND serial_no = ? AND status = 'approved'"
    ).bind(record.year, record.serial_no).run();
  }
  await invalidateSerialPoolCache(env, record.year);
}
__name(deleteRecordAndFreeSerial, "deleteRecordAndFreeSerial");
async function sendReviewWarningEmail(env, record, type, reason, days, graceDays, adminEmails = []) {
  if (!env.EMAIL_WORKER_URL) return;
  const typeLabels = {
    zombie_new: { icon: "\u{1F480}", title: "\u50F5\u5C38\u7F51\u7AD9\u8B66\u544A", color: "#DC2626" },
    zombie_final: { icon: "\u26A0\uFE0F", title: "\u50F5\u5C38\u7F51\u7AD9\u6700\u540E\u901A\u7252", color: "#991B1B" },
    icpbadge_new: { icon: "\u{1F3F7}\uFE0F", title: "\u5907\u6848\u53F7\u672A\u6302\u8F7D\u8B66\u544A", color: "#D97706" },
    icpbadge_final: { icon: "\u{1F6A8}", title: "\u5907\u6848\u53F7\u7F3A\u5931\u6700\u540E\u901A\u7252", color: "#92400E" }
  };
  const label = typeLabels[type] || { icon: "\u26A0\uFE0F", title: "\u7AD9\u70B9\u8FDD\u89C4\u8B66\u544A", color: "#DC2626" };
  const domain = record.domain || "";
  const title = record.title || domain;
  const recordNumber = record.record_number || "";
  const owner = record.owner || "";
  const email = record.email || "";
  const phrase = `
<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:600px;margin:0 auto;">
  <h2 style="color:${label.color};margin-bottom:20px;">${label.icon} ${label.title}</h2>
  
  <div style="background:#fef2f2;border:1px solid #fecaca;border-radius:12px;padding:20px;margin-bottom:20px;">
    <h3 style="margin:0 0 12px 0;color:#991b1b;font-size:16px;">\u{1F4CB} \u5907\u6848\u4FE1\u606F</h3>
    <table style="width:100%;border-collapse:collapse;">
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;width:80px;">\u5907\u6848\u53F7</td><td style="padding:6px 0;font-size:14px;font-weight:600;color:#1e293b;"><img src="https://icp.250gov.cn/icon.png" style="display:inline-block;vertical-align:middle;width:1.5em;height:1.5em;margin-right:4px;" />${escapeHtml(recordNumber)}</td></tr>
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;">\u7AD9\u70B9\u540D\u79F0</td><td style="padding:6px 0;font-size:14px;color:#1e293b;">${escapeHtml(title)}</td></tr>
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;">\u57DF\u540D</td><td style="padding:6px 0;font-size:14px;color:#1e293b;">${escapeHtml(domain)}</td></tr>
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;">\u8D1F\u8D23\u4EBA</td><td style="padding:6px 0;font-size:14px;color:#1e293b;">${escapeHtml(owner)}</td></tr>
    </table>
  </div>

  <div style="background:#fffbeb;border:1px solid #fde68a;border-radius:12px;padding:20px;margin-bottom:20px;">
    <h3 style="margin:0 0 12px 0;color:#92400e;font-size:16px;">\u{1F50D} \u68C0\u6D4B\u5230\u7684\u95EE\u9898</h3>
    <p style="margin:0;color:#78350f;font-size:14px;line-height:1.6;">${escapeHtml(reason)}</p>
    <p style="margin:8px 0 0 0;color:#78350f;font-size:14px;">\u5DF2\u6301\u7EED <strong>${days}</strong> \u5929</p>
  </div>

  <div style="background:#eff6ff;border-radius:12px;padding:20px;margin-bottom:20px;">
    <h3 style="margin:0 0 12px 0;color:#1e40af;font-size:16px;">\u{1F4CC} \u6574\u6539\u8981\u6C42</h3>
    <p style="margin:0;color:#1e3a8a;font-size:14px;line-height:1.6;">
      \u8BF7\u5728 <strong>${graceDays} \u5929\u5185</strong>\u5B8C\u6210\u6574\u6539\u3002\u5982\u5728\u6574\u6539\u671F\u9650\u5C4A\u6EE1\u540E\u4ECD\u672A\u8FBE\u6807\uFF0C\u8BE5\u5907\u6848\u5C06\u88AB<strong style="color:#DC2626;">\u81EA\u52A8\u5220\u9664</strong>\u3002
    </p>
    <p style="margin:12px 0 0 0;color:#dc2626;font-size:14px;font-weight:600;">
      \u5DF2\u6301\u7EED ${days} \u5929\uFF0C\u5269\u4F59 ${Math.max(0, graceDays - days)} \u5929
    </p>
  </div>

  <p style="color:#94a3b8;font-size:12px;text-align:center;">\u6B64\u90AE\u4EF6\u7531\u60A6ICP\u7CFB\u7EDF\u81EA\u52A8\u53D1\u9001\uFF0C\u8BF7\u52FF\u56DE\u590D</p>
</div>`.trim();
  try {
    const recipient = email || adminEmails[0] || "";
    if (!recipient) {
      console.log(`  [\u90AE\u4EF6] \u8DF3\u8FC7\uFF1A\u7AD9\u957F\u548C\u7BA1\u7406\u5458\u5747\u65E0\u90AE\u7BB1`);
      return;
    }
    await sendEmail(env, recipient, `\u3010\u60A6ICP\u3011${label.title} - ${title}`, phrase).catch(() => {
    });
    console.log(`  [\u90AE\u4EF6] \u8B66\u544A\u5DF2\u53D1\u9001: ${recipient}`);
  } catch (e) {
    console.error(`  [\u90AE\u4EF6] \u53D1\u9001\u5931\u8D25: ${e.message}`);
  }
}
__name(sendReviewWarningEmail, "sendReviewWarningEmail");
async function sendReviewDeletionEmail(env, record, type, reason, days, overrideEmail) {
  if (!env.EMAIL_WORKER_URL) return;
  const isAdmin = type.endsWith("_admin");
  const domain = record.domain || "";
  const title = record.title || domain;
  const recordNumber = record.record_number || "";
  const phrase = `
<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:600px;margin:0 auto;">
  <h2 style="color:#DC2626;margin-bottom:20px;">\u{1F5D1}\uFE0F \u5907\u6848\u5DF2\u88AB\u81EA\u52A8\u5220\u9664</h2>

  <div style="background:#fef2f2;border:1px solid #fecaca;border-radius:12px;padding:20px;margin-bottom:20px;">
    <h3 style="margin:0 0 12px 0;color:#991b1b;font-size:16px;">\u{1F4CB} \u5DF2\u5220\u9664\u7684\u5907\u6848</h3>
    <table style="width:100%;border-collapse:collapse;">
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;width:80px;">\u5907\u6848\u53F7</td><td style="padding:6px 0;font-size:14px;font-weight:600;color:#1e293b;"><img src="https://icp.250gov.cn/icon.png" style="display:inline-block;vertical-align:middle;width:1.5em;height:1.5em;margin-right:4px;" />${escapeHtml(recordNumber)}</td></tr>
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;">\u7AD9\u70B9\u540D\u79F0</td><td style="padding:6px 0;font-size:14px;color:#1e293b;">${escapeHtml(title)}</td></tr>
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;">\u57DF\u540D</td><td style="padding:6px 0;font-size:14px;color:#1e293b;">${escapeHtml(domain)}</td></tr>
      <tr><td style="padding:6px 0;color:#64748b;font-size:14px;">\u8D1F\u8D23\u4EBA</td><td style="padding:6px 0;font-size:14px;color:#1e293b;">${escapeHtml(record.owner || "")}</td></tr>
    </table>
  </div>

  <div style="background:#fffbeb;border:1px solid #fde68a;border-radius:12px;padding:20px;margin-bottom:20px;">
    <h3 style="margin:0 0 12px 0;color:#92400e;font-size:16px;">\u{1F50D} \u5220\u9664\u539F\u56E0</h3>
    <p style="margin:0 0 8px 0;color:#78350f;font-size:14px;">\u81EA ${days} \u5929\u524D\u9996\u6B21\u68C0\u6D4B\u5230\u8FDD\u89C4\uFF1A${escapeHtml(reason)}</p>
    <p style="margin:0;color:#78350f;font-size:14px;">\u6574\u6539\u671F\u9650\u5C4A\u6EE1\u4ECD\u672A\u8FBE\u6807\uFF0C\u7CFB\u7EDF\u5DF2\u81EA\u52A8\u5220\u9664\u8BE5\u5907\u6848\u8BB0\u5F55\u3002</p>
  </div>

  ${isAdmin ? '<p style="color:#64748b;font-size:14px;">\u6B64\u901A\u77E5\u53D1\u9001\u7ED9\u7BA1\u7406\u5458\u4EE5\u4E86\u89E3\u5907\u6848\u5220\u9664\u60C5\u51B5\u3002</p>' : `
  <p style="color:#64748b;font-size:14px;line-height:1.6;">\u5982\u9700\u6062\u590D\u5907\u6848\uFF0C\u8BF7\u91CD\u65B0\u63D0\u4EA4\u7533\u8BF7\u5E76\u786E\u4FDD\u7F51\u7AD9\u5408\u89C4\u3002</p>`}

  <p style="color:#94a3b8;font-size:12px;text-align:center;margin-top:20px;">\u6B64\u90AE\u4EF6\u7531\u60A6ICP\u7CFB\u7EDF\u81EA\u52A8\u53D1\u9001\uFF0C\u8BF7\u52FF\u56DE\u590D</p>
</div>`.trim();
  const recipient = overrideEmail || record.email || "";
  if (!recipient) return;
  try {
    await sendEmail(env, recipient, `\u3010\u60A6ICP\u3011\u5907\u6848\u5DF2\u5220\u9664 - ${title}`, phrase).catch(() => {
    });
    console.log(`  [\u90AE\u4EF6] \u5220\u9664\u901A\u77E5\u5DF2\u53D1\u9001: ${recipient}`);
  } catch (e) {
    console.error(`  [\u90AE\u4EF6] \u53D1\u9001\u5931\u8D25: ${e.message}`);
  }
}
__name(sendReviewDeletionEmail, "sendReviewDeletionEmail");
var worker_default = {
  async scheduled(event, env) {
    console.log(`[\u5B9A\u65F6\u4EFB\u52A1] \u89E6\u53D1\u65F6\u95F4: ${(/* @__PURE__ */ new Date()).toISOString()}`);
    try {
      const results = await runDailySiteReview(env);
      console.log(`[\u5B9A\u65F6\u4EFB\u52A1] \u6267\u884C\u5B8C\u6210:`, JSON.stringify(results));
    } catch (e) {
      console.error(`[\u5B9A\u65F6\u4EFB\u52A1] \u6267\u884C\u5931\u8D25:`, e.message);
    }
  },
  async fetch(request, env) {
    if (request.method === "OPTIONS") return ok({}, 200, getAllowedOrigin(request));
    try {
      const url = new URL(request.url);
      if (isHealthCheck(url.pathname)) {
        return ok({ status: "ok", timestamp: Date.now() });
      }
      if (request.method === "POST" && url.pathname === "/api/auth/slider-verify") {
        const b = await body(request);
        const { action, token, x, y, trail, time } = b || {};
        const ip2 = request.headers.get("cf-connecting-ip") || "unknown";
        if (action === "init") {
          const targetX = 150 + Math.floor(Math.random() * 100);
          const signedToken = await generateSliderToken(env, targetX, ip2);
          return ok({ token: signedToken, targetX });
        }
        if (action === "verify") {
          const ok2 = await verifySlider(env, { x, y, trail, time, token }, ip2);
          if (!ok2) return json({ ok: false, message: "\u6ED1\u52A8\u9A8C\u8BC1\u5931\u8D25\uFF0C\u8BF7\u91CD\u8BD5" }, 200);
          return ok({ verified: true });
        }
        return fail("\u65E0\u6548\u7684\u64CD\u4F5C", 400);
      }
      if (request.method === "POST" && url.pathname === "/api/auth/send-code") {
        const b = await body(request);
        const { email, sliderData } = b || {};
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return fail("\u8BF7\u8F93\u5165\u6709\u6548\u7684\u90AE\u7BB1\u5730\u5740", 400);
        }
        const ip2 = request.headers.get("cf-connecting-ip") || "0.0.0.0";
        if (sliderData) {
          const sliderOk = await verifySlider(env, sliderData, ip2);
          if (!sliderOk) return json({ ok: false, message: "\u6ED1\u52A8\u9A8C\u8BC1\u5931\u8D25\uFF0C\u8BF7\u91CD\u8BD5" }, 200);
        } else {
          const captchaOk = await verifyTurnstile(env, null, ip2);
          if (!captchaOk) return fail("\u4EBA\u673A\u9A8C\u8BC1\u5931\u8D25\uFF0C\u8BF7\u91CD\u8BD5", 400);
        }
        const pass2 = await checkRateLimit(env, `send_code:${ip2}`, 5, 60);
        if (!pass2) return fail("\u53D1\u9001\u8FC7\u4E8E\u9891\u7E41\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5", 429);
        try {
          const result = await sendVerificationCode(env, email, ip2);
          return ok(result);
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/auth/verify-code") {
        const b = await body(request);
        const { email, code } = b || {};
        if (!email || !code) {
          return fail("\u90AE\u7BB1\u548C\u9A8C\u8BC1\u7801\u4E0D\u80FD\u4E3A\u7A7A", 400);
        }
        try {
          const result = await verifyCode(env, email, code);
          return ok(result);
        } catch (e) {
          return fail(e.message, 400);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/public/apply") {
        const b = await body(request);
        try {
          const result = await createPublicApplication(env, b);
          return ok(result, 201);
        } catch (e) {
          return fail(e.message, 400);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/public/apply-by-key") {
        const b = await body(request);
        const apiKey = String(b.api_key || "").trim();
        if (!apiKey) return fail("\u7F3A\u5C11 api_key");
        const keyHash = await hashApiKey(apiKey);
        const keyRow = await env.DB.prepare(
          "SELECT id, allowed_domains, allowed_ips, rate_limit FROM api_keys WHERE key = ? AND status = 'active'"
        ).bind(keyHash).first();
        if (!keyRow) return fail("API Key \u65E0\u6548\u6216\u5DF2\u7981\u7528", 403);
        const origin = request.headers.get("origin") || request.headers.get("referer") || "";
        const ip2 = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
        const domains = (keyRow.allowed_domains || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
        const ips = (keyRow.allowed_ips || "").split(",").map((s) => s.trim()).filter(Boolean);
        if (domains.length > 0 || ips.length > 0) {
          let ok2 = false;
          if (domains.length > 0 && origin) {
            try {
              const host = new URL(origin).hostname.toLowerCase();
              if (domains.some((d) => host === d || host.endsWith("." + d))) ok2 = true;
            } catch {
            }
          }
          if (!ok2 && ips.length > 0 && ip2) {
            if (ips.some((i) => ip2 === i || ip2.startsWith(i))) ok2 = true;
          }
          if (!ok2) return fail("\u8BE5 API Key \u672A\u88AB\u6388\u6743\u4ECE\u5F53\u524D\u57DF\u540D/IP \u8C03\u7528", 403);
        }
        const { domain, title, description, owner, email, qq, siteAvatar, year, serialNo } = b;
        const errors = [];
        if (!domain || !domain.trim()) errors.push("\u7F3A\u5C11\u5FC5\u586B\u5B57\u6BB5: domain");
        if (!title || !title.trim()) errors.push("\u7F3A\u5C11\u5FC5\u586B\u5B57\u6BB5: title");
        if (domain && domain.includes("http://") || domain && domain.includes("https://")) errors.push("\u57DF\u540D\u4E0D\u80FD\u5305\u542B http:// \u6216 https://");
        if (domain && !domain.includes(".")) errors.push("\u57DF\u540D\u5FC5\u987B\u5305\u542B\u70B9(.)");
        if (qq && !/^\d{5,12}$/.test(qq)) errors.push("QQ\u53F7\u7801\u683C\u5F0F\u4E0D\u6B63\u786E");
        if (!serialNo && serialNo !== 0) errors.push("\u8BF7\u5148\u9009\u62E9\u4E00\u4E2A\u5907\u6848\u53F7");
        if (errors.length > 0) return fail(errors.join("\uFF1B"), 400);
        const checkResult = await checkSerialAvailability(env, year || (/* @__PURE__ */ new Date()).getFullYear(), Number(serialNo));
        if (!checkResult.available) return fail(`\u5E8F\u53F7\u4E0D\u53EF\u7528: ${checkResult.reason}`, 400);
        const finalOwner = owner || "\u672A\u586B\u5199";
        const finalEmail = email || "unknown@qq.com";
        const finalQq = qq || "";
        try {
          const existing = await env.DB.prepare(
            "SELECT id FROM icp_applications WHERE year = ? AND serial_no = ? AND status IN (?, ?)"
          ).bind(year || (/* @__PURE__ */ new Date()).getFullYear(), Number(serialNo), "cancelled", "rejected").first();
          let applicationId;
          if (existing) {
            await env.DB.prepare(`
              UPDATE icp_applications SET
                user_id = 0, domain = ?, title = ?, description = ?, owner = ?, email = ?, qq = ?,
                site_avatar = ?, year = ?, serial_no = ?, status = 'pending', reject_reason = NULL,
                updated_at = datetime('now')
              WHERE id = ?
            `).bind(
              domain,
              title,
              description || "",
              finalOwner,
              finalEmail,
              finalQq || null,
              siteAvatar || null,
              year || (/* @__PURE__ */ new Date()).getFullYear(),
              Number(serialNo),
              existing.id
            ).run();
            applicationId = existing.id;
          } else {
            const result = await env.DB.prepare(`
              INSERT INTO icp_applications
                (user_id, domain, title, description, owner, email, qq, site_avatar,
                 year, serial_no, icon_key, card_style, outer_color, inner_color,
                 prefix, status, created_at, updated_at)
              VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'text', '#2563EB', '#DBEAFE', '\u60A6ICP', 'pending', datetime('now'), datetime('now'))
            `).bind(
              domain,
              title,
              description || "",
              finalOwner,
              finalEmail,
              finalQq || null,
              siteAvatar || null,
              year || (/* @__PURE__ */ new Date()).getFullYear(),
              Number(serialNo),
              null
            ).run();
            applicationId = result.meta?.last_row_id;
          }
          await invalidateSerialPoolCache(env, year);
          return ok({ id: applicationId, message: "\u7533\u8BF7\u63D0\u4EA4\u6210\u529F" }, 201);
        } catch (e) {
          return fail(e.message, 400);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/public/serial-pool") {
        const year = Number(url.searchParams.get("year") || (/* @__PURE__ */ new Date()).getFullYear());
        const rangeDigit = url.searchParams.get("rangeDigit");
        const page = Number(url.searchParams.get("page") || 1);
        try {
          const data = await getSerialPool(env, year, rangeDigit === null ? null : Number(rangeDigit), page);
          return ok(data);
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/public/serial-prefixes") {
        const year = Number(url.searchParams.get("year") || (/* @__PURE__ */ new Date()).getFullYear());
        try {
          const { serialLength } = await getSerialSettings(env);
          const prefixes = [];
          for (let i = 0; i < 10; i++) {
            const power = serialLength - 1;
            const startSerial = i * Math.pow(10, power);
            const endSerial = Math.min(startSerial + Math.pow(10, power) - 1, await getSerialSettings(env).then((s) => s.maxSerial));
            const count = await env.DB.prepare(`
              SELECT COUNT(*) as c FROM icp_applications WHERE year = ? AND serial_no >= ? AND serial_no <= ?
            `).bind(year, startSerial, endSerial).first();
            const registered = await env.DB.prepare(`
              SELECT COUNT(*) as c FROM icp_records WHERE year = ? AND serial_no >= ? AND serial_no <= ?
            `).bind(year, startSerial, endSerial).first();
            const total = Math.pow(10, power);
            const used = (count?.c || 0) + (registered?.c || 0);
            const isFull = used >= total;
            prefixes.push({
              digit: i,
              label: String(i),
              total,
              used,
              isFull,
              ratio: total > 0 ? Math.round(used / total * 100) : 0
            });
          }
          return ok({ prefixes, serialLength });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/public/serial-check") {
        const year = Number(url.searchParams.get("year") || (/* @__PURE__ */ new Date()).getFullYear());
        const serialNo = Number(url.searchParams.get("serialNo"));
        if (!Number.isInteger(year) || !Number.isInteger(serialNo)) {
          return fail("\u53C2\u6570\u9519\u8BEF\uFF1Ayear \u548C serialNo \u5FC5\u987B\u4E3A\u6574\u6570");
        }
        try {
          const result = await checkSerialAvailability(env, year, serialNo);
          return ok(result);
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/public/records/verify-code") {
        const b = await body(request);
        const email = String(b.email || "").trim().toLowerCase();
        const code = String(b.code || "").trim();
        if (!email || !code) return fail("\u90AE\u7BB1\u548C\u9A8C\u8BC1\u7801\u4E0D\u80FD\u4E3A\u7A7A");
        try {
          const result = await verifyEmailCode(env, email, code);
          return ok(result);
        } catch (e) {
          return fail(e.message, 401);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/public/records/lookup") {
        const b = await body(request);
        const email = String(b.email || "").trim().toLowerCase();
        const code = String(b.code || "").trim();
        if (!email || !code) return fail("\u90AE\u7BB1\u548C\u9A8C\u8BC1\u7801\u4E0D\u80FD\u4E3A\u7A7A");
        const key = `verify_code_${email}`;
        const codeRecord = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(key).first();
        if (!codeRecord) {
          return fail("\u9A8C\u8BC1\u7801\u4E0D\u5B58\u5728\u6216\u5DF2\u8FC7\u671F", 401);
        }
        const [storedCode, expiresAt] = codeRecord.value.split(":");
        if (Date.now() > Number(expiresAt)) {
          await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
          return fail("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F", 401);
        }
        if (code !== storedCode) {
          return fail("\u9A8C\u8BC1\u7801\u9519\u8BEF", 401);
        }
        await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
        const records = await env.DB.prepare(`
          SELECT r.id, r.record_number, r.domain, r.title, r.description, r.owner, r.icon_key,
                 r.card_style, r.outer_color, r.inner_color, r.prefix, r.year, r.serial_no,
                 r.created_at, r.approved_at
          FROM icp_records r
          LEFT JOIN icp_applications a ON r.application_id = a.id
          WHERE r.email = ? OR a.email = ?
          ORDER BY r.created_at DESC
        `).bind(email, email).all();
        const list = records.results || [];
        for (const rec of list) {
          if (rec.year != null) {
            let sn = rec.serial_no;
            if (sn == null && rec.record_number) {
              const m = String(rec.record_number).match(/备(\d{4})(\d+)号$/i);
              if (m && Number(m[1]) === rec.year) sn = m[2];
            }
            if (sn != null) {
              try {
                const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${rec.year}`).first();
                if (row?.value) {
                  const fancySet = new Set(JSON.parse(row.value).map((s) => String(s).padStart(4, "0")));
                  rec.fancy = fancySet.has(String(sn).padStart(4, "0"));
                }
              } catch {
              }
            }
          }
        }
        return ok({ list });
      }
      if (request.method === "GET" && /^\/api\/public\/records\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        try {
          const record = await env.DB.prepare(`
            SELECT r.*, a.email, a.owner, a.qq
            FROM icp_records r
            LEFT JOIN icp_applications a ON r.application_id = a.id
            WHERE r.id = ?
          `).bind(id).first();
          if (!record) {
            return fail("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728", 404);
          }
          if (record.year != null) {
            let sn = record.serial_no;
            if (sn == null && record.record_number) {
              const m = String(record.record_number).match(/备(\d{4})(\d+)号$/i);
              if (m && Number(m[1]) === record.year) sn = m[2];
            }
            if (sn != null) {
              try {
                const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${record.year}`).first();
                if (row?.value) {
                  const fancySet = new Set(JSON.parse(row.value).map((s) => String(s).padStart(4, "0")));
                  record.fancy = fancySet.has(String(sn).padStart(4, "0"));
                }
              } catch {
              }
            }
          }
          return ok({ record });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "PATCH" && /^\/api\/public\/records\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        const b = await body(request);
        const verifyResult = await verifyEmailOwnership(env, id, b.email, b.code);
        if (!verifyResult.success) {
          return fail(verifyResult.message, 401);
        }
        try {
          const { title, domain, description, prefix, card_style, outer_color, inner_color, icon_key } = b;
          const existing = await env.DB.prepare("SELECT outer_color, inner_color, icon_key FROM icp_records WHERE id = ?").bind(id).first();
          const finalOuter = outer_color !== void 0 ? outer_color : existing?.outer_color || "#2563EB";
          const finalInner = inner_color !== void 0 ? inner_color : existing?.inner_color || "#DBEAFE";
          const finalIcon = icon_key !== void 0 ? icon_key : existing?.icon_key || "";
          await env.DB.prepare(`
            UPDATE icp_records
            SET title = ?, domain = ?, description = ?, prefix = ?,
                card_style = ?, outer_color = ?, inner_color = ?,
                icon_key = ?, updated_at = datetime('now')
            WHERE id = ?
          `).bind(
            title ?? null,
            domain ?? null,
            description ?? null,
            prefix || "\u60A6ICP",
            card_style || "text",
            finalOuter,
            finalInner,
            finalIcon,
            id
          ).run();
          return ok({ message: "\u5907\u6848\u4FE1\u606F\u5DF2\u66F4\u65B0" });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "DELETE" && /^\/api\/public\/records\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        const b = await body(request);
        const verifyResult = await verifyEmailOwnership(env, id, b.email, b.code);
        if (!verifyResult.success) {
          return fail(verifyResult.message, 401);
        }
        try {
          const record = await env.DB.prepare("SELECT * FROM icp_records WHERE id = ?").bind(id).first();
          if (!record) return fail("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728", 404);
          await deleteRecordAndFreeSerial(env, record);
          return ok({ message: "\u5907\u6848\u8BB0\u5F55\u5DF2\u5220\u9664\uFF0C\u5E8F\u53F7\u5DF2\u91CA\u653E" });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "GET" && /^\/api\/admin\/empty-shell-check\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        try {
          const app = await env.DB.prepare("SELECT * FROM icp_applications WHERE id = ?").bind(id).first();
          if (!app) {
            return fail("\u7533\u8BF7\u4E0D\u5B58\u5728", 404);
          }
          if (app.status !== "pending") {
            return fail("\u53EA\u80FD\u68C0\u6D4B\u5F85\u5904\u7406\u7684\u7533\u8BF7", 400);
          }
          const year = (/* @__PURE__ */ new Date()).getFullYear();
          const recordNumber = `\u60A6icp\u5907${year}${padSerial(app.serial_no)}\u53F7`;
          const result = await checkEmptyShellSite(env, app, recordNumber);
          return ok({
            applicationId: id,
            domain: app.domain,
            recordNumber,
            ...result
          });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "POST" && /^\/api\/admin\/content-audit\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        try {
          const app = await env.DB.prepare("SELECT * FROM icp_applications WHERE id = ?").bind(id).first();
          if (!app) return fail("\u7533\u8BF7\u4E0D\u5B58\u5728", 404);
          const result = await auditContent(env, app);
          const cacheKey = `content_audit_${app.id}`;
          const cacheValue = JSON.stringify({
            compliance: result.compliance,
            violations: result.violations,
            suggestion: result.suggestion,
            auditedAt: Date.now()
          });
          await env.DB.prepare(`
            INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
          `).bind(cacheKey, cacheValue).run();
          return ok({
            applicationId: id,
            domain: app.domain,
            title: app.title,
            ...result
          });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/admin/review") {
        const token = url.searchParams.get("token");
        const action = url.searchParams.get("action");
        if (!token) {
          return json({
            success: false,
            message: "\u5BA1\u6838\u94FE\u63A5\u65E0\u6548\uFF1A\u7F3A\u5C11token"
          }, 400);
        }
        if (!["approve", "reject"].includes(action)) {
          return json({
            success: false,
            message: "\u5BA1\u6838\u94FE\u63A5\u65E0\u6548\uFF1A\u7F3A\u5C11\u64CD\u4F5C\u7C7B\u578B\uFF08action\uFF09"
          }, 400);
        }
        try {
          const tokenResult = await validateAndUseReviewToken(env, token);
          if (!tokenResult.valid) {
            return json({
              success: false,
              message: tokenResult.error
            }, 400);
          }
          const applicationId = tokenResult.applicationId;
          if (action === "approve") {
            const result = await approveApplication(env, applicationId);
            return json({
              success: true,
              message: "\u5BA1\u6838\u5DF2\u901A\u8FC7",
              recordNumber: result.recordNumber
            });
          } else {
            const reason = url.searchParams.get("reason") || "\u7BA1\u7406\u5458\u901A\u8FC7\u90AE\u4EF6\u94FE\u63A5\u9A73\u56DE";
            const result = await rejectApplication(env, applicationId, reason);
            return json({
              success: true,
              message: "\u5DF2\u9A73\u56DE\u7533\u8BF7"
            });
          }
        } catch (e) {
          return json({
            success: false,
            message: e.message || "\u5BA1\u6838\u64CD\u4F5C\u5931\u8D25"
          }, 500);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/admin/empty-shell-check") {
        const b = await body(request);
        const apiToken = b.api_token || request.headers.get("x-api-token");
        if (!apiToken || apiToken !== env.AUTO_CHECK_TOKEN) {
          return fail("\u65E0\u6548\u7684\u81EA\u52A8\u5316\u4EE4\u724C", 401);
        }
        try {
          const results = await runAutomatedEmptyShellCheck(env);
          return ok(results);
        } catch (e) {
          return fail(e.message || "\u68C0\u6D4B\u6267\u884C\u5931\u8D25", 500);
        }
      }
      if (request.method === "GET" && /^\/api\/public\/certificate\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        try {
          const record = await env.DB.prepare("SELECT * FROM icp_records WHERE id = ?").bind(id).first();
          if (!record) return fail("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728", 404);
          const certKeys = [
            "cert_title",
            "cert_subtitle",
            "cert_background_color",
            "cert_border_color",
            "cert_text_color",
            "cert_title_color",
            "cert_accent_color",
            "cert_status_color",
            "cert_seal_text",
            "cert_show_title",
            "cert_show_domain",
            "cert_show_owner",
            "cert_show_date",
            "cert_show_record_number",
            "cert_extra_line"
          ];
          const rows = await env.DB.prepare(
            `SELECT key, value FROM config WHERE key IN (${certKeys.map(() => "?").join(",")})`
          ).bind(...certKeys).all();
          const cfg = {};
          for (const row of rows.results || []) cfg[row.key] = row.value;
          const defaults = {
            cert_title: "ICP\u5907\u6848\u8BC1\u4E66",
            cert_subtitle: "\u4E2D\u534E\u4EBA\u6C11\u5171\u548C\u56FD\u7F51\u7AD9\u5907\u6848\u8BC1\u4E66",
            cert_background_color: "#FFF8E7",
            cert_border_color: "#D4AF37",
            cert_text_color: "#1E293B",
            cert_title_color: "#8b4513",
            cert_accent_color: "#a67c52",
            cert_status_color: "#28a745",
            cert_seal_text: "\u60A6ICP\u5907\u6848\u7BA1\u7406\u4E2D\u5FC3",
            cert_show_title: "true",
            cert_show_domain: "true",
            cert_show_owner: "true",
            cert_show_date: "true",
            cert_show_record_number: "true",
            cert_extra_line: "",
            cert_template_markdown: ""
          };
          for (const [k, v] of Object.entries(defaults)) {
            if (!cfg[k]) cfg[k] = v;
          }
          return ok({ record, certConfig: cfg });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      const admin = await getAdminFromRequest(env, request);
      if (!admin) return fail("\u9700\u8981\u7BA1\u7406\u5458\u6743\u9650", 401);
      const ip = request.headers.get("cf-connecting-ip") || "0.0.0.0";
      const pass = await checkRateLimit(env, `admin:${ip}`, 300, 60);
      if (!pass) return fail("\u8BBF\u95EE\u8FC7\u4E8E\u9891\u7E41", 429);
      if (request.method === "GET" && url.pathname === "/api/admin/stats") {
        const stats = await getStats(env);
        return ok(stats);
      }
      if (request.method === "GET" && url.pathname === "/api/admin/applications") {
        const status = url.searchParams.get("status");
        const sort = url.searchParams.get("sort") || "time";
        const order = url.searchParams.get("order") || "desc";
        const applications = await getApplications(env, status, sort, order);
        return ok({ applications });
      }
      if (request.method === "PUT" && url.pathname.startsWith("/api/admin/applications/")) {
        const id = Number(url.pathname.split("/").pop());
        if (!id) return fail("\u65E0\u6548\u7684\u7533\u8BF7ID");
        const b = await body(request);
        const action = b.action;
        if (action === "approve") {
          const skipEmptyShellCheck = b.skipEmptyShellCheck === true;
          const forceConfirm = b.forceConfirm === true;
          try {
            const result = await approveApplication(env, id, skipEmptyShellCheck, forceConfirm);
            if (result.emptyShellCheck && result.emptyShellCheck.isEmptyShell) {
              return json({
                ok: true,
                message: "\u5BA1\u6838\u901A\u8FC7\uFF08\u5B58\u5728\u7A7A\u58F3\u98CE\u9669\uFF09",
                warning: "\u8BE5\u7F51\u7AD9\u53EF\u80FD\u4E3A\u7A7A\u58F3\u7F51\u7AD9",
                emptyShellReasons: result.emptyShellCheck.reasons,
                recordNumber: result.recordNumber
              });
            }
            await logAudit(
              env,
              admin,
              "approve_application",
              "application",
              id,
              `\u901A\u8FC7\u7533\u8BF7: ${result.recordNumber || ""}`
            );
            return ok({ message: "\u5BA1\u6838\u901A\u8FC7", ...result });
          } catch (e) {
            if (e.code === "AUDIT_BLOCKED") {
              return json({
                ok: false,
                code: "AUDIT_BLOCKED",
                message: "AI\u5185\u5BB9\u5BA1\u6838\u4E0D\u901A\u8FC7\uFF0C\u9700\u8981\u7BA1\u7406\u5458\u4EBA\u5DE5\u786E\u8BA4\u540E\u624D\u80FD\u6267\u884C\u64CD\u4F5C",
                auditResult: e.auditResult
              }, 403);
            }
            throw e;
          }
        }
        if (action === "reject") {
          const reason = b.reason || "\u8D44\u6599\u5BA1\u6838\u672A\u901A\u8FC7";
          const result = await rejectApplication(env, id, reason);
          await logAudit(env, admin, "reject_application", "application", id, `\u9A73\u56DE: ${reason}`);
          return ok({ message: "\u5DF2\u9A73\u56DE", ...result });
        }
        return fail("\u672A\u77E5\u7684\u64CD\u4F5C\u7C7B\u578B");
      }
      if (request.method === "POST" && /^\/api\/admin\/applications\/\d+\/approve$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/")[4]);
        if (!id) return fail("\u65E0\u6548\u7684\u7533\u8BF7ID");
        try {
          const result = await approveApplication(env, id, false);
          if (result.emptyShellCheck && result.emptyShellCheck.isEmptyShell) {
            return json({
              ok: true,
              message: "\u5BA1\u6838\u901A\u8FC7\uFF08\u5B58\u5728\u7A7A\u58F3\u98CE\u9669\uFF09",
              warning: "\u8BE5\u7F51\u7AD9\u53EF\u80FD\u4E3A\u7A7A\u58F3\u7F51\u7AD9",
              emptyShellReasons: result.emptyShellCheck.reasons,
              recordNumber: result.recordNumber
            });
          }
          return ok({ message: "\u5BA1\u6838\u901A\u8FC7", ...result });
        } catch (e) {
          if (e.code === "AUDIT_BLOCKED") {
            return json({
              ok: false,
              code: "AUDIT_BLOCKED",
              message: "AI\u5185\u5BB9\u5BA1\u6838\u4E0D\u901A\u8FC7\uFF0C\u9700\u8981\u7BA1\u7406\u5458\u4EBA\u5DE5\u786E\u8BA4\u540E\u624D\u80FD\u6267\u884C\u64CD\u4F5C",
              auditResult: e.auditResult
            }, 403);
          }
          return fail(e.message, 500);
        }
      }
      if (request.method === "POST" && /^\/api\/admin\/applications\/\d+\/reject$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/")[4]);
        if (!id) return fail("\u65E0\u6548\u7684\u7533\u8BF7ID");
        const b = await body(request);
        const reason = b.reason || b.reject_reason || "\u8D44\u6599\u5BA1\u6838\u672A\u901A\u8FC7";
        try {
          const result = await rejectApplication(env, id, reason);
          return ok({ message: "\u5DF2\u9A73\u56DE", ...result });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/admin/records") {
        const sort = url.searchParams.get("sort") || "serial";
        const order = url.searchParams.get("order") || "asc";
        const records = await getRecords(env, sort, order);
        return ok({ records });
      }
      if (request.method === "DELETE" && url.pathname.startsWith("/api/admin/records/")) {
        const id = Number(url.pathname.split("/").pop());
        if (!id) return fail("\u65E0\u6548\u7684\u5907\u6848ID");
        try {
          const record = await env.DB.prepare("SELECT * FROM icp_records WHERE id = ?").bind(id).first();
          if (!record) {
            return fail("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728", 404);
          }
          await deleteRecordAndFreeSerial(env, record);
          await logAudit(env, admin, "delete_record", "record", id, `\u5220\u9664\u5907\u6848: ${record.record_number || ""} (${record.domain || ""})`);
          return ok({ message: "\u5907\u6848\u8BB0\u5F55\u5DF2\u5220\u9664\uFF0C\u5E8F\u53F7\u5DF2\u91CA\u653E", id });
        } catch (e) {
          return fail(e.message || "\u5220\u9664\u5931\u8D25", 500);
        }
      }
      if (request.method === "PATCH" && url.pathname.startsWith("/api/admin/records/")) {
        const id = Number(url.pathname.split("/").pop());
        if (!id) return fail("\u65E0\u6548\u7684\u5907\u6848ID");
        try {
          const b = await body(request);
          const allowedFields = ["title", "domain", "description", "owner", "qq", "card_style", "outer_color", "inner_color", "icon_key"];
          const setClauses = [];
          const bindValues = [];
          for (const field of allowedFields) {
            if (b[field] !== void 0) {
              setClauses.push(`${field} = ?`);
              bindValues.push(b[field] === "" || b[field] === null ? null : b[field]);
            }
          }
          if (setClauses.length === 0) return fail("\u6CA1\u6709\u53EF\u66F4\u65B0\u7684\u5B57\u6BB5", 400);
          bindValues.push(id);
          const sql = `UPDATE icp_records SET ${setClauses.join(", ")} WHERE id = ?`;
          await env.DB.prepare(sql).bind(...bindValues).run();
          try {
            await env.QUERY_CACHE.delete("cfg:all");
          } catch (_) {
          }
          try {
            await env.QUERY_CACHE.delete("records:all");
          } catch (_) {
          }
          const updated = await env.DB.prepare("SELECT * FROM icp_records WHERE id = ?").bind(id).first();
          await logAudit(env, admin, "update_record", "record", id, `\u7F16\u8F91\u5907\u6848: ${updated?.record_number || ""}`);
          return ok({ record: updated, message: "\u5907\u6848\u4FE1\u606F\u5DF2\u66F4\u65B0" });
        } catch (e) {
          return fail(e.message || "\u66F4\u65B0\u5931\u8D25", 500);
        }
      }
      if (request.method === "GET" && /^\/api\/admin\/check-site-status\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        try {
          const record = await env.DB.prepare("SELECT * FROM icp_records WHERE id = ?").bind(id).first();
          if (!record) return fail("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728", 404);
          const domain = (record.domain || "").trim();
          if (!domain) return ok({ online: false, detail: "\u57DF\u540D\u4FE1\u606F\u7F3A\u5931" });
          const url2 = domain.startsWith("http://") || domain.startsWith("https://") ? domain : `https://${domain}`;
          const controller = new AbortController();
          const timeoutId = setTimeout(() => controller.abort(), 15e3);
          try {
            const resp = await fetch(url2, {
              method: "GET",
              signal: controller.signal,
              redirect: "follow",
              headers: { "User-Agent": "YueICP-Check/1.0" }
            });
            clearTimeout(timeoutId);
            return ok({ online: resp.ok, statusCode: resp.status, detail: `HTTP ${resp.status}` });
          } catch (e) {
            clearTimeout(timeoutId);
            const detail = e.name === "AbortError" ? "\u8BBF\u95EE\u8D85\u65F6\uFF0815\u79D2\u65E0\u54CD\u5E94\uFF09" : "\u7F51\u7AD9\u65E0\u6CD5\u8FDE\u63A5\uFF08DNS\u89E3\u6790\u5931\u8D25\u6216\u670D\u52A1\u5668\u65E0\u54CD\u5E94\uFF09";
            return ok({ online: false, detail });
          }
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "POST" && /^\/api\/admin\/check-site-legality\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        try {
          const record = await env.DB.prepare("SELECT * FROM icp_records WHERE id = ?").bind(id).first();
          if (!record) return fail("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728", 404);
          const app = {
            title: record.title || "",
            domain: record.domain || "",
            description: record.description || "",
            owner: record.owner || "",
            email: record.email || "",
            qq: record.qq || "",
            prefix: record.prefix || "\u60A6ICP"
          };
          const result = await auditContent(env, app);
          return ok({
            safe: result.compliance === "\u5408\u89C4",
            compliance: result.compliance,
            violations: result.violations || [],
            suggestion: result.suggestion || "",
            detail: result.compliance === "\u5408\u89C4" ? "\u5185\u5BB9\u5BA1\u6838\u901A\u8FC7" : `\u8FDD\u89C4\uFF1A${(result.violations || []).join("\uFF1B")}`
          });
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "GET" && /^\/api\/admin\/check-filing-display\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        try {
          const record = await env.DB.prepare("SELECT * FROM icp_records WHERE id = ?").bind(id).first();
          if (!record) return fail("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728", 404);
          const domain = (record.domain || "").trim();
          const recordNumber = record.record_number || "";
          if (!domain) return ok({ found: false, detail: "\u57DF\u540D\u4FE1\u606F\u7F3A\u5931" });
          if (!recordNumber) return ok({ found: false, detail: "\u5907\u6848\u53F7\u7F3A\u5931" });
          const url2 = domain.startsWith("http://") || domain.startsWith("https://") ? domain : `https://${domain}`;
          const { htmlContent, extraContent, isSPA, error } = await fetchSiteContent(url2, recordNumber);
          if (error) {
            return ok({ found: false, detail: error.startsWith("HTTP") ? `\u7F51\u7AD9\u4E0D\u53EF\u8BBF\u95EE\uFF08${error}\uFF09` : error, confidence: "", matchedText: "", summary: "" });
          }
          const safeRecordNumber = (recordNumber || "").replace(/[<>]/g, "");
          const siteType = isSPA ? "\u8BE5\u7F51\u7AD9\u662F\u5355\u9875\u5E94\u7528\uFF08SPA\uFF09\uFF0C\u5185\u5BB9\u901A\u8FC7 JavaScript \u52A8\u6001\u6E32\u67D3\u3002" : "\u8BE5\u7F51\u7AD9\u662F\u4F20\u7EDF HTML \u7F51\u7AD9\u3002";
          const systemPrompt = `\u4F60\u662F ICP \u5907\u6848\u5BA1\u6838\u52A9\u624B\uFF0C\u4E13\u95E8\u8D1F\u8D23\u68C0\u67E5\u7F51\u7AD9\u662F\u5426\u5C55\u793A\u4E86\u5BF9\u5E94\u7684 ICP \u5907\u6848\u53F7\u3002

\u5907\u6848\u53F7\uFF1A${safeRecordNumber}

\u4EFB\u52A1\uFF1A\u5206\u6790\u63D0\u4F9B\u7684\u6240\u6709\u5185\u5BB9\uFF08HTML\u3001JS Bundle\u3001API \u54CD\u5E94\uFF09\uFF0C\u5224\u65AD\u8BE5\u5907\u6848\u53F7\u662F\u5426\u5728\u7F51\u7AD9\u9875\u9762\u4E0A\u53EF\u89C1\u5C55\u793A\u3002

${siteType}
\u5BF9\u4E8E SPA \u7F51\u7AD9\uFF1A
- \u5982\u679C\u539F\u59CB HTML \u4E3A\u7A7A\u58F3\u4F46 JS Bundle \u6216 API \u54CD\u5E94\u4E2D\u5305\u542B\u5907\u6848\u53F7\uFF0C\u8BF4\u660E\u9875\u9762\u6E32\u67D3\u540E\u80FD\u663E\u793A\u5907\u6848\u53F7
- \u6CE8\u610F\u5907\u6848\u53F7\u53EF\u80FD\u4EE5\u4E0D\u540C\u683C\u5F0F\u51FA\u73B0\uFF08\u5982"\u60A6ICP\u5907XXXXXX\u53F7""ICP\u5907XXXXXX\u53F7""\u5907XXXXXX\u53F7"\u7B49\uFF09

\u975E SPA \u7F51\u7AD9\u76F4\u63A5\u5728 HTML \u4E2D\u67E5\u627E\u5373\u53EF\u3002

\u53EA\u8FD4\u56DE JSON \u683C\u5F0F\uFF08\u4E0D\u8981 markdown \u4EE3\u7801\u5757\uFF09\uFF1A
{"found":true\u6216false,"confidence":"\u9AD8/\u4E2D/\u4F4E","matchedText":"\u5B9E\u9645\u5339\u914D\u5230\u7684\u6587\u672C","summary":"\u4E00\u53E5\u8BDD\u8BF4\u660E"}

\u5224\u65AD\u6807\u51C6\uFF1A
- found=true\uFF1A\u9875\u9762\u4E2D\u660E\u786E\u51FA\u73B0\u4E86\u8BE5\u5907\u6848\u53F7\u6216\u5176\u4E3B\u8981\u6570\u5B57\u90E8\u5206
- found=false\uFF1A\u9875\u9762\u4E2D\u5B8C\u5168\u6CA1\u6709\u8BE5\u5907\u6848\u53F7\u7684\u4EFB\u4F55\u75D5\u8FF9`;
          const userPrompt = `\u57DF\u540D\uFF1A${domain}
\u5907\u6848\u53F7\uFF1A${safeRecordNumber}

== \u7F51\u7AD9 HTML \u5185\u5BB9 ==
${htmlContent}
${extraContent ? `
== SPA \u9644\u52A0\u5185\u5BB9 ==
${extraContent}` : ""}`;
          try {
            const content = await callAI(env, systemPrompt, userPrompt, 0.1, 512);
            console.log(`[AI\u5907\u6848\u53F7\u68C0\u6D4B] ${domain} \u2192 ${content.substring(0, 200)}`);
            let result;
            try {
              const cleaned = content.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "").trim();
              result = JSON.parse(cleaned);
            } catch (parseErr) {
              console.error("[AI\u5907\u6848\u53F7\u68C0\u6D4B] JSON\u89E3\u6790\u5931\u8D25:", content);
              return ok({ found: false, detail: "AI\u5206\u6790\u7ED3\u679C\u5F02\u5E38\uFF0C\u9700\u4EBA\u5DE5\u590D\u6838", aiParseFailed: true });
            }
            return ok({
              found: result.found === true,
              confidence: result.confidence || "\u4E2D",
              matchedText: result.matchedText || "",
              summary: result.summary || "",
              detail: result.found === true ? "AI\u786E\u8BA4\uFF1A\u9875\u9762\u4E2D\u5C55\u793A\u4E86\u5907\u6848\u53F7" : "AI\u786E\u8BA4\uFF1A\u9875\u9762\u4E2D\u672A\u627E\u5230\u5907\u6848\u53F7"
            });
          } catch (e) {
            console.error("[AI\u5907\u6848\u53F7\u68C0\u6D4B] AI\u8C03\u7528\u5F02\u5E38:", e.message);
            const allContent = htmlContent + extraContent;
            const serialMatch = recordNumber.match(/\d{6,}/);
            const serialNumber = serialMatch ? serialMatch[0] : "";
            const found = allContent.includes(recordNumber) || recordNumber.replace(/^悦/i, "") !== recordNumber && allContent.includes(recordNumber.replace(/^悦/i, "")) || serialNumber && allContent.includes(serialNumber);
            return ok({ found, detail: found ? "\u9875\u9762\u4E2D\u627E\u5230\u5907\u6848\u53F7\uFF08AI\u4E0D\u53EF\u7528\uFF0C\u7B80\u5355\u5339\u914D\uFF09" : "\u9875\u9762\u4E2D\u672A\u627E\u5230\u5907\u6848\u53F7\uFF08AI\u4E0D\u53EF\u7528\uFF0C\u7B80\u5355\u5339\u914D\uFF09", confidence: "", matchedText: "", summary: "" });
          }
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/admin/config") {
        const rows = await env.DB.prepare("SELECT key, value FROM config ORDER BY key").all();
        return ok({ list: rows.results || [] });
      }
      if (request.method === "PUT" && url.pathname === "/api/admin/config") {
        const b = await body(request);
        let items = b;
        if (Array.isArray(b.items)) {
          items = b.items;
        }
        if (Array.isArray(items)) {
          for (const item of items) {
            if (item && typeof item.key === "string" && item.key) {
              await env.DB.prepare(`
                INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
              `).bind(item.key, String(item.value || "")).run();
            }
          }
        } else {
          for (const [key, value] of Object.entries(items)) {
            if (typeof key === "string" && key) {
              await env.DB.prepare(`
                INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
              `).bind(key, String(value)).run();
            }
          }
        }
        try {
          await env.QUERY_CACHE.delete("cfg:all");
        } catch (_) {
        }
        const config = await getConfigMap(env);
        await logAudit(env, admin, "update_config", "config", null, "\u66F4\u65B0\u7CFB\u7EDF\u914D\u7F6E");
        return ok({ message: "\u914D\u7F6E\u5DF2\u66F4\u65B0", config });
      }
      if (request.method === "DELETE" && url.pathname === "/api/admin/config") {
        const KEEP_KEYS = [
          "serial_length",
          "serial_page_size",
          "prefix",
          "site_title",
          "site_description",
          "seo_keywords",
          "seo_description",
          "identifier_text",
          "card_style",
          "outer_color",
          "inner_color",
          "enable_registration",
          "user_mode",
          "maintenance_mode",
          "footer_text",
          "notice_markdown",
          "siteName",
          "short_name",
          "main_title",
          "sub_title",
          "site_name",
          "maxSerial",
          "max_serial",
          "yearDigits",
          "serialLength",
          "init_done"
        ];
        const keepLike = ["next_serial_", "cert_"];
        const allRows = await env.DB.prepare("SELECT key FROM config").all();
        let deleted = 0;
        for (const row of allRows.results || []) {
          const key = row.key;
          const isKeep = KEEP_KEYS.includes(key) || keepLike.some((p) => key.startsWith(p));
          if (!isKeep) {
            await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(key).run();
            deleted++;
          }
        }
        try {
          await env.QUERY_CACHE.delete("cfg:all");
        } catch (_) {
        }
        return ok({ message: `\u5DF2\u6E05\u7406 ${deleted} \u6761\u975E\u5FC5\u8981\u914D\u7F6E`, deleted });
      }
      if (request.method === "GET" && url.pathname === "/api/admin/cert-config") {
        const certKeys = [
          "cert_title",
          "cert_subtitle",
          "cert_background_color",
          "cert_border_color",
          "cert_text_color",
          "cert_title_color",
          "cert_accent_color",
          "cert_status_color",
          "cert_seal_text",
          "cert_show_title",
          "cert_show_domain",
          "cert_show_owner",
          "cert_show_date",
          "cert_show_record_number",
          "cert_extra_line",
          "cert_template_markdown"
        ];
        const rows = await env.DB.prepare(
          `SELECT key, value FROM config WHERE key IN (${certKeys.map(() => "?").join(",")})`
        ).bind(...certKeys).all();
        const defaults = {
          cert_title: "ICP\u5907\u6848\u8BC1\u4E66",
          cert_subtitle: "\u4E2D\u534E\u4EBA\u6C11\u5171\u548C\u56FD\u7F51\u7AD9\u5907\u6848\u8BC1\u4E66",
          cert_background_color: "#FFF8E7",
          cert_border_color: "#D4AF37",
          cert_text_color: "#1E293B",
          cert_title_color: "#8b4513",
          cert_accent_color: "#a67c52",
          cert_status_color: "#28a745",
          cert_seal_text: "\u60A6ICP\u5907\u6848\u7BA1\u7406\u4E2D\u5FC3",
          cert_show_title: "true",
          cert_show_domain: "true",
          cert_show_owner: "true",
          cert_show_date: "true",
          cert_show_record_number: "true",
          cert_extra_line: "",
          cert_template_markdown: ""
        };
        const cfg = { ...defaults };
        for (const row of rows.results || []) cfg[row.key] = row.value;
        const list = Object.entries(cfg).map(([key, value]) => ({ key, value }));
        return ok({ list });
      }
      if (request.method === "PUT" && url.pathname === "/api/admin/cert-config") {
        const b = await body(request);
        const items = Array.isArray(b.items) ? b.items : [];
        for (const item of items) {
          if (item && typeof item.key === "string" && item.key.startsWith("cert_")) {
            await env.DB.prepare(`
              INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
              ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
            `).bind(item.key, String(item.value || "")).run();
          }
        }
        try {
          await env.QUERY_CACHE.delete("cfg:all");
        } catch (_) {
        }
        await logAudit(env, admin, "update_cert_config", "config", null, "\u66F4\u65B0\u8BC1\u4E66\u914D\u7F6E");
        return ok({ message: "\u8BC1\u4E66\u914D\u7F6E\u5DF2\u66F4\u65B0" });
      }
      if (request.method === "GET" && url.pathname === "/api/admin/logs") {
        const page = Math.max(1, Number(url.searchParams.get("page")) || 1);
        const pageSize = Math.min(100, Math.max(1, Number(url.searchParams.get("pageSize")) || 30));
        const actionFilter = url.searchParams.get("action");
        const targetType = url.searchParams.get("target_type");
        const targetId = url.searchParams.get("target_id");
        let where = "WHERE 1=1";
        const params = [];
        if (actionFilter) {
          where += " AND action = ?";
          params.push(actionFilter);
        }
        if (targetType) {
          where += " AND target_type = ?";
          params.push(targetType);
        }
        if (targetId) {
          where += " AND target_id = ?";
          params.push(Number(targetId));
        }
        const countRow = await env.DB.prepare(`SELECT COUNT(*) as c FROM audit_logs ${where}`).bind(...params).first();
        const total = countRow?.c || 0;
        const offset = (page - 1) * pageSize;
        const rows = await env.DB.prepare(
          `SELECT * FROM audit_logs ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`
        ).bind(...params, pageSize, offset).all();
        return ok({ list: rows.results || [], total, page, pageSize });
      }
      if (request.method === "GET" && url.pathname === "/api/admin/api-keys") {
        const rows = await env.DB.prepare("SELECT id, name, key, status, allowed_domains, allowed_ips, rate_limit, created_at FROM api_keys ORDER BY created_at DESC").all();
        const masked = (rows.results || []).map((r) => ({
          ...r,
          key: r.key ? r.key.substring(0, 8) + "..." : ""
        }));
        return ok({ list: masked });
      }
      if (request.method === "POST" && url.pathname === "/api/admin/api-keys") {
        const b = await body(request);
        const name = String(b.name || "").trim();
        if (!name) return fail("\u540D\u79F0\u4E0D\u80FD\u4E3A\u7A7A");
        const rawKey = crypto.randomUUID();
        const keyHashBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rawKey));
        const keyHash = Array.from(new Uint8Array(keyHashBytes)).map((b2) => b2.toString(16).padStart(2, "0")).join("");
        const allowedDomains = String(b.allowed_domains || "").trim();
        const allowedIps = String(b.allowed_ips || "").trim();
        const rateLimit = Math.max(0, parseInt(b.rate_limit) || 0);
        const { meta } = await env.DB.prepare(
          "INSERT INTO api_keys (name, key, status, allowed_domains, allowed_ips, rate_limit) VALUES (?, ?, ?, ?, ?, ?)"
        ).bind(name, keyHash, "active", allowedDomains, allowedIps, rateLimit).run();
        await logAudit(env, admin, "create_api_key", "apikey", meta.last_row_id, `\u521B\u5EFA API \u5BC6\u94A5: ${name}`);
        return ok({ id: meta.last_row_id, name, key: rawKey, allowed_domains: allowedDomains, allowed_ips: allowedIps, rate_limit: rateLimit, message: "\u5BC6\u94A5\u5DF2\u521B\u5EFA\uFF0C\u8BF7\u7ACB\u5373\u4FDD\u5B58\uFF08\u4E0D\u4F1A\u518D\u663E\u793A\uFF09" });
      }
      if (request.method === "PATCH" && /^\/api\/admin\/api-keys\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        const b = await body(request);
        const sets = [];
        const vals = [];
        if (b.allowed_domains !== void 0) {
          sets.push("allowed_domains = ?");
          vals.push(b.allowed_domains);
        }
        if (b.allowed_ips !== void 0) {
          sets.push("allowed_ips = ?");
          vals.push(b.allowed_ips);
        }
        if (b.rate_limit !== void 0) {
          sets.push("rate_limit = ?");
          vals.push(Math.max(0, parseInt(b.rate_limit) || 0));
        }
        if (sets.length === 0) return fail("\u6CA1\u6709\u8981\u66F4\u65B0\u7684\u5B57\u6BB5");
        vals.push(id);
        await env.DB.prepare(`UPDATE api_keys SET ${sets.join(", ")} WHERE id = ?`).bind(...vals).run();
        await logAudit(env, admin, "update_api_key", "apikey", id, `\u66F4\u65B0 API \u5BC6\u94A5\u914D\u7F6E`);
        return ok({ message: "API \u5BC6\u94A5\u5DF2\u66F4\u65B0" });
      }
      if (request.method === "DELETE" && /^\/api\/admin\/api-keys\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        const existing = await env.DB.prepare("SELECT name FROM api_keys WHERE id = ?").bind(id).first();
        if (!existing) return fail("\u5BC6\u94A5\u4E0D\u5B58\u5728", 404);
        await env.DB.prepare("DELETE FROM api_keys WHERE id = ?").bind(id).run();
        await logAudit(env, admin, "delete_api_key", "apikey", id, `\u5220\u9664 API \u5BC6\u94A5: ${existing.name}`);
        return ok({ message: "\u5BC6\u94A5\u5DF2\u5220\u9664" });
      }
      if (request.method === "GET" && url.pathname === "/api/admin/records/export") {
        const cfg = await getConfigMap(env);
        const delimiter = ",";
        const rows = await env.DB.prepare(
          `SELECT record_number,domain,title,owner,email,prefix,year,serial_no,approved_at
           FROM icp_records ORDER BY created_at DESC`
        ).all();
        const esc = /* @__PURE__ */ __name((v) => `"${String(v ?? "").replace(/"/g, '""')}"`, "esc");
        const header = ["\u5907\u6848\u53F7", "\u57DF\u540D", "\u7F51\u7AD9\u540D\u79F0", "\u4E3B\u529E\u8005", "\u90AE\u7BB1", "\u5E74\u4EFD", "\u5E8F\u53F7", "\u6279\u51C6\u65E5\u671F"].map(esc).join(delimiter);
        const csvRows = (rows.results || []).map(
          (r) => [r.record_number, r.domain, r.title, r.owner, r.email, r.year, r.serial_no, r.approved_at].map(esc).join(delimiter)
        );
        const csv = "\uFEFF" + header + "\n" + csvRows.join("\n");
        return new Response(csv, {
          headers: {
            "content-type": "text/csv; charset=utf-8",
            "content-disposition": `attachment; filename="icp-records-${(/* @__PURE__ */ new Date()).toISOString().slice(0, 10)}.csv"`,
            "access-control-allow-origin": "*"
          }
        });
      }
      if (request.method === "POST" && url.pathname === "/api/admin/records/import") {
        const b = await body(request);
        const raw = String(b.csv || "");
        const delim = b.delimiter || ",";
        if (!raw.trim()) return fail("CSV \u5185\u5BB9\u4E3A\u7A7A");
        const lines = raw.split("\n").filter((l) => l.trim());
        if (lines.length < 2) return fail("CSV \u81F3\u5C11\u9700\u8981\u6807\u9898\u884C\u548C\u4E00\u884C\u6570\u636E");
        const head = lines[0].split(delim).map((h) => h.replace(/^"|"$/g, "").trim());
        const colMap = {
          "\u5907\u6848\u53F7": "record_number",
          "\u57DF\u540D": "domain",
          "\u7F51\u7AD9\u540D\u79F0": "title",
          "\u4E3B\u529E\u8005": "owner",
          "\u90AE\u7BB1": "email",
          "\u5E74\u4EFD": "year",
          "\u5E8F\u53F7": "serial_no",
          "\u6279\u51C6\u65E5\u671F": "approved_at",
          "A": "record_number",
          "B": "domain",
          "C": "title",
          "D": "owner",
          "E": "email",
          "F": "year",
          "G": "serial_no",
          "H": "approved_at"
        };
        const idx = /* @__PURE__ */ __name((k) => head.indexOf(k) >= 0 ? head.indexOf(k) : head.indexOf(Object.keys(colMap).find((ck) => colMap[ck] === k)), "idx");
        const domainCol = head.indexOf("\u57DF\u540D") >= 0 ? head.indexOf("\u57DF\u540D") : head.indexOf("B");
        if (domainCol < 0) return fail("CSV \u7F3A\u5C11\u57DF\u540D\u5217");
        let imported = 0, skipped = 0;
        for (let i = 1; i < lines.length; i++) {
          const c = lines[i].split(delim).map((x) => x.replace(/^"|"$/g, "").trim());
          const domain = c[idx("domain")];
          if (!domain) {
            skipped++;
            continue;
          }
          const recordNumber = idx("record_number") >= 0 ? c[idx("record_number")] : "";
          const exists = recordNumber ? await env.DB.prepare("SELECT id FROM icp_records WHERE record_number = ?").bind(recordNumber).first() : null;
          if (exists) {
            skipped++;
            continue;
          }
          const title = idx("title") >= 0 ? c[idx("title")] : domain;
          const owner = idx("owner") >= 0 ? c[idx("owner")] : "";
          const email = idx("email") >= 0 ? c[idx("email")] : "";
          const year = idx("year") >= 0 ? parseInt(c[idx("year")]) || (/* @__PURE__ */ new Date()).getFullYear() : (/* @__PURE__ */ new Date()).getFullYear();
          const serialNo = idx("serial_no") >= 0 ? parseInt(c[idx("serial_no")]) || null : null;
          const finalRn = recordNumber || `\u60A6icp\u5907${year}${String(serialNo || 0).padStart(4, "0")}\u53F7`;
          await env.DB.prepare(
            `INSERT INTO icp_records (record_number,domain,title,owner,email,year,serial_no,approved_at,created_at,updated_at)
             VALUES (?,?,?,?,?,?,?,datetime('now'),datetime('now'),datetime('now'))`
          ).bind(finalRn, domain, title, owner, email, year, serialNo).run();
          imported++;
        }
        await logAudit(env, admin, "import_records", "record", null, `\u5BFC\u5165 ${imported} \u6761\uFF0C\u8DF3\u8FC7 ${skipped} \u6761`);
        return ok({ imported, skipped, message: `\u6210\u529F\u5BFC\u5165 ${imported} \u6761\uFF0C\u8DF3\u8FC7 ${skipped} \u6761` });
      }
      if (request.method === "GET" && url.pathname === "/api/admin/fancy-years") {
        const rows = await env.DB.prepare("SELECT key FROM config WHERE key LIKE 'fancy:%'").all();
        const years = (rows.results || []).map((r) => parseInt(r.key.replace("fancy:", ""), 10)).filter((n) => !isNaN(n)).sort((a, b) => b - a);
        return ok({ years });
      }
      if (request.method === "GET" && url.pathname === "/api/admin/fancy-serials") {
        const year = Number(url.searchParams.get("year")) || (/* @__PURE__ */ new Date()).getFullYear();
        let serials = [];
        try {
          const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${year}`).first();
          if (row?.value) serials = JSON.parse(row.value);
        } catch {
        }
        serials = [...new Set(serials.map((s) => padSerial(s, 4)))];
        serials.sort((a, b) => Number(a) - Number(b));
        return ok({ year, serials });
      }
      if (request.method === "PUT" && url.pathname === "/api/admin/fancy-serials") {
        const b = await body(request);
        const year = Number(b.year) || (/* @__PURE__ */ new Date()).getFullYear();
        const raw = Array.isArray(b.serials) ? b.serials : [];
        const serials = [...new Set(raw.map((s) => padSerial(s, 4)))];
        await env.DB.prepare(
          "INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now')) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')"
        ).bind(`fancy:${year}`, JSON.stringify(serials)).run();
        env.QUERY_CACHE.delete("cfg:all").catch(() => {
        });
        env.QUERY_CACHE.delete(`occupied:${year}`).catch(() => {
        });
        return ok({ message: `\u9753\u53F7\u5DF2\u66F4\u65B0\uFF0C\u5171 ${serials.length} \u4E2A`, count: serials.length });
      }
      if (request.method === "PATCH" && url.pathname === "/api/admin/fancy-serials") {
        const b = await body(request);
        const year = Number(b.year) || (/* @__PURE__ */ new Date()).getFullYear();
        const raw = Array.isArray(b.serials) ? b.serials : [];
        const addSerials = [...new Set(raw.map((s) => padSerial(s, 4)))];
        let existing = [];
        try {
          const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${year}`).first();
          if (row?.value) existing = JSON.parse(row.value);
        } catch {
        }
        const merged = [.../* @__PURE__ */ new Set([...existing, ...addSerials])];
        await env.DB.prepare(
          "INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now')) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')"
        ).bind(`fancy:${year}`, JSON.stringify(merged)).run();
        env.QUERY_CACHE.delete("cfg:all").catch(() => {
        });
        env.QUERY_CACHE.delete(`occupied:${year}`).catch(() => {
        });
        return ok({ message: `\u5DF2\u6DFB\u52A0 ${addSerials.length} \u4E2A\u9753\u53F7`, count: merged.length });
      }
      if (request.method === "DELETE" && url.pathname === "/api/admin/fancy-serials") {
        const b = await body(request);
        const year = Number(b.year) || (/* @__PURE__ */ new Date()).getFullYear();
        const raw = Array.isArray(b.serials) ? b.serials : [];
        const removeSerials = new Set(raw.map((s) => padSerial(s, 4)));
        let existing = [];
        try {
          const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${year}`).first();
          if (row?.value) existing = JSON.parse(row.value);
        } catch {
        }
        const filtered = existing.filter((s) => !removeSerials.has(String(s)));
        await env.DB.prepare(
          "INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now')) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')"
        ).bind(`fancy:${year}`, JSON.stringify(filtered)).run();
        env.QUERY_CACHE.delete("cfg:all").catch(() => {
        });
        env.QUERY_CACHE.delete(`occupied:${year}`).catch(() => {
        });
        return ok({ message: `\u5DF2\u79FB\u9664 ${existing.length - filtered.length} \u4E2A\u9753\u53F7`, count: filtered.length });
      }
      if (request.method === "GET" && url.pathname === "/api/admin/users") {
        const rows = await env.DB.prepare("SELECT id, email, role, status, created_at FROM users ORDER BY created_at DESC").all();
        return ok({ list: rows.results || [] });
      }
      if (request.method === "PATCH" && url.pathname.startsWith("/api/admin/users/")) {
        const id = Number(url.pathname.split("/").pop());
        if (!id) return fail("\u65E0\u6548\u7684\u7528\u6237ID");
        const b = await body(request);
        const { role, status } = b;
        const updates = [];
        const values = [];
        if (role !== void 0) {
          updates.push("role = ?");
          values.push(role);
        }
        if (status !== void 0) {
          updates.push("status = ?");
          values.push(status);
        }
        if (updates.length === 0) {
          return fail("\u6CA1\u6709\u9700\u8981\u66F4\u65B0\u7684\u5B57\u6BB5");
        }
        values.push(id);
        await env.DB.prepare(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`).bind(...values).run();
        const user = await env.DB.prepare("SELECT id, email, role, status FROM users WHERE id = ?").bind(id).first();
        return ok({ user });
      }
      return fail("\u63A5\u53E3\u4E0D\u5B58\u5728", 404);
    } catch (err) {
      return fail(err.message || "\u670D\u52A1\u5F02\u5E38", 500);
    }
  }
};
async function runAutomatedEmptyShellCheck(env) {
  const results = {
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    totalRecords: 0,
    checkedRecords: 0,
    emptyShellRecords: [],
    errors: []
  };
  console.log("=".repeat(50));
  console.log(`[\u81EA\u52A8\u5316\u7A7A\u58F3\u68C0\u6D4B] \u5F00\u59CB\u6267\u884C - ${results.timestamp}`);
  console.log("=".repeat(50));
  const records = await env.DB.prepare(`
    SELECT r.*, a.owner, a.qq, a.description AS app_description
    FROM icp_records r
    LEFT JOIN icp_applications a ON r.application_id = a.id
    ORDER BY r.created_at DESC
  `).all();
  results.totalRecords = records.results?.length || 0;
  console.log(`[\u81EA\u52A8\u5316\u7A7A\u58F3\u68C0\u6D4B] \u5171 ${results.totalRecords} \u6761\u5907\u6848\u8BB0\u5F55`);
  if (results.totalRecords === 0) {
    console.log("[\u81EA\u52A8\u5316\u7A7A\u58F3\u68C0\u6D4B] \u65E0\u5907\u6848\u8BB0\u5F55\uFF0C\u68C0\u6D4B\u7ED3\u675F");
    return results;
  }
  const admins = await env.DB.prepare("SELECT email FROM users WHERE role = 'admin' AND status = 'active'").all();
  const adminEmails = (admins.results || []).map((a) => a.email);
  if (adminEmails.length === 0) {
    console.warn("[\u81EA\u52A8\u5316\u7A7A\u58F3\u68C0\u6D4B] \u672A\u627E\u5230\u7BA1\u7406\u5458\u90AE\u7BB1");
  }
  for (const record of records.results || []) {
    try {
      console.log(`
[\u68C0\u6D4B] ${record.title || record.domain} (ID: ${record.id})`);
      const app = {
        ...record,
        description: record.description || record.app_description || ""
      };
      const checkResult = await checkEmptyShellSite(env, app, record.record_number);
      results.checkedRecords++;
      if (checkResult.isEmptyShell) {
        console.log(`  \u26A0\uFE0F \u68C0\u6D4B\u4E3A\u7A7A\u58F3: ${checkResult.reasons.join(", ")}`);
        for (const adminEmail of adminEmails) {
          await sendEmptyShellNotificationEmail(env, adminEmail, record, checkResult.reasons);
        }
        results.emptyShellRecords.push({
          id: record.id,
          record_number: record.record_number,
          title: record.title,
          domain: record.domain,
          reasons: checkResult.reasons,
          icpDisplayed: checkResult.details?.icpDisplayed
        });
      } else {
        console.log(`  \u2705 \u6B63\u5E38\u7F51\u7AD9`);
      }
    } catch (e) {
      console.error(`  \u274C \u68C0\u6D4B\u51FA\u9519: ${e.message}`);
      results.errors.push({
        recordId: record.id,
        error: e.message
      });
    }
  }
  console.log("\n" + "=".repeat(50));
  console.log("[\u81EA\u52A8\u5316\u7A7A\u58F3\u68C0\u6D4B] \u6267\u884C\u5B8C\u6210");
  console.log("=".repeat(50));
  console.log(`\u603B\u8BB0\u5F55\u6570: ${results.totalRecords}`);
  console.log(`\u5DF2\u68C0\u6D4B: ${results.checkedRecords}`);
  console.log(`\u7A7A\u58F3\u7F51\u7AD9: ${results.emptyShellRecords.length}`);
  console.log(`\u9519\u8BEF: ${results.errors.length}`);
  if (results.emptyShellRecords.length > 0) {
    console.log("\n\u7A7A\u58F3\u7F51\u7AD9\u5217\u8868:");
    for (const r of results.emptyShellRecords) {
      console.log(`  - ${r.title || r.domain} - ${r.reasons.join("; ")}`);
    }
  }
  return results;
}
__name(runAutomatedEmptyShellCheck, "runAutomatedEmptyShellCheck");
async function sendEmptyShellNotificationEmail(env, email, record, reasons) {
  if (!env.EMAIL_WORKER_URL) {
    console.log(`[\u90AE\u4EF6] \u672A\u914D\u7F6E EMAIL_WORKER_URL\uFF0C\u8DF3\u8FC7`);
    return;
  }
  const reasonList = reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
  const phrase = `
<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 600px; margin: 0 auto;">
  <h2 style="color: #DC2626; margin-bottom: 20px;">\u26A0\uFE0F \u7A7A\u58F3\u7F51\u7AD9\u9884\u8B66\u901A\u77E5</h2>
  
  <div style="background: #fef2f2; border: 1px solid #fecaca; border-radius: 12px; padding: 20px; margin-bottom: 20px;">
    <h3 style="margin: 0 0 12px 0; color: #991b1b; font-size: 16px;">\u{1F4CB} \u5907\u6848\u4FE1\u606F</h3>
    <table style="width: 100%; border-collapse: collapse;">
      <tr>
        <td style="padding: 8px 0; color: #64748b; font-size: 14px; width: 100px;">\u5907\u6848\u53F7</td>
        <td style="padding: 8px 0; font-size: 14px; font-weight: 600; color: #1e293b;"><img src="https://icp.250gov.cn/icon.png" style="display:inline-block;vertical-align:middle;width:1.5em;height:1.5em;margin-right:4px;" />${escapeHtml(record.record_number || "")}</td>
      </tr>
      <tr>
        <td style="padding: 8px 0; color: #64748b; font-size: 14px;">\u7AD9\u70B9\u540D\u79F0</td>
        <td style="padding: 8px 0; font-size: 14px; color: #1e293b;">${escapeHtml(record.title || "")}</td>
      </tr>
      <tr>
        <td style="padding: 8px 0; color: #64748b; font-size: 14px;">\u57DF\u540D</td>
        <td style="padding: 8px 0; font-size: 14px; color: #1e293b;">${escapeHtml(record.domain || "")}</td>
      </tr>
      <tr>
        <td style="padding: 8px 0; color: #64748b; font-size: 14px;">\u8D1F\u8D23\u4EBA</td>
        <td style="padding: 8px 0; font-size: 14px; color: #1e293b;">${escapeHtml(record.owner || "")}</td>
      </tr>
      <tr>
        <td style="padding: 8px 0; color: #64748b; font-size: 14px;">\u90AE\u7BB1</td>
        <td style="padding: 8px 0; font-size: 14px; color: #1e293b;">${escapeHtml(record.email || "")}</td>
      </tr>
    </table>
  </div>
  
  <div style="background: #fffbeb; border: 1px solid #fde68a; border-radius: 12px; padding: 20px; margin-bottom: 20px;">
    <h3 style="margin: 0 0 12px 0; color: #92400e; font-size: 16px;">\u{1F50D} \u68C0\u6D4B\u5230\u7684\u95EE\u9898</h3>
    <ul style="margin: 0; padding-left: 20px; color: #78350f;">
      ${reasonList}
    </ul>
  </div>
  
  <div style="background: #eff6ff; border-radius: 12px; padding: 20px; margin-bottom: 20px;">
    <h3 style="margin: 0 0 12px 0; color: #1e40af; font-size: 16px;">\u{1F4CC} \u5EFA\u8BAE\u63AA\u65BD</h3>
    <p style="margin: 0; color: #1e3a8a; font-size: 14px; line-height: 1.6;">
      \u8BF7\u68C0\u67E5\u4EE5\u4E0B\u4E8B\u9879\uFF1A
    </p>
    <ol style="margin: 12px 0 0 0; padding-left: 20px; color: #1e3a8a; font-size: 14px; line-height: 1.8;">
      <li>\u786E\u4FDD\u7F51\u7AD9\u57DF\u540D\u53EF\u6B63\u5E38\u8BBF\u95EE</li>
      <li>\u6DFB\u52A0\u5B9E\u9645\u6709\u6548\u7684\u5185\u5BB9</li>
      <li>\u786E\u4FDD ICP \u5907\u6848\u53F7\u5728\u7F51\u7AD9\u9875\u9762\u4E0A\u6B63\u786E\u5C55\u793A</li>
    </ol>
  </div>
  
  <p style="color: #94a3b8; font-size: 12px; text-align: center;">
    \u6B64\u90AE\u4EF6\u7531\u60A6ICP\u7CFB\u7EDF\u81EA\u52A8\u53D1\u9001\uFF0C\u8BF7\u52FF\u56DE\u590D
  </p>
</div>
  `.trim();
  try {
    await sendEmail(env, email, `\u3010\u60A6ICP\u3011\u7A7A\u58F3\u7F51\u7AD9\u9884\u8B66 - ${record.title || record.domain}`, phrase);
    console.log(`[\u90AE\u4EF6] \u9884\u8B66\u901A\u77E5\u5DF2\u53D1\u9001: ${email}`);
  } catch (e) {
    console.error(`[\u90AE\u4EF6] \u53D1\u9001\u5931\u8D25: ${e.message}`);
  }
}
__name(sendEmptyShellNotificationEmail, "sendEmptyShellNotificationEmail");
export {
  worker_default as default
};
//# sourceMappingURL=worker.js.map
