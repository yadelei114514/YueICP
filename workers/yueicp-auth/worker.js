var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// worker.js
var encoder = new TextEncoder();
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": headers["access-control-allow-origin"] || "https://icp.250gov.cn",
      "access-control-allow-methods": "GET,POST,PATCH,PUT,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type,authorization",
      ...headers
    }
  });
}
__name(json, "json");
function ok(data = {}, status = 200) {
  return json({ ok: true, ...data }, status);
}
__name(ok, "ok");
function fail(message, status = 400, extra = {}) {
  return json({ ok: false, message, ...extra }, status);
}
__name(fail, "fail");
var ALLOWED_ORIGINS = [
  "https://icp.250gov.cn",
  "https://icp-auth.250gov.cn",
  "https://icp-app.250gov.cn",
  "https://icp-admin.250gov.cn",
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
function handleOptions(request) {
  if (request.method === "OPTIONS") {
    return json({ ok: true }, 200, { "access-control-allow-origin": getAllowedOrigin(request) });
  }
  return null;
}
__name(handleOptions, "handleOptions");
function base64UrlEncode(bytes) {
  const bin = Array.from(bytes).map((b) => String.fromCharCode(b)).join("");
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
__name(base64UrlEncode, "base64UrlEncode");
function base64UrlDecode(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4 || 4)) % 4);
  const bin = atob(padded);
  return new Uint8Array([...bin].map((c) => c.charCodeAt(0)));
}
__name(base64UrlDecode, "base64UrlDecode");
async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return base64UrlEncode(new Uint8Array(sig));
}
__name(hmacSign, "hmacSign");
async function hashPassword(password, salt) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(`${salt}:${password}`));
  return base64UrlEncode(new Uint8Array(digest));
}
__name(hashPassword, "hashPassword");
function makeSalt() {
  const arr = new Uint8Array(16);
  crypto.getRandomValues(arr);
  return base64UrlEncode(arr);
}
__name(makeSalt, "makeSalt");
async function signToken(payload, secret, expiresInSec = 7 * 24 * 3600) {
  const now = Math.floor(Date.now() / 1e3);
  const header = { alg: "HS256", typ: "JWT" };
  const body = { ...payload, iat: now, exp: now + expiresInSec };
  const h = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const p = base64UrlEncode(encoder.encode(JSON.stringify(body)));
  const sig = await hmacSign(secret, `${h}.${p}`);
  return `${h}.${p}.${sig}`;
}
__name(signToken, "signToken");
async function verifyToken(token, secret) {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [h, p, sig] = parts;
  const expected = await hmacSign(secret, `${h}.${p}`);
  if (expected !== sig) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(p)));
    const now = Math.floor(Date.now() / 1e3);
    if (!payload.exp || payload.exp < now) return null;
    return payload;
  } catch {
    return null;
  }
}
__name(verifyToken, "verifyToken");
function readBearerToken(request) {
  const h = request.headers.get("authorization") || "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1] : "";
}
__name(readBearerToken, "readBearerToken");
var rateLimitCache = /* @__PURE__ */ new Map();
async function checkRateLimit(env, key, limit = 30, windowSec = 60) {
  const now = Date.now();
  const slot = Math.floor(now / 1e3 / windowSec);
  const cacheKey = `${slot}:${key}:${limit}`;
  const cached = rateLimitCache.get(cacheKey);
  if (cached !== void 0) {
    if (cached >= limit) {
      return { allowed: false, remaining: 0 };
    }
    rateLimitCache.set(cacheKey, cached + 1);
    return { allowed: true, remaining: limit - cached - 1 };
  }
  if (!env.RATE_LIMIT) return { allowed: true, remaining: limit };
  try {
    const k = `rl:${slot}:${key}`;
    const val = Number(await env.RATE_LIMIT.get(k) || "0");
    if (val === 0) {
      await env.RATE_LIMIT.put(k, "1", { expirationTtl: windowSec + 2 });
    }
    rateLimitCache.set(cacheKey, val + 1);
    if (val >= limit) return { allowed: false, remaining: 0 };
    return { allowed: true, remaining: limit - val - 1 };
  } catch {
    rateLimitCache.set(cacheKey, limit + 1);
    return { allowed: false, remaining: 0 };
  }
}
__name(checkRateLimit, "checkRateLimit");
var initPromise;
var schemaStatements = [
  `CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS icp_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    owner TEXT NOT NULL,
    email TEXT NOT NULL,
    qq TEXT,
    site_avatar TEXT,
    year INTEGER NOT NULL,
    serial_no INTEGER,
    icon_key TEXT,
    card_style TEXT NOT NULL DEFAULT 'text',
    outer_color TEXT NOT NULL DEFAULT '#2563EB',
    inner_color TEXT NOT NULL DEFAULT '#DBEAFE',
    prefix TEXT NOT NULL DEFAULT '\u60A6ICP',
    status TEXT NOT NULL DEFAULT 'pending',
    reject_reason TEXT,
    record_number TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(year, serial_no)
  )`,
  `CREATE TABLE IF NOT EXISTS icp_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    application_id INTEGER,
    record_number TEXT NOT NULL UNIQUE,
    domain TEXT NOT NULL,
    title TEXT NOT NULL,
    icon_key TEXT,
    card_style TEXT NOT NULL DEFAULT 'text',
    outer_color TEXT NOT NULL DEFAULT '#2563EB',
    inner_color TEXT NOT NULL DEFAULT '#DBEAFE',
    prefix TEXT NOT NULL DEFAULT '\u60A6ICP',
    approved_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS query_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    keyword TEXT,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS jump_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_number TEXT,
    target_url TEXT,
    ip TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS site_visits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER,
    admin_email TEXT,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    detail TEXT,
    ip TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`
];
async function seed(env) {
  const adminEmail = String(env.ADMIN_INITIAL_EMAIL || "").trim().toLowerCase();
  const initialPassword = String(env.ADMIN_INITIAL_PASSWORD || "");
  if (adminEmail && initialPassword) {
    if (initialPassword.length < 12) throw new Error("ADMIN_INITIAL_PASSWORD must be at least 12 characters");
    const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(adminEmail).first();
    if (!exists) {
      const salt = makeSalt();
      const passwordHash = await hashPassword(initialPassword, salt);
      await env.DB.prepare(
        "INSERT INTO users (email, password_hash, salt, role, status) VALUES (?, ?, ?, ?, ?)"
      ).bind(adminEmail, passwordHash, salt, "admin", "active").run();
    }
  }
  const defaults = [
    ["serial_length", "4"],
    ["serial_page_size", "100"],
    ["card_style", "text"],
    ["prefix", "\u60A6ICP"],
    ["outer_color", "#2563EB"],
    ["inner_color", "#DBEAFE"]
  ];
  const year = (/* @__PURE__ */ new Date()).getFullYear();
  defaults.push([`next_serial_${year}`, "1"]);
  defaults.push(["api_rate_limit", "10"]);
  defaults.push(["csv_delimiter", ","]);
  defaults.push(["review_whitelist", ""]);
  defaults.push(["api_whitelist_domains", ""]);
  defaults.push(["api_whitelist_ips", ""]);
  for (const [key, value] of defaults) {
    await env.DB.prepare(
      "INSERT INTO config (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING"
    ).bind(key, value).run();
  }
  await env.DB.prepare(
    "INSERT INTO config (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING"
  ).bind("init_done", "1").run();
}
__name(seed, "seed");
async function ensureInitialized(env) {
  if (!env.DB) {
    throw new Error("D1 \u6570\u636E\u5E93\u672A\u7ED1\u5B9A\uFF1A\u8BF7\u5728 auth-worker \u4E2D\u7ED1\u5B9A\u53D8\u91CF\u540D `DB`");
  }
  if (!initPromise) {
    initPromise = (async () => {
      for (const sql of schemaStatements) {
        await env.DB.prepare(sql).run();
      }
      try {
        await env.DB.prepare("ALTER TABLE api_keys ADD COLUMN allowed_domains TEXT NOT NULL DEFAULT ''").run();
      } catch {
      }
      try {
        await env.DB.prepare("ALTER TABLE api_keys ADD COLUMN allowed_ips TEXT NOT NULL DEFAULT ''").run();
      } catch {
      }
      try {
        await env.DB.prepare("ALTER TABLE api_keys ADD COLUMN rate_limit INTEGER NOT NULL DEFAULT 0").run();
      } catch {
      }
      const init = await env.DB.prepare("SELECT value FROM config WHERE key = 'init_done'").first();
      if (!init) {
        await seed(env);
      }
    })().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  return initPromise;
}
__name(ensureInitialized, "ensureInitialized");
async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}
__name(readJson, "readJson");
async function authUser(env, request) {
  const token = readBearerToken(request);
  const payload = await verifyToken(token, env.JWT_SECRET);
  if (!payload) return null;
  return env.DB.prepare("SELECT id, email, role, status, created_at FROM users WHERE id = ?").bind(payload.uid).first();
}
__name(authUser, "authUser");
var worker_default = {
  async fetch(request, env) {
    const opt = handleOptions(request);
    if (opt) return opt;
    try {
      await ensureInitialized(env);
      const ip = request.headers.get("cf-connecting-ip") || "0.0.0.0";
      const url = new URL(request.url);
      if (url.pathname === "/health" || url.pathname === "/healthcheck" || url.pathname === "/ping") {
        return ok({ status: "ok", timestamp: Date.now() });
      }
      const rate = await checkRateLimit(env, `${ip}:${url.pathname}`, 40, 60);
      if (!rate.allowed) return fail("\u8BF7\u6C42\u8FC7\u4E8E\u9891\u7E41", 429);
      if (request.method === "POST" && url.pathname === "/api/auth/register") {
        const body = await readJson(request);
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        const emailCode = String(body.emailCode || "").trim();
        const regConfig = await env.DB.prepare(
          "SELECT value FROM config WHERE key = 'enable_registration'"
        ).first();
        if (regConfig?.value === "false") {
          return fail("\u6CE8\u518C\u529F\u80FD\u5DF2\u5173\u95ED\uFF0C\u8BF7\u8054\u7CFB\u7BA1\u7406\u5458", 403);
        }
        if (!email || password.length < 6) return fail("\u53C2\u6570\u4E0D\u5408\u6CD5");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail("\u90AE\u7BB1\u683C\u5F0F\u4E0D\u6B63\u786E");
        if (!emailCode) return fail("\u8BF7\u8F93\u5165\u90AE\u7BB1\u9A8C\u8BC1\u7801");
        const now = Math.floor(Date.now() / 1e3);
        const codeRecord = await env.DB.prepare(
          "SELECT value FROM config WHERE key = ?"
        ).bind(`verify_code_${email}`).first();
        if (!codeRecord) {
          return fail("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
        }
        const [storedCode, expiresAt] = codeRecord.value.split(":");
        if (now > Number(expiresAt)) {
          await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
          return fail("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
        }
        if (emailCode !== storedCode) {
          return fail("\u9A8C\u8BC1\u7801\u9519\u8BEF");
        }
        await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
        const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
        if (exists) return fail("\u90AE\u7BB1\u5DF2\u6CE8\u518C", 409);
        const salt = makeSalt();
        const passHash = await hashPassword(password, salt);
        const { meta } = await env.DB.prepare(
          "INSERT INTO users (email, password_hash, salt, role, status) VALUES (?, ?, ?, ?, ?)"
        ).bind(email, passHash, salt, "user", "active").run();
        const token = await signToken({ uid: meta.last_row_id, role: "user", email }, env.JWT_SECRET);
        return ok({ token, user: { id: meta.last_row_id, email, role: "user", status: "active" } }, 201);
      }
      if (request.method === "POST" && url.pathname === "/api/auth/login") {
        const body = await readJson(request);
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        const user = await env.DB.prepare(
          "SELECT id, email, role, status, password_hash, salt FROM users WHERE email = ?"
        ).bind(email).first();
        if (!user) return fail("\u8D26\u53F7\u6216\u5BC6\u7801\u9519\u8BEF", 401);
        if (user.status !== "active") return fail("\u8D26\u53F7\u5DF2\u88AB\u7981\u7528", 403);
        const passHash = await hashPassword(password, user.salt);
        if (passHash !== user.password_hash) return fail("\u8D26\u53F7\u6216\u5BC6\u7801\u9519\u8BEF", 401);
        const token = await signToken({ uid: user.id, role: user.role, email: user.email }, env.JWT_SECRET);
        return ok({ token, user: { id: user.id, email: user.email, role: user.role, status: user.status } });
      }
      if (request.method === "GET" && url.pathname === "/api/auth/me") {
        const user = await authUser(env, request);
        if (!user) return fail("\u672A\u767B\u5F55\u6216\u767B\u5F55\u5DF2\u8FC7\u671F", 401);
        return ok({ user });
      }
      if (request.method === "POST" && url.pathname === "/api/auth/send-code") {
        const body = await readJson(request);
        const email = String(body.email || "").trim().toLowerCase();
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return fail("\u90AE\u7BB1\u683C\u5F0F\u4E0D\u6B63\u786E");
        }
        const code = String(Math.floor(1e5 + Math.random() * 9e5));
        const expiresAt = Math.floor(Date.now() / 1e3) + 300;
        try {
          await env.DB.prepare(`
            INSERT INTO config (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
          `).bind(`verify_code_${email}`, `${code}:${expiresAt}`).run();
        } catch (e) {
          console.error(`\u9A8C\u8BC1\u7801\u5B58\u50A8\u5931\u8D25: ${e.message}`);
          return fail("\u9A8C\u8BC1\u7801\u5B58\u50A8\u5931\u8D25");
        }
        if (env.EMAIL_WORKER_URL && env.EMAIL_WORKER_TOKEN) {
          try {
            const res = await fetch(`${env.EMAIL_WORKER_URL}/api/email/send`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                "x-internal-token": env.EMAIL_WORKER_TOKEN
              },
              body: JSON.stringify({
                to: email,
                template: "verifyCode",
                data: { code }
              })
            });
            const responseText = await res.text();
            console.log(`\u90AE\u4EF6\u53D1\u9001\u54CD\u5E94: ${res.status} - ${responseText}`);
            if (!res.ok) {
              console.error(`\u90AE\u4EF6\u53D1\u9001\u5931\u8D25: ${res.status} ${res.statusText}`);
            }
          } catch (e) {
            console.error("\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
          }
        } else {
          console.warn("\u90AE\u4EF6\u670D\u52A1\u672A\u914D\u7F6E: EMAIL_WORKER_URL \u6216 EMAIL_WORKER_TOKEN \u7F3A\u5931");
        }
        return ok({ message: "\u9A8C\u8BC1\u7801\u5DF2\u53D1\u9001" });
      }
      if (request.method === "POST" && url.pathname === "/api/auth/verify-code") {
        const body = await readJson(request);
        const email = String(body.email || "").trim().toLowerCase();
        const code = String(body.code || "").trim();
        if (!email || !code) {
          return fail("\u90AE\u7BB1\u548C\u9A8C\u8BC1\u7801\u4E0D\u80FD\u4E3A\u7A7A");
        }
        const record = await env.DB.prepare(
          "SELECT value FROM config WHERE key = ?"
        ).bind(`verify_code_${email}`).first();
        if (!record) {
          return fail("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
        }
        const [storedCode, expiresAt] = record.value.split(":");
        const now = Math.floor(Date.now() / 1e3);
        if (now > Number(expiresAt)) {
          await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
          return fail("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
        }
        if (code !== storedCode) {
          return fail("\u9A8C\u8BC1\u7801\u9519\u8BEF");
        }
        await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
        return ok({ valid: true });
      }
      if (request.method === "POST" && url.pathname === "/api/auth/reset-password") {
        const body = await readJson(request);
        const email = String(body.email || "").trim().toLowerCase();
        const code = String(body.code || "").trim();
        const newPassword = String(body.newPassword || "");
        if (!email || !code || !newPassword) {
          return fail("\u90AE\u7BB1\u3001\u9A8C\u8BC1\u7801\u548C\u65B0\u5BC6\u7801\u4E0D\u80FD\u4E3A\u7A7A");
        }
        if (newPassword.length < 6) {
          return fail("\u65B0\u5BC6\u7801\u81F3\u5C116\u4F4D");
        }
        const record = await env.DB.prepare(
          "SELECT value FROM config WHERE key = ?"
        ).bind(`verify_code_${email}`).first();
        if (!record) {
          return fail("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
        }
        const [storedCode, expiresAt] = record.value.split(":");
        const now = Math.floor(Date.now() / 1e3);
        if (now > Number(expiresAt)) {
          await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
          return fail("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
        }
        if (code !== storedCode) {
          return fail("\u9A8C\u8BC1\u7801\u9519\u8BEF");
        }
        await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
        const user = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ?"
        ).bind(email).first();
        if (!user) {
          return fail("\u8BE5\u90AE\u7BB1\u672A\u6CE8\u518C", 404);
        }
        const salt = makeSalt();
        const passwordHash = await hashPassword(newPassword, salt);
        await env.DB.prepare(
          "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?"
        ).bind(passwordHash, salt, user.id).run();
        return ok({ message: "\u5BC6\u7801\u91CD\u7F6E\u6210\u529F\uFF0C\u8BF7\u4F7F\u7528\u65B0\u5BC6\u7801\u767B\u5F55" });
      }
      return fail("\u63A5\u53E3\u4E0D\u5B58\u5728", 404);
    } catch (err) {
      return fail(err.message || "\u670D\u52A1\u5F02\u5E38", 500);
    }
  }
};
export {
  worker_default as default
};
//# sourceMappingURL=worker.js.map
