var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// worker.js
var encoder = new TextEncoder();
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET,POST,PATCH,PUT,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type,authorization"
    }
  });
}
__name(json, "json");
function ok(data = {}, status = 200) {
  return json({ ok: true, ...data }, status);
}
__name(ok, "ok");
function fail(message, status = 400) {
  return json({ ok: false, message }, status);
}
__name(fail, "fail");
async function verifyTurnstile(env, token, ip) {
  if (!env.TURNSTILE_SECRET_KEY) {
    console.error("TURNSTILE_SECRET_KEY not configured; rejecting verification");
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
async function generateSliderToken(env, targetX, ip) {
  const payload = JSON.stringify({ x: targetX, t: Date.now(), ip });
  const encoded = btoa(payload);
  const sig = await hmacSign(env.JWT_SECRET || (() => { throw new Error("JWT_SECRET is not configured"); })(), encoded);
  return `${encoded}.${sig}`;
}
__name(generateSliderToken, "generateSliderToken");
async function parseSliderToken(env, token, ip) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  try {
    const expectedSig = await hmacSign(env.JWT_SECRET || (() => { throw new Error("JWT_SECRET is not configured"); })(), encoded);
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
var rateLimitCache = /* @__PURE__ */ new Map();
async function checkRateLimit(env, key, limit = 80, windowSec = 60) {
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
    rateLimitCache.set(cacheKey, 1);
    return true;
  }
}
__name(checkRateLimit, "checkRateLimit");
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
function isHealthCheck(pathname) {
  return pathname === "/health" || pathname === "/healthcheck" || pathname === "/ping";
}
__name(isHealthCheck, "isHealthCheck");
function b64d(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4 || 4)) % 4);
  const bin = atob(padded);
  return new Uint8Array([...bin].map((c) => c.charCodeAt(0)));
}
__name(b64d, "b64d");
function b64e(bytes) {
  const bin = Array.from(bytes).map((b) => String.fromCharCode(b)).join("");
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
__name(b64e, "b64e");
async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return b64e(new Uint8Array(sig));
}
__name(hmacSign, "hmacSign");
async function getUserFromRequest(env, request) {
  const h = request.headers.get("authorization") || "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m) {
    console.log("Auth: No Bearer token found");
    return null;
  }
  const parts = m[1].split(".");
  if (parts.length !== 3) {
    console.log("Auth: Token format invalid");
    return null;
  }
  const [p1, p2, sig] = parts;
  if (!env.JWT_SECRET) {
    console.log("Auth: JWT_SECRET not configured");
    return null;
  }
  const expected = await hmacSign(env.JWT_SECRET, `${p1}.${p2}`);
  if (expected !== sig) {
    console.log("Auth: Token signature mismatch");
    return null;
  }
  try {
    const payload = JSON.parse(new TextDecoder().decode(b64d(p2)));
    const now = Math.floor(Date.now() / 1e3);
    if (!payload.exp || payload.exp < now) {
      console.log("Auth: Token expired");
      return null;
    }
    if (!payload.uid) {
      console.log("Auth: Token missing uid");
      return null;
    }
    const user = await env.DB.prepare("SELECT id, email, role, status FROM users WHERE id = ?").bind(payload.uid).first();
    if (!user) {
      console.log("Auth: User not found in DB, uid:", payload.uid);
      return null;
    }
    if (user.status !== "active") {
      console.log("Auth: User not active, status:", user.status);
      return null;
    }
    return user;
  } catch (err) {
    console.log("Auth: Error parsing token:", err.message);
    return null;
  }
}
__name(getUserFromRequest, "getUserFromRequest");
function padSerial(num, length) {
  if (num === null || num === void 0 || num === "") return "".padStart(length, "0");
  const n = Number(num);
  if (!Number.isFinite(n)) return "".padStart(length, "0");
  return String(n).padStart(length, "0");
}
__name(padSerial, "padSerial");
function clampInt(value, fallback, min, max) {
  const num = Number(value);
  if (!Number.isInteger(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}
__name(clampInt, "clampInt");
function getSerialSettings(cfg) {
  const serialLength = clampInt(cfg.serial_length, 4, 1, 6);
  const pageSize = clampInt(cfg.serial_page_size, 100, 20, 200);
  const maxSerial = Math.max(1, 10 ** serialLength - 1);
  return { serialLength, pageSize, maxSerial };
}
__name(getSerialSettings, "getSerialSettings");
function getRangeDigits(serialLength) {
  if (serialLength === 1) return Array.from({ length: 9 }, (_, i) => i + 1);
  return Array.from({ length: 10 }, (_, i) => i);
}
__name(getRangeDigits, "getRangeDigits");
function getRangeBounds(serialLength, rawDigit) {
  const digits = getRangeDigits(serialLength);
  const fallbackDigit = digits[0];
  const digit = digits.includes(Number(rawDigit)) ? Number(rawDigit) : fallbackDigit;
  if (serialLength === 1) {
    return { digit, start: digit, end: digit };
  }
  const blockSize = 10 ** (serialLength - 1);
  return {
    digit,
    // 每个前缀都是 x000 ~ x999（对于4位数就是 0xxx ~ 9xxx）
    start: digit * blockSize,
    end: (digit + 1) * blockSize - 1
  };
}
__name(getRangeBounds, "getRangeBounds");
function getBeijingYear() {
  const now = /* @__PURE__ */ new Date();
  const beijingTime = new Date(now.getTime() + 8 * 60 * 60 * 1e3);
  return beijingTime.getUTCFullYear();
}
__name(getBeijingYear, "getBeijingYear");
function isUserMode(env) {
  if (env.USER === void 0 || env.USER === null || env.USER === "") {
    return false;
  }
  const truthy = ["true", "1", "yes", "on", "1"];
  const val = String(env.USER).toLowerCase().trim();
  return truthy.includes(val);
}
__name(isUserMode, "isUserMode");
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
  let siteName = "YueICP";
  try {
    const row = await env.DB.prepare("SELECT value FROM config WHERE key = 'siteName'").first();
    if (row?.value) siteName = row.value;
  } catch {
  }
  if (env.EMAIL_WORKER_URL && env.EMAIL_WORKER_TOKEN) {
    try {
      const resp = await fetch(`${env.EMAIL_WORKER_URL}/api/email/send`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-internal-token": env.EMAIL_WORKER_TOKEN
        },
        body: JSON.stringify({
          to: email,
          template: "verifyCode",
          data: { code, siteName }
        })
      });
      if (resp.ok) {
        await recordEmailSent(env, ip);
      }
    } catch (e) {
      console.error("Email send error:", e.message);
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
  return { message: "\u9A8C\u8BC1\u6210\u529F" };
}
__name(verifyCode, "verifyCode");
async function createPublicApplication(env, body2) {
  const { domain, title, description, owner, email, emailCode, qq, siteAvatar, year, serialNo, cardStyle, outerColor, innerColor, prefix } = body2;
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
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = getSerialSettings(cfg);
  const finalCardStyle = cardStyle || cfg.card_style || "text";
  const finalOuterColor = outerColor || cfg.outer_color || "#2563EB";
  const finalInnerColor = innerColor || cfg.inner_color || "#DBEAFE";
  const finalPrefix = prefix || cfg.prefix || "\u60A6ICP";
  const finalYear = year || getBeijingYear();
  const occupied = await getSerialStatusMap(env, finalYear, maxSerial);
  let iconKey = siteAvatar;
  let finalSerialNo = serialNo;
  let result;
  if (finalSerialNo !== null && finalSerialNo !== void 0 && finalSerialNo !== "") {
    finalSerialNo = Number(finalSerialNo);
    if (!Number.isInteger(finalSerialNo) || finalSerialNo < 0 || finalSerialNo > maxSerial) {
      throw new Error(`\u5E8F\u53F7\u8D85\u51FA\u53EF\u9009\u53F7\u8303\u56F4 0-${maxSerial}`);
    }
    if (occupied.has(finalSerialNo)) throw new Error("\u5E8F\u53F7\u5DF2\u88AB\u9501\u5B9A\u6216\u5360\u7528");
    try {
      result = await env.DB.prepare(`
        INSERT INTO icp_applications
          (user_id, domain, title, description, owner, email, qq, site_avatar, year, serial_no, icon_key, card_style, outer_color, inner_color, prefix, status, created_at, updated_at)
        VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', datetime('now'), datetime('now'))
      `).bind(domain, title, description || "", owner, email, qq || null, siteAvatar || null, finalYear, finalSerialNo, iconKey, finalCardStyle, finalOuterColor, finalInnerColor, finalPrefix).run();
    } catch {
      throw new Error("\u5E8F\u53F7\u5DF2\u88AB\u9501\u5B9A\u6216\u5360\u7528");
    }
  } else {
    finalSerialNo = Math.min(Math.max(1, await getNextSerial(env, finalYear)), maxSerial);
    let scanned = 0;
    while (scanned < maxSerial) {
      if (!occupied.has(finalSerialNo)) {
        try {
          result = await env.DB.prepare(`
            INSERT INTO icp_applications
              (user_id, domain, title, description, owner, email, qq, site_avatar, year, serial_no, icon_key, card_style, outer_color, inner_color, prefix, status, created_at, updated_at)
            VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', datetime('now'), datetime('now'))
          `).bind(domain, title, description || "", owner, email, qq || null, siteAvatar || null, finalYear, finalSerialNo, iconKey, finalCardStyle, finalOuterColor, finalInnerColor, finalPrefix).run();
          await setNextSerial(env, finalYear, finalSerialNo >= maxSerial ? 1 : finalSerialNo + 1);
          break;
        } catch {
          occupied.set(finalSerialNo, "pending");
        }
      }
      finalSerialNo = finalSerialNo >= maxSerial ? 1 : finalSerialNo + 1;
      scanned += 1;
    }
    if (!result) throw new Error("\u9009\u53F7\u6C60\u5DF2\u6EE1\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5");
  }
  if (env.EMAIL_WORKER_URL && env.EMAIL_WORKER_TOKEN) {
    fetch(`${env.EMAIL_WORKER_URL}/api/email/send`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-internal-token": env.EMAIL_WORKER_TOKEN
      },
      body: JSON.stringify({
        to: email,
        template: "submitted",
        data: { title, domain }
      })
    }).catch(() => {
    });
  }
  return {
    id: result.meta.last_row_id,
    serialNo: finalSerialNo,
    serialLabel: `${finalYear}${padSerial(finalSerialNo, serialLength)}`
  };
}
__name(createPublicApplication, "createPublicApplication");
async function getConfigMap(env) {
  const cacheKey = "cfg:all";
  try {
    const cached = await env.QUERY_CACHE.get(cacheKey);
    if (cached) return JSON.parse(cached);
  } catch (_) {
  }
  const rows = await env.DB.prepare("SELECT key, value FROM config").all();
  const out = {};
  for (const item of rows.results || []) out[item.key] = item.value;
  try {
    await env.QUERY_CACHE.put(cacheKey, JSON.stringify(out), { expirationTtl: 300 });
  } catch (_) {
  }
  return out;
}
__name(getConfigMap, "getConfigMap");
function parseRecordSerial(recordNumber, year, maxSerial) {
  const cleaned = String(recordNumber || "").replace(/^\[[^\]]+\]/, "");
  const match = cleaned.match(/^悦icp备(\d{4})(\d+)号$/i);
  if (!match) return null;
  const recordYear = Number(match[1]);
  const serialNo = Number(match[2]);
  if (recordYear !== year || !Number.isInteger(serialNo) || serialNo < 0 || serialNo > maxSerial) {
    return null;
  }
  return serialNo;
}
__name(parseRecordSerial, "parseRecordSerial");
async function getSerialStatusMap(env, year, maxSerial) {
  const cacheKey = `occupied:${year}`;
  try {
    const cached = await env.QUERY_CACHE.get(cacheKey);
    if (cached) {
      const data = JSON.parse(cached);
      return new Map(data);
    }
  } catch (_) {
  }
  const [appLocks, recordLocks] = await Promise.all([
    env.DB.prepare(
      `SELECT serial_no, status FROM icp_applications
       WHERE year = ? AND serial_no IS NOT NULL AND status IN ('pending', 'approved')`
    ).bind(year).all(),
    env.DB.prepare(
      `SELECT record_number FROM icp_records
       WHERE record_number LIKE ? OR record_number LIKE ?`
    ).bind(`%\u60A6icp\u5907${year}%`, `%\u60A6ICP\u5907${year}%`).all()
  ]);
  const map = /* @__PURE__ */ new Map();
  for (const item of appLocks.results || []) {
    const serialNo = Number(item.serial_no);
    if (!Number.isInteger(serialNo) || serialNo < 0 || serialNo > maxSerial) continue;
    map.set(serialNo, item.status === "approved" ? "approved" : "pending");
  }
  for (const item of recordLocks.results || []) {
    const serialNo = parseRecordSerial(item.record_number, year, maxSerial);
    if (serialNo !== null) map.set(serialNo, "registered");
  }
  try {
    await env.QUERY_CACHE.put(cacheKey, JSON.stringify([...map]), { expirationTtl: 300 });
  } catch (_) {
  }
  return map;
}
__name(getSerialStatusMap, "getSerialStatusMap");
async function getNextSerial(env, year) {
  const k = `next_serial_${year}`;
  const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(k).first();
  if (row) return Math.max(1, Number(row.value || 1));
  await env.DB.prepare("INSERT INTO config (key, value) VALUES (?, ?)").bind(k, "1").run();
  return 1;
}
__name(getNextSerial, "getNextSerial");
async function setNextSerial(env, year, serialNo) {
  const k = `next_serial_${year}`;
  await env.DB.prepare(
    `INSERT INTO config (key, value, updated_at) VALUES (?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`
  ).bind(k, String(serialNo)).run();
}
__name(setNextSerial, "setNextSerial");
async function serialPool(env, year, rangeDigit, page) {
  const cacheKey = `pool:${year}:${rangeDigit ?? "_"}:${page ?? 1}`;
  try {
    const cached = await env.QUERY_CACHE.get(cacheKey);
    if (cached) return JSON.parse(cached);
  } catch (_) {
  }
  const cfg = await getConfigMap(env);
  const { serialLength, pageSize, maxSerial } = getSerialSettings(cfg);
  const nextSerialRaw = await getNextSerial(env, year);
  const nextSerial = nextSerialRaw > maxSerial ? 1 : nextSerialRaw;
  const occupied = await getSerialStatusMap(env, year, maxSerial);
  const defaultRangeDigit = Number(padSerial(nextSerial, serialLength)[0]);
  const bounds = getRangeBounds(serialLength, rangeDigit ?? defaultRangeDigit);
  const rangeTotal = bounds.end - bounds.start + 1;
  const rangePages = Math.max(1, Math.ceil(rangeTotal / pageSize));
  const currentPage = clampInt(page, 1, 1, rangePages);
  const pageStart = bounds.start + (currentPage - 1) * pageSize;
  const pageEnd = Math.min(bounds.end, pageStart + pageSize - 1);
  const items = [];
  for (let serialNo = pageStart; serialNo <= pageEnd; serialNo += 1) {
    const status = occupied.get(serialNo) || "available";
    items.push({
      serialNo,
      label: padSerial(serialNo, serialLength),
      status,
      disabled: status !== "available"
    });
  }
  try {
    const fancyRow = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${year}`).first();
    if (fancyRow?.value) {
      const fancySerials = new Set(JSON.parse(fancyRow.value).map((s) => Number(s)));
      for (const item of items) {
        if (fancySerials.has(item.serialNo)) {
          item.fancy = true;
        }
      }
    }
  } catch (_) {
  }
  const rangeSize = 10 ** (serialLength - 1);
  const occupiedCountByDigit = /* @__PURE__ */ new Map();
  for (const serialNo of occupied.keys()) {
    const digit = Math.floor(serialNo / rangeSize);
    occupiedCountByDigit.set(digit, (occupiedCountByDigit.get(digit) || 0) + 1);
  }
  const ranges = getRangeDigits(serialLength).map((digit) => {
    const range = getRangeBounds(serialLength, digit);
    const total = range.end - range.start + 1;
    const occupiedCount = occupiedCountByDigit.get(digit) || 0;
    return {
      digit,
      start: range.start,
      end: range.end,
      label: `${padSerial(range.start, serialLength)}-${padSerial(range.end, serialLength)}`,
      total,
      occupied: occupiedCount,
      available: Math.max(0, total - occupiedCount)
    };
  });
  const result = {
    debug: { blockSize: rangeSize, cfgSerialLength: cfg.serial_length, cfgPageSize: cfg.serial_page_size },
    nextSerial,
    recommendedLabel: padSerial(nextSerial, serialLength),
    serialLength,
    pageSize,
    totalCount: maxSerial,
    totalPages: Math.max(1, Math.ceil(maxSerial / pageSize)),
    rangeDigit: bounds.digit,
    rangeLabel: `${padSerial(bounds.start, serialLength)}-${padSerial(bounds.end, serialLength)}`,
    rangeStart: bounds.start,
    rangeEnd: bounds.end,
    rangeTotal,
    page: currentPage,
    rangePages,
    ranges,
    items
  };
  try {
    await env.QUERY_CACHE.put(cacheKey, JSON.stringify(result), { expirationTtl: 120 });
  } catch (_) {
  }
  return result;
}
__name(serialPool, "serialPool");
async function getAvailablePrefixes(env, year) {
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = getSerialSettings(cfg);
  const occupied = await getSerialStatusMap(env, year, maxSerial);
  return getRangeDigits(serialLength).map((digit) => {
    const bounds = getRangeBounds(serialLength, digit);
    let occupiedCount = 0;
    for (const serialNo of occupied.keys()) {
      if (serialNo >= bounds.start && serialNo <= bounds.end) occupiedCount += 1;
    }
    const total = bounds.end - bounds.start + 1;
    return {
      digit,
      label: `${digit}${"x".repeat(serialLength - 1)}`,
      rangeStart: bounds.start,
      rangeEnd: bounds.end,
      rangeLabel: `${padSerial(bounds.start, serialLength)}-${padSerial(bounds.end, serialLength)}`,
      total,
      occupied: occupiedCount,
      available: Math.max(0, total - occupiedCount),
      occupancyRate: total > 0 ? Math.round(occupiedCount / total * 100) : 0,
      isFull: occupiedCount >= total
    };
  });
}
__name(getAvailablePrefixes, "getAvailablePrefixes");
async function validateSerialAvailability(env, year, serialNo) {
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = getSerialSettings(cfg);
  if (!Number.isInteger(serialNo) || serialNo < 0 || serialNo > maxSerial) {
    return {
      available: false,
      reason: `\u5E8F\u53F7\u8D85\u51FA\u6709\u6548\u8303\u56F4 0-${maxSerial}`,
      serialNo,
      year
    };
  }
  const currentYear = getBeijingYear();
  if (!Number.isInteger(year) || year < 2020 || year > currentYear + 1) {
    return {
      available: false,
      reason: "\u65E0\u6548\u7684\u5E74\u4EFD\u53C2\u6570",
      serialNo,
      year
    };
  }
  const occupied = await getSerialStatusMap(env, year, maxSerial);
  const status = occupied.get(serialNo);
  if (status) {
    const reasonMap = {
      pending: "\u8BE5\u5E8F\u53F7\u5DF2\u88AB\u5176\u4ED6\u7528\u6237\u7533\u8BF7\uFF0C\u6B63\u5728\u5BA1\u6838\u4E2D",
      approved: "\u8BE5\u5E8F\u53F7\u5DF2\u88AB\u5176\u4ED6\u7528\u6237\u7533\u8BF7\u5E76\u901A\u8FC7\u5BA1\u6838",
      registered: "\u8BE5\u5E8F\u53F7\u5DF2\u88AB\u6CE8\u518C\u4F7F\u7528"
    };
    return {
      available: false,
      reason: reasonMap[status] || "\u8BE5\u5E8F\u53F7\u5DF2\u88AB\u5360\u7528",
      status,
      serialNo,
      year
    };
  }
  return {
    available: true,
    serialNo,
    year,
    label: padSerial(serialNo, serialLength)
  };
}
__name(validateSerialAvailability, "validateSerialAvailability");
async function createApplication(env, user, body2) {
  const domain = String(body2.domain || "").trim();
  const title = String(body2.title || "").trim();
  const description = String(body2.description || "").trim();
  const owner = String(body2.owner || "").trim();
  const email = String(body2.email || "").trim().toLowerCase();
  const emailCode = String(body2.emailCode || "").trim();
  const qq = body2.qq ? String(body2.qq).trim() : null;
  const siteAvatar = body2.siteAvatar ? String(body2.siteAvatar).trim() : null;
  const year = Number(body2.year || getBeijingYear());
  const serialInput = body2.serialNo === null || body2.serialNo === void 0 || body2.serialNo === "" ? null : Number(body2.serialNo);
  if (!domain || !title || !owner || !email || !emailCode) {
    throw new Error("\u7533\u8BF7\u53C2\u6570\u4E0D\u5B8C\u6574");
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error("\u90AE\u7BB1\u683C\u5F0F\u4E0D\u6B63\u786E");
  }
  const now = Math.floor(Date.now() / 1e3);
  const codeRecord = await env.DB.prepare(
    "SELECT value FROM config WHERE key = ?"
  ).bind(`verify_code_${email}`).first();
  if (!codeRecord) {
    throw new Error("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
  }
  const [storedCode, expiresAt] = codeRecord.value.split(":");
  if (now > Number(expiresAt)) {
    await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
    throw new Error("\u9A8C\u8BC1\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u91CD\u65B0\u83B7\u53D6");
  }
  if (emailCode !== storedCode) {
    throw new Error("\u9A8C\u8BC1\u7801\u9519\u8BEF");
  }
  await env.DB.prepare("DELETE FROM config WHERE key = ?").bind(`verify_code_${email}`).run();
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = getSerialSettings(cfg);
  const cardStyle = String(body2.cardStyle || cfg.card_style || "text");
  const outerColor = String(body2.outerColor || cfg.outer_color || "#2563EB");
  const innerColor = String(body2.innerColor || cfg.inner_color || "#DBEAFE");
  const prefix = String(body2.prefix || cfg.prefix || "\u60A6ICP");
  const occupied = await getSerialStatusMap(env, year, maxSerial);
  let iconKey = siteAvatar;
  async function doInsert(serialNo2) {
    return env.DB.prepare(
      `INSERT INTO icp_applications
        (user_id, domain, title, description, owner, email, qq, site_avatar, year, serial_no, icon_key, card_style, outer_color, inner_color, prefix, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', datetime('now'), datetime('now'))`
    ).bind(user.id, domain, title, description, owner, email, qq, siteAvatar, year, serialNo2, iconKey, cardStyle, outerColor, innerColor, prefix).run();
  }
  __name(doInsert, "doInsert");
  let serialNo = serialInput;
  let result;
  if (serialNo !== null) {
    if (!Number.isInteger(serialNo) || serialNo < 0 || serialNo > maxSerial) {
      throw new Error(`\u5E8F\u53F7\u8D85\u51FA\u53EF\u9009\u53F7\u8303\u56F4 0-${maxSerial}`);
    }
    if (occupied.has(serialNo)) throw new Error("\u5E8F\u53F7\u5DF2\u88AB\u9501\u5B9A\u6216\u5360\u7528");
    try {
      result = await doInsert(serialNo);
    } catch {
      throw new Error("\u5E8F\u53F7\u5DF2\u88AB\u9501\u5B9A\u6216\u5360\u7528");
    }
  } else {
    serialNo = Math.min(Math.max(1, await getNextSerial(env, year)), maxSerial);
    let scanned = 0;
    while (scanned < maxSerial) {
      if (!occupied.has(serialNo)) {
        try {
          result = await doInsert(serialNo);
          await setNextSerial(env, year, serialNo >= maxSerial ? 1 : serialNo + 1);
          break;
        } catch {
          occupied.set(serialNo, "pending");
        }
      }
      serialNo = serialNo >= maxSerial ? 1 : serialNo + 1;
      scanned += 1;
    }
    if (!result) throw new Error("\u9009\u53F7\u6C60\u5DF2\u6EE1\uFF0C\u8BF7\u8C03\u6574\u5907\u6848\u53F7\u4F4D\u6570\u6216\u7B49\u5F85\u91CA\u653E");
  }
  return {
    id: result.meta.last_row_id,
    serialNo,
    serialLabel: `${year}${padSerial(serialNo, serialLength)}`
  };
}
__name(createApplication, "createApplication");
async function autoPickSerial(env, year) {
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = getSerialSettings(cfg);
  const currentYear = getBeijingYear();
  const finalYear = Number(year) || currentYear;
  if (!Number.isInteger(finalYear) || finalYear < 2020 || finalYear > currentYear + 1) {
    throw new Error("\u65E0\u6548\u7684\u5E74\u4EFD\u53C2\u6570");
  }
  const occupied = await getSerialStatusMap(env, finalYear, maxSerial);
  const available = [];
  for (let serialNo2 = 0; serialNo2 <= maxSerial; serialNo2++) {
    if (!occupied.has(serialNo2)) {
      available.push(serialNo2);
    }
  }
  if (available.length === 0) {
    throw new Error("\u9009\u53F7\u6C60\u5DF2\u6EE1\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5");
  }
  const randomIndex = Math.floor(Math.random() * available.length);
  const serialNo = available[randomIndex];
  return {
    serialNo,
    serialLabel: `${finalYear}${padSerial(serialNo, serialLength)}`
  };
}
__name(autoPickSerial, "autoPickSerial");
async function body(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}
__name(body, "body");
var worker_default = {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return ok();
    try {
      const url = new URL(request.url);
      if (isHealthCheck(url.pathname)) {
        return ok({
          status: "ok",
          timestamp: Date.now(),
          userMode: isUserMode(env)
        });
      }
      const ip = request.headers.get("cf-connecting-ip") || "0.0.0.0";
      const pass = await checkRateLimit(env, `${ip}:${url.pathname}`);
      if (!pass) return fail("\u8BBF\u95EE\u8FC7\u4E8E\u9891\u7E41", 429);
      if (request.method === "GET" && url.pathname === "/api/public/serial-pool") {
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u7528\u6237\u6A21\u5F0F\u4E0B\u4E0D\u53EF\u7528", 403);
        try {
          const year = Number(url.searchParams.get("year") || getBeijingYear());
          const rangeDigit = url.searchParams.get("rangeDigit");
          const page = Number(url.searchParams.get("page") || 1);
          console.error("DEBUG serial-pool: year=", year, "rangeDigit=", rangeDigit, "page=", page);
          const result = await serialPool(env, year, rangeDigit === null ? null : Number(rangeDigit), page);
          console.error("DEBUG serial-pool: success");
          return ok(result);
        } catch (e) {
          console.error("DEBUG serial-pool ERROR:", e.message, e.stack);
          return fail(`\u9009\u53F7\u6C60\u52A0\u8F7D\u5931\u8D25: ${e.message}
${e.stack || ""}`, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/public/serial-prefixes") {
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u7528\u6237\u6A21\u5F0F\u4E0B\u4E0D\u53EF\u7528", 403);
        try {
          const year = Number(url.searchParams.get("year") || getBeijingYear());
          console.error("DEBUG serial-prefixes: year=", year);
          const prefixes = await getAvailablePrefixes(env, year);
          console.error("DEBUG serial-prefixes: success, count=", prefixes.length);
          return ok({ prefixes });
        } catch (e) {
          console.error("DEBUG serial-prefixes ERROR:", e.message, e.stack);
          return fail(`\u524D\u7F00\u5217\u8868\u52A0\u8F7D\u5931\u8D25: ${e.message}
${e.stack || ""}`, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/public/serial-check") {
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u7528\u6237\u6A21\u5F0F\u4E0B\u4E0D\u53EF\u7528", 403);
        try {
          const year = Number(url.searchParams.get("year") || getBeijingYear());
          const serialNo = Number(url.searchParams.get("serialNo"));
          if (!Number.isInteger(year) || !Number.isInteger(serialNo)) {
            return fail("\u53C2\u6570\u9519\u8BEF\uFF1Ayear \u548C serialNo \u5FC5\u987B\u4E3A\u6574\u6570");
          }
          return ok(await validateSerialAvailability(env, year, serialNo));
        } catch (e) {
          return fail(`\u5E8F\u53F7\u6821\u9A8C\u5931\u8D25: ${e.message}`, 500);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/auth/slider-verify") {
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u975E\u7528\u6237\u6A21\u5F0F\u4E0B\u53EF\u7528", 403);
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
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u7528\u6237\u6A21\u5F0F\u4E0B\u4E0D\u53EF\u7528", 403);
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
        const codePass = await checkRateLimit(env, `send_code:${ip2}`, 5, 60);
        if (!codePass) return fail("\u53D1\u9001\u8FC7\u4E8E\u9891\u7E41\uFF0C\u8BF7\u7A0D\u540E\u518D\u8BD5", 429);
        try {
          const result = await sendVerificationCode(env, email, ip2);
          return ok(result);
        } catch (e) {
          return fail(e.message, 500);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/auth/verify-code") {
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u7528\u6237\u6A21\u5F0F\u4E0B\u4E0D\u53EF\u7528", 403);
        const b = await body(request);
        const { email, code } = b || {};
        if (!email || !code) return fail("\u90AE\u7BB1\u548C\u9A8C\u8BC1\u7801\u4E0D\u80FD\u4E3A\u7A7A", 400);
        try {
          const result = await verifyCode(env, email, code);
          return ok(result);
        } catch (e) {
          return fail(e.message, 400);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/public/apply") {
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u7528\u6237\u6A21\u5F0F\u4E0B\u4E0D\u53EF\u7528", 403);
        const b = await body(request);
        try {
          const result = await createPublicApplication(env, b);
          return ok({ application: result }, 201);
        } catch (e) {
          return fail(e.message, 400);
        }
      }
      if (request.method === "POST" && url.pathname === "/api/public/auto-pick") {
        if (isUserMode(env)) return fail("\u8BE5\u63A5\u53E3\u5728\u7528\u6237\u6A21\u5F0F\u4E0B\u4E0D\u53EF\u7528", 403);
        try {
          const year = Number(url.searchParams.get("year") || getBeijingYear());
          const result = await autoPickSerial(env, year);
          return ok(result);
        } catch (e) {
          return fail(e.message, 400);
        }
      }
      const user = await getUserFromRequest(env, request);
      if (!user) return fail("\u672A\u767B\u5F55", 401);
      if (request.method === "GET" && url.pathname === "/api/user/serial-pool") {
        const year = Number(url.searchParams.get("year") || getBeijingYear());
        const rangeDigit = url.searchParams.get("rangeDigit");
        const page = Number(url.searchParams.get("page") || 1);
        return ok(await serialPool(env, year, rangeDigit === null ? null : Number(rangeDigit), page));
      }
      if (request.method === "GET" && url.pathname === "/api/user/serial-prefixes") {
        const year = Number(url.searchParams.get("year") || getBeijingYear());
        return ok({ prefixes: await getAvailablePrefixes(env, year) });
      }
      if (request.method === "GET" && url.pathname === "/api/user/serial-check") {
        const year = Number(url.searchParams.get("year") || getBeijingYear());
        const serialNo = Number(url.searchParams.get("serialNo"));
        if (!Number.isInteger(year) || !Number.isInteger(serialNo)) {
          return fail("\u53C2\u6570\u9519\u8BEF\uFF1Ayear \u548C serialNo \u5FC5\u987B\u4E3A\u6574\u6570");
        }
        const cfg = await getConfigMap(env);
        const { maxSerial } = getSerialSettings(cfg);
        if (serialNo < 1 || serialNo > maxSerial) {
          return fail(`\u5E8F\u53F7\u8D85\u51FA\u8303\u56F4 1-${maxSerial}`);
        }
        return ok(await validateSerialAvailability(env, year, serialNo));
      }
      if (request.method === "POST" && url.pathname === "/api/user/applications") {
        const b = await body(request);
        const created = await createApplication(env, user, b);
        if (env.EMAIL_WORKER_URL && env.EMAIL_WORKER_TOKEN) {
          fetch(`${env.EMAIL_WORKER_URL}/api/email/send`, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-internal-token": env.EMAIL_WORKER_TOKEN
            },
            body: JSON.stringify({
              to: user.email,
              template: "submitted",
              data: { title: b.title, domain: b.domain }
            })
          }).catch(() => {
          });
        }
        return ok({ application: created }, 201);
      }
      if (request.method === "POST" && url.pathname === "/api/user/auto-pick") {
        try {
          const year = Number(url.searchParams.get("year") || getBeijingYear());
          const result = await autoPickSerial(env, year);
          return ok(result);
        } catch (e) {
          return fail(e.message, 400);
        }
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
