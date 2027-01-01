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
      "access-control-allow-methods": "GET,POST,PATCH,PUT,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type,authorization"
    }
  });
}
__name(json, "json");
var ALLOWED_ORIGINS = [
  "https://icp.250gov.cn",
  "https://icp-app.250gov.cn",
  "https://icp-admin.250gov.cn",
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
function sanitizeSort(sort, allowed = ["default", "hot", "time"]) {
  return allowed.includes(sort) ? sort : "default";
}
__name(sanitizeSort, "sanitizeSort");
function sanitizeOrder(order) {
  return order === "asc" ? "ASC" : "DESC";
}
__name(sanitizeOrder, "sanitizeOrder");
function sanitizeDate(str) {
  if (/^\d{4}-\d{2}-\d{2}$/.test(str)) return str;
  return (/* @__PURE__ */ new Date()).toISOString().split("T")[0];
}
__name(sanitizeDate, "sanitizeDate");
function ok(data = {}, status = 200, origin) {
  return json({ ok: true, ...data }, status, origin);
}
__name(ok, "ok");
function fail(message, status = 400, origin) {
  return json({ ok: false, message }, status, origin);
}
__name(fail, "fail");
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
  if (!m) return null;
  const parts = m[1].split(".");
  if (parts.length !== 3) return null;
  const [p1, p2, sig] = parts;
  const expected = await hmacSign(env.JWT_SECRET, `${p1}.${p2}`);
  if (expected !== sig) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(b64d(p2)));
    const now = Math.floor(Date.now() / 1e3);
    if (!payload.exp || payload.exp < now) return null;
    const user = await env.DB.prepare("SELECT id, email, role, status FROM users WHERE id = ?").bind(payload.uid).first();
    if (!user || user.status !== "active") return null;
    return user;
  } catch {
    return null;
  }
}
__name(getUserFromRequest, "getUserFromRequest");
async function hashApiKey(key) {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key));
  return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(hashApiKey, "hashApiKey");
function checkApiKeyWhitelist(keyRow, origin, ip) {
  const domains = (keyRow.allowed_domains || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const ips = (keyRow.allowed_ips || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (domains.length === 0 && ips.length === 0) return true;
  if (domains.length > 0 && origin) {
    try {
      const originHost = new URL(origin).hostname.toLowerCase();
      if (domains.some((d) => originHost === d || originHost.endsWith("." + d))) return true;
    } catch {
    }
  }
  if (ips.length > 0 && ip) {
    if (ips.some((i) => ip === i || ip.startsWith(i))) return true;
  }
  return false;
}
__name(checkApiKeyWhitelist, "checkApiKeyWhitelist");
async function checkGlobalWhitelist(env, origin, ip) {
  try {
    const cfg = await getConfigMap(env, true);
    const domains = (cfg.api_whitelist_domains || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    const ips = (cfg.api_whitelist_ips || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (domains.length === 0 && ips.length === 0) return false;
    if (domains.length > 0 && origin) {
      try {
        const host = new URL(origin).hostname.toLowerCase();
        if (domains.some((d) => host === d || host.endsWith("." + d))) return true;
      } catch {
      }
    }
    if (ips.length > 0 && ip) {
      if (ips.some((i) => ip === i || ip.startsWith(i))) return true;
    }
  } catch {
  }
  return false;
}
__name(checkGlobalWhitelist, "checkGlobalWhitelist");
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
async function getFancySerials(env, year) {
  try {
    const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${year}`).first();
    if (row?.value) {
      const raw = JSON.parse(row.value);
      return [...new Set(raw.map((s) => String(s).padStart(4, "0")))];
    }
  } catch {
  }
  return [];
}
__name(getFancySerials, "getFancySerials");
async function loadFancyConfig(env, years) {
  const result = {};
  const unique = [...new Set(years.filter((y) => y != null))];
  await Promise.all(unique.map(async (y) => {
    try {
      const row = await env.DB.prepare("SELECT value FROM config WHERE key = ?").bind(`fancy:${y}`).first();
      if (row?.value) {
        result[y] = new Set(JSON.parse(row.value).map((s) => String(s).padStart(4, "0")));
      }
    } catch {
    }
  }));
  return result;
}
__name(loadFancyConfig, "loadFancyConfig");
async function getSerialStatusMap(env, year, maxSerial) {
  const cacheKey = `occupied:${year}`;
  try {
    const cached = await env.QUERY_CACHE.get(cacheKey);
    if (cached) {
      const data = JSON.parse(cached);
      return { map: new Map(data.map), rangeStats: data.rangeStats, fancySet: new Set(data.fancySerials || []) };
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
    if (serialNo) map.set(serialNo, "registered");
  }
  for (const specialNo of [6666, 0]) {
    if (map.has(specialNo)) map.delete(specialNo);
  }
  const rangeStats = getRangeDigits(4).map((digit) => {
    const bounds = getRangeBounds(4, digit);
    let count = 0;
    for (const serialNo of map.keys()) {
      if (serialNo >= bounds.start && serialNo <= bounds.end) count += 1;
    }
    return { digit, occupied: count };
  });
  const fancySerials = await getFancySerials(env, year);
  const fancySet = new Set(fancySerials);
  try {
    await env.QUERY_CACHE.put(cacheKey, JSON.stringify({ map: [...map], rangeStats, fancySerials }), { expirationTtl: 60 });
  } catch (_) {
  }
  return { map, rangeStats, fancySet };
}
__name(getSerialStatusMap, "getSerialStatusMap");
async function getConfigMap(env, forceFresh = false) {
  const cacheKey = "cfg:all";
  if (!forceFresh) {
    try {
      const cached = await env.QUERY_CACHE.get(cacheKey);
      if (cached) return JSON.parse(cached);
    } catch (_) {
    }
  }
  const rows = await env.DB.prepare("SELECT key, value FROM config").all();
  const out = {};
  for (const item of rows.results || []) out[item.key] = item.value;
  if (!forceFresh) {
    try {
      await env.QUERY_CACHE.put(cacheKey, JSON.stringify(out), { expirationTtl: 300 });
    } catch (_) {
    }
  }
  return out;
}
__name(getConfigMap, "getConfigMap");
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
async function createApplication(env, user, body2) {
  const domain = String(body2.domain || "").trim();
  const title = String(body2.title || "").trim();
  const description = String(body2.description || "").trim();
  const year = Number(body2.year || (/* @__PURE__ */ new Date()).getFullYear());
  const serialInput = body2.serialNo === null || body2.serialNo === void 0 || body2.serialNo === "" ? null : Number(body2.serialNo);
  if (!domain || !title || !Number.isInteger(year)) throw new Error("\u7533\u8BF7\u53C2\u6570\u4E0D\u5B8C\u6574");
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = getSerialSettings(cfg);
  const cardStyle = String(body2.cardStyle || cfg.card_style || "text");
  const outerColor = String(body2.outerColor || cfg.outer_color || "#2563EB");
  const innerColor = String(body2.innerColor || cfg.inner_color || "#DBEAFE");
  const prefix = String(body2.prefix || cfg.prefix || "\u60A6ICP");
  const occupied = await getSerialStatusMap(env, year, maxSerial);
  let iconKey = null;
  async function doInsert(serialNo2) {
    return env.DB.prepare(
      `INSERT INTO icp_applications
        (user_id, domain, title, description, year, serial_no, icon_key, card_style, outer_color, inner_color, prefix, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', datetime('now'), datetime('now'))`
    ).bind(user.id, domain, title, description, year, serialNo2, iconKey, cardStyle, outerColor, innerColor, prefix).run();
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
    serialNo = Math.min(Math.max(0, await getNextSerial(env, year)), maxSerial);
    let scanned = 0;
    while (scanned < maxSerial + 1) {
      if (serialNo > 0 && !occupied.has(serialNo)) {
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
async function listApplications(env, userId) {
  const r = await env.DB.prepare(
    `SELECT id, domain, title, description, year, serial_no, status, reject_reason, record_number,
            icon_key, card_style, outer_color, inner_color, prefix, created_at, updated_at
     FROM icp_applications WHERE user_id = ? ORDER BY id DESC`
  ).bind(userId).all();
  const apps = r.results || [];
  const fancyCfg = await loadFancyConfig(env, apps.map((a) => a.year).filter(Boolean));
  return apps.map((a) => {
    let sn = a.serial_no;
    if (sn == null && a.record_number) {
      const m = String(a.record_number).match(/备(\d{4})(\d+)号$/i);
      if (m && Number(m[1]) === a.year) sn = m[2];
    }
    const padded = sn != null ? String(sn).padStart(4, "0") : null;
    a.fancy = !!(a.year && padded && fancyCfg[a.year]?.has(padded));
    return a;
  });
}
__name(listApplications, "listApplications");
async function listRecords(env, userId) {
  const r = await env.DB.prepare(
    `SELECT id, record_number, domain, title, icon_key, card_style, outer_color, inner_color, prefix, approved_at, created_at, year, serial_no
     FROM icp_records WHERE user_id = ? ORDER BY id DESC`
  ).bind(userId).all();
  const records = r.results || [];
  const fancyCfg = await loadFancyConfig(env, records.map((r2) => r2.year).filter(Boolean));
  return records.map((rec) => {
    let sn = rec.serial_no;
    if (sn == null && rec.record_number) {
      const m = String(rec.record_number).match(/备(\d{4})(\d+)号$/i);
      if (m && Number(m[1]) === rec.year) sn = m[2];
    }
    const padded = sn != null ? String(sn).padStart(4, "0") : null;
    rec.fancy = !!(rec.year && padded && fancyCfg[rec.year]?.has(padded));
    return rec;
  });
}
__name(listRecords, "listRecords");
async function cancelApplication(env, userId, id) {
  const app = await env.DB.prepare("SELECT id, status FROM icp_applications WHERE id = ? AND user_id = ?").bind(id, userId).first();
  if (!app) throw new Error("\u7533\u8BF7\u4E0D\u5B58\u5728");
  if (app.status !== "pending") throw new Error("\u4EC5\u5F85\u5BA1\u6838\u7533\u8BF7\u53EF\u53D6\u6D88");
  await env.DB.prepare(
    `UPDATE icp_applications
     SET status = 'cancelled', serial_no = NULL, updated_at = datetime('now')
     WHERE id = ? AND user_id = ?`
  ).bind(id, userId).run();
}
__name(cancelApplication, "cancelApplication");
async function updateStyle(env, userId, id, body2) {
  const cardStyle = String(body2.cardStyle || "text");
  const outerColor = String(body2.outerColor || "#2563EB");
  const innerColor = String(body2.innerColor || "#DBEAFE");
  const prefix = String(body2.prefix || "\u60A6ICP");
  const app = await env.DB.prepare("SELECT status FROM icp_applications WHERE id = ? AND user_id = ?").bind(id, userId).first();
  if (!app) throw new Error("\u7533\u8BF7\u4E0D\u5B58\u5728");
  if (app.status !== "pending") throw new Error("\u4EC5\u5F85\u5BA1\u6838\u7533\u8BF7\u53EF\u7F16\u8F91\u6837\u5F0F");
  await env.DB.prepare(
    `UPDATE icp_applications
     SET card_style = ?, outer_color = ?, inner_color = ?, prefix = ?, updated_at = datetime('now')
     WHERE id = ? AND user_id = ?`
  ).bind(cardStyle, outerColor, innerColor, prefix, id, userId).run();
}
__name(updateStyle, "updateStyle");
async function updateRecordStyle(env, userId, id, body2) {
  const cardStyle = String(body2.cardStyle || "text");
  const outerColor = String(body2.outerColor || "#2563EB");
  const innerColor = String(body2.innerColor || "#DBEAFE");
  const prefix = String(body2.prefix || "\u60A6ICP");
  const record = await env.DB.prepare("SELECT id FROM icp_records WHERE id = ? AND user_id = ?").bind(id, userId).first();
  if (!record) throw new Error("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728");
  await env.DB.prepare(
    `UPDATE icp_records
     SET card_style = ?, outer_color = ?, inner_color = ?, prefix = ?, updated_at = datetime('now')
     WHERE id = ? AND user_id = ?`
  ).bind(cardStyle, outerColor, innerColor, prefix, id, userId).run();
}
__name(updateRecordStyle, "updateRecordStyle");
async function deleteRecord(env, userId, id) {
  const record = await env.DB.prepare("SELECT id FROM icp_records WHERE id = ? AND user_id = ?").bind(id, userId).first();
  if (!record) throw new Error("\u5907\u6848\u8BB0\u5F55\u4E0D\u5B58\u5728");
  await env.DB.prepare("DELETE FROM icp_records WHERE id = ? AND user_id = ?").bind(id, userId).run();
}
__name(deleteRecord, "deleteRecord");
async function serialPool(env, year, rangeDigit, page) {
  const cfg = await getConfigMap(env);
  const { serialLength, pageSize, maxSerial } = getSerialSettings(cfg);
  const nextSerialRaw = await getNextSerial(env, year);
  const nextSerial = nextSerialRaw > maxSerial ? 1 : nextSerialRaw;
  const { map: occupiedMap, rangeStats, fancySet } = await getSerialStatusMap(env, year, maxSerial);
  const defaultRangeDigit = Number(padSerial(nextSerial, serialLength)[0]);
  const bounds = getRangeBounds(serialLength, rangeDigit ?? defaultRangeDigit);
  const rangeTotal = bounds.end - bounds.start + 1;
  const rangePages = Math.max(1, Math.ceil(rangeTotal / pageSize));
  const currentPage = clampInt(page, 1, 1, rangePages);
  const pageStart = bounds.start + (currentPage - 1) * pageSize;
  const pageEnd = Math.min(bounds.end, pageStart + pageSize - 1);
  const items = [];
  for (let serialNo = pageStart; serialNo <= pageEnd; serialNo += 1) {
    const status = occupiedMap.get(serialNo) || "available";
    items.push({
      serialNo,
      label: padSerial(serialNo, serialLength),
      status,
      fancy: fancySet.has(padSerial(serialNo, serialLength)),
      disabled: status !== "available"
    });
  }
  const ranges = getRangeDigits(serialLength).map((digit) => {
    const range = getRangeBounds(serialLength, digit);
    const stat = rangeStats.find((r) => r.digit === digit);
    const occupiedCount = stat ? stat.occupied : 0;
    const total = range.end - range.start + 1;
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
  return {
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
    page: currentPage,
    rangePages,
    ranges,
    items
  };
}
__name(serialPool, "serialPool");
async function getAvailablePrefixes(env, year) {
  const cfg = await getConfigMap(env);
  const { serialLength, maxSerial } = getSerialSettings(cfg);
  const currentYear = (/* @__PURE__ */ new Date()).getFullYear();
  const targetYear = clampInt(year, currentYear, 2e3, 2100);
  const { rangeStats } = await getSerialStatusMap(env, targetYear, maxSerial);
  const digits = getRangeDigits(serialLength);
  return digits.map((digit) => {
    const bounds = getRangeBounds(serialLength, digit);
    const stat = rangeStats.find((r) => r.digit === digit);
    const occupiedCount = stat ? stat.occupied : 0;
    const total = bounds.end - bounds.start + 1;
    const available = Math.max(0, total - occupiedCount);
    const occupancyRate = total > 0 ? Math.round(occupiedCount / total * 100) : 0;
    return {
      digit,
      label: `${digit}${"x".repeat(serialLength - 1)}`,
      rangeStart: bounds.start,
      rangeEnd: bounds.end,
      rangeLabel: `${padSerial(bounds.start, serialLength)}-${padSerial(bounds.end, serialLength)}`,
      total,
      occupied: occupiedCount,
      available,
      occupancyRate,
      isFull: occupiedCount >= total
    };
  });
}
__name(getAvailablePrefixes, "getAvailablePrefixes");
async function getRecordByYearSerial(env, year, serial) {
  const serialNum = Number(serial);
  if (!Number.isInteger(year) || !Number.isInteger(serialNum)) return null;
  const [cfg, fancySerials] = await Promise.all([
    getConfigMap(env),
    getFancySerials(env, year)
  ]);
  const fancySet = new Set(fancySerials);
  const { serialLength } = getSerialSettings(cfg);
  const yearStr = String(year);
  const paddedSerial = padSerial(serialNum, serialLength);
  const serialStr = String(serialNum);
  const patterns = [
    `\u60A6icp\u5907${yearStr}${paddedSerial}\u53F7`,
    `\u60A6ICP\u5907${yearStr}${paddedSerial}\u53F7`,
    `\u60A6icp\u5907${yearStr}${serialStr}\u53F7`,
    `\u60A6ICP\u5907${yearStr}${serialStr}\u53F7`
  ];
  const today = sanitizeDate((/* @__PURE__ */ new Date()).toISOString().split("T")[0]);
  for (const pattern of patterns) {
    const rows2 = await env.DB.prepare(
      `SELECT r.id, r.record_number, r.domain, r.title, r.card_style, r.outer_color, 
              r.inner_color, r.prefix, r.icon_key, r.created_at, r.application_id,
              a.year, a.serial_no, a.owner, a.email, a.qq, a.description,
              COALESCE((SELECT COUNT(DISTINCT visitor_id) FROM record_visits WHERE record_number = r.record_number AND visit_date = '${today}'), 0) as uv
       FROM icp_records r
       LEFT JOIN icp_applications a ON r.application_id = a.id
       WHERE r.record_number = ?`
    ).bind(pattern).all();
    if (rows2.results && rows2.results.length > 0) {
      const record = rows2.results[0];
      const parsedSerial = parseRecordSerial(record.record_number, year, 9999);
      if (parsedSerial === serialNum) {
        record.year = record.year ?? year;
        const sn = record.serial_no ?? serialNum;
        record.serial_no = typeof sn === "string" ? sn : String(sn);
        record.fancy = fancySet.has(paddedSerial);
        return record;
      }
    }
  }
  const bySerialCol = await env.DB.prepare(
    `SELECT r.id, r.record_number, r.domain, r.title, r.card_style, r.outer_color,
            r.inner_color, r.prefix, r.icon_key, r.created_at, r.application_id,
            r.year, r.serial_no,
            a.year AS app_year, a.serial_no AS app_serial_no, a.owner, a.email, a.qq, a.description,
            COALESCE((SELECT COUNT(DISTINCT visitor_id) FROM record_visits WHERE record_number = r.record_number AND visit_date = '${today}'), 0) as uv
     FROM icp_records r
     LEFT JOIN icp_applications a ON r.application_id = a.id
     WHERE (r.year = ? AND r.serial_no = ?)
        OR (a.year = ? AND a.serial_no = ?)`
  ).bind(year, serialNum, year, serialNum).all();
  if (bySerialCol.results?.length) {
    const record = bySerialCol.results[0];
    record.year = record.year ?? record.app_year ?? year;
    const sn = record.serial_no ?? record.app_serial_no ?? paddedSerial;
    record.serial_no = typeof sn === "string" ? sn : String(sn);
    record.fancy = fancySet.has(paddedSerial);
    return record;
  }
  const likePattern = `%${yearStr}${paddedSerial}%`;
  const rows = await env.DB.prepare(
    `SELECT r.id, r.record_number, r.domain, r.title, r.card_style, r.outer_color, 
            r.inner_color, r.prefix, r.icon_key, r.created_at, r.application_id,
            a.year, a.serial_no, a.owner, a.email, a.qq, a.description,
            COALESCE((SELECT COUNT(DISTINCT visitor_id) FROM record_visits WHERE record_number = r.record_number AND visit_date = '${today}'), 0) as uv
     FROM icp_records r
     LEFT JOIN icp_applications a ON r.application_id = a.id
     WHERE r.record_number LIKE ?`
  ).bind(likePattern).all();
  for (const record of rows.results || []) {
    const parsedSerial = parseRecordSerial(record.record_number, year, 9999);
    if (parsedSerial === serialNum) {
      record.year = record.year || year;
      const sn = record.serial_no ?? serialNum;
      record.serial_no = typeof sn === "string" ? sn : String(sn);
      record.fancy = fancySet.has(paddedSerial);
      return record;
    }
  }
  return null;
}
__name(getRecordByYearSerial, "getRecordByYearSerial");
async function getRecordByNumber(env, recordNumber) {
  const today = sanitizeDate((/* @__PURE__ */ new Date()).toISOString().split("T")[0]);
  const row = await env.DB.prepare(
    `SELECT r.id, r.record_number, r.domain, r.title, r.card_style, r.outer_color,
            r.inner_color, r.prefix, r.icon_key, r.year, r.serial_no, r.created_at,
            a.owner, a.email, a.qq, a.description,
            COALESCE((SELECT COUNT(DISTINCT visitor_id) FROM record_visits WHERE record_number = r.record_number AND visit_date = '${today}'), 0) as uv
     FROM icp_records r
     LEFT JOIN icp_applications a ON r.application_id = a.id
     WHERE r.record_number = ?`
  ).bind(recordNumber).first();
  if (!row) return null;
  const [cfg, fancySerials] = await Promise.all([
    getConfigMap(env),
    getFancySerials(env, row.year || (/* @__PURE__ */ new Date()).getFullYear())
  ]);
  const fancySet = new Set(fancySerials);
  const serialNum = String(row.serial_no ?? "");
  const { serialLength } = getSerialSettings(cfg);
  const paddedSerial = padSerial(Number(serialNum) || 0, serialLength);
  row.fancy = fancySet.has(paddedSerial);
  return row;
}
__name(getRecordByNumber, "getRecordByNumber");
function parseYearAndSerial(recordNumber) {
  const cleaned = String(recordNumber || "").replace(/^\[[^\]]+\]/, "");
  const match = cleaned.match(/^悦icp备(\d{4})(\d+)号$/i);
  if (!match) return null;
  return { year: Number(match[1]), serial: match[2] };
}
__name(parseYearAndSerial, "parseYearAndSerial");
async function queryRecords(env, keyword, { sort = "default", order = "asc" } = {}) {
  const trimmed = (keyword || "").trim();
  const safeSort = sanitizeSort(sort);
  const safeOrder = sanitizeOrder(order);
  const key = `query:${trimmed.toLowerCase()}:${safeSort}:${order}`;
  if (trimmed) {
    try {
      const cached = await env.QUERY_CACHE.get(key, "json");
      if (cached) return cached;
    } catch (_) {
    }
  }
  const like = `%${trimmed}%`;
  const whereClause = trimmed ? "WHERE record_number LIKE ? OR domain LIKE ? OR title LIKE ?" : "";
  const today = sanitizeDate((/* @__PURE__ */ new Date()).toISOString().split("T")[0]);
  try {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS record_visits (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      record_number TEXT NOT NULL,
      visitor_id TEXT NOT NULL,
      visit_date TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(record_number, visitor_id, visit_date)
    )`).all();
  } catch (e) {
  }
  const uvSubquery = `COALESCE((SELECT COUNT(DISTINCT visitor_id) FROM record_visits WHERE record_number = r.record_number AND visit_date = '${today}'), 0)`;
  let orderClause;
  if (safeSort === "hot") {
    orderClause = `ORDER BY ${uvSubquery} ${safeOrder}`;
  } else if (safeSort === "time") {
    orderClause = `ORDER BY r.created_at ${safeOrder}`;
  } else {
    orderClause = `ORDER BY r.record_number ${safeOrder}`;
  }
  let results;
  if (trimmed) {
    results = (await env.DB.prepare(
      `SELECT r.record_number, r.domain, r.title, r.card_style, r.outer_color, r.inner_color, r.prefix, r.icon_key, r.created_at,
              ${uvSubquery} as uv
       FROM icp_records r
       ${whereClause}
       ${orderClause}
       LIMIT 30`
    ).bind(like, like, like).all()).results || [];
  } else {
    results = (await env.DB.prepare(
      `SELECT r.record_number, r.domain, r.title, r.card_style, r.outer_color, r.inner_color, r.prefix, r.icon_key, r.created_at,
              ${uvSubquery} as uv
       FROM icp_records r
       ${whereClause}
       ${orderClause}
       LIMIT 30`
    ).all()).results || [];
  }
  const years = /* @__PURE__ */ new Set();
  const parsed = results.map((row) => {
    const p = parseYearAndSerial(row.record_number);
    if (p?.year) years.add(p.year);
    return { row, parsed: p };
  });
  const fancyByYear = {};
  await Promise.all([...years].map(async (y) => {
    try {
      const serials = await getFancySerials(env, y);
      if (serials.length) fancyByYear[y] = new Set(serials);
    } catch {
    }
  }));
  const mapped = parsed.map(({ row, parsed: parsed2 }) => {
    const fancy = parsed2?.year && parsed2?.serial ? fancyByYear[parsed2.year]?.has(parsed2.serial) ?? false : false;
    return {
      ...row,
      uv: Number(row.uv || 0),
      year: parsed2?.year ?? null,
      serial_no: parsed2?.serial ?? null,
      fancy
    };
  });
  if (trimmed) {
    try {
      await env.QUERY_CACHE.put(key, JSON.stringify(mapped), { expirationTtl: 60 });
    } catch (_) {
    }
  }
  return mapped;
}
__name(queryRecords, "queryRecords");
async function getStats(env) {
  const [users, records, apps, queries, visits] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) c FROM users").first(),
    env.DB.prepare("SELECT COUNT(*) c FROM icp_records").first(),
    env.DB.prepare("SELECT COUNT(*) c FROM icp_applications WHERE status = 'pending'").first(),
    env.DB.prepare("SELECT COUNT(*) c FROM query_logs").first(),
    env.DB.prepare("SELECT COUNT(*) c FROM site_visits").first()
  ]);
  return {
    users: Number(users?.c || 0),
    records: Number(records?.c || 0),
    pending: Number(apps?.c || 0),
    queries: Number(queries?.c || 0),
    visits: Number(visits?.c || 0)
  };
}
__name(getStats, "getStats");
async function getHotSites(env) {
  try {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS record_visits (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      record_number TEXT NOT NULL,
      visitor_id TEXT NOT NULL,
      visit_date TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(record_number, visitor_id, visit_date)
    )`).all();
  } catch (e) {
  }
  const today = sanitizeDate((/* @__PURE__ */ new Date()).toISOString().split("T")[0]);
  const r = await env.DB.prepare(
    `SELECT r.record_number, r.domain, r.title, r.card_style, r.outer_color, r.inner_color, r.prefix, r.icon_key, r.created_at,
            COALESCE(v.uv, 0) as uv
     FROM icp_records r
     LEFT JOIN (
       SELECT record_number, COUNT(DISTINCT visitor_id) as uv
       FROM record_visits
       WHERE visit_date = ?
       GROUP BY record_number
     ) v ON r.record_number = v.record_number
     ORDER BY uv DESC, RANDOM()
     LIMIT 8`
  ).bind(today).all();
  const rows = r.results || [];
  const hasClicks = rows.some((row) => Number(row.uv) > 0);
  if (!hasClicks) {
    const random = await env.DB.prepare(
      `SELECT record_number, domain, title, card_style, outer_color, inner_color, prefix, icon_key, created_at,
              0 as uv
       FROM icp_records
       ORDER BY RANDOM()
       LIMIT 8`
    ).all();
    const randomRows = (random.results || []).map((row) => {
      const parsed = parseYearAndSerial(row.record_number);
      return { ...row, uv: 0, year: parsed?.year ?? null, serial_no: parsed?.serial ?? null };
    });
    await addFancyFlag(env, randomRows);
    return randomRows;
  }
  const sortedRows = rows.map((row) => {
    const parsed = parseYearAndSerial(row.record_number);
    return {
      ...row,
      uv: Number(row.uv || 0),
      year: parsed?.year ?? null,
      serial_no: parsed?.serial ?? null
    };
  });
  await addFancyFlag(env, sortedRows);
  return sortedRows;
}
__name(getHotSites, "getHotSites");
async function addFancyFlag(env, rows) {
  const fancyByYear = {};
  for (const row of rows) {
    if (row.year && !fancyByYear[row.year]) {
      const raw = await getFancySerials(env, row.year);
      fancyByYear[row.year] = new Set(raw);
    }
  }
  for (const row of rows) {
    row.fancy = row.year && row.serial_no ? fancyByYear[row.year]?.has(row.serial_no) ?? false : false;
  }
}
__name(addFancyFlag, "addFancyFlag");
async function body(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}
__name(body, "body");
async function logQuery(env, keyword, request) {
  await env.DB.prepare("INSERT INTO query_logs (keyword, ip, user_agent) VALUES (?, ?, ?)").bind(keyword, request.headers.get("cf-connecting-ip") || "", request.headers.get("user-agent") || "").run();
}
__name(logQuery, "logQuery");
var worker_default = {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return ok({}, 200, getAllowedOrigin(request));
    try {
      const url = new URL(request.url);
      if (isHealthCheck(url.pathname)) {
        return ok({ status: "ok", timestamp: Date.now() });
      }
      const ip = request.headers.get("cf-connecting-ip") || "0.0.0.0";
      const isPublicReadOnly = url.pathname.startsWith("/api/public/") && !["/api/public/query"].includes(url.pathname) && !url.pathname.startsWith("/api/public/record-by-number/");
      if (!isPublicReadOnly) {
        let limit = 120;
        let windowSec = 60;
        if (url.pathname === "/api/public/query" || url.pathname.startsWith("/api/public/record-by-number/")) {
          limit = 60;
        }
        const pass = await checkRateLimit(env, `${ip}:${url.pathname}`, limit, windowSec);
        if (!pass) return fail("\u8BBF\u95EE\u8FC7\u4E8E\u9891\u7E41", 429);
      }
      if (request.method === "POST" && url.pathname === "/api/public/query-by-key") {
        const b = await body(request);
        const keyword = String(b.keyword || "").trim();
        const origin = request.headers.get("origin") || request.headers.get("referer") || "";
        const clientIp = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
        if (!await checkGlobalWhitelist(env, origin, clientIp)) {
          const apiKey = String(b.api_key || "").trim();
          if (!apiKey) return fail("\u7F3A\u5C11 api_key");
          const keyHash = await hashApiKey(apiKey);
          const keyRow = await env.DB.prepare(
            "SELECT id, allowed_domains, allowed_ips, rate_limit FROM api_keys WHERE key = ? AND status = 'active'"
          ).bind(keyHash).first();
          if (!keyRow) return fail("API Key \u65E0\u6548\u6216\u5DF2\u7981\u7528", 403);
          if (!checkApiKeyWhitelist(keyRow, origin, clientIp)) {
            return fail("\u8BE5 API Key \u672A\u88AB\u6388\u6743\u4ECE\u5F53\u524D\u57DF\u540D/IP \u8C03\u7528", 403);
          }
          const cfg = await getConfigMap(env, true);
          const rl = keyRow.rate_limit > 0 ? keyRow.rate_limit : Number(cfg.api_rate_limit) || 10;
          const rlPass = await checkRateLimit(env, `api:${apiKey}`, rl, 1);
          if (!rlPass) return fail("\u8D85\u51FA API \u8C03\u7528\u9891\u7387\u9650\u5236", 429);
        }
        if (!keyword) return ok({ list: [] });
        const like = `%${keyword}%`;
        const rows = await env.DB.prepare(
          `SELECT record_number, domain, title, owner, approved_at FROM icp_records
           WHERE record_number LIKE ? OR domain LIKE ? OR title LIKE ?
           ORDER BY created_at DESC LIMIT 20`
        ).bind(like, like, like).all();
        return ok({ list: rows.results || [] });
      }
      if (request.method === "POST" && url.pathname === "/api/public/verify-by-key") {
        const b = await body(request);
        const recordNumber = String(b.record_number || "").trim();
        const origin = request.headers.get("origin") || request.headers.get("referer") || "";
        const clientIp = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
        if (!await checkGlobalWhitelist(env, origin, clientIp)) {
          const apiKey = String(b.api_key || "").trim();
          if (!apiKey) return fail("\u7F3A\u5C11 api_key");
          const keyHash = await hashApiKey(apiKey);
          const keyRow = await env.DB.prepare(
            "SELECT id, allowed_domains, allowed_ips, rate_limit FROM api_keys WHERE key = ? AND status = 'active'"
          ).bind(keyHash).first();
          if (!keyRow) return fail("API Key \u65E0\u6548\u6216\u5DF2\u7981\u7528", 403);
          if (!checkApiKeyWhitelist(keyRow, origin, clientIp)) {
            return fail("\u8BE5 API Key \u672A\u88AB\u6388\u6743\u4ECE\u5F53\u524D\u57DF\u540D/IP \u8C03\u7528", 403);
          }
          const cfg = await getConfigMap(env, true);
          const rl = keyRow.rate_limit > 0 ? keyRow.rate_limit : Number(cfg.api_rate_limit) || 10;
          const rlPass = await checkRateLimit(env, `api:${apiKey}`, rl, 1);
          if (!rlPass) return fail("\u8D85\u51FA API \u8C03\u7528\u9891\u7387\u9650\u5236", 429);
        }
        if (!recordNumber) return ok({ valid: false, message: "\u7F3A\u5C11\u5907\u6848\u53F7" });
        const record = await env.DB.prepare(
          "SELECT record_number, domain, title, owner, approved_at FROM icp_records WHERE record_number = ?"
        ).bind(recordNumber).first();
        if (!record) return ok({ valid: false, message: "\u672A\u627E\u5230\u8BE5\u5907\u6848\u53F7", record_number: recordNumber });
        return ok({ valid: true, record });
      }
      if (request.method === "POST" && url.pathname === "/api/public/hot-sites-by-key") {
        const b = await body(request);
        const apiKey = String(b.api_key || "").trim();
        if (!apiKey) return fail("\u7F3A\u5C11 api_key");
        const keyHash = await hashApiKey(apiKey);
        const keyRow = await env.DB.prepare("SELECT id FROM api_keys WHERE key = ? AND status = 'active'").bind(keyHash).first();
        if (!keyRow) return fail("API Key \u65E0\u6548\u6216\u5DF2\u7981\u7528", 403);
        let results = (await env.DB.prepare("SELECT record_number,domain,title,uv FROM icp_records WHERE uv IS NOT NULL ORDER BY uv DESC LIMIT 4").all()).results || [];
        if (results.length < 4) {
          const existing = results.map((r) => r.record_number);
          const randoms = (await env.DB.prepare(
            `SELECT record_number,domain,title,uv FROM icp_records WHERE record_number NOT IN (${existing.map(() => "?").join(",") || "'_'"}) ORDER BY RANDOM() LIMIT ?`
          ).bind(...existing, 4 - results.length).all()).results || [];
          results = [...results, ...randoms];
        }
        return ok({ list: results });
      }
      if (request.method === "POST" && url.pathname === "/api/public/stats-by-key") {
        const b = await body(request);
        const apiKey = String(b.api_key || "").trim();
        if (!apiKey) return fail("\u7F3A\u5C11 api_key");
        const keyHash = await hashApiKey(apiKey);
        const keyRow = await env.DB.prepare("SELECT id FROM api_keys WHERE key = ? AND status = 'active'").bind(keyHash).first();
        if (!keyRow) return fail("API Key \u65E0\u6548\u6216\u5DF2\u7981\u7528", 403);
        const [records, pending, queries, jumps, visits] = await Promise.all([
          env.DB.prepare("SELECT COUNT(*) as c FROM icp_records").first(),
          env.DB.prepare("SELECT COUNT(*) as c FROM icp_applications WHERE status = 'pending'").first(),
          env.DB.prepare("SELECT COUNT(*) as c FROM query_logs").first(),
          env.DB.prepare("SELECT COUNT(*) as c FROM jump_logs").first(),
          env.DB.prepare("SELECT COUNT(*) as c FROM site_visits").first()
        ]);
        return ok({ stats: { records: records?.c || 0, pending: pending?.c || 0, queries: queries?.c || 0, jumps: jumps?.c || 0, visits: visits?.c || 0 } });
      }
      if (request.method === "POST" && url.pathname === "/api/public/notice-by-key") {
        const b = await body(request);
        const apiKey = String(b.api_key || "").trim();
        if (!apiKey) return fail("\u7F3A\u5C11 api_key");
        const keyHash = await hashApiKey(apiKey);
        const keyRow = await env.DB.prepare("SELECT id FROM api_keys WHERE key = ? AND status = 'active'").bind(keyHash).first();
        if (!keyRow) return fail("API Key \u65E0\u6548\u6216\u5DF2\u7981\u7528", 403);
        const row = await env.DB.prepare("SELECT value FROM config WHERE key = 'notice_markdown'").first();
        return ok({ content: row?.value || "" });
      }
      if (request.method === "GET" && url.pathname === "/api/public/query") {
        const keyword = String(url.searchParams.get("keyword") || "").trim();
        const sort = url.searchParams.get("sort") || "default";
        const order = url.searchParams.get("order") || (sort === "hot" ? "desc" : "asc");
        const list = await queryRecords(env, keyword, { sort, order });
        await logQuery(env, keyword, request);
        return ok({ list });
      }
      if (request.method === "GET" && url.pathname === "/api/public/hot-sites") {
        return ok({ list: await getHotSites(env) });
      }
      if (request.method === "GET" && /^\/api\/public\/record\/(\d+)\/(\d+)$/.test(url.pathname)) {
        const match = url.pathname.match(/^\/api\/public\/record\/(\d+)\/(\d+)$/);
        const year = Number(match[1]);
        const serial = Number(match[2]);
        const record = await getRecordByYearSerial(env, year, serial);
        if (record) {
          return ok({ record });
        }
        return fail("\u672A\u627E\u5230\u8BE5\u5907\u6848\u8BB0\u5F55", 404);
      }
      if (request.method === "GET" && url.pathname.startsWith("/api/public/record-by-number/")) {
        const recordNumber = decodeURIComponent(url.pathname.replace("/api/public/record-by-number/", ""));
        if (!recordNumber) return fail("\u5907\u6848\u53F7\u4E0D\u80FD\u4E3A\u7A7A", 400);
        const record = await getRecordByNumber(env, recordNumber);
        if (record) {
          return ok({ record });
        }
        return fail("\u672A\u627E\u5230\u8BE5\u5907\u6848\u8BB0\u5F55", 404);
      }
      if (request.method === "GET" && url.pathname === "/api/public/stats") {
        return ok({ stats: await getStats(env) });
      }
      if (request.method === "GET" && url.pathname === "/api/public/config") {
        try {
          const cfg = await getConfigMap(env, true);
          const data = {
            ok: true,
            config: {
              site_title: cfg.site_title || "\u60A6ICP\u5907\u6848\u7CFB\u7EDF",
              site_description: cfg.site_description || "",
              seo_keywords: cfg.seo_keywords || "",
              seo_description: cfg.seo_description || "",
              identifier_text: cfg.identifier_text || "\u60A6ICP",
              prefix: cfg.prefix || "\u60A6ICP",
              serial_length: cfg.serial_length || "4",
              serial_page_size: cfg.serial_page_size || "100",
              card_style: cfg.card_style || "text",
              outer_color: cfg.outer_color || "#2563EB",
              inner_color: cfg.inner_color || "#DBEAFE",
              user_mode: cfg.user_mode || "false",
              enable_registration: cfg.enable_registration || "true",
              maintenance_mode: cfg.maintenance_mode || "false",
              footer_text: cfg.footer_text || "{name}\u865A\u6784\u5907\u6848\u7CFB\u7EDF \xB7 \u4EC5\u4F9B\u6F14\u793A\u5B66\u4E60",
              notice_markdown: cfg.notice_markdown || "",
              border_radius: cfg.border_radius || "full"
            }
          };
          return new Response(JSON.stringify(data), {
            status: 200,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "access-control-allow-origin": "*",
              "access-control-allow-methods": "GET,POST,PATCH,PUT,DELETE,OPTIONS",
              "access-control-allow-headers": "content-type,authorization",
              "cache-control": "no-cache, no-store, must-revalidate"
            }
          });
        } catch (e) {
          console.error("DEBUG /api/public/config ERROR:", e.message, e.stack);
          return fail(`\u914D\u7F6E\u52A0\u8F7D\u5931\u8D25: ${e.message}`, 500);
        }
      }
      if (request.method === "GET" && url.pathname === "/api/public/random-jump") {
        const r = await env.DB.prepare("SELECT record_number, domain, title FROM icp_records ORDER BY RANDOM() LIMIT 1").first();
        return ok({ item: r || null });
      }
      if (request.method === "POST" && url.pathname === "/api/public/random-jump-by-key") {
        const b = await body(request);
        const origin = request.headers.get("origin") || request.headers.get("referer") || "";
        const clientIp = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
        if (!await checkGlobalWhitelist(env, origin, clientIp)) {
          const apiKey = String(b.api_key || "").trim();
          if (!apiKey) return fail("\u7F3A\u5C11 api_key");
          const keyHash = await hashApiKey(apiKey);
          const keyRow = await env.DB.prepare(
            "SELECT id, allowed_domains, allowed_ips, rate_limit FROM api_keys WHERE key = ? AND status = 'active'"
          ).bind(keyHash).first();
          if (!keyRow) return fail("API Key \u65E0\u6548\u6216\u5DF2\u7981\u7528", 403);
          if (!checkApiKeyWhitelist(keyRow, origin, clientIp)) {
            return fail("\u8BE5 API Key \u672A\u88AB\u6388\u6743\u4ECE\u5F53\u524D\u57DF\u540D/IP \u8C03\u7528", 403);
          }
          const cfg = await getConfigMap(env, true);
          const rl = keyRow.rate_limit > 0 ? keyRow.rate_limit : Number(cfg.api_rate_limit) || 10;
          const rlPass = await checkRateLimit(env, `api:${apiKey}`, rl, 1);
          if (!rlPass) return fail("\u8D85\u51FA API \u8C03\u7528\u9891\u7387\u9650\u5236", 429);
        }
        const r = await env.DB.prepare("SELECT record_number, domain, title FROM icp_records ORDER BY RANDOM() LIMIT 1").first();
        return ok({ item: r || null });
      }
      if (request.method === "POST" && url.pathname === "/api/public/visit") {
        try {
          await env.DB.prepare(`CREATE TABLE IF NOT EXISTS record_visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_number TEXT NOT NULL,
            visitor_id TEXT NOT NULL,
            visit_date TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(record_number, visitor_id, visit_date)
          )`).all();
        } catch (e) {
        }
        const b = await body(request);
        await env.DB.prepare("INSERT INTO site_visits (path, ip, user_agent) VALUES (?, ?, ?)").bind(String(b.path || "/"), ip, request.headers.get("user-agent") || "").run();
        if (b.recordNumber) {
          const today = sanitizeDate((/* @__PURE__ */ new Date()).toISOString().split("T")[0]);
          const visitorId = b.visitorId || ip;
          await env.DB.prepare(
            "INSERT OR IGNORE INTO record_visits (record_number, visitor_id, visit_date) VALUES (?, ?, ?)"
          ).bind(String(b.recordNumber), visitorId, today).run();
        }
        return ok();
      }
      if (request.method === "POST" && url.pathname === "/api/public/jump-log") {
        const b = await body(request);
        await env.DB.prepare("INSERT INTO jump_logs (record_number, target_url, ip) VALUES (?, ?, ?)").bind(String(b.recordNumber || ""), String(b.targetUrl || ""), ip).run();
        return ok();
      }
      const user = await getUserFromRequest(env, request);
      if (!user) return fail("\u672A\u767B\u5F55", 401);
      if (request.method === "GET" && url.pathname === "/api/user/applications") {
        return ok({ list: await listApplications(env, user.id) });
      }
      if (request.method === "GET" && url.pathname === "/api/user/records") {
        return ok({ list: await listRecords(env, user.id) });
      }
      if (request.method === "GET" && url.pathname === "/api/user/serial-pool") {
        const year = Number(url.searchParams.get("year") || (/* @__PURE__ */ new Date()).getFullYear());
        const rangeDigit = url.searchParams.get("rangeDigit");
        const page = Number(url.searchParams.get("page") || 1);
        return ok(await serialPool(env, year, rangeDigit === null ? null : Number(rangeDigit), page));
      }
      if (request.method === "GET" && url.pathname === "/api/user/serial-prefixes") {
        const year = Number(url.searchParams.get("year") || (/* @__PURE__ */ new Date()).getFullYear());
        return ok({ prefixes: await getAvailablePrefixes(env, year) });
      }
      if (request.method === "GET" && url.pathname === "/api/user/serial-check") {
        const year = Number(url.searchParams.get("year") || (/* @__PURE__ */ new Date()).getFullYear());
        const serialNo = Number(url.searchParams.get("serialNo"));
        if (!Number.isInteger(year) || !Number.isInteger(serialNo)) {
          return fail("\u53C2\u6570\u9519\u8BEF\uFF1Ayear \u548C serialNo \u5FC5\u987B\u4E3A\u6574\u6570");
        }
        const cfg = await getConfigMap(env);
        const { maxSerial } = getSerialSettings(cfg);
        if (serialNo < 0 || serialNo > maxSerial) {
          return fail(`\u5E8F\u53F7\u8D85\u51FA\u8303\u56F4 0-${maxSerial}`);
        }
        const occupied = await getSerialStatusMap(env, year, maxSerial);
        const status = occupied.get(serialNo) || "available";
        return ok({
          year,
          serialNo,
          status,
          available: status === "available",
          message: status === "available" ? "\u5E8F\u53F7\u53EF\u7528" : "\u5E8F\u53F7\u5DF2\u88AB\u5360\u7528\u6216\u9501\u5B9A"
        });
      }
      if (request.method === "POST" && url.pathname === "/api/user/applications") {
        const b = await body(request);
        const created = await createApplication(env, user, b);
        if (env.EMAIL_WORKER_URL) {
          fetch(env.EMAIL_WORKER_URL + "/api/email/send", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-internal-token": env.EMAIL_WORKER_TOKEN || ""
            },
            body: JSON.stringify({
              to: user.email,
              subject: "\u3010\u60A6ICP\u3011\u7533\u8BF7\u63D0\u4EA4\u6210\u529F",
              html: "<p>\u60A8\u597D\uFF0C\u60A8\u7684\u5907\u6848\u7533\u8BF7\u5DF2\u63D0\u4EA4\u3002</p><p>\u7AD9\u70B9\uFF1A" + (b.title || "") + " (" + (b.domain || "") + ")</p><p>\u6211\u4EEC\u5C06\u5728\u5BA1\u6838\u540E\u901A\u77E5\u60A8\u3002</p>"
            })
          }).then((res) => {
            if (!res.ok) {
              console.error("\u90AE\u4EF6\u53D1\u9001\u5931\u8D25:", res.status, res.statusText);
            }
          }).catch((e) => {
            console.error("\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38:", e.message);
          });
        }
        return ok({ application: created }, 201);
      }
      if (request.method === "PATCH" && /^\/api\/user\/applications\/\d+\/style$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/")[4]);
        await updateStyle(env, user.id, id, await body(request));
        return ok();
      }
      if (request.method === "DELETE" && /^\/api\/user\/applications\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        await cancelApplication(env, user.id, id);
        return ok();
      }
      if (request.method === "PATCH" && /^\/api\/user\/records\/\d+\/style$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/")[4]);
        const bodyData = await body(request);
        await updateRecordStyle(env, user.id, id, bodyData);
        return ok();
      }
      if (request.method === "DELETE" && /^\/api\/user\/records\/\d+$/.test(url.pathname)) {
        const id = Number(url.pathname.split("/").pop());
        await deleteRecord(env, user.id, id);
        return ok({ message: "\u5907\u6848\u5DF2\u5220\u9664" });
      }
      return json({ ok: false, message: "\u63A5\u53E3\u4E0D\u5B58\u5728" }, 404);
    } catch (err) {
      return json({ ok: false, message: err.message || "\u670D\u52A1\u5F02\u5E38" }, 500);
    }
  }
};
export {
  worker_default as default
};
//# sourceMappingURL=worker.js.map
