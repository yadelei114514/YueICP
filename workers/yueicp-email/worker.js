var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// worker.js
var ALLOWED_ORIGINS = [
  "https://icp.250gov.cn",
  "https://mailgo.250gov.cn",
  "http://localhost:5000",
  "http://127.0.0.1:5000"
];
function json(data, status = 200, origin = "*") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": origin,
      "access-control-allow-methods": "POST,OPTIONS",
      "access-control-allow-headers": "content-type,x-internal-token"
    }
  });
}
__name(json, "json");
var ok = /* @__PURE__ */ __name((data = {}, status = 200, origin = "*") => json({ ok: true, ...data }, status, origin), "ok");
var fail = /* @__PURE__ */ __name((message, status = 400, origin = "*") => json({ ok: false, message }, status, origin), "fail");
function renderTemplate(template, data = {}) {
  const map = {
    submitted: {
      subject: "\u3010\u60A6ICP\u3011\u7533\u8BF7\u63D0\u4EA4\u6210\u529F",
      html: `<p>\u60A8\u597D\uFF0C\u60A8\u7684\u5907\u6848\u7533\u8BF7\u5DF2\u63D0\u4EA4\u3002</p>
<p>\u7AD9\u70B9\uFF1A${data.title || ""} (${data.domain || ""})</p>
<p>\u6211\u4EEC\u5C06\u5728\u5BA1\u6838\u540E\u901A\u77E5\u60A8\u3002</p>`
    },
    approved: {
      subject: "\u3010\u60A6ICP\u3011\u7533\u8BF7\u5BA1\u6838\u901A\u8FC7",
      html: `<p>\u606D\u559C\uFF0C\u60A8\u7684\u5907\u6848\u7533\u8BF7\u5DF2\u901A\u8FC7\u3002</p>
<p>\u7AD9\u70B9\uFF1A${data.title || ""} (${data.domain || ""})</p>
<p>\u5907\u6848\u53F7\uFF1A${data.recordNumber || ""}</p>`
    },
    rejected: {
      subject: "\u3010\u60A6ICP\u3011\u7533\u8BF7\u5BA1\u6838\u9A73\u56DE",
      html: `<p>\u5F88\u62B1\u6B49\uFF0C\u60A8\u7684\u5907\u6848\u7533\u8BF7\u672A\u901A\u8FC7\u3002</p>
<p>\u7AD9\u70B9\uFF1A${data.title || ""} (${data.domain || ""})</p>
<p>\u9A73\u56DE\u539F\u56E0\uFF1A${data.reason || "\u8D44\u6599\u4E0D\u5B8C\u6574"}</p>`
    },
    verifyCode: {
      subject: "\u3010\u60A6ICP\u3011\u90AE\u7BB1\u9A8C\u8BC1\u7801",
      html: `<p>\u60A8\u597D\uFF0C\u60A8\u7684\u9A8C\u8BC1\u7801\u662F\uFF1A<strong>${data.code || ""}</strong></p>
<p>\u6709\u6548\u671F5\u5206\u949F\uFF0C\u8BF7\u52FF\u544A\u77E5\u4ED6\u4EBA\u3002</p>`
    }
  };
  return map[template] || map.submitted;
}
__name(renderTemplate, "renderTemplate");
async function sendViaMailgo(env, to, subject, html) {
  const sender = env.MAILGO_SENDER || env.RESEND_FROM_EMAIL;
  if (!sender) {
    throw new Error("MAILGO_SENDER \u672A\u914D\u7F6E");
  }
  const senderFormatted = sender.includes("<") ? sender : `\u60A6ICP <${sender}>`;
  const emailParams = {
    email: to,
    sender: senderFormatted,
    subject,
    phrase: html
  };
  const response = await fetch("https://mailgo.250gov.cn", {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify(emailParams)
  });
  const result = await response.json();
  if (!response.ok) {
    throw new Error(`\u90AE\u4EF6\u53D1\u9001\u5931\u8D25: ${result.message || response.status}`);
  }
  return result;
}
__name(sendViaMailgo, "sendViaMailgo");
async function body(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}
__name(body, "body");
var worker_default = {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const allowedOrigin = ALLOWED_ORIGINS.includes(origin) ? origin : "*";
    if (request.method === "OPTIONS") return ok({}, 200, allowedOrigin);
    if (request.method !== "POST") return fail("\u4EC5\u652F\u6301POST", 405, allowedOrigin);
    try {
      const url = new URL(request.url);
      if (url.pathname !== "/api/email/send") return fail("\u63A5\u53E3\u4E0D\u5B58\u5728", 404, allowedOrigin);
      if (!env.EMAIL_WORKER_TOKEN || request.headers.get("x-internal-token") !== env.EMAIL_WORKER_TOKEN) {
        return fail("未授权", 401, allowedOrigin);
      }
      const b = await body(request);
      const to = String(b.to || "").trim();
      const template = String(b.template || "").trim();
      if (!to) return fail("\u6536\u4EF6\u4EBA\u4E0D\u80FD\u4E3A\u7A7A");
      let subject, html;
      if (template && b.data) {
        const message = renderTemplate(template, b.data || {});
        subject = message.subject;
        html = message.html;
      } else if (b.subject && b.html) {
        subject = b.subject;
        html = b.html;
      } else {
        return fail("\u8BF7\u6307\u5B9A template+data \u6216 subject+html", 400, allowedOrigin);
      }
      await sendViaMailgo(env, to, subject, html);
      return ok({ message: "\u53D1\u9001\u6210\u529F" }, 200, allowedOrigin);
    } catch (err) {
      console.error("\u90AE\u4EF6\u53D1\u9001\u5931\u8D25:", err.message);
      return fail(err.message || "\u90AE\u4EF6\u53D1\u9001\u5F02\u5E38", 500, allowedOrigin);
    }
  }
};
export {
  worker_default as default
};
//# sourceMappingURL=worker.js.map
