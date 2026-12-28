const express = require("express");
const axios = require("axios");
const crypto = require("crypto");
const http = require("http");
const https = require("https");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";

const DEFAULT_TARGET = process.env.TARGET_URL || "https://apis.sharechat.com";
const EVENTS_TARGET =
  process.env.EVENTS_TARGET_URL || "https://sc-events-apis.sharechat.com";

const ALLOWED_HOSTS = new Set([
  "apis.sharechat.com",
  "sc-c2s-apis.sharechat.com",
  "sc-events-apis.sharechat.com",
]);

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-encoding",
  "content-length",
]);

const httpAgent = new http.Agent({
  keepAlive: true,
  maxSockets: 128,
  maxFreeSockets: 32,
  timeout: 30000,
});

const httpsAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 128,
  maxFreeSockets: 32,
  timeout: 30000,
});

app.disable("x-powered-by");
app.use(express.json({ limit: "10mb", strict: false }));
app.use(express.urlencoded({ extended: true, limit: "10mb" }));

const DEVICE_ID = process.env.DEVICE_ID || "eb0705cbb3c628f8";
const AA_ID = process.env.AA_ID || "ef2a36e5-bf7d-4399-b662-d9393be3f39c";
const PACKAGE_NAME = process.env.PACKAGE_NAME || "in.mohalla.quicktv";
const X_TENANT = process.env.X_TENANT || "quicktv";
const APP_VERSION = process.env.APP_VERSION || "202629001";
const APP_VERSION_NAME = process.env.APP_VERSION_NAME || "2026.29.01";
const CODE_PUSH_VERSION = process.env.CODE_PUSH_VERSION || "20262401";
const OS_VERSION = process.env.OS_VERSION || "37";
const GPLAY_REGION = process.env.GPLAY_REGION || "IN";
const USER_AGENT =
  process.env.USER_AGENT ||
  "Dalvik/2.1.0 (Linux; U; Android 17; A059 Build/CQ2A.260522.002-CP2A.260605.016)";

const initialServerPayload = {
  status: "success",
  id: "5100579619",
  secret: "360b4aff79326090cac7",
  handle: "5100579619",
  assignedBroker: "broker1.sharechat.co",
  brokerUserName: "client",
  brokerPassword: "client",
  pic: "https://cdn.sharechat.com/sharechat_random_profile_444.jpg",
  userStatusCode: "1",
  adult: "0",
  englishSkin: 1,
  accessToken:
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE3OTgzMTg4MjUsImlhdCI6MTc5ODI3NTYyNSwiaXNzIjoiYXV0aC1zZXJ2aWNlIiwic3ViIjoiNTEwMDU3OTYxOSIsInRva2VuIjoiMmIxZGVmNWQ1MTA0YjI1MTU2NTAifQ.g8u58t_bAxKt_SlC7nvYeotAltK-w4Cy4kxup7QmUO0",
  authSessionId: "db3eb7dd-bd49-41fb-8023-cdd4a4d799cd",
  refreshToken: "55b05a1e919d57346768",
  accessTokenExpiry: 1798318825718,
  customToken: "",
  profileName: "QuickTvUser",
  e164_success: false,
  phone: "9110923456789",
  installTime: "1796750336",
};

function parseFiniteNumber(value) {
  if (value === undefined || value === null || value === "") return null;
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : null;
}

const resolvedUserId =
  process.env.SERVER_USER_ID ||
  process.env.SHARECHAT_USERID ||
  initialServerPayload.id;

let serverAuth = {
  userId: resolvedUserId,
  secret:
    process.env.SERVER_SECRET ||
    process.env.SHARECHAT_SECRET ||
    initialServerPayload.secret,
  accessToken:
    process.env.SERVER_ACCESS_TOKEN ||
    process.env.AUTH_TOKEN ||
    initialServerPayload.accessToken,
  authSessionId:
    process.env.SERVER_AUTH_SESSION_ID ||
    process.env.AUTH_SESSION_ID ||
    initialServerPayload.authSessionId,
  refreshToken:
    process.env.SERVER_REFRESH_TOKEN ||
    process.env.REFRESH_TOKEN ||
    initialServerPayload.refreshToken,
  accessTokenExpiryMs:
    parseFiniteNumber(process.env.SERVER_TOKEN_EXPIRY_MS) ||
    parseFiniteNumber(process.env.ACCESS_TOKEN_EXPIRY_MS) ||
    parseFiniteNumber(initialServerPayload.accessTokenExpiry),
  installTime: process.env.INSTALL_TIME || initialServerPayload.installTime,
  sessionId:
    process.env.SERVER_SESSION_ID ||
    `${resolvedUserId}_${crypto.randomUUID()}`,
  profileName: process.env.PROFILE_NAME || initialServerPayload.profileName,
  phone: process.env.SIGNUP_PHONE || initialServerPayload.phone,
  cookieJarMap: new Map(),
};

let refreshPromise = null;

function getCookieHeaderString() {
  if (!serverAuth.cookieJarMap || serverAuth.cookieJarMap.size === 0) return "";
  return Array.from(serverAuth.cookieJarMap.entries())
    .map(([name, val]) => `${name}=${val}`)
    .join("; ");
}

function mergeCookies(headers) {
  const setCookie = headers?.["set-cookie"];
  if (!setCookie) return;
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  for (const rawCookie of list) {
    const firstPart = String(rawCookie).split(";")[0].trim();
    const eqIndex = firstPart.indexOf("=");
    if (eqIndex <= 0) continue;
    const name = firstPart.slice(0, eqIndex).trim();
    const value = firstPart.slice(eqIndex + 1).trim();
    if (!name) continue;
    if (!value || value.toLowerCase() === "deleted") {
      serverAuth.cookieJarMap.delete(name);
    } else {
      serverAuth.cookieJarMap.set(name, value);
    }
  }
}

function parseJwtExpiryMs(jwtToken) {
  try {
    if (!jwtToken || typeof jwtToken !== "string") return null;
    const parts = jwtToken.split(".");
    if (parts.length !== 3) return null;
    const payload = JSON.parse(
      Buffer.from(parts[1], "base64url").toString("utf8")
    );
    return typeof payload.exp === "number" && Number.isFinite(payload.exp)
      ? payload.exp * 1000
      : null;
  } catch (_) {
    return null;
  }
}

function getEffectiveExpiryMs() {
  return (
    serverAuth.accessTokenExpiryMs ||
    parseJwtExpiryMs(serverAuth.accessToken) ||
    null
  );
}

function isTokenExpiringSoon(bufferMs = 60 * 1000) {
  const expMs = getEffectiveExpiryMs();
  if (!expMs) return false;
  return expMs - Date.now() <= bufferMs;
}

function applyServerAuthPayload(data, isRefreshResponse = false) {
  const p = data?.payload || data?.data || data;
  if (!p || typeof p !== "object") return false;
  let updated = false;

  if (isRefreshResponse) {
    if (p.id) {
      serverAuth.authSessionId = p.id;
      updated = true;
    }
  } else {
    if (p.id) {
      serverAuth.userId = String(p.id);
      serverAuth.sessionId = `${serverAuth.userId}_${crypto.randomUUID()}`;
      updated = true;
    }
    if (p.secret) {
      serverAuth.secret = p.secret;
      updated = true;
    }
    if (p.authSessionId) {
      serverAuth.authSessionId = p.authSessionId;
      updated = true;
    }
  }

  if (p.accessToken) {
    serverAuth.accessToken = p.accessToken;
    updated = true;
  }
  if (p.refreshToken) {
    serverAuth.refreshToken = p.refreshToken;
    updated = true;
  }

  const expFromPayload = parseFiniteNumber(p.accessTokenExpiry);
  if (expFromPayload) {
    serverAuth.accessTokenExpiryMs = expFromPayload;
    updated = true;
  } else if (p.accessToken) {
    const parsedExp = parseJwtExpiryMs(p.accessToken);
    if (parsedExp) {
      serverAuth.accessTokenExpiryMs = parsedExp;
      updated = true;
    }
  }

  return updated;
}

function resolveTargetBaseUrl(req) {
  const hintedHost = String(req?.headers?.["x-target-host"] || "")
    .trim()
    .toLowerCase();
  if (ALLOWED_HOSTS.has(hintedHost)) {
    return `https://${hintedHost}`;
  }

  const p = req?.originalUrl || req?.url || "";
  if (
    p.startsWith("/v1/deprecated-events") ||
    p.startsWith("/requestType16") ||
    p.includes("/events")
  ) {
    return EVENTS_TARGET;
  }

  if (p.startsWith("/c2s") || p.includes("c2s")) {
    return "https://sc-c2s-apis.sharechat.com";
  }

  if (p.startsWith("/requestType") && !p.startsWith("/requestType13")) {
    return EVENTS_TARGET;
  }

  return DEFAULT_TARGET;
}

function buildUpstreamHeaders(req, targetBaseUrl, activeToken) {
  const targetHost = new URL(targetBaseUrl).host;
  const reqHeaders = req?.headers || {};

  const localeLang =
    reqHeaders["locale-language"] &&
    String(reqHeaders["locale-language"]).trim()
      ? String(reqHeaders["locale-language"]).trim()
      : "Hindi";

  const headers = {
    "user-agent": reqHeaders["user-agent"] || USER_AGENT,
    accept: reqHeaders["accept"] || "*/*",
    "accept-language": reqHeaders["accept-language"] || "en-US,en;q=0.9",
    "content-type":
      reqHeaders["content-type"] || "application/json; charset=UTF-8",
    "cache-control": "no-cache",
    "code-push-version": reqHeaders["code-push-version"] || CODE_PUSH_VERSION,
    "device-id": reqHeaders["device-id"] || DEVICE_ID,
    "advertising-id": reqHeaders["advertising-id"] || AA_ID,
    "package-name": reqHeaders["package-name"] || PACKAGE_NAME,
    "os-version": reqHeaders["os-version"] || OS_VERSION,
    "gplay-region": reqHeaders["gplay-region"] || GPLAY_REGION,
    "x-tenant": reqHeaders["x-tenant"] || X_TENANT,
    "app-version": reqHeaders["app-version"] || APP_VERSION,
    "app-version-name": reqHeaders["app-version-name"] || APP_VERSION_NAME,
    "client-type": "android",
    "device-high-performing": "true",
    "device-ram-gb": "7",
    "locale-language": localeLang,
    "locale-skin": reqHeaders["locale-skin"] || "DEFAULT",
    "locale-skin-language": reqHeaders["locale-skin-language"] || "English",
    radiotype: "Unknown",
    client: "Android",
    "auth-version": "V2",
    "identity-version": reqHeaders["identity-version"] || "V2",
    "session-id": serverAuth.sessionId,
    "x-sharechat-install-time": serverAuth.installTime,
    host: targetHost,

    "X-SHARECHAT-USERID": serverAuth.userId,
    "X-SHARECHAT-SECRET": serverAuth.secret,
    "X-SHARECHAT-AUTH-SESSION-ID": serverAuth.authSessionId,
  };

  if (reqHeaders["client-request-id"]) {
    headers["client-request-id"] = reqHeaders["client-request-id"];
  }

  if (activeToken) {
    headers["X-SHARECHAT-AUTH-TOKEN"] = activeToken;
    if (
      reqHeaders["x-sharechat-auth"] ||
      reqHeaders["X-SHARECHAT-AUTH"] ||
      String(req.originalUrl || "").includes("fetchVariant")
    ) {
      headers["x-sharechat-auth"] = activeToken;
    }
  }

  const jarCookies = getCookieHeaderString();
  if (reqHeaders.cookie || jarCookies) {
    headers.cookie = reqHeaders.cookie || jarCookies;
  }

  return headers;
}

function sanitizeRequestBody(req) {
  if (!["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) {
    return undefined;
  }

  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    return undefined;
  }

  if (Object.keys(req.body).length === 0) {
    return undefined;
  }

  const body = { ...req.body };

  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      node.forEach(walk);
      return;
    }
    for (const k of Object.keys(node)) {
      const v = node[k];
      if (k === "userId" || k === "user_id" || k === "uid") {
        node[k] = serverAuth.userId;
      } else if (k === "passCode" || k === "secret") {
        node[k] = serverAuth.secret;
      } else if (k === "id" && typeof v === "string" && /^\d{6,}$/.test(v)) {
        node[k] = serverAuth.userId;
      } else if (k === "quickTvClipboardData") {
        node[k] = "";
      } else if (k === "loggedIn" || k === "isLoggedIn") {
        node[k] = true;
      } else if (
        (k === "sessionId" || k === "session_id") &&
        typeof v === "string" &&
        v.includes("_")
      ) {
        const uuid = v.split("_").slice(1).join("_");
        node[k] = `${serverAuth.userId}_${uuid}`;
      } else if (typeof v === "string") {
        node[k] = v.replace(/([?&]U=)\d+/g, `$1${serverAuth.userId}`);
      } else if (v && typeof v === "object") {
        walk(v);
      }
    }
  };

  walk(body);
  return body;
}

async function refreshServerAuthToken(force = false) {
  if (!force && serverAuth.accessToken && !isTokenExpiringSoon()) {
    return serverAuth.accessToken;
  }

  if (refreshPromise) {
    return refreshPromise;
  }

  refreshPromise = (async () => {
    try {
      const refreshUrl = `${DEFAULT_TARGET}/auth-service/public/v1/refreshToken`;
      const headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "Cache-Control": "no-cache",
        "CODE-PUSH-VERSION": CODE_PUSH_VERSION,
        "APP-VERSION": APP_VERSION,
        "APP-VERSION-NAME": APP_VERSION_NAME,
        "DEVICE-ID": DEVICE_ID,
        "CLIENT-TYPE": "android",
        "DEVICE-HIGH-PERFORMING": "true",
        "DEVICE-RAM-GB": "7",
        "LOCALE-LANGUAGE": "Hindi",
        "LOCALE-SKIN": "ENGLISH",
        "LOCALE-SKIN-LANGUAGE": "English",
        "X-TENANT": X_TENANT,
        "AUTH-VERSION": "V2",
        "CLIENT": "Android",
        "PACKAGE-NAME": PACKAGE_NAME,
        "OS-VERSION": OS_VERSION,
        "User-Agent": USER_AGENT,
        "ADVERTISING-ID": AA_ID,
        radioType: "Unknown",
        "GPLAY-REGION": GPLAY_REGION,
        "X-SHARECHAT-USERID": serverAuth.userId,
        "X-SHARECHAT-SECRET": serverAuth.secret,
        "X-SHARECHAT-AUTH-SESSION-ID": serverAuth.authSessionId,
        "SESSION-ID": serverAuth.sessionId,
        "X-SHARECHAT-INSTALL-TIME": serverAuth.installTime,
      };

      const resp = await axios.put(
        refreshUrl,
        {
          refreshToken: serverAuth.refreshToken,
          accessToken: serverAuth.accessToken,
        },
        {
          headers,
          timeout: 20000,
          httpAgent,
          httpsAgent,
          validateStatus: () => true,
          responseType: "json",
          decompress: true,
        }
      );

      mergeCookies(resp.headers);

      if (resp.status === 200 && resp.data && resp.data.accessToken) {
        applyServerAuthPayload(resp.data, true);
        return serverAuth.accessToken;
      }
    } catch (err) {
      console.error("[Refresh PUT error]", err.message);
    }

    try {
      const signupUrl = `${DEFAULT_TARGET}/signUp`;
      const body = {
        ageRange: "",
        smsRetrieverApi: true,
        appVersion: APP_VERSION,
        appsFlyerData: {
          appOpenAttributionData: "",
          conversionDataSuccess: "",
        },
        countryAreaCode: "91",
        deviceId: DEVICE_ID,
        dob: 0,
        gender: "M",
        adult: "0",
        smsPermissionDenied: 0,
        isNewLoginExp: false,
        isTwitterInstalled: false,
        language: "English",
        miApp: false,
        name: serverAuth.profileName || "QuickTvUser",
        phone: serverAuth.phone || "9110923456789",
        installReferrer: "utm_source=google-play&utm_medium=organic",
        signUpMode: "form",
      };
      const headers = {
        "Cache-Control": "no-cache",
        "CODE-PUSH-VERSION": CODE_PUSH_VERSION,
        "APP-VERSION": APP_VERSION,
        "APP-VERSION-NAME": APP_VERSION_NAME,
        "DEVICE-ID": DEVICE_ID,
        "CLIENT-TYPE": "android",
        "DEVICE-HIGH-PERFORMING": "true",
        "DEVICE-RAM-GB": "7",
        "LOCALE-LANGUAGE": "Hindi",
        "LOCALE-SKIN": "DEFAULT",
        "LOCALE-SKIN-LANGUAGE": "English",
        "GPLAY-REGION": GPLAY_REGION,
        "X-TENANT": X_TENANT,
        "AUTH-VERSION": "V2",
        "CLIENT": "Android",
        "PACKAGE-NAME": PACKAGE_NAME,
        "OS-VERSION": OS_VERSION,
        "User-Agent": USER_AGENT,
        "ADVERTISING-ID": AA_ID,
        radioType: "Unknown",
        "Content-Type": "application/json; charset=UTF-8",
        "Accept-Encoding": "gzip",
      };
      const mergedCookies = getCookieHeaderString();
      if (mergedCookies) headers.Cookie = mergedCookies;

      const resp = await axios.post(signupUrl, body, {
        headers,
        timeout: 20000,
        httpAgent,
        httpsAgent,
        validateStatus: () => true,
        responseType: "json",
        decompress: true,
      });

      mergeCookies(resp.headers);

      if (resp.status >= 200 && resp.status < 300) {
        applyServerAuthPayload(resp.data, false);
      }
      return serverAuth.accessToken;
    } catch (err) {
      console.error("[Refresh signUp fallback error]", err.message);
      return serverAuth.accessToken;
    }
  })();

  try {
    return await refreshPromise;
  } finally {
    refreshPromise = null;
  }
}

async function forwardToUpstream(req, targetBaseUrl, activeToken) {
  const upstreamUrl = targetBaseUrl + (req.originalUrl || req.url || "");
  const headers = buildUpstreamHeaders(req, targetBaseUrl, activeToken);
  const body = sanitizeRequestBody(req);

  return axios({
    method: req.method,
    url: upstreamUrl,
    headers,
    data: body,
    timeout: 30000,
    httpAgent,
    httpsAgent,
    validateStatus: () => true,
    responseType: "arraybuffer",
    decompress: true,
    maxRedirects: 0,
  });
}
app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    uptimeSec: Math.floor(process.uptime()),
    defaultTarget: DEFAULT_TARGET,
    eventsTarget: EVENTS_TARGET,
    supportedHosts: Array.from(ALLOWED_HOSTS),
    serverUserId: serverAuth.userId,
    authSessionId: serverAuth.authSessionId,
    hasAccessToken: Boolean(serverAuth.accessToken),
    hasRefreshToken: Boolean(serverAuth.refreshToken),
    accessTokenExpiryMs: getEffectiveExpiryMs(),
    expiringSoon: isTokenExpiringSoon(),
    cookieCount: serverAuth.cookieJarMap.size,
  });
});

app.get("/", (req, res) => {
  res.json({
    status: "running",
    service: "quicktv-proxy",
    serverUserId: serverAuth.userId,
  });
});

app.post("/signUp", (req, res) => {
  console.log("[Intercept] /signUp ->", serverAuth.userId);
  return res.status(200).json({
    payload: {
      status: "success",
      id: serverAuth.userId,
      secret: serverAuth.secret,
      handle: serverAuth.userId,
      assignedBroker: "broker1.sharechat.co",
      brokerUserName: "client",
      brokerPassword: "client",
      pic: "https://cdn.sharechat.com/sharechat_random_profile_444.jpg",
      userStatusCode: "1",
      adult: "0",
      englishSkin: 1,
      accessToken: serverAuth.accessToken,
      authSessionId: serverAuth.authSessionId,
      refreshToken: serverAuth.refreshToken,
      accessTokenExpiry: serverAuth.accessTokenExpiryMs,
      customToken: "",
      profileName: serverAuth.profileName || "QuickTvUser",
      e164_success: false,
    },
  });
});

app.post(
  "/account-service/v2.0.0/public/verification/otpless",
  (req, res) => {
    console.log("[Intercept] /otpless ->", serverAuth.userId);
    return res.status(200).json({
      payload: {
        status: "relogin",
        id: serverAuth.userId,
        secret: serverAuth.secret,
        handle: serverAuth.userId,
        assignedBroker: "broker1.sharechat.co",
        brokerUserName: "client",
        brokerPassword: "client",
        pic: "https://cdn.sharechat.com/sharechat_random_profile_444.jpg",
        userStatusCode: "1",
        adult: "0",
        englishSkin: 1,
        accessToken: serverAuth.accessToken,
        authSessionId: serverAuth.authSessionId,
        refreshToken: serverAuth.refreshToken,
        accessTokenExpiry: serverAuth.accessTokenExpiryMs,
        customToken: "",
        profileName: serverAuth.profileName || "QuickTvUser",
        e164_success: false,
      },
    });
  }
);

app.put("/auth-service/public/v1/refreshToken", async (req, res) => {
  try {
    const newToken = await refreshServerAuthToken(true);
    return res.status(200).json({
      id: serverAuth.authSessionId,
      accessToken: newToken,
      refreshToken: serverAuth.refreshToken,
      accessTokenExpiry: serverAuth.accessTokenExpiryMs,
    });
  } catch (e) {
    return res.status(502).json({ error: e.message });
  }
});

app.all(
  "/quicktv-service/v2/public/quicktv/subscription/manage",
  (req, res) => {
    console.log("[Blocked] subscription/manage ->", req.method);
    return res.status(200).json({});
  }
);

app.all("/messenger/mobile/metrics", (req, res) => {
  console.log("[Blocked] intercom metrics");
  return res.status(200).json({});
});

app.all("/messenger/*", (req, res) => {
  console.log("[Blocked] intercom path:", req.path);
  return res.status(200).json({});
});

app.use(async (req, res) => {
  if (req.path === "/health" || req.path === "/") return;

  try {
    const targetBaseUrl = resolveTargetBaseUrl(req);
    let token = await refreshServerAuthToken(false);
    let upstreamRes = await forwardToUpstream(req, targetBaseUrl, token);
    mergeCookies(upstreamRes.headers);

    if (upstreamRes.status === 401) {
      const prevToken = token;
      const refreshedToken = await refreshServerAuthToken(true);
      if (refreshedToken && refreshedToken !== prevToken) {
        upstreamRes = await forwardToUpstream(
          req,
          targetBaseUrl,
          refreshedToken
        );
        mergeCookies(upstreamRes.headers);
      }
    }

    return sendResponse(upstreamRes, res, req);
  } catch (e) {
    console.error("[Proxy ERR]", req.method, req.originalUrl || req.url, e.message);
    if (!res.headersSent) {
      res.status(502).json({ error: e.message });
    }
  }
});

function sendResponse(r, res, req) {
  const pathLower = String(req.originalUrl || "").toLowerCase();
  const bodyBuf = Buffer.isBuffer(r.data) ? r.data : Buffer.from(r.data || "");

  let overrideBody = null;
  let overrideStatus = r.status || 200;

  if (
    pathLower.includes("/classified-service/v1/public/quicktv/interstitial")
  ) {
    overrideBody = { interstitials: [], seriesEnd: null };
    overrideStatus = 200;
  } else if (
    pathLower.includes("/classified-service/v1/public/quicktv/popup")
  ) {
    overrideBody = { popup: null };
    overrideStatus = 200;
  } else if (
    pathLower.includes("/e13n-lookup-service/v1.0.0/fetchvariant") ||
    pathLower.includes("/e13n-lookup-service/v3.0.0/fetchvariant")
  ) {
    let deviceId = DEVICE_ID;
    try {
      if (Array.isArray(req.body) && req.body[0] && req.body[0].id) {
        deviceId = req.body[0].id;
      } else if (req.body && req.body.id) {
        deviceId = req.body.id;
      }
    } catch (_) {}
    overrideBody = { [deviceId]: [] };
    overrideStatus = 200;
  }

  res.status(overrideStatus);

  Object.entries(r.headers || {}).forEach(([key, val]) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) return;
    if (["x-powered-by", "server"].includes(lower)) return;
    try {
      res.setHeader(key, val);
    } catch (_) {}
  });

  res.setHeader("Server", "cloudflare");

  if (overrideBody) {
    const bodyStr = JSON.stringify(overrideBody);
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Content-Length", Buffer.byteLength(bodyStr));
    return res.end(bodyStr);
  }

  return res.send(bodyBuf);
}

let serverInstance = null;

if (require.main === module) {
  serverInstance = app.listen(PORT, HOST, () => {
    console.log(
      `Listening on http://${HOST}:${PORT} -> ${DEFAULT_TARGET} | user=${serverAuth.userId}`
    );
  });

  serverInstance.requestTimeout = 35000;
  serverInstance.headersTimeout = 40000;
  serverInstance.keepAliveTimeout = 65000;

  const shutdown = (signal) => {
    console.log(`[Shutdown] Received ${signal}, closing server cleanly...`);
    httpAgent.destroy();
    httpsAgent.destroy();
    if (serverInstance) {
      serverInstance.close(() => {
        console.log("[Shutdown] HTTP server closed.");
        process.exit(0);
      });
      setTimeout(() => process.exit(1), 10000).unref();
    } else {
      process.exit(0);
    }
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

process.on("uncaughtException", (err) => {
  console.error("[Fatal uncaughtException]", err.message);
});

process.on("unhandledRejection", (reason) => {
  const msg = reason instanceof Error ? reason.message : String(reason);
  console.error("[Fatal unhandledRejection]", msg);
});

module.exports = app;
