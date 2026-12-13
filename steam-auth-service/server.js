"use strict";

const http = require("node:http");
const crypto = require("node:crypto");

const PORT = Number(process.env.PORT || 3000);
const SITE_ORIGIN = process.env.SITE_ORIGIN || "https://skintrade.netlify.app";
const PUBLIC_URL = (process.env.PUBLIC_URL || "").replace(/\/$/, "");
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const STEAM_OPENID = "https://steamcommunity.com/openid/login";
const STATE_COOKIE = "skintrade_steam_state";
const CODE_TTL_MS = 2 * 60 * 1000;
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const pendingCodes = new Map();

if (SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must contain at least 32 characters.");
  process.exit(1);
}
if (!PUBLIC_URL) {
  console.error("PUBLIC_URL must be set to the deployed service URL.");
  process.exit(1);
}

function send(res, status, data, extra = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extra
  });
  res.end(JSON.stringify(data));
}

function redirect(res, location, cookie) {
  const headers = { Location: location, "Cache-Control": "no-store" };
  if (cookie) headers["Set-Cookie"] = cookie;
  res.writeHead(302, headers);
  res.end();
}

function cookie(name, value, maxAge) {
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

function readCookie(req, name) {
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const index = part.indexOf("=");
    if (index > 0 && part.slice(0, index).trim() === name) {
      return part.slice(index + 1).trim();
    }
  }
  return "";
}

function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function makeToken(payload) {
  const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return encoded + "." + sign(encoded);
}

function readToken(req) {
  const header = req.headers.authorization || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const parts = match[1].split(".");
  if (parts.length !== 2 || !safeEqual(parts[1], sign(parts[0]))) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    if (!/^\d{17}$/.test(payload.steamId) || payload.expires < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function cors(req, res) {
  const origin = req.headers.origin;
  if (origin && origin !== SITE_ORIGIN) {
    send(res, 403, { error: "Origin is not allowed." });
    return false;
  }
  res.setHeader("Access-Control-Allow-Origin", SITE_ORIGIN);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  return true;
}

async function bodyJson(req) {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 16_384) throw new Error("Request body is too large.");
  }
  return raw ? JSON.parse(raw) : {};
}

async function steamProfile(steamId) {
  const response = await fetch("https://steamcommunity.com/profiles/" + steamId + "?xml=1", {
    headers: { Accept: "application/xml,text/xml" },
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) {
    return { steamId, personaName: "Steam user", avatar: "",
      profileUrl: "https://steamcommunity.com/profiles/" + steamId };
  }
  const xml = await response.text();
  function tag(name) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const match = xml.match(new RegExp("<" + escaped + ">([\\s\\S]*?)</" + escaped + ">"));
    return match ? match[1].replace(/^<!\\[CDATA\\[|\\]\\]>$/g, "").trim()
      .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"').replace(/&#39;/g, "'") : "";
  }
  return {
    steamId,
    personaName: tag("steamID") || "Steam user",
    avatar: tag("avatarFull") || tag("avatarMedium"),
    profileUrl: "https://steamcommunity.com/profiles/" + steamId
  };
}

async function steamInventory(steamId) {
  const url = new URL("https://steamcommunity.com/inventory/" + steamId + "/730/2");
  url.searchParams.set("l", "english");
  url.searchParams.set("count", "2000");
  const response = await fetch(url, {
    headers: { Accept: "application/json,text/plain,*/*", "User-Agent": "Mozilla/5.0 SkinTrade/1.0" },
    signal: AbortSignal.timeout(20000)
  });
  if (response.status === 401 || response.status === 403) {
    throw new Error("CS2 inventory is private. Set Steam inventory visibility to Public.");
  }
  if (response.status === 429) throw new Error("Steam rate-limited the inventory request. Try again later.");
  if (!response.ok) throw new Error("Steam inventory request failed: HTTP " + response.status);
  const data = await response.json();
  if (data.success !== 1) throw new Error("Steam did not return the inventory. Check its visibility settings.");
  const descriptions = new Map((data.descriptions || []).map(item => [item.classid + "_" + item.instanceid, item]));
  const items = (data.assets || []).map(asset => {
    const description = descriptions.get(asset.classid + "_" + asset.instanceid) || {};
    return {
      assetId: asset.assetid,
      amount: Number(asset.amount || 1),
      name: description.market_hash_name || description.name || "CS2 item",
      marketHashName: description.market_hash_name || "",
      type: description.type || "",
      icon: description.icon_url || "",
      tradable: !!description.tradable,
      marketable: !!description.marketable
    };
  });
  return {
    items,
    total: Number(data.total_inventory_count || items.length),
    hasMore: Number(data.more_items || 0) === 1,
    lastAssetId: data.last_assetid || null
  };
}

async function handle(req, res) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": SITE_ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Vary": "Origin"
    });
    return res.end();
  }
  if (!cors(req, res)) return;

  const url = new URL(req.url, PUBLIC_URL);
  if (req.method === "GET" && url.pathname === "/health") {
    return send(res, 200, { ok: true, service: "skintrade-steam-auth" });
  }

  if (req.method === "GET" && url.pathname === "/auth/login") {
    const state = crypto.randomBytes(24).toString("hex");
    const returnTo = PUBLIC_URL + "/auth/callback?state=" + state;
    const params = new URLSearchParams({
      "openid.ns": "http://specs.openid.net/auth/2.0",
      "openid.mode": "checkid_setup",
      "openid.return_to": returnTo,
      "openid.realm": PUBLIC_URL + "/",
      "openid.identity": "http://specs.openid.net/auth/2.0/identifier_select",
      "openid.claimed_id": "http://specs.openid.net/auth/2.0/identifier_select"
    });
    return redirect(res, STEAM_OPENID + "?" + params.toString(),
      cookie(STATE_COOKIE, state, 600));
  }

  if (req.method === "GET" && url.pathname === "/auth/callback") {
    const state = url.searchParams.get("state") || "";
    const savedState = readCookie(req, STATE_COOKIE);
    const clearState = cookie(STATE_COOKIE, "", 0);
    if (!state || !safeEqual(state, savedState)) {
      return redirect(res, SITE_ORIGIN + "/#steam_login=failed", clearState);
    }
    if (url.searchParams.get("openid.mode") === "cancel") {
      return redirect(res, SITE_ORIGIN + "/#steam_login=cancelled", clearState);
    }

    const params = new URLSearchParams();
    for (const [key, value] of url.searchParams.entries()) {
      if (key.startsWith("openid.")) params.append(key, value);
    }
    const claimed = params.get("openid.claimed_id") || "";
    const steamMatch = claimed.match(/^https?:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/);
    const expectedReturn = PUBLIC_URL + "/auth/callback?state=" + state;
    const signed = new Set((params.get("openid.signed") || "").split(","));
    const nonce = params.get("openid.response_nonce") || "";
    const nonceTime = Date.parse(nonce.slice(0, 20));
    const valid = params.get("openid.mode") === "id_res" &&
      params.get("openid.op_endpoint") === STEAM_OPENID &&
      params.get("openid.return_to") === expectedReturn &&
      params.get("openid.identity") === claimed && steamMatch &&
      ["op_endpoint", "claimed_id", "identity", "return_to", "response_nonce"].every(key => signed.has(key)) &&
      Number.isFinite(nonceTime) && nonceTime <= Date.now() + 60000 && Date.now() - nonceTime <= 600000;
    if (!valid) return redirect(res, SITE_ORIGIN + "/#steam_login=invalid", clearState);

    params.set("openid.mode", "check_authentication");
    const verification = await fetch(STEAM_OPENID, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "text/plain" },
      body: params.toString(),
      signal: AbortSignal.timeout(12000)
    });
    const verificationText = await verification.text();
    if (!verification.ok || !/is_valid:true/i.test(verificationText)) {
      return redirect(res, SITE_ORIGIN + "/#steam_login=unverified", clearState);
    }

    const code = crypto.randomBytes(32).toString("base64url");
    pendingCodes.set(code, { steamId: steamMatch[1], expires: Date.now() + CODE_TTL_MS });
    return redirect(res, SITE_ORIGIN + "/#steam_auth_code=" + encodeURIComponent(code), clearState);
  }

  if (req.method === "POST" && url.pathname === "/auth/exchange") {
    const body = await bodyJson(req);
    const code = String(body.code || "");
    const entry = pendingCodes.get(code);
    pendingCodes.delete(code);
    if (!entry || entry.expires < Date.now()) return send(res, 401, { error: "Login code expired. Start Steam login again." });
    const token = makeToken({ steamId: entry.steamId, expires: Date.now() + SESSION_TTL_SECONDS * 1000 });
    return send(res, 200, { authenticated: true, token, expiresIn: SESSION_TTL_SECONDS });
  }

  if (req.method !== "GET") return send(res, 405, { error: "Method not allowed." }, { Allow: "GET, POST, OPTIONS" });
  const session = readToken(req);
  if (!session) return send(res, 401, { authenticated: false, error: "Sign in through Steam." });
  if (url.pathname === "/auth/me") {
    return send(res, 200, { authenticated: true, profile: await steamProfile(session.steamId) });
  }
  if (url.pathname === "/auth/inventory") {
    return send(res, 200, await steamInventory(session.steamId));
  }
  return send(res, 404, { error: "Not found." });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(error => {
    console.error(error);
    if (!res.headersSent) send(res, 502, { error: error.message || "Internal server error." });
    else res.end();
  });
});
server.listen(PORT, "0.0.0.0", () => console.log("SkinTrade Steam Auth listening on " + PORT));
