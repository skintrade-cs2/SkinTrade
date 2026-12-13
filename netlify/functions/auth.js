"use strict";
const crypto = require("crypto");
const SITE = "https://skintrade.netlify.app";
const OPENID = "https://steamcommunity.com/openid/login";
const SESSION = "skintrade_session";
const STATE = "skintrade_steam_state";
const SESSION_TTL = 7 * 24 * 60 * 60;

function json(statusCode, data, headers) {
  return { statusCode, headers: Object.assign({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  }, headers || {}), body: JSON.stringify(data) };
}
function redirect(url, cookies) {
  return { statusCode: 302, headers: {
    Location: url, "Cache-Control": "no-store"
  }, multiValueHeaders: { "Set-Cookie": cookies || [] }, body: "" };
}
function cookie(name, value, age) {
  return name + "=" + value + "; Path=/; Max-Age=" + age + "; HttpOnly; Secure; SameSite=Lax";
}
function getCookie(event, name) {
  const raw = event.headers && (event.headers.cookie || event.headers.Cookie) || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}
function secret() {
  const value = process.env.SESSION_SECRET;
  if (!value || value.length < 32) throw new Error("На Netlify не задан SESSION_SECRET (минимум 32 символа).");
  return value;
}
function sign(value) {
  return crypto.createHmac("sha256", secret()).update(value).digest("base64url");
}
function equal(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function makeSession(steamId) {
  const payload = Buffer.from(JSON.stringify({
    steamId: steamId, expires: Date.now() + SESSION_TTL * 1000
  })).toString("base64url");
  return payload + "." + sign(payload);
}
function getSession(event) {
  const parts = getCookie(event, SESSION).split(".");
  if (parts.length !== 2 || !equal(parts[1], sign(parts[0]))) return null;
  try {
    const data = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    return /^\d{17}$/.test(data.steamId) && data.expires > Date.now() ? data : null;
  } catch (_) { return null; }
}
function queryUrl(event) {
  return new URL(event.rawUrl || SITE + "/.netlify/functions/auth");
}
function xmlTag(xml, tag) {
  const pattern = "<" + tag + ">([\\s\\S]*?)</" + tag + ">";
  const cdata = "<" + tag + "><!\\[CDATA\\[([\\s\\S]*?)\\]\\]></" + tag + ">";
  const m = xml.match(new RegExp(cdata)) || xml.match(new RegExp(pattern));
  return m ? m[1].trim()
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'") : "";
}
async function profile(steamId) {
  const r = await fetch("https://steamcommunity.com/profiles/" + steamId + "?xml=1", {
    headers: { Accept: "application/xml,text/xml" }, signal: AbortSignal.timeout(10000)
  });
  if (!r.ok) return { steamId: steamId, personaName: "Steam пользователь", avatar: "",
    profileUrl: "https://steamcommunity.com/profiles/" + steamId };
  const xml = await r.text();
  return { steamId: steamId, personaName: xmlTag(xml, "steamID") || "Steam пользователь",
    avatar: xmlTag(xml, "avatarFull") || xmlTag(xml, "avatarMedium"),
    profileUrl: "https://steamcommunity.com/profiles/" + steamId };
}
function startLogin() {
  const state = crypto.randomBytes(24).toString("hex");
  const returnTo = SITE + "/.netlify/functions/auth?callback=1&state=" + state;
  const p = new URLSearchParams({
    "openid.ns": "http://specs.openid.net/auth/2.0",
    "openid.mode": "checkid_setup",
    "openid.return_to": returnTo,
    "openid.realm": SITE + "/",
    "openid.identity": "http://specs.openid.net/auth/2.0/identifier_select",
    "openid.claimed_id": "http://specs.openid.net/auth/2.0/identifier_select"
  });
  return redirect(OPENID + "?" + p.toString(), [cookie(STATE, state, 600)]);
}
async function callback(event, url) {
  const clear = cookie(STATE, "", 0);
  const state = url.searchParams.get("state") || "";
  if (!state || !equal(state, getCookie(event, STATE))) {
    return Object.assign(json(400, { error: "Проверка безопасности не пройдена. Начните вход заново." }), { multiValueHeaders: { "Set-Cookie": [clear] } });
  }
  if (url.searchParams.get("openid.mode") === "cancel") {
    return redirect(SITE + "/?steam_login=cancelled", [clear]);
  }
  const p = new URLSearchParams();
  for (const [k, v] of url.searchParams.entries()) if (k.startsWith("openid.")) p.append(k, v);
  const claimed = p.get("openid.claimed_id") || "";
  const steamMatch = claimed.match(/^https?:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/);
  const expectedReturn = SITE + "/.netlify/functions/auth?callback=1&state=" + state;
  const signed = new Set((p.get("openid.signed") || "").split(","));
  const nonce = p.get("openid.response_nonce") || "";
  const nonceTime = Date.parse(nonce.slice(0, 20));
  const validStructure = p.get("openid.mode") === "id_res" &&
    p.get("openid.op_endpoint") === OPENID &&
    p.get("openid.return_to") === expectedReturn &&
    p.get("openid.identity") === claimed && steamMatch &&
    ["op_endpoint", "claimed_id", "identity", "return_to", "response_nonce"].every(x => signed.has(x)) &&
    Number.isFinite(nonceTime) && nonceTime <= Date.now() + 60000 && Date.now() - nonceTime <= 600000;
  if (!validStructure) {
    return Object.assign(json(400, { error: "Steam вернул некорректный или просроченный ответ." }), { multiValueHeaders: { "Set-Cookie": [clear] } });
  }
  p.set("openid.mode", "check_authentication");
  const check = await fetch(OPENID, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "text/plain" },
    body: p.toString(), signal: AbortSignal.timeout(12000)
  });
  const checkText = await check.text();
  if (!check.ok || !/is_valid:true/i.test(checkText)) {
    return Object.assign(json(401, { error: "Steam не подтвердил авторизацию. Попробуйте ещё раз." }), { multiValueHeaders: { "Set-Cookie": [clear] } });
  }
  const token = makeSession(steamMatch[1]);
  return redirect(SITE + "/?steam_login=success", [
    clear, cookie(SESSION, token, SESSION_TTL)
  ]);
}
async function inventory(steamId) {
  const u = new URL("https://steamcommunity.com/inventory/" + steamId + "/730/2");
  u.searchParams.set("l", "english");
  u.searchParams.set("count", "2000");
  const r = await fetch(u.toString(), {
    headers: { Accept: "application/json,text/plain,*/*", "User-Agent": "Mozilla/5.0 SkinTrade/1.0" },
    signal: AbortSignal.timeout(20000)
  });
  if (r.status === 401 || r.status === 403) throw new Error("Инвентарь CS2 закрыт. Установите видимость инвентаря Steam «Открытый».");
  if (r.status === 429) throw new Error("Steam временно ограничил запросы к инвентарю. Попробуйте позже.");
  if (!r.ok) throw new Error("Ошибка Steam при загрузке инвентаря: HTTP " + r.status);
  const data = await r.json();
  if (data.success !== 1) throw new Error("Steam не вернул инвентарь. Проверьте его настройки видимости.");
  const descriptions = new Map((data.descriptions || []).map(x => [x.classid + "_" + x.instanceid, x]));
  const items = (data.assets || []).map(a => {
    const d = descriptions.get(a.classid + "_" + a.instanceid) || {};
    return { assetId: a.assetid, amount: Number(a.amount || 1),
      name: d.market_hash_name || d.name || "Предмет CS2",
      marketHashName: d.market_hash_name || "", type: d.type || "",
      icon: d.icon_url || "", tradable: !!d.tradable, marketable: !!d.marketable };
  });
  return { items: items, total: Number(data.total_inventory_count || items.length),
    hasMore: Number(data.more_items || 0) === 1, lastAssetId: data.last_assetid || null };
}
exports.handler = async function(event) {
  if (event.httpMethod !== "GET") return json(405, { error: "Method not allowed" }, { Allow: "GET" });
  try {
    const url = queryUrl(event);
    if (url.searchParams.has("callback")) return await callback(event, url);
    const action = url.searchParams.get("action") || "me";
    if (action === "login") return startLogin();
    if (action === "logout") return redirect(SITE + "/?steam_logout=success", [
      cookie(SESSION, "", 0), cookie(STATE, "", 0)
    ]);
    const session = getSession(event);
    if (!session) return json(401, { authenticated: false, error: "Войдите через Steam." });
    if (action === "me") return json(200, { authenticated: true, profile: await profile(session.steamId) });
    if (action === "inventory") return json(200, await inventory(session.steamId));
    return json(400, { error: "Неизвестное действие." });
  } catch (e) {
    return json(500, { error: e.message || "Внутренняя ошибка сервера." });
  }
};
