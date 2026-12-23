/**
 * Dong App (دُنگ) — Online Group Expense & Settlement Splitter
 * Runtime: Cloudflare Workers + Cloudflare KV (binding: DONG_KV) + optional Gemini Vision
 */

const STATE_KEY = "dong:state:v1";
const SESSION_PREFIX = "dong:session:";
const SESSION_COOKIE_NAME = "dong_session";
const SESSION_TTL_SECONDS = 90 * 24 * 60 * 60; // 90 days
const GEMINI_MODEL_CACHE_KEY = "dong:gemini:model_cache:v1";
const GEMINI_MODEL_CACHE_TTL_SECONDS = 24 * 60 * 60; // 24 hours
const DEFAULT_GEMINI_MODEL = "gemini-2.5-flash";
const MAX_AVATAR_BYTES = 80_000; // ~60KB base64 safety cap for 150x150 WebP/JPEG
const MAX_RECEIPT_B64_CHARS = 5_500_000; // ~4MB image cap
const MAX_ACTIVITY_LOG = 200;
const PBKDF2_ITERATIONS = 100_000;

const DEFAULT_MEMBERS = [
  { id: "m_ahura", name: "اهورا", cardNumber: "", avatar: "", color: "#10b981" },
  { id: "m_misagh", name: "میثاق", cardNumber: "", avatar: "", color: "#3b82f6" },
  { id: "m_ahmad", name: "احمد", cardNumber: "", avatar: "", color: "#f59e0b" },
  { id: "m_ali", name: "علی", cardNumber: "", avatar: "", color: "#ec4899" },
];

const MEMBER_COLORS = [
  "#10b981",
  "#3b82f6",
  "#f59e0b",
  "#ec4899",
  "#8b5cf6",
  "#06b6d4",
  "#ef4444",
  "#14b8a6",
  "#f97316",
  "#6366f1",
];

// ============================================================================
// Helpers: Digits, Crypto, Auth, Logging, JSON Responses
// ============================================================================

function toEnglishDigits(input) {
  if (input == null) return "";
  return String(input)
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660));
}

function parseCleanNumber(val) {
  if (typeof val === "number") {
    return Number.isFinite(val) && val > 0 ? Math.round(val) : 0;
  }
  const digits = toEnglishDigits(val).replace(/\D/g, "");
  if (!digits) return 0;
  const n = Number(digits);
  return Number.isFinite(n) && n > 0 ? Math.round(n) : 0;
}

function normalizeUsername(input) {
  return toEnglishDigits(input)
    .trim()
    .toLowerCase()
    .replace(/\s+/g, "_")
    .replace(/[^a-z0-9._\-\u0600-\u06ff]/g, "")
    .slice(0, 32);
}

function normalizeCardNumber(input) {
  const digits = toEnglishDigits(input).replace(/\D/g, "");
  return digits.slice(0, 16);
}

function normalizeRefNumber(input) {
  return toEnglishDigits(input)
    .replace(/[^a-zA-Z0-9]/g, "")
    .toUpperCase()
    .slice(0, 64);
}

function generateId(prefix) {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
}

function generateTrackingCode() {
  const arr = new Uint16Array(1);
  crypto.getRandomValues(arr);
  const num = 1000 + (arr[0] % 9000);
  return `#DG-${num}`;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  const clean = String(hex || "");
  if (clean.length % 2 !== 0) return new Uint8Array(0);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function generateSessionToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

function timingSafeEqualHex(a, b) {
  const ba = hexToBytes(a);
  const bb = hexToBytes(b);
  if (ba.length === 0 || ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function sha256Hex(str) {
  const data = new TextEncoder().encode(str);
  const hashBuf = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(hashBuf));
}

async function hashPassword(password, saltHex = null) {
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(password)),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  return {
    saltHex: bytesToHex(salt),
    hashHex: bytesToHex(new Uint8Array(bits)),
  };
}

async function verifyPassword(password, saltHex, expectedHashHex) {
  if (!saltHex || !expectedHashHex) return false;
  const { hashHex } = await hashPassword(password, saltHex);
  return timingSafeEqualHex(hashHex, expectedHashHex);
}

function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function extractSessionToken(request) {
  const authHeader = request.headers.get("Authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(request.headers.get("Cookie"));
  return cookies[SESSION_COOKIE_NAME] || "";
}

function buildSessionCookie(token, url) {
  const isSecure = url.protocol === "https:";
  return [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    `Max-Age=${SESSION_TTL_SECONDS}`,
    "HttpOnly",
    "SameSite=Lax",
    isSecure ? "Secure" : "",
  ]
    .filter(Boolean)
    .join("; ");
}

function buildClearSessionCookie(url) {
  const isSecure = url.protocol === "https:";
  return [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "Max-Age=0",
    "HttpOnly",
    "SameSite=Lax",
    isSecure ? "Secure" : "",
  ]
    .filter(Boolean)
    .join("; ");
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function logEvent(level, message, meta = {}) {
  const payload = JSON.stringify({
    level,
    message,
    ts: new Date().toISOString(),
    ...meta,
  });
  if (level === "error") {
    console.error(payload);
  } else {
    console.log(payload);
  }
}

function sanitizeUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    role: user.role === "admin" ? "admin" : "member",
    memberId: user.memberId || "",
    createdAt: user.createdAt,
  };
}

// ============================================================================
// KV State Management, Migration, Sessions & Accounting Engine
// ============================================================================

function createSeedState() {
  const now = new Date().toISOString();
  return {
    version: 2,
    createdAt: now,
    updatedAt: now,
    members: DEFAULT_MEMBERS.map((m) => ({ ...m, linkedUserId: "", createdAt: now })),
    users: [],
    expenses: [],
    settlements: [],
    usedReceiptRefs: [], // [{ ref, hash, settlementId, createdAt }]
    activityLog: [], // [{ id, action, actorUserId, actorName, summary, targetId, createdAt }]
  };
}

function migrateState(raw) {
  if (!Array.isArray(raw.users)) raw.users = [];
  if (!Array.isArray(raw.expenses)) raw.expenses = [];
  if (!Array.isArray(raw.settlements)) raw.settlements = [];
  if (!Array.isArray(raw.usedReceiptRefs)) raw.usedReceiptRefs = [];
  if (!Array.isArray(raw.activityLog)) raw.activityLog = [];

  for (const m of raw.members) {
    if (m.linkedUserId === undefined) m.linkedUserId = "";
  }
  for (const e of raw.expenses) {
    // Existing KV expenses without status stay "approved" so zero existing balances break!
    if (!e.status) e.status = "approved";
    if (e.createdByUserId === undefined) e.createdByUserId = "";
    if (e.createdByName === undefined) e.createdByName = "";
  }
  raw.version = 2;
  return raw;
}

async function loadState(env) {
  if (!env || !env.DONG_KV) {
    throw new Error("KV_BINDING_MISSING");
  }
  const raw = await env.DONG_KV.get(STATE_KEY, "json");
  if (!raw || !Array.isArray(raw.members)) {
    const seeded = createSeedState();
    await env.DONG_KV.put(STATE_KEY, JSON.stringify(seeded));
    logEvent("info", "seeded default dong state", { membersCount: seeded.members.length });
    return seeded;
  }
  return migrateState(raw);
}

async function saveState(env, state) {
  if (!env || !env.DONG_KV) {
    throw new Error("KV_BINDING_MISSING");
  }
  state.updatedAt = new Date().toISOString();
  if (Array.isArray(state.activityLog) && state.activityLog.length > MAX_ACTIVITY_LOG) {
    state.activityLog = state.activityLog.slice(0, MAX_ACTIVITY_LOG);
  }
  await env.DONG_KV.put(STATE_KEY, JSON.stringify(state));
  return state;
}

function addActivity(state, { action, actorUser, summary, targetId = "" }) {
  if (!Array.isArray(state.activityLog)) state.activityLog = [];
  state.activityLog.unshift({
    id: generateId("act"),
    action,
    actorUserId: actorUser?.id || "",
    actorName: actorUser?.displayName || actorUser?.username || "سیستم",
    summary: String(summary || "").slice(0, 180),
    targetId,
    createdAt: new Date().toISOString(),
  });
  if (state.activityLog.length > MAX_ACTIVITY_LOG) {
    state.activityLog = state.activityLog.slice(0, MAX_ACTIVITY_LOG);
  }
}

async function createSession(env, userId) {
  const token = generateSessionToken();
  const payload = { userId, createdAt: new Date().toISOString() };
  await env.DONG_KV.put(SESSION_PREFIX + token, JSON.stringify(payload), {
    expirationTtl: SESSION_TTL_SECONDS,
  });
  return token;
}

async function getSessionAuth(request, env, state) {
  const token = extractSessionToken(request);
  if (!token) return null;
  const session = await env.DONG_KV.get(SESSION_PREFIX + token, "json");
  if (!session || !session.userId) return null;
  const user = state.users.find((u) => u.id === session.userId);
  if (!user) return null;
  return { user, token };
}

/**
 * Compute exact net balances per member and minimum-transaction settlements.
 * Only approved expenses count toward balances; pending expenses await 1-click approval.
 */
function computeAccounting(state) {
  const balancesExact = Object.create(null);
  const paidTotals = Object.create(null);
  const shareTotals = Object.create(null);

  for (const m of state.members) {
    balancesExact[m.id] = 0;
    paidTotals[m.id] = 0;
    shareTotals[m.id] = 0;
  }

  let totalSpent = 0;
  let pendingCount = 0;

  for (const exp of state.expenses) {
    if (exp.status === "pending") {
      pendingCount++;
      continue;
    }
    if (exp.status === "rejected") continue;

    const amount = parseCleanNumber(exp.amount);
    if (amount <= 0) continue;
    const validSplit = (exp.splitAmong || []).filter((id) => id in balancesExact);
    if (validSplit.length === 0 || !(exp.payerId in balancesExact)) continue;

    totalSpent += amount;
    balancesExact[exp.payerId] += amount;
    paidTotals[exp.payerId] += amount;

    const share = amount / validSplit.length;
    for (const mid of validSplit) {
      balancesExact[mid] -= share;
      shareTotals[mid] += share;
    }
  }

  for (const st of state.settlements) {
    const amount = parseCleanNumber(st.amount);
    if (amount <= 0) continue;
    if (st.fromId in balancesExact) balancesExact[st.fromId] += amount;
    if (st.toId in balancesExact) balancesExact[st.toId] -= amount;
  }

  const balances = Object.create(null);
  const creditors = [];
  const debtors = [];

  for (const m of state.members) {
    const rounded = Math.round(balancesExact[m.id]);
    balances[m.id] = Math.abs(rounded) <= 1 ? 0 : rounded;
    if (balances[m.id] > 1) creditors.push({ id: m.id, amount: balances[m.id] });
    else if (balances[m.id] < -1) debtors.push({ id: m.id, amount: -balances[m.id] });
  }

  creditors.sort((a, b) => b.amount - a.amount);
  debtors.sort((a, b) => b.amount - a.amount);

  const debts = [];
  let i = 0;
  let j = 0;
  while (i < debtors.length && j < creditors.length) {
    const d = debtors[i];
    const c = creditors[j];
    const transfer = Math.min(d.amount, c.amount);
    if (transfer >= 1) {
      debts.push({
        fromId: d.id,
        toId: c.id,
        amount: Math.round(transfer),
      });
    }
    d.amount -= transfer;
    c.amount -= transfer;
    if (d.amount < 1) i++;
    if (c.amount < 1) j++;
  }

  return {
    totalSpent: Math.round(totalSpent),
    pendingCount,
    balances,
    paidTotals: Object.fromEntries(
      Object.entries(paidTotals).map(([k, v]) => [k, Math.round(v)])
    ),
    shareTotals: Object.fromEntries(
      Object.entries(shareTotals).map(([k, v]) => [k, Math.round(v)])
    ),
    debts,
  };
}

function buildPublicPayload(state, env, currentUser = null) {
  const accounting = computeAccounting(state);
  return {
    members: state.members,
    expenses: state.expenses,
    settlements: state.settlements,
    activityLog: (state.activityLog || []).slice(0, 80),
    ...accounting,
    currentUser: sanitizeUser(currentUser),
    hasAnyUser: state.users.length > 0,
    aiEnabled: Boolean(env && env.GEMINI_API_KEY),
    geminiModel: (env && env.GEMINI_MODEL) || DEFAULT_GEMINI_MODEL,
    updatedAt: state.updatedAt,
    serverTime: new Date().toISOString(),
  };
}

// ============================================================================
// Gemini Vision Receipt Verification (Smart Model Selection + Real Diagnostics)
// ============================================================================

const EXCLUDED_MODEL_SUBSTRINGS = [
  "flash-lite",
  "lite",
  "nano",
  "embedding",
  "embed",
  "tts",
  "imagen",
  "veo",
  "audio",
  "aqa",
  "bisect",
  "learnlm",
  "gemma",
  "robotics",
];

function isUsableVisionModelName(rawName) {
  const short = String(rawName || "").replace(/^models\//, "").toLowerCase();
  if (!short.includes("gemini")) return false;
  if (EXCLUDED_MODEL_SUBSTRINGS.some((bad) => short.includes(bad))) return false;
  // Exclude legacy 1.0 and 1.5 models
  if (/gemini-1\.(0|5)/.test(short)) return false;
  return short.includes("flash") || short.includes("pro");
}

function scoreVisionModel(rawName) {
  const short = String(rawName || "").replace(/^models\//, "").toLowerCase();
  if (short === "gemini-2.5-flash") return 1000;
  if (/^gemini-2\.5-flash/.test(short) && !short.includes("image") && !short.includes("thinking")) return 950;
  if (/^gemini-3/.test(short) && short.includes("flash")) return 930;
  if (/^gemini-2\.0-flash$/.test(short)) return 880;
  if (short.includes("flash") && !short.includes("preview") && !short.includes("exp")) return 860;
  if (short.includes("flash")) return 820;
  if (short.includes("pro") && !short.includes("preview") && !short.includes("exp")) return 760;
  if (short.includes("pro")) return 720;
  return 100;
}

async function listUsableGeminiModels(apiKey) {
  const res = await fetch("https://generativelanguage.googleapis.com/v1beta/models", {
    method: "GET",
    headers: { "x-goog-api-key": apiKey },
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    return { ok: false, status: res.status, errorText: errText.slice(0, 400), models: [] };
  }
  const data = await res.json().catch(() => ({}));
  const all = Array.isArray(data.models) ? data.models : [];
  const usable = all
    .filter(
      (m) =>
        Array.isArray(m.supportedGenerationMethods) &&
        m.supportedGenerationMethods.includes("generateContent") &&
        isUsableVisionModelName(m.name)
    )
    .map((m) => String(m.name).replace(/^models\//, ""))
    .sort((a, b) => scoreVisionModel(b) - scoreVisionModel(a));

  return { ok: true, status: 200, errorText: "", models: usable };
}

function classifyGeminiHttpError(status, errText, modelName) {
  const lower = String(errText || "").toLowerCase();
  if (
    status === 400 &&
    (lower.includes("location") ||
      lower.includes("region") ||
      lower.includes("country") ||
      lower.includes("not supported"))
  ) {
    return {
      code: "GEMINI_REGION_BLOCKED",
      message: "سرویس Google Gemini به دلیل محدودیت موقعیت جغرافیایی سرور درخواست را رد کرد (کد 400).",
    };
  }
  if (status === 401 || status === 403 || lower.includes("api_key_invalid") || lower.includes("api key not valid")) {
    return {
      code: "GEMINI_AUTH_ERROR",
      message: `کلید GEMINI_API_KEY نامعتبر است یا دسترسی ندارد (کد ${status}).`,
    };
  }
  if (status === 404) {
    return {
      code: "GEMINI_MODEL_NOT_FOUND",
      message: `مدل انتخاب‌شده (${modelName}) روی این کلید API فعال نیست (کد 404).`,
    };
  }
  if (status === 429) {
    return {
      code: "GEMINI_RATE_LIMIT",
      message: "محدودیت سهمیه یا تعداد درخواست Gemini API (کد 429).",
    };
  }
  let detail = "";
  try {
    const parsed = JSON.parse(errText);
    detail = parsed?.error?.message ? String(parsed.error.message).slice(0, 140) : "";
  } catch {
    detail = String(errText || "").slice(0, 120);
  }
  return {
    code: `GEMINI_HTTP_${status}`,
    message: `خطای سرویس Gemini (کد ${status})${detail ? ": " + detail : ""}`,
  };
}

async function resolvePreferredGeminiModel(env) {
  if (env?.GEMINI_MODEL) return String(env.GEMINI_MODEL).trim();
  if (env?.DONG_KV) {
    try {
      const cached = await env.DONG_KV.get(GEMINI_MODEL_CACHE_KEY, "json");
      if (cached?.model && isUsableVisionModelName(cached.model)) {
        return cached.model;
      }
    } catch {}
  }
  return DEFAULT_GEMINI_MODEL;
}

async function cacheGeminiModel(env, modelName) {
  if (!env?.DONG_KV || !modelName) return;
  try {
    await env.DONG_KV.put(
      GEMINI_MODEL_CACHE_KEY,
      JSON.stringify({ model: modelName, cachedAt: new Date().toISOString() }),
      { expirationTtl: GEMINI_MODEL_CACHE_TTL_SECONDS }
    );
  } catch {}
}

async function callGeminiVisionOnce(apiKey, modelName, { imageBase64, mimeType, expectedAmount, toMember }) {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelName)}:generateContent`;

  const cardHint = toMember.cardNumber
    ? `Expected recipient card number: ${toMember.cardNumber} (last 4 digits: ${toMember.cardNumber.slice(-4)}).`
    : "Recipient card number is not configured.";

  const prompt = [
    "You are an expert Iranian bank transfer receipt (رسید کارت‌به‌کارت / شتابی / عابربانک) verifier.",
    "Carefully read the Persian text and digits (including ATM thermal paper receipts and mobile bank screenshots).",
    `Expected transfer amount: ${expectedAmount} Toman (equals ${expectedAmount * 10} Rial).`,
    `Expected recipient name: ${toMember.name}. ${cardHint}`,
    "Rules:",
    "1. Iranian ATM receipts almost always print amounts in Rial (ریال). Mobile apps may print Toman (تومان) or Rial (ریال). Convert ALL Persian/Arabic digits to ASCII integers.",
    "2. Populate amountRial if shown in Rial, and amountToman if shown in Toman (if only one is shown, compute the other by multiplying/dividing by 10).",
    "3. Extract trackingNumber (شماره پیگیری / کد پیگیری / شماره ارجاع), date, time, bankName, destinationCard, and destinationName if visible.",
    "4. Set isSuccessful=true ONLY if the receipt clearly shows a completed/successful transfer (موفق / تراکنش موفق / انجام شد).",
    "5. Return ONLY a strict valid JSON object with NO markdown fences and this exact schema:",
    JSON.stringify({
      isReceipt: true,
      isSuccessful: true,
      amountRial: 0,
      amountToman: 0,
      destinationCard: null,
      destinationName: null,
      trackingNumber: null,
      date: null,
      time: null,
      bankName: null,
      notes: "توضیح کوتاه فارسی",
    }),
  ].join("\n");

  const res = await fetch(endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-goog-api-key": apiKey,
    },
    body: JSON.stringify({
      contents: [
        {
          parts: [
            { text: prompt },
            {
              inlineData: {
                mimeType: mimeType || "image/jpeg",
                data: imageBase64,
              },
            },
          ],
        },
      ],
      generationConfig: {
        temperature: 0.1,
        responseMimeType: "application/json",
      },
    }),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    logEvent("error", "gemini vision request failed", {
      model: modelName,
      status: res.status,
      bodyPreview: errText.slice(0, 260),
    });
    const classified = classifyGeminiHttpError(res.status, errText, modelName);
    const err = new Error(classified.message);
    err.httpStatus = res.status;
    err.code = classified.code;
    err.model = modelName;
    throw err;
  }

  const data = await res.json().catch(() => null);
  const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || "";
  const cleaned = String(rawText)
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  if (!cleaned) {
    const err = new Error("پاسخ Gemini خالی بود؛ لطفاً تصویر واضح‌تری ارسال کنید.");
    err.code = "GEMINI_EMPTY_RESPONSE";
    err.httpStatus = 502;
    throw err;
  }

  try {
    const parsed = JSON.parse(cleaned);
    return { parsed, modelUsed: modelName };
  } catch {
    const preview = cleaned.slice(0, 140);
    logEvent("error", "gemini json parse failed", { model: modelName, rawPreview: preview });
    const err = new Error(`پاسخ Gemini قابل خواندن نبود؛ متن خطای برگشتی: ${preview}`);
    err.code = "GEMINI_PARSE_ERROR";
    err.httpStatus = 502;
    throw err;
  }
}

async function verifyReceiptWithGemini(env, payload) {
  const apiKey = env.GEMINI_API_KEY;
  const primaryModel = await resolvePreferredGeminiModel(env);

  try {
    return await callGeminiVisionOnce(apiKey, primaryModel, payload);
  } catch (err) {
    if (err.httpStatus !== 404) throw err;

    // Auto-discover a working standard non-lite Flash/Pro vision model and retry once
    logEvent("info", "gemini model 404, discovering usable model", { failedModel: primaryModel });
    const listRes = await listUsableGeminiModels(apiKey);
    if (!listRes.ok) {
      const classified = classifyGeminiHttpError(listRes.status, listRes.errorText, primaryModel);
      const listErr = new Error(classified.message);
      listErr.httpStatus = listRes.status;
      listErr.code = classified.code;
      throw listErr;
    }

    const fallbackModel = listRes.models.find((m) => m !== primaryModel);
    if (!fallbackModel) {
      const noneErr = new Error(
        `مدل انتخاب‌شده (${primaryModel}) فعال نیست و هیچ مدل استاندارد Flash/Pro سازگاری روی این کلید API پیدا نشد (کد 404).`
      );
      noneErr.httpStatus = 404;
      noneErr.code = "GEMINI_NO_USABLE_MODEL";
      throw noneErr;
    }

    const retryResult = await callGeminiVisionOnce(apiKey, fallbackModel, payload);
    await cacheGeminiModel(env, fallbackModel);
    logEvent("info", "cached discovered gemini model", { model: fallbackModel });
    return retryResult;
  }
}

function evaluateGeminiResult(ai, expectedAmount, toMember) {
  if (!ai || ai.isReceipt === false) {
    return {
      ok: false,
      message: ai?.notes || "تصویر ارسال‌شده به نظر رسید بانکی معتبر نیست.",
    };
  }
  if (!ai.isSuccessful) {
    return {
      ok: false,
      message: ai?.notes || "تراکنش در رسید «موفق» تشخیص داده نشد.",
    };
  }

  const rialVal = parseCleanNumber(ai.amountRial ?? ai.rawAmount ?? 0);
  const tomanVal = parseCleanNumber(ai.amountToman ?? 0);
  const toleranceToman = 50;

  const matchesToman = tomanVal > 0 && Math.abs(tomanVal - expectedAmount) <= toleranceToman;
  const matchesRial = rialVal > 0 && Math.abs(rialVal / 10 - expectedAmount) <= toleranceToman;
  const matchesRialAsToman =
    rialVal > 0 && tomanVal <= 0 && Math.abs(rialVal - expectedAmount) <= toleranceToman;

  if (!matchesToman && !matchesRial && !matchesRialAsToman) {
    const detectedToman = tomanVal > 0 ? tomanVal : rialVal > 0 ? Math.round(rialVal / 10) : 0;
    const detectedStr = detectedToman
      ? `${detectedToman.toLocaleString("en-US")} تومان`
      : "نامشخص";
    return {
      ok: false,
      message: `مبلغ رسید (${detectedStr}) با مبلغ بدهی (${expectedAmount.toLocaleString("en-US")} تومان) مطابقت ندارد.`,
    };
  }

  const expectedCard = normalizeCardNumber(toMember.cardNumber || "");
  if (expectedCard.length === 16) {
    const expectedLast4 = expectedCard.slice(-4);
    const extractedDigits = toEnglishDigits(ai.destinationCard || "").replace(/\D/g, "");
    if (extractedDigits.length >= 4 && !extractedDigits.endsWith(expectedLast4)) {
      return {
        ok: false,
        message: `شماره کارت مقصد در رسید با شماره کارت ${toMember.name} (پایان ${expectedLast4}) مطابقت ندارد.`,
      };
    }
  }

  return {
    ok: true,
    detectedAmountToman: matchesRial ? Math.round(rialVal / 10) : tomanVal || expectedAmount,
    referenceNumber: normalizeRefNumber(ai.trackingNumber || ai.referenceNumber || ""),
    bankName: ai.bankName ? String(ai.bankName).slice(0, 60) : "",
    reasonFa: ai.notes || "رسید با موفقیت توسط هوش مصنوعی تأیید شد.",
    meta: {
      date: ai.date ? String(ai.date).slice(0, 30) : "",
      time: ai.time ? String(ai.time).slice(0, 20) : "",
      destinationName: ai.destinationName ? String(ai.destinationName).slice(0, 60) : "",
    },
  };
}

// ============================================================================
// REST API Router (/api/*)
// ============================================================================

async function handleApi(request, env, url) {
  const { pathname } = url;
  const method = request.method.toUpperCase();

  try {
    // GET /api/state (read-only allowed; mutations strictly require login)
    if (pathname === "/api/state" && method === "GET") {
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      return jsonResponse(buildPublicPayload(state, env, auth?.user || null));
    }

    // ------------------------------------------------------------------------
    // Authentication Endpoints
    // ------------------------------------------------------------------------

    if (pathname === "/api/auth/me" && method === "GET") {
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) {
        return jsonResponse({ user: null, member: null, hasAnyUser: state.users.length > 0 });
      }
      const member = state.members.find((m) => m.id === auth.user.memberId) || null;
      return jsonResponse({
        user: sanitizeUser(auth.user),
        member,
        hasAnyUser: true,
      });
    }

    if (pathname === "/api/auth/register" && method === "POST") {
      const body = await request.json().catch(() => null);
      const state = await loadState(env);

      const username = normalizeUsername(body?.username || "");
      const displayName = String(body?.displayName || "").trim().slice(0, 40);
      const password = String(body?.password || "");
      const cardNumber = normalizeCardNumber(body?.cardNumber || "");
      const claimMemberId = String(body?.claimMemberId || "").trim();

      if (!username || username.length < 2) {
        return jsonResponse({ error: "نام کاربری معتبر (حداقل ۲ کاراکتر) وارد کنید." }, 400);
      }
      if (!displayName) {
        return jsonResponse({ error: "نام نمایشی الزامی است." }, 400);
      }
      if (password.length < 4) {
        return jsonResponse({ error: "رمز عبور باید حداقل ۴ کاراکتر باشد." }, 400);
      }
      if (cardNumber && cardNumber.length !== 16) {
        return jsonResponse({ error: "شماره کارت باید دقیقاً ۱۶ رقم باشد." }, 400);
      }
      if (state.users.some((u) => u.username === username)) {
        return jsonResponse({ error: "این نام کاربری قبلاً ثبت شده است." }, 409);
      }

      let linkedMember = null;
      if (claimMemberId) {
        linkedMember = state.members.find((m) => m.id === claimMemberId);
        if (!linkedMember) {
          return jsonResponse({ error: "پروفایل عضو انتخاب‌شده پیدا نشد." }, 404);
        }
        if (linkedMember.linkedUserId) {
          return jsonResponse({ error: "این پروفایل قبلاً به یک حساب کاربری متصل شده است." }, 409);
        }
      }

      const envAdmin = env?.ADMIN_USERNAME ? normalizeUsername(env.ADMIN_USERNAME) : "";
      const role = state.users.length === 0 || (envAdmin && username === envAdmin) ? "admin" : "member";
      const { saltHex, hashHex } = await hashPassword(password);
      const userId = generateId("u");
      const now = new Date().toISOString();

      if (linkedMember) {
        linkedMember.linkedUserId = userId;
        if (cardNumber) linkedMember.cardNumber = cardNumber;
      } else {
        linkedMember = {
          id: generateId("m"),
          name: displayName,
          cardNumber,
          avatar: "",
          color: MEMBER_COLORS[state.members.length % MEMBER_COLORS.length],
          linkedUserId: userId,
          createdAt: now,
        };
        state.members.push(linkedMember);
      }

      const user = {
        id: userId,
        username,
        displayName,
        passwordHash: hashHex,
        salt: saltHex,
        role,
        memberId: linkedMember.id,
        createdAt: now,
      };
      state.users.push(user);
      addActivity(state, {
        action: "register",
        actorUser: user,
        summary: `حساب کاربری ${user.displayName} (${role === "admin" ? "مدیر" : "عضو"}) ساخته شد و به پروفایل ${linkedMember.name} متصل شد.`,
        targetId: user.id,
      });

      await saveState(env, state);
      const token = await createSession(env, user.id);
      logEvent("info", "user registered", { userId: user.id, role });

      return jsonResponse(
        {
          user: sanitizeUser(user),
          member: linkedMember,
          token,
          state: buildPublicPayload(state, env, user),
        },
        201,
        { "Set-Cookie": buildSessionCookie(token, url) }
      );
    }

    if (pathname === "/api/auth/login" && method === "POST") {
      const body = await request.json().catch(() => null);
      const state = await loadState(env);

      const username = normalizeUsername(body?.username || "");
      const password = String(body?.password || "");
      if (!username || !password) {
        return jsonResponse({ error: "نام کاربری و رمز عبور الزامی است." }, 400);
      }

      const user = state.users.find((u) => u.username === username);
      if (!user) {
        return jsonResponse({ error: "نام کاربری یا رمز عبور اشتباه است." }, 401);
      }

      const valid = await verifyPassword(password, user.salt, user.passwordHash);
      if (!valid) {
        return jsonResponse({ error: "نام کاربری یا رمز عبور اشتباه است." }, 401);
      }

      const token = await createSession(env, user.id);
      const member = state.members.find((m) => m.id === user.memberId) || null;
      logEvent("info", "user logged in", { userId: user.id });

      return jsonResponse(
        {
          user: sanitizeUser(user),
          member,
          token,
          state: buildPublicPayload(state, env, user),
        },
        200,
        { "Set-Cookie": buildSessionCookie(token, url) }
      );
    }

    if (pathname === "/api/auth/logout" && method === "POST") {
      const token = extractSessionToken(request);
      if (token && env?.DONG_KV) {
        await env.DONG_KV.delete(SESSION_PREFIX + token).catch(() => {});
      }
      return jsonResponse({ ok: true }, 200, { "Set-Cookie": buildClearSessionCookie(url) });
    }

    // ------------------------------------------------------------------------
    // Admin Diagnostic: GET /api/gemini-status
    // ------------------------------------------------------------------------

    if (pathname === "/api/gemini-status" && method === "GET") {
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) {
        return jsonResponse({ error: "ابتدا وارد حساب کاربری شوید." }, 401);
      }
      if (auth.user.role !== "admin") {
        return jsonResponse({ error: "فقط مدیر گروه به تست اتصال Gemini دسترسی دارد." }, 403);
      }

      const hasApiKey = Boolean(env && env.GEMINI_API_KEY);
      const configuredModel = (env && env.GEMINI_MODEL) || DEFAULT_GEMINI_MODEL;
      let cachedModel = "";
      try {
        const cached = await env.DONG_KV.get(GEMINI_MODEL_CACHE_KEY, "json");
        cachedModel = cached?.model || "";
      } catch {}

      if (!hasApiKey) {
        return jsonResponse({
          hasApiKey: false,
          reachable: false,
          httpStatus: 0,
          activeModel: configuredModel,
          cachedModel,
          usableModels: [],
          message: "کلید GEMINI_API_KEY در تنظیمات Cloudflare Workers اضافه نشده است.",
        });
      }

      const listRes = await listUsableGeminiModels(env.GEMINI_API_KEY);
      if (!listRes.ok) {
        const classified = classifyGeminiHttpError(listRes.status, listRes.errorText, configuredModel);
        return jsonResponse({
          hasApiKey: true,
          reachable: false,
          httpStatus: listRes.status,
          activeModel: cachedModel || configuredModel,
          cachedModel,
          usableModels: [],
          code: classified.code,
          message: classified.message,
        });
      }

      const activeModel =
        (cachedModel && listRes.models.includes(cachedModel) && cachedModel) ||
        (listRes.models.includes(configuredModel) && configuredModel) ||
        listRes.models[0] ||
        configuredModel;

      return jsonResponse({
        hasApiKey: true,
        reachable: true,
        httpStatus: 200,
        activeModel,
        cachedModel,
        usableModels: listRes.models.slice(0, 12),
        message: "اتصال به Google Gemini برقرار است و مدل‌های استاندارد Flash/Pro شناسایی شدند.",
      });
    }

    // ------------------------------------------------------------------------
    // Members Endpoints (Auth + Permissions Enforced)
    // ------------------------------------------------------------------------

    if (pathname === "/api/members" && method === "POST") {
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای افزودن عضو جدید باید وارد شوید." }, 401);
      if (auth.user.role !== "admin") {
        return jsonResponse({ error: "فقط مدیر گروه می‌تواند عضو جدید اضافه کند." }, 403);
      }

      const body = await request.json().catch(() => null);
      const name = String(body?.name || "").trim().slice(0, 40);
      if (!name) return jsonResponse({ error: "نام عضو الزامی است." }, 400);
      const cardNumber = normalizeCardNumber(body?.cardNumber || "");
      if (cardNumber && cardNumber.length !== 16) {
        return jsonResponse({ error: "شماره کارت باید دقیقاً ۱۶ رقم باشد." }, 400);
      }
      const avatar = typeof body?.avatar === "string" ? body.avatar : "";
      if (avatar && (avatar.length > MAX_AVATAR_BYTES || !avatar.startsWith("data:image/"))) {
        return jsonResponse({ error: "فرمت یا حجم تصویر پروفایل نامعتبر است." }, 400);
      }

      const member = {
        id: generateId("m"),
        name,
        cardNumber,
        avatar,
        color: MEMBER_COLORS[state.members.length % MEMBER_COLORS.length],
        linkedUserId: "",
        createdAt: new Date().toISOString(),
      };
      state.members.push(member);
      addActivity(state, {
        action: "member_add",
        actorUser: auth.user,
        summary: `عضو جدید «${member.name}» اضافه شد.`,
        targetId: member.id,
      });
      await saveState(env, state);
      return jsonResponse({ member, state: buildPublicPayload(state, env, auth.user) }, 201);
    }

    const memberMatch = pathname.match(/^\/api\/members\/([a-zA-Z0-9_-]+)$/);
    if (memberMatch && method === "PUT") {
      const memberId = memberMatch[1];
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای ویرایش پروفایل باید وارد شوید." }, 401);

      const member = state.members.find((m) => m.id === memberId);
      if (!member) return jsonResponse({ error: "عضو مورد نظر پیدا نشد." }, 404);

      if (auth.user.role !== "admin" && auth.user.memberId !== memberId) {
        return jsonResponse({ error: "شما فقط اجازه ویرایش پروفایل خودتان را دارید." }, 403);
      }

      const body = await request.json().catch(() => null);
      if (body?.name !== undefined) {
        const name = String(body.name).trim().slice(0, 40);
        if (!name) return jsonResponse({ error: "نام عضو نمی‌تواند خالی باشد." }, 400);
        member.name = name;
      }
      if (body?.cardNumber !== undefined) {
        const cardNumber = normalizeCardNumber(body.cardNumber);
        if (cardNumber && cardNumber.length !== 16) {
          return jsonResponse({ error: "شماره کارت باید دقیقاً ۱۶ رقم باشد." }, 400);
        }
        member.cardNumber = cardNumber;
      }
      if (body?.avatar !== undefined) {
        const avatar = typeof body.avatar === "string" ? body.avatar : "";
        if (avatar && (avatar.length > MAX_AVATAR_BYTES || !avatar.startsWith("data:image/"))) {
          return jsonResponse({ error: "فرمت یا حجم تصویر پروفایل نامعتبر است." }, 400);
        }
        member.avatar = avatar;
      }

      addActivity(state, {
        action: "member_edit",
        actorUser: auth.user,
        summary: `پروفایل «${member.name}» ویرایش شد.`,
        targetId: member.id,
      });
      await saveState(env, state);
      return jsonResponse({ member, state: buildPublicPayload(state, env, auth.user) });
    }

    if (memberMatch && method === "DELETE") {
      const memberId = memberMatch[1];
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای حذف عضو باید وارد شوید." }, 401);
      if (auth.user.role !== "admin") {
        return jsonResponse({ error: "فقط مدیر گروه می‌تواند عضوی را حذف کند." }, 403);
      }

      if (state.members.length <= 2) {
        return jsonResponse({ error: "حداقل ۲ عضو باید در گروه باقی بماند." }, 400);
      }
      const idx = state.members.findIndex((m) => m.id === memberId);
      if (idx === -1) return jsonResponse({ error: "عضو مورد نظر پیدا نشد." }, 404);
      const accounting = computeAccounting(state);
      if (Math.abs(accounting.balances[memberId] || 0) > 1) {
        return jsonResponse(
          { error: "ابتدا باید حساب این عضو تسویه شود تا بتوانید حذفش کنید." },
          400
        );
      }

      const [removed] = state.members.splice(idx, 1);
      addActivity(state, {
        action: "member_delete",
        actorUser: auth.user,
        summary: `عضو «${removed.name}» حذف شد.`,
        targetId: removed.id,
      });
      await saveState(env, state);
      return jsonResponse({ ok: true, state: buildPublicPayload(state, env, auth.user) });
    }

    // ------------------------------------------------------------------------
    // Expenses Endpoints (Pending Approval + Anti-Delete Permissions)
    // ------------------------------------------------------------------------

    if (pathname === "/api/expenses" && method === "POST") {
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای ثبت دنگ باید وارد حساب کاربری شوید." }, 401);

      const body = await request.json().catch(() => null);
      const payerId = String(body?.payerId || "");
      if (!state.members.some((m) => m.id === payerId)) {
        return jsonResponse({ error: "پرداخت‌کننده نامعتبر است." }, 400);
      }

      const amount = parseCleanNumber(body?.amount);
      if (amount <= 0 || amount > 10_000_000_000) {
        return jsonResponse({ error: "مبلغ باید عددی معتبر و بیشتر از صفر باشد." }, 400);
      }

      const rawSplit = Array.isArray(body?.splitAmong) ? body.splitAmong : [];
      const uniqueSplit = [...new Set(rawSplit)].filter((id) =>
        state.members.some((m) => m.id === id)
      );
      if (uniqueSplit.length === 0) {
        return jsonResponse({ error: "حداقل یک نفر باید در دنگ شریک باشد." }, 400);
      }

      const reason = String(body?.reason || "متفرقه").trim().slice(0, 80) || "متفرقه";
      const payer = state.members.find((m) => m.id === payerId);

      const expense = {
        id: generateId("exp"),
        payerId,
        amount,
        splitAmong: uniqueSplit,
        reason,
        status: "pending",
        createdByUserId: auth.user.id,
        createdByName: auth.user.displayName,
        approvedByUserId: "",
        approvedByName: "",
        createdAt: new Date().toISOString(),
      };
      state.expenses.unshift(expense);
      addActivity(state, {
        action: "expense_create",
        actorUser: auth.user,
        summary: `دنگ «${reason}» به مبلغ ${amount.toLocaleString("en-US")} تومان (پرداخت: ${payer?.name || "؟"}) ثبت شد و در انتظار تأیید است.`,
        targetId: expense.id,
      });
      await saveState(env, state);
      logEvent("info", "expense added (pending)", { expenseId: expense.id, amount, by: auth.user.id });
      return jsonResponse({ expense, state: buildPublicPayload(state, env, auth.user) }, 201);
    }

    const expApproveMatch = pathname.match(/^\/api\/expenses\/([a-zA-Z0-9_-]+)\/approve$/);
    if (expApproveMatch && method === "POST") {
      const expId = expApproveMatch[1];
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای تأیید دنگ باید وارد شوید." }, 401);

      const exp = state.expenses.find((e) => e.id === expId);
      if (!exp) return jsonResponse({ error: "دنگ مورد نظر پیدا نشد." }, 404);
      if (exp.status !== "pending") {
        return jsonResponse({ error: "این دنگ قبلاً بررسی شده است." }, 400);
      }
      if (exp.createdByUserId === auth.user.id && auth.user.role !== "admin") {
        return jsonResponse(
          { error: "شما نمی‌توانید دنگ ثبت‌شده توسط خودتان را تأیید کنید. یک عضو دیگر یا مدیر باید آن را تأیید کند." },
          403
        );
      }

      exp.status = "approved";
      exp.approvedByUserId = auth.user.id;
      exp.approvedByName = auth.user.displayName;
      exp.approvedAt = new Date().toISOString();
      addActivity(state, {
        action: "expense_approve",
        actorUser: auth.user,
        summary: `دنگ «${exp.reason}» (${parseCleanNumber(exp.amount).toLocaleString("en-US")} تومان) تأیید و به حساب‌ها اضافه شد.`,
        targetId: exp.id,
      });
      await saveState(env, state);
      return jsonResponse({ ok: true, expense: exp, state: buildPublicPayload(state, env, auth.user) });
    }

    const expRejectMatch = pathname.match(/^\/api\/expenses\/([a-zA-Z0-9_-]+)\/reject$/);
    if (expRejectMatch && method === "POST") {
      const expId = expRejectMatch[1];
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای رد دنگ باید وارد شوید." }, 401);

      const exp = state.expenses.find((e) => e.id === expId);
      if (!exp) return jsonResponse({ error: "دنگ مورد نظر پیدا نشد." }, 404);
      if (exp.status !== "pending") {
        return jsonResponse({ error: "فقط دنگ‌های در انتظار تأیید را می‌توان رد کرد." }, 400);
      }
      if (exp.createdByUserId === auth.user.id && auth.user.role !== "admin") {
        return jsonResponse(
          { error: "برای حذف دنگ در انتظار خودتان از دکمه حذف استفاده کنید." },
          403
        );
      }

      exp.status = "rejected";
      exp.rejectedByUserId = auth.user.id;
      exp.rejectedByName = auth.user.displayName;
      exp.rejectedAt = new Date().toISOString();
      addActivity(state, {
        action: "expense_reject",
        actorUser: auth.user,
        summary: `دنگ «${exp.reason}» (${parseCleanNumber(exp.amount).toLocaleString("en-US")} تومان) رد شد.`,
        targetId: exp.id,
      });
      await saveState(env, state);
      return jsonResponse({ ok: true, expense: exp, state: buildPublicPayload(state, env, auth.user) });
    }

    const expMatch = pathname.match(/^\/api\/expenses\/([a-zA-Z0-9_-]+)$/);
    if (expMatch && method === "DELETE") {
      const expId = expMatch[1];
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای حذف دنگ باید وارد شوید." }, 401);

      const idx = state.expenses.findIndex((e) => e.id === expId);
      if (idx === -1) return jsonResponse({ error: "هزینه مورد نظر پیدا نشد." }, 404);
      const exp = state.expenses[idx];

      if (exp.status === "pending") {
        if (exp.createdByUserId !== auth.user.id && auth.user.role !== "admin") {
          return jsonResponse(
            { error: "دنگ در انتظار تأیید فقط توسط ثبت‌کننده یا مدیر قابل حذف است." },
            403
          );
        }
      } else {
        if (auth.user.role !== "admin") {
          return jsonResponse(
            { error: "دنگ تأییدشده قفل است و فقط توسط مدیر گروه قابل حذف است." },
            403
          );
        }
      }

      state.expenses.splice(idx, 1);
      addActivity(state, {
        action: "expense_delete",
        actorUser: auth.user,
        summary: `دنگ «${exp.reason}» (${parseCleanNumber(exp.amount).toLocaleString("en-US")} تومان) حذف شد.`,
        targetId: exp.id,
      });
      await saveState(env, state);
      return jsonResponse({ ok: true, state: buildPublicPayload(state, env, auth.user) });
    }

    // ------------------------------------------------------------------------
    // AI Receipt Verification: POST /api/verify-receipt
    // ------------------------------------------------------------------------

    if (pathname === "/api/verify-receipt" && method === "POST") {
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ verified: false, error: "برای ارسال رسید باید وارد شوید." }, 401);

      const body = await request.json().catch(() => null);
      const fromId = String(body?.fromId || "");
      const toId = String(body?.toId || "");
      const expectedAmount = parseCleanNumber(body?.expectedAmount);
      const trackingCode = String(body?.trackingCode || generateTrackingCode()).slice(0, 20);

      const fromMember = state.members.find((m) => m.id === fromId);
      const toMember = state.members.find((m) => m.id === toId);
      if (!fromMember || !toMember || fromId === toId) {
        return jsonResponse({ verified: false, error: "اطلاعات بدهکار یا طلبکار نامعتبر است." }, 400);
      }
      if (
        auth.user.role !== "admin" &&
        auth.user.memberId !== fromId &&
        auth.user.memberId !== toId
      ) {
        return jsonResponse({ verified: false, error: "شما طرف این تراکنش نیستید." }, 403);
      }
      if (expectedAmount <= 0) {
        return jsonResponse({ verified: false, error: "مبلغ تسویه نامعتبر است." }, 400);
      }

      if (!env || !env.GEMINI_API_KEY) {
        return jsonResponse({
          verified: false,
          aiEnabled: false,
          mode: "manual_fallback",
          code: "GEMINI_KEY_MISSING",
          message: "کلید GEMINI_API_KEY در تنظیمات Cloudflare Workers اضافه نشده است.",
        });
      }

      const rawDataUrl = String(body?.imageBase64 || "");
      const receiptThumb =
        typeof body?.receiptThumb === "string" &&
        body.receiptThumb.startsWith("data:image/") &&
        body.receiptThumb.length <= MAX_AVATAR_BYTES
          ? body.receiptThumb
          : "";

      if (!rawDataUrl || rawDataUrl.length > MAX_RECEIPT_B64_CHARS) {
        return jsonResponse(
          { verified: false, error: "تصویر رسید نامعتبر است یا حجم آن بیش از حد مجاز است." },
          400
        );
      }

      let mimeType = "image/jpeg";
      let cleanBase64 = rawDataUrl;
      const dataUrlMatch = rawDataUrl.match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,(.+)$/);
      if (dataUrlMatch) {
        mimeType = dataUrlMatch[1];
        cleanBase64 = dataUrlMatch[2];
      }

      const imageHash = await sha256Hex(cleanBase64);
      const dupHash = state.usedReceiptRefs.find((r) => r.hash === imageHash);
      if (dupHash) {
        return jsonResponse(
          {
            verified: false,
            duplicate: true,
            code: "DUPLICATE_RECEIPT_IMAGE",
            message: "این تصویر رسید قبلاً ثبت و استفاده شده است و امکان ثبت مجدد ندارد.",
          },
          409
        );
      }

      let aiResponse;
      try {
        aiResponse = await verifyReceiptWithGemini(env, {
          imageBase64: cleanBase64,
          mimeType,
          expectedAmount,
          toMember,
        });
      } catch (err) {
        return jsonResponse(
          {
            verified: false,
            code: err.code || "GEMINI_ERROR",
            message: err.message || "خطا در ارتباط با سرویس Google Gemini.",
            canManualFallback: true,
          },
          err.httpStatus === 429 ? 429 : 502
        );
      }

      const evalResult = evaluateGeminiResult(aiResponse.parsed, expectedAmount, toMember);
      if (!evalResult.ok) {
        return jsonResponse({
          verified: false,
          code: "RECEIPT_MISMATCH",
          modelUsed: aiResponse.modelUsed,
          message: evalResult.message,
          aiDetails: aiResponse.parsed,
        });
      }

      if (evalResult.referenceNumber && evalResult.referenceNumber.length >= 4) {
        const dupRef = state.usedReceiptRefs.find(
          (r) => r.ref && r.ref === evalResult.referenceNumber
        );
        if (dupRef) {
          return jsonResponse(
            {
              verified: false,
              duplicate: true,
              code: "DUPLICATE_RECEIPT_REF",
              message: `این رسید (شماره پیگیری ${evalResult.referenceNumber}) قبلاً در سیستم ثبت شده است.`,
            },
            409
          );
        }
      }

      const settlement = {
        id: generateId("stl"),
        fromId,
        toId,
        amount: expectedAmount,
        trackingCode,
        referenceNumber: evalResult.referenceNumber || "",
        bankName: evalResult.bankName || "",
        method: "ai_verified",
        verifiedByAi: true,
        modelUsed: aiResponse.modelUsed,
        confirmedByUserId: auth.user.id,
        confirmedByName: auth.user.displayName,
        receiptThumb,
        note: evalResult.reasonFa,
        createdAt: new Date().toISOString(),
      };

      state.settlements.unshift(settlement);
      state.usedReceiptRefs.push({
        ref: evalResult.referenceNumber || "",
        hash: imageHash,
        settlementId: settlement.id,
        createdAt: settlement.createdAt,
      });
      addActivity(state, {
        action: "settlement_ai",
        actorUser: auth.user,
        summary: `تسویه ${fromMember.name} به ${toMember.name} (${expectedAmount.toLocaleString("en-US")} تومان) با هوش مصنوعی (${aiResponse.modelUsed}) تأیید شد.`,
        targetId: settlement.id,
      });
      await saveState(env, state);

      return jsonResponse({
        verified: true,
        modelUsed: aiResponse.modelUsed,
        message: evalResult.reasonFa,
        settlement,
        aiDetails: {
          referenceNumber: evalResult.referenceNumber,
          bankName: evalResult.bankName,
          detectedAmountToman: evalResult.detectedAmountToman,
        },
        state: buildPublicPayload(state, env, auth.user),
      });
    }

    // ------------------------------------------------------------------------
    // Manual Settlement Confirmation (Recipient or Admin ONLY)
    // ------------------------------------------------------------------------

    if (pathname === "/api/settle" && method === "POST") {
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای تأیید تسویه باید وارد شوید." }, 401);

      const body = await request.json().catch(() => null);
      const fromId = String(body?.fromId || "");
      const toId = String(body?.toId || "");
      const amount = parseCleanNumber(body?.amount);
      const trackingCode = String(body?.trackingCode || generateTrackingCode()).slice(0, 20);
      const note = String(body?.note || "تأیید دستی گیرنده").trim().slice(0, 100);
      const receiptThumb =
        typeof body?.receiptThumb === "string" &&
        body.receiptThumb.startsWith("data:image/") &&
        body.receiptThumb.length <= MAX_AVATAR_BYTES
          ? body.receiptThumb
          : "";

      const fromMember = state.members.find((m) => m.id === fromId);
      const toMember = state.members.find((m) => m.id === toId);
      if (!fromMember || !toMember || fromId === toId) {
        return jsonResponse({ error: "اعضای تسویه نامعتبر هستند." }, 400);
      }
      if (auth.user.role !== "admin" && auth.user.memberId !== toId) {
        return jsonResponse(
          { error: `فقط گیرنده (${toMember.name}) یا مدیر گروه می‌تواند دریافت پول را دستی تأیید کند.` },
          403
        );
      }
      if (amount <= 0) {
        return jsonResponse({ error: "مبلغ تسویه نامعتبر است." }, 400);
      }

      const settlement = {
        id: generateId("stl"),
        fromId,
        toId,
        amount,
        trackingCode,
        referenceNumber: "",
        bankName: "",
        method: "manual",
        verifiedByAi: false,
        confirmedByUserId: auth.user.id,
        confirmedByName: auth.user.displayName,
        receiptThumb,
        note,
        createdAt: new Date().toISOString(),
      };

      state.settlements.unshift(settlement);
      addActivity(state, {
        action: "settlement_manual",
        actorUser: auth.user,
        summary: `تسویه ${fromMember.name} به ${toMember.name} (${amount.toLocaleString("en-US")} تومان) به صورت دستی تأیید شد.`,
        targetId: settlement.id,
      });
      await saveState(env, state);
      return jsonResponse({ ok: true, settlement, state: buildPublicPayload(state, env, auth.user) }, 201);
    }

    const stlMatch = pathname.match(/^\/api\/settlements\/([a-zA-Z0-9_-]+)$/);
    if (stlMatch && method === "DELETE") {
      const stlId = stlMatch[1];
      const state = await loadState(env);
      const auth = await getSessionAuth(request, env, state);
      if (!auth) return jsonResponse({ error: "برای لغو تسویه باید وارد شوید." }, 401);
      if (auth.user.role !== "admin") {
        return jsonResponse({ error: "فقط مدیر گروه می‌تواند یک تسویه ثبت‌شده را لغو کند." }, 403);
      }

      const idx = state.settlements.findIndex((s) => s.id === stlId);
      if (idx === -1) return jsonResponse({ error: "تسویه مورد نظر پیدا نشد." }, 404);
      const [removed] = state.settlements.splice(idx, 1);
      state.usedReceiptRefs = state.usedReceiptRefs.filter((r) => r.settlementId !== stlId);
      addActivity(state, {
        action: "settlement_delete",
        actorUser: auth.user,
        summary: `تسویه ${parseCleanNumber(removed.amount).toLocaleString("en-US")} تومانی (${removed.trackingCode || ""}) لغو شد.`,
        targetId: removed.id,
      });
      await saveState(env, state);
      return jsonResponse({ ok: true, state: buildPublicPayload(state, env, auth.user) });
    }

    return jsonResponse({ error: "مسیر API یافت نشد." }, 404);
  } catch (err) {
    if (err && err.message === "KV_BINDING_MISSING") {
      logEvent("error", "DONG_KV binding is not configured");
      return jsonResponse(
        {
          error:
            "حافظه DONG_KV متصل نشده است. لطفاً از داشبورد کلودفلر (Settings → Bindings → KV Namespace) یک binding با نام DONG_KV اضافه کنید.",
          kvMissing: true,
        },
        503
      );
    }
    logEvent("error", "unhandled api error", {
      path: pathname,
      error: err instanceof Error ? err.message : String(err),
    });
    return jsonResponse({ error: "خطای داخلی سرور رخ داد." }, 500);
  }
}

// ============================================================================
// Mobile-First Persian RTL Frontend (Served at /)
// ============================================================================

function renderHtml() {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="color-scheme" content="dark" />
  <meta name="theme-color" content="#090d16" />
  <title>دُنگ | تقسیم هوشمند هزینه‌های گروهی</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;600;700;800;900&display=swap" rel="stylesheet" />
  <style>
    :root {
      color-scheme: dark;
      --bg: #090d16;
      --bg-elev: #111827;
      --card: rgba(17, 24, 39, 0.78);
      --card-hover: rgba(24, 34, 54, 0.92);
      --border: rgba(148, 163, 184, 0.14);
      --border-strong: rgba(148, 163, 184, 0.26);
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --text-dim: #64748b;
      --emerald: #10b981;
      --emerald-soft: rgba(16, 185, 129, 0.15);
      --rose: #f43f5e;
      --rose-soft: rgba(244, 63, 94, 0.15);
      --cyan: #06b6d4;
      --amber: #f59e0b;
      --indigo: #6366f1;
      --radius: 20px;
      --radius-sm: 14px;
      --spring: linear(0, 0.009, 0.035 2.1%, 0.141, 0.281 6.7%, 0.723 12.9%, 0.938 16.7%, 1.017, 1.077, 1.121, 1.149 24.3%, 1.159, 1.163, 1.161, 1.154 29.9%, 1.129 32.8%, 1.051 39.6%, 1.017 43.1%, 0.991, 0.977 51%, 0.974 53.8%, 0.975 57.1%, 0.997 69.8%, 1.003 76.9%, 1.004 83.8%, 1);
      --ease-out: cubic-bezier(0.22, 1, 0.36, 1);
    }

    * {
      box-sizing: border-box;
      -webkit-tap-highlight-color: transparent;
    }

    html, body {
      margin: 0;
      padding: 0;
      min-height: 100%;
      background: var(--bg);
      color: var(--text);
      font-family: "Vazirmatn", system-ui, -apple-system, sans-serif;
      line-height: 1.6;
      overflow-x: hidden;
    }

    body {
      background-image:
        radial-gradient(ellipse 80% 50% at 15% -10%, rgba(16, 185, 129, 0.14), transparent 60%),
        radial-gradient(ellipse 70% 45% at 85% 0%, rgba(99, 102, 241, 0.14), transparent 55%),
        radial-gradient(ellipse 60% 40% at 50% 100%, rgba(6, 182, 212, 0.08), transparent 60%);
      padding-bottom: calc(96px + env(safe-area-inset-bottom, 0px));
    }

    button, input, select, textarea {
      font-family: inherit;
      color: inherit;
    }

    button {
      cursor: pointer;
      border: none;
      background: none;
      padding: 0;
    }

    .ltr {
      direction: ltr;
      unicode-bidi: isolate;
    }

    .num {
      font-variant-numeric: tabular-nums;
      letter-spacing: -0.01em;
    }

    /* Layout Container */
    .app-shell {
      max-width: 540px;
      margin: 0 auto;
      padding: 16px 16px 24px;
    }

    /* Top Bar */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 18px;
      padding: 6px 2px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-logo {
      width: 42px;
      height: 42px;
      border-radius: 14px;
      background: linear-gradient(135deg, #10b981, #06b6d4);
      display: grid;
      place-items: center;
      font-weight: 900;
      font-size: 20px;
      color: #04130e;
      box-shadow: 0 8px 24px rgba(16, 185, 129, 0.28);
    }

    .brand-title {
      margin: 0;
      font-size: 19px;
      font-weight: 800;
      line-height: 1.2;
    }

    .brand-sub {
      display: flex;
      align-items: center;
      gap: 6px;
      font-size: 11.5px;
      color: var(--text-muted);
    }

    .sync-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--emerald);
      box-shadow: 0 0 8px var(--emerald);
    }

    .sync-dot.syncing {
      background: var(--amber);
      box-shadow: 0 0 8px var(--amber);
    }

    .topbar-actions {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .icon-btn {
      height: 40px;
      min-width: 40px;
      padding: 0 12px;
      border-radius: 13px;
      background: var(--card);
      border: 1px solid var(--border);
      color: var(--text);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      font-size: 12.5px;
      font-weight: 600;
      backdrop-filter: blur(12px);
      transition: background-color 0.2s ease, border-color 0.2s ease, transform 0.35s var(--ease-out);
    }

    @media (prefers-reduced-motion: no-preference) {
      .icon-btn:active {
        transform: scale(0.94);
      }
    }

    .icon-btn:hover {
      background: var(--card-hover);
      border-color: var(--border-strong);
    }

    /* Hero Summary Card */
    .hero-card {
      position: relative;
      overflow: hidden;
      border-radius: 24px;
      padding: 20px;
      background: linear-gradient(145deg, rgba(16, 185, 129, 0.16), rgba(17, 24, 39, 0.9) 55%, rgba(99, 102, 241, 0.16));
      border: 1px solid rgba(16, 185, 129, 0.22);
      box-shadow: 0 16px 40px rgba(0, 0, 0, 0.35);
      margin-bottom: 20px;
    }

    .hero-top {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      margin-bottom: 14px;
    }

    .hero-label {
      font-size: 12.5px;
      color: var(--text-muted);
      margin-bottom: 4px;
    }

    .hero-amount {
      font-size: 30px;
      font-weight: 900;
      line-height: 1.15;
      background: linear-gradient(90deg, #ffffff, #a7f3d0);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }

    .hero-unit {
      font-size: 13px;
      font-weight: 600;
      color: #6ee7b7;
      margin-right: 4px;
    }

    .ai-pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 5px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      border: 1px solid var(--border);
      background: rgba(15, 23, 42, 0.7);
      color: var(--text-muted);
      white-space: nowrap;
    }

    .ai-pill.active {
      border-color: rgba(16, 185, 129, 0.4);
      background: rgba(16, 185, 129, 0.14);
      color: #6ee7b7;
    }

    .hero-actions {
      display: grid;
      grid-template-columns: 1fr auto;
      gap: 10px;
    }

    .btn-primary {
      height: 46px;
      padding: 0 18px;
      border-radius: 14px;
      background: linear-gradient(135deg, #10b981, #059669);
      color: #04130e;
      font-weight: 800;
      font-size: 14.5px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      box-shadow: 0 10px 24px rgba(16, 185, 129, 0.3);
      transition: filter 0.2s ease, transform 0.45s var(--ease-out);
      transition-timing-function: var(--spring);
    }

    .btn-primary:hover {
      filter: brightness(1.08);
    }

    @media (prefers-reduced-motion: no-preference) {
      .btn-primary:active {
        transform: scale(0.96);
      }
    }

    .btn-secondary {
      height: 46px;
      padding: 0 14px;
      border-radius: 14px;
      background: rgba(255, 255, 255, 0.06);
      border: 1px solid var(--border);
      color: var(--text);
      font-weight: 700;
      font-size: 13px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      transition: background-color 0.2s ease, border-color 0.2s ease, transform 0.35s var(--ease-out);
    }

    .btn-secondary:hover {
      background: rgba(255, 255, 255, 0.11);
      border-color: var(--border-strong);
    }

    @media (prefers-reduced-motion: no-preference) {
      .btn-secondary:active {
        transform: scale(0.95);
      }
    }

    /* Section Header */
    .section-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin: 22px 2px 12px;
    }

    .section-title {
      margin: 0;
      font-size: 15.5px;
      font-weight: 800;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .badge-count {
      font-size: 11.5px;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 999px;
      background: rgba(148, 163, 184, 0.15);
      color: var(--text-muted);
    }

    .text-btn {
      font-size: 12.5px;
      font-weight: 700;
      color: #34d399;
      padding: 6px 10px;
      border-radius: 10px;
      background: rgba(16, 185, 129, 0.1);
      display: inline-flex;
      align-items: center;
      gap: 4px;
      transition: background-color 0.2s ease;
    }

    .text-btn:hover {
      background: rgba(16, 185, 129, 0.18);
    }

    /* Members Grid */
    .members-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 11px;
    }

    .member-card {
      position: relative;
      text-align: right;
      padding: 14px;
      border-radius: var(--radius);
      background: var(--card);
      border: 1px solid var(--border);
      backdrop-filter: blur(14px);
      display: flex;
      flex-direction: column;
      gap: 10px;
      transition: border-color 0.2s ease, background-color 0.2s ease, transform 0.5s var(--ease-out);
      transition-timing-function: var(--spring);
    }

    .member-card:hover {
      background: var(--card-hover);
      border-color: var(--border-strong);
    }

    @media (prefers-reduced-motion: no-preference) {
      .member-card:hover {
        transform: translateY(-2px);
      }
      .member-card:active {
        transform: scale(0.97);
      }
    }

    .member-card-top {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .avatar {
      width: 44px;
      height: 44px;
      border-radius: 15px;
      flex-shrink: 0;
      display: grid;
      place-items: center;
      font-weight: 800;
      font-size: 17px;
      color: #fff;
      overflow: hidden;
      background: var(--indigo);
      box-shadow: 0 6px 16px rgba(0, 0, 0, 0.25);
    }

    .avatar img {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }

    .avatar.sm {
      width: 32px;
      height: 32px;
      border-radius: 11px;
      font-size: 13px;
    }

    .avatar.lg {
      width: 68px;
      height: 68px;
      border-radius: 22px;
      font-size: 26px;
    }

    .member-meta {
      min-width: 0;
      flex: 1;
    }

    .member-name {
      font-size: 14.5px;
      font-weight: 800;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .member-card-hint {
      font-size: 11px;
      color: var(--text-dim);
      display: flex;
      align-items: center;
      gap: 4px;
    }

    .balance-pill {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      padding: 7px 10px;
      border-radius: 12px;
      font-size: 12px;
      font-weight: 700;
    }

    .balance-pill.credit {
      background: var(--emerald-soft);
      color: #6ee7b7;
    }

    .balance-pill.debt {
      background: var(--rose-soft);
      color: #fda4af;
    }

    .balance-pill.settled {
      background: rgba(148, 163, 184, 0.1);
      color: var(--text-muted);
    }

    /* Tabs */
    .tabs {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 6px;
      padding: 5px;
      border-radius: 16px;
      background: rgba(15, 23, 42, 0.8);
      border: 1px solid var(--border);
      margin: 22px 0 14px;
    }

    .tab-btn {
      height: 40px;
      border-radius: 12px;
      font-size: 13px;
      font-weight: 700;
      color: var(--text-muted);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      transition: background-color 0.2s ease, color 0.2s ease;
    }

    .tab-btn.active {
      background: linear-gradient(135deg, rgba(16, 185, 129, 0.22), rgba(6, 182, 212, 0.18));
      color: #ffffff;
      border: 1px solid rgba(16, 185, 129, 0.3);
    }

    .tab-panel {
      display: none;
    }

    .tab-panel.active {
      display: block;
    }

    /* Settlement Cards */
    .debt-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .debt-card {
      padding: 15px;
      border-radius: var(--radius);
      background: var(--card);
      border: 1px solid var(--border);
      backdrop-filter: blur(12px);
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .debt-flow {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }

    .debt-parties {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      flex: 1;
    }

    .debt-arrow {
      color: var(--amber);
      font-weight: 800;
      font-size: 15px;
      flex-shrink: 0;
    }

    .debt-name {
      font-size: 13.5px;
      font-weight: 700;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .debt-amount {
      font-size: 16px;
      font-weight: 900;
      color: #fda4af;
      white-space: nowrap;
    }

    .btn-c2c {
      width: 100%;
      height: 42px;
      border-radius: 13px;
      background: linear-gradient(135deg, rgba(16, 185, 129, 0.2), rgba(6, 182, 212, 0.2));
      border: 1px solid rgba(16, 185, 129, 0.38);
      color: #a7f3d0;
      font-weight: 800;
      font-size: 13.5px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      transition: background-color 0.2s ease, transform 0.4s var(--ease-out);
      transition-timing-function: var(--spring);
    }

    .btn-c2c:hover {
      background: linear-gradient(135deg, rgba(16, 185, 129, 0.3), rgba(6, 182, 212, 0.28));
    }

    @media (prefers-reduced-motion: no-preference) {
      .btn-c2c:active {
        transform: scale(0.97);
      }
    }

    .empty-state {
      text-align: center;
      padding: 34px 20px;
      border-radius: var(--radius);
      background: var(--card);
      border: 1px dashed var(--border-strong);
      color: var(--text-muted);
    }

    .empty-icon {
      font-size: 36px;
      margin-bottom: 8px;
    }

    .empty-title {
      font-size: 15.5px;
      font-weight: 800;
      color: var(--text);
      margin-bottom: 4px;
    }

    /* Form Card (Add Dong) */
    .form-card {
      padding: 18px;
      border-radius: var(--radius);
      background: var(--card);
      border: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .field-label {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 13px;
      font-weight: 700;
      color: var(--text-muted);
      margin-bottom: 8px;
    }

    .input-box {
      width: 100%;
      height: 48px;
      padding: 0 14px;
      border-radius: 14px;
      background: rgba(9, 13, 22, 0.75);
      border: 1px solid var(--border-strong);
      font-size: 15px;
      font-weight: 600;
      color: var(--text);
      outline: none;
      transition: border-color 0.2s ease, box-shadow 0.2s ease;
    }

    .input-box:focus {
      border-color: var(--emerald);
      box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.16);
    }

    .amount-input-wrap {
      position: relative;
    }

    .amount-input {
      font-size: 22px;
      font-weight: 900;
      text-align: left;
      padding-left: 72px;
      padding-right: 16px;
      height: 56px;
    }

    .amount-suffix {
      position: absolute;
      left: 14px;
      top: 50%;
      transform: translateY(-50%);
      font-size: 13px;
      font-weight: 800;
      color: var(--emerald);
      pointer-events: none;
    }

    .unit-toggle {
      display: inline-flex;
      padding: 3px;
      border-radius: 10px;
      background: rgba(9, 13, 22, 0.85);
      border: 1px solid var(--border-strong);
      gap: 2px;
    }

    .unit-toggle-btn {
      padding: 4px 10px;
      border-radius: 7px;
      font-size: 11.5px;
      font-weight: 800;
      color: var(--text-muted);
      transition: background-color 0.18s ease, color 0.18s ease;
    }

    .unit-toggle-btn.active {
      background: rgba(16, 185, 129, 0.22);
      color: #a7f3d0;
    }

    .conversion-badge {
      margin-top: 8px;
      padding: 9px 12px;
      border-radius: 12px;
      background: rgba(6, 182, 212, 0.08);
      border: 1px solid rgba(6, 182, 212, 0.24);
      display: flex;
      flex-direction: column;
      gap: 3px;
      font-size: 12px;
      color: #cffafe;
    }

    .conversion-badge-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }

    .conversion-words {
      font-size: 11.5px;
      color: #a7f3d0;
      font-weight: 700;
    }

    .chip-row {
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
    }

    .chip {
      padding: 7px 12px;
      border-radius: 12px;
      font-size: 12.5px;
      font-weight: 700;
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid var(--border);
      color: var(--text-muted);
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: background-color 0.18s ease, border-color 0.18s ease, color 0.18s ease, transform 0.35s var(--ease-out);
    }

    .chip.selected {
      background: rgba(16, 185, 129, 0.18);
      border-color: rgba(16, 185, 129, 0.55);
      color: #a7f3d0;
    }

    @media (prefers-reduced-motion: no-preference) {
      .chip:active {
        transform: scale(0.94);
      }
    }

    .share-preview {
      padding: 12px 14px;
      border-radius: 12px;
      background: rgba(16, 185, 129, 0.08);
      border: 1px solid rgba(16, 185, 129, 0.22);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 13px;
      color: #a7f3d0;
    }

    .share-preview-values {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 2px;
      text-align: left;
    }

    .share-preview-sub {
      font-size: 11px;
      color: var(--text-muted);
      font-weight: 600;
    }

    /* History List */
    .history-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .history-item {
      padding: 14px;
      border-radius: var(--radius-sm);
      background: var(--card);
      border: 1px solid var(--border);
      display: flex;
      align-items: flex-start;
      gap: 11px;
    }

    .history-body {
      flex: 1;
      min-width: 0;
    }

    .history-title {
      font-size: 14px;
      font-weight: 800;
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }

    .history-sub {
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 2px;
    }

    .history-right {
      text-align: left;
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 6px;
      flex-shrink: 0;
    }

    .history-amount {
      font-size: 14.5px;
      font-weight: 900;
    }

    .tag-ai {
      font-size: 10.5px;
      font-weight: 800;
      padding: 2px 7px;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.16);
      color: #6ee7b7;
      border: 1px solid rgba(16, 185, 129, 0.35);
    }

    .tag-manual {
      font-size: 10.5px;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 999px;
      background: rgba(6, 182, 212, 0.15);
      color: #67e8f9;
    }

    .delete-mini {
      font-size: 11px;
      color: var(--text-dim);
      padding: 3px 7px;
      border-radius: 8px;
      transition: color 0.2s ease, background-color 0.2s ease;
    }

    .delete-mini:hover {
      color: #fda4af;
      background: rgba(244, 63, 94, 0.14);
    }

    /* Native <dialog> Bottom Sheets with Modern Top-Layer Animations */
    dialog.sheet {
      margin: auto auto 0;
      width: 100%;
      max-width: 540px;
      max-height: 90dvh;
      padding: 0;
      border: none;
      border-radius: 26px 26px 0 0;
      background: #0f172a;
      color: var(--text);
      border-top: 1px solid var(--border-strong);
      box-shadow: 0 -20px 60px rgba(0, 0, 0, 0.65);
      overflow: hidden;
      opacity: 0;
      transition-property: opacity, transform, display, overlay;
      transition-duration: 0.32s;
      transition-timing-function: var(--ease-out);
      transition-behavior: allow-discrete;
    }

    @media (min-width: 600px) {
      dialog.sheet {
        margin: auto;
        border-radius: 24px;
        border: 1px solid var(--border-strong);
      }
    }

    @media (prefers-reduced-motion: no-preference) {
      dialog.sheet {
        transform: translateY(36px) scale(0.98);
      }
    }

    dialog.sheet:modal {
      overscroll-behavior: contain;
    }

    dialog.sheet::backdrop {
      background-color: rgba(2, 6, 23, 0);
      backdrop-filter: blur(0px);
      overflow: hidden;
      overscroll-behavior: contain;
      transition-property: background-color, backdrop-filter, display, overlay;
      transition-duration: 0.28s;
      transition-timing-function: ease-out;
      transition-behavior: allow-discrete;
    }

    :is(dialog.sheet[open]):where(:not([data-closing])) {
      opacity: 1;
      @starting-style {
        opacity: 0;
      }
      @media (prefers-reduced-motion: no-preference) {
        transform: translateY(0) scale(1);
        @starting-style {
          transform: translateY(36px) scale(0.98);
        }
      }
      &::backdrop {
        background-color: rgba(2, 6, 23, 0.72);
        backdrop-filter: blur(6px);
        @starting-style {
          background-color: rgba(2, 6, 23, 0);
          backdrop-filter: blur(0px);
        }
      }
    }

    @media (prefers-reduced-motion: reduce) {
      dialog.sheet, dialog.sheet::backdrop {
        transition-duration: 0.1s;
      }
    }

    .sheet-inner {
      display: flex;
      flex-direction: column;
      max-height: 90dvh;
    }

    .sheet-handle {
      width: 42px;
      height: 4px;
      border-radius: 999px;
      background: rgba(148, 163, 184, 0.35);
      margin: 10px auto 4px;
      flex-shrink: 0;
    }

    .sheet-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 10px 20px 14px;
      border-bottom: 1px solid var(--border);
      flex-shrink: 0;
    }

    .sheet-title {
      margin: 0;
      font-size: 16.5px;
      font-weight: 800;
    }

    .sheet-close {
      width: 34px;
      height: 34px;
      border-radius: 11px;
      background: rgba(255, 255, 255, 0.06);
      color: var(--text-muted);
      display: grid;
      place-items: center;
      font-size: 18px;
    }

    .sheet-close:hover {
      background: rgba(255, 255, 255, 0.12);
      color: #fff;
    }

    .sheet-body {
      padding: 18px 20px calc(22px + env(safe-area-inset-bottom, 0px));
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 15px;
    }

    /* Copy Box inside Settlement Modal */
    .copy-box {
      padding: 13px 14px;
      border-radius: 15px;
      background: rgba(9, 13, 22, 0.72);
      border: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }

    .copy-box-label {
      font-size: 11.5px;
      color: var(--text-muted);
      margin-bottom: 2px;
    }

    .copy-box-val {
      font-size: 15.5px;
      font-weight: 800;
    }

    .copy-btn {
      padding: 8px 12px;
      border-radius: 11px;
      background: rgba(16, 185, 129, 0.15);
      border: 1px solid rgba(16, 185, 129, 0.35);
      color: #6ee7b7;
      font-size: 12px;
      font-weight: 800;
      white-space: nowrap;
      transition: background-color 0.18s ease, transform 0.3s var(--ease-out);
    }

    .copy-btn:hover {
      background: rgba(16, 185, 129, 0.25);
    }

    /* Receipt Dropzone */
    .upload-zone {
      position: relative;
      border-radius: 16px;
      border: 1.5px dashed rgba(16, 185, 129, 0.45);
      background: rgba(16, 185, 129, 0.05);
      padding: 18px;
      text-align: center;
      cursor: pointer;
      transition: background-color 0.2s ease, border-color 0.2s ease;
    }

    .upload-zone:hover {
      background: rgba(16, 185, 129, 0.1);
      border-color: rgba(16, 185, 129, 0.7);
    }

    .upload-zone input[type="file"] {
      position: absolute;
      inset: 0;
      opacity: 0;
      cursor: pointer;
    }

    .receipt-preview {
      max-height: 180px;
      max-width: 100%;
      border-radius: 12px;
      margin: 8px auto 0;
      display: block;
      border: 1px solid var(--border);
    }

    .status-banner {
      padding: 12px 14px;
      border-radius: 13px;
      font-size: 13px;
      font-weight: 600;
      line-height: 1.6;
    }

    .status-banner.error {
      background: rgba(244, 63, 94, 0.14);
      border: 1px solid rgba(244, 63, 94, 0.35);
      color: #fecdd3;
    }

    .status-banner.info {
      background: rgba(6, 182, 212, 0.12);
      border: 1px solid rgba(6, 182, 212, 0.32);
      color: #cffafe;
    }

    .status-banner.warn {
      background: rgba(245, 158, 11, 0.13);
      border: 1px solid rgba(245, 158, 11, 0.35);
      color: #fde68a;
    }

    /* Avatar Picker in Member Modal */
    .avatar-upload-row {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .file-btn {
      position: relative;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 9px 14px;
      border-radius: 12px;
      background: rgba(255, 255, 255, 0.07);
      border: 1px solid var(--border-strong);
      font-size: 12.5px;
      font-weight: 700;
      cursor: pointer;
    }

    .file-btn input[type="file"] {
      position: absolute;
      inset: 0;
      opacity: 0;
      cursor: pointer;
    }

    /* Toast Notification */
    .toast {
      position: fixed;
      bottom: calc(22px + env(safe-area-inset-bottom, 0px));
      left: 50%;
      transform: translateX(-50%) translateY(20px);
      padding: 11px 18px;
      border-radius: 999px;
      background: rgba(15, 23, 42, 0.96);
      border: 1px solid rgba(16, 185, 129, 0.45);
      color: #ecfdf5;
      font-size: 13px;
      font-weight: 700;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.5);
      opacity: 0;
      pointer-events: none;
      z-index: 9999;
      white-space: nowrap;
      max-width: 92vw;
      overflow: hidden;
      text-overflow: ellipsis;
      transition: opacity 0.22s ease, transform 0.32s var(--ease-out);
    }

    .toast.show {
      opacity: 1;
      transform: translateX(-50%) translateY(0);
    }

    .toast.error {
      border-color: rgba(244, 63, 94, 0.55);
      color: #ffe4e6;
    }

    /* Celebration Overlay + Confetti Canvas */
    #confetti-canvas {
      position: fixed;
      inset: 0;
      width: 100%;
      height: 100%;
      pointer-events: none;
      z-index: 10000;
    }

    .celebration-overlay {
      position: fixed;
      inset: 0;
      z-index: 9998;
      display: grid;
      place-items: center;
      background: rgba(2, 6, 23, 0.72);
      backdrop-filter: blur(8px);
      opacity: 0;
      pointer-events: none;
      transition: opacity 0.25s ease;
    }

    .celebration-overlay.show {
      opacity: 1;
      pointer-events: auto;
    }

    .celebration-card {
      text-align: center;
      padding: 28px 26px;
      border-radius: 26px;
      background: #0f172a;
      border: 1px solid rgba(16, 185, 129, 0.45);
      box-shadow: 0 24px 60px rgba(16, 185, 129, 0.22);
      max-width: 320px;
      width: 88vw;
    }

    .check-circle {
      width: 78px;
      height: 78px;
      margin: 0 auto 14px;
      display: block;
    }

    .check-circle circle {
      stroke: #10b981;
      stroke-width: 4;
      fill: rgba(16, 185, 129, 0.14);
      stroke-dasharray: 226;
      stroke-dashoffset: 226;
    }

    .check-circle path {
      stroke: #34d399;
      stroke-width: 5;
      stroke-linecap: round;
      stroke-linejoin: round;
      fill: none;
      stroke-dasharray: 64;
      stroke-dashoffset: 64;
    }

    .celebration-overlay.show .check-circle circle {
      animation: drawStroke 0.5s var(--ease-out) forwards;
    }

    .celebration-overlay.show .check-circle path {
      animation: drawStroke 0.35s 0.3s var(--ease-out) forwards;
    }

    @keyframes drawStroke {
      to { stroke-dashoffset: 0; }
    }

    /* Spinner */
    .spin {
      display: inline-block;
      width: 16px;
      height: 16px;
      border: 2.2px solid rgba(255, 255, 255, 0.25);
      border-top-color: currentColor;
      border-radius: 50%;
    }

    @media (prefers-reduced-motion: no-preference) {
      .spin {
        animation: spinAnim 0.75s linear infinite;
      }
    }

    @keyframes spinAnim {
      to { transform: rotate(360deg); }
    }

    .btn-danger {
      padding: 9px 14px;
      border-radius: 12px;
      background: rgba(244, 63, 94, 0.14);
      border: 1px solid rgba(244, 63, 94, 0.35);
      color: #fda4af;
      font-size: 12.5px;
      font-weight: 700;
    }

    .divider {
      height: 1px;
      background: var(--border);
      margin: 2px 0;
    }

    .auth-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 14px;
      border-radius: 16px;
      background: rgba(15, 23, 42, 0.78);
      border: 1px solid var(--border);
      margin-bottom: 14px;
    }

    .auth-user {
      display: flex;
      align-items: center;
      gap: 9px;
      min-width: 0;
      flex: 1;
    }

    .auth-role {
      font-size: 10.5px;
      font-weight: 800;
      padding: 2px 7px;
      border-radius: 999px;
      background: rgba(99, 102, 241, 0.18);
      color: #c7d2fe;
      border: 1px solid rgba(99, 102, 241, 0.35);
    }

    .auth-role.admin {
      background: rgba(245, 158, 11, 0.18);
      color: #fde68a;
      border-color: rgba(245, 158, 11, 0.4);
    }

    .tag-pending {
      font-size: 10.5px;
      font-weight: 800;
      padding: 2px 7px;
      border-radius: 999px;
      background: rgba(245, 158, 11, 0.16);
      color: #fde68a;
      border: 1px solid rgba(245, 158, 11, 0.38);
    }

    .tag-rejected {
      font-size: 10.5px;
      font-weight: 800;
      padding: 2px 7px;
      border-radius: 999px;
      background: rgba(244, 63, 94, 0.14);
      color: #fda4af;
      border: 1px solid rgba(244, 63, 94, 0.32);
    }

    .lock-badge {
      font-size: 10.5px;
      font-weight: 700;
      color: var(--text-dim);
      display: inline-flex;
      align-items: center;
      gap: 3px;
    }

    .pending-card {
      padding: 13px 14px;
      border-radius: 15px;
      background: rgba(245, 158, 11, 0.08);
      border: 1px solid rgba(245, 158, 11, 0.3);
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .pending-actions {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }

    .btn-approve {
      height: 36px;
      border-radius: 11px;
      background: rgba(16, 185, 129, 0.22);
      border: 1px solid rgba(16, 185, 129, 0.45);
      color: #a7f3d0;
      font-size: 12.5px;
      font-weight: 800;
    }

    .btn-reject {
      height: 36px;
      border-radius: 11px;
      background: rgba(244, 63, 94, 0.14);
      border: 1px solid rgba(244, 63, 94, 0.38);
      color: #fda4af;
      font-size: 12.5px;
      font-weight: 800;
    }

    .auth-tabs {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 6px;
      padding: 4px;
      border-radius: 12px;
      background: rgba(9, 13, 22, 0.85);
      border: 1px solid var(--border);
    }

    .auth-tab-btn {
      height: 36px;
      border-radius: 9px;
      font-size: 13px;
      font-weight: 800;
      color: var(--text-muted);
    }

    .auth-tab-btn.active {
      background: rgba(16, 185, 129, 0.22);
      color: #a7f3d0;
    }

    .activity-item {
      padding: 9px 12px;
      border-radius: 12px;
      background: rgba(15, 23, 42, 0.65);
      border: 1px solid var(--border);
      font-size: 12px;
      line-height: 1.55;
    }

    .activity-meta {
      font-size: 10.5px;
      color: var(--text-dim);
      margin-top: 2px;
    }
  </style>
</head>
<body>
  <canvas id="confetti-canvas" aria-hidden="true"></canvas>

  <div class="celebration-overlay" id="celebrationOverlay" role="status" aria-live="polite">
    <div class="celebration-card">
      <svg class="check-circle" viewBox="0 0 80 80" aria-hidden="true">
        <circle cx="40" cy="40" r="36" />
        <path d="M24 41 L35 52 L57 29" />
      </svg>
      <div style="font-size:19px;font-weight:900;color:#ecfdf5;margin-bottom:6px" id="celebrationTitle">بدهی صفر شد! 🎉</div>
      <div style="font-size:13px;color:#94a3b8;margin-bottom:16px" id="celebrationSub">پرداخت با موفقیت ثبت و در تاریخچه ذخیره شد.</div>
      <button type="button" class="btn-primary" style="width:100%" id="celebrationCloseBtn">عالیه!</button>
    </div>
  </div>

  <div class="toast" id="toast" role="status" aria-live="polite"></div>

  <main class="app-shell">
    <!-- Top Header -->
    <header class="topbar">
      <div class="brand">
        <div class="brand-logo" aria-hidden="true">دُ</div>
        <div>
          <h1 class="brand-title">دُنگِ ما</h1>
          <div class="brand-sub">
            <span class="sync-dot" id="syncDot"></span>
            <span id="syncLabel">همگام‌سازی آنلاین</span>
          </div>
        </div>
      </div>
      <div class="topbar-actions">
        <button type="button" class="icon-btn" id="copyReportBtn" title="کپی گزارش گروهی برای تلگرام و واتساپ">
          <span>📋</span>
          <span>گزارش گروهی</span>
        </button>
        <button type="button" class="icon-btn" id="refreshBtn" aria-label="بروزرسانی اطلاعات" title="بروزرسانی">
          ↻
        </button>
      </div>
    </header>

    <!-- Auth Status Bar -->
    <div class="auth-bar" id="authBar" aria-label="وضعیت حساب کاربری"></div>

    <!-- Hero Summary -->
    <section class="hero-card" aria-label="خلاصه هزینه‌های گروه">
      <div class="hero-top">
        <div>
          <div class="hero-label">کل هزینه‌های ثبت‌شده گروه</div>
          <div>
            <span class="hero-amount num" id="totalSpentDisplay">۰</span>
            <span class="hero-unit">تومان</span>
          </div>
        </div>
        <div class="ai-pill" id="aiStatusPill">
          <span id="aiStatusText">بررسی رسید</span>
        </div>
      </div>
      <div class="hero-actions">
        <button type="button" class="btn-primary" id="quickAddDongBtn">
          <span>＋</span>
          <span>ثبت دنگ جدید</span>
        </button>
        <button type="button" class="btn-secondary" id="openAddMemberBtn">
          <span>👤+</span>
          <span>عضو جدید</span>
        </button>
      </div>
    </section>

    <!-- Members Grid -->
    <section aria-label="اعضای گروه">
      <div class="section-head">
        <h2 class="section-title">
          اعضای گروه
          <span class="badge-count num" id="membersCountBadge">۰</span>
        </h2>
        <button type="button" class="text-btn" id="addMemberInlineBtn">＋ افزودن دوست</button>
      </div>
      <div class="members-grid" id="membersGrid"></div>
    </section>

    <!-- Main Tabs -->
    <nav class="tabs" role="tablist" aria-label="بخش‌های برنامه">
      <button type="button" class="tab-btn active" role="tab" aria-selected="true" data-tab="settlements">
        <span>💸</span>
        <span>تسویه هوشمند</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="add">
        <span>➕</span>
        <span>ثبت دنگ</span>
      </button>
      <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="history">
        <span>🧾</span>
        <span>تاریخچه</span>
      </button>
    </nav>

    <!-- Tab 1: Smart Settlements -->
    <section class="tab-panel active" id="panel-settlements" role="tabpanel">
      <div class="section-head" style="margin-top:6px">
        <h2 class="section-title">
          کی به کی چقدر بده؟
          <span class="badge-count num" id="debtsCountBadge">۰</span>
        </h2>
        <button type="button" class="text-btn" id="copyReportBtn2">📋 کپی گزارش گروهی</button>
      </div>
      <div id="pendingSection" style="display:none;margin-bottom:14px">
        <div class="section-head" style="margin-top:2px">
          <h2 class="section-title">
            ⏳ در انتظار تأیید
            <span class="badge-count num" id="pendingCountBadge">۰</span>
          </h2>
        </div>
        <div class="debt-list" id="pendingList"></div>
      </div>
      <div class="debt-list" id="debtsList"></div>
    </section>

    <!-- Tab 2: Add Expense -->
    <section class="tab-panel" id="panel-add" role="tabpanel">
      <form class="form-card" id="expenseForm" novalidate>
        <div>
          <div class="field-label">
            <span>کی حساب کرده؟ (پرداخت‌کننده)</span>
          </div>
          <div class="chip-row" id="payerChips"></div>
        </div>

        <div>
          <div class="field-label">
            <span id="amountFieldLabel">مبلغ کل (تومان)</span>
            <div class="unit-toggle" role="group" aria-label="واحد مبلغ">
              <button type="button" class="unit-toggle-btn active" data-unit="toman" aria-pressed="true">تومان</button>
              <button type="button" class="unit-toggle-btn" data-unit="rial" aria-pressed="false">ریال</button>
            </div>
          </div>
          <div class="amount-input-wrap">
            <input
              type="text"
              inputmode="numeric"
              autocomplete="off"
              id="expenseAmountInput"
              class="input-box amount-input num ltr"
              placeholder="مثلاً ۲۵۰,۰۰۰"
            />
            <span class="amount-suffix" id="amountUnitSuffix">تومان</span>
          </div>
          <div class="conversion-badge" id="amountConversionBadge" aria-live="polite">
            <div class="conversion-badge-row">
              <span id="amountConversionText">معادل: ۰ تومان  |  ۰ ریال</span>
            </div>
            <div class="conversion-words" id="amountWordsText">مبلغ را به تومان یا ریال وارد کنید</div>
          </div>
          <div class="chip-row" style="margin-top:8px" id="quickAmountChips">
            <button type="button" class="chip" data-add="50000">+۵۰ هزار</button>
            <button type="button" class="chip" data-add="100000">+۱۰۰ هزار</button>
            <button type="button" class="chip" data-add="250000">+۲۵۰ هزار</button>
            <button type="button" class="chip" data-add="500000">+۵۰۰ هزار</button>
          </div>
        </div>

        <div>
          <div class="field-label">
            <span>بابت چی بوده؟</span>
          </div>
          <div class="chip-row" id="reasonChips" style="margin-bottom:8px"></div>
          <input
            type="text"
            id="expenseReasonInput"
            class="input-box"
            placeholder="توضیح دلخواه (مثلاً پیتزا شب جمعه)..."
            maxlength="80"
          />
        </div>

        <div>
          <div class="field-label">
            <span>بین کیا تقسیم بشه؟</span>
            <button type="button" class="text-btn" id="toggleAllSplitBtn" style="padding:3px 8px;font-size:11.5px">انتخاب همه</button>
          </div>
          <div class="chip-row" id="splitChips"></div>
        </div>

        <div class="share-preview" id="sharePreviewBox">
          <div>
            <div style="font-weight:800">سهم هر نفر:</div>
            <div class="share-preview-sub" id="sharePreviewCount">۰ نفر انتخاب شده</div>
          </div>
          <div class="share-preview-values">
            <strong class="num" id="sharePreviewValue">۰ تومان</strong>
            <span class="share-preview-sub num" id="sharePreviewRial">۰ ریال</span>
          </div>
        </div>

        <button type="submit" class="btn-primary" id="submitExpenseBtn" style="width:100%">
          <span>✅</span>
          <span>ثبت دنگ و بروزرسانی حساب‌ها</span>
        </button>
      </form>
    </section>

    <!-- Tab 3: History -->
    <section class="tab-panel" id="panel-history" role="tabpanel">
      <div class="section-head" style="margin-top:6px">
        <h2 class="section-title">
          تاریخچه دنگ‌ها و تسویه‌ها
          <span class="badge-count num" id="historyCountBadge">۰</span>
        </h2>
      </div>
      <div class="history-list" id="historyList"></div>
      <div class="divider" style="margin:20px 0 12px"></div>
      <div class="section-head" style="margin-top:0">
        <h2 class="section-title">
          تاریخچه تغییرات
          <span class="badge-count num" id="activityCountBadge">۰</span>
        </h2>
      </div>
      <div class="history-list" id="activityLogList"></div>
    </section>
  </main>

  <!-- Dialog 1: Member Profile Sheet -->
  <dialog class="sheet" id="profileDialog" closedby="any" aria-labelledby="profileDialogTitle">
    <div class="sheet-inner">
      <div class="sheet-handle" aria-hidden="true"></div>
      <div class="sheet-header">
        <h1 class="sheet-title" id="profileDialogTitle">پروفایل عضو</h1>
        <button type="button" class="sheet-close" data-close-dialog="profileDialog" aria-label="بستن">✕</button>
      </div>
      <div class="sheet-body" id="profileDialogBody"></div>
    </div>
  </dialog>

  <!-- Dialog 2: Add / Edit Member Modal -->
  <dialog class="sheet" id="memberDialog" closedby="any" aria-labelledby="memberDialogTitle">
    <div class="sheet-inner">
      <div class="sheet-handle" aria-hidden="true"></div>
      <div class="sheet-header">
        <h1 class="sheet-title" id="memberDialogTitle">افزودن عضو جدید</h1>
        <button type="button" class="sheet-close" data-close-dialog="memberDialog" aria-label="بستن">✕</button>
      </div>
      <form class="sheet-body" id="memberForm">
        <input type="hidden" id="memberEditId" />

        <div class="avatar-upload-row">
          <div class="avatar lg" id="memberAvatarPreview">؟</div>
          <div style="display:flex;flex-direction:column;gap:8px;flex:1">
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <label class="file-btn">
                <span>📷 انتخاب عکس پروفایل</span>
                <input type="file" id="memberAvatarInput" accept="image/*" />
              </label>
              <button type="button" class="btn-danger" id="removeAvatarBtn" style="display:none">حذف عکس</button>
            </div>
            <div style="font-size:11.5px;color:var(--text-dim)">تصویر خودکار به سایز سبک ۱۵۰×۱۵۰ فشرده می‌شود.</div>
          </div>
        </div>

        <div>
          <label class="field-label" for="memberNameInput">نام عضو</label>
          <input type="text" id="memberNameInput" class="input-box" placeholder="مثلاً آرش" maxlength="40" required autofocus />
        </div>

        <div>
          <div class="field-label">
            <label for="memberCardInput">شماره کارت ۱۶ رقمی (اختیاری)</label>
            <span id="detectedBankBadge" style="font-size:11.5px;color:#34d399;font-weight:700"></span>
          </div>
          <input
            type="text"
            inputmode="numeric"
            id="memberCardInput"
            class="input-box num ltr"
            placeholder="6037-9911-2233-4455"
            maxlength="19"
          />
        </div>

        <div style="display:flex;gap:10px;margin-top:4px">
          <button type="submit" class="btn-primary" id="saveMemberBtn" style="flex:1">ذخیره تغییرات</button>
          <button type="button" class="btn-danger" id="deleteMemberBtn" style="display:none">حذف عضو</button>
        </div>
      </form>
    </div>
  </dialog>

  <!-- Dialog 3: Settlement & AI Receipt Proof Modal ("کارت‌به‌کارت") -->
  <dialog class="sheet" id="settleDialog" closedby="any" aria-labelledby="settleDialogTitle">
    <div class="sheet-inner">
      <div class="sheet-handle" aria-hidden="true"></div>
      <div class="sheet-header">
        <h1 class="sheet-title" id="settleDialogTitle">تسویه کارت‌به‌کارت</h1>
        <button type="button" class="sheet-close" data-close-dialog="settleDialog" aria-label="بستن">✕</button>
      </div>
      <div class="sheet-body" id="settleDialogBody"></div>
    </div>
  </dialog>

  <!-- Dialog 4: Login / Register Sheet -->
  <dialog class="sheet" id="authDialog" closedby="any" aria-labelledby="authDialogTitle">
    <div class="sheet-inner">
      <div class="sheet-handle" aria-hidden="true"></div>
      <div class="sheet-header">
        <h1 class="sheet-title" id="authDialogTitle">ورود به حساب کاربری</h1>
        <button type="button" class="sheet-close" data-close-dialog="authDialog" aria-label="بستن">✕</button>
      </div>
      <form class="sheet-body" id="authForm" novalidate>
        <div class="auth-tabs" role="tablist">
          <button type="button" class="auth-tab-btn active" id="authTabLogin" role="tab" aria-selected="true">ورود</button>
          <button type="button" class="auth-tab-btn" id="authTabRegister" role="tab" aria-selected="false">ساخت حساب جدید</button>
        </div>

        <div id="authFirstAdminNote" class="status-banner info" style="display:none">
          اولین حساب کاربری که ساخته شود به صورت خودکار به عنوان <strong>مدیر گروه (Admin)</strong> ثبت می‌شود.
        </div>

        <div>
          <label class="field-label" for="authUsernameInput">نام کاربری</label>
          <input type="text" id="authUsernameInput" class="input-box ltr" placeholder="مثلاً ali یا ahura" autocomplete="username" maxlength="32" required />
        </div>

        <div id="authDisplayNameWrap" style="display:none">
          <label class="field-label" for="authDisplayNameInput">نام نمایشی</label>
          <input type="text" id="authDisplayNameInput" class="input-box" placeholder="مثلاً علی رضایی" maxlength="40" />
        </div>

        <div>
          <label class="field-label" for="authPasswordInput">رمز عبور (حداقل ۴ کاراکتر)</label>
          <input type="password" id="authPasswordInput" class="input-box ltr" placeholder="••••••" autocomplete="current-password" required />
        </div>

        <div id="authRegisterExtras" style="display:none;flex-direction:column;gap:14px">
          <div>
            <label class="field-label" for="authClaimMemberSelect">اتصال به پروفایل قبلی (اختیاری)</label>
            <select id="authClaimMemberSelect" class="input-box">
              <option value="">ساخت پروفایل جدید</option>
            </select>
          </div>
          <div>
            <label class="field-label" for="authCardInput">شماره کارت ۱۶ رقمی (اختیاری)</label>
            <input type="text" inputmode="numeric" id="authCardInput" class="input-box num ltr" placeholder="6037-9911-2233-4455" maxlength="19" />
          </div>
        </div>

        <div id="authErrorBox" class="status-banner error" style="display:none"></div>

        <button type="submit" class="btn-primary" id="authSubmitBtn" style="width:100%">ورود به حساب</button>
      </form>
    </div>
  </dialog>

  <!-- Dialog 5: Admin Gemini Connection Diagnostics -->
  <dialog class="sheet" id="geminiDiagDialog" closedby="any" aria-labelledby="geminiDiagTitle">
    <div class="sheet-inner">
      <div class="sheet-handle" aria-hidden="true"></div>
      <div class="sheet-header">
        <h1 class="sheet-title" id="geminiDiagTitle">تست اتصال Google Gemini</h1>
        <button type="button" class="sheet-close" data-close-dialog="geminiDiagDialog" aria-label="بستن">✕</button>
      </div>
      <div class="sheet-body" id="geminiDiagBody"></div>
    </div>
  </dialog>

  <script>
    (function () {
      "use strict";

      const REASON_CHIPS = [
        { label: "پیتزا", icon: "🍕" },
        { label: "فست‌فود", icon: "🍔" },
        { label: "کافه", icon: "☕" },
        { label: "اسنپ", icon: "🚕" },
        { label: "سوپرمارکت", icon: "🛒" },
        { label: "نوشیدنی", icon: "🥤" },
        { label: "بلیت", icon: "🎟️" },
        { label: "شارژ و نت", icon: "📶" },
        { label: "متفرقه", icon: "📦" },
      ];

      const IRAN_BANKS = {
        "603799": "بانک ملی",
        "589210": "بانک سپه",
        "627648": "توسعه صادرات",
        "627961": "صنعت و معدن",
        "603770": "بانک کشاورزی",
        "628023": "بانک مسکن",
        "627760": "پست بانک",
        "502908": "توسعه تعاون",
        "627412": "اقتصاد نوین",
        "622106": "بانک پارسیان",
        "502229": "بانک پاسارگاد",
        "627488": "بانک کارآفرین",
        "621986": "بانک سامان / بلو",
        "639346": "بانک سینا",
        "639607": "بانک سرمایه",
        "504706": "بانک شهر",
        "502938": "بانک دی",
        "603769": "بانک صادرات",
        "610433": "بانک ملت",
        "627353": "بانک تجارت",
        "589463": "بانک رفاه",
        "636214": "بانک آینده",
        "606373": "قرض‌الحسنه مهر",
        "504172": "بانک رسالت",
      };

      const SESSION_STORAGE_KEY = "dong_auth_token";
      let authMode = "login"; // "login" | "register"

      let appState = {
        members: [],
        expenses: [],
        settlements: [],
        activityLog: [],
        balances: {},
        paidTotals: {},
        shareTotals: {},
        debts: [],
        totalSpent: 0,
        pendingCount: 0,
        currentUser: null,
        hasAnyUser: false,
        aiEnabled: false,
        geminiModel: "gemini-2.5-flash",
      };

      let selectedPayerId = "";
      let selectedSplitIds = new Set();
      let pendingAvatarBase64 = "";
      let currentTotalDisplayed = 0;
      let amountUnit = "toman"; // "toman" | "rial" (internal storage is always Toman)

      // Settlement modal state
      let activeSettlement = null;
      let receiptFullBase64 = "";
      let receiptThumbBase64 = "";

      const $ = (id) => document.getElementById(id);

      // ======================================================================
      // Utilities
      // ======================================================================

      function escapeHtml(str) {
        return String(str ?? "")
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      function toEnglishDigits(str) {
        return String(str ?? "")
          .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
          .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660));
      }

      function toPersianDigits(str) {
        return String(str ?? "").replace(/[0-9]/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]);
      }

      function safeInt(val) {
        const n = typeof val === "number" ? val : Number(val);
        return Number.isFinite(n) ? Math.round(n) : 0;
      }

      function parseCleanNumber(val) {
        if (typeof val === "number") {
          return Number.isFinite(val) && val > 0 ? Math.round(val) : 0;
        }
        const ascii = toEnglishDigits(val);
        const digitsOnly = ascii.replace(/\\D/g, "");
        if (!digitsOnly) return 0;
        const n = Number(digitsOnly);
        return Number.isFinite(n) && n > 0 ? Math.round(n) : 0;
      }

      function formatAsciiWithCommas(num) {
        const n = Math.max(0, safeInt(num));
        return n.toLocaleString("en-US");
      }

      function formatNum(num) {
        const n = safeInt(num);
        return toPersianDigits(Math.abs(n).toLocaleString("en-US"));
      }

      function formatToman(num) {
        return formatNum(num) + " تومان";
      }

      function formatRial(num) {
        return formatNum(num) + " ریال";
      }

      function numberToPersianWords(num) {
        let n = Math.max(0, safeInt(num));
        if (n === 0) return "صفر";
        const ones = ["", "یک", "دو", "سه", "چهار", "پنج", "شش", "هفت", "هشت", "نه"];
        const teens = ["ده", "یازده", "دوازده", "سیزده", "چهارده", "پانزده", "شانزده", "هفده", "هجده", "نوزده"];
        const tens = ["", "", "بیست", "سی", "چهل", "پنجاه", "شصت", "هفتاد", "هشتاد", "نود"];
        const hundreds = ["", "صد", "دویست", "سیصد", "چهارصد", "پانصد", "ششصد", "هفتصد", "هشتصد", "نهصد"];
        const scales = ["", "هزار", "میلیون", "میلیارد", "تریلیون"];

        function chunkToWords(c) {
          const parts = [];
          const h = Math.floor(c / 100);
          const rem = c % 100;
          if (h > 0) parts.push(hundreds[h]);
          if (rem >= 10 && rem < 20) {
            parts.push(teens[rem - 10]);
          } else {
            const t = Math.floor(rem / 10);
            const o = rem % 10;
            if (t > 0) parts.push(tens[t]);
            if (o > 0) parts.push(ones[o]);
          }
          return parts.join(" و ");
        }

        const groups = [];
        let scaleIdx = 0;
        while (n > 0 && scaleIdx < scales.length) {
          const chunk = n % 1000;
          if (chunk > 0) {
            const w = chunkToWords(chunk);
            groups.unshift(scales[scaleIdx] ? w + " " + scales[scaleIdx] : w);
          }
          n = Math.floor(n / 1000);
          scaleIdx++;
        }
        return groups.join(" و ");
      }

      function formatCard(digits) {
        const clean = toEnglishDigits(digits).replace(/\\D/g, "").slice(0, 16);
        return clean.replace(/(\\d{4})(?=\\d)/g, "$1-");
      }

      function detectBankName(digits) {
        const clean = toEnglishDigits(digits).replace(/\\D/g, "");
        if (clean.length < 6) return "";
        if (clean.startsWith("62198619")) return "بلوبانک";
        return IRAN_BANKS[clean.slice(0, 6)] || "";
      }

      function formatRelativeTime(iso) {
        if (!iso) return "";
        try {
          const d = new Date(iso);
          return new Intl.DateTimeFormat("fa-IR", {
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit",
          }).format(d);
        } catch {
          return "";
        }
      }

      function randomTrackingCode() {
        const arr = new Uint16Array(1);
        crypto.getRandomValues(arr);
        return "#DG-" + (1000 + (arr[0] % 9000));
      }

      let toastTimer = null;
      function showToast(msg, isError = false) {
        const el = $("toast");
        el.textContent = msg;
        el.className = "toast show" + (isError ? " error" : "");
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => {
          el.classList.remove("show");
        }, 2800);
      }

      async function copyText(text, successMsg = "کپی شد!") {
        try {
          await navigator.clipboard.writeText(text);
          showToast(successMsg);
        } catch {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
          showToast(successMsg);
        }
      }

      function animateCounter(el, fromVal, toVal, duration = 450) {
        const safeFrom = safeInt(fromVal);
        const safeTo = safeInt(toVal);
        if (window.matchMedia("(prefers-reduced-motion: reduce)").matches || safeFrom === safeTo) {
          el.textContent = formatNum(safeTo);
          return;
        }
        const start = performance.now();
        function frame(now) {
          const t = Math.min(1, (now - start) / duration);
          const eased = 1 - Math.pow(1 - t, 3);
          const current = safeInt(safeFrom + (safeTo - safeFrom) * eased);
          el.textContent = formatNum(current);
          if (t < 1) requestAnimationFrame(frame);
        }
        requestAnimationFrame(frame);
      }

      function renderAvatarHtml(member, sizeClass = "") {
        const bg = escapeHtml(member?.color || "#6366f1");
        const initial = escapeHtml((member?.name || "؟").trim().charAt(0));
        if (member?.avatar) {
          return '<div class="avatar ' + sizeClass + '" style="background:' + bg + '"><img src="' + escapeHtml(member.avatar) + '" alt="' + escapeHtml(member.name) + '" loading="lazy" /></div>';
        }
        return '<div class="avatar ' + sizeClass + '" style="background:' + bg + '">' + initial + "</div>";
      }

      // ======================================================================
      // Modern <dialog> Top-Layer Close Fallback (Safari / Firefox)
      // ======================================================================

      let cachedDisplayTransition;
      function canTransitionDisplay() {
        if (cachedDisplayTransition !== undefined) return cachedDisplayTransition;
        if (!window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) {
          return false;
        }
        const probe = document.createElement("div");
        probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
        document.body.appendChild(probe);
        getComputedStyle(probe).display;
        probe.style.display = "none";
        cachedDisplayTransition = getComputedStyle(probe).display === "block";
        probe.remove();
        return cachedDisplayTransition;
      }

      function supportsTopLayerExit() {
        return window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay();
      }

      async function closeSheet(dialog) {
        if (!dialog || !dialog.open) return;
        if (!supportsTopLayerExit()) {
          dialog.setAttribute("data-closing", "");
          const animations = dialog.getAnimations({ subtree: true });
          if (animations.length > 0) {
            await Promise.race([
              Promise.allSettled(animations.map((a) => a.finished)),
              new Promise((r) => setTimeout(r, 600)),
            ]);
          }
          if (!dialog.hasAttribute("data-closing")) return;
          dialog.removeAttribute("data-closing");
        }
        dialog.close();
      }

      function setupDialogs() {
        const dialogs = document.querySelectorAll("dialog.sheet");
        const hasClosedBy = "closedBy" in HTMLDialogElement.prototype;

        dialogs.forEach((dialog) => {
          dialog.addEventListener("cancel", (e) => {
            e.preventDefault();
            closeSheet(dialog);
          });

          if (!hasClosedBy) {
            const isOutside = (e) => {
              const r = dialog.getBoundingClientRect();
              return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
            };
            let downOutside = false;
            dialog.addEventListener("pointerdown", (e) => {
              downOutside = isOutside(e);
            });
            dialog.addEventListener("pointerup", (e) => {
              if (downOutside && isOutside(e)) closeSheet(dialog);
            });
          }
        });

        document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const target = $(btn.getAttribute("data-close-dialog"));
            closeSheet(target);
          });
        });
      }

      // ======================================================================
      // Client-Side Image Compression via <canvas>
      // ======================================================================

      function compressImageFile(file, { maxSize = 150, squareCrop = false, quality = 0.8, preferWebP = true }) {
        return new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onerror = () => reject(new Error("خطا در خواندن فایل تصویر"));
          reader.onload = () => {
            const img = new Image();
            img.onerror = () => reject(new Error("فایل انتخاب‌شده تصویر معتبر نیست"));
            img.onload = () => {
              const canvas = document.createElement("canvas");
              const ctx = canvas.getContext("2d");
              if (squareCrop) {
                canvas.width = maxSize;
                canvas.height = maxSize;
                const minSide = Math.min(img.width, img.height);
                const sx = (img.width - minSide) / 2;
                const sy = (img.height - minSide) / 2;
                ctx.drawImage(img, sx, sy, minSide, minSide, 0, 0, maxSize, maxSize);
              } else {
                const scale = Math.min(1, maxSize / Math.max(img.width, img.height));
                canvas.width = Math.max(1, Math.round(img.width * scale));
                canvas.height = Math.max(1, Math.round(img.height * scale));
                ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
              }

              let dataUrl = "";
              if (preferWebP) {
                dataUrl = canvas.toDataURL("image/webp", quality);
              }
              if (!dataUrl || !dataUrl.startsWith("data:image/webp")) {
                dataUrl = canvas.toDataURL("image/jpeg", quality);
              }
              resolve(dataUrl);
            };
            img.src = reader.result;
          };
          reader.readAsDataURL(file);
        });
      }

      // ======================================================================
      // Celebration Confetti Burst + Green Checkmark
      // ======================================================================

      function triggerCelebration(title, subtitle) {
        $("celebrationTitle").textContent = title || "بدهی صفر شد! 🎉";
        $("celebrationSub").textContent = subtitle || "پرداخت با موفقیت ثبت و در تاریخچه ذخیره شد.";
        const overlay = $("celebrationOverlay");
        overlay.classList.add("show");

        if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

        const canvas = $("confetti-canvas");
        const ctx = canvas.getContext("2d");
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;

        const colors = ["#10b981", "#34d399", "#06b6d4", "#f59e0b", "#ec4899", "#a78bfa", "#ffffff"];
        const particles = Array.from({ length: 110 }, () => {
          const angle = Math.random() * Math.PI * 2;
          const speed = 4 + Math.random() * 10;
          return {
            x: canvas.width / 2,
            y: canvas.height * 0.45,
            vx: Math.cos(angle) * speed,
            vy: Math.sin(angle) * speed - 6,
            size: 5 + Math.random() * 6,
            color: colors[Math.floor(Math.random() * colors.length)],
            rot: Math.random() * 360,
            vrot: (Math.random() - 0.5) * 12,
            alpha: 1,
          };
        });

        const start = performance.now();
        function tick(now) {
          const elapsed = now - start;
          ctx.clearRect(0, 0, canvas.width, canvas.height);
          let alive = false;
          for (const p of particles) {
            p.x += p.vx;
            p.y += p.vy;
            p.vy += 0.28;
            p.vx *= 0.99;
            p.rot += p.vrot;
            if (elapsed > 1400) p.alpha = Math.max(0, p.alpha - 0.03);
            if (p.alpha > 0.01 && p.y < canvas.height + 30) {
              alive = true;
              ctx.save();
              ctx.globalAlpha = p.alpha;
              ctx.translate(p.x, p.y);
              ctx.rotate((p.rot * Math.PI) / 180);
              ctx.fillStyle = p.color;
              ctx.fillRect(-p.size / 2, -p.size / 3, p.size, p.size * 0.6);
              ctx.restore();
            }
          }
          if (alive && elapsed < 3200) {
            requestAnimationFrame(tick);
          } else {
            ctx.clearRect(0, 0, canvas.width, canvas.height);
          }
        }
        requestAnimationFrame(tick);
      }

      // ======================================================================
      // API Client
      // ======================================================================

      function setSyncStatus(syncing, text) {
        const dot = $("syncDot");
        const label = $("syncLabel");
        dot.classList.toggle("syncing", syncing);
        label.textContent = text;
      }

      function getStoredToken() {
        try {
          return localStorage.getItem(SESSION_STORAGE_KEY) || "";
        } catch {
          return "";
        }
      }

      function setStoredToken(token) {
        try {
          if (token) localStorage.setItem(SESSION_STORAGE_KEY, token);
          else localStorage.removeItem(SESSION_STORAGE_KEY);
        } catch {}
      }

      function requireLoginClient(msg) {
        if (appState.currentUser) return true;
        showToast(msg || "ابتدا وارد حساب کاربری خود شوید.", true);
        openAuthModal(appState.hasAnyUser ? "login" : "register");
        return false;
      }

      async function apiFetch(path, options = {}) {
        setSyncStatus(true, "در حال همگام‌سازی...");
        try {
          const token = getStoredToken();
          const headers = {
            "Content-Type": "application/json",
            ...(options.headers || {}),
          };
          if (token && !headers.Authorization) {
            headers.Authorization = "Bearer " + token;
          }
          const res = await fetch(path, {
            credentials: "same-origin",
            ...options,
            headers,
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            if (res.status === 401 && !path.startsWith("/api/auth/")) {
              setStoredToken("");
              appState.currentUser = null;
              renderAuthBar();
            }
            const msg = data.error || data.message || "خطا در ارتباط با سرور";
            const err = new Error(msg);
            err.data = data;
            err.status = res.status;
            throw err;
          }
          setSyncStatus(false, "همگام‌سازی آنلاین ✓");
          return data;
        } catch (err) {
          setSyncStatus(false, "خطای اتصال");
          throw err;
        }
      }

      async function fetchState() {
        try {
          const data = await apiFetch("/api/state", { method: "GET" });
          applyState(data);
        } catch (err) {
          showToast(err.message, true);
        }
      }

      function applyState(newState) {
        appState = newState;
        if (!selectedPayerId || !appState.members.some((m) => m.id === selectedPayerId)) {
          selectedPayerId = appState.members[0]?.id || "";
        }
        if (selectedSplitIds.size === 0) {
          appState.members.forEach((m) => selectedSplitIds.add(m.id));
        } else {
          // Keep existing selection, drop deleted members
          const validIds = new Set(appState.members.map((m) => m.id));
          for (const id of [...selectedSplitIds]) {
            if (!validIds.has(id)) selectedSplitIds.delete(id);
          }
          if (selectedSplitIds.size === 0) {
            appState.members.forEach((m) => selectedSplitIds.add(m.id));
          }
        }
        renderAll();
      }

      function getMember(id) {
        return appState.members.find((m) => m.id === id);
      }

      // ======================================================================
      // Renderers
      // ======================================================================

      function renderAuthBar() {
        const bar = $("authBar");
        if (!bar) return;
        const user = appState.currentUser;
        if (user) {
          const member = getMember(user.memberId);
          const roleClass = user.role === "admin" ? "admin" : "";
          const roleText = user.role === "admin" ? "مدیر" : "عضو";
          const diagBtn =
            user.role === "admin"
              ? '<button type="button" class="text-btn" id="geminiDiagBtn" style="font-size:11.5px;padding:5px 9px">🔍 تست Gemini</button>'
              : "";
          bar.innerHTML =
            '<div class="auth-user">' +
              renderAvatarHtml(member || { name: user.displayName, color: "#10b981" }, "sm") +
              '<div style="min-width:0">' +
                '<div style="font-size:13px;font-weight:800;display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
                  escapeHtml(user.displayName) +
                  ' <span class="auth-role ' + roleClass + '">' + roleText + "</span>" +
                "</div>" +
                '<div style="font-size:11px;color:var(--text-dim)" class="ltr">@' + escapeHtml(user.username) + "</div>" +
              "</div>" +
            "</div>" +
            '<div style="display:flex;align-items:center;gap:6px;flex-shrink:0">' +
              diagBtn +
              '<button type="button" class="btn-danger" id="logoutBtn" style="padding:5px 10px;font-size:11.5px">خروج</button>' +
            "</div>";

          if ($("geminiDiagBtn")) {
            $("geminiDiagBtn").addEventListener("click", runGeminiDiagnostic);
          }
          $("logoutBtn").addEventListener("click", logoutUser);
        } else {
          bar.innerHTML =
            '<div style="font-size:12.5px;color:var(--text-muted)">حالت مشاهده (فقط خواندنی) — برای ثبت و تأیید وارد شوید</div>' +
            '<button type="button" class="btn-primary" id="openAuthBtn" style="height:34px;padding:0 13px;font-size:12.5px;border-radius:11px">ورود / عضویت</button>';
          $("openAuthBtn").addEventListener("click", () =>
            openAuthModal(appState.hasAnyUser ? "login" : "register")
          );
        }
      }

      function setAuthMode(mode) {
        authMode = mode === "register" ? "register" : "login";
        const isReg = authMode === "register";
        $("authTabLogin").classList.toggle("active", !isReg);
        $("authTabLogin").setAttribute("aria-selected", !isReg ? "true" : "false");
        $("authTabRegister").classList.toggle("active", isReg);
        $("authTabRegister").setAttribute("aria-selected", isReg ? "true" : "false");
        $("authDialogTitle").textContent = isReg ? "ساخت حساب کاربری جدید" : "ورود به حساب کاربری";
        $("authDisplayNameWrap").style.display = isReg ? "block" : "none";
        $("authRegisterExtras").style.display = isReg ? "flex" : "none";
        $("authPasswordInput").setAttribute("autocomplete", isReg ? "new-password" : "current-password");
        $("authSubmitBtn").textContent = isReg ? "ساخت حساب و ورود" : "ورود به حساب";
        $("authFirstAdminNote").style.display = isReg && !appState.hasAnyUser ? "block" : "none";
        $("authErrorBox").style.display = "none";

        if (isReg) {
          const sel = $("authClaimMemberSelect");
          const unclaimed = appState.members.filter((m) => !m.linkedUserId);
          sel.innerHTML =
            '<option value="">ساخت پروفایل جدید</option>' +
            unclaimed
              .map((m) => '<option value="' + escapeHtml(m.id) + '">اتصال به پروفایل ' + escapeHtml(m.name) + "</option>")
              .join("");
        }
      }

      function openAuthModal(mode = "login") {
        setAuthMode(mode);
        $("authDialog").showModal();
      }

      async function logoutUser() {
        try {
          await apiFetch("/api/auth/logout", { method: "POST" });
        } catch {}
        setStoredToken("");
        appState.currentUser = null;
        renderAll();
        showToast("از حساب کاربری خارج شدید.");
      }

      async function runGeminiDiagnostic() {
        if (!requireLoginClient()) return;
        $("geminiDiagBody").innerHTML =
          '<div style="text-align:center;padding:24px"><span class="spin"></span><div style="margin-top:10px;font-size:13px;color:var(--text-muted)">در حال تست اتصال و شناسایی مدل‌های Gemini...</div></div>';
        $("geminiDiagDialog").showModal();
        try {
          const res = await apiFetch("/api/gemini-status", { method: "GET" });
          const statusClass = res.reachable ? "info" : "error";
          const modelsHtml =
            Array.isArray(res.usableModels) && res.usableModels.length
              ? '<div class="chip-row">' +
                res.usableModels.map((m) => '<span class="chip ltr selected">' + escapeHtml(m) + "</span>").join("") +
                "</div>"
              : '<div style="font-size:12.5px;color:var(--text-dim)">هیچ مدل استاندارد Flash/Pro شناسایی نشد.</div>';
          $("geminiDiagBody").innerHTML =
            '<div class="status-banner ' + statusClass + '">' + escapeHtml(res.message || "") + "</div>" +
            '<div class="copy-box"><div><div class="copy-box-label">کلید API (GEMINI_API_KEY)</div><div class="copy-box-val">' + (res.hasApiKey ? "✅ تنظیم شده" : "❌ تنظیم نشده") + '</div></div><div class="ltr" style="font-size:12px;font-weight:800">HTTP ' + escapeHtml(res.httpStatus || 0) + "</div></div>" +
            '<div class="copy-box"><div><div class="copy-box-label">مدل فعال</div><div class="copy-box-val ltr">' + escapeHtml(res.activeModel || "-") + "</div></div></div>" +
            '<div style="font-size:13px;font-weight:800">مدل‌های استاندارد غیر-Lite قابل استفاده:</div>' +
            modelsHtml;
        } catch (err) {
          $("geminiDiagBody").innerHTML = '<div class="status-banner error">' + escapeHtml(err.message) + "</div>";
        }
      }

      function renderPendingExpenses() {
        const section = $("pendingSection");
        const list = $("pendingList");
        const badge = $("pendingCountBadge");
        if (!section || !list) return;

        const pending = (appState.expenses || []).filter((e) => e.status === "pending");
        if (pending.length === 0) {
          section.style.display = "none";
          return;
        }
        section.style.display = "block";
        if (badge) badge.textContent = toPersianDigits(pending.length);

        const me = appState.currentUser;
        list.innerHTML = pending
          .map((e) => {
            const payer = getMember(e.payerId);
            const isCreator = me && e.createdByUserId === me.id;
            const isAdmin = me && me.role === "admin";
            const canApprove = me && (!isCreator || isAdmin);
            const canDelete = me && (isCreator || isAdmin);

            let actionsHtml = "";
            if (canApprove) {
              actionsHtml =
                '<div class="pending-actions">' +
                  '<button type="button" class="btn-approve" data-approve-exp="' + escapeHtml(e.id) + '">✓ تأیید دنگ</button>' +
                  '<button type="button" class="btn-reject" data-reject-exp="' + escapeHtml(e.id) + '">✕ رد کردن</button>' +
                "</div>";
            } else if (!me) {
              actionsHtml = '<div style="font-size:11.5px;color:var(--text-muted)">برای تأیید یا رد این دنگ وارد حساب شوید.</div>';
            } else {
              actionsHtml = '<div style="font-size:11.5px;color:#fde68a">در انتظار تأیید یکی دیگر از اعضا یا مدیر گروه</div>';
            }

            return (
              '<div class="pending-card">' +
                '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px">' +
                  '<div style="min-width:0">' +
                    '<div style="font-size:14px;font-weight:800">' + escapeHtml(e.reason) + ' <span class="tag-pending">در انتظار تأیید</span></div>' +
                    '<div style="font-size:12px;color:var(--text-muted);margin-top:2px">پرداخت: <strong>' + escapeHtml(payer?.name || "؟") + "</strong> • ثبت توسط: " + escapeHtml(e.createdByName || "نامشخص") + "</div>" +
                  "</div>" +
                  '<div style="text-align:left;white-space:nowrap">' +
                    '<div class="num" style="font-size:14.5px;font-weight:900;color:#fde68a">' + formatToman(safeInt(e.amount)) + "</div>" +
                    (canDelete ? '<button type="button" class="delete-mini" data-del-pending="' + escapeHtml(e.id) + '">حذف</button>' : "") +
                  "</div>" +
                "</div>" +
                actionsHtml +
              "</div>"
            );
          })
          .join("");

        list.querySelectorAll("[data-approve-exp]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!requireLoginClient()) return;
            try {
              const res = await apiFetch("/api/expenses/" + encodeURIComponent(btn.getAttribute("data-approve-exp")) + "/approve", { method: "POST" });
              applyState(res.state);
              showToast("دنگ تأیید و به حساب‌ها اضافه شد ✅");
            } catch (err) {
              showToast(err.message, true);
            }
          });
        });

        list.querySelectorAll("[data-reject-exp]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!requireLoginClient()) return;
            if (!confirm("این دنگ رد شود؟")) return;
            try {
              const res = await apiFetch("/api/expenses/" + encodeURIComponent(btn.getAttribute("data-reject-exp")) + "/reject", { method: "POST" });
              applyState(res.state);
              showToast("دنگ رد شد.");
            } catch (err) {
              showToast(err.message, true);
            }
          });
        });

        list.querySelectorAll("[data-del-pending]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!requireLoginClient()) return;
            if (!confirm("این دنگ در انتظار حذف شود؟")) return;
            try {
              const res = await apiFetch("/api/expenses/" + encodeURIComponent(btn.getAttribute("data-del-pending")), { method: "DELETE" });
              applyState(res.state);
              showToast("دنگ حذف شد.");
            } catch (err) {
              showToast(err.message, true);
            }
          });
        });
      }

      function renderActivityLog() {
        const list = $("activityLogList");
        const badge = $("activityCountBadge");
        if (!list) return;
        const logs = appState.activityLog || [];
        if (badge) badge.textContent = toPersianDigits(logs.length);
        if (logs.length === 0) {
          list.innerHTML = '<div style="font-size:12.5px;color:var(--text-dim);text-align:center;padding:12px">هنوز فعالیتی ثبت نشده است.</div>';
          return;
        }
        list.innerHTML = logs
          .slice(0, 40)
          .map(
            (a) =>
              '<div class="activity-item">' +
                "<div>" + escapeHtml(a.summary) + "</div>" +
                '<div class="activity-meta">👤 ' + escapeHtml(a.actorName || "سیستم") + " • " + formatRelativeTime(a.createdAt) + "</div>" +
              "</div>"
          )
          .join("");
      }

      function renderAll() {
        animateCounter($("totalSpentDisplay"), currentTotalDisplayed, appState.totalSpent || 0);
        currentTotalDisplayed = appState.totalSpent || 0;

        const aiPill = $("aiStatusPill");
        const aiText = $("aiStatusText");
        if (appState.aiEnabled) {
          aiPill.classList.add("active");
          aiText.textContent = "✨ هوش مصنوعی فعال";
        } else {
          aiPill.classList.remove("active");
          aiText.textContent = "🛡️ تأیید دستی فعال";
        }

        renderAuthBar();
        renderMembers();
        renderPendingExpenses();
        renderDebts();
        renderExpenseFormSelectors();
        renderHistory();
        renderActivityLog();
      }

      function renderMembers() {
        $("membersCountBadge").textContent = toPersianDigits(appState.members.length);
        const grid = $("membersGrid");
        grid.innerHTML = appState.members
          .map((m) => {
            const bal = safeInt(appState.balances[m.id]);
            let pillClass = "settled";
            let statusText = "تسویه";
            let amountText = "۰ تومان";
            if (bal > 0) {
              pillClass = "credit";
              statusText = "طلبکار";
              amountText = "+" + formatToman(bal);
            } else if (bal < 0) {
              pillClass = "debt";
              statusText = "بدهکار";
              amountText = formatToman(Math.abs(bal));
            }
            const cardHint = m.cardNumber
              ? "💳 " + escapeHtml(m.cardNumber.slice(-4)) + "••••"
              : "بدون شماره کارت";

            return (
              '<button type="button" class="member-card" data-member-id="' + escapeHtml(m.id) + '">' +
                '<div class="member-card-top">' +
                  renderAvatarHtml(m) +
                  '<div class="member-meta">' +
                    '<div class="member-name">' + escapeHtml(m.name) + "</div>" +
                    '<div class="member-card-hint">' + cardHint + "</div>" +
                  "</div>" +
                "</div>" +
                '<div class="balance-pill ' + pillClass + '">' +
                  "<span>" + statusText + "</span>" +
                  '<span class="num">' + amountText + "</span>" +
                "</div>" +
              "</button>"
            );
          })
          .join("");

        grid.querySelectorAll(".member-card").forEach((card) => {
          card.addEventListener("click", () => {
            openProfileSheet(card.getAttribute("data-member-id"));
          });
        });
      }

      function renderDebts() {
        const list = $("debtsList");
        const debts = appState.debts || [];
        $("debtsCountBadge").textContent = toPersianDigits(debts.length);

        if (debts.length === 0) {
          list.innerHTML =
            '<div class="empty-state">' +
              '<div class="empty-icon">🎉</div>' +
              '<div class="empty-title">همه حساب‌ها تسویه است!</div>' +
              '<div style="font-size:13px">در حال حاضر هیچ بدهی فعالی بین اعضای گروه وجود ندارد.</div>' +
            "</div>";
          return;
        }

        list.innerHTML = debts
          .map((d, idx) => {
            const fromM = getMember(d.fromId);
            const toM = getMember(d.toId);
            if (!fromM || !toM) return "";
            const amt = safeInt(d.amount);
            return (
              '<div class="debt-card">' +
                '<div class="debt-flow">' +
                  '<div class="debt-parties">' +
                    renderAvatarHtml(fromM, "sm") +
                    '<span class="debt-name">' + escapeHtml(fromM.name) + "</span>" +
                    '<span class="debt-arrow" aria-hidden="true">←</span>' +
                    renderAvatarHtml(toM, "sm") +
                    '<span class="debt-name">' + escapeHtml(toM.name) + "</span>" +
                  "</div>" +
                  '<div style="text-align:left;white-space:nowrap">' +
                    '<div class="debt-amount num">' + formatNum(amt) + ' <span style="font-size:11px;font-weight:700">تومان</span></div>' +
                    '<div style="font-size:10.5px;color:var(--text-muted)" class="num">' + formatRial(amt * 10) + "</div>" +
                  "</div>" +
                "</div>" +
                '<button type="button" class="btn-c2c" data-debt-idx="' + idx + '">' +
                  "<span>💳</span>" +
                  "<span>کارت‌به‌کارت و اثبات پرداخت</span>" +
                "</button>" +
              "</div>"
            );
          })
          .join("");

        list.querySelectorAll(".btn-c2c").forEach((btn) => {
          btn.addEventListener("click", () => {
            const d = debts[Number(btn.getAttribute("data-debt-idx"))];
            if (d) openSettlementModal(d);
          });
        });
      }

      function renderExpenseFormSelectors() {
        const payerWrap = $("payerChips");
        payerWrap.innerHTML = appState.members
          .map((m) => {
            const sel = m.id === selectedPayerId ? " selected" : "";
            return (
              '<button type="button" class="chip' + sel + '" data-payer="' + escapeHtml(m.id) + '">' +
                escapeHtml(m.name) +
              "</button>"
            );
          })
          .join("");

        payerWrap.querySelectorAll("[data-payer]").forEach((btn) => {
          btn.addEventListener("click", () => {
            selectedPayerId = btn.getAttribute("data-payer");
            renderExpenseFormSelectors();
          });
        });

        const splitWrap = $("splitChips");
        splitWrap.innerHTML = appState.members
          .map((m) => {
            const sel = selectedSplitIds.has(m.id) ? " selected" : "";
            return (
              '<button type="button" class="chip' + sel + '" data-split="' + escapeHtml(m.id) + '">' +
                (sel ? "✓ " : "") + escapeHtml(m.name) +
              "</button>"
            );
          })
          .join("");

        splitWrap.querySelectorAll("[data-split]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const id = btn.getAttribute("data-split");
            if (selectedSplitIds.has(id)) {
              selectedSplitIds.delete(id);
            } else {
              selectedSplitIds.add(id);
            }
            renderExpenseFormSelectors();
            updateSharePreview();
          });
        });

        const allSelected = selectedSplitIds.size === appState.members.length;
        $("toggleAllSplitBtn").textContent = allSelected ? "حذف همه" : "انتخاب همه";
        updateSharePreview();
      }

      function getEnteredAmountToman() {
        const rawInput = parseCleanNumber($("expenseAmountInput").value);
        if (rawInput <= 0) return 0;
        return amountUnit === "rial" ? Math.round(rawInput / 10) : rawInput;
      }

      function updateSharePreview() {
        const rawInput = parseCleanNumber($("expenseAmountInput").value);
        const toman = amountUnit === "rial" ? Math.round(rawInput / 10) : rawInput;
        const rial = amountUnit === "rial" ? rawInput : rawInput * 10;

        // Live dual-unit conversion badge + Persian words
        const convEl = $("amountConversionText");
        const wordsEl = $("amountWordsText");
        if (convEl) {
          convEl.textContent = "معادل: " + formatToman(toman) + "  |  " + formatRial(rial);
        }
        if (wordsEl) {
          if (toman > 0) {
            wordsEl.textContent = numberToPersianWords(toman) + " تومان";
          } else {
            wordsEl.textContent = "مبلغ را به تومان یا ریال وارد کنید";
          }
        }

        // Per-person share preview (handles 1 or multiple participants safely)
        const count = selectedSplitIds.size;
        const countEl = $("sharePreviewCount");
        const valEl = $("sharePreviewValue");
        const rialEl = $("sharePreviewRial");
        if (countEl) {
          countEl.textContent = toPersianDigits(count) + " نفر انتخاب شده";
        }
        if (toman > 0 && count > 0) {
          const perPersonToman = Math.round(toman / count);
          valEl.textContent = formatToman(perPersonToman);
          if (rialEl) rialEl.textContent = formatRial(perPersonToman * 10);
        } else {
          valEl.textContent = "۰ تومان";
          if (rialEl) rialEl.textContent = "۰ ریال";
        }
      }

      function renderReasonChips() {
        const wrap = $("reasonChips");
        wrap.innerHTML = REASON_CHIPS.map(
          (c) =>
            '<button type="button" class="chip" data-reason="' + escapeHtml(c.label) + '">' +
              c.icon + " " + escapeHtml(c.label) +
            "</button>"
        ).join("");

        wrap.querySelectorAll("[data-reason]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const val = btn.getAttribute("data-reason");
            $("expenseReasonInput").value = val;
            wrap.querySelectorAll(".chip").forEach((b) => b.classList.toggle("selected", b === btn));
          });
        });
      }

      function renderHistory() {
        const items = [
          ...appState.expenses.map((e) => ({ type: "expense", date: e.createdAt, data: e })),
          ...appState.settlements.map((s) => ({ type: "settlement", date: s.createdAt, data: s })),
        ].sort((a, b) => new Date(b.date) - new Date(a.date));

        $("historyCountBadge").textContent = toPersianDigits(items.length);
        const container = $("historyList");

        if (items.length === 0) {
          container.innerHTML =
            '<div class="empty-state">' +
              '<div class="empty-icon">🧾</div>' +
              '<div class="empty-title">هنوز تراکنشی ثبت نشده</div>' +
              '<div style="font-size:13px">اولین دنگ گروه را ثبت کنید تا حساب‌ها خودکار محاسبه شود.</div>' +
            "</div>";
          return;
        }

        const me = appState.currentUser;
        const isAdmin = Boolean(me && me.role === "admin");

        container.innerHTML = items
          .map((item) => {
            if (item.type === "expense") {
              const e = item.data;
              const payer = getMember(e.payerId);
              const splitNames = (e.splitAmong || [])
                .map((id) => getMember(id)?.name)
                .filter(Boolean)
                .join("، ");
              const status = e.status || "approved";
              let statusBadge = "";
              if (status === "pending") statusBadge = ' <span class="tag-pending">در انتظار تأیید</span>';
              else if (status === "rejected") statusBadge = ' <span class="tag-rejected">ردشده</span>';
              else statusBadge = ' <span class="tag-ai">✓ تأییدشده</span>';

              const isCreator = me && e.createdByUserId === me.id;
              const canDelete = isAdmin || (status === "pending" && isCreator);
              const actionHtml = canDelete
                ? '<button type="button" class="delete-mini" data-del-exp="' + escapeHtml(e.id) + '">حذف</button>'
                : '<span class="lock-badge" title="فقط مدیر گروه می‌تواند دنگ تأییدشده را حذف کند">🔒 قفل</span>';

              const creatorLine = e.createdByName
                ? " • ثبت: " + escapeHtml(e.createdByName)
                : "";
              return (
                '<div class="history-item">' +
                  renderAvatarHtml(payer, "sm") +
                  '<div class="history-body">' +
                    '<div class="history-title">' + escapeHtml(e.reason) + statusBadge + "</div>" +
                    '<div class="history-sub">پرداخت: <strong>' + escapeHtml(payer?.name || "نامشخص") + "</strong> • شریک‌ها: " + escapeHtml(splitNames) + creatorLine + "</div>" +
                    '<div class="history-sub" style="font-size:11px;color:var(--text-dim)">' + formatRelativeTime(e.createdAt) + "</div>" +
                  "</div>" +
                  '<div class="history-right">' +
                    '<div class="history-amount num" style="color:#f8fafc">' + formatToman(safeInt(e.amount)) + "</div>" +
                    actionHtml +
                  "</div>" +
                "</div>"
              );
            } else {
              const s = item.data;
              const fromM = getMember(s.fromId);
              const toM = getMember(s.toId);
              const badge = s.verifiedByAi
                ? '<span class="tag-ai">✨ تأیید هوشمند</span>'
                : '<span class="tag-manual">✓ تأیید دستی</span>';
              const refInfo = s.referenceNumber ? " • پیگیری: " + escapeHtml(s.referenceNumber) : "";
              const thumb = s.receiptThumb
                ? '<img src="' + escapeHtml(s.receiptThumb) + '" alt="رسید" style="width:44px;height:44px;border-radius:10px;object-fit:cover;margin-top:6px;border:1px solid var(--border)" />'
                : "";
              const stlAction = isAdmin
                ? '<button type="button" class="delete-mini" data-del-stl="' + escapeHtml(s.id) + '">لغو</button>'
                : '<span class="lock-badge">🔒 قفل</span>';
              return (
                '<div class="history-item" style="border-color:rgba(16,185,129,0.25)">' +
                  '<div class="avatar sm" style="background:rgba(16,185,129,0.18);color:#34d399">✓</div>' +
                  '<div class="history-body">' +
                    '<div class="history-title">تسویه ' + escapeHtml(fromM?.name || "؟") + " به " + escapeHtml(toM?.name || "؟") + " " + badge + "</div>" +
                    '<div class="history-sub">کد: <span class="ltr">' + escapeHtml(s.trackingCode || "") + "</span>" + refInfo + "</div>" +
                    '<div class="history-sub" style="font-size:11px;color:var(--text-dim)">' + formatRelativeTime(s.createdAt) + "</div>" +
                    thumb +
                  "</div>" +
                  '<div class="history-right">' +
                    '<div class="history-amount num" style="color:#34d399">' + formatToman(safeInt(s.amount)) + "</div>" +
                    stlAction +
                  "</div>" +
                "</div>"
              );
            }
          })
          .join("");

        container.querySelectorAll("[data-del-exp]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!requireLoginClient()) return;
            if (!confirm("این دنگ از تاریخچه حذف شود؟")) return;
            try {
              const res = await apiFetch("/api/expenses/" + encodeURIComponent(btn.getAttribute("data-del-exp")), {
                method: "DELETE",
              });
              applyState(res.state);
              showToast("دنگ حذف شد.");
            } catch (err) {
              showToast(err.message, true);
            }
          });
        });

        container.querySelectorAll("[data-del-stl]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!requireLoginClient()) return;
            if (!confirm("این تسویه لغو شود و بدهی برگردد؟")) return;
            try {
              const res = await apiFetch("/api/settlements/" + encodeURIComponent(btn.getAttribute("data-del-stl")), {
                method: "DELETE",
              });
              applyState(res.state);
              showToast("تسویه لغو شد.");
            } catch (err) {
              showToast(err.message, true);
            }
          });
        });
      }

      // ======================================================================
      // Member Profile Sheet
      // ======================================================================

      function openProfileSheet(memberId) {
        const m = getMember(memberId);
        if (!m) return;
        const bal = safeInt(appState.balances[m.id]);
        const paid = safeInt(appState.paidTotals[m.id]);
        const share = safeInt(appState.shareTotals[m.id]);

        let balLabel = "تسویه کامل (۰ تومان)";
        let balColor = "#94a3b8";
        if (bal > 0) {
          balLabel = "طلبکار: +" + formatToman(bal);
          balColor = "#34d399";
        } else if (bal < 0) {
          balLabel = "بدهکار: " + formatToman(Math.abs(bal));
          balColor = "#fda4af";
        }

        const memberDebt = appState.debts.find((d) => d.fromId === m.id);
        const bankName = detectBankName(m.cardNumber);
        const cardSection = m.cardNumber
          ? '<div class="copy-box">' +
              "<div>" +
                '<div class="copy-box-label">شماره کارت ' + (bankName ? "(" + escapeHtml(bankName) + ")" : "") + "</div>" +
                '<div class="copy-box-val num ltr">' + escapeHtml(formatCard(m.cardNumber)) + "</div>" +
              "</div>" +
              '<button type="button" class="copy-btn" id="profileCopyCardBtn">کپی کارت</button>' +
            "</div>"
          : '<div class="status-banner info">شماره کارت هنوز ثبت نشده. برای تسهیل کارت‌به‌کارت می‌توانید از دکمه ویرایش اضافه کنید.</div>';

        const memberHistory = [
          ...appState.expenses
            .filter((e) => e.payerId === m.id || (e.splitAmong || []).includes(m.id))
            .map((e) => ({ type: "expense", date: e.createdAt, data: e })),
          ...appState.settlements
            .filter((s) => s.fromId === m.id || s.toId === m.id)
            .map((s) => ({ type: "settlement", date: s.createdAt, data: s })),
        ].sort((a, b) => new Date(b.date) - new Date(a.date));

        const historyHtml = memberHistory.length
          ? memberHistory
              .slice(0, 20)
              .map((it) => {
                if (it.type === "expense") {
                  const e = it.data;
                  const isPayer = e.payerId === m.id;
                  const shareVal = Math.round(safeInt(e.amount) / Math.max(1, (e.splitAmong || []).length));
                  return (
                    '<div class="history-item" style="padding:11px">' +
                      '<div class="history-body">' +
                        '<div class="history-title" style="font-size:13px">' + escapeHtml(e.reason) + "</div>" +
                        '<div class="history-sub">' + (isPayer ? "پرداخت کرده" : "سهم در دنگ (" + formatToman(shareVal) + ")") + " • " + formatRelativeTime(e.createdAt) + "</div>" +
                      "</div>" +
                      '<div class="history-amount num" style="font-size:13px;color:' + (isPayer ? "#34d399" : "#cbd5e1") + '">' + formatToman(safeInt(e.amount)) + "</div>" +
                    "</div>"
                  );
                } else {
                  const s = it.data;
                  const sent = s.fromId === m.id;
                  const other = getMember(sent ? s.toId : s.fromId);
                  return (
                    '<div class="history-item" style="padding:11px;border-color:rgba(16,185,129,0.22)">' +
                      '<div class="history-body">' +
                        '<div class="history-title" style="font-size:13px">' + (sent ? "پرداخت به " : "دریافت از ") + escapeHtml(other?.name || "؟") + (s.verifiedByAi ? ' <span class="tag-ai">✨ AI</span>' : "") + "</div>" +
                        '<div class="history-sub">' + escapeHtml(s.trackingCode || "") + " • " + formatRelativeTime(s.createdAt) + "</div>" +
                      "</div>" +
                      '<div class="history-amount num" style="font-size:13px;color:#34d399">' + formatToman(safeInt(s.amount)) + "</div>" +
                    "</div>"
                  );
                }
              })
              .join("")
          : '<div style="text-align:center;font-size:13px;color:var(--text-dim);padding:14px">هنوز تراکنشی برای این عضو ثبت نشده است.</div>';

        $("profileDialogTitle").textContent = "پروفایل " + m.name;
        $("profileDialogBody").innerHTML =
          '<div style="display:flex;align-items:center;gap:14px">' +
            renderAvatarHtml(m, "lg") +
            '<div style="flex:1;min-width:0">' +
              '<div style="font-size:19px;font-weight:900">' + escapeHtml(m.name) + "</div>" +
              '<div class="num" style="font-size:14.5px;font-weight:800;color:' + balColor + ';margin-top:2px">' + balLabel + "</div>" +
              '<div style="font-size:12px;color:var(--text-muted);margin-top:4px">پرداختی: <span class="num">' + formatToman(paid) + '</span> • سهم: <span class="num">' + formatToman(share) + "</span></div>" +
            "</div>" +
          "</div>" +
          cardSection +
          '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">' +
            '<button type="button" class="btn-secondary" id="profileEditBtn">✏️ ویرایش پروفایل</button>' +
            '<button type="button" class="btn-secondary" id="profileAddDongBtn">➕ ثبت دنگ برای ' + escapeHtml(m.name) + "</button>" +
          "</div>" +
          (memberDebt
            ? '<button type="button" class="btn-primary" id="profileQuickSettleBtn" style="width:100%">💳 تسویه فوری بدهی (' + formatToman(safeInt(memberDebt.amount)) + ")</button>"
            : "") +
          '<div class="divider"></div>' +
          '<div style="font-size:13.5px;font-weight:800">تاریخچه تراکنش‌های ' + escapeHtml(m.name) + "</div>" +
          '<div class="history-list">' + historyHtml + "</div>";

        if ($("profileCopyCardBtn")) {
          $("profileCopyCardBtn").addEventListener("click", () => {
            copyText(m.cardNumber, "شماره کارت کپی شد ✓");
          });
        }
        $("profileEditBtn").addEventListener("click", async () => {
          await closeSheet($("profileDialog"));
          openMemberModal(m);
        });
        $("profileAddDongBtn").addEventListener("click", async () => {
          selectedPayerId = m.id;
          renderExpenseFormSelectors();
          await closeSheet($("profileDialog"));
          switchTab("add");
          $("expenseAmountInput").focus();
        });
        if ($("profileQuickSettleBtn") && memberDebt) {
          $("profileQuickSettleBtn").addEventListener("click", async () => {
            await closeSheet($("profileDialog"));
            openSettlementModal(memberDebt);
          });
        }

        $("profileDialog").showModal();
      }

      // ======================================================================
      // Add / Edit Member Modal
      // ======================================================================

      function updateAvatarPreview(name, color, avatarUrl) {
        const el = $("memberAvatarPreview");
        el.style.background = color || "#10b981";
        if (avatarUrl) {
          el.innerHTML = '<img src="' + escapeHtml(avatarUrl) + '" alt="پیش‌نمایش" />';
          $("removeAvatarBtn").style.display = "inline-flex";
        } else {
          el.textContent = (name || "؟").trim().charAt(0) || "؟";
          $("removeAvatarBtn").style.display = "none";
        }
      }

      function openMemberModal(member = null) {
        $("memberEditId").value = member ? member.id : "";
        $("memberDialogTitle").textContent = member ? "ویرایش پروفایل " + member.name : "افزودن عضو جدید";
        $("memberNameInput").value = member ? member.name : "";
        $("memberCardInput").value = member && member.cardNumber ? formatCard(member.cardNumber) : "";
        $("detectedBankBadge").textContent = member ? detectBankName(member.cardNumber) : "";
        $("memberAvatarInput").value = "";
        pendingAvatarBase64 = member ? member.avatar || "" : "";
        updateAvatarPreview(member?.name || "؟", member?.color || "#10b981", pendingAvatarBase64);

        const delBtn = $("deleteMemberBtn");
        delBtn.style.display = member ? "inline-flex" : "none";
        $("memberDialog").showModal();
      }

      // ======================================================================
      // Settlement & AI Receipt Proof Modal ("کارت‌به‌کارت")
      // ======================================================================

      function openSettlementModal(debt) {
        const fromM = getMember(debt.fromId);
        const toM = getMember(debt.toId);
        if (!fromM || !toM) return;

        const trackingCode = randomTrackingCode();
        activeSettlement = { ...debt, trackingCode };
        receiptFullBase64 = "";
        receiptThumbBase64 = "";

        const bankName = detectBankName(toM.cardNumber);
        const cardHtml = toM.cardNumber
          ? '<div class="copy-box">' +
              "<div>" +
                '<div class="copy-box-label">شماره کارت مقصد (' + escapeHtml(toM.name) + (bankName ? " - " + escapeHtml(bankName) : "") + ")</div>" +
                '<div class="copy-box-val num ltr">' + escapeHtml(formatCard(toM.cardNumber)) + "</div>" +
              "</div>" +
              '<button type="button" class="copy-btn" id="settleCopyCardBtn">کپی کارت</button>' +
            "</div>"
          : '<div class="status-banner warn" style="display:flex;align-items:center;justify-content:space-between;gap:10px">' +
              "<span>شماره کارت " + escapeHtml(toM.name) + " ثبت نشده است.</span>" +
              '<button type="button" class="copy-btn" id="settleAddCardBtn">ثبت کارت</button>' +
            "</div>";

        const aiSectionNote = appState.aiEnabled
          ? '<div class="status-banner info">اسکرین‌شات رسید کارت‌به‌کارت را آپلود کنید تا هوش مصنوعی <strong>Gemini</strong> مبلغ، وضعیت موفق، کارت مقصد و تکراری نبودن شماره پیگیری را بررسی کرده و بدهی را خودکار صفر کند.</div>'
          : '<div class="status-banner warn">کلید <code>GEMINI_API_KEY</code> روی سرور تنظیم نشده است. می‌توانید رسید را برای بایگانی آپلود کنید و با <strong>«تأیید دستی گیرنده»</strong> بدهی را صفر کنید.</div>';

        $("settleDialogTitle").textContent = "کارت‌به‌کارت به " + toM.name;
        $("settleDialogBody").innerHTML =
          '<div class="debt-flow" style="padding:10px 14px;border-radius:16px;background:rgba(255,255,255,0.04);border:1px solid var(--border)">' +
            '<div class="debt-parties">' +
              renderAvatarHtml(fromM, "sm") +
              '<span class="debt-name">' + escapeHtml(fromM.name) + "</span>" +
              '<span class="debt-arrow">←</span>' +
              renderAvatarHtml(toM, "sm") +
              '<span class="debt-name">' + escapeHtml(toM.name) + "</span>" +
            "</div>" +
            '<span class="ltr" style="font-size:12px;font-weight:800;color:#67e8f9">' + escapeHtml(trackingCode) + "</span>" +
          "</div>" +
          cardHtml +
          '<div class="copy-box">' +
            "<div>" +
              '<div class="copy-box-label">مبلغ به تومان</div>' +
              '<div class="copy-box-val num" style="color:#6ee7b7">' + formatToman(safeInt(debt.amount)) + "</div>" +
            "</div>" +
            '<button type="button" class="copy-btn" id="settleCopyTomanBtn">کپی تومان</button>' +
          "</div>" +
          '<div class="copy-box">' +
            "<div>" +
              '<div class="copy-box-label">مبلغ به ریال (برای اپ‌های بانکی)</div>' +
              '<div class="copy-box-val num" style="color:#67e8f9">' + formatRial(safeInt(debt.amount) * 10) + "</div>" +
            "</div>" +
            '<button type="button" class="copy-btn" id="settleCopyRialBtn">کپی ریال</button>' +
          "</div>" +
          '<div class="copy-box">' +
            "<div>" +
              '<div class="copy-box-label">کد رهگیری دنگ (اختیاری در شرح انتقال)</div>' +
              '<div class="copy-box-val ltr">' + escapeHtml(trackingCode) + "</div>" +
            "</div>" +
            '<button type="button" class="copy-btn" id="settleCopyCodeBtn">کپی کد</button>' +
          "</div>" +
          '<div class="divider"></div>' +
          '<div style="font-size:14px;font-weight:800">اثبات پرداخت هوشمند (آپلود رسید)</div>' +
          aiSectionNote +
          '<div class="upload-zone" id="receiptUploadZone">' +
            '<div style="font-size:26px;margin-bottom:4px">📸</div>' +
            '<div style="font-size:13.5px;font-weight:800" id="receiptUploadLabel">انتخاب اسکرین‌شات رسید کارت‌به‌کارت</div>' +
            '<div style="font-size:11.5px;color:var(--text-muted)">فرمت‌های JPG / PNG / WebP</div>' +
            '<input type="file" id="receiptFileInput" accept="image/*" />' +
            '<img id="receiptPreviewImg" class="receipt-preview" style="display:none" alt="پیش‌نمایش رسید" />' +
          "</div>" +
          '<div id="receiptVerifyFeedback" style="display:none"></div>' +
          (appState.aiEnabled
            ? '<button type="button" class="btn-primary" id="verifyAiBtn" style="width:100%" disabled>✨ بررسی هوشمند رسید و صفر کردن بدهی</button>' +
              '<button type="button" class="btn-secondary" id="manualSettleBtn" style="width:100%">✓ تأیید دستی گیرنده (نقدی / بدون هوش مصنوعی)</button>'
            : '<button type="button" class="btn-primary" id="manualSettleBtn" style="width:100%">✓ تأیید دستی گیرنده و صفر کردن بدهی</button>');

        if ($("settleCopyCardBtn")) {
          $("settleCopyCardBtn").addEventListener("click", () => copyText(toM.cardNumber, "شماره کارت کپی شد ✓"));
        }
        if ($("settleAddCardBtn")) {
          $("settleAddCardBtn").addEventListener("click", async () => {
            await closeSheet($("settleDialog"));
            openMemberModal(toM);
          });
        }
        $("settleCopyTomanBtn").addEventListener("click", () =>
          copyText(String(safeInt(debt.amount)), "مبلغ به تومان کپی شد ✓")
        );
        $("settleCopyRialBtn").addEventListener("click", () =>
          copyText(String(safeInt(debt.amount) * 10), "مبلغ به ریال کپی شد ✓")
        );
        $("settleCopyCodeBtn").addEventListener("click", () => copyText(trackingCode, "کد رهگیری کپی شد ✓"));

        $("receiptFileInput").addEventListener("change", async (e) => {
          const file = e.target.files?.[0];
          if (!file) return;
          try {
            $("receiptUploadLabel").textContent = "در حال آماده‌سازی تصویر...";
            const [fullImg, thumbImg] = await Promise.all([
              compressImageFile(file, { maxSize: 1280, squareCrop: false, quality: 0.82, preferWebP: false }),
              compressImageFile(file, { maxSize: 150, squareCrop: true, quality: 0.72, preferWebP: true }),
            ]);
            receiptFullBase64 = fullImg;
            receiptThumbBase64 = thumbImg;
            const preview = $("receiptPreviewImg");
            preview.src = fullImg;
            preview.style.display = "block";
            $("receiptUploadLabel").textContent = "رسید آماده بررسی است ✓ (برای تغییر کلیک کنید)";
            $("receiptVerifyFeedback").style.display = "none";
            if ($("verifyAiBtn")) $("verifyAiBtn").disabled = false;
          } catch (err) {
            showToast(err.message, true);
          }
        });

        if ($("verifyAiBtn")) {
          $("verifyAiBtn").addEventListener("click", submitAiReceiptVerification);
        }
        $("manualSettleBtn").addEventListener("click", submitManualSettlement);

        $("settleDialog").showModal();
      }

      async function submitAiReceiptVerification() {
        if (!requireLoginClient("برای ارسال رسید و بررسی هوشمند وارد شوید.")) return;
        if (!activeSettlement || !receiptFullBase64) return;
        const btn = $("verifyAiBtn");
        const fb = $("receiptVerifyFeedback");
        btn.disabled = true;
        btn.innerHTML = '<span class="spin"></span> در حال بررسی رسید با Gemini...';
        fb.style.display = "none";

        try {
          const res = await apiFetch("/api/verify-receipt", {
            method: "POST",
            body: JSON.stringify({
              fromId: activeSettlement.fromId,
              toId: activeSettlement.toId,
              expectedAmount: activeSettlement.amount,
              trackingCode: activeSettlement.trackingCode,
              imageBase64: receiptFullBase64,
              receiptThumb: receiptThumbBase64,
            }),
          });

          if (res.verified) {
            applyState(res.state);
            await closeSheet($("settleDialog"));
            const refStr = res.aiDetails?.referenceNumber ? " (پیگیری: " + res.aiDetails.referenceNumber + ")" : "";
            const modelStr = res.modelUsed ? " [" + res.modelUsed + "]" : "";
            triggerCelebration("رسید تأیید و بدهی صفر شد! 🎉", (res.message || "پرداخت با هوش مصنوعی تأیید شد.") + refStr + modelStr);
          } else {
            fb.className = "status-banner " + (res.mode === "manual_fallback" ? "warn" : "error");
            fb.textContent = (res.message || "رسید تأیید نشد.") + (res.code ? " (" + res.code + ")" : "");
            fb.style.display = "block";
          }
        } catch (err) {
          fb.className = "status-banner error";
          fb.textContent = err.message || "خطا در بررسی رسید.";
          fb.style.display = "block";
        } finally {
          btn.disabled = false;
          btn.innerHTML = "✨ بررسی هوشمند رسید و صفر کردن بدهی";
        }
      }

      async function submitManualSettlement() {
        if (!requireLoginClient("برای تأیید دستی تسویه وارد شوید.")) return;
        if (!activeSettlement) return;
        const btn = $("manualSettleBtn");
        btn.disabled = true;
        btn.innerHTML = '<span class="spin"></span> در حال ثبت تسویه...';
        try {
          const res = await apiFetch("/api/settle", {
            method: "POST",
            body: JSON.stringify({
              fromId: activeSettlement.fromId,
              toId: activeSettlement.toId,
              amount: activeSettlement.amount,
              trackingCode: activeSettlement.trackingCode,
              receiptThumb: receiptThumbBase64 || "",
              note: "تأیید دستی گیرنده",
            }),
          });
          applyState(res.state);
          await closeSheet($("settleDialog"));
          triggerCelebration("بدهی صفر شد! 🎉", "تسویه با تأیید دستی در تاریخچه ثبت شد.");
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
        }
      }

      // ======================================================================
      // Copy Group Summary Report (Telegram / WhatsApp)
      // ======================================================================

      function copyGroupReport() {
        const lines = [];
        lines.push("📊 *گزارش دُنگ گروهی*");
        lines.push("💰 جمع کل هزینه‌ها: " + formatToman(safeInt(appState.totalSpent)));
        lines.push("");
        lines.push("👥 *وضعیت اعضا:*");
        for (const m of appState.members) {
          const b = safeInt(appState.balances[m.id]);
          if (b > 0) {
            lines.push("🟢 " + m.name + ": طلبکار " + formatToman(b));
          } else if (b < 0) {
            lines.push("🔴 " + m.name + ": بدهکار " + formatToman(Math.abs(b)));
          } else {
            lines.push("⚪ " + m.name + ": تسویه (۰ تومان)");
          }
        }
        lines.push("");
        if (appState.debts.length === 0) {
          lines.push("🎉 همه حساب‌ها تسویه است!");
        } else {
          lines.push("💸 *لیست تسویه هوشمند (کی به کی بده):*");
          for (const d of appState.debts) {
            const fromM = getMember(d.fromId);
            const toM = getMember(d.toId);
            if (!fromM || !toM) continue;
            const amt = safeInt(d.amount);
            const cardPart = toM.cardNumber ? " (کارت: " + formatCard(toM.cardNumber) + ")" : "";
            lines.push(
              "• " + fromM.name + " ⬅️ " + toM.name + ": *" + formatToman(amt) + "* (" + formatRial(amt * 10) + ")" + cardPart
            );
          }
        }
        copyText(lines.join("\\n"), "گزارش گروهی برای تلگرام/واتساپ کپی شد 📋");
      }

      // ======================================================================
      // Tabs & Event Listeners
      // ======================================================================

      function switchTab(tabName) {
        document.querySelectorAll(".tab-btn").forEach((btn) => {
          const active = btn.getAttribute("data-tab") === tabName;
          btn.classList.toggle("active", active);
          btn.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".tab-panel").forEach((panel) => {
          panel.classList.toggle("active", panel.id === "panel-" + tabName);
        });
      }

      function bindEvents() {
        document.querySelectorAll(".tab-btn").forEach((btn) => {
          btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
        });

        $("refreshBtn").addEventListener("click", fetchState);
        $("copyReportBtn").addEventListener("click", copyGroupReport);
        $("copyReportBtn2").addEventListener("click", copyGroupReport);

        $("quickAddDongBtn").addEventListener("click", () => {
          switchTab("add");
          $("expenseAmountInput").focus();
        });

        $("openAddMemberBtn").addEventListener("click", () => {
          if (!requireLoginClient()) return;
          openMemberModal(null);
        });
        $("addMemberInlineBtn").addEventListener("click", () => {
          if (!requireLoginClient()) return;
          openMemberModal(null);
        });

        $("celebrationCloseBtn").addEventListener("click", () => {
          $("celebrationOverlay").classList.remove("show");
        });
        $("celebrationOverlay").addEventListener("click", (e) => {
          if (e.target === $("celebrationOverlay")) {
            $("celebrationOverlay").classList.remove("show");
          }
        });

        // Unit toggle (تومان | ریال) — keeps internal storage strictly in Toman
        document.querySelectorAll("[data-unit]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const nextUnit = btn.getAttribute("data-unit");
            if (nextUnit === amountUnit) return;
            const currentVal = parseCleanNumber($("expenseAmountInput").value);
            if (currentVal > 0) {
              const converted = nextUnit === "rial" ? currentVal * 10 : Math.round(currentVal / 10);
              $("expenseAmountInput").value = converted > 0 ? formatAsciiWithCommas(converted) : "";
            }
            amountUnit = nextUnit;
            document.querySelectorAll("[data-unit]").forEach((b) => {
              const active = b.getAttribute("data-unit") === amountUnit;
              b.classList.toggle("active", active);
              b.setAttribute("aria-pressed", active ? "true" : "false");
            });
            $("amountUnitSuffix").textContent = amountUnit === "rial" ? "ریال" : "تومان";
            $("amountFieldLabel").textContent = amountUnit === "rial" ? "مبلغ کل (ریال)" : "مبلغ کل (تومان)";
            $("expenseAmountInput").placeholder = amountUnit === "rial" ? "مثلاً ۲,۵۰۰,۰۰۰" : "مثلاً ۲۵۰,۰۰۰";
            updateSharePreview();
          });
        });

        // Live 3-digit comma formatting on expense amount input with smooth cursor preservation
        $("expenseAmountInput").addEventListener("input", (e) => {
          const input = e.target;
          const prevVal = input.value;
          const selStart = input.selectionStart ?? prevVal.length;
          const digitsBeforeCaret = toEnglishDigits(prevVal.slice(0, selStart)).replace(/\\D/g, "").length;

          const num = parseCleanNumber(prevVal);
          const formatted = num > 0 ? formatAsciiWithCommas(num) : "";
          input.value = formatted;

          if (formatted && typeof input.setSelectionRange === "function") {
            let newPos = 0;
            let seenDigits = 0;
            while (newPos < formatted.length && seenDigits < digitsBeforeCaret) {
              if (/[0-9]/.test(formatted[newPos])) seenDigits++;
              newPos++;
            }
            try {
              input.setSelectionRange(newPos, newPos);
            } catch {}
          }
          updateSharePreview();
        });

        // Quick amount chips (never NaN, works stacked in either Toman or Rial mode)
        $("quickAmountChips").querySelectorAll("[data-add]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const current = parseCleanNumber($("expenseAmountInput").value);
            const delta = parseCleanNumber(btn.getAttribute("data-add"));
            const next = current + delta;
            $("expenseAmountInput").value = next > 0 ? formatAsciiWithCommas(next) : "";
            updateSharePreview();
          });
        });

        // Toggle all split members
        $("toggleAllSplitBtn").addEventListener("click", () => {
          if (selectedSplitIds.size === appState.members.length) {
            selectedSplitIds.clear();
          } else {
            appState.members.forEach((m) => selectedSplitIds.add(m.id));
          }
          renderExpenseFormSelectors();
        });

        // Submit Expense (always stores Toman in DONG_KV)
        $("expenseForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          if (!requireLoginClient("برای ثبت دنگ وارد حساب کاربری شوید.")) return;
          const amount = getEnteredAmountToman();
          if (!Number.isFinite(amount) || amount <= 0) {
            showToast("لطفاً مبلغ معتبر وارد کنید.", true);
            $("expenseAmountInput").focus();
            return;
          }
          if (!selectedPayerId) {
            showToast("پرداخت‌کننده را انتخاب کنید.", true);
            return;
          }
          if (selectedSplitIds.size === 0) {
            showToast("حداقل یک نفر باید در دنگ شریک باشد.", true);
            return;
          }
          const btn = $("submitExpenseBtn");
          btn.disabled = true;
          btn.innerHTML = '<span class="spin"></span> در حال ثبت...';
          try {
            const res = await apiFetch("/api/expenses", {
              method: "POST",
              body: JSON.stringify({
                payerId: selectedPayerId,
                amount,
                splitAmong: [...selectedSplitIds],
                reason: $("expenseReasonInput").value.trim() || "متفرقه",
              }),
            });
            applyState(res.state);
            $("expenseAmountInput").value = "";
            $("expenseReasonInput").value = "";
            $("reasonChips").querySelectorAll(".chip").forEach((c) => c.classList.remove("selected"));
            updateSharePreview();
            showToast("دنگ (" + formatToman(amount) + ") با موفقیت ثبت شد ✅");
            switchTab("settlements");
          } catch (err) {
            showToast(err.message, true);
          } finally {
            btn.disabled = false;
            btn.innerHTML = "<span>✅</span><span>ثبت دنگ و بروزرسانی حساب‌ها</span>";
          }
        });

        // Member card live formatting + bank detection
        $("memberCardInput").addEventListener("input", (e) => {
          const clean = toEnglishDigits(e.target.value).replace(/\\D/g, "").slice(0, 16);
          e.target.value = formatCard(clean);
          $("detectedBankBadge").textContent = detectBankName(clean);
        });

        $("memberNameInput").addEventListener("input", (e) => {
          if (!pendingAvatarBase64) {
            updateAvatarPreview(e.target.value || "؟", null, "");
          }
        });

        // Client-side 150x150 avatar compression via <canvas>
        $("memberAvatarInput").addEventListener("change", async (e) => {
          const file = e.target.files?.[0];
          if (!file) return;
          try {
            const compressed = await compressImageFile(file, {
              maxSize: 150,
              squareCrop: true,
              quality: 0.78,
              preferWebP: true,
            });
            pendingAvatarBase64 = compressed;
            updateAvatarPreview($("memberNameInput").value, null, compressed);
            showToast("عکس پروفایل فشرده و آماده ذخیره شد ✓");
          } catch (err) {
            showToast(err.message, true);
          }
        });

        $("removeAvatarBtn").addEventListener("click", () => {
          pendingAvatarBase64 = "";
          $("memberAvatarInput").value = "";
          updateAvatarPreview($("memberNameInput").value || "؟", null, "");
        });

        // Save Member (Add / Edit)
        $("memberForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          if (!requireLoginClient("برای ویرایش یا افزودن عضو وارد شوید.")) return;
          const editId = $("memberEditId").value;
          const name = $("memberNameInput").value.trim();
          const cardNumber = toEnglishDigits($("memberCardInput").value).replace(/\\D/g, "");
          if (!name) {
            showToast("نام عضو را وارد کنید.", true);
            return;
          }
          if (cardNumber && cardNumber.length !== 16) {
            showToast("شماره کارت باید دقیقاً ۱۶ رقم باشد.", true);
            return;
          }
          const btn = $("saveMemberBtn");
          btn.disabled = true;
          try {
            const res = editId
              ? await apiFetch("/api/members/" + encodeURIComponent(editId), {
                  method: "PUT",
                  body: JSON.stringify({ name, cardNumber, avatar: pendingAvatarBase64 }),
                })
              : await apiFetch("/api/members", {
                  method: "POST",
                  body: JSON.stringify({ name, cardNumber, avatar: pendingAvatarBase64 }),
                });
            applyState(res.state);
            if (!editId && res.member?.id) {
              selectedSplitIds.add(res.member.id);
              renderExpenseFormSelectors();
            }
            await closeSheet($("memberDialog"));
            showToast(editId ? "پروفایل بروزرسانی شد ✓" : "عضو جدید اضافه شد 🎉");
          } catch (err) {
            showToast(err.message, true);
          } finally {
            btn.disabled = false;
          }
        });

        // Delete Member
        $("deleteMemberBtn").addEventListener("click", async () => {
          if (!requireLoginClient()) return;
          const editId = $("memberEditId").value;
          if (!editId) return;
          if (!confirm("آیا از حذف این عضو مطمئن هستید؟")) return;
          try {
            const res = await apiFetch("/api/members/" + encodeURIComponent(editId), {
              method: "DELETE",
            });
            applyState(res.state);
            await closeSheet($("memberDialog"));
            showToast("عضو حذف شد.");
          } catch (err) {
            showToast(err.message, true);
          }
        });

        // Auth Dialog Tabs & Card Formatting
        $("authTabLogin").addEventListener("click", () => setAuthMode("login"));
        $("authTabRegister").addEventListener("click", () => setAuthMode("register"));
        $("authCardInput").addEventListener("input", (e) => {
          const clean = toEnglishDigits(e.target.value).replace(/\\D/g, "").slice(0, 16);
          e.target.value = formatCard(clean);
        });

        // Login / Register Submit
        $("authForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          const errBox = $("authErrorBox");
          errBox.style.display = "none";

          const username = $("authUsernameInput").value.trim();
          const password = $("authPasswordInput").value;
          if (!username || !password) {
            errBox.textContent = "نام کاربری و رمز عبور را وارد کنید.";
            errBox.style.display = "block";
            return;
          }

          const btn = $("authSubmitBtn");
          btn.disabled = true;
          try {
            if (authMode === "register") {
              const displayName = $("authDisplayNameInput").value.trim();
              if (!displayName) {
                errBox.textContent = "نام نمایشی الزامی است.";
                errBox.style.display = "block";
                return;
              }
              const cardNumber = toEnglishDigits($("authCardInput").value).replace(/\\D/g, "");
              const claimMemberId = $("authClaimMemberSelect").value || "";
              const res = await apiFetch("/api/auth/register", {
                method: "POST",
                body: JSON.stringify({ username, displayName, password, cardNumber, claimMemberId }),
              });
              if (res.token) setStoredToken(res.token);
              applyState(res.state);
              await closeSheet($("authDialog"));
              showToast("خوش آمدید " + (res.user?.displayName || "") + "! 🎉");
            } else {
              const res = await apiFetch("/api/auth/login", {
                method: "POST",
                body: JSON.stringify({ username, password }),
              });
              if (res.token) setStoredToken(res.token);
              applyState(res.state);
              await closeSheet($("authDialog"));
              showToast("ورود موفق ✓ خوش آمدید " + (res.user?.displayName || ""));
            }
            $("authPasswordInput").value = "";
          } catch (err) {
            errBox.textContent = err.message || "خطا در ورود به حساب کاربری.";
            errBox.style.display = "block";
          } finally {
            btn.disabled = false;
          }
        });
      }

      // Initialize
      setupDialogs();
      renderReasonChips();
      bindEvents();
      fetchState();

      // Gentle background sync every 30s when tab is visible
      setInterval(() => {
        if (document.visibilityState === "visible" && !document.querySelector("dialog[open]")) {
          fetchState();
        }
      }, 30000);
    })();
  </script>
</body>
</html>`;
}

// ============================================================================
// Worker Entrypoint
// ============================================================================

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
          },
        });
      }
      return handleApi(request, env, url);
    }

    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(renderHtml(), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    return new Response("Not Found", { status: 404 });
  },
};
