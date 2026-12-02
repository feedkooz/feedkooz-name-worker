import { createRemoteJWKSet, jwtVerify } from "jose";

const GOOGLE_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")
);

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const FIRESTORE_SCOPE = "https://www.googleapis.com/auth/datastore";

// In-memory cache per Worker isolate (refreshed cleanly when needed)
let cachedOAuthToken = { token: "", expiresAt: 0 };
const rateLimitStore = new Map();

// Substitution map to prevent simple character bypasses like @->a, 3->e, 1->i, 0->o, $->s
const SUBSTITUTION_MAP = {
  "@": "a",
  "4": "a",
  "8": "b",
  "(": "c",
  "3": "e",
  "6": "g",
  "1": "i",
  "!": "i",
  "|": "i",
  "0": "o",
  "5": "s",
  "$": "s",
  "7": "t",
  "+": "t",
  "2": "z"
};

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders
    }
  });
}

function getCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowedList = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  if (!origin || !allowedList.includes(origin)) {
    return { allowed: false, headers: {} };
  }

  return {
    allowed: true,
    headers: {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    }
  };
}

function checkRateLimit(key, maxRequests, windowSec) {
  const now = Date.now();
  const windowMs = windowSec * 1000;
  const entry = rateLimitStore.get(key);

  if (!entry || now > entry.resetAt) {
    rateLimitStore.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }

  if (entry.count >= maxRequests) {
    return false;
  }

  entry.count += 1;
  return true;
}

// Base64URL helper for Service Account JWT signing
function toBase64Url(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToArrayBuffer(pem) {
  const cleaned = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(cleaned);
  const buffer = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    buffer[i] = binary.charCodeAt(i);
  }
  return buffer.buffer;
}

async function getServiceAccountAccessToken(env) {
  const nowSec = Math.floor(Date.now() / 1000);
  if (cachedOAuthToken.token && cachedOAuthToken.expiresAt - 60 > nowSec) {
    return cachedOAuthToken.token;
  }

  const clientEmail = env.GOOGLE_SERVICE_ACCOUNT_EMAIL;
  const privateKeyPem = env.GOOGLE_PRIVATE_KEY;

  if (!clientEmail || !privateKeyPem) {
    throw new Error("MISSING_SERVICE_ACCOUNT_CONFIG");
  }

  const header = toBase64Url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claimSet = toBase64Url(
    JSON.stringify({
      iss: clientEmail,
      sub: clientEmail,
      aud: TOKEN_URL,
      iat: nowSec,
      exp: nowSec + 3600,
      scope: FIRESTORE_SCOPE
    })
  );

  const signingInput = `${header}.${claimSet}`;
  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privateKeyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(signingInput)
  );

  const assertion = `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;

  const body = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion
  });

  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString()
  });

  if (!res.ok) {
    throw new Error("OAUTH_TOKEN_EXCHANGE_FAILED");
  }

  const data = await res.json();
  cachedOAuthToken = {
    token: data.access_token,
    expiresAt: nowSec + (data.expires_in || 3600)
  };

  return cachedOAuthToken.token;
}

async function verifyFirebaseIdToken(authHeader, projectId) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return { ok: false, reason: "MISSING_BEARER_TOKEN" };
  }

  const idToken = authHeader.slice(7).trim();
  if (!idToken || idToken.length > 4096) {
    return { ok: false, reason: "MALFORMED_TOKEN" };
  }

  try {
    const { payload } = await jwtVerify(idToken, GOOGLE_JWKS, {
      issuer: `https://securetoken.google.com/${projectId}`,
      audience: projectId
    });

    const uid = typeof payload.sub === "string" ? payload.sub.trim() : "";
    if (!uid || uid.length > 128) {
      return { ok: false, reason: "INVALID_SUBJECT" };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
      return { ok: false, reason: "TOKEN_EXPIRED" };
    }
    if (typeof payload.iat !== "number" || payload.iat > nowSec + 60) {
      return { ok: false, reason: "INVALID_IAT" };
    }

    return {
      ok: true,
      uid,
      emailVerified: payload.email_verified === true,
      authTime: typeof payload.auth_time === "number" ? payload.auth_time : 0
    };
  } catch {
    return { ok: false, reason: "SIGNATURE_OR_CLAIM_FAILED" };
  }
}

function firestoreBaseUrl(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents`;
}

function extractFirestoreString(fields, fieldName) {
  const val = fields?.[fieldName];
  if (!val || typeof val !== "object") return undefined;
  if (typeof val.stringValue === "string") return val.stringValue;
  return undefined;
}

function extractFirestoreBoolean(fields, fieldName) {
  const val = fields?.[fieldName];
  if (!val || typeof val !== "object") return undefined;
  if (typeof val.booleanValue === "boolean") return val.booleanValue;
  return undefined;
}

async function getUserDocument(projectId, accessToken, uid) {
  const url = `${firestoreBaseUrl(projectId)}/users/${encodeURIComponent(uid)}`;
  const res = await fetch(url, {
    method: "GET",
    headers: { Authorization: `Bearer ${accessToken}` }
  });

  if (res.status === 404) {
    return { exists: false, doc: null, updateTime: null };
  }

  if (!res.ok) {
    throw new Error(`USER_READ_FAILED_${res.status}`);
  }

  const doc = await res.json();
  return {
    exists: true,
    doc,
    updateTime: doc.updateTime || null
  };
}

// Reads EVERY document across ALL pages of the `block` collection
async function readAllBlockCollectionEntries(projectId, accessToken) {
  const entries = [];
  let pageToken = "";

  do {
    const params = new URLSearchParams({ pageSize: "300" });
    if (pageToken) {
      params.set("pageToken", pageToken);
    }

    const url = `${firestoreBaseUrl(projectId)}/block?${params.toString()}`;
    const res = await fetch(url, {
      method: "GET",
      headers: { Authorization: `Bearer ${accessToken}` }
    });

    if (!res.ok) {
      throw new Error(`BLOCK_COLLECTION_READ_FAILED_${res.status}`);
    }

    const data = await res.json();
    const docs = Array.isArray(data.documents) ? data.documents : [];

    for (const doc of docs) {
      if (!doc || typeof doc !== "object") continue;
      const docNameParts = typeof doc.name === "string" ? doc.name.split("/") : [];
      const docId = docNameParts[docNameParts.length - 1] || "";
      const fields = doc.fields && typeof doc.fields === "object" ? doc.fields : {};

      // Inspect common/explicit fields safely without assuming single field name
      const candidateKeys = ["word", "blockedWord", "phrase", "blockedPhrase", "term", "value", "text", "name"];
      const foundStrings = [];

      for (const key of candidateKeys) {
        const val = extractFirestoreString(fields, key);
        if (typeof val === "string" && val.trim().length > 0) {
          foundStrings.push(val.trim());
        }
      }

      // Also check any stringValue field in the document so no block word is missed
      for (const [k, v] of Object.entries(fields)) {
        if (candidateKeys.includes(k)) continue;
        if (v && typeof v.stringValue === "string" && v.stringValue.trim().length > 0) {
          foundStrings.push(v.stringValue.trim());
        }
      }

      for (const rawTerm of foundStrings) {
        entries.push({
          docId,
          raw: rawTerm,
          isPhrase: /\s+/.test(rawTerm.trim())
        });
      }
    }

    pageToken = typeof data.nextPageToken === "string" ? data.nextPageToken : "";
  } while (pageToken);

  return entries;
}

// Unicode-aware Emoji Removal covering Extended Pictographic, VS15/VS16, ZWJ,
// Skin Tone Modifiers, Regional Indicators, Keycaps, and Tag Sequences.
const EMOJI_SEQUENCE_REGEX = new RegExp(
  [
    // Tag sequences (e.g., flags/subdivisions starting with black flag + tag chars + cancel tag)
    "[\\u{1F3F4}][\\u{E0020}-\\u{E007E}]*[\\u{E007F}]",
    // Regional indicator pairs (country flags)
    "[\\u{1F1E6}-\\u{1F1FF}]{2}",
    // Keycap sequences
    "[\\u0023-\\u0039]\\uFE0F?\\u20E3",
    // ZWJ sequences of Extended_Pictographic + modifiers/variation selectors
    "(?:\\p{Extended_Pictographic}[\\u{1F3FB}-\\u{1F3FF}\\uFE0E\\uFE0F]*)(?:\\u200D(?:\\p{Extended_Pictographic}[\\u{1F3FB}-\\u{1F3FF}\\uFE0E\\uFE0F]*))+",
    // Standalone Extended_Pictographic with optional skin tone / variation selectors
    "\\p{Extended_Pictographic}[\\u{1F3FB}-\\u{1F3FF}\\uFE0E\\uFE0F]*",
    // Standalone skin tone modifiers, variation selectors, or stray ZWJ
    "[\\u{1F3FB}-\\u{1F3FF}\\uFE0E\\uFE0F\\u200D]"
  ].join("|"),
  "gu"
);

function removeEmojis(input) {
  const before = input;
  const cleaned = input.replace(EMOJI_SEQUENCE_REGEX, "");
  return {
    text: cleaned,
    removedEmoji: cleaned !== before
  };
}

// Strip invalid/invisible control characters (C0/C1 except standard space)
function stripControlChars(input) {
  return input.replace(/[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200D\uFEFF]/g, "");
}

function normalizeText(input) {
  return stripControlChars(input)
    .normalize("NFKC")
    .replace(/\s+/g, " ")
    .trim();
}

function normalizeForComparison(input) {
  return input
    .normalize("NFKC")
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

function applyCharacterSubstitutions(text) {
  let out = "";
  for (const ch of text) {
    out += SUBSTITUTION_MAP[ch] || ch;
  }
  return out;
}

// Punctuation-aware word tokenizer preserving Unicode letters/numbers
function tokenizeWords(normalizedLowerText) {
  const matches = normalizedLowerText.match(/[\p{L}\p{N}]+(?:['’\-][\p{L}\p{N}]+)*/gu);
  return matches ? matches : [];
}

function findBlockedWords(sanitizedName, blockEntries) {
  const matched = [];
  const seenNormalized = new Set();

  const normName = normalizeForComparison(sanitizedName);
  const subName = applyCharacterSubstitutions(normName);

  const nameTokens = tokenizeWords(normName);
  const subTokens = tokenizeWords(subName);

  // Also build a punctuation-stripped continuous/spaced string for phrase & boundary checks
  const cleanedPhraseTarget = normName
    .replace(/[^\p{L}\p{N}\s]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();

  const subPhraseTarget = subName
    .replace(/[^\p{L}\p{N}\s]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();

  for (const entry of blockEntries) {
    const normTerm = normalizeForComparison(entry.raw);
    if (!normTerm) continue;

    const subTerm = applyCharacterSubstitutions(normTerm);
    const termTokens = tokenizeWords(normTerm);
    if (termTokens.length === 0) continue;

    let isMatch = false;

    if (entry.isPhrase || termTokens.length > 1) {
      const normalizedPhrase = termTokens.join(" ");
      const subPhrase = tokenizeWords(subTerm).join(" ");
      const escapedNormPhrase = normalizedPhrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const escapedSubPhrase = subPhrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

      const phraseRegex = new RegExp(`(?:^|\\s)${escapedNormPhrase}(?:$|\\s)`, "u");
      const subPhraseRegex = new RegExp(`(?:^|\\s)${escapedSubPhrase}(?:$|\\s)`, "u");

      if (phraseRegex.test(cleanedPhraseTarget) || subPhraseRegex.test(subPhraseTarget)) {
        isMatch = true;
      }
    } else {
      // Single-word check: exact word token match (case-insensitive) + substitution token match.
      // Avoid rejecting innocent words that merely contain the substring (e.g., "classic" vs "ass").
      const targetWord = termTokens[0];
      const targetSubWord = tokenizeWords(subTerm)[0] || targetWord;

      for (let i = 0; i < nameTokens.length; i++) {
        const tok = nameTokens[i];
        const subTok = subTokens[i] || tok;

        // Exact token match or base word before apostrophe/hyphen
        const baseTok = tok.split(/['’-]/)[0];
        const baseSubTok = subTok.split(/['’-]/)[0];

        if (
          tok === targetWord ||
          baseTok === targetWord ||
          subTok === targetSubWord ||
          baseSubTok === targetSubWord
        ) {
          isMatch = true;
          break;
        }
      }
    }

    if (isMatch) {
      const key = normTerm;
      if (!seenNormalized.has(key)) {
        seenNormalized.add(key);
        matched.push(entry.raw);
      }
    }
  }

  return matched;
}

function validateFinalName(name) {
  if (typeof name !== "string") {
    return { valid: false, reason: "INVALID_TYPE" };
  }
  if (!name || name.trim().length === 0) {
    return { valid: false, reason: "EMPTY_NAME" };
  }

  // Reject any remaining C0/C1 control characters
  if (/[\u0000-\u001F\u007F-\u009F]/.test(name)) {
    return { valid: false, reason: "CONTROL_CHARS" };
  }

  // Code point length check (supports English, Bangla, and all Unicode scripts accurately)
  const charCount = [...name].length;
  if (charCount < 2) {
    return { valid: false, reason: "TOO_SHORT" };
  }
  if (charCount > 80) {
    return { valid: false, reason: "TOO_LONG" };
  }

  // Must contain at least one valid letter or number from any script
  if (!/[\p{L}\p{N}]/u.test(name)) {
    return { valid: false, reason: "NO_VALID_CHARS" };
  }

  return { valid: true };
}

async function patchUserNameWithConcurrencyControl(
  projectId,
  accessToken,
  uid,
  newName,
  expectedUpdateTime
) {
  const params = new URLSearchParams();
  params.append("updateMask.fieldPaths", "name");
  if (expectedUpdateTime) {
    params.append("currentDocument.updateTime", expectedUpdateTime);
  }

  const url = `${firestoreBaseUrl(projectId)}/users/${encodeURIComponent(uid)}?${params.toString()}`;

  const res = await fetch(url, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      fields: {
        name: { stringValue: newName }
      }
    })
  });

  if (res.status === 409 || res.status === 412) {
    return { updated: false, conflict: true };
  }

  if (!res.ok) {
    throw new Error(`USER_UPDATE_FAILED_${res.status}`);
  }

  return { updated: true, conflict: false };
}

export default {
  async fetch(request, env) {
    const cors = getCorsHeaders(request, env);

    // Handle preflight
    if (request.method === "OPTIONS") {
      if (!cors.allowed) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 204, headers: cors.headers });
    }

    if (!cors.allowed) {
      return jsonResponse(
        { success: false, code: "FORBIDDEN_ORIGIN", message: "Origin not allowed" },
        403
      );
    }

    const url = new URL(request.url);
    if (url.pathname !== "/api/name/update") {
      return jsonResponse(
        { success: false, code: "NOT_FOUND", message: "Endpoint not found" },
        404,
        cors.headers
      );
    }

    // POST only
    if (request.method !== "POST") {
      return jsonResponse(
        { success: false, code: "METHOD_NOT_ALLOWED", message: "Method not allowed" },
        405,
        { ...cors.headers, Allow: "POST, OPTIONS" }
      );
    }

    // Content-Type check
    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.toLowerCase().includes("application/json")) {
      return jsonResponse(
        { success: false, code: "UNSUPPORTED_MEDIA_TYPE", message: "Content-Type must be application/json" },
        415,
        cors.headers
      );
    }

    // Body size check
    const maxBytes = Number(env.MAX_BODY_BYTES || 4096);
    const contentLengthHeader = request.headers.get("Content-Length");
    if (contentLengthHeader && Number(contentLengthHeader) > maxBytes) {
      return jsonResponse(
        { success: false, code: "PAYLOAD_TOO_LARGE", message: "Request body is too large" },
        413,
        cors.headers
      );
    }

    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
    const maxRate = Number(env.RATE_LIMIT_MAX || 15);
    const windowSec = Number(env.RATE_LIMIT_WINDOW_SEC || 60);

    if (!checkRateLimit(`ip:${clientIp}`, maxRate, windowSec)) {
      return jsonResponse(
        { success: false, code: "RATE_LIMITED", message: "Too many requests. Please try again later." },
        429,
        cors.headers
      );
    }

    const projectId = env.FIREBASE_PROJECT_ID;
    if (!projectId) {
      return jsonResponse(
        { success: false, code: "VALIDATION_UNAVAILABLE", message: "Name validation is temporarily unavailable" },
        503,
        cors.headers
      );
    }

    // Step 1 & Step 2: Verify Firebase ID Token & extract verified UID
    const authResult = await verifyFirebaseIdToken(request.headers.get("Authorization"), projectId);
    if (!authResult.ok) {
      return jsonResponse(
        { success: false, code: "UNAUTHORIZED", message: "Authentication required" },
        401,
        cors.headers
      );
    }

    const uid = authResult.uid;

    // Rate limit per authenticated user as well
    if (!checkRateLimit(`uid:${uid}`, maxRate, windowSec)) {
      return jsonResponse(
        { success: false, code: "RATE_LIMITED", message: "Too many requests. Please try again later." },
        429,
        cors.headers
      );
    }

    // Step 3: Email Verified Check
    if (!authResult.emailVerified) {
      return jsonResponse(
        { success: false, code: "EMAIL_NOT_VERIFIED", message: "Email verification is required" },
        403,
        cors.headers
      );
    }

    // Parse JSON payload safely (never trust client-supplied UID)
    let bodyPayload;
    try {
      const rawText = await request.text();
      if (new TextEncoder().encode(rawText).length > maxBytes) {
        return jsonResponse(
          { success: false, code: "PAYLOAD_TOO_LARGE", message: "Request body is too large" },
          413,
          cors.headers
        );
      }
      bodyPayload = JSON.parse(rawText);
    } catch {
      return jsonResponse(
        { success: false, code: "INVALID_JSON", message: "Invalid JSON payload" },
        400,
        cors.headers
      );
    }

    if (!bodyPayload || typeof bodyPayload !== "object" || typeof bodyPayload.name !== "string") {
      return jsonResponse(
        { success: false, code: "INVALID_INPUT", message: "Name is required" },
        400,
        cors.headers
      );
    }

    const originalName = bodyPayload.name;

    let accessToken;
    try {
      accessToken = await getServiceAccountAccessToken(env);
    } catch {
      return jsonResponse(
        { success: false, code: "VALIDATION_UNAVAILABLE", message: "Name validation is temporarily unavailable" },
        503,
        cors.headers
      );
    }

    // Step 4 & Step 5: Read users/{uid} and verify account status
    let userState;
    try {
      userState = await getUserDocument(projectId, accessToken, uid);
    } catch {
      return jsonResponse(
        { success: false, code: "VALIDATION_UNAVAILABLE", message: "Name validation is temporarily unavailable" },
        503,
        cors.headers
      );
    }

    if (!userState.exists) {
      return jsonResponse(
        { success: false, code: "USER_NOT_FOUND", message: "User profile not found" },
        404,
        cors.headers
      );
    }

    const userFields = userState.doc.fields || {};
    const isSuspended = extractFirestoreBoolean(userFields, "suspended") === true;
    const isDisabled = extractFirestoreBoolean(userFields, "disabled") === true;

    if (isSuspended || isDisabled) {
      return jsonResponse(
        { success: false, code: "ACCOUNT_SUSPENDED", message: "Account is suspended or disabled" },
        403,
        cors.headers
      );
    }

    // Check token revocation via tokensValidAfterTime if present on user document
    const tokensValidAfterStr = extractFirestoreString(userFields, "tokensValidAfterTime");
    if (tokensValidAfterStr) {
      const validAfterSec = Math.floor(Date.parse(tokensValidAfterStr) / 1000);
      if (!Number.isNaN(validAfterSec) && authResult.authTime > 0 && authResult.authTime < validAfterSec) {
        return jsonResponse(
          { success: false, code: "TOKEN_REVOKED", message: "Authentication required" },
          401,
          cors.headers
        );
      }
    }

    // Step 6: Read entire `block` collection across all pages
    let blockEntries;
    try {
      blockEntries = await readAllBlockCollectionEntries(projectId, accessToken);
    } catch {
      return jsonResponse(
        { success: false, code: "VALIDATION_UNAVAILABLE", message: "Name validation is temporarily unavailable" },
        503,
        cors.headers
      );
    }

    // Step 7 & Step 8: Emoji removal + Unicode NFKC + whitespace normalization
    const emojiStep = removeEmojis(originalName);
    const sanitizedName = normalizeText(emojiStep.text);

    // Step 9: Validate final sanitized name
    const validation = validateFinalName(sanitizedName);
    if (!validation.valid) {
      return jsonResponse(
        {
          success: false,
          code: "INVALID_NAME",
          reason: validation.reason,
          message: "Name must be between 2 and 80 valid characters",
          originalName,
          sanitizedName,
          removedEmoji: emojiStep.removedEmoji
        },
        400,
        cors.headers
      );
    }

    // Step 10 & Step 11: Check every word/phrase against `block` collection
    const blockedWords = findBlockedWords(sanitizedName, blockEntries);
    if (blockedWords.length > 0) {
      return jsonResponse(
        {
          success: false,
          code: "BLOCKED_WORDS",
          message: "Your name contains restricted words",
          blockedWords,
          originalName,
          sanitizedName,
          removedEmoji: emojiStep.removedEmoji
        },
        422,
        cors.headers
      );
    }

    // Step 12: Update ONLY users/{uid}.name using updateMask.fieldPaths=name + optimistic concurrency control
    let currentUpdateTime = userState.updateTime;
    const maxRetries = 3;
    let updatedOk = false;

    for (let attempt = 0; attempt < maxRetries; attempt++) {
      try {
        const patchResult = await patchUserNameWithConcurrencyControl(
          projectId,
          accessToken,
          uid,
          sanitizedName,
          currentUpdateTime
        );

        if (patchResult.updated) {
          updatedOk = true;
          break;
        }

        if (patchResult.conflict) {
          // Re-read latest document & re-check suspended status before retry
          const refreshed = await getUserDocument(projectId, accessToken, uid);
          if (!refreshed.exists) {
            return jsonResponse(
              { success: false, code: "USER_NOT_FOUND", message: "User profile not found" },
              404,
              cors.headers
            );
          }
          const refFields = refreshed.doc.fields || {};
          if (
            extractFirestoreBoolean(refFields, "suspended") === true ||
            extractFirestoreBoolean(refFields, "disabled") === true
          ) {
            return jsonResponse(
              { success: false, code: "ACCOUNT_SUSPENDED", message: "Account is suspended or disabled" },
              403,
              cors.headers
            );
          }
          currentUpdateTime = refreshed.updateTime;
        }
      } catch {
        return jsonResponse(
          { success: false, code: "UPDATE_FAILED", message: "Could not update name at this moment" },
          500,
          cors.headers
        );
      }
    }

    if (!updatedOk) {
      return jsonResponse(
        { success: false, code: "CONFLICT", message: "Concurrent update conflict. Please try again." },
        409,
        cors.headers
      );
    }

    return jsonResponse(
      {
        success: true,
        message: emojiStep.removedEmoji ? "Emoji removed successfully" : "Name updated successfully",
        name: sanitizedName,
        sanitizedName,
        originalName,
        removedEmoji: emojiStep.removedEmoji
      },
      200,
      cors.headers
    );
  }
};
