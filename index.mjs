// magpie-codearts: an OpenCode provider plugin for magpie.
//
// It signs in to Huawei Cloud CodeArts the way the CodeArts CLI does —
// CodeArts_Tui's OAuth, PKCE with a DPoP proof against the STS token
// endpoint, a local callback server — and serves the account's models
// (GLM, DeepSeek, OpenPangu) as an OpenAI-compatible provider. magpie's
// gateway exposes every provider on its OpenAI-compatible API, so the
// plugin both brings CodeArts' models into magpie and reverse-proxies
// them out.
//
// The chat wire is OpenAI-compatible: POST {inferhub}/api/v2/chat/completions
// signed with the account's temporary AK/SK (Huawei Cloud's
// SDK-HMAC-SHA256 scheme, the same signer the CLI uses) plus the x-ot-*
// trace headers the CLI sends. The OAuth flow hands out
// {access_key_id, secret_access_key, security_token} that live about an
// hour; magpie renews them through auth.refresh with the kept refresh
// token, exactly as the CLI refreshes on its own.
//
// What the gateway makes a provider answer for, this file answers:
//   - the gateway caps an account at 3 concurrent sessions
//     (TM.00001041) and tells sessions apart by x-ot-session-id. Each
//     account keeps one stable session id, at most 3 of its chats are
//     in flight, and a cap answer is retried until a session frees,
//     then handed to magpie as a 429 so it can fail over.
//   - the gateway reports a spent quota, an unknown model or the
//     session cap as an error event inside a 200 stream; a 200 head
//     that is only an error becomes a real status, never an empty
//     reply.
//   - CodeArts meters only streamed answers, so every chat goes
//     upstream as SSE; a caller that asked for JSON gets the stream
//     folded back into one completion.
//   - the free daily-quota models need a signed maas_type: benefit
//     header and are the account's only once today's benefit is
//     claimed, as the CLI claims it on startup.
//   - a stale AK/SK (401, APIG.0602) is renewed once in-band with the
//     refresh token and the request sent again.
//   - auth.checkin presses the daily 「每日领取」 the way the IDE does
//     (ops/delivery → claim → confirm), and auth.usage reads the
//     account's credit buckets and the free pool.
//   - a second sign-in method reads the CodeArts Agent IDE's own
//     stored sign-in (state.vscdb) on this machine, when it is there.

import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto"
import { createServer } from "node:http"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { networkInterfaces } from "node:os"

const PROVIDER = "codearts"
const NPM = "@ai-sdk/openai-compatible" // chat completions

const INFERHUB = "https://snap-access.cn-north-4.myhuaweicloud.com"
// chat lives under /api/v2 on the inferhub host (the CLI's own base for
// codemate ends in /api/v2/, and its normalizer appends the suffix); the
// other services (agent-center, snap-manager) sit at the root
const CHAT_BASE = INFERHUB + "/api/v2"
const STS = "https://sts.cn-north-4.myhuaweicloud.com"
const PORTAL = "https://codearts.huaweicloud.com/portal"
const TOKENS = STS + "/v1/oauth2/tokens"
const TICKET = INFERHUB + "/snap-manager/v1/login/ticket"
const CURRENT_USER = INFERHUB + "/snap-manager/v1/current/user"

// The free daily token pool a `maas_type: benefit` chat draws on, and the
// list of which models draw on it (opengw serves the free channel).
const OPENGW_HOST = "https://opengw.developer.huaweicloud.com"
const OPENGW_GATEWAY_CONFIG_URL = `${OPENGW_HOST}/api/v1/gateway/config`
const BENEFIT_BALANCE_URL = `${OPENGW_HOST}/api/v1/user/tokens/balance`
// The free models are the account's only once today's benefit is claimed:
// the CLI POSTs this before it lists them, and leaves them out when it
// fails (4004 no benefit / expired, 4006 today's places gone).
const BENEFIT_CLAIM_URL = `${OPENGW_HOST}/api/v1/benefit/claim`
const BENEFIT_OK = "0000"

// The agent's own model list, with each model's credit rate.
const USERAGENTS = INFERHUB + "/v1/agent-center/agents/useragents"
const AGENT_LIST_URL = `${USERAGENTS}?offset=0&limit=100`
const AGENT_DETAIL = INFERHUB + "/v1/agent-center/agents/detail"
const AGENT_DETAIL_URL = (id) => `${AGENT_DETAIL}?agent_id=${encodeURIComponent(id)}`
const CODE_AGENT_ID = "CodeAgent"
// The agent the IDE reads its model list from (its CODE_AGENT_AGENT_ID):
// the one whose original_id is "build", 「自主规划与执行」; older lists
// call it CodeAgent. Its id stands in when the list can't be read.
const MAIN_AGENT_ORIGINAL_IDS = ["build", CODE_AGENT_ID]
const MAIN_AGENT_FALLBACK_ID = "a8bcb36232554267a5142361cc25a393" // DEFAULT_AGENT
const AGENT_DETAIL_TRIES = 3
const AGENT_CENTER_HEADERS = { "Content-Type": "application/json", "Agent-Type": "AgentCenter", "X-Language": "zh-cn" }
// Unsigned headers snap-access routes on (signing them breaks the signature).
const SNAP_EXTRA_HEADERS = { "Agent-Type": "PromptCenter", "X-Language": "zh-cn" }

// Usage and daily check-in, as the IDE reads them.
const SNAP_STATISTICS_URL = `${INFERHUB}/snap-manager/v1/statistics/plugin`
const PACKAGE_CREDIT_PAGE_URL = `${INFERHUB}/snap-manager/v1/package/credit/page`
const PACKAGE_CREDIT_QUERIES = [
  { pageNum: 1, pageSize: 100, sortField: "created_time", sortOrder: "desc", packageTypes: ["basic", "ondemand"] },
  { pageNum: 1, pageSize: 100, packageTypes: ["bonus"] },
]
const OPS_CREDIT_OVERVIEW_URL = `${INFERHUB}/v1/ops/credit/overview`
const OPS_CREDIT_CAMPAIGN_URL = (id) => `${INFERHUB}/v1/ops/credit/campaign/${encodeURIComponent(id)}?pageNum=1&pageSize=100`
const CREDIT_BATCHES_TTL_MS = 10 * 60 * 1000
// 「限时福利 → 每日领取」, as the IDE's ActivityWelfarePane calls it.
const OPS_DELIVERY_URL = `${INFERHUB}/v1/ops/delivery?channel=IDE`
const OPS_CLAIM_URL = `${INFERHUB}/v1/ops/claim`
const OPS_CONFIRM_URL = `${INFERHUB}/v1/ops/confirm`
const OPS_CHANNEL = "IDE"
const DAILY_CHECKIN_TYPE = "USER_LOGIN"
// A campaign of that type is a daily check-in when its title says so; the
// list also holds one-time USER_LOGIN campaigns (a contest's sign-up
// gift), which are not the daily check-in and are left to the user.
const DAILY_CHECKIN_TITLE = /签到|每日/
const CLAIMED_STATUSES = ["CLAIMED", "CONFIRMED", "CONSUMED"]
const INELIGIBLE_CLAIM = /需要先通过触发接口激活|未参与|未报名|无资格/
// How long check-in credits last when the claim names no date of its own.
const CHECKIN_CREDIT_DAYS = 30
const LEDGER_KEEP_DAYS = 40
const defaultLedgerPath = () =>
  process.env.MAGPIE_CODEARTS_LEDGER || path.join(os.homedir(), ".config", "magpie", "codearts-checkins.json")

// Huawei Cloud IAM: the one place an account's own phone number can be
// read with the credentials a sign-in already carries (GET
// /v3.0/OS-USER/users/{principal_id} answers user.phone). Deliberately
// NOT in SIGNED_HOSTS: this one URL is signed by fetchAccountPhone only,
// so nothing forwarded ever reaches IAM signed.
const IAM_HOST = "https://iam.cn-north-4.myhuaweicloud.com"
const IAM_USER_URL = (userId) => `${IAM_HOST}/v3.0/OS-USER/users/${encodeURIComponent(userId)}`
const IAM_TIMEOUT_MS = 8_000
const IAM_PHONE_TTL_MS = 6 * 60 * 60 * 1000

// The only hosts any account's credentials are signed for and sent to.
// STS takes the refresh token, never a signature, and the portal only
// ever opens in the browser.
const SIGNED_HOSTS = new Set([INFERHUB, OPENGW_HOST].map((u) => new URL(u).host))

const CLIENT_ID = "CodeArts_Tui"
const CLI_VERSION = "26.9.12" // the CLI whose sign-in and headers this makes
const LANGUAGE = process.env.CODEARTS_CLI_LANGUAGE ?? "zh-cn"
const CALLBACK_TIMEOUT = 5 * 60_000 // the CLI's own wait for the browser
const REDIRECT_PATH = "/oauth/callback"
const TOKEN_TIMEOUT_MS = 60_000
const REQUEST_TIMEOUT_MS = 30_000
const MIN_CALLBACK_PORT = 10_000

// magpie renews this long before the credential expires. Credentials a
// rotation mints live about 30 minutes (2026-12 measured), so the lead
// must stay well under that: at 30 minutes every renewed credential is
// due the moment it lands, and the renewal loop never lets it rest.
const REFRESH_LEAD_MS = 20 * 60 * 1000
// The loader renews in-band only this close to expiry, well after
// magpie's own renewal, so the two never spend the one-time refresh
// token twice.
const INBAND_REFRESH_LEAD_MS = 2 * 60 * 1000

// The gateway allows 3 concurrent sessions per account; the 4th is
// answered `TM.00001041` (并发会话数已达上限(3个)) — as an HTTP 400, or
// as the first event of a 200 SSE stream — and a finished streaming
// session holds its slot for about a minute. Our own in-flight chats are
// capped first, and a cap answer is retried (re-signed each time) within
// a budget, then handed back as a 429.
const SESSION_LIMIT_ERROR = "TM.00001041"
// The gateway tells sessions apart by x-ot-session-id (the CLI sends its
// conversation id there; Chat-Id/Session-Id count for nothing): a request
// without it is a session of its own, held for about a minute, so three
// requests in a minute used to fill the account.
const SESSION_HEADER = "x-ot-session-id"
// A gateway that queues the request answers 429 with `queue-status:
// queued` and a `trace-id`; the CLI polls this until the trace is
// `promoted`, then sends the request again, and DELETEs it when it gives
// up.
const TRACE_QUEUE_URL = (traceId) => `${INFERHUB}/api/v1/concurrency/trace-queues/${encodeURIComponent(traceId)}`
const QUEUE_BUDGET_MS = 300_000
// magpie's: "1" when another candidate follows this request.
const FALLBACK_HEADER = "x-magpie-fallback"
// Every chat of an account goes out under its one session id, so this
// gate is what keeps the account within the vendor's 3 sessions.
const ACCOUNT_MAX_INFLIGHT = 3
const SESSION_RETRY_DELAYS_MS = [2_000, 4_000, 6_000, 8_000, 10_000] // the last repeats
const SESSION_RETRY_BUDGET_MS = 150_000
// A body nobody drains must not hold an in-flight permit forever.
const PERMIT_MAX_HOLD_MS = 15 * 60 * 1000
// How much of a 200 body to read while looking for an embedded error.
const SSE_PEEK_LIMIT = 16 * 1024
// The gateway rejects a larger output budget (RANGE_VALIDATOR, 0..65536).
const MAX_OUTPUT_TOKENS = 65_536
// Left to its default the gateway streams the reasoning inside `content`,
// so a caller shows the thinking as the answer; asked for explicitly it
// goes to `reasoning_content` and `content` is the reply only.
const ENABLE_THINKING = { type: "enabled" }
// `reasoning_effort: none` alone does not stop the thinking (the model
// thinks anyway); `thinking: disabled` is the gateway's own way of not
// thinking at all.
const DISABLE_THINKING = { type: "disabled" }
// The gateway's own word for "no thinking" is `none`; a host that says
// `off` (or `disabled`) means the same thing.
const NO_THINKING = new Set(["none", "off", "disabled"])
// GLM models: the ones whose tool-call arguments stream only when
// `tool_stream` is asked for. Without it a long write goes silent past
// the gateway's 60 s idle timeout and is cut mid-reply.
const GLM_MODEL = /^glm-/i

// The reasoning levels each model takes, measured against the gateway: a
// level the model does not take is a 400 ("reasoning_effort must be …"),
// and which it takes differs per model, so the list is per model. The
// keys are lower-cased: the agent's own list names a model "GLM-5.2",
// the gateway's list "glm-5.2", and they are one model. "none" is the
// level for no thinking; a model that does not take it is left without
// one.
const REASONING_LEVELS = {
  "deepseek-v4.1-flash-1017": ["none", "low", "medium", "high", "xhigh", "max"],
  "deepseek-v4.1-flash": ["none", "low", "medium", "high", "xhigh", "max"],
  "glm-5.3-flash": ["none", "low", "high", "max"],
  "glm-5.3": ["none", "low", "medium", "high", "xhigh", "max"],
  "glm-5.2": ["none", "low", "medium", "high", "xhigh", "max"],
  "glm-5.2-sft-harmony": ["none", "low", "medium", "high", "xhigh", "max"],
  "openpangu-2.0-pro": ["none", "low", "medium", "high", "xhigh", "max"],
  "openpangu-2.0-flash": ["none", "low", "medium", "high", "xhigh", "max"],
  speed: ["none", "low", "medium", "high", "xhigh", "max"],
  // The two Kimis take no "none": they think at it anyway, so there is no
  // level that turns their thinking off — offering one would be saying
  // what the model does not do.
  "kimi-k3": ["low", "medium", "high", "xhigh", "max"],
  "kimi-k3.1-pro": ["low", "medium", "high", "xhigh", "max"],
}
const reasoningLevelsOf = (model) => REASONING_LEVELS[String(model ?? "").toLowerCase()] ?? []
const reasoningVariants = (levels) => Object.fromEntries(levels.map((level) => [level, { reasoningEffort: level }]))

// Benefits (free-quota) models require `maas_type: benefit` as a *signed*
// header, or the backend answers InferHub.002002009.404 "model is not
// registered". The authoritative list comes from opengw gateway/config
// at runtime; these are the known defaults so a cold start still works.
const BENEFIT_MODEL_FALLBACK = [
  "glm-5.3-flash",
  "deepseek-v4.1-flash",
  "deepseek-v4-flash-0731",
  "deepseek-v4-pro-0813",
]

// Context windows (in tokens), keyed by the exact chat model id.
const CONTEXT_WINDOWS = {
  "GLM-5.2": 202752,
  "glm-5.3-flash": 1048576,
  "deepseek-v4-flash": 1048576,
  "deepseek-v4-pro": 1048576,
  "deepseek-v4.1-flash": 1000000,
}

// The models offered before (or instead of) the account's own live list.
const CATALOG = [
  { id: "GLM-5.2", name: "GLM-5.2" },
  { id: "GLM-5.1", name: "GLM-5.1" },
  { id: "glm-5.2-sft-harmony", name: "GLM-5.2-ArkTS-SPARK" },
  { id: "glm-5.3-flash", name: "GLM-5.3 Flash" },
  { id: "openpangu-2.0-flash", name: "openPangu 2.0 Flash" },
  { id: "openpangu-2.0-pro", name: "openPangu 2.0 Pro" },
  { id: "deepseek-v4-flash-0731", name: "DeepSeek V4 Flash" },
  { id: "deepseek-v4-pro-0813", name: "DeepSeek V4 Pro" },
  { id: "deepseek-v4.1-flash", name: "DeepSeek V4.1 Flash" },
]

// CodeArts' agent kernel declares these in its multimodalModels config:
// they take an image as a data URL on the same endpoint; every other
// model answers one InferHub.001001020.406 "not multimodal". Said in so
// many words (image: false, not left out, which magpie reads as
// unknown), so magpie describes an image for a text-only model or leaves
// it out.
const TEXT_ONLY = { input: { text: true, image: false, audio: false, video: false, pdf: false } }
const MULTIMODAL = new Set([
  "deepseek-v4.1-flash-1017",
  "glm-5.3-flash",
  "deepseek-v4.1-flash",
  "kimi-k3.1-pro",
  "kimi-k3",
])
const isMultimodal = (id) => MULTIMODAL.has(String(id ?? "").toLowerCase())

const STATUS_TEXT = { 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
  408: "Request Timeout", 429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable",
  504: "Gateway Timeout" }

// ---- small helpers ---------------------------------------------------

const firstOf = (...vs) => vs.find((v) => typeof v === "string" && v.trim())?.trim() ?? ""
const asRecord = (v) => (typeof v === "object" && v !== null && !Array.isArray(v) ? v : {})
const num = (v) => {
  if (typeof v === "number" && Number.isFinite(v)) return v
  if (typeof v === "string" && v.trim()) {
    const n = Number(v)
    if (Number.isFinite(n)) return n
  }
  return 0
}
const clamp = (n) => Math.max(0, Math.min(100, n))
const utf8 = (s) => new TextEncoder().encode(s)
const typed = (u8) => (u8 instanceof Uint8Array ? u8 : new Uint8Array(u8))

function safeJson(text) {
  try {
    const parsed = JSON.parse(text)
    return typeof parsed === "object" && parsed !== null ? parsed : null
  } catch {
    return null
  }
}

// prettify is a model id as a name: openpangu-2.0-flash -> "Openpangu 2.0 Flash"
function prettify(id) {
  return String(id)
    .split(/[-_]/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ")
}

// normalizeModelId drops a trailing 4-digit version tag:
// deepseek-v4-flash-0731 -> deepseek-v4-flash. Only for the
// CONTEXT_WINDOWS lookup and the vision check: a dated id is a model of
// its own, so ids and display names keep the date as the vendor writes
// it.
function normalizeModelId(id) {
  if (typeof id === "string" && id.length > 5) {
    const suffix = id.slice(-5)
    if (suffix.startsWith("-") && /^\d{4}$/.test(suffix.slice(1))) return id.slice(0, -5)
  }
  return id
}

const BEIJING_MS = 8 * 3600 * 1000
// Today as CodeArts counts days: a Beijing (UTC+8) date, "2026-10-21".
const beijingDay = (at = Date.now()) => new Date(at + BEIJING_MS).toISOString().slice(0, 10)
// The next Beijing midnight after `at`, in ms: when a daily allowance comes back.
const nextBeijingMidnight = (at = Date.now()) => Date.parse(`${beijingDay(at)}T00:00:00+08:00`) + 86_400_000

// A date as CodeArts writes it, in ms (undefined when it can't be read):
// epoch seconds or ms, ISO, or a zone-less "2026-11-01[ 00:00:00]",
// which is Beijing time.
function vendorDate(v) {
  if (typeof v === "number" && Number.isFinite(v) && v > 0) return v < 1e11 ? v * 1000 : v
  if (typeof v !== "string" || !v.trim()) return undefined
  const s = v.trim()
  if (/^\d+$/.test(s)) return vendorDate(Number(s))
  const local = /^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}(?::\d{2})?))?$/.exec(s)
  const at = local ? Date.parse(`${local[1]}T${local[2] ?? "00:00:00"}+08:00`) : Date.parse(s)
  return Number.isNaN(at) ? undefined : at
}

// A model's credit rate (官方「消耗系数」, shown "1.50x"): `credit` is one
// price tier or a list of them, `ratio_display` the multiple.
function creditRateOf(credit) {
  const tier = asRecord(Array.isArray(credit) ? credit[0] : credit)
  const n = parseFloat(String(tier.ratio_display ?? tier.ratioDisplay ?? ""))
  return Number.isFinite(n) && n > 0 ? n : 0
}

// upstreamModelId drops the provider prefix a host may leave on the id
// (`codearts/deepseek-v4.1-flash`): the gateway knows only the bare id,
// and answers anything else InferHub.002002009.404, inside a 200 when
// streaming.
function upstreamModelId(id) {
  return typeof id === "string" && id.startsWith(`${PROVIDER}/`) ? id.slice(PROVIDER.length + 1) : id
}

const uuid = () => randomUUID().replace(/-/g, "") // the CLI's trace ids carry no dashes
const sha256hex = (s) => createHash("sha256").update(s).digest("hex")
const b64url = (b) => Buffer.from(b).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "")
const randomHex = (n) => randomBytes(n).toString("hex")

function localIP() {
  try {
    for (const xs of Object.values(networkInterfaces())) for (const x of xs ?? []) if (x.family === "IPv4" && !x.internal) return x.address
  } catch {}
  return ""
}

// ---- Huawei SDK-HMAC-SHA256 request signing ---------------------------

const EMPTY_BODY_SHA256 = sha256hex("")

function hwUrlEncode(s) {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
}
// The canonical URI in SDK-HMAC-SHA256 is the raw (already %-encoded) path
// with a trailing "/" — the gateway canonicalizes it the same way. It is NOT
// the decoded/re-encoded form the V11 signer uses.
function canonicalURI(p) {
  return p.endsWith("/") ? p : `${p}/`
}
function canonicalQuery(url) {
  return [...url.searchParams.entries()]
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))
    .map(([k, v]) => `${hwUrlEncode(k)}=${hwUrlEncode(v)}`)
    .join("&")
}
function sdkDate() {
  const d = new Date()
  const p = (n) => String(n).padStart(2, "0")
  return `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}T${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`
}

// sign builds the headers that carry `headers` to `url` signed with
// ak/sk. `data` is the request body: the raw bytes, or a value hashed as
// JSON.stringify of it (the call sites' own shapes).
function sign({ method, url, headers, ak, sk, data }) {
  const h = {}
  for (const [k, v] of new Headers(headers)) h[k.toLowerCase()] = String(v)
  if ((h["content-type"] ?? "").includes("multipart/form-data")) delete h["content-type"]
  const date = sdkDate()
  h["x-sdk-date"] = date
  h["host"] = url.host
  const keys = Object.keys(h).sort()
  const signedHeaders = keys.join(";")
  const canonicalHeaders = keys.map((k) => `${k}:${h[k]}\n`).join("")
  const payload =
    data === undefined || data === null
      ? EMPTY_BODY_SHA256
      : data instanceof Uint8Array || typeof data === "string"
        ? sha256hex(data)
        : sha256hex(JSON.stringify(data))
  const canonical = [method.toUpperCase(), canonicalURI(url.pathname), canonicalQuery(url), canonicalHeaders, signedHeaders, payload].join("\n")
  const toSign = ["SDK-HMAC-SHA256", date, sha256hex(canonical)].join("\n")
  const signature = createHmac("sha256", sk).update(toSign).digest("hex")
  const out = new Headers()
  for (const k of keys) if (k !== "host") out.set(k, h[k])
  out.set("Authorization", `SDK-HMAC-SHA256 Access=${ak},SignedHeaders=${signedHeaders},Signature=${signature}`)
  return out
}

// The host of a URL, "" when it isn't one.
function hostOf(url) {
  try {
    return new URL(url).hostname
  } catch {
    return ""
  }
}

// Is this an https URL on one of the hosts the credentials go to?
function isSignedHostUrl(url) {
  try {
    const u = new URL(url)
    return u.protocol === "https:" && SIGNED_HOSTS.has(u.host)
  } catch {
    return false
  }
}

const refusalTo = (url) =>
  `refusing to sign a request to ${hostOf(url) || "an unknown host"}: only CodeArts' own hosts (${[...SIGNED_HOSTS].join(", ")}) get the account's credentials`

// The SDK-HMAC-SHA256 headers for one request. `extraSigned` headers
// (e.g. `maas_type: benefit`) participate in the canonical request and
// must be sent verbatim, or the server rejects the signature. Every
// signed call also goes with `redirect: "error"`: a redirect would
// forward the security token to wherever it points.
function signFor(cred, method, url, body, extraSigned) {
  if (!isSignedHostUrl(url)) throw new Error(refusalTo(url))
  const h = { "x-security-token": cred.security_token || "" }
  if (method.toUpperCase() !== "GET") h["content-type"] = "application/json"
  if (extraSigned) for (const [k, v] of Object.entries(extraSigned)) h[k.toLowerCase()] = String(v)
  return sign({ method, url: new URL(url), headers: h, ak: cred.access_key_id, sk: cred.secret_access_key, data: body })
}

// ---- signed plain calls to CodeArts (model list, usage, check-in) ----

// A signed GET's answer whatever its status (`{ ok, status, text }`),
// undefined when the vendor wasn't reached.
async function signedRead(url, cred, fetcher, extraUnsignedHeaders) {
  try {
    const headers = signFor(cred, "GET", url, new Uint8Array())
    for (const [k, v] of Object.entries(extraUnsignedHeaders ?? {})) headers.set(k, v)
    const res = await fetcher(url, { method: "GET", headers, redirect: "error", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) })
    return { ok: res.ok, status: res.status, text: await res.text() }
  } catch {
    return undefined
  }
}

const signedGet = async (url, cred, fetcher, extraUnsignedHeaders) => {
  const answer = await signedRead(url, cred, fetcher, extraUnsignedHeaders)
  return answer?.ok ? answer.text : undefined
}

// A failed answer as one line: the gateway's own code and words, not
// just the status.
function describeHttpFailure(status, text) {
  const raw = safeJson(text)
  const detail = raw
    ? [firstOf(raw.error_code, String(raw.code ?? "")), firstOf(raw.error_msg, raw.message, raw.msg)].filter(Boolean).join(" ")
    : String(text ?? "").trim().slice(0, 200)
  return detail ? `HTTP ${status}: ${detail}` : `HTTP ${status}`
}

// A signed snap-access call the way the IDE's ActivityWelfarePane makes
// it: `{ code, message, data }` back, `code !== 0` being a refusal.
// Gives `{ ok: true, data }` or `{ ok: false, message }`, never throws.
async function snapRequest(method, url, cred, fetcher, payload) {
  const body = payload === undefined ? new Uint8Array() : utf8(JSON.stringify(payload))
  let res
  let text
  try {
    const headers = signFor(cred, method, url, body)
    for (const [k, v] of Object.entries(SNAP_EXTRA_HEADERS)) headers.set(k, v)
    res = await fetcher(url, {
      method,
      headers,
      ...(payload === undefined ? {} : { body }),
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    })
    text = await res.text()
  } catch (e) {
    return { ok: false, message: e?.message ?? String(e) }
  }
  if (!res.ok) return { ok: false, message: describeHttpFailure(res.status, text) }
  const raw = safeJson(text)
  if (!raw || Array.isArray(raw)) return { ok: false, message: "the answer could not be read" }
  if (raw.code !== undefined && Number(raw.code) !== 0) {
    return { ok: false, code: Number(raw.code), message: firstOf(raw.message, raw.msg, `code ${raw.code}`) }
  }
  return { ok: true, data: "data" in raw ? raw.data : raw }
}

// ---- DPoP proofs (the STS token endpoints want one) -------------------

async function dpopKeyPair() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
  const jwk = await crypto.subtle.exportKey("jwk", privateKey)
  return {
    privateKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d },
    publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
  }
}

function keyPairFromStoredJwk(jwk) {
  return {
    privateKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d },
    publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
  }
}

async function dpopProof(pair, htu) {
  const key = await crypto.subtle.importKey("jwk", pair.privateKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])
  const header = { alg: "ES256", typ: "dpop+jwt", jwk: pair.publicKeyJwk }
  const payload = { htm: "POST", htu, iat: Math.floor(Date.now() / 1000), jti: randomHex(16) }
  const unsigned = `${b64url(utf8(JSON.stringify(header)))}.${b64url(utf8(JSON.stringify(payload)))}`
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8(unsigned))
  return `${unsigned}.${b64url(new Uint8Array(sig))}`
}

// ---- the credential and who it belongs to -----------------------------

// credentialFromTokenResponse normalizes an STS token answer into a
// persisted CodeArts credential.
function credentialFromTokenResponse(token, codeVerifier, keyPair, client = CLIENT_ID) {
  const c = token?.credentials ?? {}
  return {
    access_key_id: c.access_key_id ?? "",
    secret_access_key: c.secret_access_key ?? "",
    security_token: c.security_token ?? "",
    expires_at: c.expiration ?? "",
    refresh_token: token?.refresh_token,
    code_verifier: codeVerifier,
    dpop_private_key_jwk: keyPair?.privateKeyJwk,
    oauth_client: client,
    // Minted once per sign-in and kept across refreshes: the account's
    // one upstream session, whichever process sends the request.
    session_id: randomHex(16),
  }
}

// Base64url (or plain base64) text to a parsed JSON object, or null.
function b64Json(s) {
  if (typeof s !== "string" || !s) return null
  try {
    const t = s.replace(/-/g, "+").replace(/_/g, "/")
    return safeJson(new TextDecoder().decode(Uint8Array.from(atob(t + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0))))
  } catch {
    return null
  }
}

// The signer's claims from the refresh token's `user_profile`, or null.
function profileOf(cred) {
  const token = typeof cred?.refresh_token === "string" ? cred.refresh_token : ""
  const parts = token.split(".")
  if (parts.length !== 3) return null
  const payload = b64Json(parts[1])
  const raw = payload?.user_profile
  return typeof raw === "string" ? (safeJson(raw) ?? b64Json(raw)) : asRecord(raw)
}

// What IAM writes in place of a name: `iam::<domain>:user:<name>`, a
// `urn:…`, the bare 32-character domain id, the account's `hw…` name, or
// a uuid. None of them is a name a person can tell apart from another.
const IDENTIFIER_PATTERNS = [
  /::/, // iam::<domain>:user:<name> / arn:…
  /^urn:/i,
  /^hw[0-9a-f]{6,}$/i, // Huawei IAM account name, e.g. hw123456789012345
  /^[0-9a-f]{8}-[0-9a-f]{4}-/i, // uuid
  /^[0-9a-f]{16,}$/i, // bare hash, incl. the 32-character domain id
]
const looksLikeIdentifier = (value) => {
  const s = String(value ?? "").trim()
  return !!s && IDENTIFIER_PATTERNS.some((re) => re.test(s))
}
// The first candidate that a person can tell apart from another account.
function displayNameOf(...candidates) {
  for (const candidate of candidates) {
    const name = firstOf(candidate)
    if (name && !looksLikeIdentifier(name)) return name
  }
  return ""
}

// Who signed in. STS answers with no user fields, so without this every
// sign-in looked like a new account to magpie; the refresh_token is a
// JWT whose `user_profile` claim names the signer. `id` tells accounts
// apart (the URN), `name` is what the usage card shows.
function accountIdentityOf(cred) {
  // A sign-in read from the CodeArts Agent is the account its domainId names.
  if (cred?.source === IDE_SOURCE) return { id: firstOf(cred.domain_id), name: displayNameOf(cred.user_phone, cred.user_name) }
  const legacy = { id: firstOf(cred?.domain_id, cred?.user_name, cred?.user_id), name: firstOf(cred?.user_name) }
  const profile = profileOf(cred)
  if (!profile) return { ...legacy, name: displayNameOf(cred?.user_phone, legacy.name) }
  // The domain id names the account the way an IDE-imported sign-in does;
  // preferring it keeps a browser sign-in and an IDE read on ONE magpie
  // account. The URN stays the fallback for a credential that names none.
  const id = firstOf(cred?.domain_id, profile.principal_urn, profile.account_name, profile.account_id, profile.user_id, legacy.id)
  const name = displayNameOf(cred?.user_phone, profile.user_name, profile.account_name, profile.domain_name, legacy.name)
  return { id, name }
}

// A phone number as the cards show it: `0086-13800138000` → `138****8000`.
function maskPhone(raw) {
  let digits = String(raw ?? "").replace(/\D/g, "")
  if (digits.length > 11 && digits.startsWith("0086")) digits = digits.slice(4)
  else if (digits.length > 11 && digits.startsWith("86")) digits = digits.slice(2)
  if (digits.length < 11) return ""
  return `${digits.slice(0, 3)}****${digits.slice(-4)}`
}

// One phone read per IAM user, re-read after IAM_PHONE_TTL_MS (a failed
// read is cached too: a card refresh must not wait the full timeout
// every time).
const phoneByIamUser = new Map()
async function fetchAccountPhone(cred, fetcher = fetch) {
  const iamUserId = firstOf(profileOf(cred)?.principal_id, profileOf(cred)?.user_id)
  if (!iamUserId || !cred?.access_key_id || !cred?.security_token) return ""
  const hit = phoneByIamUser.get(iamUserId)
  if (hit && Date.now() - hit.at < IAM_PHONE_TTL_MS) return hit.phone
  try {
    const url = IAM_USER_URL(iamUserId)
    const headers = sign({ method: "GET", url: new URL(url), headers: { "x-security-token": cred.security_token }, ak: cred.access_key_id, sk: cred.secret_access_key, data: new Uint8Array() })
    const res = await fetcher(url, { method: "GET", headers, redirect: "error", signal: AbortSignal.timeout(IAM_TIMEOUT_MS) })
    if (!res.ok) {
      phoneByIamUser.set(iamUserId, { at: Date.now(), phone: "" })
      return ""
    }
    const body = await res.json().catch(() => null)
    const phone = maskPhone(body?.user?.phone)
    phoneByIamUser.set(iamUserId, { at: Date.now(), phone })
    return phone
  } catch {
    phoneByIamUser.set(iamUserId, { at: Date.now(), phone: "" })
    return ""
  }
}

// `{ user_phone }` when the account has one to show, else `{}` (never throws).
async function accountPhoneField(cred, fetcher) {
  try {
    const phone = await fetchAccountPhone(cred, fetcher)
    return phone ? { user_phone: phone } : {}
  } catch {
    return {}
  }
}

// credsOf reads the sign-in magpie keeps: OpenCode's OAuth shape, the
// access field holding the credentials JSON (the CLI stores the same in
// its own auth.json).
function credsOf(auth) {
  if (!auth || auth.type !== "oauth" || typeof auth.access !== "string") return null
  const cred = safeJson(auth.access)
  if (!cred || typeof cred.access_key_id !== "string" || !cred.access_key_id) return null
  // Which OAuth client a refresh token may be spent at; a record written
  // before the marker is this plugin's own sign-in's.
  return { ...cred, oauth_client: firstOf(cred.oauth_client, CLIENT_ID) }
}

function expiresFromCredential(cred) {
  if (cred?.expires_at) {
    const parsed = Date.parse(cred.expires_at)
    if (!Number.isNaN(parsed)) return parsed
  }
  return Date.now() + 86_400_000
}

function nearExpiry(cred) {
  const at = expiresFromCredential(cred)
  return at - Date.now() <= INBAND_REFRESH_LEAD_MS
}

// The account's upstream session headers, the same in every process and
// across refreshes: a fresh session id per request opens a new session
// each time and pins the 3-session cap. Credentials from before
// `session_id` existed fall back to the signer's identity, then the
// access key.
function accountSessionIds(cred) {
  const seed = firstOf(cred.session_id, accountIdentityOf(cred).id, cred.access_key_id)
  const digest = sha256hex(`codearts-session:${seed}`)
  return { sessionId: digest.slice(0, 32), chatId: digest.slice(32, 64) }
}

// ---- OAuth token exchange ---------------------------------------------

// POST the STS token endpoint with a DPoP proof.
async function requestToken(body, keyPair, fetcher, accountId = "") {
  const dpop = await dpopProof(keyPair, TOKENS)
  const headers = { DPoP: dpop, "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }
  if (accountId) headers["x-agent-user-account"] = accountId // the CLI sends it on refresh
  let response
  try {
    response = await fetcher(TOKENS, {
      method: "POST",
      headers,
      body: new URLSearchParams(body).toString(),
      // A 307/308 would send the refresh token and verifier on with the body.
      redirect: "error",
      signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
    })
  } catch (e) {
    throw new Error(`CodeArts token request network error: ${String(e)}`)
  }
  let data = null
  try {
    data = await response.json()
  } catch {
    data = null
  }
  if (!response.ok || !data?.credentials) {
    const message = `CodeArts token request failed: ${response.status}${data ? ` ${JSON.stringify(data)}` : ""}`
    // Only refresh_token invalidation is terminal; a transient DPoP
    // rejection must not permanently mark the account.
    if (data?.error === "invalid_grant" || isDeadRefreshToken(message)) {
      throw Object.assign(new Error(message), { signIn: "expired" })
    }
    throw new Error(message)
  }
  return data
}

// A refresh STS turns away for good: the token expired, or the one-time
// token was already spent (`STS5.1806`). Only signing in again brings
// the account back; a network hiccup must not read as this.
function isDeadRefreshToken(text) {
  return /ExpiredRefreshToken|STS5\.1806|invalid refresh token|refresh token has been used/i.test(String(text ?? ""))
}
const isPermanentRefreshFailure = (e) => e?.signIn === "expired" || isDeadRefreshToken(e?.message ?? e)

function exchangeAuthorizationCode(code, codeVerifier, port, keyPair, fetcher, client = CLIENT_ID) {
  return requestToken(
    {
      client_id: client,
      code,
      code_verifier: codeVerifier,
      grant_type: "authorization_code",
      redirect_uri: `http://127.0.0.1:${port}${REDIRECT_PATH}`,
    },
    keyPair,
    fetcher,
  )
}

// exchangeCode keeps this file's old exported name for the same thing.
const exchangeCode = exchangeAuthorizationCode

// exchangeRefreshToken spends the one-time refresh token: the OAuth
// client id it was issued to, the same PKCE verifier and DPoP key.
function exchangeRefreshToken(refreshToken, codeVerifier, keyPair, fetcher, client = CLIENT_ID, accountId = "") {
  return requestToken(
    {
      client_id: client,
      code_verifier: codeVerifier,
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    },
    keyPair,
    fetcher,
    accountId,
  )
}

// refreshTokens keeps this file's old call shape: a stored pair whose
// private key JWK is the one the sign-in minted.
function refreshTokens(refreshToken, pair, accountId, fetcher = fetch) {
  const keyPair = pair?.privateKeyJwk ? keyPairFromStoredJwk(pair.privateKeyJwk) : pair
  return exchangeRefreshToken(refreshToken, undefined, keyPair, fetcher, CLIENT_ID, accountId)
}

// Refresh a stored credential, reusing its verifier + DPoP private key.
async function refreshCredential(cred, fetcher) {
  const refreshToken = firstOf(cred.refresh_token)
  if (!refreshToken || !cred.dpop_private_key_jwk) {
    // Nothing to renew it with: it lapses for good, so the account is
    // marked to sign in again rather than retried forever.
    throw Object.assign(
      new Error("CodeArts: credential cannot be refreshed (missing refresh_token/dpop key); sign in again"),
      { signIn: "expired" },
    )
  }
  const keyPair = keyPairFromStoredJwk(cred.dpop_private_key_jwk)
  const token = await exchangeRefreshToken(refreshToken, cred.code_verifier, keyPair, fetcher, refreshClientOf(cred))
  const next = credentialFromTokenResponse(token, cred.code_verifier, keyPair, refreshClientOf(cred))
  if (!next.refresh_token) next.refresh_token = refreshToken
  // Preserve non-rotating identity fields a sign-in may have carried,
  // and the session id: it belongs to the account, not to the token.
  for (const k of ["domain_id", "user_id", "user_name", "user_phone", "session_id", "oauth_client"]) {
    if (cred[k]) next[k] = cred[k]
  }
  linkRotation(cred, next)
  return next
}

// The OAuth client a credential's refresh token was issued to (one read
// from the CodeArts Agent refreshes under its own client).
function refreshClientOf(cred) {
  return firstOf(cred?.oauth_client, CLIENT_ID)
}

// ---- refresh-token chains ---------------------------------------------
//
// STS spends a refresh token once, so the token's chain is the unit of
// coordination: callers holding the same record share one in-flight
// renewal, and a rotation's new token stands in for the spent one.

// refresh token → the lineage it belongs to (a rotation keeps its parent's).
const refreshLineages = new Map()
const renewalGates = new Map() // refresh chain → { from, promise }
const LINEAGE_CAP = 1024

function lineageOf(token) {
  const held = refreshLineages.get(token)
  if (held) return held
  const fresh = createHash("sha256").update(`refresh-chain\n${token}`).digest("hex").slice(0, 16)
  rememberLineage(token, fresh)
  return fresh
}
function rememberLineage(token, lineage) {
  if (!token || !lineage) return
  if (!refreshLineages.has(token) && refreshLineages.size >= LINEAGE_CAP) {
    const oldest = refreshLineages.keys().next().value
    if (oldest !== undefined) refreshLineages.delete(oldest)
  }
  refreshLineages.set(token, lineage)
}
function refreshChainOf(cred) {
  const token = firstOf(cred?.refresh_token)
  if (!token) return { key: "", token, lineage: "" }
  const lineage = lineageOf(token)
  return { key: `${refreshClientOf(cred)}\n${lineage}`, token, lineage }
}
// A rotation answers a new refresh token for the same chain: remember the parent.
function linkRotation(cred, next) {
  const from = firstOf(cred?.refresh_token)
  const to = firstOf(next?.refresh_token)
  if (!from || !to || from === to) return
  rememberLineage(to, lineageOf(from))
}

// Renew one credential, once per refresh chain: callers holding the same
// record share a single in-flight renewal, so STS is asked once.
function renewSharedCredential(cred, run) {
  const chain = refreshChainOf(cred)
  if (!chain.key) return Promise.resolve().then(run)
  const held = renewalGates.get(chain.key)
  if (held && held.from === chain.token) return held.promise
  const promise = Promise.resolve()
    .then(run)
    .finally(() => {
      if (renewalGates.get(chain.key)?.promise === promise) renewalGates.delete(chain.key)
    })
  renewalGates.set(chain.key, { from: chain.token, promise })
  return promise
}

// ---- OAuth sign-in: portal URL + loopback callback ---------------------

// The URL the browser opens to sign in (params mirror the CLI's own:
// `CodeArts_Tui`'s authorize page with a ticket_id, which the callback
// may be handed back as a one-time secret to exchange).
function buildLoginUrl(port, challenge, ticketId) {
  return `${PORTAL}/authorize?${new URLSearchParams({
    theme: "2",
    locale: LANGUAGE,
    uri_scheme: CLIENT_ID,
    client_id: CLIENT_ID,
    port: String(port),
    code_challenge: challenge,
    code_challenge_method: "SHA-256",
    ticket_id: ticketId,
    "plugin-name": "snap_AIIDE",
    "plugin-version": CLI_VERSION,
  })}`
}

const buildPortalLoginResultUrl = (ok) => `${PORTAL}/login?login_succeed=${ok}&uri_scheme=${CLIENT_ID}&locale=${LANGUAGE}`

// pollTicket trades the portal's one-time secret for credentials. It
// hands out no refresh token: the sign-in lasts as long as the temporary
// credentials do, then the account signs in again.
async function pollTicket(ticketId, secret) {
  const url = `${TICKET}?${new URLSearchParams({ ticket_id: ticketId, secret })}`
  for (let i = 1; i <= 10; i++) {
    await new Promise((ok) => setTimeout(ok, 1000))
    const res = await fetch(url, { headers: { Accept: "application/json" } })
    if (res.ok) {
      const w = await res.json()
      const c = w?.credential
      if (!c?.access) throw new Error("ticket exchange gave no credentials")
      return {
        credentials: {
          access_key_id: c.access,
          secret_access_key: c.secret,
          security_token: c.securitytoken,
          expiration: c.expires_at,
        },
        refresh_token: "",
      }
    }
  }
  throw new Error("ticket exchange failed after 10 attempts")
}

// currentUser names the account (domain and user ids), as the CLI keeps it.
async function currentUser(creds) {
  try {
    const answer = await signedRead(CURRENT_USER, creds, fetch, SNAP_EXTRA_HEADERS)
    return answer?.ok ? safeJson(answer.text) : null
  } catch {
    return null
  }
}

// Start the loopback callback server on 127.0.0.1:port>=10000. It takes
// one GET to the callback path, exactly as sent: an authorization `code`
// (exchanged at STS, PKCE + DPoP) or a `secret` (the ticket flow,
// exchanged at /login/ticket). Either way the browser is sent on to the
// portal's own result page — never to the `redirect` parameter, which
// would forward the callback to anywhere.
function startOAuthCallbackServer({ verifier, pair, ticketId }) {
  let resolveResult
  let rejectResult
  const result = new Promise((resolve, reject) => {
    resolveResult = resolve
    rejectResult = reject
  })
  let answered = false

  const server = createServer((request, response) => {
    // The path as sent, not as a URL would normalise it.
    const raw = request.url ?? "/"
    const query = raw.indexOf("?")
    if ((query < 0 ? raw : raw.slice(0, query)) !== REDIRECT_PATH) {
      response.writeHead(404).end("Not found")
      return
    }
    if (request.method !== "GET") {
      response.writeHead(405, { Allow: "GET" }).end("Method not allowed")
      return
    }
    // One sign-in, one callback: another one for the same flow is refused.
    if (answered) {
      response.writeHead(409).end("This sign-in is already being completed")
      return
    }
    const port = request.socket.localPort ?? 0
    const url = new URL(raw, `http://127.0.0.1:${port}`)
    const code = url.searchParams.get("code")
    const secret = url.searchParams.get("secret")
    // The ticket flow's portal callback carries a `redirect` for the
    // page to land on; the browser is still sent only to the portal's
    // own result page, never to that parameter.
    const sendHome = (ok) => response.writeHead(307, { Location: buildPortalLoginResultUrl(ok) }).end()

    if (!code && !secret) {
      answered = true
      sendHome(false)
      const said = firstOf(url.searchParams.get("error_description"), url.searchParams.get("error"))
      rejectResult(new Error(`CodeArts sign-in failed: ${said || "the callback came back without an authorization code"}`))
      return
    }
    answered = true
    const finish = (env) => {
      const cred = credentialFromTokenResponse(env, verifier, pair, CLIENT_ID)
      resolveResult({ access: JSON.stringify(cred), refresh: env.refresh_token ?? "", expires: expiresFromCredential(cred) })
    }
    if (secret) {
      void pollTicket(ticketId, secret).then(
        (env) => {
          sendHome(true)
          finish(env)
        },
        (error) => {
          sendHome(false)
          rejectResult(error)
        },
      )
      return
    }
    void exchangeAuthorizationCode(code, verifier, port, pair, fetch).then(
      (env) => {
        sendHome(true)
        finish(env)
      },
      (error) => {
        sendHome(false)
        rejectResult(error)
      },
    )
  })

  return listenOnCallbackPort(server).then((port) => ({ port, server, result }))
}

const CALLBACK_PORT_TRIES = 20
const randomCallbackPort = () => Math.floor(Math.random() * (65_536 - MIN_CALLBACK_PORT)) + MIN_CALLBACK_PORT

// Listen on 127.0.0.1: the port the system gives, or, when that is below
// 10000, a random one >= 10000, another while the one picked is taken.
function listenOnCallbackPort(server) {
  return new Promise((resolve, reject) => {
    let tries = 0
    const tryListen = (port) => {
      const failed = (e) => {
        if (port !== 0 && e?.code === "EADDRINUSE" && ++tries < CALLBACK_PORT_TRIES) tryListen(randomCallbackPort())
        else reject(e)
      }
      server.once("error", failed)
      server.listen(port, "127.0.0.1", () => {
        server.off("error", failed)
        const address = server.address()
        const assigned = typeof address === "object" && address ? address.port : 0
        if (assigned >= MIN_CALLBACK_PORT) {
          resolve(assigned)
          return
        }
        server.close(() => tryListen(randomCallbackPort()))
      })
    }
    tryListen(0)
  })
}

// Start an OAuth flow and return its login URL immediately (magpie opens
// it). The result resolves once the browser is redirected back and the
// exchange answers; the callback server is closed as soon as the result
// settles.
async function startOAuthFlow() {
  const verifier = b64url(randomBytes(48)) // PKCE: S256 of this is the challenge
  const challenge = b64url(createHash("sha256").update(verifier).digest())
  const ticketId = randomBytes(32).toString("hex").slice(0, 64)
  const pair = await dpopKeyPair()
  const { port, server, result } = await startOAuthCallbackServer({ verifier, pair, ticketId })
  const loginUrl = buildLoginUrl(port, challenge, ticketId)

  let closed = false
  const close = async () => {
    if (closed) return
    closed = true
    await new Promise((resolve) => server.close(() => resolve()))
  }

  const resultWithUrl = Promise.race([
    result,
    new Promise((_, reject) => {
      const timer = setTimeout(() => reject(new Error("CodeArts OAuth login timed out")), CALLBACK_TIMEOUT)
      timer.unref?.()
    }),
  ]).then((outcome) => ({ ...outcome, loginUrl }))

  // Settle in the background so an early result never becomes an
  // unhandled rejection, and so the listening socket is always released.
  resultWithUrl.catch(() => {}).finally(() => { void close() })

  return { loginUrl, result: resultWithUrl, close }
}

// ---- the CodeArts Agent on this machine --------------------------------
//
// The CodeArts Agent IDE keeps its own sign-in in its VS Code-style
// state database: `state.vscdb` (SQLite) in its globalStorage, table
// `ItemTable`, key `huaweicloud.codearts-snap`, whose
// `userInfoKey.originData` holds the STS triple (accessKey, secretKey,
// securityToken), domainId and expiresAt.
//
// The file is the IDE's: it is only ever read, by copying it (and its
// journal) into a temporary folder of our own and opening the copy, so
// the IDE's database is never locked, opened or written. A sign-in from
// it is renewed by reading it again (the IDE renews its own, about every
// two hours); nothing is written back.

const IDE_SOURCE = "codearts-agent-ide"
const IDE_STATE_KEY = "huaweicloud.codearts-snap"
const IDE_APP_DIR = "codearts-agent"
const IDE_DB_MAX_BYTES = 256 * 1024 * 1024

function ideStatePath(platform = process.platform, env = process.env, home = os.homedir()) {
  const tail = [IDE_APP_DIR, "User", "globalStorage", "state.vscdb"]
  if (platform === "win32") {
    const appData = firstOf(env?.APPDATA) || (firstOf(home) ? path.win32.join(home, "AppData", "Roaming") : "")
    return appData ? path.win32.join(appData, ...tail) : ""
  }
  if (platform === "darwin") return firstOf(home) ? path.posix.join(home, "Library", "Application Support", ...tail) : ""
  const xdg = firstOf(env?.XDG_CONFIG_HOME)
  const config = xdg && path.posix.isAbsolute(xdg) ? xdg : firstOf(home) ? path.posix.join(home, ".config") : ""
  return config ? path.posix.join(config, ...tail) : ""
}

// Open a SQLite file with Bun's driver, or Node's.
async function openSqlite(file) {
  try {
    const { Database } = await import("bun:sqlite")
    return new Database(file)
  } catch (e) {
    if (typeof Bun !== "undefined") throw e
  }
  const { DatabaseSync } = await import("node:sqlite")
  return new DatabaseSync(file)
}

// The credential in the IDE's `huaweicloud.codearts-snap` value, as
// `{ cred }`, or `{ reason }` when it holds none.
function ideCredentialFromValue(value) {
  const text = typeof value === "string" ? value : value instanceof Uint8Array ? new TextDecoder().decode(value) : ""
  if (!text) return { reason: "CodeArts Agent is not signed in on this machine" }
  const stored = safeJson(text)
  if (!stored) return { reason: "CodeArts Agent's stored sign-in could not be read" }
  let user = stored.userInfoKey
  if (typeof user === "string") user = safeJson(user)
  let origin = asRecord(user).originData
  if (typeof origin === "string") origin = safeJson(origin)
  origin = asRecord(origin)
  const ak = firstOf(origin.accessKey)
  const sk = firstOf(origin.secretKey)
  const token = firstOf(origin.securityToken)
  if (!ak || !sk || !token) return { reason: "CodeArts Agent is not signed in on this machine (its stored sign-in has no credential)" }
  const domainId = firstOf(String(origin.domainId ?? ""))
  if (!domainId) return { reason: "CodeArts Agent's stored sign-in names no account (domainId)" }
  const expires = vendorDate(origin.expiresAt)
  return {
    cred: {
      access_key_id: ak,
      secret_access_key: sk,
      security_token: token,
      ...(expires ? { expires_at: new Date(expires).toISOString() } : {}),
      domain_id: domainId,
      source: IDE_SOURCE,
    },
  }
}

// Read the IDE's sign-in from `file`: `{ cred }`, or `{ reason, missing? }`.
// Never throws, never writes or opens the IDE's own file.
async function readIdeCredential(file, { tmp = os.tmpdir() } = {}) {
  if (!file) return { reason: "there is no place to look for CodeArts Agent on this system", missing: true }
  let st
  try {
    st = fs.statSync(file)
  } catch (e) {
    return e?.code === "ENOENT"
      ? { reason: "CodeArts Agent is not installed or not signed in on this machine", missing: true }
      : { reason: "CodeArts Agent's state.vscdb could not be read" }
  }
  if (!st.isFile() || st.size === 0 || st.size > IDE_DB_MAX_BYTES) return { reason: "CodeArts Agent's state.vscdb could not be read" }
  let dir = ""
  let db
  try {
    dir = fs.mkdtempSync(path.join(tmp, "codearts-ide-"))
    const copy = path.join(dir, "state.vscdb")
    fs.writeFileSync(copy, fs.readFileSync(file), { mode: 0o600 })
    // What the IDE hasn't folded into the file yet: its write-ahead log,
    // or a rollback journal a write left behind.
    for (const suffix of ["-wal", "-journal"]) {
      let bytes
      try {
        bytes = fs.readFileSync(file + suffix)
      } catch {
        continue
      }
      fs.writeFileSync(copy + suffix, bytes, { mode: 0o600 })
    }
    db = await openSqlite(copy)
    // Finalized before the close: an open statement keeps the file open
    // (and on Windows an open file can't be removed, which would leave
    // this copy of the sign-in behind).
    const stmt = db.prepare("SELECT value FROM ItemTable WHERE key = ?")
    let row
    try {
      row = stmt.get(IDE_STATE_KEY)
    } finally {
      stmt.finalize?.()
    }
    return ideCredentialFromValue(row?.value)
  } catch {
    return { reason: "CodeArts Agent's state.vscdb could not be read" }
  } finally {
    try {
      db?.close()
    } catch {
      /* gone with the folder */
    }
    if (dir) {
      try {
        fs.rmSync(dir, { recursive: true, force: true })
      } catch {
        /* best effort */
      }
    }
  }
}

// A digest of `file`'s bytes, read in pieces: `""` when there is no such
// file, `null` when it couldn't be read.
function fileDigest(file) {
  let fd
  try {
    fd = fs.openSync(file, "r")
  } catch (e) {
    return e?.code === "ENOENT" ? "" : null
  }
  try {
    const hash = createHash("sha1")
    const buf = Buffer.allocUnsafe(1 << 20)
    let total = 0
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null)
      if (n === 0) break
      total += n
      if (total > IDE_DB_MAX_BYTES) return null
      hash.update(n === buf.length ? buf : buf.subarray(0, n))
    }
    return `${total}:${hash.digest("hex")}`
  } catch {
    return null
  } finally {
    try {
      fs.closeSync(fd)
    } catch {
      /* closed */
    }
  }
}

// A reader of the IDE's sign-in at `file`, read again only when the file
// changed (by its bytes and those of its -wal and -journal).
function ideReader(file) {
  let last = null
  return async () => {
    let stamp = ""
    try {
      const st = fs.statSync(file)
      if (!st.isFile()) throw new Error("not a file")
      const main = fileDigest(file)
      if (!main) throw new Error("unread")
      stamp = `${st.ino}:${main}`
      for (const suffix of ["-wal", "-journal"]) {
        const d = fileDigest(file + suffix)
        if (d === null) throw new Error("unread")
        if (d) stamp += `|${suffix}:${d}`
      }
    } catch {
      stamp = ""
    }
    if (stamp && last?.stamp === stamp) return last.result
    const result = await readIdeCredential(file)
    last = stamp ? { stamp, result } : null
    return result
  }
}

// Check an IDE credential with `current/user` before signing in with it,
// and read the account's name there. `{ error }` only when CodeArts
// turns the credential away (401/403); a read that fails otherwise signs
// in all the same, without the name.
async function checkIdeCredential(cred, fetcher) {
  const answer = await signedRead(CURRENT_USER, cred, fetcher, SNAP_EXTRA_HEADERS)
  if (answer && (answer.status === 401 || answer.status === 403)) {
    return { error: `CodeArts turned the CodeArts Agent's sign-in away (HTTP ${answer.status}): open CodeArts Agent so it signs in again, then try again` }
  }
  if (!answer?.ok) return { fields: {} }
  const raw = asRecord(safeJson(answer.text))
  const user = asRecord("data" in raw ? raw.data : raw)
  const name = firstOf(user.user_name, user.userName)
  const id = firstOf(String(user.user_id ?? user.userId ?? ""))
  return { fields: { ...(name ? { user_name: name } : {}), ...(id ? { user_id: id } : {}) } }
}

// The IDE's sign-in read again, in place of a renewal: the account's
// own, renewed by the IDE. Throws (for now, never for good) when the
// file can't be read, holds another account, or the IDE hasn't renewed
// it yet.
async function renewFromIde(cred, read) {
  const got = await read()
  if (!got.cred) throw new Error(`CodeArts: ${got.reason}; open CodeArts Agent and sign in there`)
  const next = got.cred
  if (next.domain_id !== cred.domain_id) throw new Error("CodeArts: CodeArts Agent on this machine is signed in to another account now")
  if (next.access_key_id === cred.access_key_id && next.security_token === cred.security_token) {
    throw new Error("CodeArts: CodeArts Agent hasn't renewed its sign-in yet; open CodeArts Agent on this machine")
  }
  const kept = Object.fromEntries(["session_id", "user_name", "user_id", "user_phone"].filter((k) => cred[k]).map((k) => [k, cred[k]]))
  return { ...next, ...kept }
}

// ---- chat body preparation --------------------------------------------

// Is `model` one of the account's free models, sent with the signed
// `maas_type: benefit` header? `state.benefit` is the account's own list
// once read (null until then, when the fallback stands); one the
// gateway said has no benefit (`state.noBenefit`) is not.
function isBenefitModel(model, state) {
  const id = String(upstreamModelId(model) ?? "")
  const free = state?.benefit ? state.benefit.has(id) : BENEFIT_MODEL_FALLBACK.includes(id)
  return free && !state?.noBenefit?.has(id)
}

// Can `model` be called without the benefit header: one of the account's
// builtin models, or not known yet?
function isRegularModel(model, state) {
  return !state?.regular || state.regular.has(String(upstreamModelId(model) ?? ""))
}

// Turn a request body (string / bytes / stream / blob) into bytes.
async function toBytes(body) {
  if (body == null) return new Uint8Array()
  if (typeof body === "string") return utf8(body)
  if (body instanceof Uint8Array) return body
  if (body instanceof ArrayBuffer) return new Uint8Array(body)
  if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength)
  if (typeof body?.getReader === "function") {
    const chunks = []
    const reader = body.getReader()
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      chunks.push(typed(value))
    }
    const total = chunks.reduce((n, c) => n + c.length, 0)
    const out = new Uint8Array(total)
    let offset = 0
    for (const c of chunks) {
      out.set(c, offset)
      offset += c.length
    }
    return out
  }
  if (typeof body?.arrayBuffer === "function") return new Uint8Array(await body.arrayBuffer())
  return utf8(String(body))
}

// Reshape a chat body into what the gateway accepts and meters:
//   - the bare model id, without the host's `codearts/` prefix;
//   - thinking asked for explicitly (unless the caller said, or the
//     plugin's `thinking: false` option), so `content` carries only the
//     reply;
//   - tool names within the gateway's 64 characters (`names`, short →
//     the agent's own, to put back in the answer; null when none was
//     cut);
//   - the output budget inside the gateway's 65536;
//   - `stop` left out: the mainland gateway refuses every non-empty one;
//   - always `stream: true`. CodeArts meters only streamed answers — a
//     non-streaming 200 returns tokens yet leaves the credits untouched —
//     so a caller that asked for JSON gets the stream folded back
//     (`fold`).
// A body that is not a chat (no `model` + `messages`) gives null.
function prepareChatBody(parsed, { thinking = true } = {}) {
  if (!parsed || typeof parsed.model !== "string" || !Array.isArray(parsed.messages)) return null
  const body = { ...parsed, model: upstreamModelId(parsed.model) }
  const names = shortenToolNames(body)
  // `reasoning_effort` is the caller's or the agent's pick: a level this
  // model does not take is dropped rather than left to turn the whole
  // request away. "No thinking" is the one thing the level alone does
  // not do (measured: `reasoning_effort: none` still thought), so
  // `thinking: disabled` is the switch for it.
  const spoken = typeof body.reasoning_effort === "string" ? body.reasoning_effort.trim().toLowerCase() : ""
  const levels = reasoningLevelsOf(body.model)
  if (spoken !== "") {
    if (NO_THINKING.has(spoken)) {
      delete body.reasoning_effort
      if (body.thinking === undefined) body.thinking = DISABLE_THINKING
    } else if (levels.length === 0 || levels.includes(spoken)) {
      body.reasoning_effort = spoken
    } else {
      delete body.reasoning_effort
    }
  }
  const injected = thinking && spoken === "" && body.thinking === undefined
  if (injected) body.thinking = ENABLE_THINKING
  // GLM holds a tool call's arguments back until the whole call is
  // written and then sends them in one chunk: nothing reaches the
  // gateway meanwhile, and its 60 s idle timeout cuts the reply off once
  // a call takes longer than that to write. `tool_stream` streams the
  // arguments as they are written.
  const toolStream = GLM_MODEL.test(String(body.model ?? "")) &&
    Array.isArray(body.tools) && body.tools.length > 0 && body.tool_stream === undefined
  if (toolStream) body.tool_stream = true
  for (const k of ["max_tokens", "max_completion_tokens"]) {
    if (typeof body[k] === "number" && body[k] > MAX_OUTPUT_TOKENS) body[k] = MAX_OUTPUT_TOKENS
  }
  // The mainland gateway refuses every non-empty `stop`: a reply that
  // runs past a stop word beats one refused.
  if ("stop" in body) delete body.stop
  const fold = body.stream !== true
  body.stream = true
  return { body, fold, injected, names, toolStream }
}

// ---- tool names over the gateway's limit -------------------------------
//
// CodeArts turns away a function name over 64 characters ("Function name
// […] length over limit, maximum is 64", InferHub.001001017.413), and an
// agent's MCP tools are often longer. A longer name goes as its first 55
// characters, `_`, and 8 hex of its SHA-256, 64 in all. The same name is
// cut the same way on every request, so a call in the history keeps
// matching its tool, and two names that start alike differ in their
// hash.

const TOOL_NAME_LIMIT = 64
const TOOL_NAME_KEEP = 55

function cutToolName(name) {
  let head = name.slice(0, TOOL_NAME_KEEP)
  // never half a surrogate pair
  if (/[\uD800-\uDBFF]$/.test(head)) head = head.slice(0, -1)
  const hex = createHash("sha256").update(name).digest("hex").slice(0, TOOL_NAME_LIMIT - TOOL_NAME_KEEP - 1)
  return `${head}_${hex}`
}

// shortenToolNames cuts the names of `body`'s tool declarations and of
// every tool call and result in its messages, so a history that names
// the long name still matches the declaration the gateway sees. Returns
// the short → original map (null when nothing was cut).
function shortenToolNames(body) {
  let names = null
  const cut = (n) => {
    if (typeof n !== "string" || n.length <= TOOL_NAME_LIMIT) return n
    const c = cutToolName(n)
    if (names === null) names = new Map()
    if (!names.has(c)) names.set(c, n)
    return c
  }
  for (const t of Array.isArray(body.tools) ? body.tools : []) {
    const fn = t?.function
    if (fn && typeof fn.name === "string") fn.name = cut(fn.name)
  }
  for (const m of Array.isArray(body.messages) ? body.messages : []) {
    if (typeof m?.name === "string") m.name = cut(m.name)
    if (typeof m?.tool_call_id === "string") {
      // the id, not the name: left as it is
    }
    for (const c of Array.isArray(m?.tool_calls) ? m.tool_calls : []) {
      const fn = c?.function
      if (fn && typeof fn.name === "string") fn.name = cut(fn.name)
    }
    if (m?.function_call && typeof m.function_call.name === "string") m.function_call.name = cut(m.function_call.name)
  }
  return names
}

// restoreToolNames puts the agent's own names back in a completion.
function restoreToolNames(completion, names) {
  if (!names) return completion
  for (const choice of Array.isArray(completion?.choices) ? completion.choices : []) {
    const msg = choice?.message
    if (!msg || typeof msg !== "object") continue
    for (const c of Array.isArray(msg.tool_calls) ? msg.tool_calls : []) {
      const name = c?.function?.name
      if (typeof name === "string" && names.has(name)) c.function.name = names.get(name)
    }
    if (msg.function_call && names.has(msg.function_call.name)) msg.function_call.name = names.get(msg.function_call.name)
  }
  return completion
}

// A stream with the agent's own names back in its tool calls. A call's
// name usually comes whole in one delta; should the gateway send it in
// pieces, the pieces of a cut name past its first 55 characters (the
// part that differs from the agent's) are held until the name is whole,
// then the rest of the agent's name goes in their place.
function restoreToolNamesInStream(stream, names) {
  if (!names) return stream
  const cuts = [...names.keys()]
  const calls = new Map() // `${choice}:${call}` → { got, sent }
  const enc = new TextEncoder()
  const dec = new TextDecoder()
  let pending = ""
  const named = (key, piece) => {
    const c = calls.get(key) ?? { got: "", sent: 0 }
    calls.set(key, c)
    if (names.has(piece)) {
      const own = names.get(piece)
      c.got = own
      c.sent = own.length
      return own
    }
    c.got += piece
    let out
    if (names.has(c.got)) {
      const own = names.get(c.got)
      out = own.slice(c.sent)
      c.sent = own.length
      c.got = own
    } else if (c.got.length < TOOL_NAME_LIMIT && cuts.some((cut) => cut.startsWith(c.got))) {
      const upTo = Math.min(c.got.length, TOOL_NAME_KEEP)
      out = upTo > c.sent ? c.got.slice(c.sent, upTo) : ""
      c.sent = Math.max(c.sent, upTo)
    } else {
      out = c.got.slice(c.sent)
      c.sent = c.got.length
    }
    return out
  }
  const held = () => {
    const choices = []
    for (const [key, c] of calls) {
      if (c.sent >= c.got.length) continue
      const [ci, ti] = key.split(":").map(Number)
      choices.push({ index: ci, delta: { tool_calls: [{ index: ti, function: { name: c.got.slice(c.sent) } }] } })
      c.sent = c.got.length
    }
    return choices.length ? `data: ${JSON.stringify({ choices })}\n\n` : ""
  }
  const line = (l) => {
    const t = l.replace(/\r$/, "")
    if (!t.startsWith("data:")) return l
    const payload = t.slice(5).trim()
    if (payload === "[DONE]") return held() + l
    if (!payload.includes("tool_calls") && !payload.includes("function_call")) return l
    const ev = safeJson(payload)
    if (!ev || !Array.isArray(ev.choices)) return l
    let changed = false
    for (const [ci, choice] of ev.choices.entries()) {
      const delta = choice?.delta
      if (!delta || typeof delta !== "object") continue
      const index = Number.isInteger(choice.index) ? choice.index : ci
      for (const [k, call] of (Array.isArray(delta.tool_calls) ? delta.tool_calls : []).entries()) {
        const fn = call?.function
        if (!fn || typeof fn.name !== "string") continue
        const out = named(`${index}:${Number.isInteger(call.index) ? call.index : k}`, fn.name)
        if (out !== fn.name) {
          fn.name = out
          changed = true
        }
      }
      if (delta.function_call && typeof delta.function_call.name === "string") {
        const out = named(`${index}:fc`, delta.function_call.name)
        if (out !== delta.function_call.name) {
          delta.function_call.name = out
          changed = true
        }
      }
    }
    return changed ? `data: ${JSON.stringify(ev)}${l.endsWith("\r") ? "\r" : ""}` : l
  }
  const reader = stream.getReader()
  return new ReadableStream({
    async pull(controller) {
      for (;;) {
        const { done, value } = await reader.read()
        if (done) {
          let rest = pending + dec.decode()
          pending = ""
          if (rest) rest = line(rest)
          rest += held()
          if (rest) controller.enqueue(enc.encode(rest))
          controller.close()
          return
        }
        pending += dec.decode(value, { stream: true })
        const cut = pending.lastIndexOf("\n")
        if (cut < 0) continue
        const whole = pending.slice(0, cut)
        pending = pending.slice(cut + 1)
        controller.enqueue(enc.encode(whole.split("\n").map(line).join("\n") + "\n"))
        return
      }
    },
    cancel(reason) {
      return reader.cancel(reason)
    },
  })
}

// ---- reading the gateway's answers -------------------------------------

// The JSON payloads of an SSE body, in arrival order, `[DONE]` skipped.
function parseSseEvents(text) {
  const events = []
  for (const line of String(text).split(/\r?\n/)) {
    const s = line.trim()
    if (!s.startsWith("data:")) continue
    const payload = s.slice(5).trim()
    if (!payload || payload === "[DONE]") continue
    const parsed = safeJson(payload)
    if (parsed) events.push(parsed)
  }
  return events
}

// The error code an answer carries (`TM.00001041`, `InferHub.4291.200`, …), or "".
function errorCodeOf(text) {
  const m = /"(?:error_code|code)"\s*:\s*"((?:[A-Za-z]+\.)*[A-Za-z]*[0-9][0-9A-Za-z.]*)"/.exec(String(text ?? ""))
  return m ? m[1] : ""
}

// The vendor's own words for an error, so the agent can show them.
function errorMessageOf(text) {
  const m = /"(?:error_msg|message)"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(String(text ?? ""))
  if (!m) return ""
  try {
    return JSON.parse(`"${m[1]}"`)
  } catch {
    return m[1]
  }
}

// APIG signs a body of 12 MB at most. A larger one comes back as a 401
// `APIG.0301` "body too large" after ~30s: the request's size, not the
// sign-in, so it is never renewed or marked.
const MAX_SIGNED_BODY = 12 * 1024 * 1024
const isBodyTooLarge = (text) => /body too large/i.test(String(text ?? ""))
function bodyTooLargeResponse(bytes, code = "", limit = 12) {
  const mb = (bytes / (1024 * 1024)).toFixed(1)
  return errorResponse(413, code, `CodeArts 网关只接受 ${limit} MB 以内的请求，这次请求有 ${mb} MB（通常是对话里的图片）。请新开会话、压缩上下文，或去掉较大的图片后再试`)
}

// Past APIG, InferHub takes a chat of about 10 MB at most. A larger one
// is answered `InferHub.001001005.400` "The request param is invalid",
// the same code a bad parameter gets — that code on a body this large is
// the size, so it is said as the size: a 413, never a retry or a fault
// of the account.
const INFERHUB_BODY_LIMIT = 10 * 1000 * 1000
const isOverInferHubLimit = (bytes, codeOrText) => bytes > INFERHUB_BODY_LIMIT && /InferHub\.001001005\b/.test(String(codeOrText ?? ""))

// A 401/400 that only means the temporary AK/SK/security-token went stale.
const isStaleCredential = (text) => /APIG\.0(301|307|602)|security token has expired|verify ak sk signature fail/i.test(String(text ?? ""))

// Codes magpie should treat as "try another account later": quota or a
// rate limit.
const isRateLimitCode = (code) => /4291|8111\d|(^|\.)429(\.|$)/.test(String(code ?? ""))

// An image sent to a text-only model (InferHub.001001020.406 "The
// request model is not multimodal"): the request's content, which no
// retry and no other account changes.
const isNotMultimodal = (codeOrText) => /InferHub\.001001020\.406|not multimodal/i.test(String(codeOrText ?? ""))

// The status for an error the gateway put inside a 200: 429 for a spent
// quota or a rate limit (magpie moves to another account), 400 for a
// model or benefit the account doesn't have (retrying can't help), 502
// for the rest.
function embeddedErrorStatus(code) {
  if (isRateLimitCode(code)) return 429
  if (/(^|\.)40[0-4](\.|$)|InferHub\.400[0-9]\./.test(String(code ?? ""))) return 400
  if (isNotMultimodal(code)) return 400
  return 502
}

// Does this event carry part of an answer (not only a role or a
// keepalive)?
function eventHasContent(event) {
  const choice = Array.isArray(event?.choices) ? event.choices[0] : undefined
  if (!choice) return false
  if (choice.finish_reason != null || choice.message) return true
  const delta = asRecord(choice.delta)
  if (typeof delta.content === "string" && delta.content) return true
  if (typeof delta.reasoning_content === "string" && delta.reasoning_content) return true
  return Array.isArray(delta.tool_calls) && delta.tool_calls.length > 0
}

// What the head of a 200 body is: "answer", an error code, or undefined
// (read on). The gateway reports the session cap, a spent quota or an
// unknown model as an error event inside a 200, sometimes after an
// empty role-only delta, and a 200 never fails over — the caller just
// saw an empty reply.
function classifyHead(text, done) {
  if (parseSseEvents(text).some(eventHasContent)) return "answer"
  if (done && Array.isArray(safeJson(text)?.choices)) return "answer"
  const code = errorCodeOf(text)
  // Wait for the error event's end, so its message is whole.
  if (code) return done || /\n/.test(text.slice(text.indexOf(code))) ? code : undefined
  // The stream's own end, never a "[DONE]" inside an event: the
  // gateway's rate-limit error carries `"text":"[DONE]"`.
  if (done || /^data:\s*\[DONE\]\s*$/m.test(text)) return "answer"
  return undefined
}

// Read a 200's head until it is an answer or an error; keep what was read.
async function peekAnswer(res) {
  const head = { code: "", text: "", chunks: [], reader: null, decoder: new TextDecoder() }
  if (!res.body) return head
  head.reader = res.body.getReader()
  let done = false
  for (;;) {
    const verdict = classifyHead(head.text, done)
    if (verdict) {
      if (verdict !== "answer") head.code = verdict
      break
    }
    if (head.text.length >= SSE_PEEK_LIMIT) break
    const r = await head.reader.read()
    if (r.done) {
      done = true
      continue
    }
    head.chunks.push(typed(r.value))
    head.text += head.decoder.decode(r.value, { stream: true })
  }
  // An error answer is dropped; not awaited, as Node's cancel can hang
  // on a live body.
  if (head.code) void head.reader.cancel().catch(() => {})
  return head
}

// Headers for a body handed over re-read: length/encoding no longer hold.
function streamHeaders(headers) {
  const out = new Headers(headers)
  out.delete("content-encoding")
  out.delete("content-length")
  return out
}

// The peeked bytes, then the rest of the stream; `release` once it ends.
function replayBody(head, release) {
  let i = 0
  return new ReadableStream({
    async pull(controller) {
      try {
        if (i < head.chunks.length) {
          controller.enqueue(head.chunks[i++])
          return
        }
        const { done, value } = head.reader ? await head.reader.read() : { done: true }
        if (done) {
          release()
          controller.close()
          return
        }
        controller.enqueue(typed(value))
      } catch (e) {
        release()
        controller.error(e)
      }
    },
    cancel(reason) {
      release()
      void head.reader?.cancel(reason).catch(() => {})
    },
  })
}

// Fold streamed `choices[].delta` chunks into one OpenAI completion object.
function completionFromChunks(events) {
  const first = events[0] ?? {}
  const content = []
  const reasoning = []
  const toolCalls = []
  const open = new Map() // upstream index -> the call being written there
  let finish = null
  let usage = null
  let model = first.model
  for (const ev of events) {
    if (ev.usage) usage = ev.usage
    if (typeof ev.model === "string" && ev.model) model = ev.model
    const choice = Array.isArray(ev.choices) ? ev.choices[0] : undefined
    if (!choice) continue
    if (choice.finish_reason != null) finish = choice.finish_reason
    const delta = asRecord(choice.delta)
    if (typeof delta.content === "string") content.push(delta.content)
    if (typeof delta.reasoning_content === "string") reasoning.push(delta.reasoning_content)
    for (const call of Array.isArray(delta.tool_calls) ? delta.tool_calls : []) {
      // a new id at an index in use is a new call, not more of the open
      // one: two calls at one index ran together as {"a"}{"b"}
      let slot = open.get(num(call.index))
      const id = typeof call.id === "string" ? call.id : ""
      if (!slot || (id && slot.id && id !== slot.id)) {
        slot = { id: "", type: "function", function: { name: "", arguments: "" } }
        if (toolCalls[num(call.index)]) toolCalls.push(slot)
        else toolCalls[num(call.index)] = slot
        open.set(num(call.index), slot)
      }
      if (typeof call.id === "string" && call.id) slot.id = call.id
      if (typeof call.type === "string" && call.type) slot.type = call.type
      if (typeof call.function?.name === "string") slot.function.name += call.function.name
      if (typeof call.function?.arguments === "string") slot.function.arguments += call.function.arguments
    }
  }
  const message = { role: "assistant", content: content.join("") }
  if (reasoning.length > 0) message.reasoning_content = reasoning.join("")
  const calls = toolCalls.filter(Boolean)
  if (calls.length > 0) message.tool_calls = calls
  return {
    id: firstOf(first.id) || `chatcmpl-${randomHex(12)}`,
    object: "chat.completion",
    created: num(first.created) || Math.floor(Date.now() / 1000),
    model,
    choices: [{ index: 0, message, finish_reason: finish ?? (calls.length ? "tool_calls" : "stop") }],
    ...(usage ? { usage } : {}),
  }
}

// Answer a caller that asked for JSON: read the whole stream, fold it.
async function foldAnswer(res, head, names = null) {
  let text = head.text
  if (head.reader) {
    for (;;) {
      const { done, value } = await head.reader.read()
      if (done) break
      text += head.decoder.decode(value, { stream: true })
    }
    text += head.decoder.decode()
  }
  const headers = streamHeaders(res.headers)
  headers.set("content-type", "application/json")
  const events = parseSseEvents(text)
  if (events.some((ev) => Array.isArray(ev.choices) && ev.choices.length > 0)) {
    return new Response(JSON.stringify(restoreToolNames(completionFromChunks(events), names)), { status: res.status, statusText: res.statusText, headers })
  }
  // The gateway answered JSON after all, or nothing at all.
  const whole = safeJson(text)
  if (Array.isArray(whole?.choices)) {
    const body = names ? JSON.stringify(restoreToolNames(whole, names)) : text
    return new Response(body, { status: res.status, statusText: res.statusText, headers })
  }
  const code = errorCodeOf(text)
  return errorResponse(code ? embeddedErrorStatus(code) : 502, code, firstOf(errorMessageOf(text), "the gateway returned an empty answer"))
}

// An OpenAI-shaped error carrying the vendor's code and words (magpie
// adds the provider name).
function errorResponse(status, code, message, extraHeaders = {}) {
  return new Response(
    JSON.stringify({ error: { message: `${message}${code ? ` (${code})` : ""}`, type: status === 429 ? "rate_limit_exceeded" : "upstream_error", code: code || null } }),
    { status, headers: { "content-type": "application/json", ...extraHeaders } },
  )
}

// A 401 magpie reads as "this sign-in is gone": it marks it and fails over.
function signInExpiredResponse(text) {
  const body = text || JSON.stringify({ error: { message: "the sign-in expired; sign in again", type: "authentication_error" } })
  return new Response(body, { status: 401, headers: { "content-type": "application/json", "X-Magpie-Sign-In": "expired" } })
}

// A stale credential that couldn't be renewed: turned away for good, a
// 401 that marks the sign-in; or only for now (STS unreachable, a DPoP
// proof refused), a 503 that keeps it, for magpie to try again.
function unrenewedResponse(context, text) {
  if (context.signInDead?.()) return signInExpiredResponse(text)
  return errorResponse(503, errorCodeOf(text), "临时凭据已过期，续期暂时失败，请稍后再试", { "X-Magpie-Sign-In": "kept" })
}

// Rebuild a response whose body was read, keeping the vendor's answer.
function rebuildResponse(res, text, extraHeaders = {}) {
  const headers = streamHeaders(res.headers)
  for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v)
  return new Response(text, { status: res.status, statusText: res.statusText, headers })
}

// Mark a 401/403 the way magpie reads a sign-in that is gone.
function withSignInMark(res) {
  if (res.status !== 401 && res.status !== 403) return res
  const h = new Headers(res.headers)
  h.set("X-Magpie-Sign-In", "expired")
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h })
}

// ---- the account's session budget --------------------------------------

// Per-account gate for in-flight chats: a burst queues here rather than
// come back as `TM.00001041`. `acquire` resolves to that permit's
// release (safe to call twice); a permit is let go by itself after
// PERMIT_MAX_HOLD_MS.
function createConcurrencyGate(limit) {
  let active = 0
  const waiters = []
  const grant = () => {
    active += 1
    let held = true
    const release = () => {
      if (!held) return
      held = false
      clearTimeout(timer)
      active -= 1
      while (active < limit && waiters.length > 0) waiters.shift().admit()
    }
    const timer = setTimeout(release, PERMIT_MAX_HOLD_MS)
    timer.unref?.()
    return release
  }
  return {
    get active() { return active },
    get waiting() { return waiters.length },
    acquire(signal) {
      if (signal?.aborted) return Promise.reject(abortError(signal))
      if (active < limit) return Promise.resolve(grant())
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          const i = waiters.indexOf(waiter)
          if (i >= 0) waiters.splice(i, 1)
          reject(abortError(signal))
        }
        const waiter = {
          admit() {
            signal?.removeEventListener("abort", onAbort)
            resolve(grant())
          },
        }
        signal?.addEventListener("abort", onAbort, { once: true })
        waiters.push(waiter)
      })
    },
  }
}

function abortError(signal) {
  return signal?.reason instanceof Error ? signal.reason : new DOMException("The operation was aborted.", "AbortError")
}

// Sleep, but give up as soon as the caller aborts the request.
function delay(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal))
      return
    }
    const onAbort = () => {
      clearTimeout(timer)
      reject(abortError(signal))
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    signal?.addEventListener("abort", onAbort, { once: true })
  })
}

// The wait before retry `attempt` (±20% so concurrent callers spread out).
function retryDelayMs(attempt, delays = SESSION_RETRY_DELAYS_MS) {
  const base = delays[Math.min(attempt, delays.length - 1)] ?? 0
  return Math.round(base * (0.8 + Math.random() * 0.4))
}

// The queue a 429 put the request in, from its headers; undefined when
// it is no queue.
function queueInfoOf(headers) {
  if (String(headers?.get("queue-status") ?? "").toLowerCase() !== "queued") return undefined
  const traceId = headers.get("trace-id")
  if (!traceId) return undefined
  const after = Number(headers.get("retry-after") ?? 5)
  return { traceId, retryAfter: Number.isFinite(after) && after >= 0 ? after : 5 }
}

// One signed call on a queued trace: GET is where it stands, DELETE
// takes it out.
async function traceQueueCall(method, cred, traceId, context, signal) {
  const url = TRACE_QUEUE_URL(traceId)
  const headers = signFor(cred, method, url, new Uint8Array())
  headers.set(SESSION_HEADER, context.sessionId)
  return context.fetcher(url, { method, headers, signal, redirect: "error" })
}

// The caller's signal, bounded to `ms` from now.
function withinMs(signal, ms) {
  const timeout = AbortSignal.timeout(Math.max(0, Math.min(ms, REQUEST_TIMEOUT_MS)))
  return signal ? AbortSignal.any([signal, timeout]) : timeout
}

// Wait in the gateway's queue the way the CLI does: poll every
// `retry-after` seconds until the trace is promoted (then the request is
// sent again), and leave the queue when the caller gives up or the wait
// runs out. Gives "promoted" or "gone"; throws the abort.
async function waitInQueue(cred, queued, context, signal, deadline) {
  const leave = () => void traceQueueCall("DELETE", cred, queued.traceId, context, AbortSignal.timeout(REQUEST_TIMEOUT_MS)).catch(() => {})
  let retryAfter = queued.retryAfter
  let failures = 0
  try {
    for (;;) {
      if (Date.now() + retryAfter * 1000 > deadline) {
        leave()
        return "gone"
      }
      await delay(retryAfter * 1000, signal)
      let body = null
      try {
        const res = await traceQueueCall("GET", cred, queued.traceId, context, withinMs(signal, deadline - Date.now()))
        body = safeJson(await res.text())
        if (!res.ok && !body?.status) throw new Error(`HTTP ${res.status}`)
      } catch (e) {
        if (signal?.aborted) throw e
        if (++failures >= 3) {
          leave()
          return "gone"
        }
        continue
      }
      const status = String(body?.status ?? "queued")
      if (status === "promoted") return "promoted"
      if (status === "not_found" || status === "error") return "gone"
      retryAfter = num(body?.retry_after) || retryAfter
    }
  } catch (e) {
    leave()
    throw e
  }
}

// ---- the per-request fetch ----------------------------------------------

// The plugin's per-request fetch. A chat is reshaped (see
// prepareChatBody), signed with the account's temporary credentials and
// sent under the account's one session id, after taking one of its
// in-flight permits. Then:
//   - `TM.00001041` (a 400, or a 200's first event) is retried,
//     re-signed, until a session frees or the budget runs out — then a
//     429, which magpie fails over on;
//   - a stale credential (401, `APIG.0602`) is renewed once and the
//     request sent again; when STS turns the renewal away for good, a
//     401 marks the sign-in, and when it only fails for now, a 503
//     keeps it;
//   - `benefit not found` on a day not yet claimed claims it and sends
//     again; otherwise the model goes as the account's builtin one, if
//     it has it;
//   - a 200 carrying only an error (a spent quota, an unknown model)
//     becomes a 429/502 with the vendor's words instead of an empty
//     reply.
// The permit is held until the answer's body ends: the gateway counts
// the session while it streams. Only SIGNED_HOSTS are signed for: a
// request anywhere else (an overridden `api`, say) is refused before
// the access key or security token leave.
async function signedFetch(cred, input, init, context) {
  const req = typeof Request !== "undefined" && input instanceof Request ? input : null
  const url = req ? req.url : String(input)
  if (!isSignedHostUrl(url)) return errorResponse(400, "", refusalTo(url))
  const method = String(init?.method ?? req?.method ?? "GET").toUpperCase()
  const baseHeaders = new Headers(init?.headers ?? req?.headers)
  // magpie says another account, provider or group member follows this
  // request: a queued request isn't waited out then.
  const fallback = baseHeaders.get(FALLBACK_HEADER) === "1"
  baseHeaders.delete(FALLBACK_HEADER)
  let body
  if (init?.body != null) body = await toBytes(init.body)
  else if (req) body = new Uint8Array(await req.clone().arrayBuffer())
  else body = new Uint8Array()
  // The body is part of the signature, so it is reshaped before signing.
  const parsed = body.length > 0 ? safeJson(new TextDecoder().decode(body)) : null
  const chat = prepareChatBody(parsed, context)
  if (chat) body = utf8(JSON.stringify(chat.body))
  const model = upstreamModelId(parsed?.model)
  let extra = isBenefitModel(model, context.state) ? { maas_type: "benefit" } : undefined
  const signal = init?.signal ?? req?.signal ?? undefined

  let active = cred
  const send = async () => {
    const signed = signFor(active, method, url, body, extra)
    const headers = new Headers(baseHeaders)
    // The body may have been reshaped: the transport counts it again.
    headers.delete("content-length")
    signed.forEach((value, key) => headers.set(key, value))
    // The headers the CLI sends: one session per account, a fresh trace
    // per request.
    headers.set("Chat-Id", context.chatId)
    headers.set("Session-Id", context.sessionId)
    headers.set(SESSION_HEADER, context.sessionId)
    headers.set("user-session-id", context.sessionId)
    headers.set("x-ot-parent-session-id", "")
    headers.set("x-ot-trace-id", uuid())
    headers.set("x-ot-span-id", uuid())
    headers.set("x-snap-traceid", uuid())
    headers.set("x-ot-function", "agent-tui")
    headers.set("x-ot-client-type", "CLI")
    headers.set("x-ot-client-version", CLI_VERSION)
    headers.set("X-Language", LANGUAGE)
    headers.set("lang", "en")
    if (model) {
      headers.set("model-id", model)
      headers.set("model-name", encodeURIComponent(model))
    }
    headers.set("client-ip", context.localIp ?? "")
    return context.fetcher(url, {
      ...init,
      method,
      headers,
      ...(body.length > 0 ? { body } : {}),
      ...(signal ? { signal } : {}),
      // After the caller's init, so no caller turns it back on.
      redirect: "error",
    })
  }

  // A sign-in known to be beyond renewal never reaches the network again.
  if (context.signInDead?.()) return signInExpiredResponse()
  // A body APIG can't sign is refused here, not after its ~30s wait.
  if (body.length > MAX_SIGNED_BODY) return bodyTooLargeResponse(body.length)
  if (!chat) {
    const res = await send()
    if (res.status !== 401 || !context.renewCredential) return withSignInMark(res)
    const text = await res.text().catch(() => "")
    if (isBodyTooLarge(text)) return bodyTooLargeResponse(body.length, errorCodeOf(text))
    const next = await context.renewCredential(active)
    if (!next) return unrenewedResponse(context, text)
    active = next
    return withSignInMark(await send())
  }

  const release = await context.gate.acquire(signal)
  let handedOver = false
  try {
    const clock = context.now ?? Date.now
    const started = clock()
    let renewed = false
    let claimTried = false
    let queueDeadline = 0
    for (let attempt = 0; ; attempt += 1) {
      const res = await send()
      let text
      let code
      if (res.status === 429) {
        const queued = queueInfoOf(res.headers)
        if (queued) {
          void res.body?.cancel().catch(() => {})
          if (fallback) {
            // the next candidate is asked at once: this one leaves the
            // queue, and says why it gave way and when to ask it again
            void traceQueueCall("DELETE", active, queued.traceId, context, AbortSignal.timeout(REQUEST_TIMEOUT_MS)).catch(() => {})
            const wait = Math.max(1, Math.ceil(queued.retryAfter))
            return errorResponse(503, "", `CodeArts queued the request; try again in ${wait}s`, { "retry-after": String(wait) })
          }
          queueDeadline ||= Date.now() + (context.queueBudgetMs ?? QUEUE_BUDGET_MS)
          if ((await waitInQueue(active, queued, context, signal, queueDeadline)) === "promoted") continue
          return errorResponse(429, "", "排队等待超时或已被移出队列，请稍后再试")
        }
      }
      if (res.ok) {
        const head = await peekAnswer(res)
        if (!head.code) {
          if (chat.fold) return await foldAnswer(res, head, chat.names)
          handedOver = true
          const stream = restoreToolNamesInStream(replayBody(head, release), chat.names)
          return new Response(stream, { status: res.status, statusText: res.statusText, headers: streamHeaders(res.headers) })
        }
        text = head.text
        code = head.code
      } else {
        text = await res.text().catch(() => "")
        code = errorCodeOf(text)
      }

      if (isBodyTooLarge(text)) return bodyTooLargeResponse(body.length, code)
      if (isOverInferHubLimit(body.length, code || text)) return bodyTooLargeResponse(body.length, code, 10)
      if (res.status === 401 || isStaleCredential(text)) {
        if (!renewed && context.renewCredential) {
          renewed = true
          const next = await context.renewCredential(active)
          if (next) {
            active = next
            continue
          }
          return unrenewedResponse(context, text)
        }
        return signInExpiredResponse(text)
      }
      if (res.status === 403) return rebuildResponse(res, text, { "X-Magpie-Sign-In": "expired" })
      // The thinking parameter is the plugin's own: a model that refuses
      // it gets the request again as the caller wrote it.
      if (res.status === 400 && chat.injected && /thinking/i.test(text)) {
        chat.injected = false
        delete chat.body.thinking
        body = utf8(JSON.stringify(chat.body))
        continue
      }
      // `tool_stream` is the plugin's own too: a model that refuses it
      // gets the request without it (its arguments then come in one
      // piece).
      if (res.status === 400 && chat.toolStream && /tool_stream/i.test(text)) {
        chat.toolStream = false
        delete chat.body.tool_stream
        body = utf8(JSON.stringify(chat.body))
        continue
      }
      // The account has no free channel at all (`InferHub.APIG.0101.404`):
      // the same model without the header is its plain one.
      if (extra && /InferHub\.APIG\.0101\.404/i.test(code || text)) {
        context.state?.noBenefit.add(model)
        extra = undefined
        continue
      }
      if (extra && /InferHub\.400[45]\.200|benefit not found/i.test(code || text)) {
        // A new Beijing day whose benefit isn't claimed yet: claim it,
        // as the CLI does each day, and send it again as the free model.
        if (!claimTried && context.state && context.state.claim?.day !== beijingDay()) {
          claimTried = true
          if (await ensureBenefitClaimed(active, context.fetcher, context.state)) continue
        }
        // No free benefit for this model on this account (`4004`), or
        // the header isn't taken for it (`4005`): it is the account's
        // plain builtin model, till the next day's claim.
        if (isRegularModel(model, context.state)) {
          context.state?.noBenefit.add(model)
          extra = undefined
          continue
        }
      }
      if (code === SESSION_LIMIT_ERROR || text.includes(SESSION_LIMIT_ERROR)) {
        const wait = retryDelayMs(attempt, context.retryDelays)
        if (clock() - started + wait <= (context.retryBudgetMs ?? SESSION_RETRY_BUDGET_MS)) {
          await (context.sleep ?? delay)(wait, signal)
          continue
        }
        return errorResponse(429, SESSION_LIMIT_ERROR, firstOf(errorMessageOf(text), "并发会话数已达上限，请稍后再试"))
      }
      // an image the model can't take is the request's fault, whatever
      // status it came with
      if (!res.ok && isNotMultimodal(code || text)) return errorResponse(400, code, firstOf(errorMessageOf(text), "the model takes no images"))
      if (!res.ok) return rebuildResponse(res, text)
      return errorResponse(embeddedErrorStatus(code), code, firstOf(errorMessageOf(text), "the gateway answered with an error"))
    }
  } finally {
    if (!handedOver) release()
  }
}

// ---- the account's models -------------------------------------------------

// One gateway/builtin entry as a model row. The id is the one published,
// never the date-stripped one (a dated id and its bare form are two
// models with opposite billing).
function parseModelInfo(m, seen) {
  const id = m?.model_id
  if (typeof id !== "string" || !id) return undefined
  const base = normalizeModelId(id)
  // Hide vision models: small context, no tool calls — not agent main models.
  if (/-vl(-|$)/i.test(base)) return undefined
  if (seen.has(id)) return undefined
  seen.add(id)
  const rawName = m.model_name
  const name = typeof rawName === "string" && rawName.trim() ? rawName.trim() : prettify(id)
  const info = { id, name, context: num(m.context_window) || CONTEXT_WINDOWS[base] }
  const output = num(m.max_tokens)
  if (output > 0) info.output = Math.min(output, MAX_OUTPUT_TOKENS)
  return info
}

function extractArray(text, path) {
  const root = safeJson(text)
  if (!root) return undefined
  let value = root
  for (const key of path) {
    if (typeof value !== "object" || value === null) return undefined
    value = value[key]
  }
  return Array.isArray(value) ? value : undefined
}

// gateway/config's own answer that the account has no free channel
// (`{"error_code":"4000","error_msg":"invalid channel, group not
// found"}`): a list of no free models, not a failed read.
function isNoBenefitChannel(text) {
  const raw = safeJson(text)
  if (!raw || typeof raw !== "object") return false
  return String(raw.error_code ?? "") === "4000" || /group not found/i.test(String(raw.error_msg ?? ""))
}

// Claim today's free benefit (`POST /api/v1/benefit/claim`, an empty
// JSON body), as the CLI does before it offers the free models. Gives
// `{ ok, code, message }`; `network: true` when the vendor wasn't reached.
async function claimBenefit(cred, fetcher) {
  const body = utf8("{}")
  try {
    const headers = signFor(cred, "POST", BENEFIT_CLAIM_URL, body)
    headers.set("x-snap-traceid", randomHex(16))
    const res = await fetcher(BENEFIT_CLAIM_URL, { method: "POST", headers, body, redirect: "error", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) })
    const data = safeJson(await res.text())
    const code = firstOf(String(data?.error_code ?? "")) || `HTTP ${res.status}`
    return { ok: code === BENEFIT_OK, code, message: firstOf(data?.error_msg, data?.message) }
  } catch (e) {
    return { ok: false, network: true, code: "", message: e?.message ?? String(e) }
  }
}

// A refused claim is asked again this long after, not on every listing.
const CLAIM_RETRY_MS = 60 * 60 * 1000

// Is today's free benefit the account's? Claimed once a Beijing day (one
// claim at a time); a refusal is asked again an hour later, and a vendor
// that can't be reached leaves the last answer standing. A claim that
// goes through starts the day afresh: the models the last one had no
// benefit for are asked again.
function ensureBenefitClaimed(cred, fetcher, state) {
  const day = beijingDay()
  const was = state.claim
  if (was?.day === day && (was.ok || Date.now() - was.at < CLAIM_RETRY_MS)) return Promise.resolve(was.ok)
  state.claiming ??= claimBenefit(cred, fetcher)
    .then((r) => {
      if (r.network) return was?.ok ?? false
      state.claim = { day, ok: r.ok, at: Date.now(), code: r.code, message: r.message }
      if (r.ok) state.noBenefit?.clear()
      return r.ok
    })
    .finally(() => { state.claiming = null })
  return state.claiming
}

// One model of the CodeAgent's detail: its id is
// `model_parameters.model_id`, with the credit rate and the parameters
// the agent itself reads — `thinking_type` set means a reasoning model.
function parseAgentModel(m) {
  const p = asRecord(m?.model_parameters)
  const id = firstOf(p.model_id, m?.model_id)
  if (!id) return undefined
  const output = num(p.max_tokens)
  return {
    id,
    name: firstOf(m.display_name, m.model_name),
    rate: creditRateOf(m.credit ?? p.credit),
    ...(p.thinking_type != null ? { reasoning: true } : {}),
    context: num(p.context_window),
    input: num(p.input_length),
    ...(output > 0 ? { output: Math.min(output, MAX_OUTPUT_TOKENS) } : {}),
    // Configured by a user or a tenant, not one of CodeArts' own.
    own: m.model_type === "third" || m.model_type === "custom" || m.is_custom_model === true,
    hidden: m.display_enabled === false || p.display_enabled === false,
  }
}

// The agents to ask for a model list, best first: the account's main
// agent (`original_id` "build", else CodeAgent), the rest of its agents,
// then the IDE's own id for the main agent.
async function agentCandidates(cred, fetcher) {
  const root = safeJson(await signedGet(AGENT_LIST_URL, cred, fetcher, AGENT_CENTER_HEADERS) ?? "")
  const agents = (Array.isArray(root?.agents) ? root.agents : Array.isArray(root?.data?.agents) ? root.data.agents : [])
    .filter((a) => typeof a?.agent_id === "string" && a.agent_id)
  const rank = (a) => {
    const i = MAIN_AGENT_ORIGINAL_IDS.indexOf(firstOf(a.original_id) || a.agent_id)
    return i < 0 ? MAIN_AGENT_ORIGINAL_IDS.length : i
  }
  const ids = [...agents].sort((a, b) => rank(a) - rank(b)).map((a) => a.agent_id)
  return [...new Set([...ids, MAIN_AGENT_FALLBACK_ID])]
}

// The main agent's models (`agents/detail` → `gpts.models`), carrying
// each model's credit rate. The agent that answered with a list is kept
// on `state`.
async function fetchAgentModels(cred, fetcher, state) {
  const read = async (id) => {
    const root = safeJson(await signedGet(AGENT_DETAIL_URL(id), cred, fetcher, AGENT_CENTER_HEADERS) ?? "")
    const models = root?.gpts?.models ?? root?.data?.gpts?.models
    return Array.isArray(models) && models.length ? models.map(parseAgentModel).filter(Boolean) : undefined
  }
  if (state.agentId) {
    const known = await read(state.agentId)
    if (known) return known
    state.agentId = ""
  }
  for (const id of (await agentCandidates(cred, fetcher)).slice(0, AGENT_DETAIL_TRIES)) {
    const models = await read(id)
    if (models) {
      state.agentId = id
      return models
    }
  }
  return undefined
}

// Fetch the account's live model list and merge it:
//   - the free models gateway/config lists, but only once today's
//     benefit is claimed for the account (else they are left out: they
//     answer `benefit not found`, and the plain builtin model of the
//     same id stays);
//   - the builtin models;
//   - the main agent's own list, which gives every model its credit
//     rate and adds the ones the builtin list leaves out.
// `state` is the account's own: its claim, agent id, free models
// (`state.benefit`) and builtin ones (`state.regular`) are kept there
// and nowhere else.
async function fetchRemoteModels(cred, fetcher, state) {
  const models = []
  const seen = new Set()
  const benefitIds = []

  const gatewayAnswer = await signedRead(OPENGW_GATEWAY_CONFIG_URL, cred, fetcher)
  const gateway = !gatewayAnswer
    ? undefined
    : isNoBenefitChannel(gatewayAnswer.text)
      ? []
      : gatewayAnswer.ok
        ? (extractArray(gatewayAnswer.text, ["data", "channel", "models"]) ??
           extractArray(gatewayAnswer.text, ["data", "models"]) ??
           extractArray(gatewayAnswer.text, ["models"]))
        : undefined
  if (Array.isArray(gateway)) {
    const claimed = state ? await ensureBenefitClaimed(cred, fetcher, state) : true
    if (claimed) {
      for (const item of gateway) {
        const mi = parseModelInfo(item, seen)
        if (!mi) continue
        mi.benefit = true
        benefitIds.push(mi.id)
        models.push(mi)
      }
    }
  }

  const builtinText = await signedGet(`${INFERHUB}/v1/model/builtin`, cred, fetcher)
  const builtin = extractArray(builtinText ?? "", ["data", "models"]) ?? extractArray(builtinText ?? "", ["models"])
  const regularIds = []
  for (const item of builtin ?? []) {
    if (typeof item !== "object" || item === null) continue
    if (typeof item.model_id === "string") regularIds.push(item.model_id)
    const mi = parseModelInfo(item, seen)
    if (mi) models.push(mi)
  }

  // Rates and parameters from the agent's own list; a model only it
  // lists is one more the account can call.
  const agent = await fetchAgentModels(cred, fetcher, state ?? {}).catch(() => undefined)
  for (const a of agent ?? []) {
    const mi = models.find((m) => m.id === a.id)
    if (mi) {
      if (a.rate > 0 && !mi.benefit) mi.rate = a.rate
      if (a.reasoning) mi.reasoning = true
      if (a.context > 0) mi.context = a.context
      if (a.input > 0) mi.input = a.input
      if (a.output) mi.output = a.output
    } else if (!a.own && !a.hidden && !/-vl(-|$)/i.test(normalizeModelId(a.id))) {
      models.push({
        id: a.id,
        name: a.name || prettify(a.id),
        context: a.context || CONTEXT_WINDOWS[normalizeModelId(a.id)],
        ...(a.input > 0 ? { input: a.input } : {}),
        ...(a.output ? { output: a.output } : {}),
        ...(a.rate > 0 ? { rate: a.rate } : {}),
        ...(a.reasoning ? { reasoning: true } : {}),
      })
      regularIds.push(a.id)
    }
  }

  // The account's own lists: an answered list is the truth, an empty one
  // included; a failed read keeps what was known.
  if (state) {
    if (gateway) state.benefit = new Set(benefitIds)
    if (builtin) state.regular = new Set(regularIds)
  }
  return models
}

// ---- credit batches and when they lapse ----------------------------------

const PACKAGE_TYPE_METRICS = {
  basic: "usageBasicPackageCredit",
  ondemand: "usageOnDemandPackageCredit",
  bonus: "usageBonusPackageCredit",
}

// Every credit batch the account holds, as `{ metric, amount, left,
// expiresAt }` (`metric` the statistics bucket it counts in, `expiresAt`
// ms): the packages from `package/credit/page`, and each campaign's
// grants from `ops/credit`. Undefined when none of it could be read.
async function fetchCreditBatches(cred, fetcher) {
  const batches = []
  let reached = false
  for (const query of PACKAGE_CREDIT_QUERIES) {
    const r = await snapRequest("POST", PACKAGE_CREDIT_PAGE_URL, cred, fetcher, query)
    const list = asRecord(r.data).list
    if (!r.ok || !Array.isArray(list)) continue
    reached = true
    for (const p of list) {
      const metric = PACKAGE_TYPE_METRICS[asRecord(p).packageType]
      if (!metric) continue
      const amount = num(p.creditAmount)
      batches.push({ metric, amount, left: Math.max(0, amount - num(p.creditUsed)), expiresAt: vendorDate(p.expiredTime) })
    }
  }
  const overview = await snapRequest("GET", OPS_CREDIT_OVERVIEW_URL, cred, fetcher)
  const campaigns = asRecord(overview.data).items
  if (overview.ok && Array.isArray(campaigns)) {
    reached = true
    for (const c of campaigns) {
      const left = num(c?.totalClaimed) - num(c?.totalConsumed) - num(c?.totalExpired)
      if (left <= 0 || c.campaignId === undefined || c.campaignId === null) continue
      const page = await snapRequest("GET", OPS_CREDIT_CAMPAIGN_URL(c.campaignId), cred, fetcher)
      for (const b of Array.isArray(asRecord(page.data).benefits) ? page.data.benefits : []) {
        const amount = num(b?.claimedAmount)
        batches.push({
          metric: PACKAGE_TYPE_METRICS.bonus,
          amount,
          left: Math.max(0, amount - num(b.consumedAmount) - num(b.expiredAmount)),
          expiresAt: vendorDate(b.expireAt),
        })
      }
    }
  }
  return reached ? batches : undefined
}

// What of one bucket lapses soonest, apart from a reset: its own
// batches' soonest lapse, never more than the bucket has left.
function bucketLapse(batches, left, expiring, now = Date.now()) {
  const live = (batches ?? []).filter((b) => b.left > 0 && b.expiresAt > now)
  if (!live.length) return undefined
  const at = Math.min(...live.map((b) => b.expiresAt))
  const day = beijingDay(at)
  const credit = live.filter((b) => beijingDay(b.expiresAt) === day).reduce((n, b) => n + b.left, 0)
  const said = expiring !== undefined ? Math.min(expiring, left) : credit
  if (said <= 0) return undefined
  return { at, credit: Math.min(said, left) }
}

// Chinese labels for the credit metric buckets CodeArts reports.
const CREDIT_METRIC_LABELS = {
  usageTotalPackageCredit: "总积分",
  usageBasicPackageCredit: "基础积分包",
  usageOnDemandPackageCredit: "按需积分包",
  usageBonusPackageCredit: "赠送积分包",
}
const TOTAL_CREDIT_METRIC = "usageTotalPackageCredit"
// The buckets that are the month's allowance and come back at the
// period's end; bought and given credits run out on their own dates.
const MONTHLY_CREDIT_METRICS = ["usageTotalPackageCredit", "usageBasicPackageCredit"]

// Compact credit counts for the display string (12345 → "1.2万").
function formatCredit(n) {
  const v = Math.max(0, Number.isFinite(n) ? n : 0)
  if (v >= 1e8) return `${(v / 1e8).toFixed(1)}亿`
  if (v >= 1e4) return `${(v / 1e4).toFixed(1)}万`
  return String(Math.round(v))
}

const BENEFIT_WINDOW_LABEL = "免费额度"

// A credit bucket as a usage window. magpie takes its routing cap from
// every window it is given, so only the package total may pause the
// account: the buckets are that same money broken down.
function creditWindow(name, limit, remain, { resetsAt, expiring = 0 } = {}) {
  const used = Math.max(0, limit - remain)
  return {
    name,
    used: clamp(limit > 0 ? (used / limit) * 100 : 0),
    display: `${formatCredit(used)} / ${formatCredit(limit)}${expiring > 0 ? ` · ${formatCredit(expiring)} 即将过期` : ""}`,
    amount: used,
    limit,
    unit: "credits",
    ...(resetsAt ? { resetsAt } : {}),
    ...(name !== CREDIT_METRIC_LABELS[TOTAL_CREDIT_METRIC] ? { aside: true } : {}),
  }
}

// The free daily token pool as a window, scoped to the models that draw
// on it. `aside`: an empty free pool leaves the paid models usable.
function benefitWindow(raw, ids = BENEFIT_MODEL_FALLBACK) {
  const rec = asRecord(asRecord(raw).result ?? asRecord(raw).data ?? raw)
  const limit = num(rec.daily_token_limit)
  if (limit <= 0) return undefined
  const used = Math.max(0, Math.min(num(rec.daily_tokens_used), limit))
  return {
    name: BENEFIT_WINDOW_LABEL,
    used: clamp((used / limit) * 100),
    display: `${formatCredit(used)} / ${formatCredit(limit)}`,
    amount: used,
    limit,
    unit: "tokens",
    resetsAt: new Date(nextBeijingMidnight()).toISOString(),
    span: 86_400,
    aside: true,
    ...(ids.length ? { models: [...ids].sort() } : {}),
  }
}

// Map the account's `statistics/plugin` (+ free pool) answer to magpie's
// usage shape. `batches` are its credit batches with their own expiry:
// the plan's batch gives the month's reset, and the soonest of the rest
// to lapse is each bucket's (and the total's) `runsOutAt`/`runsOut`.
function usageFromStatistics(raw, benefitRaw, { batches, benefitIds, now = Date.now() } = {}) {
  let data = raw
  if (raw && typeof raw.code === "number") {
    if (raw.code !== 0) return { error: firstOf(raw.message, raw.msg, `CodeArts code ${raw.code}`), windows: [] }
    data = asRecord(raw.data)
  }
  if (!data || typeof data !== "object") return { error: "CodeArts could not be parsed", windows: [] }
  const pkg = asRecord(data.package)
  const plan = firstOf(pkg.package_name_cn, pkg.package_name_en, pkg.spec_code)
  const metrics = Array.isArray(data.metrics) ? data.metrics : []
  const known = batches ?? []
  // The plan's own batch ends when the month's allowance comes back.
  const planEnds = known.filter((b) => b.metric === PACKAGE_TYPE_METRICS.basic && b.expiresAt > now).map((b) => b.expiresAt)
  const reset = planEnds.length ? Math.min(...planEnds) : vendorDate(data.end_date)
  const resetsAt = reset ? new Date(reset).toISOString() : undefined

  const windows = []
  const metricOf = new Map()
  for (const item of metrics) {
    const rec = asRecord(item)
    const name = CREDIT_METRIC_LABELS[rec.name]
    if (!name) continue
    const limit = num(rec.package_credit_amount)
    const remain = num(rec.package_credit_remain)
    if (limit <= 0 && remain <= 0) continue // empty bucket, nothing to show
    const said = rec.package_credit_expiring_amount
    const w = creditWindow(name, limit, remain, {
      resetsAt: MONTHLY_CREDIT_METRICS.includes(rec.name) ? resetsAt : undefined,
      expiring: num(said),
    })
    if (said !== undefined && said !== null && said !== "") w.expiring = num(said)
    metricOf.set(w, rec.name)
    windows.push(w)
  }

  // What lapses soonest, apart from the month's reset: each bucket's own
  // batches, held to what that bucket has left; for the total, the
  // soonest of the buckets' lapses, what lapses that Beijing day summed.
  const lapses = new Map()
  for (const item of metrics) {
    const rec = asRecord(item)
    if (rec.name === TOTAL_CREDIT_METRIC || rec.name === PACKAGE_TYPE_METRICS.basic || lapses.has(rec.name)) continue
    if (!Object.values(PACKAGE_TYPE_METRICS).includes(rec.name)) continue
    const said = rec.package_credit_expiring_amount
    const expiring = said === undefined || said === null || said === "" ? undefined : num(said)
    const lapse = bucketLapse(known.filter((b) => b.metric === rec.name), Math.max(0, num(rec.package_credit_remain)), expiring, now)
    if (lapse) lapses.set(rec.name, lapse)
  }
  const soonest = lapses.size ? Math.min(...[...lapses.values()].map((l) => l.at)) : undefined
  for (const w of windows) {
    const metric = metricOf.get(w)
    let lapse = lapses.get(metric)
    if (metric === TOTAL_CREDIT_METRIC && soonest !== undefined) {
      const day = beijingDay(soonest)
      lapse = { at: soonest, credit: [...lapses.values()].filter((l) => beijingDay(l.at) === day).reduce((n, l) => n + l.credit, 0) }
    }
    const left = Math.max(0, w.limit - w.amount)
    if (lapse && left > 0) {
      w.runsOutAt = new Date(lapse.at).toISOString()
      w.runsOut = Math.min(lapse.credit, left)
    }
  }

  // Keep the package total on top, then the per-bucket breakdown, then
  // the separate free pool.
  const totalLabel = CREDIT_METRIC_LABELS[TOTAL_CREDIT_METRIC]
  windows.sort((a, b) => (a.name === totalLabel ? -1 : b.name === totalLabel ? 1 : 0))

  const benefit = benefitRaw ? benefitWindow(benefitRaw, benefitIds) : undefined
  if (benefit) windows.push(benefit)

  if (windows.length > 0) return { plan: plan || undefined, signIn: "kept", windows }
  return { plan: plan || undefined, windows, error: "该账号无积分额度" }
}

// ---- daily check-in --------------------------------------------------------

// The account's 「每日领取」 campaigns from the activity list, or a
// reason they can't be read.
async function dailyCampaigns(cred, fetcher) {
  const listed = await snapRequest("GET", OPS_DELIVERY_URL, cred, fetcher)
  if (!listed.ok) return { error: `活动列表读取失败：${listed.message}` }
  const items = asRecord(listed.data).items
  if (!Array.isArray(items)) return { error: "活动列表缺少 items" }
  return {
    items: items.filter(
      (it) => asRecord(it).type === DAILY_CHECKIN_TYPE && DAILY_CHECKIN_TITLE.test(String(asRecord(it).title ?? "")),
    ),
  }
}

const isClaimedToday = (item) => !item?.claimable && CLAIMED_STATUSES.includes(item?.status)
const sameCampaign = (a, b) => String(a?.campaignId) === String(b?.campaignId)
const isIneligibleClaim = (failure) => INELIGIBLE_CLAIM.test(String(failure?.message ?? ""))

// When a claimed benefit lapses: the vendor's date when the claim says
// one, else 30 days on.
function grantExpiry(benefit, at) {
  for (const k of ["expire_time", "expireTime", "expired_time", "expiredTime", "expire_at", "expireAt", "valid_end_time", "end_time", "endTime"]) {
    const v = vendorDate(benefit?.[k])
    if (v) return v
  }
  return at + CHECKIN_CREDIT_DAYS * 86_400_000
}

// The outcome of a check-in that went through, with the grant the ledger
// keeps.
function claimedOutcome(benefit, credit) {
  const got = num(benefit.benefitAmount) || credit
  const at = Date.now()
  const grant = { at: new Date(at).toISOString(), credit: got, expiresAt: new Date(grantExpiry(benefit, at)).toISOString() }
  return { outcome: "claimed", ...(got > 0 ? { credit: got } : {}), message: got > 0 ? `+${got} 积分` : "已领取", grant }
}

// Press the daily check-ins, exactly as the IDE's 「限时福利 → 每日领取」
// does: list the activities, claim every claimable `USER_LOGIN` item
// with `{campaignId, channel}`, and confirm each when its claim answers
// an id (`benefit.id !== null`), or the credits stay pending. Answers
// magpie's check-in outcome; never throws. `unconfirmed` is today's list
// of claims this plugin left unconfirmed (the ledger's).
async function dailyCheckin(cred, fetcher, { unconfirmed } = {}) {
  const listed = await dailyCampaigns(cred, fetcher)
  if (listed.error) return { outcome: "failed", message: listed.error }
  const items = listed.items
  if (items.length === 0) return { outcome: "inactive", message: "当前没有每日领取活动" }

  const left = [].concat(unconfirmed ?? [])
  const results = []
  const grants = []
  const kept = []

  for (const item of items) {
    const credit = num(item.benefitAmount)
    const campaign = item.campaignId !== undefined && item.campaignId !== null && item.campaignId !== ""
    const leftHere = campaign ? left.find((claim) => sameCampaign(claim, item)) : undefined
    // Claimed here, but the confirm failed: confirm it now, or the
    // credits stay pending.
    if (!item.claimable && item.status === "CLAIMED" && campaign && leftHere) {
      const confirmed = await snapRequest("POST", OPS_CONFIRM_URL, cred, fetcher, { campaignId: item.campaignId })
      if (confirmed.ok) {
        const outcome = claimedOutcome(asRecord(leftHere.benefit), credit)
        if (outcome.grant) grants.push({ ...outcome.grant, campaignId: item.campaignId })
        results.push(outcome)
        continue
      }
      const again = await dailyCampaigns(cred, fetcher)
      const seen = again.items?.find((it) => sameCampaign(it, item))
      if (isClaimedToday(seen) && seen.status !== "CLAIMED") {
        results.push({ outcome: "done", message: "今天已领取" })
        continue
      }
      results.push({ outcome: "failed", message: `领取确认失败：${confirmed.message}` })
      kept.push(leftHere)
      continue
    }
    if (isClaimedToday(item)) {
      results.push({ outcome: "done", message: "今天已领取" })
      continue
    }
    if (!item.claimable) {
      results.push({ outcome: "ineligible", message: `当前不可领取（status=${item.status ?? "null"}）` })
      continue
    }
    if (!campaign) {
      results.push({ outcome: "failed", message: "活动缺少 campaignId" })
      continue
    }

    const claimed = await snapRequest("POST", OPS_CLAIM_URL, cred, fetcher, { campaignId: item.campaignId, channel: OPS_CHANNEL })
    if (!claimed.ok) {
      // Claimed elsewhere a moment ago (the IDE, another magpie): look again.
      const again = await dailyCampaigns(cred, fetcher)
      const seen = again.items?.find((it) => sameCampaign(it, item))
      if (isClaimedToday(seen)) {
        results.push({ outcome: "done", message: "今天已领取" })
        continue
      }
      if (isIneligibleClaim(claimed)) {
        results.push({ outcome: "ineligible", message: claimed.message })
        continue
      }
      results.push({ outcome: "failed", message: `领取失败：${claimed.message}` })
      continue
    }
    const benefit = asRecord(claimed.data)
    if (claimed.data && benefit.id !== null) {
      const confirmed = await snapRequest("POST", OPS_CONFIRM_URL, cred, fetcher, { campaignId: item.campaignId })
      if (!confirmed.ok) {
        kept.push({ campaignId: item.campaignId, benefit })
        results.push({ outcome: "failed", message: `领取确认失败：${confirmed.message}` })
        continue
      }
    }
    const outcome = claimedOutcome(benefit, credit)
    if (outcome.grant) grants.push({ ...outcome.grant, campaignId: item.campaignId })
    results.push(outcome)
  }

  const failed = results.filter((result) => result.outcome === "failed")
  const claimed = results.filter((result) => result.outcome === "claimed")
  const done = results.filter((result) => result.outcome === "done")
  const ineligible = results.filter((result) => result.outcome === "ineligible")

  let outcome
  let credit
  let message
  if (failed.length > 0) {
    outcome = "failed"
    message = failed.length === 1 ? failed[0].message : `${failed[0].message}（另有 ${failed.length - 1} 个活动失败）`
  } else if (claimed.length > 0) {
    outcome = "claimed"
    credit = claimed.reduce((sum, result) => sum + (result.credit ?? 0), 0)
    message = credit > 0 ? `+${credit} 积分` : "已领取"
  } else if (done.length > 0) {
    outcome = "done"
    message = "今天已领取"
  } else {
    outcome = "ineligible"
    message = ineligible[0]?.message ?? ""
  }

  const answer = { outcome, ...(credit > 0 ? { credit } : {}), message }
  if (grants.length === 1) answer.grant = grants[0]
  else if (grants.length > 1) answer.grants = grants
  if (kept.length === 1) answer.unconfirmed = kept[0]
  else if (kept.length > 1) answer.unconfirmed = kept
  return answer
}

// ---- the check-in ledger ----------------------------------------------------
//
// What this plugin claimed, and what it left unconfirmed, per account —
// kept on disk so the usage card still knows when a batch lapses, and a
// confirm retried after a restart.

function readLedger(file) {
  try {
    const raw = fs.readFileSync(file, "utf8")
    const parsed = JSON.parse(raw)
    return typeof parsed === "object" && parsed !== null ? parsed : {}
  } catch {
    return {}
  }
}

function writeLedger(file, data) {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    const tmp = `${file}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`
    fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 })
    fs.renameSync(tmp, file)
  } catch {
    /* best effort */
  }
}

// The grants the ledger still knows, not yet past the vendor's keep window.
function readGrants(file, account) {
  try {
    const all = readLedger(file)
    const keep = Date.now() - LEDGER_KEEP_DAYS * 86_400_000
    return (Array.isArray(all[account]) ? all[account] : []).filter((g) => (vendorDate(g.expiresAt) ?? 0) > keep)
  } catch {
    return []
  }
}

function recordGrant(file, account, grant) {
  try {
    const all = readLedger(file)
    const keep = Date.now() - LEDGER_KEEP_DAYS * 86_400_000
    const day = beijingDay(vendorDate(grant.at))
    const list = (Array.isArray(all[account]) ? all[account] : [])
      .filter(
        (g) =>
          (vendorDate(g.expiresAt) ?? 0) > keep &&
          !(beijingDay(vendorDate(g.at) ?? 0) === day && String(g.campaignId ?? "") === String(grant.campaignId ?? "")),
      )
    all[account] = [...list, grant]
    writeLedger(file, all)
  } catch {
    /* best effort */
  }
}

// The claim this plugin made today whose confirm failed, per account:
// the next check-in confirms it, whichever magpie on this machine runs
// it. Kept for its Beijing day only.
const UNCONFIRMED = "_unconfirmed"

function readUnconfirmed(file, account) {
  const left = asRecord(asRecord(readLedger(file)[UNCONFIRMED])[account])
  if (left.day !== beijingDay()) return []
  if (Array.isArray(left.claims)) return left.claims
  return left.campaignId !== undefined ? [left] : []
}

// Keep the claims left unconfirmed for `account`, or with an empty list
// drop them; other days' go.
function recordUnconfirmed(file, account, claims) {
  try {
    const all = readLedger(file)
    const today = beijingDay()
    const kept = Object.fromEntries(
      Object.entries(asRecord(all[UNCONFIRMED])).filter(([k, v]) => k !== account && asRecord(v).day === today),
    )
    if (Array.isArray(claims) && claims.length > 0) kept[account] = { day: today, claims }
    all[UNCONFIRMED] = kept
    writeLedger(file, all)
  } catch {
    /* best effort */
  }
}

// ---- model entries ------------------------------------------------------------

const entry = (m) => ({
  id: m.key ?? m.id,
  name: m.name,
  reasoning: !!m.reasoning,
  tool_call: true,
  attachment: false,
  modalities: { input: ["text"], output: ["text"] },
  limit: { context: m.context || 0, input: m.input || 0, output: m.output || 0 },
  cost: { input: 0, output: 0, cache_read: 0, cache_write: 0 },
})

const STATIC_MODELS = Object.fromEntries(CATALOG.map((m) => [m.id, entry({ ...m, key: m.id })]))

// The model row magpie writes for one account: the static row's shape,
// plus the capabilities the live list and the measured tables know —
// the reasoning levels the model takes (without them the host has no
// row for the thinking and renders it as the answer), the free flag the
// benefit header follows, and the credit rate the IDE shows as 「消耗系数」.
function modelOf(provider, live, state) {
  const base = provider.models?.[live.id] ?? {}
  const sees = isMultimodal(live.id)
  const levels = reasoningLevelsOf(live.id)
  const variants = base.variants ? undefined : reasoningVariants(levels)
  const thinks = levels.length > 0 || live.reasoning === true
  const free = live.benefit === true && !state?.noBenefit.has(live.id)
  return {
    ...base,
    id: live.id,
    name: live.name || base.name || live.id,
    reasoning: thinks || !!base.reasoning,
    tool_call: base.tool_call ?? true,
    attachment: sees,
    modalities: { input: sees ? ["text", "image"] : ["text"], output: ["text"] },
    limit: { context: live.context ?? base.limit?.context ?? 0, input: live.input ?? base.limit?.input ?? 0, output: live.output ?? base.limit?.output ?? MAX_OUTPUT_TOKENS },
    cost: base.cost ?? { input: 0, output: 0, cache_read: 0, cache_write: 0 },
    free,
    ...(Object.keys(variants ?? {}).length > 0 ? { variants } : {}),
    ...(!free && live.rate > 0 ? { rate: live.rate } : {}),
  }
}

// ---- the plugin ------------------------------------------------------------------

// Old export name kept: magpie calls every function export of a plugin
// file, and one that isn't callable silently disables the whole file.
export async function CodeArtsPlugin({ client }, options = {}) {
  const fetcher = typeof options?.fetch === "function" ? options.fetch : fetch
  const warn = (message) => {
    try {
      client?.app?.log?.({ body: { service: "codearts", level: "warn", message } })
    } catch {}
  }
  const log = (message) => {
    try {
      client?.app?.log?.({ body: { service: "codearts", level: "error", message } })
    } catch {}
  }
  // Tunables (magpie: `magpie plugin options <name> '{…}'`).
  const maxInflight = Number.isInteger(options?.maxInflight) && options.maxInflight > 0
    ? Math.min(options.maxInflight, ACCOUNT_MAX_INFLIGHT)
    : ACCOUNT_MAX_INFLIGHT
  const retryBudgetMs = Number.isFinite(options?.retryBudgetMs) ? Math.max(0, options.retryBudgetMs) : SESSION_RETRY_BUDGET_MS
  const retryDelays = Array.isArray(options?.retryDelays) && options.retryDelays.length ? options.retryDelays : SESSION_RETRY_DELAYS_MS
  const queueBudgetMs = Number.isFinite(options?.queueBudgetMs) ? Math.max(0, options.queueBudgetMs) : QUEUE_BUDGET_MS
  const thinking = options?.thinking !== false
  const ledgerPath = typeof options?.ledgerPath === "string" && options.ledgerPath ? options.ledgerPath : defaultLedgerPath()
  const now = typeof options?.now === "function" ? options.now : Date.now
  const sleep = typeof options?.sleep === "function" ? options.sleep : delay
  const localIp = localIP()

  // Per account, shared by every loader this process runs for it: the
  // gate; its free models today (null until its gateway/config was read),
  // its builtin ones, and the ones the gateway said it has no benefit
  // for; today's benefit claim; its main agent's id; its credit batches;
  // the renewal of its credential under way, and the last one made;
  // today's check-in claim whose confirm failed.
  const accounts = new Map()
  const accountState = (key) => {
    if (!accounts.has(key)) {
      accounts.set(key, {
        gate: createConcurrencyGate(maxInflight), benefit: null, regular: null, noBenefit: new Set(),
        claim: null, claiming: null, agentId: "", batches: undefined, batchesAt: 0,
        renewing: null, renewed: null, unconfirmed: null,
      })
    }
    return accounts.get(key)
  }
  const stateOf = (cred) => accountState(accountSessionIds(cred).sessionId)

  // One renewal per refresh token, whoever asks for it (each of the
  // account's loaders, magpie's auth.refresh): STS spends a refresh
  // token once, so a second use of it would turn the account away.
  const ideFile = typeof options?.ideStateFile === "string"
    ? options.ideStateFile
    : firstOf(process.env.MAGPIE_CODEARTS_IDE_STATE) || ideStatePath()
  const readIde = ideReader(ideFile)
  const renewOnce = async (cred) => {
    // A sign-in from the IDE is renewed by the IDE: read it again, never STS.
    if (cred.source === IDE_SOURCE) return renewFromIde(cred, readIde)
    const token = firstOf(cred.refresh_token)
    if (!token) return refreshCredential(cred, fetcher)
    const state = stateOf(cred)
    // Only an in-flight renewal is shared. The result is NOT memoized
    // across rotations: a credential STS mints is short-lived (about 30
    // minutes), so a memoized one would still be due when a later refresh
    // asks, and what it embeds — the refresh token already spent to mint
    // it — would be written back over the newer rotation, cutting the
    // one-time refresh-token chain and eventually turning the account
    // away for good. Dedupe across concurrent callers is renewShared-
    // Credential's, keyed by the chain's lineage.
    if (state.renewing?.from !== token) {
      const promise = renewSharedCredential(cred, () => refreshCredential(cred, fetcher))
        .finally(() => {
          if (state.renewing?.promise === promise) state.renewing = null
        })
      state.renewing = { from: token, promise }
    }
    return state.renewing.promise
  }
  // The ledger's key: the signer, which outlives a sign-in; else the session.
  const ledgerKey = (cred) => accountIdentityOf(cred).id || accountSessionIds(cred).sessionId

  // Store a renewed credential for the account this hook runs for,
  // keeping the stored accountId/uid a renewal must never rewrite.
  async function persistCredential(account, cred) {
    if (!client?.auth?.set) return account
    const body = {
      type: "oauth",
      access: JSON.stringify(cred),
      refresh: firstOf(cred.refresh_token),
      expires: expiresFromCredential(cred),
      ...(firstOf(account?.accountId, accountIdentityOf(cred).id) ? { accountId: firstOf(account?.accountId, accountIdentityOf(cred).id) } : {}),
      ...(firstOf(account?.uid, accountIdentityOf(cred).id) ? { uid: firstOf(account?.uid, accountIdentityOf(cred).id) } : {}),
    }
    try {
      await client.auth.set({ path: { id: PROVIDER }, body })
    } catch {
      /* best effort: the next renewal writes it again */
    }
    return { ...account, ...body }
  }

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      const was = cfg.provider[PROVIDER] ?? {}
      cfg.provider[PROVIDER] = {
        name: "CodeArts",
        npm: NPM,
        api: CHAT_BASE,
        ...was,
        models: { ...STATIC_MODELS, ...(was.models ?? {}) },
      }
      // this file is also the plugin this package's own agent module
      // (codearts.agent.js) points CodeArts at, to wire the CLI onto
      // magpie's models: CodeArts recomputes enabled_providers — the
      // whitelist its providers must be on — at every start and drops
      // what the config file said, so "magpie" is put back here
      if (Array.isArray(cfg.enabled_providers) && !cfg.enabled_providers.includes("magpie")) {
        cfg.enabled_providers = [...cfg.enabled_providers, "magpie"]
      }
    },
    provider: {
      id: PROVIDER,
      // The account's own list when signed in and CodeArts answers; the
      // table above stands in when it can't be had, and magpie keeps the
      // list it was told last.
      async models(provider, { auth } = {}) {
        const creds = credsOf(auth)
        if (!creds) return provider.models
        try {
          const state = stateOf(creds)
          const list = await fetchRemoteModels(creds, fetcher, state)
          if (!list.length) return provider.models
          return Object.fromEntries(list.map((m) => [m.id, modelOf(provider, m, state)]))
        } catch (e) {
          warn(`models fetch failed, table stands in: ${e?.message ?? e}`)
          const out = { ...STATIC_MODELS }
          out[Symbol.for("magpie.fellBack")] = true
          return out
        }
      },
    },
    auth: {
      provider: PROVIDER,
      refreshLead: REFRESH_LEAD_MS,
      rotating: true,
      // The gateway's own cap: more in flight only queues in the plugin.
      maxConcurrency: maxInflight,

      // Every request the account makes is signed here.
      async loader(getAuth) {
        let account = await getAuth()
        let cred = credsOf(account)
        if (!cred?.access_key_id || !cred?.secret_access_key) return {}

        // magpie renews ahead of expiry by itself; this covers a
        // credential that went stale anyway (a 401 / APIG.0602). One
        // renewal at a time, shared with the account's other loaders
        // and auth.refresh; null when it fails.
        let refreshing = null
        let signInDead = false
        // Another renewal may have landed already (magpie's own, or
        // another process's): the stored one, when it is newer.
        const takeStored = async (than) => {
          const latest = await getAuth().catch(() => null)
          const stored = credsOf(latest)
          if (!stored || !than(stored)) return { latest, stored: null }
          cred = stored
          account = latest
          return { latest, stored }
        }
        const renewCredential = (stale) => {
          if (signInDead) return Promise.resolve(null)
          refreshing ??= (async () => {
            const first = await takeStored((s) => s.access_key_id !== stale.access_key_id && !nearExpiry(s))
            if (first.stored) return first.stored
            const base = credsOf(first.latest) ?? cred
            try {
              const next = await renewOnce(base)
              cred = next
              account = await persistCredential(first.latest ?? account, next)
              return next
            } catch (e) {
              if (!isPermanentRefreshFailure(e)) return null
              // The token was spent a moment ago by someone else: theirs stands.
              const after = await takeStored((s) => !!s.refresh_token && s.refresh_token !== base.refresh_token)
              if (after.stored) return after.stored
              signInDead = true
              return null
            }
          })()
            .catch(() => null)
            .finally(() => { refreshing = null })
          return refreshing
        }
        const current = async () => {
          if (signInDead || !nearExpiry(cred)) return cred
          return (await renewCredential(cred)) ?? cred
        }

        const ids = accountSessionIds(cred)
        const state = accountState(ids.sessionId)
        const context = {
          ...ids,
          gate: state.gate,
          state,
          now,
          sleep,
          fetcher,
          retryBudgetMs,
          retryDelays,
          queueBudgetMs,
          thinking,
          localIp,
          renewCredential,
          signInDead: () => signInDead,
        }
        return {
          baseURL: CHAT_BASE,
          async fetch(input, init = {}) {
            const c = await current()
            return signedFetch(c, input, init, context)
          },
        }
      },

      // magpie's own hook: renew the temporary credentials before they expire.
      async refresh(auth) {
        const cred = credsOf(auth)
        if (!cred) return undefined
        const renewed = await renewOnce(cred)
        // A rotation rebuilds the credential: keep the phone, which only
        // the stored one knows.
        const next = {
          ...renewed,
          ...(cred.user_phone && !renewed.user_phone ? { user_phone: cred.user_phone } : {}),
        }
        const identified = next.user_phone ? next : { ...next, ...(await accountPhoneField(next, fetcher)) }
        const identity = accountIdentityOf(identified)
        // accountId is the account's identity in magpie (its user-set
        // name, proxy, model picks and a gateway key's list hang off
        // it), so a renewal never renames one. An account stored without
        // an accountId at all gets the URN.
        const accountId = auth.accountId ? "" : identity.id
        return {
          access: JSON.stringify(identified),
          refresh: identified.refresh_token,
          expires: expiresFromCredential(identified),
          ...(accountId ? { accountId } : {}),
          ...(identity.id ? { uid: identity.id } : {}),
        }
      },

      // magpie's own hook: how much of the plan is left.
      async usage(getAuth) {
        const auth = await getAuth()
        const cred = credsOf(auth)
        if (!cred?.access_key_id) return { error: "not signed in", windows: [] }
        try {
          const text = await signedGet(SNAP_STATISTICS_URL, cred, fetcher, SNAP_EXTRA_HEADERS)
          if (text === undefined) return { error: "CodeArts answered an error", windows: [] }
          const state = stateOf(cred)
          // The free pool only once today's benefit is the account's;
          // best effort either way: a credit account without one is normal.
          const free = state.benefit === null || state.benefit.size > 0
          const benefitText = free ? await signedGet(BENEFIT_BALANCE_URL, cred, fetcher) : undefined
          // Each batch's own expiry, read again every ten minutes (and
          // after a check-in); a failed read keeps the last one.
          if (!state.batchesAt || Date.now() - state.batchesAt > CREDIT_BATCHES_TTL_MS) {
            const read = await fetchCreditBatches(cred, fetcher).catch(() => undefined)
            if (read) state.batches = read
            state.batchesAt = Date.now()
          }
          const usage = usageFromStatistics(safeJson(text), benefitText === undefined ? undefined : safeJson(benefitText), {
            batches: state.batches,
            benefitIds: state.benefit ? [...state.benefit] : BENEFIT_MODEL_FALLBACK,
          })
          const user = firstOf(cred.user_phone) || (await fetchAccountPhone(cred, fetcher)) || accountIdentityOf(cred).name
          return user ? { ...usage, user } : usage
        } catch (e) {
          return { error: e?.message ?? String(e), windows: [] }
        }
      },

      // magpie's own hook: the daily 「每日领取」 check-in. magpie renews
      // the sign-in before asking, and asks once a Beijing day.
      async checkin(getAuth) {
        const cred = credsOf(await getAuth())
        if (!cred?.access_key_id) return { outcome: "failed", message: "not signed in" }
        const key = ledgerKey(cred)
        const state = stateOf(cred)
        const today = beijingDay()
        // The account's own memory first: the ledger is written best
        // effort, and a write that failed mustn't lose the claim; the
        // ledger carries it to another process, or past a restart.
        const held = state.unconfirmed?.day === today ? state.unconfirmed.claims : undefined
        const left = held ?? readUnconfirmed(ledgerPath, key)
        const { grant, grants, unconfirmed, ...r } = await dailyCheckin(cred, fetcher, { unconfirmed: left })
        // A claim whose confirm failed is kept for the next check-in;
        // one confirmed now, or found done, is dropped.
        const kept = Array.isArray(unconfirmed) ? unconfirmed : unconfirmed ? [unconfirmed] : []
        if (kept.length > 0) {
          state.unconfirmed = { day: today, claims: kept }
          recordUnconfirmed(ledgerPath, key, kept)
        } else if (left?.length > 0 && r.outcome !== "failed") {
          state.unconfirmed = null
          recordUnconfirmed(ledgerPath, key, [])
        }
        const newGrants = grants ?? (grant ? [grant] : [])
        if (newGrants.length > 0) {
          // The new batch shows at the next usage read; the ledger
          // keeps it in case the vendor's batch list can't be read.
          state.batchesAt = 0
          for (const item of newGrants) recordGrant(ledgerPath, key, item)
        }
        return r
      },

      methods: [
        {
          type: "oauth",
          label: "华为云 CodeArts（CodeArts CLI 同款登录）",
          authorize: async () => {
            const flow = await startOAuthFlow()
            return {
              url: flow.loginUrl,
              instructions: "在打开的浏览器页面里登录华为云 CodeArts；完成后这个页面会自己关上。",
              method: "auto",
              async callback() {
                try {
                  const outcome = await flow.result
                  const cred = safeJson(outcome.access)
                  if (!cred?.access_key_id) return { type: "failed", error: "CodeArts did not return a credential" }
                  // The card's name is the phone (one read away, best
                  // effort: a failed read still signs in), kept on the
                  // credential as `user_phone`; domain_id names the
                  // account the same way an IDE-imported sign-in does,
                  // so the two methods land on ONE magpie account instead
                  // of splitting it into `codearts#xxxxxx` siblings.
                  const [phoneFields, who] = await Promise.all([
                    accountPhoneField(cred, fetcher),
                    currentUser(cred),
                  ])
                  const identified = {
                    ...cred,
                    ...phoneFields,
                    ...(who?.domain_id ? { domain_id: who.domain_id } : {}),
                    ...(who?.user_name && !cred.user_name ? { user_name: who.user_name } : {}),
                  }
                  const identity = accountIdentityOf(identified)
                  return {
                    type: "success",
                    access: JSON.stringify(identified),
                    refresh: outcome.refresh ?? cred.refresh_token ?? "",
                    expires: outcome.expires,
                    // `accountId` is the account's identity — the domain
                    // id when one read names it, else the STS URN — so a
                    // re-sign-in (by either method) replaces the account
                    // instead of adding a `codearts#xxxxxx`; `uid` is the
                    // URN, which distinguishes a renamed account's owner.
                    ...(identity.id ? { accountId: identity.id, uid: identity.id } : {}),
                  }
                } catch (e) {
                  return { type: "failed", error: e?.message ?? String(e) }
                } finally {
                  await flow.close()
                }
              },
            }
          },
        },
        // Sign in from the CodeArts Agent on this machine: its own
        // stored sign-in, read (never written), checked once, and
        // renewed by reading it again. Offered only while the IDE's
        // state file is there.
        ...(ideFile && fs.existsSync(ideFile)
          ? [{
              type: "oauth",
              label: "Use the CodeArts Agent on this machine",
              async authorize() {
                return {
                  url: "",
                  instructions: "Reads the sign-in of the CodeArts Agent on this computer. Keep CodeArts Agent signed in: its sign-in lasts about two hours, and the renewed one is read from there.",
                  method: "auto",
                  async callback() {
                    try {
                      const read = await readIde()
                      if (!read.cred) return { type: "failed", error: read.reason }
                      if (Date.parse(read.cred.expires_at ?? "") <= Date.now()) {
                        return { type: "failed", error: "CodeArts Agent's sign-in has expired: open CodeArts Agent so it renews it, then try again" }
                      }
                      const checked = await checkIdeCredential(read.cred, fetcher)
                      if (checked.error) return { type: "failed", error: checked.error }
                      const cred = { ...read.cred, ...checked.fields, session_id: randomHex(16) }
                      const identity = accountIdentityOf(cred)
                      // `refresh` is here, empty, because a host keeps an
                      // OAuth sign-in only when the result has one: without
                      // it the sign-in said ok and nothing was stored.
                      // This one has no refresh token; it is renewed by
                      // reading the IDE's file again.
                      return {
                        type: "success",
                        refresh: "",
                        access: JSON.stringify(cred),
                        expires: expiresFromCredential(cred),
                        ...(identity.id ? { accountId: identity.id, uid: identity.id } : {}),
                      }
                    } catch (e) {
                      return { type: "failed", error: e?.message ?? String(e) }
                    }
                  },
                }
              },
            }]
          : []),
      ],
    },
  }
}

// for tests — a function, not an object: CodeArts calls every export of
// a plugin file, and one that isn't callable silently disables the whole
// file
export function _internal() {
  return {
    sign, canonicalQuery, canonicalURI, hwUrlEncode, signFor, isSignedHostUrl, SIGNED_HOSTS,
    exchangeCode, pollTicket, refreshTokens, refreshCredential, currentUser, credsOf, accountIdentityOf,
    accountSessionIds, expiresFromCredential, nearExpiry, profileOf, maskPhone, displayNameOf,
    prepareChatBody, shortenToolNames, cutToolName, restoreToolNames, restoreToolNamesInStream,
    parseSseEvents, errorCodeOf, errorMessageOf, embeddedErrorStatus, isStaleCredential, isRateLimitCode,
    isNotMultimodal, isBodyTooLarge, isOverInferHubLimit, classifyHead, peekAnswer, replayBody,
    completionFromChunks, foldAnswer, errorResponse, signInExpiredResponse, rebuildResponse, withSignInMark,
    createConcurrencyGate, delay, retryDelayMs, queueInfoOf, waitInQueue, signedFetch, toBytes,
    isBenefitModel, isRegularModel, claimBenefit, ensureBenefitClaimed, fetchRemoteModels, fetchAgentModels,
    agentCandidates, parseAgentModel, parseModelInfo, normalizeModelId, upstreamModelId,
    fetchCreditBatches, usageFromStatistics, creditWindow, benefitWindow, bucketLapse,
    dailyCampaigns, dailyCheckin, claimedOutcome, grantExpiry, isClaimedToday,
    readLedger, writeLedger, readGrants, recordGrant, readUnconfirmed, recordUnconfirmed,
    startOAuthFlow, startOAuthCallbackServer, listenOnCallbackPort, buildLoginUrl, buildPortalLoginResultUrl,
    dpopKeyPair, keyPairFromStoredJwk, dpopProof, b64Json, credentialFromTokenResponse,
    lineageOf, refreshChainOf, linkRotation, renewSharedCredential, renewalGates, refreshLineages,
    ideStatePath, ideCredentialFromValue, readIdeCredential, ideReader, checkIdeCredential, renewFromIde,
    IDE_SOURCE, IDE_STATE_KEY, modelOf, entry, MODELS: CATALOG, STATIC_MODELS,
    REASONING_LEVELS, reasoningLevelsOf, isMultimodal, BENEFIT_MODEL_FALLBACK, CONTEXT_WINDOWS,
    MAX_OUTPUT_TOKENS, SESSION_LIMIT_ERROR, ACCOUNT_MAX_INFLIGHT, ENABLE_THINKING, DISABLE_THINKING,
    CREDIT_METRIC_LABELS, PACKAGE_TYPE_METRICS, STATUS_TEXT, beijingDay, nextBeijingMidnight, vendorDate,
    firstOf, asRecord, num, safeJson, localIP, refreshClientOf, isDeadRefreshToken, isPermanentRefreshFailure,
  }
}
