import { test } from "node:test"
import assert from "node:assert/strict"
import { CodeArtsPlugin, _internal } from "./index.mjs"

const I = _internal()

const base64urlJson = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url")
// a JWT-shaped refresh token whose payload carries a user_profile claim
function fakeRefreshToken(profile) {
  return `h.${base64urlJson({ user_profile: JSON.stringify(profile) })}.s`
}

const CRED = {
  access_key_id: "AKTEST",
  secret_access_key: "SKTEST",
  security_token: "TOKENTEST",
  session_id: "cafe".repeat(8),
}

// ---------- request signing ----------

test("signFor refuses non-CodeArts hosts", () => {
  assert.throws(() => I.signFor(CRED, "GET", "https://evil.example.com/x", new Uint8Array()), /refusing to sign/)
  assert.throws(() => I.signFor(CRED, "GET", "http://snap-access.cn-north-4.myhuaweicloud.com.evil.com/x", new Uint8Array()), /refusing to sign/)
})

test("signFor signs only https CodeArts hosts", () => {
  assert.equal(I.isSignedHostUrl("https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions"), true)
  assert.equal(I.isSignedHostUrl("https://opengw.developer.huaweicloud.com/api/v1/gateway/config"), true)
  assert.equal(I.isSignedHostUrl("http://snap-access.cn-north-4.myhuaweicloud.com/x"), false)
  assert.equal(I.isSignedHostUrl("https://sts.cn-north-4.myhuaweicloud.com/v1/oauth2/tokens"), false)
  assert.equal(I.isSignedHostUrl("not a url"), false)
})

test("sign produces an Authorization header with signed headers", () => {
  const headers = I.signFor(CRED, "POST", "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", I.firstOf("") && undefined || new TextEncoder().encode("{}"))
  const auth = headers.get("Authorization")
  assert.match(auth, /^SDK-HMAC-SHA256 Access=AKTEST,SignedHeaders=/)
  assert.match(auth, /Signature=[0-9a-f]{64}$/)
  assert.equal(headers.get("x-security-token"), "TOKENTEST")
})

test("canonicalURI keeps the encoded path with a trailing slash", () => {
  // SDK-HMAC-SHA256 canonicalizes the RAW path ending in "/"; decoding and
  // re-encoding (the V11 signer's form) produced APIG.0301 signature failures.
  assert.equal(I.canonicalURI("/api/v2/chat/completions"), "/api/v2/chat/completions/")
  assert.equal(I.canonicalURI("/a/b/"), "/a/b/")
  assert.equal(I.canonicalURI("/a%20b/c"), "/a%20b/c/")
})

// ---------- prepareChatBody ----------

const chatRequest = (over = {}) => ({
  model: "codearts/glm-5.2",
  messages: [{ role: "user", content: "hi" }],
  ...over,
})

test("prepareChatBody strips provider prefix, forces stream, injects thinking", () => {
  const out = I.prepareChatBody(chatRequest(), { thinking: true })
  assert.equal(out.body.model, "glm-5.2")
  assert.equal(out.body.stream, true)
  assert.equal(out.fold, true) // caller asked for JSON
  assert.deepEqual(out.body.thinking, { type: "enabled" })
  assert.equal(out.injected, true)
})

test("prepareChatBody: stream caller keeps stream, no fold", () => {
  const out = I.prepareChatBody(chatRequest({ stream: true }), { thinking: true })
  assert.equal(out.fold, false)
})

test("prepareChatBody: reasoning_effort none disables thinking", () => {
  const out = I.prepareChatBody(chatRequest({ reasoning_effort: "none" }), { thinking: true })
  assert.equal("reasoning_effort" in out.body, false)
  assert.deepEqual(out.body.thinking, { type: "disabled" })
})

test("prepareChatBody: valid effort kept, invalid dropped", () => {
  const keep = I.prepareChatBody(chatRequest({ reasoning_effort: "high" }), { thinking: true })
  assert.equal(keep.body.reasoning_effort, "high")
  const drop = I.prepareChatBody(chatRequest({ reasoning_effort: "bogus" }), { thinking: true })
  assert.equal("reasoning_effort" in drop.body, false)
})

test("prepareChatBody clamps max_tokens and deletes stop", () => {
  const out = I.prepareChatBody(chatRequest({ max_tokens: 999999, stop: ["x"] }), { thinking: true })
  assert.equal(out.body.max_tokens, 65536)
  assert.equal("stop" in out.body, false)
})

test("prepareChatBody: glm + tools gets tool_stream", () => {
  const out = I.prepareChatBody(chatRequest({ tools: [{ type: "function", function: { name: "f" } }] }), { thinking: true })
  assert.equal(out.body.tool_stream, true)
  const out2 = I.prepareChatBody(chatRequest({ model: "deepseek-v4.1-flash", tools: [{ type: "function", function: { name: "f" } }] }), { thinking: true })
  assert.equal("tool_stream" in out2.body, false)
})

test("prepareChatBody ignores non-chat bodies", () => {
  assert.equal(I.prepareChatBody({ model: "x" }, {}), null)
  assert.equal(I.prepareChatBody(null, {}), null)
})

test("prepareChatBody: thinking:false option does not inject", () => {
  const out = I.prepareChatBody(chatRequest(), { thinking: false })
  assert.equal("thinking" in out.body, false)
  assert.equal(out.injected, false)
})

// ---------- tool names ----------

test("long tool names cut to 64 chars and restored", () => {
  const long = "mcp_" + "x".repeat(100)
  const body = {
    model: "glm-5.2",
    messages: [
      { role: "user", content: "hi" },
      { role: "assistant", tool_calls: [{ id: "c1", type: "function", function: { name: long, arguments: "{}" } }] },
      { role: "tool", tool_call_id: "c1", name: long, content: "ok" },
    ],
    tools: [{ type: "function", function: { name: long } }],
  }
  const out = I.prepareChatBody(body, { thinking: true })
  const names = out.names
  const cutName = out.body.tools[0].function.name
  assert.equal(cutName.length, 64)
  assert.equal(out.body.messages[1].tool_calls[0].function.name, cutName)
  assert.equal(out.body.messages[2].name, cutName)
  const completion = { choices: [{ message: { tool_calls: [{ function: { name: cutName } }] } }] }
  I.restoreToolNames(completion, names)
  assert.equal(completion.choices[0].message.tool_calls[0].function.name, long)
})

test("short names leave no names map", () => {
  const body = { model: "glm-5.2", messages: [], tools: [{ type: "function", function: { name: "short" } }] }
  const out = I.prepareChatBody(body, {})
  assert.equal(out.names, null)
})

// ---------- SSE parsing / error detection ----------

test("parseSseEvents skips [DONE] and non-data lines", () => {
  const evs = I.parseSseEvents('data: {"a":1}\n\ndata: [DONE]\n\n: keepalive\ndata: not-json\n')
  assert.deepEqual(evs, [{ a: 1 }])
})

test("errorCodeOf / errorMessageOf extract vendor codes", () => {
  assert.equal(I.errorCodeOf('{"error_code":"InferHub.4291.200","error_msg":"quota"}'), "InferHub.4291.200")
  assert.equal(I.errorMessageOf('{"error_msg":"并发会话数已达上限(3个)"}'), "并发会话数已达上限(3个)")
  assert.equal(I.errorCodeOf('{"code":"TM.00001041"}'), "TM.00001041")
  assert.equal(I.errorCodeOf("{}"), "")
})

test("embeddedErrorStatus maps rate limits to 429, stale codes to 400", () => {
  assert.equal(I.embeddedErrorStatus("InferHub.4291.200"), 429)
  assert.equal(I.embeddedErrorStatus("InferHub.81115.429"), 429)
  assert.equal(I.embeddedErrorStatus("InferHub.002002009.404"), 400)
  assert.equal(I.embeddedErrorStatus("InferHub.001001020.406"), 400)
  assert.equal(I.embeddedErrorStatus("SomethingElse.500"), 502)
})

test("isStaleCredential / isRateLimitCode / isNotMultimodal", () => {
  assert.equal(I.isStaleCredential("APIG.0602 token expired"), true)
  assert.equal(I.isStaleCredential("verify ak sk signature fail"), true)
  assert.equal(I.isStaleCredential("other"), false)
  assert.equal(I.isRateLimitCode("InferHub.4291.200"), true)
  assert.equal(I.isRateLimitCode("InferHub.002002009.404"), false)
  assert.equal(I.isNotMultimodal("InferHub.001001020.406"), true)
})

test("classifyHead: error event in a 200 head is a code, content is answer", () => {
  const err = 'data: {"choices":[],"error_code":"InferHub.4291.200","error_msg":"quota"}\n\n'
  assert.equal(I.classifyHead(err, false), "InferHub.4291.200")
  const ok = 'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n'
  assert.equal(I.classifyHead(ok, false), "answer")
  assert.equal(I.classifyHead("data: [DONE]\n", false), "answer")
  assert.equal(I.classifyHead('{"choices":[{}]}', true), "answer")
})

// ---------- stream folding ----------

test("completionFromChunks folds deltas into one completion", () => {
  const events = [
    { id: "c1", created: 1, model: "glm-5.2", choices: [{ index: 0, delta: { role: "assistant", reasoning_content: "hmm" } }] },
    { choices: [{ index: 0, delta: { content: "Hello" } }] },
    { choices: [{ index: 0, delta: { content: " world" }, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 2 } },
  ]
  const c = I.completionFromChunks(events)
  assert.equal(c.choices[0].message.content, "Hello world")
  assert.equal(c.choices[0].message.reasoning_content, "hmm")
  assert.equal(c.choices[0].finish_reason, "stop")
  assert.equal(c.usage.completion_tokens, 2)
  assert.equal(c.object, "chat.completion")
})

test("completionFromChunks merges two calls that shared an index", () => {
  const events = [
    { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: "a", function: { name: "f", arguments: "{\"x\":" } }] } }] },
    { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: "b", function: { name: "g", arguments: "{}" } }] } }] },
  ]
  const c = I.completionFromChunks(events)
  assert.equal(c.choices[0].message.tool_calls.length, 2)
})

// ---------- session ids / identity ----------

test("accountSessionIds is stable per session_id", () => {
  const a = I.accountSessionIds({ session_id: "s1" })
  const b = I.accountSessionIds({ session_id: "s1" })
  assert.deepEqual(a, b)
  assert.match(a.sessionId, /^[0-9a-f]{32}$/)
  const c = I.accountSessionIds({ session_id: "s2" })
  assert.notEqual(a.sessionId, c.sessionId)
})

test("accountIdentityOf reads user_profile from the refresh JWT", () => {
  const cred = {
    refresh_token: fakeRefreshToken({ principal_urn: "iam::123:user:alice", principal_id: "p1", user_name: "alice" }),
  }
  const id = I.accountIdentityOf(cred)
  assert.equal(id.id, "iam::123:user:alice")
  assert.equal(id.name, "alice")
})

test("accountIdentityOf prefers domain_id so browser and IDE sign-ins share one account", () => {
  const cred = {
    domain_id: "d9",
    refresh_token: fakeRefreshToken({ principal_urn: "iam::123:user:alice", user_name: "alice" }),
  }
  assert.equal(I.accountIdentityOf(cred).id, "d9")
})

test("accountIdentityOf falls back without a JWT", () => {
  const id = I.accountIdentityOf({ domain_id: "d1", user_name: "bob" })
  assert.equal(id.id, "d1")
  assert.equal(id.name, "bob")
})

test("profileOf ignores non-JWT refresh tokens", () => {
  assert.equal(I.profileOf({ refresh_token: "opaque" }), null)
})

test("maskPhone masks a phone for display", () => {
  assert.equal(I.maskPhone("0086-13800138000"), "138****8000")
  assert.equal(I.maskPhone(""), "")
})

test("displayNameOf skips machine identifiers", () => {
  assert.equal(I.displayNameOf("iam::d:user:x", "alice"), "alice")
  assert.equal(I.displayNameOf("urn:foo:bar"), "")
})

// ---------- concurrency gate ----------

test("concurrency gate queues beyond the limit and releases in order", async () => {
  const gate = I.createConcurrencyGate(1)
  const r1 = await gate.acquire()
  let second = false
  const p = gate.acquire().then((r) => (second = true, r))
  await new Promise((ok) => setTimeout(ok, 20))
  assert.equal(second, false)
  r1()
  const r2 = await p
  assert.equal(second, true)
  r2()
})

test("concurrency gate: aborted acquire rejects", async () => {
  const gate = I.createConcurrencyGate(1)
  const r = await gate.acquire()
  const ctrl = new AbortController()
  const p = gate.acquire(ctrl.signal)
  ctrl.abort()
  await assert.rejects(p)
  r()
})

// ---------- model helpers ----------

test("upstreamModelId strips only the codearts prefix", () => {
  assert.equal(I.upstreamModelId("codearts/glm-5.2"), "glm-5.2")
  assert.equal(I.upstreamModelId("glm-5.2"), "glm-5.2")
})

test("normalizeModelId strips a trailing 4-digit tag", () => {
  assert.equal(I.normalizeModelId("deepseek-v4-flash-0731"), "deepseek-v4-flash")
  assert.equal(I.normalizeModelId("glm-5.2"), "glm-5.2")
})

test("isBenefitModel honors state and fallback", () => {
  assert.equal(I.isBenefitModel("glm-5.3-flash", null), true)
  assert.equal(I.isBenefitModel("glm-5.2", null), false)
  const state = { benefit: new Set(["glm-5.2"]), noBenefit: new Set() }
  assert.equal(I.isBenefitModel("glm-5.2", state), true)
  state.noBenefit.add("glm-5.2")
  assert.equal(I.isBenefitModel("glm-5.2", state), false)
})

test("reasoningLevelsOf is per model and case-insensitive", () => {
  assert.ok(I.reasoningLevelsOf("GLM-5.2").includes("none"))
  assert.equal(I.reasoningLevelsOf("kimi-k3").includes("none"), false)
  assert.deepEqual(I.reasoningLevelsOf("unknown-model"), [])
})

// ---------- usage mapping ----------

test("usageFromStatistics maps metrics to windows", () => {
  const raw = {
    package: { package_name_cn: "尊享版" },
    metrics: [
      { name: "usageTotalPackageCredit", package_credit_amount: 1000, package_credit_remain: 400 },
      { name: "usageBasicPackageCredit", package_credit_amount: 800, package_credit_remain: 300 },
      { name: "usageBonusPackageCredit", package_credit_amount: 200, package_credit_remain: 100 },
    ],
  }
  const u = I.usageFromStatistics(raw, null, { batches: [] })
  assert.equal(u.plan, "尊享版")
  assert.equal(u.windows.length, 3)
  const total = u.windows[0]
  assert.equal(total.name, "总积分")
  assert.equal(total.amount, 600)
  assert.equal(total.limit, 1000)
  assert.equal(Math.round(total.used), 60)
  const bonus = u.windows.find((w) => w.name === "赠送积分包")
  assert.equal(bonus.aside, true)
})

test("usageFromStatistics: vendor error code surfaces as error", () => {
  const u = I.usageFromStatistics({ code: 401, message: "denied" }, null, {})
  assert.equal(u.error, "denied")
  assert.equal(u.windows.length, 0)
})

test("benefitWindow maps the free pool with a Beijing-midnight reset", () => {
  const w = I.benefitWindow({ result: { daily_token_limit: 100000, daily_tokens_used: 2500 } }, ["glm-5.3-flash"])
  assert.equal(w.name, "免费额度")
  assert.equal(w.unit, "tokens")
  assert.equal(w.limit, 100000)
  assert.equal(w.amount, 2500)
  assert.deepEqual(w.models, ["glm-5.3-flash"])
  assert.ok(w.resetsAt)
})

// ---------- credentials / refresh ----------

test("credentialFromTokenResponse normalizes STS shape", () => {
  const env = {
    credentials: { access_key_id: "a", secret_access_key: "s", security_token: "t", expiration: "2030-01-01T00:00:00Z" },
    refresh_token: "rt",
  }
  const c = I.credentialFromTokenResponse(env, "ver", null)
  assert.equal(c.access_key_id, "a")
  assert.equal(c.expires_at, "2030-01-01T00:00:00Z")
  assert.equal(c.oauth_client, "CodeArts_Tui")
  assert.match(c.session_id, /^[0-9a-f]{32}$/)
})

test("credsOf reads only oauth auth with a real key", () => {
  const good = { type: "oauth", access: JSON.stringify({ access_key_id: "k" }) }
  assert.equal(I.credsOf(good).access_key_id, "k")
  assert.equal(I.credsOf({ type: "api", access: "{}" }), null)
  assert.equal(I.credsOf({ type: "oauth", access: "{}" }), null)
})

test("refresh-chain lineage survives rotation", () => {
  I.refreshLineages.clear()
  const a = I.refreshChainOf({ refresh_token: "t1" })
  I.linkRotation({ refresh_token: "t1" }, { refresh_token: "t2" })
  const b = I.refreshChainOf({ refresh_token: "t2" })
  assert.equal(a.lineage, b.lineage)
})

test("renewSharedCredential runs once per refresh chain", async () => {
  I.renewalGates.clear()
  let calls = 0
  const cred = { refresh_token: "shared-token", oauth_client: "CodeArts_Tui" }
  const run = async () => (++calls, "cred")
  const [a, b] = await Promise.all([I.renewSharedCredential(cred, run), I.renewSharedCredential(cred, run)])
  assert.equal(calls, 1)
  assert.equal(a, "cred")
  assert.equal(b, "cred")
})

// ---------- signedFetch end to end (fake upstream) ----------

function makeContext(fetcher, over = {}) {
  const cred = { ...CRED }
  const gate = I.createConcurrencyGate(3)
  const state = { benefit: null, regular: null, noBenefit: new Set(), gate }
  return {
    cred,
    ctx: {
      ...I.accountSessionIds(cred),
      gate,
      state,
      fetcher,
      localIp: "",
      signInDead: () => false,
      ...over,
    },
  }
}

const CHAT = JSON.stringify(chatRequest({ stream: true }))
const sseBody = (events) => events.map((e) => `data: ${JSON.stringify(e)}\n\n`).join("") + "data: [DONE]\n\n"

test("signedFetch refuses a foreign host before signing", async () => {
  const { cred, ctx } = makeContext(async () => { throw new Error("must not fetch") })
  const res = await I.signedFetch(cred, "https://evil.example.com/x", { method: "POST" }, ctx)
  assert.equal(res.status, 400)
})

test("signedFetch folds a non-stream caller into JSON", async () => {
  let seenHeaders
  const fetcher = async (url, init) => {
    seenHeaders = init.headers
    return new Response(sseBody([{ choices: [{ index: 0, delta: { content: "hi" }, finish_reason: "stop" }], usage: { prompt_tokens: 1 } }]), { status: 200 })
  }
  const { cred, ctx } = makeContext(fetcher)
  const res = await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions",
    { method: "POST", body: JSON.stringify(chatRequest()) }, ctx)
  assert.equal(res.status, 200)
  const body = await res.json()
  assert.equal(body.choices[0].message.content, "hi")
  assert.equal(seenHeaders.get("x-ot-session-id"), ctx.sessionId)
  assert.equal(seenHeaders.get("x-ot-function"), "agent-tui")
  assert.equal(seenHeaders.get("maas_type"), null) // glm-5.2 is not a benefit model
})

test("signedFetch adds maas_type header for benefit models", async () => {
  let benefit
  const fetcher = async (url, init) => {
    benefit = init.headers.get("maas_type")
    return new Response(sseBody([{ choices: [{ index: 0, delta: { content: "hi" } }] }]), { status: 200 })
  }
  const { cred, ctx } = makeContext(fetcher)
  const body = JSON.stringify({ ...chatRequest({ model: "glm-5.3-flash" }), stream: true })
  await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", { method: "POST", body }, ctx)
  assert.equal(benefit, "benefit")
})

test("signedFetch maps a 200 SSE error head to a real status", async () => {
  const fetcher = async () => new Response(sseBody([{ error_code: "InferHub.4291.200", error_msg: "quota gone" }]), { status: 200 })
  const { cred, ctx } = makeContext(fetcher)
  const res = await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", { method: "POST", body: CHAT }, ctx)
  assert.equal(res.status, 429)
  const body = await res.json()
  assert.match(body.error.message, /quota gone/)
})

test("signedFetch retries TM.00001041 then answers 429 past budget", async () => {
  let calls = 0
  const fetcher = async () => {
    calls++
    return new Response('{"error_code":"TM.00001041","error_msg":"并发会话数已达上限(3个)"}', { status: 400 })
  }
  const { cred, ctx } = makeContext(fetcher, { retryBudgetMs: 0, sleep: async () => {} })
  const res = await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", { method: "POST", body: CHAT }, ctx)
  assert.equal(res.status, 429)
  assert.equal(calls, 1) // zero budget: no retries
})

test("signedFetch renews once on stale credential then resends", async () => {
  let calls = 0
  const fetcher = async () => {
    calls++
    if (calls === 1) return new Response("APIG.0602 expired", { status: 401 })
    return new Response(sseBody([{ choices: [{ index: 0, delta: { content: "ok" } }] }]), { status: 200 })
  }
  const renewed = { ...CRED, access_key_id: "AKNEW", session_id: CRED.session_id }
  const { cred, ctx } = makeContext(fetcher, { renewCredential: async () => renewed })
  const res = await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", { method: "POST", body: CHAT }, ctx)
  assert.equal(res.status, 200)
  assert.equal(calls, 2)
  await res.text() // drain so the permit releases
})

test("signedFetch: unrenewable stale credential becomes a marked 401", async () => {
  const fetcher = async () => new Response("APIG.0602 expired", { status: 401 })
  const { cred, ctx } = makeContext(fetcher, { renewCredential: async () => null, signInDead: () => true })
  const res = await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", { method: "POST", body: CHAT }, ctx)
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("X-Magpie-Sign-In"), "expired")
})

test("signedFetch: 401 during renewal but STS only hiccuped keeps the sign-in", async () => {
  const fetcher = async () => new Response("APIG.0602 expired", { status: 401 })
  const { cred, ctx } = makeContext(fetcher, { renewCredential: async () => null, signInDead: () => false })
  const res = await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", { method: "POST", body: CHAT }, ctx)
  assert.equal(res.status, 503)
  assert.equal(res.headers.get("X-Magpie-Sign-In"), "kept")
})

test("signedFetch: oversized body refused before APIG", async () => {
  const fetcher = async () => { throw new Error("must not fetch") }
  const { cred, ctx } = makeContext(fetcher)
  const big = JSON.stringify({ model: "glm-5.2", messages: [{ role: "user", content: "x".repeat(13 * 1024 * 1024) }] })
  const res = await I.signedFetch(cred, "https://snap-access.cn-north-4.myhuaweicloud.com/api/v2/chat/completions", { method: "POST", body: big }, ctx)
  assert.equal(res.status, 413)
})

// ---------- plugin shape ----------

test("CodeArtsPlugin returns config/provider/auth hooks", async () => {
  const plugin = await CodeArtsPlugin({ client: {} })
  assert.equal(plugin.provider.id, "codearts")
  assert.equal(plugin.auth.provider, "codearts")
  assert.equal(plugin.auth.maxConcurrency, 3)
  const cfg = {}
  await plugin.config(cfg)
  assert.equal(cfg.provider.codearts.npm, "@ai-sdk/openai-compatible")
  assert.ok(cfg.provider.codearts.models["GLM-5.2"])
})

test("plugin methods: oauth authorize returns a login url and serves the callback", async () => {
  const plugin = await CodeArtsPlugin({ client: {} })
  const oauth = plugin.auth.methods.find((m) => m.type === "oauth")
  const flow = await oauth.authorize()
  assert.match(flow.url, /^https:\/\/codearts\.huaweicloud\.com\/portal\/authorize\?/)
  assert.match(flow.url, /client_id=CodeArts_Tui/)
  const port = new URL(flow.url).searchParams.get("port")
  // simulate the browser coming back with an error: the callback settles failed
  const cb = await fetch(`http://127.0.0.1:${port}/oauth/callback?error=access_denied`, { redirect: "manual" })
  assert.equal(cb.status, 307)
  const outcome = await flow.callback()
  assert.equal(outcome.type, "failed")
})
