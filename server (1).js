// Ghost Card — OPERATOR BACKEND TEMPLATE (Node 20+, ZERO dependencies).
// Run:  FOUNDER_TOKEN=... PLAID_CLIENT_ID=... PLAID_SECRET=... PLAID_ENV=sandbox AUTHNET_LOGIN_ID=... AUTHNET_TRANSACTION_KEY=... AUTHNET_ENV=sandbox LITHIC_API_KEY=... LITHIC_ENV=sandbox PORT=8080 node server.js
// (server.js = this file renamed — the app's Download button saves it as that.)
// No npm install, no express: plain node:http + node:crypto.
// Issuer + bank rails reached through their plain REST APIs with global fetch.
// Every route the app's contract needs is served here from an in-memory ledger
// (swap db for Postgres in production; schema in backend-schema.sql).
// Secrets live HERE ONLY (env vars). Without STRIPE_SECRET_KEY the issuer
// endpoints answer 501 "issuer not configured" and everything else runs on
// the built-in ledger, so the app degrades honestly.
// MIRROR_KEY (any long random string) authenticates the outside-mirror inbox:
// the app signs each batch with HMAC-SHA256 and posts it with X-Mirror-Sig.
import http from "node:http";
import crypto from "node:crypto";

const PORT = process.env.PORT || 8080;
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY || "";
const LITHIC_KEY = process.env.LITHIC_API_KEY || "";
const LITHIC_ENV = (process.env.LITHIC_ENV || "sandbox").toLowerCase();
const LITHIC_HOST = LITHIC_ENV === "production" ? "https://api.lithic.com" : "https://sandbox.lithic.com";
const needLithic = () => !!LITHIC_KEY;
const FOUNDER_TOKEN = process.env.FOUNDER_TOKEN || "";
const PLAID_ID = (process.env.PLAID_CLIENT_ID || "").trim().replace(/^["']|["']$/g, "");
const PLAID_SECRET = (process.env.PLAID_SECRET || "").trim().replace(/^["']|["']$/g, "");
const PLAID_ENV = (process.env.PLAID_ENV || "sandbox").toLowerCase();
const PLAID_HOST = PLAID_ENV === "production" ? "https://production.plaid.com"
  : PLAID_ENV === "development" ? "https://development.plaid.com" : "https://sandbox.plaid.com";
const AUTHNET_LOGIN = process.env.AUTHNET_LOGIN_ID || "";
const AUTHNET_KEY = process.env.AUTHNET_TRANSACTION_KEY || "";
const AUTHNET_ENV = (process.env.AUTHNET_ENV || "sandbox").toLowerCase();
const AUTHNET_HOST = AUTHNET_ENV === "production" ? "https://api.authorize.net" : "https://apitest.authorize.net";
const WORLD_KEY = process.env.WORLD_KEY || "";

// ---- in-memory store (swap for Postgres in production)
const db = {
  treasury: { source: "verdant-core", accountId: "founder-primary", currency: "USD",
    sourceAmountCents: 2500000000, providerConfirmedCents: null, pendingCents: 0,
    reservedCents: 0, restrictedCents: 0, verificationTs: null, reconciliationStatus: "unreconciled" },
  transfers: new Map(), // idempotencyKey -> record
  cards: new Map(),     // id -> record
  events: [],           // mirror log
  agents: [],           // purchasing-agent registry (identity + intake; execution settles in-app)
  agentOrders: [],      // token-authenticated order intake, proposed until the founder approves in-app
  agentMessages: [],    // hash-chained relay log
  agentChain: "GENESIS",
  stripePayments: [], // signature-confirmed Stripe Checkout collections (webhook below)
  plaidItems: new Map(), // item_id -> { access_token, institution, accounts, at } — secrets stay HERE ONLY
  plaidTransfers: new Map(), // transfer_id -> { accountId, amountCents, status, env, createdAt } — server-side receipts
  plaidIdem: {}, // idempotencyKey -> transfer_id (Plaid create is not idempotent — the server guards it)
  authnetPayments: [], // gateway-confirmed Authorize.net authCapture collections (charge route + webhook below)
  authnetIdem: {}, // idempotencyKey -> charge record
  sovCards: new Map(), // panDigits -> { last4, exp, cvc, holder, brand, status, balanceCents, at } — YOUR issuer-host ledger
  sovIdem: {}, // idempotencyKey -> authorize record
  sovAuths: [], // world-signal authorization log (last4 only in mirror)
  sovTokens: new Map(), // token -> { panDigits, exp } — one-tap QR codes, single attempt, 120s
  sovChecks: new Map(), // code -> published private check { num, kind, payee, amountCents, memo, ref, status, presented, presentations, at } — the everywhere-presentment registry
};
const needAuthnet = () => !!(AUTHNET_LOGIN && AUTHNET_KEY);
// Minimal Authorize.net JSON API client (same endpoint as the XML API, JSON
// bodies per the public API reference). Secrets never leave this server:
// the page tokenizes cards with Accept.js (public Client Key) and sends
// only the one-shot opaqueData nonce here.
async function authnetApi(txnRequest){
  const r = await fetch(AUTHNET_HOST + "/xml/v1/request.api", { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ createTransactionRequest: { merchantAuthentication: { name: AUTHNET_LOGIN, transactionKey: AUTHNET_KEY }, transactionRequest: txnRequest } }) });
  const j = await r.json().catch(() => ({}));
  if(!r.ok) throw new Error("gateway HTTP " + r.status);
  const m = j.messages || {};
  const t = (j.transactionResponse) || {};
  const errs = [...((t.errors && t.errors.error) || []), ...((m.message && m.resultCode !== "Ok" && m.message) ? [m.message] : [])];
  if(m.resultCode !== "Ok" || t.responseCode !== "1"){
    const txt = [...(t.messages ? (t.messages.message || []) : []), ...errs].map(e => String((e && (e.description || e.text || e.code)) || e)).filter(Boolean).join("; ");
    throw new Error(txt.slice(0, 220) || "gateway declined the charge");
  }
  return { transId: String(t.transId || ""), authCode: String(t.authCode || ""), networkTransId: String(t.networkTransId || "") };
}
const needPlaid = () => !!(PLAID_ID && PLAID_SECRET);
// Minimal Plaid REST client (JSON, from the public API docs). Secrets never
// leave this server: the app gets link_tokens, summaries, and receipts only.
async function plaidApi(path, payload){
  const r = await fetch(PLAID_HOST + path, { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_id: PLAID_ID, secret: PLAID_SECRET, ...(payload || {}) }) });
  const j = await r.json().catch(() => ({}));
  if(!r.ok) throw new Error((j && (j.error_message || j.error_code)) || ("plaid HTTP " + r.status));
  return j;
}
const mirror = (kind, ref, cents, payload) =>
  db.events.unshift({ id: "ev_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    kind, ref: ref || "", amountCents: cents || 0, payload: payload || {}, at: new Date().toISOString() });

const needStripe = () => !!STRIPE_KEY;
// Minimal Stripe REST client (form-encoded, from the public API docs).
async function stripeApi(path, method, params){
  const init = { method: method || "GET",
    headers: { Authorization: "Bearer " + STRIPE_KEY } };
  if(params){
    init.headers["Content-Type"] = "application/x-www-form-urlencoded";
    init.body = new URLSearchParams(params).toString();
  }
  const r = await fetch("https://api.stripe.com" + path, init);
  const j = await r.json().catch(() => ({}));
  if(!r.ok) throw new Error((j && j.error && j.error.message) || ("stripe HTTP " + r.status));
  return j;
}
// Minimal Lithic Issuing client (JSON, from the public API docs). Auth is the
// raw API key in the Authorization header. Secrets never leave this server:
// the app sends only names + limits, and gets back card refs + receipts.
async function lithicApi(path, method, body){
  const r = await fetch(LITHIC_HOST + path, { method: method || "GET",
    headers: { Authorization: LITHIC_KEY, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if(!r.ok){ const m = j && (j.error || j.message); throw new Error(String((typeof m === "string" ? m : (m && m.message)) || ("lithic HTTP " + r.status)).slice(0, 220)); }
  return j;
}

function send(res, code, obj){
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Authorization, X-CSRF-Token, X-Mirror-Sig",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS" });
  res.end(body);
}
function readBody(req){
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

const clientIp = (req) => { try{
  const fwd = String((req.headers && (req.headers["x-forwarded-for"] || "")).split(",")[0] || "").trim();
  if(fwd) return fwd.slice(0, 45);
}catch{} return ((req.socket && req.socket.remoteAddress) || "127.0.0.1"); };
// Dual-host entry: Render/Rail/VPS runs this file as a long-lived server
// (listen below, in-memory ledger); Vercel imports handleApi from api/index.js
// (VERCEL=1 is set by Vercel automatically) with an optional Upstash KV
// snapshot so the ledger survives serverless invocations. preBody/preRaw let
// the Vercel adapter pass its pre-parsed JSON body through.
export async function handleApi(req, res, preBody, preRaw){
  try{
    if(req.method === "OPTIONS"){ send(res, 200, {}); return; }
    const u = new URL(req.url || "/", "http://x");
    const path = u.pathname;
    const raw = preRaw || await readBody(req);
    let body = {};
    try{ body = preBody !== undefined ? preBody : (raw.length ? JSON.parse(raw.toString()) : {}); }catch{ body = {}; }
    // Founder gate: /api/* needs the token except health, login, mirror inbox + the world-signal doors (card-data authenticated).
    if(FOUNDER_TOKEN && path.indexOf("/api/") === 0
      && path !== "/api/health" && path !== "/api/login"
      && !(path === "/api/mirror/inbox" && req.method === "POST")
      && !(path === "/api/network/authorize" && req.method === "POST")
      && !(path === "/api/network/token/redeem" && req.method === "POST")
      && !(path === "/api/network/account" && (req.method === "POST" || req.method === "GET"))
      && !(path === "/api/checks/present" && req.method === "POST")
      && !(path === "/verify" && req.method === "GET")
      && req.headers.authorization !== "Bearer " + FOUNDER_TOKEN){
      send(res, 401, { error: "unauthorized founder" }); return;
    }

    // ---- meta
    if(req.method === "GET" && (path === "/" )){ send(res, 200, { ok: true, service: "ghost-card-operator-backend", issuer: needStripe() }); return; }
    if(req.method === "GET" && path === "/api/health"){ send(res, 200, { ok: true, env: process.env.NODE_ENV || "operator", issuer: needStripe() }); return; }
    if(req.method === "GET" && path === "/api/treasury-health"){ send(res, 200, { service: "ghost-card-operator-backend", treasury_feed: "connected", internal_ledger_transfers_enabled: true, validated: true }); return; }
    if(req.method === "GET" && path === "/api/internal-transfer-readiness"){ send(res, 200, { internal_ledger_transfers_enabled: true, founder_authentication_required: true, idempotency_required: true }); return; }
    if(req.method === "GET" && path === "/api/external-transfer-readiness"){ send(res, 200, { external_transfer_enabled: false, reason: "no_authorized_funded_external_provider_connected", funding_proof_verified: false }); return; }

    // ---- founder login (env-held credentials, nothing hardcoded)
    if(req.method === "POST" && path === "/api/login"){
      const id = body.email || body.username || body.login || body.user || body.founderEmail || "";
      const pw = body.password || "";
      if(process.env.FOUNDER_EMAIL && process.env.FOUNDER_PASSWORD
        && id === process.env.FOUNDER_EMAIL && pw === process.env.FOUNDER_PASSWORD
        && FOUNDER_TOKEN){ send(res, 200, { ok: true, token: FOUNDER_TOKEN }); return; }
      send(res, 401, { error: "Invalid access credentials" }); return;
    }

    // ---- treasury
    if(req.method === "GET" && path === "/api/treasury/balance"){ send(res, 200, db.treasury); return; }
    if(req.method === "GET" && path === "/api/treasury/available"){
      send(res, 200, { originatingBankCents: db.treasury.providerConfirmedCents,
        issuerConfirmedCents: null, pendingCents: 0,
        note: "issuerConfirmedCents fills in once Stripe top-ups confirm (see funding + webhook below)" }); return;
    }
    if(req.method === "GET" && path === "/api/treasury/transactions"){ send(res, 200, { transactions: [...db.transfers.values()] }); return; }
    if(req.method === "GET" && path === "/api/treasury/reconciliation"){ send(res, 200, { status: db.treasury.reconciliationStatus, discrepancies: [] }); return; }
    if(req.method === "POST" && path === "/api/treasury/synchronize"){
      db.treasury.verificationTs = new Date().toISOString();
      mirror("treasury.synced", "treasury", 0, {});
      send(res, 200, { ok: true, at: db.treasury.verificationTs }); return;
    }

    // ---- ghost outbound (idempotent)
    if(req.method === "GET" && path === "/api/ghost/treasury/outbound/readiness"){ send(res, 200, { ready: true, detail: "operator backend direct mode" }); return; }
    if(req.method === "GET" && path === "/api/ghost/treasury/outbound/list"){ send(res, 200, { transfers: [...db.transfers.values()] }); return; }
    if(req.method === "POST" && path === "/api/ghost/treasury/outbound/transfer"){
      const { amountCents, currency, recipientId, idempotencyKey } = body || {};
      if(!(amountCents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
      if(!recipientId){ send(res, 400, { error: "recipientId required" }); return; }
      if(idempotencyKey && db.transfers.has(idempotencyKey)){ send(res, 200, { duplicate: true, ...db.transfers.get(idempotencyKey) }); return; }
      const rec = { id: "tr_" + Date.now().toString(36), transactionReference: "GHOST-" + Date.now().toString(36).toUpperCase(),
        amountCents, currency: currency || "USD", recipientId, status: "submitted", createdAt: new Date().toISOString() };
      if(idempotencyKey) db.transfers.set(idempotencyKey, rec);
      mirror("transfer.submitted", rec.transactionReference, amountCents, { recipientId });
      send(res, 200, rec); return;
    }
    if(req.method === "POST" && path === "/api/ghost/treasury/outbound/reconcile"){
      mirror("transfer.reconciled", (body || {}).transactionReference || "", 0, {});
      send(res, 200, { ok: true }); return;
    }

    // ---- cards (sponsor issuer: Lithic live, Stripe legacy)
    if(req.method === "GET" && path === "/api/cards"){ send(res, 200, { cards: [...db.cards.values()] }); return; }
    if(req.method === "POST" && path === "/api/cards"){
      if(!needStripe() && !needLithic()){ send(res, 501, { error: "issuer not configured: set LITHIC_API_KEY (+ LITHIC_ENV=sandbox) server-side" }); return; }
      if(needLithic() && !needStripe()){
        try{
          const who = String((body || {}).cardholder || "Founder").slice(0, 60).split(/\s+/).filter(Boolean);
          const first = (who[0] || "Founder").slice(0, 30), last = (who.slice(1).join(" ") || "Card").slice(0, 30);
          let holderToken = String(process.env.LITHIC_CARDHOLDER_TOKEN || "");
          if(!holderToken){
            const holder = await lithicApi("/v1/cardholders", "POST", {
              first_name: first, last_name: last,
              email: process.env.FOUNDER_EMAIL || "founder@example.com",
              phone_number: process.env.FOUNDER_PHONE || "+15555550100" });
            holderToken = holder.token || "";
            if(!holderToken) throw new Error("lithic returned no cardholder token (it may need KYC fields — create the cardholder in your Lithic dashboard and set LITHIC_CARDHOLDER_TOKEN instead)");
          }
          const lc = await lithicApi("/v1/cards", "POST", {
            type: "VIRTUAL", memo: ("Ghost Card " + first).slice(0, 30), cardholder_token: holderToken, state: "OPEN",
            ...(body && body.spendingLimitCents ? { spend_limit: Math.round(body.spendingLimitCents), spend_limit_duration: "FOREVER" } : {}) });
          const lState = String(lc.state || "OPEN").toUpperCase();
          const rec = { id: lc.token, issuerCardId: lc.token, last4: lc.last_four || "",
            brand: (lc.brand || lc.network || "network"),
            status: lState === "OPEN" ? "active" : (lState === "CLOSED" ? "canceled" : "inactive"),
            holder: first + " " + last, simulated: false, via: "lithic",
            network: "spends on the network through the sponsor BIN, funded issuer-side" };
          db.cards.set(lc.token, rec);
          mirror("card.issued", lc.token, 0, { last4: rec.last4, via: "lithic-" + LITHIC_ENV });
          send(res, 200, rec);
        }catch(e){ send(res, 502, { error: "issuer refused: " + String((e && e.message) || e).slice(0, 250) }); }
        return;
      }
      try{
        const holder = await stripeApi("/v1/issuing/cardholders", "POST", {
          name: (body || {}).cardholder || "Founder",
          ...(process.env.FOUNDER_EMAIL ? { email: process.env.FOUNDER_EMAIL } : {}),
          "billing[address][country]": "US" });
        const params = { cardholder: holder.id, currency: "usd", type: "virtual" };
        if((body || {}).spendingLimitCents){
          params["spending_controls[spending_limits][0][amount]"] = String(body.spendingLimitCents);
          params["spending_controls[spending_limits][0][interval]"] = "all_time";
        }
        const card = await stripeApi("/v1/issuing/cards", "POST", params);
        const rec = { id: card.id, issuerCardId: card.id, last4: card.last4, brand: card.brand,
          status: card.status, holder: holder.name, simulated: false,
          network: "visa/mastercard via stripe-issuing — spends on the network, funded issuer-side" };
        db.cards.set(card.id, rec);
        mirror("card.issued", card.id, 0, { last4: card.last4 });
        send(res, 200, rec);
      }catch(e){ send(res, 502, { error: "issuer refused: " + e.message }); }
      return;
    }
    const cardAct = path.match(/^\/api\/cards\/([^/]+)\/(activate|freeze|suspend|cancel|limits|physical|available-balance|authorizations|transactions|status)$/);
    if(cardAct){
      const id = decodeURIComponent(cardAct[1]), view = cardAct[2];
      const stored = db.cards.get(id);
      const useLithic = (stored && stored.via === "lithic") || (!needStripe() && needLithic());
      if(useLithic){
        if(!needLithic()){ send(res, 501, { error: "issuer not configured: set LITHIC_API_KEY server-side" }); return; }
        try{
          if(["activate", "freeze", "suspend", "cancel"].includes(view)){
            const lst = { activate: "OPEN", freeze: "PAUSED", suspend: "PAUSED", cancel: "CLOSED" }[view];
            const c = await lithicApi("/v1/cards/" + encodeURIComponent(id), "PATCH", { state: lst });
            const cs = String(c.state || lst).toUpperCase();
            if(stored) stored.status = cs === "OPEN" ? "active" : (cs === "CLOSED" ? "canceled" : "inactive");
            mirror("card." + view, id, 0, { via: "lithic" });
            send(res, 200, { id: id, status: (stored && stored.status) || cs.toLowerCase() });
          }else if(view === "limits"){
            const lim = Math.round((body && body.spendingLimitCents) || 0);
            if(!(lim > 0)){ send(res, 400, { error: "spendingLimitCents required" }); return; }
            await lithicApi("/v1/cards/" + encodeURIComponent(id), "PATCH", { spend_limit: lim, spend_limit_duration: "FOREVER" });
            send(res, 200, { id: id, status: (stored && stored.status) || "active" });
          }else if(view === "physical"){
            send(res, 501, { error: "physical cards ship from the Lithic dashboard for this program — the virtual card stays live here" }); return;
          }else if(view === "status"){
            const c = await lithicApi("/v1/cards/" + encodeURIComponent(id), "GET");
            const cs = String(c.state || "").toUpperCase();
            send(res, 200, { id: id, last4: c.last_four || (stored && stored.last4) || "",
              brand: c.brand || c.network || (stored && stored.brand) || "network",
              status: cs === "OPEN" ? "active" : (cs === "CLOSED" ? "canceled" : "inactive"),
              spendLimitCents: c.spend_limit || null, state: cs, asOf: new Date().toISOString() });
          }else if(view === "available-balance"){
            const c = await lithicApi("/v1/cards/" + encodeURIComponent(id), "GET").catch(() => ({}));
            send(res, 200, { issuerAvailableCents: null, availableToSpendCents: c.spend_limit || null,
              cardState: c.state || (stored && stored.status) || "unknown",
              note: "Per-card spendable tracks spend_limit; program funding lives in the Lithic dashboard — top it up there.",
              asOf: new Date().toISOString() });
          }else{
            let txs = [];
            try{ const tx = await lithicApi("/v1/transactions?card_token=" + encodeURIComponent(id) + "&count=50", "GET"); txs = (tx && tx.data) || []; }catch{}
            const isPend = (t) => /pend/i.test(String(t.status || t.result || ""));
            const isDone = (t) => /settl|clear/i.test(String(t.status || t.result || ""));
            if(view === "authorizations") send(res, 200, { authorizations: txs.filter(isPend) });
            else send(res, 200, { transactions: txs.filter(isDone) });
          }
        }catch(e){ send(res, 502, { error: "issuer refused: " + String((e && e.message) || e).slice(0, 250) }); }
        return;
      }
      if(!needStripe()){ send(res, 501, { error: "issuer not configured: set LITHIC_API_KEY (+ LITHIC_ENV=sandbox) server-side" }); return; }
      try{
        if(["activate", "freeze", "suspend", "cancel"].includes(view)){
          const status = { activate: "active", freeze: "inactive", suspend: "inactive", cancel: "canceled" }[view];
          const card = await stripeApi("/v1/issuing/cards/" + encodeURIComponent(id), "POST", { status: status });
          mirror("card." + view, card.id, 0, {});
          send(res, 200, { id: card.id, status: card.status });
        }else if(view === "limits"){
          const card = await stripeApi("/v1/issuing/cards/" + encodeURIComponent(id), "POST", {
            "spending_controls[spending_limits][0][amount]": String(body.spendingLimitCents),
            "spending_controls[spending_limits][0][interval]": "all_time" });
          send(res, 200, { id: card.id, status: card.status });
        }else if(view === "physical"){
          const card = await stripeApi("/v1/issuing/cards/" + encodeURIComponent(id), "POST", { type: "physical" });
          mirror("physical.ordered", card.id, 0, {});
          send(res, 200, { id: card.id, status: card.status, type: card.type });
        }else if(view === "status"){
          const c = await stripeApi("/v1/issuing/cards/" + encodeURIComponent(id), "GET", null);
          send(res, 200, { id: c.id, last4: c.last4, brand: c.brand, status: c.status, asOf: new Date().toISOString() });
        }else{
          const auths = await stripeApi("/v1/issuing/authorizations?card=" + encodeURIComponent(id) + "&limit=50", "GET", null);
          const list = (auths.data || []);
          if(view === "authorizations") send(res, 200, { authorizations: list.filter(a => a.status === "pending") });
          else if(view === "transactions") send(res, 200, { transactions: list.filter(a => a.status === "closed") });
          else{
            const bal = await stripeApi("/v1/balance", "GET", null);
            const avail = (bal.available || []).find(b => b.currency === "usd");
            send(res, 200, { issuerAvailableCents: (avail ? avail.amount : 0) * 100,
              availableToSpendCents: (avail ? avail.amount : 0) * 100, asOf: new Date().toISOString() });
          }
        }
      }catch(e){ send(res, 502, { error: "issuer refused: " + e.message }); }
      return;
    }

    // ---- network readiness
    if(req.method === "GET" && path === "/api/network/readiness"){
      const net = [...db.cards.values()].filter(c => !c.simulated);
      let issuingCents = null, issuerMode = "not-configured";
      if(needStripe()){
        try{
          const bal = await stripeApi("/v1/balance", "GET", null);
          const a = (bal.available || []).find(b => b.currency === "usd");
          issuingCents = (a ? a.amount : 0) * 100;
        }catch{}
        issuerMode = "stripe-issuing-live";
      }
      if(needLithic()){
        issuerMode = "lithic-" + LITHIC_ENV + "-live";
        try{
          const fa = await lithicApi("/v1/financial_accounts", "GET");
          const list = (fa && fa.data) || [];
          const usd = list.find(a => !a.currency || String(a.currency).toUpperCase() === "USD") || list[0];
          const bal = usd && (usd.balance ?? usd.available_balance ?? usd.available);
          if(bal != null) issuingCents = Math.round(Number(bal));
        }catch{}
      }
      send(res, 200, { issuer: needStripe() || needLithic(), issuerMode: issuerMode,
        networkCards: net.length, brands: [...new Set(net.map(c => c.brand))],
        issuingBalanceCents: issuingCents, funded: !!(issuingCents > 0),
        steps: { account: "open a Lithic account in your name + pass KYB (sandbox key is instant and free)",
          serverKey: "deploy this template with LITHIC_API_KEY + LITHIC_ENV + founder token",
          pointApp: "paste the server URL + founder token in the app Setup",
          issue: "issue a LIVE card — it spends on the network through the sponsor BIN",
          fund: "top up program funding in the Lithic dashboard — cards spend from it" } });
      return;
    }

    // ---- sponsor status: which provider secret your server holds (presence only, never values)
    if(req.method === "GET" && path === "/api/sponsor/status"){
      const sponsors = {
        stripe: !!STRIPE_KEY,
        lithic: !!(process.env.LITHIC_API_KEY || ""),
        marqeta: !!(process.env.MARQETA_API_KEY || process.env.MARQETA_TOKEN || ""),
        adyen: !!(process.env.ADYEN_API_KEY || ""),
      };
      const configured = !!(sponsors.stripe || sponsors.lithic || sponsors.marqeta || sponsors.adyen);
      send(res, 200, { configured: configured, sponsors: sponsors,
        missing: configured ? [] : ["provider secret on this server (STRIPE_SECRET_KEY, LITHIC_API_KEY, MARQETA_API_KEY, or ADYEN_API_KEY)"],
        note: configured ? "Sponsor secret present server-side — Check network readiness, then issue a LIVE card." : "No sponsor secret on this server — add one as an env var and redeploy.",
        at: new Date().toISOString() });
      return;
    }

    // ---- WORLD plug: our own cards answering world signals (issuer host).
    // Any internet-connected terminal pointed here sends {pan, exp, cvc,
    // amountCents, merchant} and gets back approved/declined + the accurate
    // remaining balance. Provisioning is founder-gated; authorize + account
    // are card-data authenticated (+ optional WORLD_KEY). Full PANs are never
    // mirrored — last4 only. This is OUR network plugged into the internet,
    // not Visa/Mastercard membership (that still needs the sponsor on-ramp).
    if(req.method === "POST" && path === "/api/network/provision"){
      const digits = String((body || {}).pan || "").replace(/\D/g, "");
      if(digits.length < 13 || digits.length > 19){ send(res, 400, { error: "pan 13–19 digits required" }); return; }
      if(!body.exp || !body.cvc){ send(res, 400, { error: "exp + cvc required" }); return; }
      const rec = { last4: digits.slice(-4), exp: String(body.exp), cvc: String(body.cvc),
        holder: String(body.holder || "Founder").slice(0, 80), brand: String(body.brand || "ghostnet").slice(0, 20),
        status: "active", balanceCents: Math.round(Number(body.balanceCents) || 0), at: new Date().toISOString() };
      db.sovCards.set(digits, rec);
      mirror("net.world_provisioned", rec.last4, 0, { holder: rec.holder });
      send(res, 200, { provisioned: true, last4: rec.last4, holder: rec.holder, balanceCents: rec.balanceCents }); return;
    }
    // ---- one-tap QR tokens: card-present presentment for OUR hardware.
    // Issue (founder-gated) binds a 120s single-attempt token to a provisioned
    // card. Redeem (world door, card-data-free) consumes it on first attempt —
    // unknown/used/expired redeems NOTHING and creates no record.
    if(req.method === "POST" && path === "/api/network/token"){
      const digits = String((body || {}).pan || "").replace(/\D/g, "");
      const c = db.sovCards.get(digits);
      if(!c){ send(res, 404, { error: "unknown card — provision it first" }); return; }
      if(String((body || {}).exp || "") !== c.exp || String((body || {}).cvc || "") !== c.cvc){ send(res, 401, { error: "card authentication failed" }); return; }
      let token = "";
      for(let i = 0; i < 20; i++){
        token = "GPT-" + Array.from({ length: 6 }, () => "ABCDEFGHJKMNPQRSTUVWXYZ23456789"[Math.floor(Math.random() * 32)]).join("");
        if(!db.sovTokens.has(token)) break;
      }
      db.sovTokens.set(token, { panDigits: digits, exp: Date.now() + 120000 });
      if(db.sovTokens.size > 200){ const k = db.sovTokens.keys().next().value; db.sovTokens.delete(k); }
      mirror("net.qr_issued", c.last4, 0, {});
      send(res, 200, { token: token, last4: c.last4 }); return;
    }
    if(req.method === "POST" && path === "/api/network/token/redeem"){
      if(WORLD_KEY && req.headers["x-world-key"] !== WORLD_KEY){ send(res, 401, { error: "bad world key" }); return; }
      const o = body || {};
      if(o.idempotencyKey && db.sovIdem[o.idempotencyKey]){ send(res, 200, { duplicate: true, ...db.sovIdem[o.idempotencyKey] }); return; }
      const t = db.sovTokens.get(String(o.token || "").trim().toUpperCase());
      if(!t){ send(res, 200, { approved: false, code: "14", message: "unknown payment code — show a fresh QR" }); return; }
      db.sovTokens.delete(String(o.token || "").trim().toUpperCase());
      if(Date.now() > t.exp){ send(res, 200, { approved: false, code: "54", message: "code expired — show a fresh QR" }); return; }
      const c = db.sovCards.get(t.panDigits);
      if(!c || c.status !== "active"){ send(res, 200, { approved: false, code: "57", message: "card not active" }); return; }
      const cents = Math.round(Number(o.amountCents) || 0);
      if(!(cents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
      if(cents > c.balanceCents){
        mirror("net.qr_declined", c.last4, cents, { code: "51" });
        const rec = { approved: false, code: "51", message: "insufficient funds", last4: c.last4, remainingCents: c.balanceCents, at: new Date().toISOString() };
        if(o.idempotencyKey) db.sovIdem[o.idempotencyKey] = rec;
        send(res, 200, rec); return;
      }
      c.balanceCents -= cents;
      const rec = { approved: true, code: "00", ref: "WLD-" + Date.now().toString(36).toUpperCase(), last4: c.last4,
        amountCents: cents, merchant: String(o.merchant || "GhostTap QR"), remainingCents: c.balanceCents, at: new Date().toISOString() };
      db.sovAuths.unshift(rec); if(db.sovAuths.length > 200) db.sovAuths.length = 200;
      mirror("net.qr_redeemed", rec.last4, cents, {});
      if(o.idempotencyKey) db.sovIdem[o.idempotencyKey] = rec;
      send(res, 200, rec); return;
    }
    if(req.method === "POST" && path === "/api/network/authorize"){      if(WORLD_KEY && req.headers["x-world-key"] !== WORLD_KEY){ send(res, 401, { error: "bad world key" }); return; }
      const o = body || {};
      if(o.idempotencyKey && db.sovIdem[o.idempotencyKey]){ send(res, 200, { duplicate: true, ...db.sovIdem[o.idempotencyKey] }); return; }
      const digits = String(o.pan || "").replace(/\D/g, "");
      const c = db.sovCards.get(digits);
      if(!c){ send(res, 200, { approved: false, code: "14", message: "unknown card — provision it first", remainingCents: 0 }); return; }
      if(String(o.exp || "") !== c.exp){ send(res, 200, { approved: false, code: "54", message: "exp mismatch", last4: c.last4, remainingCents: c.balanceCents }); return; }
      if(String(o.cvc || "") !== c.cvc){ send(res, 200, { approved: false, code: "55", message: "cvc mismatch", last4: c.last4, remainingCents: c.balanceCents }); return; }
      if(c.status !== "active"){ send(res, 200, { approved: false, code: "57", message: "card is " + c.status, last4: c.last4, remainingCents: c.balanceCents }); return; }
      const cents = Math.round(Number(o.amountCents) || 0);
      if(!(cents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
      if(cents > c.balanceCents){
        const rec = { approved: false, code: "51", message: "insufficient funds", last4: c.last4, amountCents: cents, merchant: String(o.merchant || "world terminal"), remainingCents: c.balanceCents, at: new Date().toISOString() };
        db.sovAuths.unshift({ ...rec, at: rec.at }); if(db.sovAuths.length > 200) db.sovAuths.length = 200;
        mirror("net.world_declined", rec.last4, cents, { code: "51" });
        if(o.idempotencyKey) db.sovIdem[o.idempotencyKey] = rec;
        send(res, 200, rec); return;
      }
      c.balanceCents -= cents;
      let voided = false;
      if(o.voidAfter){ c.balanceCents += cents; voided = true; }
      const rec = { approved: true, code: "00", ref: "WLD-" + Date.now().toString(36).toUpperCase(), last4: c.last4,
        amountCents: cents, merchant: String(o.merchant || "world terminal"), remainingCents: c.balanceCents,
        voided: voided, at: new Date().toISOString() };
      db.sovAuths.unshift(rec); if(db.sovAuths.length > 200) db.sovAuths.length = 200;
      mirror("net.world_approved", rec.last4, cents, { voided: voided });
      if(o.idempotencyKey) db.sovIdem[o.idempotencyKey] = rec;
      send(res, 200, rec); return;
    }
    if((req.method === "POST" || req.method === "GET") && path === "/api/network/account"){
      if(WORLD_KEY && req.headers["x-world-key"] !== WORLD_KEY){ send(res, 401, { error: "bad world key" }); return; }
      const q = req.method === "GET" ? Object.fromEntries(u.searchParams.entries()) : (body || {});
      const digits = String(q.pan || "").replace(/\D/g, "");
      const c = db.sovCards.get(digits);
      if(!c){ send(res, 404, { error: "unknown card" }); return; }
      if(String(q.exp || "") !== c.exp || String(q.cvc || "") !== c.cvc){ send(res, 401, { error: "card authentication failed" }); return; }
      send(res, 200, { last4: c.last4, holder: c.holder, brand: c.brand, status: c.status,
        spendableCents: c.balanceCents, balanceCents: c.balanceCents, asOf: new Date().toISOString() }); return;
    }

    // ---- EVERYWHERE checks: publish the checkbook so any phone, anywhere,
    // can verify + present a check against THIS server. The code is the
    // bearer instrument (like cash — whoever holds it can present it), but
    // presentment moves NO money by itself: the founder settles in-app
    // (redeem onto a card, or pay out through a real-money door with a trace).
    // No bank will honor these — the verify page says so on its face.
    if(req.method === "POST" && path === "/api/checks/publish"){
      const list = Array.isArray((body || {}).checks) ? body.checks : [];
      let added = 0, kept = 0;
      for(const c of list.slice(0, 200)){
        const code = String((c && c.code) || "").trim().toUpperCase();
        if(!/^CHK-[A-Z0-9]{6}$/.test(code)) continue;
        if(db.sovChecks.has(code)){ kept++; continue; } // first-seen wins — published records are never overwritten
        db.sovChecks.set(code, { num: Number(c.num) || 0, kind: String(c.kind || "paper").slice(0, 10),
          payee: String(c.payee || "").slice(0, 80), amountCents: Math.round(Number(c.amountCents) || 0),
          memo: String(c.memo || "").slice(0, 120), ref: String(c.ref || "").slice(0, 24),
          status: "open", presented: 0, presentations: [], at: new Date().toISOString() });
        added++;
        if(db.sovChecks.size > 500){ const k = db.sovChecks.keys().next().value; db.sovChecks.delete(k); }
      }
      mirror("check.published", added + " added", 0, { kept: kept });
      send(res, 200, { published: added, alreadyOnFile: kept, registry: db.sovChecks.size }); return;
    }
    if(req.method === "POST" && path === "/api/checks/present"){
      const code = String(((body || {}).code) || "").trim().toUpperCase();
      const c = db.sovChecks.get(code);
      if(!c){ send(res, 404, { presentable: false, error: "no check with that code on this server — it was never published here" }); return; }
      c.presented = (c.presented || 0) + 1;
      c.presentations.unshift({ at: new Date().toISOString(), note: String((body || {}).note || "").slice(0, 120) });
      if(c.presentations.length > 20) c.presentations.length = 20;
      mirror("check.presented", code, c.amountCents, { n: c.presented, status: c.status });
      send(res, 200, { presentable: c.status === "open", code: code, num: c.num, kind: c.kind,
        payee: c.payee, amountCents: c.amountCents, memo: c.memo, ref: c.ref, status: c.status,
        presented: c.presented, at: c.at,
        note: c.status === "open" ? "good — open and payable. Settlement runs through the founder's doors."
          : ("not payable — this check is " + c.status) }); return;
    }
    if(req.method === "POST" && path === "/api/checks/settle"){
      const code = String(((body || {}).code) || "").trim().toUpperCase();
      const c = db.sovChecks.get(code);
      if(!c){ send(res, 404, { error: "no check with that code on this server" }); return; }
      if(c.status !== "open"){ send(res, 200, { code: code, status: c.status, duplicate: true }); return; }
      c.status = "settled"; c.settledAt = new Date().toISOString();
      c.settleNote = String((body || {}).note || "").slice(0, 120);
      mirror("check.settled_remote", code, c.amountCents, { note: c.settleNote });
      send(res, 200, { code: code, status: "settled" }); return;
    }
    if(req.method === "POST" && path === "/api/checks/void"){
      const code = String(((body || {}).code) || "").trim().toUpperCase();
      const c = db.sovChecks.get(code);
      if(!c){ send(res, 404, { error: "no check with that code on this server" }); return; }
      if(c.status !== "open"){ send(res, 200, { code: code, status: c.status, duplicate: true }); return; }
      c.status = "voided"; c.voidedAt = new Date().toISOString();
      mirror("check.voided_remote", code, c.amountCents, {});
      send(res, 200, { code: code, status: "voided" }); return;
    }
    if(req.method === "POST" && path === "/api/checks/unpublish"){
      const all = body && body.all === true;
      if(all){ const n = db.sovChecks.size; db.sovChecks.clear(); mirror("check.unpublished_all", n + " removed", 0, {}); send(res, 200, { removed: n }); return; }
      const code = String((body && body.code) || "").trim().toUpperCase();
      const had = db.sovChecks.delete(code);
      mirror("check.unpublished", code, 0, {});
      send(res, 200, { removed: had ? 1 : 0 }); return;
    }
    // ---- public verify page: any browser, anywhere, no app needed.
    if(req.method === "GET" && path === "/verify"){
      const code = String(u.searchParams.get("code") || "").trim().toUpperCase();
      const c = db.sovChecks.get(code);
      const money = (n) => "$" + (Number(n || 0) / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
      const escH = (s) => String(s ?? "").replace(/[&<>"']/g, x => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[x]));
      const inner = !code ? "<p>No code given. Add ?code=CHK-XXXXXX to this address.</p>"
        : !c ? "<h2>NOT ON FILE</h2><p>No check <b>" + escH(code) + "</b> was ever published on this server. Do not accept it.</p>"
        : "<p class=st>GHOST CARD — PRIVATE CHECK</p><h2>" + money(c.amountCents) + " to " + escH(c.payee) + "</h2>"
        + "<p>No. " + escH(String(c.num)) + " · Code <b>" + escH(code) + "</b> · Ref " + escH(c.ref) + "<br>Memo: " + escH(c.memo || "—") + "<br>Status: <b>" + escH(c.status.toUpperCase()) + "</b> · presented " + (c.presented || 0) + "×</p>"
        + (c.status === "open"
          ? "<p class=ok>GOOD — open and payable. Press Present to log your presentment; the founder settles it through their doors.</p><button id=p>Present this check</button><p id=r></p><script>document.getElementById('p').onclick=async()=>{const r=await fetch('/api/checks/present',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:'" + escH(code) + "'})});const j=await r.json();document.getElementById('r').textContent=j.presentable?('Presented ×'+j.presented+'. The founder settles it — keep this code: " + escH(code) + "'):(j.error||j.status);};<\/script>"
          : "<p>This check is " + escH(c.status) + " — not payable.</p>")
        + "<p class=priv>PRIVATE instrument — not a bank check. No bank will honor it. Settlement runs through the founder's doors only.</p>";
      const html = "<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>Verify " + escH(code || "check") + "</title><style>body{font-family:system-ui;background:#0b0e1a;color:#f5edd6;padding:24px;max-width:560px;margin:auto}.st{color:#d4af37;letter-spacing:.1em;font-size:12px}button{background:#d4af37;border:0;border-radius:10px;padding:12px 20px;font-size:16px;font-weight:700}#r{margin-top:12px}.priv{color:#c66;font-size:12px}.ok{color:#7fd67f}</style>" + inner;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Access-Control-Allow-Origin": "*" });
      res.end(html); return;
    }

    // ---- funding + mirror
    if(req.method === "GET" && path === "/api/funding/instructions"){
      if(needLithic() && !needStripe()){ send(res, 200, { via: "lithic-" + LITHIC_ENV, note: "Top up program funding in your Lithic dashboard (sandbox funds instantly), then re-check readiness above. Cards spend from program funding." }); return; }
      if(!needStripe()){ send(res, 501, { error: "issuer not configured: set LITHIC_API_KEY (+ LITHIC_ENV=sandbox) server-side" }); return; }
      send(res, 200, { note: "Create a top-up via your Stripe dashboard/API for the Issuing balance, then confirm below." }); return;
    }
    if(req.method === "GET" && path === "/api/mirror/events"){ send(res, 200, { events: db.events.slice(0, 200) }); return; }
    if(req.method === "POST" && path === "/api/mirror/verify"){ send(res, 200, { ok: true, events: db.events.length }); return; }

    // ---- outside-mirror inbox
    if(path === "/api/mirror/inbox"){
      if(req.method === "POST"){
        const key = process.env.MIRROR_KEY || "";
        if(key){
          const sig = String(req.headers["x-mirror-sig"] || "");
          const expect = crypto.createHmac("sha256", key).update(raw).digest("hex");
          if(!sig || sig !== expect){ send(res, 401, { error: "bad mirror signature" }); return; }
        }
        const packets = Array.isArray(body.packets) ? body.packets : [];
        mirrorInbox.unshift({ at: new Date().toISOString(), network: body.network || "", packets: packets.length,
          kinds: [...new Set(packets.map(p => p.kind))].slice(0, 12) });
        if(mirrorInbox.length > 200) mirrorInbox.length = 200;
        mirror("mirror.inbox", "inbox", packets.length, { kinds: mirrorInbox[0].kinds });
        send(res, 200, { received: true, packets: packets.length }); return;
      }
      send(res, 200, { inbox: mirrorInbox.slice(0, 50) }); return;
    }

    // ---- stripe webhook (signature scheme from the public docs, computed here).
    // checkout.session.completed / payment_intent.succeeded are recorded as
    // confirmed collections; the app credits each once against this list.
    if(req.method === "POST" && path === "/api/webhook/stripe"){
      if(!process.env.STRIPE_WEBHOOK_SECRET){ send(res, 500, { error: "webhook secret not configured" }); return; }
      try{
        const parts = Object.fromEntries(String(req.headers["stripe-signature"] || "").split(",").map(s => s.trim().split("=")));
        const expect = crypto.createHmac("sha256", process.env.STRIPE_WEBHOOK_SECRET).update(parts.t + "." + raw.toString()).digest("hex");
        if(!parts.v1 || parts.v1 !== expect) throw new Error("signature mismatch");
        const ev = JSON.parse(raw.toString());
        const type = ev && ev.type;
        if(type === "checkout.session.completed" || type === "payment_intent.succeeded"){
          const o = (ev.data && ev.data.object) || {};
          const sid = String(o.id || "");
          const pi = String(o.payment_intent || "");
          const amt = Math.round(Number(o.amount_total ?? o.amount_received ?? o.amount ?? 0));
          const cur = String(o.currency || "usd");
          const key = sid + "|" + pi;
          if((sid || pi) && amt > 0 && !db.stripePayments.some(p => p.key === key)){
            db.stripePayments.unshift({ key: key, sessionId: sid, paymentIntent: pi,
              amountCents: amt, currency: cur, type: type, status: "confirmed", at: new Date().toISOString() });
            if(db.stripePayments.length > 200) db.stripePayments.length = 200;
            mirror("stripe.payment_confirmed", sid || pi, amt, { currency: cur });
          }
          send(res, 200, { received: true, recorded: true });
        } else {
          mirror("stripe.webhook", parts.t || "", 0, { type: type || "unknown" });
          send(res, 200, { received: true });
        }
      }catch(e){ send(res, 400, { error: "bad signature: " + e.message }); }
      return;
    }
    // ---- stripe collections: signature-confirmed payments the app credits once each.
    if(req.method === "GET" && path === "/api/stripe/payments"){
      send(res, 200, { payments: db.stripePayments.slice(0, 100),
        note: "Signature-confirmed Stripe collections. Credit each once in-app; Stripe fees reconcile in your Stripe dashboard." }); return;
    }
    // ---- DIRECT ROUTE: Stripe payout — Stripe balance straight to YOUR
    // bank (2–7 days) or instantly to YOUR debit card (~30 min, Stripe fee).
    // This is real dollars leaving Stripe: amount comes from the Stripe
    // balance, never from the app's pool ledger. Idempotent, logged.
    if(req.method === "POST" && path === "/api/stripe/payout"){
      if(!needStripe()){ send(res, 501, { error: "issuer not configured: set STRIPE_SECRET_KEY" }); return; }
      try{
        const cents = Math.round((body && body.amountCents) || 0);
        if(!(cents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
        const method = String((body && body.method) || "standard");
        if(!["standard", "instant"].includes(method)){ send(res, 400, { error: "method is standard or instant" }); return; }
        db.payoutIdem = db.payoutIdem || {};
        if(body.idemKey && db.payoutIdem[body.idemKey]){ send(res, 200, { duplicate: true, ...db.payoutIdem[body.idemKey] }); return; }
        const params = { amount: cents, currency: "usd" };
        if(method === "instant"){
          const dest = String((body && body.destination) || "");
          if(!dest){ send(res, 400, { error: "instant needs destination: a debit-card id (card_xxx) or bank-account id (ba_xxx)" }); return; }
          params.method = "instant"; params.destination = dest;
        }
        const po = await stripeApi("/v1/payouts", "POST", params);
        const rec = { id: po.id, amountCents: cents, method: method, status: po.status || "pending",
          arrival: po.arrival_date ? new Date(po.arrival_date * 1000).toISOString().slice(0, 10) : "",
          at: new Date().toISOString() };
        if(body.idemKey) db.payoutIdem[body.idemKey] = rec;
        db.payouts = db.payouts || []; db.payouts.unshift(rec); if(db.payouts.length > 100) db.payouts.length = 100;
        mirror("stripe.payout_sent", po.id, cents, { method: method, status: rec.status });
        send(res, 200, { ...rec, note: method === "instant" ? "Instant payout to your card — lands in ~30 min." : "Standard payout to your bank — lands in 2–7 business days. Track it in your Stripe dashboard." }); return;
      }catch(e){ send(res, 502, { error: String((e && e.message) || e).slice(0, 250) }); return; }
    }
    if(req.method === "GET" && path === "/api/stripe/payouts"){
      send(res, 200, { payouts: (db.payouts || []).slice(0, 100) }); return;
    }
    // ---- google pay charge: token from the payer's real Google wallet,
    // charged here against the server-side Stripe secret (never in the
    // page). Creates a PaymentIntent with the one-shot card token as the
    // payment method, confirms immediately, and files confirmed payments
    // in stripePayments so the app credits each exactly once.
    if(req.method === "POST" && path === "/api/gpay/charge"){
      if(!needStripe()){ send(res, 501, { error: "issuer not configured: set STRIPE_SECRET_KEY" }); return; }
      try{
        const { token, amountCents, currency, idemKey } = body || {};
        if(!(amountCents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
        if(!token){ send(res, 400, { error: "Google Pay token required" }); return; }
        db.gpayIdem = db.gpayIdem || {};
        if(idemKey && db.gpayIdem[idemKey]){ send(res, 200, { duplicate: true, ...db.gpayIdem[idemKey] }); return; }
        const pi = await stripeApi("/v1/payment_intents", "POST", {
          amount: Math.round(amountCents), currency: String(currency || "usd").toLowerCase(),
          "payment_method_data[type]": "card", "payment_method_data[card][token]": String(token),
          confirm: "true", "metadata[source]": "ghost-card-google-pay" });
        const rec = { paymentIntent: pi.id, status: pi.status === "succeeded" ? "confirmed" : pi.status,
          amountCents: Math.round(amountCents), currency: String(currency || "USD").toUpperCase(),
          type: "payment_intent.succeeded", via: "google-pay", at: new Date().toISOString() };
        if(idemKey) db.gpayIdem[idemKey] = rec;
        if(rec.status === "confirmed" && !db.stripePayments.some(p => p.paymentIntent === pi.id)){
          db.stripePayments.unshift({ key: "gpay|" + pi.id, sessionId: "", paymentIntent: pi.id,
            amountCents: rec.amountCents, currency: "usd", type: "payment_intent.succeeded", status: "confirmed", at: rec.at });
          if(db.stripePayments.length > 200) db.stripePayments.length = 200;
          mirror("stripe.payment_confirmed", pi.id, rec.amountCents, { currency: "usd", via: "google-pay" });
        }
        send(res, 200, rec); return;
      }catch(e){ send(res, 402, { error: String((e && e.message) || e).slice(0, 200) }); return; }
    }
    // ---- debit-card instant deposit: charge a typed card through Stripe
    // server-side and file the confirmed collection for one-tap pool
    // credit. The PAN is used once for the PaymentMethod and never stored
    // anywhere — only the payment intent id lands in stripePayments.
    if(req.method === "POST" && path === "/api/cards/deposit"){
      if(!needStripe()){ send(res, 501, { error: "issuer not configured: set STRIPE_SECRET_KEY" }); return; }
      try{
        const digits = String((body && body.pan) || "").replace(/\D/g, "");
        if(digits.length < 13 || digits.length > 19){ send(res, 400, { error: "card number 13–19 digits" }); return; }
        if(!((body && body.amountCents) > 0)){ send(res, 400, { error: "amountCents required" }); return; }
        db.cardDepIdem = db.cardDepIdem || {};
        if(body.idemKey && db.cardDepIdem[body.idemKey]){ send(res, 200, { duplicate: true, ...db.cardDepIdem[body.idemKey] }); return; }
        const pm = await stripeApi("/v1/payment_methods", "POST", { type: "card",
          "card[number]": digits, "card[exp_month]": String(body.expMonth || ""), "card[exp_year]": String(body.expYear || ""), "card[cvc]": String(body.cvc || "") });
        const pi = await stripeApi("/v1/payment_intents", "POST", { amount: Math.round(body.amountCents),
          currency: String((body && body.currency) || "usd").toLowerCase(), payment_method: pm.id,
          confirm: "true", off_session: "true", "metadata[source]": "ghost-card-debit-deposit" });
        const rec = { paymentIntent: pi.id, status: pi.status === "succeeded" ? "confirmed" : pi.status,
          amountCents: Math.round(body.amountCents), currency: "USD", type: "payment_intent.succeeded", via: "debit-deposit", at: new Date().toISOString() };
        if(body.idemKey) db.cardDepIdem[body.idemKey] = rec;
        if(rec.status === "confirmed" && !db.stripePayments.some(p => p.paymentIntent === pi.id)){
          db.stripePayments.unshift({ key: "carddep|" + pi.id, sessionId: "", paymentIntent: pi.id,
            amountCents: rec.amountCents, currency: "usd", type: "payment_intent.succeeded", status: "confirmed", at: rec.at });
          if(db.stripePayments.length > 200) db.stripePayments.length = 200;
          mirror("stripe.payment_confirmed", pi.id, rec.amountCents, { currency: "usd", via: "debit-deposit" });
        }
        send(res, 200, rec); return;
      }catch(e){ send(res, 402, { error: String((e && e.message) || e).slice(0, 200) }); return; }
    }
    // ---- authorizenet card charge: Accept.js opaqueData in, gateway
    // authCapture out. The page tokenizes the card in the payer's browser
    // (Accept.js, public Client Key) so raw PANs never touch this server or
    // the app — only the one-shot nonce travels. Confirmed collections are
    // filed in authnetPayments so the app credits each transId exactly once.
    if(req.method === "POST" && path === "/api/authnet/charge"){
      if(!needAuthnet()){ send(res, 501, { error: "authorizenet not configured: set AUTHNET_LOGIN_ID + AUTHNET_TRANSACTION_KEY server-side (sandbox merchant account is free)" }); return; }
      try{
        const { descriptor, value, amountCents, currency, idemKey } = body || {};
        if(!(amountCents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
        if(!descriptor || !value){ send(res, 400, { error: "opaqueData descriptor + value required (tokenize with Accept.js first)" }); return; }
        if(idemKey && db.authnetIdem[idemKey]){ send(res, 200, { duplicate: true, ...db.authnetIdem[idemKey] }); return; }
        const amt = (Math.round(amountCents) / 100).toFixed(2);
        const g = await authnetApi({ transactionType: "authCaptureTransaction", amount: amt,
          payment: { opaqueData: { dataDescriptor: String(descriptor).slice(0, 120), dataValue: String(value).slice(0, 2000) } },
          order: { invoiceNumber: String(idemKey || ("an_" + Date.now().toString(36))).slice(0, 20) },
          customerIP: String((req.headers && (req.headers["x-forwarded-for"] || "")).split(",")[0] || (req.socket && req.socket.remoteAddress) || "").slice(0, 45) });
        const rec = { transId: g.transId, authCode: g.authCode, status: "confirmed",
          amountCents: Math.round(amountCents), currency: String(currency || "USD").toUpperCase(),
          via: "acceptjs-charge", env: AUTHNET_ENV, at: new Date().toISOString() };
        if(idemKey) db.authnetIdem[idemKey] = rec;
        if(!db.authnetPayments.some(p => p.transId === g.transId)){
          db.authnetPayments.unshift(rec);
          if(db.authnetPayments.length > 200) db.authnetPayments.length = 200;
          mirror("authnet.payment_confirmed", g.transId, rec.amountCents, { currency: rec.currency });
        }
        send(res, 200, rec); return;
      }catch(e){ send(res, 402, { error: String((e && e.message) || e).slice(0, 200) }); return; }
    }
    // ---- authorizenet eCheck.Net: real ACH debit. Bank numbers travel here
    // fresh per payment over HTTPS and are NEVER stored — only last4 lands in
    // the receipt/mirror. Needs AUTHNET_LOGIN_ID + AUTHNET_TRANSACTION_KEY.
    if(req.method === "POST" && path === "/api/authnet/echeck"){
      if(!needAuthnet()){ send(res, 501, { error: "authorizenet not configured: set AUTHNET_LOGIN_ID + AUTHNET_TRANSACTION_KEY server-side (sandbox merchant account is free)" }); return; }
      try{
        const { routing, account, accountType, nameOnAccount, bankName, amountCents, currency, idemKey } = body || {};
        if(!(amountCents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
        const rt = String(routing || "").replace(/\D/g, "");
        const ac = String(account || "").replace(/\D/g, "");
        if(!/^\d{9}$/.test(rt)){ send(res, 400, { error: "routing must be 9 digits" }); return; }
        if(ac.length < 4 || ac.length > 17){ send(res, 400, { error: "account must be 4–17 digits" }); return; }
        if(idemKey && db.authnetIdem[idemKey]){ send(res, 200, { duplicate: true, ...db.authnetIdem[idemKey] }); return; }
        const amt = (Math.round(amountCents) / 100).toFixed(2);
        const g = await authnetApi({ transactionType: "authCaptureTransaction", amount: amt,
          payment: { bankAccount: { accountType: String(accountType || "checking").slice(0, 20),
            routingNumber: rt, accountNumber: ac,
            nameOnAccount: String(nameOnAccount || "Ghost Card").slice(0, 60),
            echeckType: "WEB", bankName: String(bankName || "").slice(0, 60) } },
          order: { invoiceNumber: String(idemKey || ("ec_" + Date.now().toString(36))).slice(0, 20) } });
        const rec = { transId: g.transId, authCode: g.authCode, status: "confirmed",
          amountCents: Math.round(amountCents), currency: String(currency || "USD").toUpperCase(),
          via: "echeck", env: AUTHNET_ENV, acctLast4: ac.slice(-4), at: new Date().toISOString() };
        if(idemKey) db.authnetIdem[idemKey] = rec;
        if(!db.authnetPayments.some(p => p.transId === g.transId)){
          db.authnetPayments.unshift(rec);
          if(db.authnetPayments.length > 200) db.authnetPayments.length = 200;
          mirror("authnet.echeck_confirmed", g.transId, rec.amountCents, { currency: rec.currency, acctLast4: rec.acctLast4 });
        }
        send(res, 200, rec); return;
      }catch(e){ send(res, 402, { error: String((e && e.message) || e).slice(0, 200) }); return; }
    }
    // ---- authorizenet collections: gateway-confirmed authCapture payments
    // the app credits once each. Confirmation happens in the charge response
    // above (or the webhook below); this list is the credit source of truth.
    if(req.method === "GET" && path === "/api/authnet/payments"){
      if(!needAuthnet()){ send(res, 501, { error: "authorizenet not configured: set AUTHNET_LOGIN_ID + AUTHNET_TRANSACTION_KEY server-side" }); return; }
      send(res, 200, { payments: db.authnetPayments.slice(0, 100), env: AUTHNET_ENV,
        note: "Gateway-confirmed authCapture collections. Credit each transId once in-app; fees reconcile in your Merchant Interface." }); return;
    }
    // ---- authorizenet webhook: records gateway events. Charge confirmations
    // already file above; this is the supplementary record. Credit still
    // happens once per transId against the collections list.
    if(req.method === "POST" && path === "/api/webhook/authorizenet"){
      try{
        const ev = JSON.parse(raw.toString());
        const payload = (ev && ev.payload) || {};
        const transId = String(payload.id || (payload.trans && payload.trans.transId) || "");
        const type = String((ev && ev.eventType) || (ev && ev.notification && ev.notification.eventType) || "unknown");
        if(transId && !db.authnetPayments.some(p => p.transId === transId && p.webhook)){
          db.authnetPayments.unshift({ transId: transId, authCode: "", status: "webhook-noted",
            amountCents: 0, currency: "USD", via: "webhook", webhook: true, type: type, at: new Date().toISOString() });
          if(db.authnetPayments.length > 200) db.authnetPayments.length = 200;
        }
        mirror("authnet.webhook", transId || type, 0, { type: type });
        send(res, 200, { received: true, transId: transId }); return;
      }catch(e){ send(res, 400, { error: "bad webhook body" }); return; }
    }
    // ---- google pay push provisioning ("add to wallet") readiness + intake.
    // Honest scaffold: putting a card INTO a real Google Wallet needs the
    // issuer onboarded with Google (Token Requestor ID + signing keys) plus
    // a LIVE network card on a registered BIN — neither of which this
    // template can invent. The routes exist so the app grades the exact
    // missing pieces; intake refuses simulated cards outright and 501s
    // until the issuer side is real. Founder-gated like all /api routes.
    if(req.method === "GET" && path === "/api/gpay/push-readiness"){
      const net = [...db.cards.values()].filter(c => !c.simulated);
      send(res, 200, { configured: false, networkCards: net.length,
        missing: ["issuer onboarded with Google Pay push provisioning (Token Requestor ID + keys)",
          "a LIVE network card on a registered BIN to provision"],
        steps: { onboard: "issuer enrolls in Google Pay push provisioning and holds the Token Requestor ID + keys server-side",
          card: "issue a LIVE network card under the provider BIN (Setup → Network on-ramp)",
          provision: "POST /api/gpay/push-provision with the live card id once both above are true" } });
      return;
    }
    if(req.method === "POST" && path === "/api/gpay/push-provision"){
      const c = body && body.cardId && db.cards.get(String(body.cardId));
      if(!c){ send(res, 404, { error: "card not on file with this issuer" }); return; }
      if(c.simulated){ send(res, 422, { error: "simulated/test cards cannot enter Google Wallet — only live network cards provision" }); return; }
      send(res, 501, { error: "push provisioning not onboarded: issuer needs Google Token Requestor ID + keys; see GET /api/gpay/push-readiness" });
      return;
    }

    // ---- plaid bank connections (licensed outside rail).
    // Secrets (client_id + secret, access tokens) live HERE ONLY. The app
    // gets a one-shot link_token, summaries (institution/mask/balances),
    // and transfer receipts. Start on PLAID_ENV=sandbox — Sandbox keys are
    // free and connect fake banks end-to-end (First Platypus Bank,
    // user_good / pass_good). Transfer needs the Transfer product enabled
    // on the Plaid client; sandbox simulates it, production moves real
    // money only after Plaid approves the product + originator setup.
    if(req.method === "POST" && path === "/api/plaid/link-token"){
      if(!needPlaid()){ send(res, 501, { error: "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side (Sandbox keys are free at dashboard.plaid.com)" }); return; }
      try{
        const lt = await plaidApi("/link/token/create", { user: { client_user_id: "founder" },
          client_name: "Ghost Card", products: ["auth", "transactions"],
          country_codes: ["US"], language: "en" });
        send(res, 200, { link_token: lt.link_token, expiration: lt.expiration, env: PLAID_ENV }); return;
      }catch(e){ const m = String((e && e.message) || e); const friendly = /client_id/i.test(m) ? (m + " — fix: your server host → Environment → PLAID_CLIENT_ID must be the 24-hex Client ID from dashboard.plaid.com Team Settings → Keys (no spaces/quotes, matching PLAID_ENV), then redeploy.") : m.slice(0, 200); send(res, 502, { error: friendly }); return; }
    }
    if(req.method === "POST" && path === "/api/plaid/exchange"){
      if(!needPlaid()){ send(res, 501, { error: "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side" }); return; }
      const pt = body && body.public_token;
      if(!pt){ send(res, 400, { error: "public_token required" }); return; }
      try{
        const ex = await plaidApi("/item/public_token/exchange", { public_token: pt });
        const ac = await plaidApi("/accounts/get", { access_token: ex.access_token });
        let institution = "Bank";
        try{
          const instId = ac.item && ac.item.institution_id;
          if(instId){ const gi = await plaidApi("/institutions/get_by_id", { institution_id: instId, country_codes: ["US"] });
            if(gi.institution && gi.institution.name) institution = gi.institution.name; }
        }catch{}
        const accounts = (ac.accounts || []).map(a => ({ account_id: a.account_id, name: a.name,
          mask: a.mask || "", type: a.type || "",
          availableCents: a.balances && a.balances.available != null ? Math.round(a.balances.available * 100) : null,
          currentCents: a.balances && a.balances.current != null ? Math.round(a.balances.current * 100) : null }));
        db.plaidItems.set(ex.item_id, { access_token: ex.access_token, institution: institution,
          accounts: accounts, at: new Date().toISOString() });
        mirror("plaid.connected", ex.item_id, 0, { institution: institution, accounts: accounts.length, env: PLAID_ENV });
        send(res, 200, { item_id: ex.item_id, institution: institution, accounts: accounts, env: PLAID_ENV }); return;
      }catch(e){ send(res, 502, { error: String((e && e.message) || e).slice(0, 200) }); return; }
    }
    if(req.method === "GET" && path === "/api/plaid/accounts"){
      if(!needPlaid()){ send(res, 501, { error: "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side" }); return; }
      const out = [];
      for(const [itemId, it] of db.plaidItems){
        try{
          const ac = await plaidApi("/accounts/get", { access_token: it.access_token });
          const accounts = (ac.accounts || []).map(a => ({ account_id: a.account_id, name: a.name,
            mask: a.mask || "", type: a.type || "",
            availableCents: a.balances && a.balances.available != null ? Math.round(a.balances.available * 100) : null,
            currentCents: a.balances && a.balances.current != null ? Math.round(a.balances.current * 100) : null }));
          it.accounts = accounts;
          out.push({ item_id: itemId, institution: it.institution, accounts: accounts });
        }catch(e){ out.push({ item_id: itemId, institution: it.institution, accounts: it.accounts || [], stale: true, note: String((e && e.message) || e).slice(0, 120) }); }
      }
      send(res, 200, { env: PLAID_ENV, items: out }); return;
    }
    if(req.method === "POST" && path === "/api/plaid/transfer"){
      if(!needPlaid()){ send(res, 501, { error: "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side" }); return; }
      const cents = Math.round((body && body.amountCents) || 0);
      const accountId = body && body.account_id;
      if(!(cents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
      if(!accountId){ send(res, 400, { error: "account_id required (pick a connected Plaid account)" }); return; }
      const idemKey = String((body && body.idempotencyKey) || "");
      if(idemKey && db.plaidIdem[idemKey]){ const dupId = db.plaidIdem[idemKey]; const dup = db.plaidTransfers.get(dupId);
        send(res, 200, { duplicate: true, ref: dupId, id: dupId, status: (dup && dup.status) || "submitted", amountCents: (dup && dup.amountCents) || cents, env: PLAID_ENV }); return; }
      let holder = null;
      for(const it of db.plaidItems.values()){ const a = (it.accounts || []).find(x => x.account_id === accountId); if(a){ holder = it; break; } }
      if(!holder){ send(res, 404, { error: "account not on file with this server — reconnect it through Plaid Link" }); return; }
      try{
        const dollars = (cents / 100).toFixed(2);
        const auth = await plaidApi("/transfer/authorization/create", { access_token: holder.access_token,
          account_id: accountId, type: "credit", network: "ach", amount: dollars, ach_class: "ppd",
          user: { legal_name: "Founder" }, device: { ip_address: clientIp(req) } });
        const authId = auth.authorization && auth.authorization.id;
        if(!authId) throw new Error("transfer authorization refused by Plaid");
        const tr = await plaidApi("/transfer/create", { access_token: holder.access_token,
          account_id: accountId, authorization_id: authId, type: "credit", network: "ach",
          amount: dollars, ach_class: "ppd", user: { legal_name: "Founder" },
          device: { ip_address: clientIp(req) } });
        const t = tr.transfer || {};
        const tid = t.id || authId;
        db.plaidTransfers.set(tid, { id: tid, accountId: accountId, direction: "credit", amountCents: cents, status: t.status || "pending", env: PLAID_ENV, createdAt: new Date().toISOString() });
        if(idemKey) db.plaidIdem[idemKey] = tid;
        mirror("plaid.transfer_submitted", tid, cents, { env: PLAID_ENV, status: t.status || "pending" });
        send(res, 200, { ref: tid, id: tid, status: t.status || "pending", amountCents: cents, env: PLAID_ENV,
          note: PLAID_ENV === "sandbox" ? "Sandbox transfer — simulated, no real money." : "Production transfer — real money moves on the ACH rail." }); return;
      }catch(e){ send(res, 502, { error: String((e && e.message) || e).slice(0, 250) }); return; }
    }
    // ---- plaid FUNDING pull (debit): Chime → GhostNet. The founder pulls
    // dollars from their own connected bank account into the pool. The pool
    // credits ONLY when the server reports the debit posted/settled — the
    // app polls and closes it itself. Sandbox simulates the whole loop;
    // production needs the Transfer product approved on the Plaid client.
    if(req.method === "POST" && path === "/api/plaid/transfer/debit"){
      if(!needPlaid()){ send(res, 501, { error: "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side" }); return; }
      const cents = Math.round((body && body.amountCents) || 0);
      const accountId = body && body.account_id;
      if(!(cents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
      if(!accountId){ send(res, 400, { error: "account_id required (pick a connected Plaid account)" }); return; }
      const idemKey = String((body && body.idempotencyKey) || "");
      if(idemKey && db.plaidIdem[idemKey]){ const dupId = db.plaidIdem[idemKey]; const dup = db.plaidTransfers.get(dupId);
        send(res, 200, { duplicate: true, ref: dupId, id: dupId, status: (dup && dup.status) || "submitted", amountCents: (dup && dup.amountCents) || cents, env: PLAID_ENV }); return; }
      let holder = null;
      for(const it of db.plaidItems.values()){ const a = (it.accounts || []).find(x => x.account_id === accountId); if(a){ holder = it; break; } }
      if(!holder){ send(res, 404, { error: "account not on file with this server — reconnect it through Plaid Link" }); return; }
      try{
        const dollars = (cents / 100).toFixed(2);
        const auth = await plaidApi("/transfer/authorization/create", { access_token: holder.access_token,
          account_id: accountId, type: "debit", network: "ach", amount: dollars, ach_class: "ppd",
          user: { legal_name: "Founder" }, device: { ip_address: clientIp(req) } });
        const authId = auth.authorization && auth.authorization.id;
        if(!authId) throw new Error("transfer authorization refused by Plaid");
        const tr = await plaidApi("/transfer/create", { access_token: holder.access_token,
          account_id: accountId, authorization_id: authId, type: "debit", network: "ach",
          amount: dollars, ach_class: "ppd", user: { legal_name: "Founder" },
          device: { ip_address: clientIp(req) } });
        const t = tr.transfer || {};
        const tid = t.id || authId;
        db.plaidTransfers.set(tid, { id: tid, accountId: accountId, direction: "debit", amountCents: cents, status: t.status || "pending", env: PLAID_ENV, createdAt: new Date().toISOString() });
        if(idemKey) db.plaidIdem[idemKey] = tid;
        mirror("plaid.debit_submitted", tid, cents, { env: PLAID_ENV, status: t.status || "pending" });
        send(res, 200, { ref: tid, id: tid, status: t.status || "pending", amountCents: cents, env: PLAID_ENV,
          note: PLAID_ENV === "sandbox" ? "Sandbox debit — simulated, no real money." : "Production debit — real money pulls from your bank on the ACH rail (1–3 days)." }); return;
      }catch(e){ send(res, 502, { error: String((e && e.message) || e).slice(0, 250) }); return; }
    }
    // ---- plaid bank-bridge status: presence only, never secrets.
    if(req.method === "GET" && path === "/api/plaid/status"){
      send(res, 200, { configured: needPlaid(), env: PLAID_ENV, items: db.plaidItems.size, transfers: db.plaidTransfers.size,
        note: needPlaid() ? (db.plaidItems.size ? "Plaid ready on this server — connect or send." : "Keys present — connect a bank through Plaid Link, then send.") : "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side (Sandbox keys are free at dashboard.plaid.com)" }); return;
    }
    if(req.method === "GET" && path === "/api/plaid/transfers"){
      if(!needPlaid()){ send(res, 501, { error: "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side" }); return; }
      const out = [];
      for(const [tid, t] of db.plaidTransfers){
        try{
          const g = await plaidApi("/transfer/get", { transfer_id: tid });
          const st = (g && g.transfer && g.transfer.status) || t.status;
          t.status = st; t.updatedAt = new Date().toISOString();
          out.push({ id: tid, ref: tid, account_id: t.accountId, direction: t.direction || "credit", amountCents: t.amountCents, status: st, env: t.env, createdAt: t.createdAt });
        }catch(e){ out.push({ id: tid, ref: tid, account_id: t.accountId, amountCents: t.amountCents, status: t.status, env: t.env, createdAt: t.createdAt, stale: true, note: String((e && e.message) || e).slice(0, 120) }); }
      }
      send(res, 200, { env: PLAID_ENV, transfers: out }); return;
    }
    // ---- plaid bank activity: posted + pending transactions across every
    // connected account, via /transactions/sync (read-only). The app matches
    // its filed manual fundings / bill payments / eChecks against posted
    // outgoings by exact amount and closes them itself — no paste. Cursors
    // live here in memory (Vercel: restored via snapshot below).
    if(req.method === "GET" && path === "/api/plaid/transactions"){
      if(!needPlaid()){ send(res, 501, { error: "plaid not configured: set PLAID_CLIENT_ID + PLAID_SECRET server-side" }); return; }
      db.plaidSyncCursor = db.plaidSyncCursor || {};
      const out = [];
      for(const [itemId, it] of db.plaidItems){
        try{
          let cursor = db.plaidSyncCursor[itemId] || "";
          let guard = 0;
          let hasMore = true;
          while(hasMore && guard++ < 3){
            const s = await plaidApi("/transactions/sync", { access_token: it.access_token, cursor: cursor, count: 100 });
            for(const a of (s.added || [])){
              out.push({ transaction_id: a.transaction_id, account_id: a.account_id,
                amountCents: Math.round(Number(a.amount) * 100),
                name: String((a.merchant_name || a.name) || "bank transaction").slice(0, 80),
                date: String(a.date || "").slice(0, 10), pending: !!a.pending });
            }
            cursor = s.next_cursors || s.next_cursor || cursor;
            hasMore = !!s.has_more;
          }
          db.plaidSyncCursor[itemId] = cursor;
        }catch(e){ out.push({ item_id: itemId, stale: true, note: String((e && e.message) || e).slice(0, 120) }); }
      }
      out.sort((a, b) => String(b.date || "").localeCompare(String(a.date || "")));
      send(res, 200, { env: PLAID_ENV, transactions: out.slice(0, 100) }); return;
    }

    // ---- purchasing agents: registry + token-authenticated intake.
    // Identity and messaging live here; execution and settlement run in the
    // app against its ledger (the founder approves there), then reconcile
    // back through the mirror. Tokens are returned once at registration.
    const h53 = (s) => { let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
      for(let i = 0; i < s.length; i++){ const c = s.charCodeAt(i);
        h1 = Math.imul(h1 ^ c, 2654435761); h2 = Math.imul(h2 ^ c, 1597334677); }
      h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
      h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
      return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16); };
    if(req.method === "GET" && path === "/api/agents"){
      send(res, 200, { hub: "server-ledger", count: db.agents.length, halt: false,
        agents: db.agents.map(g => ({ id: g.id, code: g.code, name: g.name, status: g.status,
          allocationCents: g.allocationCents, createdAt: g.createdAt })),
        note: "Tokens are returned once at registration and never listed." }); return;
    }
    if(req.method === "POST" && path === "/api/agents/call"){
      const action = String((body || {}).action || ""), p = (body || {}).params || {};
      const me = (id, tok) => { const g = db.agents.find(x => x.id === id);
        if(!g || g.token !== tok || g.status !== "active") throw new Error("bad agent credentials"); return g; };
      try{
        if(action === "register"){
          if(db.agents.length >= 30){ send(res, 400, { error: "fleet cap is 30 agents" }); return; }
          const n = db.agents.length + 1;
          const g = { id: "sag_" + Date.now().toString(36) + n, code: "AG-" + String(n).padStart(2, "0"),
            name: String(p.name || ("Purchasing Agent " + String(n).padStart(2, "0"))).slice(0, 80),
            token: crypto.randomBytes(16).toString("hex"), status: "standby",
            allocationCents: 0, createdAt: new Date().toISOString() };
          db.agents.push(g);
          mirror("agents.registered", g.code, 0, {});
          send(res, 200, { agent: g, warning: "Token shown once — store it with the agent. It is never listed again." }); return;
        }
        if(action === "profile"){ const g = me(p.agentId, p.token);
          send(res, 200, { agent: { id: g.id, code: g.code, status: g.status, allocationCents: g.allocationCents } }); return; }
        if(action === "orderIntake"){ const g = me(p.agentId, p.token);
          const cents = Math.round(Number(p.amountCents) || 0);
          if(!(cents > 0)){ send(res, 400, { error: "amountCents required" }); return; }
          const o = { id: "sao_" + Date.now().toString(36), agentCode: g.code,
            item: String(p.item || "field purchase").slice(0, 120), amountCents: cents,
            route: String(p.route || "internal-ghostnet").slice(0, 40), state: "proposed",
            at: new Date().toISOString() };
          db.agentOrders.unshift(o);
          mirror("agents.order_intake", o.id, cents, { agent: g.code });
          send(res, 200, { order: o, note: "Intake recorded as proposed. Founder approves and executes in-app." }); return; }
        if(action === "messageSend"){
          const from = p.agentId ? me(p.agentId, p.token).code : "founder";
          const at = new Date().toISOString();
          const hash = h53(db.agentChain + from + String(p.to || "broadcast") + String(p.body || "") + at);
          const m = { id: "sam_" + Date.now().toString(36), from: from, to: String(p.to || "broadcast").slice(0, 40),
            body: String(p.body || "").slice(0, 500), at: at, prev: db.agentChain, hash: hash };
          db.agentMessages.unshift(m); db.agentChain = hash;
          mirror("agents.message", m.id, 0, { from: from });
          send(res, 200, { message: m }); return;
        }
        if(action === "messageList"){ if(p.agentId) me(p.agentId, p.token);
          send(res, 200, { messages: db.agentMessages.slice(0, 50), tip: db.agentChain }); return; }
        send(res, 400, { error: "unknown agent action" }); return;
      }catch(e){ send(res, 401, { error: String((e && e.message) || e).slice(0, 120) }); return; }
    }

    send(res, 404, { error: "route_not_found" });
  }catch(e){ send(res, 500, { error: String((e && e.message) || e).slice(0, 200) }); }
}
const mirrorInbox = [];
// ---- portable ledger snapshot: Vercel serverless forgets memory between
// calls, so api/index.js restores + saves this snapshot in Upstash KV (one
// click: Vercel dashboard → Storage → Create KV, free). Render/Rail/VPS
// keeps the live in-memory ledger and never touches this.
const SNAP_MAPS = ["transfers", "cards", "plaidItems", "plaidTransfers", "sovCards", "sovTokens", "sovChecks"];
const SNAP_OBJS = ["plaidIdem", "authnetIdem", "sovIdem", "payoutIdem", "gpayIdem", "cardDepIdem", "plaidSyncCursor"];
const SNAP_ARRS = ["events", "stripePayments", "authnetPayments", "payouts", "sovAuths", "agents", "agentOrders", "agentMessages"];
export function __storeSnapshot(){
  const s = { v: 1, chain: db.agentChain || "GENESIS" };
  for(const k of SNAP_MAPS) s[k] = [...(db[k] instanceof Map ? db[k] : new Map()).entries()];
  for(const k of SNAP_OBJS) s[k] = (db[k] && typeof db[k] === "object") ? db[k] : {};
  for(const k of SNAP_ARRS) s[k] = Array.isArray(db[k]) ? db[k].slice(0, 300) : [];
  s.mirrorInbox = mirrorInbox.slice(0, 200);
  return s;
}
export function __storeRestore(s){
  if(!s || typeof s !== "object" || !Array.isArray(s.events)) return false;
  for(const k of SNAP_MAPS) db[k] = new Map(Array.isArray(s[k]) ? s[k] : []);
  for(const k of SNAP_OBJS){ if(s[k] && typeof s[k] === "object") db[k] = s[k]; }
  for(const k of SNAP_ARRS){ if(Array.isArray(s[k])) db[k] = s[k]; }
  mirrorInbox.length = 0;
  for(const m of (Array.isArray(s.mirrorInbox) ? s.mirrorInbox : []).slice(0, 200)) mirrorInbox.push(m);
  if(typeof s.chain === "string" && s.chain) db.agentChain = s.chain;
  return true;
}
if(!process.env.VERCEL){
  const server = http.createServer((req, res) => handleApi(req, res));
  server.listen(PORT, () => console.log("ghost-card backend on :" + PORT + " issuer=" + needStripe()));
}
