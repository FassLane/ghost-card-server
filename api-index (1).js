// Ghost Card server — VERCEL entry. Save this file as api/index.js in your
// repo (repo root holds server.js = backend-template.js renamed, plus
// package.json + vercel.json). Deploy: Vercel → Add New → Project → import
// the repo (or `vercel` CLI), framework preset "Other", no build needed.
// Then project → Settings → Environment Variables, add your keys:
//   FOUNDER_TOKEN (make one up: long random string — the app sends it back)
//   PLAID_CLIENT_ID + PLAID_SECRET + PLAID_ENV (dashboard.plaid.com — sandbox free)
//   AUTHNET_LOGIN_ID + AUTHNET_TRANSACTION_KEY + AUTHNET_ENV (Authorize.net →
//     Account → API Credentials & Keys — the Transaction Key shows ONCE:
//     paste it straight into Vercel, never into chat or the app)
//   LITHIC_API_KEY + LITHIC_ENV (sandbox key is instant and free at lithic.com;
//     sandbox cards spend on test rails, production needs KYB + production key)
//   LITHIC_CARDHOLDER_TOKEN (optional: reuse a dashboard-created cardholder and
//     skip auto-creation) + FOUNDER_EMAIL / FOUNDER_PHONE (cardholder details)
// Then Storage → Create Database → KV (free) — Vercel adds KV_REST_API_URL +
// KV_REST_API_TOKEN itself, and the ledger (filings, Plaid items, receipts,
// checks) survives between calls. Without KV the gateway rails (Plaid link,
// Authorize.net charge/echeck) still answer, but lists reset between calls.
// Webhook: Authorize.net → Settings → Webhooks → https colon slash slash
// your-app.vercel.app slash api slash webhook slash authorizenet.
// Mirror inbox note: Vercel rebuilds the request body, so the HMAC signature
// cannot verify byte-exact here — leave MIRROR_KEY unset on Vercel and keep
// the outside-mirror door on the local inbox (or a persistent host).
import { handleApi, __storeSnapshot, __storeRestore } from "../server.js";

const KV_URL = (process.env.KV_REST_API_URL || "").replace(/\/$/, "");
const KV_TOKEN = process.env.KV_REST_API_TOKEN || "";
const KV_KEY = "ghost-card:ledger:v1";

async function kvGet(){
  const r = await fetch(KV_URL + "/get/" + encodeURIComponent(KV_KEY),
    { headers: { Authorization: "Bearer " + KV_TOKEN } });
  if(!r.ok) return null;
  const j = await r.json().catch(() => null);
  const v = j && j.result;
  if(!v) return null;
  try{ return typeof v === "string" ? JSON.parse(v) : v; }catch{ return null; }
}
async function kvSet(snap){
  const r = await fetch(KV_URL + "/set/" + encodeURIComponent(KV_KEY),
    { method: "POST", headers: { Authorization: "Bearer " + KV_TOKEN, "Content-Type": "application/json" },
      body: JSON.stringify(snap) });
  if(!r.ok) throw new Error("kv save HTTP " + r.status);
}

export default async function handler(req, res){
  let preBody = {};
  try{
    const b = req.body;
    preBody = b === undefined || b === null ? {} : (typeof b === "string" ? (b ? JSON.parse(b) : {}) : b);
    if(!preBody || typeof preBody !== "object") preBody = {};
  }catch{ preBody = {}; }
  const raw = Buffer.from(JSON.stringify(preBody));
  const kv = !!(KV_URL && KV_TOKEN);
  if(kv){ try{ const s = await kvGet(); if(s) __storeRestore(s); }catch{} }
  await handleApi(req, res, preBody, raw);
  if(kv){ try{ await kvSet(__storeSnapshot()); }catch{} }
}
