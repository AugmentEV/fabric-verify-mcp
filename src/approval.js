// Which approval does a dual-signed record name in its signed claim `appr`?
// This file is identical in ops/fabric/mcp and ops/fabric/mcp-remote.
//
// `appr` is the SHA-256 of the approval's exact logged bytes (fabric-cose-profile-v1.1).
// Callers name an approval by its `payload_sha256` (what our tools return), by its EntryID,
// or by the append answer's `entry_sha256`. A COSE or dual-signed approval does not show its
// `payload_sha256` in the log, so the client that made it remembers the pair; any other
// approval is read from its proof. Nothing here depends on the current time: a repeat of a
// call finds the same approval.
import { toHex } from "./cose.js";

const PAGE = 1000, PAGES = 5, UNLISTED_MAX = 20;
const sha256 = async (b) => toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", b)));

/** SHA-256 of the logged bytes of a proof's record: what a signed link names, and a COSE approval's name. */
const entryOf = (proof) => sha256(typeof proof.statement_b64 === "string" ? Uint8Array.from(atob(proof.statement_b64), (c) => c.charCodeAt(0)) : new TextEncoder().encode(proof.leaf));

/** Is this proof's record the JSON approval with that payload_sha256? */
const isJsonApproval = (proof, name) => {
  try { const l = JSON.parse(proof.leaf); return l.kind === "approval" && l.payload_sha256 === name; } catch { return false; }
};

/**
 * `get(path)` resolves to the log's Response; `fail(response)` to the error to throw.
 * `remembered(ref, indexes)` to the entry hash of an approval this client made, or null.
 * `at` is the record's time. Resolves to:
 *   null                 the account's policy does not gate this kind: name no approval
 *   { signed }           hex to sign as `appr`
 *   { stated }           the policy does not take signed links: name it in the request only
 *   { mismatch: true }   the log served another record in its place: sign nothing
 *   { pending: seconds } the approval has no proof yet, so what to sign is not known
 */
export async function findApproval({ get, fail, remembered, kind, ref, at }) {
  let r = await get("/v1/governance/policy");
  if (r.status === 404) return null; // a log without policies
  if (!r.ok) throw await fail(r);
  const rule = (await r.json())?.policy?.approval;
  if (!rule?.kinds?.includes(kind)) return null;
  const sign = rule.accept_signed_link === true || rule.require_signed_link === true;

  const approvals = new Map(); // leaf index -> the name the log looks it up by
  let since = new Date(at.getTime() - (Number(rule.max_age_secs) || 0) * 1000 - 300_000).toISOString();
  for (let page = 0; page < PAGES; page++) {
    r = await get(`/v1/governance/events?since=${encodeURIComponent(since)}&limit=${PAGE}`);
    if (!r.ok) throw await fail(r);
    const events = (await r.text()).split("\n").filter(Boolean).map((l) => JSON.parse(l));
    for (const e of events) if (e.type === "approval") approvals.set(e.leaf_index, e.payload_sha256);
    if (events.length < PAGE || events.at(-1).at === since) break;
    since = events.at(-1).at;
  }

  const own = await remembered(ref, [...approvals.keys()]);
  if (own) return sign ? { signed: own } : { stated: [...approvals.values()].includes(own) ? own : ref };
  // Listed under the name given: that one. Otherwise the name may be a JSON approval's entry
  // hash, which only the records themselves show.
  const listed = [...approvals].find(([, name]) => name === ref);
  if (listed && !sign) return { stated: ref };
  let pending = null;
  for (const [index, name] of listed ? [listed] : [...approvals].sort((a, b) => b[0] - a[0]).slice(0, UNLISTED_MAX)) {
    r = await get(`/v1/log/proof/${index}`);
    if (r.status === 202) { pending ??= Math.max(1, Number(r.headers.get("retry-after")) || 60); continue; }
    if (!r.ok) throw await fail(r);
    const proof = await r.json(), entry = await entryOf(proof);
    // Never sign what the log merely serves: it must be the approval that was named.
    if (listed && entry !== ref && !isJsonApproval(proof, ref)) return { mismatch: true };
    if (listed || entry === ref) return sign ? { signed: entry } : { stated: name };
  }
  if (pending) return { pending };
  return sign ? { signed: ref } : { stated: ref }; // unknown here: the log decides, and says so
}

export const MISMATCH_TEXT = "The log served another record in place of the approval. Nothing was recorded or charged.";
export const PENDING_TEXT = "The approval is not in a public checkpoint yet, so this record cannot name it in its signature. Nothing was recorded or charged. Repeat the call in a few minutes.";
