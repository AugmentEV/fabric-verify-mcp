// Fabric Verify client core: agent key, record signing, REST calls, local evidence store.
// The agent's private key never leaves this machine. The credit key is sent only as a
// bearer header to the configured API and is never logged or returned to the model.
//
// What goes to the public log for each record (and stays there): the agent name, the key
// name (kid), the action kind, the agent's clock time, the public key, the signature and a
// salted SHA-256 fingerprint of the summary. The summary text and salt stay on this machine.
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, randomBytes, createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { BUNDLE_FORMAT, EventError, buildEvent, eventKind } from "./agent-event.js";
import { ALG_ED25519, ALG_ML_DSA_65, COSE_MEDIA_TYPE, saltedPreimage, signRecord } from "./cose.js";
import { findSecrets } from "./secrets.js";

/** Per-attempt and whole-call time limits, so a slow API never holds a turn for long. */
export const ATTEMPT_TIMEOUT_MS = 8_000;
export const CALL_BUDGET_MS = 20_000;

/** How long a record whose answer was lost is remembered, so the same call without its key resends it. */
export const LOST_TTL_MS = 59 * 60_000;
const LOST_CLAIM_MS = 30_000; // longer than one whole call
const LOST_FILE = /^([0-9a-f]{32})\.([0-9a-f]{16})(?:\.(\d+))?\.json$/; // action.key[.claimed at].json
export const REPEAT_NOTE = "An identical call was made less than an hour ago and its answer was lost, so this call sent that same record again: one record, charged at most once. If this was a new, separate action, record it again with a new idempotency_key.";

export const VERSION = "0.2.8";
/** Record formats: "json" (signed JSON statement, the default) or "cose" (fabric-cose-profile-v1). */
export const RECORD_FORMATS = ["json", "cose"];
/** COSE signing algorithms: Ed25519 (COSE -19, default) or ML-DSA-65 (COSE -49) on a dedicated key. */
export const COSE_ALGS = ["ed25519", "ml-dsa-65"];
const HEX64_RE = /^[0-9a-f]{64}$/;
export const CONTEXT = "augmentev-fabric-log-statement-v1\n";
export const KINDS = [
  "tool_call", "model_output", "message_sent", "data_read", "data_write", "file_write",
  "payment", "approval", "decision", "credential_use", "deployment", "other",
];
/** Kinds a record may be signed under: KINDS plus proxy_policy, which only policy_set events use. */
export const LOG_KINDS = [...KINDS, "proxy_policy"];
export const PRICE_MICROS = 5_000; // $0.005 per record
export const TOPUP_AMOUNTS = [25, 50, 100, 500];
export const BUY_URL = "https://augmentev.com/pricing#buy";
export const VERIFY_URL = "https://augmentev.com/verify";
const CHECKOUT_HOSTS = new Set(["checkout.stripe.com"]);
const NAME_RE = /^[\x21-\x7e]{1,256}$/; // printable ASCII, no spaces

export class FabricError extends Error {
  constructor(message, { status, code, retryable = false } = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}

// C0/C1 controls and the Unicode line/paragraph separators.
const CONTROL_RE = new RegExp("[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]", "g");
/** Server-provided text that reaches the model: printable, short. */
export function clean(text, max = 200) {
  return String(text ?? "").replace(CONTROL_RE, " ").slice(0, max);
}

/** Mark the error for a record whose outcome is unknown with the key that resends it. Errors of other types pass as they are. */
function withRetryKey(e, key) {
  if (e instanceof FabricError) { e.retryKey = key; e.retryable = true; }
  return e;
}

/** What to tell the assistant: for an unknown outcome, how to retry without a second record or charge. */
export function errorText(e) {
  if (!e.retryKey) return e.message;
  return `${e.message.replace(/[.]?$/, ".")} This record may or may not be in the log. To retry safely, repeat the same call with idempotency_key "${e.retryKey}": the same signed record is sent again and charged at most once. Without that key, the exact same call within an hour is also treated as this record, but a reworded one could be recorded and charged twice. For a new, separate action, use a new idempotency_key.`;
}

/** Retry-After in seconds, clamped to 1..60 (default 60 when missing or not a number). */
export function retryAfterSeconds(headers, fallback = 60) {
  const raw = headers.get("retry-after");
  const n = raw == null || raw.trim() === "" ? NaN : Number(raw);
  return Number.isFinite(n) ? Math.min(60, Math.max(1, Math.round(n))) : fallback;
}

export function loadConfig(env = process.env) {
  const agent = env.FABRIC_AGENT || "mcp-agent";
  const cfg = {
    api: (env.FABRIC_API || "https://api.augmentev.ai").replace(/\/+$/, ""),
    creditKey: env.FABRIC_CREDIT_KEY || "",
    agent,
    kid: env.FABRIC_KID || `${agent}-key-1`,
    home: env.FABRIC_HOME || join(homedir(), ".fabric-verify"),
    maxSpendMicros: Math.round(Number(env.FABRIC_MAX_SPEND_USD ?? "1") * 1_000_000),
    // JSON by default, COSE opt-in (FABRIC_RECORD_FORMAT=cose). The log accepts both
    // side by side after the cutover (intake "both", founder 15 Nov 2026), so a JSON
    // default works before and after it and stays checkable with verifier 0.6.2.
    format: env.FABRIC_RECORD_FORMAT || "json",
    coseAlg: env.FABRIC_COSE_ALG || "ed25519",
    // ML-DSA-65 for COSE signs with the empty context, so it gets its own key and key id.
    coseMlDsaKid: env.FABRIC_COSE_MLDSA_KID || `${agent}-cose-mldsa65-1`,
  };
  if (!NAME_RE.test(cfg.agent)) throw new FabricError("FABRIC_AGENT must be printable ASCII without spaces, up to 256 characters");
  if (!NAME_RE.test(cfg.kid)) throw new FabricError("FABRIC_KID must be printable ASCII without spaces, up to 256 characters");
  if (!RECORD_FORMATS.includes(cfg.format)) throw new FabricError("FABRIC_RECORD_FORMAT must be json or cose");
  if (!COSE_ALGS.includes(cfg.coseAlg)) throw new FabricError("FABRIC_COSE_ALG must be ed25519 or ml-dsa-65");
  if (!NAME_RE.test(cfg.coseMlDsaKid) || cfg.coseMlDsaKid === cfg.kid) throw new FabricError("FABRIC_COSE_MLDSA_KID must be printable ASCII without spaces and differ from FABRIC_KID");
  if (!Number.isFinite(cfg.maxSpendMicros) || cfg.maxSpendMicros < 0) throw new FabricError("FABRIC_MAX_SPEND_USD must be a number >= 0");
  const u = new URL(cfg.api);
  const local = u.hostname === "127.0.0.1" || u.hostname === "localhost";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) throw new FabricError("FABRIC_API must use https (http only for localhost)");
  cfg.apiHost = u.host.replace(/[^A-Za-z0-9.-]/g, "_");
  return cfg;
}

function ensurePrivateDir(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
}

function writePrivate(path, data) {
  const tmp = `${path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  writeFileSync(tmp, data, { mode: 0o600, flag: "wx" });
  renameSync(tmp, path);
}

/** Load the agent's Ed25519 key from FABRIC_HOME, creating it (0600) on first use. */
export function loadAgentKey(home) {
  ensurePrivateDir(home);
  const path = join(home, "agent-ed25519.pem");
  if (!existsSync(path)) {
    const { privateKey } = generateKeyPairSync("ed25519");
    try {
      writeFileSync(path, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
      return privateKey;
    } catch (e) {
      if (e.code !== "EEXIST") throw e; // another instance created it first: use theirs
    }
  }
  const mode = statSync(path).mode & 0o777;
  if (mode & 0o077) chmodSync(path, 0o600); // tighten if someone loosened it
  return createPrivateKey(readFileSync(path));
}

export function publicKeyHex(sk) {
  return createPublicKey(sk).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
}

// Canonical JSON for the statement: keys sorted, no spaces (RFC 8785 for these ASCII fields).
export const canonical = (o) => JSON.stringify(Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]])));

export function utcSeconds(d = new Date()) {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Build and sign one record. The payload itself is never part of the request. */
export function makeRecord(sk, { agent, kid, kind, payload, now = new Date(), salt = randomBytes(32) }) {
  if (!LOG_KINDS.includes(kind)) throw new FabricError(`kind must be one of: ${KINDS.join(", ")}`);
  const statement = {
    agent, kid, kind,
    payload_sha256: createHash("sha256").update(salt).update(payload).digest("hex"),
    client_time: utcSeconds(now),
  };
  const msg = Buffer.concat([Buffer.from(CONTEXT), Buffer.from(canonical({ ...statement, v: 1 }))]);
  const sig = sign(null, msg, sk).toString("hex");
  return { body: { statement, sig_alg: "ed25519", sig, public_key: publicKeyHex(sk) }, salt };
}

// ---- COSE record statements (fabric-cose-profile-v1, FABRIC_RECORD_FORMAT=cose) -------

/** An ML-DSA-65 private key from a 32-byte seed (FIPS 204 KeyGen; PKCS#8 seed form). */
export function mlDsa65KeyFromSeed(seed) {
  if (seed.length !== 32) throw new FabricError("ML-DSA-65 seed must be 32 bytes");
  const oid = Buffer.from("0609608648016503040312", "hex"); // 2.16.840.1.101.3.4.3.18
  const algId = Buffer.concat([Buffer.from([0x30, oid.length]), oid]);
  const priv = Buffer.concat([Buffer.from([0x80, 0x20]), seed]); // seed [0] IMPLICIT OCTET STRING
  const body = Buffer.concat([Buffer.from([0x02, 0x01, 0x00]), algId, Buffer.from([0x04, priv.length]), priv]);
  return createPrivateKey({ key: Buffer.concat([Buffer.from([0x30, body.length]), body]), format: "der", type: "pkcs8" });
}

/** Load (or create, 0600) the dedicated COSE ML-DSA-65 key. It never signs JSON records. */
export function loadCoseMlDsaKey(home) {
  ensurePrivateDir(home);
  const path = join(home, "agent-cose-mldsa65.pem");
  if (!existsSync(path)) {
    let privateKey;
    try {
      ({ privateKey } = generateKeyPairSync("ml-dsa-65"));
    } catch {
      throw new FabricError("This Node.js has no ML-DSA-65 support (Node.js 24.7 or later has it). Use FABRIC_COSE_ALG=ed25519.");
    }
    try {
      writeFileSync(path, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
      return privateKey;
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
    }
  }
  const mode = statSync(path).mode & 0o777;
  if (mode & 0o077) chmodSync(path, 0o600);
  return createPrivateKey(readFileSync(path));
}

/** Raw public key (Ed25519: 32 bytes; ML-DSA-65: 1952 bytes). */
export function rawPublicKey(sk) {
  const spki = createPublicKey(sk).export({ format: "der", type: "spki" });
  return spki.subarray(spki.length - (sk.asymmetricKeyType === "ml-dsa-65" ? 1952 : 32));
}

/** Check the log's key-registration answer for an agent key. */
export function agentCoseIds(j, alg) {
  const ok = j?.format === "augmentev/fabric-cose-key/v1" && j.alg === alg && j.signer === "agent"
    && HEX64_RE.test(j.kid ?? "") && HEX64_RE.test(j.sub ?? "") && HEX64_RE.test(j.op ?? "") && j.iss === j.sub;
  if (!ok) throw new FabricError("Unexpected key registration from Fabric Verify.");
  return { kid: j.kid, sub: j.sub, op: j.op, iss: j.iss, signer: j.signer, alg: j.alg };
}

/**
 * Sign one COSE record statement (agent mode) for an already-built JSON statement.
 * The payload is SHA-256(salt || RFC 8785 statement); the statement and salt stay
 * here (they are the audit pack's preimage). Ed25519 signatures are deterministic;
 * Node's ML-DSA-65 uses the empty context and is hedged (randomised).
 */
export async function coseFromStatement(sk, ids, statement, salt) {
  const full = { ...statement, v: statement.seq === undefined ? 1 : 2 };
  const alg = sk.asymmetricKeyType === "ml-dsa-65" ? ALG_ML_DSA_65 : ALG_ED25519;
  if (alg !== ids.alg) throw new FabricError("The registered key's algorithm differs from this key's.");
  const digest = createHash("sha256").update(saltedPreimage(salt, full)).digest();
  const cose = await signRecord({ alg, ids, kind: statement.kind, seq: statement.seq, payload: new Uint8Array(digest), sign: (m) => new Uint8Array(sign(null, m, sk)) });
  return { statement: full, cose: Buffer.from(cose) };
}

/** Build and sign one COSE record. The payload itself is never part of the request. */
export async function makeCoseRecord(sk, ids, { agent, kid, kind, payload, now = new Date(), salt = randomBytes(32) }) {
  if (!LOG_KINDS.includes(kind)) throw new FabricError(`kind must be one of: ${KINDS.join(", ")}`);
  const statement = {
    agent, kid, kind,
    payload_sha256: createHash("sha256").update(salt).update(payload).digest("hex"),
    client_time: utcSeconds(now),
  };
  return { ...(await coseFromStatement(sk, ids, statement, salt)), salt };
}

export class FabricClient {
  constructor(cfg, { fetchImpl = (...a) => globalThis.fetch(...a), sleep = (ms) => new Promise((r) => setTimeout(r, ms)), clock = () => Date.now() } = {}) {
    this.cfg = cfg;
    this.clock = clock;
    this.fetch = fetchImpl;
    this.sleep = sleep;
    this.spentMicros = 0; // charged, or possibly charged (see countSpend)
    this.countedKeys = new Set(); // idempotency keys already counted in spentMicros
    this.reservedMicros = 0; // in flight (counted against the cap before sending)
    this._sk = null;
  }

  get sk() {
    if (!this._sk) this._sk = loadAgentKey(this.cfg.home);
    return this._sk;
  }

  /** The key and key id COSE records are signed with (FABRIC_COSE_ALG). */
  coseSigner() {
    if (this.cfg.coseAlg === "ml-dsa-65") {
      this._mlsk ??= loadCoseMlDsaKey(this.cfg.home);
      return { sk: this._mlsk, kid: this.cfg.coseMlDsaKid, alg: ALG_ML_DSA_65, algName: "ml-dsa-65" };
    }
    return { sk: this.sk, kid: this.cfg.kid, alg: ALG_ED25519, algName: "ed25519" };
  }

  /**
   * Register the COSE key with the log (free, idempotent) and get the keyed
   * kid, sub and op it must sign: only the log can compute them. Cached on disk.
   */
  async coseIds(until) {
    const { sk, kid, alg, algName } = this.coseSigner();
    const pub = rawPublicKey(sk).toString("hex");
    const dir = join(this.cfg.home, "cose-ids");
    ensurePrivateDir(dir);
    const path = join(dir, `${this.cfg.apiHost}-${createHash("sha256").update(`${this.cfg.agent}\n${kid}\n${pub}`).digest("hex").slice(0, 32)}.json`);
    if (existsSync(path)) {
      try { return agentCoseIds(JSON.parse(readFileSync(path, "utf8")), alg); } catch { /* re-register */ }
    }
    const r = await this.request("POST", "/v1/log/keys", { body: { agent: this.cfg.agent, kid, alg: algName, public_key: pub }, retries: 2, until });
    if (!r.ok) throw await this.errorFrom(r);
    const j = await r.json();
    const ids = agentCoseIds(j, alg);
    writePrivate(path, JSON.stringify(j));
    return ids;
  }

  requireKey() {
    if (!this.cfg.creditKey) {
      throw new FabricError(`No credit key configured. Buy credit at ${BUY_URL} (the key is shown once after payment), then set FABRIC_CREDIT_KEY in this server's environment.`, { code: "no_credit_key" });
    }
  }

  headers(extra = {}) {
    return { authorization: `Bearer ${this.cfg.creditKey}`, accept: "application/json", "user-agent": `fabric-verify-mcp/${VERSION}`, ...extra };
  }

  async request(method, path, { body, raw, headers = {}, retries = 0, until = Date.now() + CALL_BUDGET_MS, trace = {} } = {}) {
    this.requireKey();
    const left = () => until - Date.now();
    for (let attempt = 0; ; attempt++) {
      let r;
      try {
        r = await this.fetch(`${this.cfg.api}${path}`, {
          method,
          // `raw`: a COSE record statement, sent byte for byte.
          headers: this.headers(raw ? { "content-type": COSE_MEDIA_TYPE, ...headers } : body ? { "content-type": "application/json", ...headers } : headers),
          body: raw ?? (body ? JSON.stringify(body) : undefined),
          redirect: "error", // never follow a redirect with the credit key
          signal: AbortSignal.timeout(Math.max(1, Math.min(ATTEMPT_TIMEOUT_MS, left()))),
        });
      } catch (e) {
        trace.unsure = true; // the service may have acted on it
        const wait = 500 * 2 ** attempt;
        if (attempt < retries && left() > wait + 1_000) { await this.sleep(wait); continue; }
        throw new FabricError(`Network error calling Fabric Verify: ${e.name === "TimeoutError" ? "timed out" : "request failed"}`, { retryable: true });
      }
      if (r.status >= 500) trace.unsure = true;
      const wait503 = Math.min(retryAfterSeconds(r.headers, 1), 10) * 1000 * (attempt + 1);
      if (r.status === 503 && attempt < retries && left() > wait503 + 1_000) {
        await this.sleep(wait503);
        continue;
      }
      return r;
    }
  }

  async errorFrom(r) {
    let code, message, j = {};
    try {
      j = await r.json();
      code = clean(j.error ?? j.code, 64);
      message = clean(j.message ?? j.detail);
    } catch { /* non-JSON body */ }
    const map = {
      401: `The credit key was rejected (invalid_key). Check FABRIC_CREDIT_KEY.`,
      402: `Not enough credit (or no key sent). Add credit with the buy_credit_link tool, or at ${BUY_URL}.`,
      403: "This account is frozen. Contact support@augmentev.com.",
      409: `Conflict with an earlier request${message ? `: ${message}` : ""}.`,
      413: "The request is too large.",
      429: "Too many requests. Wait and retry.",
      503: "Fabric Verify is temporarily unavailable.",
    };
    if (r.status === 403 && code === "governance_refused") {
      map[403] = `Refused by this account's governance policy or a halt (rule ${clean(j.rule_id, 32) || "unknown"}, reason ${clean(j.reason_code, 64) || "unknown"}). Nothing was charged or recorded.`;
    }
    if (r.status === 409 && /already registered with a different public key/.test(message ?? "")) {
      map[409] = `The key name "${this.cfg.kid}" is already bound to a different agent key (each key name belongs to one key, forever). ` +
        `Restore the original agent-ed25519.pem in ${this.cfg.home}, or set a new FABRIC_KID such as "${this.cfg.agent}-key-2".`;
    }
    const text = map[r.status] ?? `Fabric Verify returned HTTP ${r.status}${message ? `: ${message}` : ""}`;
    return new FabricError(text, { status: r.status, code, retryable: r.status === 503 || r.status === 429 });
  }

  pendingPath(idem) {
    const dir = join(this.cfg.home, "pending", this.cfg.apiHost);
    ensurePrivateDir(join(this.cfg.home, "pending"));
    ensurePrivateDir(dir);
    return join(dir, `${createHash("sha256").update(idem).digest("hex").slice(0, 32)}.json`);
  }

  /**
   * The `governance` part of an append: the approval is presented only when the
   * account's policy gates this kind (naming one for an ungated kind is refused).
   */
  async governanceFor(kind, approvalRecord, until) {
    if (!approvalRecord) return undefined;
    const r = await this.request("GET", "/v1/governance/policy", { retries: 2, until });
    if (!r.ok) return undefined; // no policy service: the record still links its approval
    const j = await r.json().catch(() => ({}));
    return j?.policy?.approval?.kinds?.includes(kind) ? { approval_record: approvalRecord } : undefined;
  }

  /** governanceFor for a record about to be sent: a failure here still names the retry key. */
  async governanceOrRetry(kind, approvalRecord, until, { retryKey }) {
    try { return await this.governanceFor(kind, approvalRecord, until); } catch (e) { throw withRetryKey(e, retryKey); }
  }

  donePath(idem) {
    const dir = join(this.cfg.home, "done", this.cfg.apiHost);
    ensurePrivateDir(join(this.cfg.home, "done"));
    ensurePrivateDir(dir);
    return join(dir, `${createHash("sha256").update(idem).digest("hex").slice(0, 32)}.json`);
  }

  /** A repeat of a call that already succeeded returns the original record, free. */
  replayDone(idempotencyKey, { kind, summary, approvalRecord, format }) {
    if (!idempotencyKey) return null;
    const p = this.donePath(`${format}\n${idempotencyKey}`);
    if (!existsSync(p)) return null;
    const d = JSON.parse(readFileSync(p, "utf8"));
    const same = d.kind === kind && d.summary_sha256 === createHash("sha256").update(summary).digest("hex") && (d.approval_record ?? null) === (approvalRecord ?? null);
    if (!same) throw new FabricError("This idempotency_key was already used for a different action. Use a new key for a new action.", { code: "idempotency_mismatch" });
    return { ...d.result, replayed: true };
  }

  markDone(idempotencyKey, { kind, summary, approvalRecord, format }, result) {
    if (!idempotencyKey) return;
    writePrivate(this.donePath(`${format}\n${idempotencyKey}`), JSON.stringify({
      kind, summary_sha256: createHash("sha256").update(summary).digest("hex"), approval_record: approvalRecord ?? null, result,
    }));
  }

  /**
   * Count one record against the session's spend limit, once per idempotency
   * key. Called when the log confirmed the record AND when the outcome is
   * unknown (the request failed on the way, timed out, or the log answered
   * with a server error): the log may have charged it.
   *
   * Security review 22 Dec 2026, M-C2 (1 Nov M7). Only a confirmed reply used
   * to count, so a record that was charged but whose reply was lost counted
   * as nothing; with a limit of two records, ten were charged. A retry with
   * the same key resends the same record, which the log charges at most once,
   * so it is counted at most once here too.
   */
  countSpend(idem) {
    if (this.countedKeys.has(idem)) return;
    this.countedKeys.add(idem);
    this.spentMicros += PRICE_MICROS;
  }

  /**
   * POST a signed record and read the reply. On a definite refusal (a client
   * error that is not retryable, with no earlier attempt left unanswered)
   * nothing was charged and the pending copy is removed. On any other failure
   * the record counts against the spend limit, stays in the pending folder, and
   * the error names the key that resends it: without that key a second call
   * signs a new record, which the log would add and charge again.
   */
  async appendCounted({ countKey, retryKey, pPath, resent }, opts) {
    const trace = { unsure: resent }; // resent: an earlier call left it unanswered
    let r, reply;
    try {
      r = await this.request("POST", "/v1/log/append", { ...opts, trace });
      // A reply cut off half way is a lost reply.
      if (r.ok) reply = await r.json().catch(() => { throw new FabricError("The answer from Fabric Verify was lost.", { retryable: true }); });
    } catch (e) {
      this.countSpend(countKey);
      throw withRetryKey(e, retryKey);
    }
    if (!r.ok) {
      const err = await this.errorFrom(r);
      if (!err.retryable && !trace.unsure) {
        rmSync(pPath, { force: true }); // rejected for good: nothing was recorded
        throw err;
      }
      this.countSpend(countKey);
      throw withRetryKey(err, retryKey);
    }
    this.countSpend(countKey);
    return { r, reply };
  }

  /** The signed copy kept for an idempotency key, or null. Read before the done file: a finished call writes that one first. */
  readPending(path, { kind, summary, approvalRecord }) {
    let pending;
    try { pending = JSON.parse(readFileSync(path, "utf8")); } catch (e) { if (e?.code === "ENOENT") return null; throw e; }
    if (pending.summary !== summary || pending.kind !== kind || (pending.approval_record ?? null) !== (approvalRecord ?? null)) {
      throw new FabricError("This idempotency_key was already used for a different action. Use a new key for a new action.", { code: "idempotency_mismatch" });
    }
    return pending;
  }

  /**
   * Records whose answer was lost (founder, 27 Dec 2026). An assistant may repeat a
   * failed call without the retry key; that would sign a second record. So the key of
   * each lost record is remembered under a fingerprint of the exact action, and the
   * same action without a key takes it over. One small file per lost record, so two
   * lost calls of the same action stay two records. A call takes a file over by renaming
   * it, which only one of several calls or sessions can do. A record whose answer arrived
   * is never remembered: a genuine second action is always a new record.
   */
  lostName({ kind, summary, approvalRecord, format }) {
    const kid = format === "cose" && this.cfg.coseAlg === "ml-dsa-65" ? this.cfg.coseMlDsaKid : this.cfg.kid;
    const account = createHash("sha256").update(this.cfg.creditKey).digest("hex");
    return createHash("sha256").update(JSON.stringify([format, account, this.cfg.agent, kid, format === "cose" ? this.cfg.coseAlg : null, kind, approvalRecord ?? null, summary])).digest("hex").slice(0, 32);
  }

  /** Made only when a record is lost; until then null, unless `create`. */
  lostDir(create = false) {
    const dir = join(this.cfg.home, "lost", this.cfg.apiHost);
    if (!create && !existsSync(dir)) return null;
    ensurePrivateDir(join(this.cfg.home, "lost"));
    ensurePrivateDir(dir);
    return dir;
  }

  lostId(key) { return createHash("sha256").update(key).digest("hex").slice(0, 16); }

  /**
   * Take over the oldest lost record of this action, or the one of `only`; drops expired
   * ones. Returns { key, id, path, pending } or null.
   */
  claimLost(name, action, only) {
    const dir = this.lostDir();
    if (!dir) return null;
    const now = this.clock();
    const found = [];
    for (const f of readdirSync(dir)) {
      const [, action_, id, claimed] = f.match(LOST_FILE) ?? [];
      if (!id) continue;
      const path = join(dir, f);
      try {
        const { key, at } = JSON.parse(readFileSync(path, "utf8"));
        // Too old, or from the future (the clock was set back): a new call is a new record.
        if (typeof key !== "string" || !(Math.abs(now - at) < LOST_TTL_MS)) { rmSync(path, { force: true }); continue; }
        const free = !claimed || Math.abs(now - Number(claimed)) > LOST_CLAIM_MS;
        if (action_ === name && free && (!only || only === key)) found.push({ key, at, id, path });
      } catch (e) { if (e?.code !== "ENOENT") rmSync(path, { force: true }); } // unreadable; ENOENT: another session took it
    }
    for (const { key, id, path } of found.sort((a, b) => a.at - b.at || (a.key < b.key ? -1 : 1))) {
      const mine = join(dir, `${name}.${id}.${now}.json`);
      try { if (path !== mine) renameSync(path, mine); } catch { continue; } // another session was first
      const pending = this.readPending(this.pendingPath(action.format === "cose" ? `cose\n${key}` : key), action);
      if (pending && !existsSync(this.donePath(`${action.format}\n${key}`))) return { key, id, path: mine, pending };
      rmSync(mine, { force: true }); // answered since, or its signed copy is gone
    }
    return null;
  }

  /** Remember a lost record; the hour runs from the first loss. */
  rememberLost(name, key, format) {
    if (existsSync(this.donePath(`${format}\n${key}`))) return; // another call got the answer
    const dir = this.lostDir(true);
    const id = this.lostId(key);
    if (readdirSync(dir).some((f) => f.startsWith(`${name}.${id}.`))) return;
    writePrivate(join(dir, `${name}.${id}.json`), JSON.stringify({ key, at: this.clock() }));
  }

  forgetLost(name, key) {
    const dir = this.lostDir();
    if (dir) for (const f of readdirSync(dir)) if (f.startsWith(`${name}.${this.lostId(key)}.`)) rmSync(join(dir, f), { force: true });
  }

  /** Sign and append one record. Spends $0.005 of credit. */
  async recordAction({ kind, summary, idempotencyKey, approvalRecord, event }) {
    this.requireKey();
    const secrets = findSecrets(summary);
    if (secrets.length) {
      throw new FabricError(`Not recorded: the text appears to contain ${secrets.join(", ")}. Rewrite it without the secret value (name the system or document instead).`, { code: "secret_refused" });
    }
    const format = this.cfg.format === "cose" ? "cose" : "json";
    const action = { kind, summary, approvalRecord, format };
    let pending = idempotencyKey ? this.readPending(this.pendingPath(format === "cose" ? `cose\n${idempotencyKey}` : idempotencyKey), action) : null;
    const prior = this.replayDone(idempotencyKey, action);
    if (prior) return prior;
    const name = this.lostName(action);
    let claim = null;
    // The memory is a safety net: a full or unreadable disk must not stop a record.
    try { claim = this.claimLost(name, action, idempotencyKey); } catch { /* as if nothing was lost */ }
    const key = idempotencyKey ?? claim?.key;
    pending ??= claim?.pending ?? null;
    try {
      const result = await this.recordActionOnce({ kind, summary, idempotencyKey: key, approvalRecord, event, pending });
      if (key) try { this.forgetLost(name, key); } catch { /* the done file covers it */ }
      return claim && !idempotencyKey ? { ...result, repeat_of_lost_call: REPEAT_NOTE } : result;
    } catch (e) {
      try {
        if (claim) renameSync(claim.path, join(this.lostDir(true), `${name}.${claim.id}.json`)); // hand it back
      } catch { /* taken back by another session, or answered */ }
      try { if (e?.retryKey) this.rememberLost(name, e.retryKey, format); } catch { /* the error still names the key */ }
      throw e;
    }
  }

  async recordActionOnce({ kind, summary, idempotencyKey, approvalRecord, event, pending }) {
    // Reserve before sending, so parallel calls cannot overshoot the session cap.
    // A record already counted (its answer was lost) needs no new room to be sent again.
    const until = Date.now() + CALL_BUDGET_MS; // one limit for the whole call
    const counted = this.countedKeys.has(this.cfg.format === "cose" ? `cose\n${idempotencyKey}` : idempotencyKey);
    const price = counted ? 0 : PRICE_MICROS;
    if (this.spentMicros + this.reservedMicros + price > this.cfg.maxSpendMicros) {
      throw new FabricError(`Spend limit reached for this session ($${(this.cfg.maxSpendMicros / 1e6).toFixed(3)}, set by FABRIC_MAX_SPEND_USD). Ask the user before raising it.`, { code: "spend_limit" });
    }
    this.reservedMicros += price;
    try {
      if (this.cfg.format === "cose") return await this.recordCose({ kind, summary, idempotencyKey, approvalRecord, event, pending, until });
      // A retry with the same idempotency key resends the exact same signed record (no second charge).
      let pPath = idempotencyKey ? this.pendingPath(idempotencyKey) : null;
      let body, salt;
      if (pending) {
        body = pending.request;
        salt = Buffer.from(pending.salt_hex, "hex");
      } else {
        ({ body, salt } = makeRecord(this.sk, { agent: this.cfg.agent, kid: this.cfg.kid, kind, payload: Buffer.from(summary, "utf8") }));
      }
      const idem = idempotencyKey || body.statement.payload_sha256.slice(0, 32);
      pPath ??= this.pendingPath(idem);
      if (!pending) writePrivate(pPath, JSON.stringify({ idempotency_key: idem, kind, summary, approval_record: approvalRecord, salt_hex: salt.toString("hex"), request: body }));

      const send = { countKey: idem, retryKey: idem, pPath, resent: Boolean(pending) };
      const governance = await this.governanceOrRetry(kind, approvalRecord, until, send);
      const { r, reply } = await this.appendCounted(send, { body: governance ? { ...body, governance } : body, headers: { "idempotency-key": idem }, retries: 3, until });
      const index = reply?.ack?.ack?.leaf_index;
      if (!Number.isSafeInteger(index) || index < 0) throw withRetryKey(new FabricError("Unexpected reply from Fabric Verify (no leaf index)."), idem);
      const balance = Number(r.headers.get("x-fabric-credit-balance-micros"));
      try {
        const dir = this.newRecordDir(index, body.statement.payload_sha256);
        writePrivate(join(dir, "record.json"), JSON.stringify({
          index, kind, ...(event ? { event: event.event, run_id: event.runId ?? null } : {}), client_time: body.statement.client_time,
          salt_hex: salt.toString("hex"), payload: summary, payload_sha256: body.statement.payload_sha256,
          request: body, receipt: reply, api: this.cfg.api,
        }, null, 2));
        this.writeAgentRecord(dir, body.public_key);
        const result = {
          index,
          payload_sha256: body.statement.payload_sha256,
          client_time: body.statement.client_time,
          balance_usd: Number.isFinite(balance) ? balance / 1e6 : null,
          saved_to: dir,
        };
        this.markDone(idempotencyKey, { kind, summary, approvalRecord, format: "json" }, result);
        rmSync(pPath, { force: true });
        return result;
      } catch { // the log has it, so a repeat must be able to send the same record
        throw withRetryKey(new FabricError("The record could not be saved on this machine. Check the free space and permissions of the Fabric Verify data folder (FABRIC_HOME)."), idem);
      }
    } finally {
      this.reservedMicros -= price;
    }
  }

  /**
   * recordAction with FABRIC_RECORD_FORMAT=cose: the agent signs a
   * fabric-cose-profile-v1 record statement over SHA-256(salt || statement) and
   * the log stores exactly those bytes. Kept here: the salt, the JSON statement
   * (the audit pack's preimage), the summary and the COSE bytes. A retry with
   * the same idempotency key resends the same bytes (charged at most once).
   */
  async recordCose({ kind, summary, idempotencyKey, approvalRecord, event, pending, until }) {
    const { sk, kid } = this.coseSigner();
    let pPath = idempotencyKey ? this.pendingPath(`cose\n${idempotencyKey}`) : null;
    let statement, salt, cose;
    if (pending) {
      ({ statement } = pending);
      salt = Buffer.from(pending.salt_hex, "hex");
      cose = Buffer.from(pending.cose_hex, "hex");
    } else {
      const ids = await this.coseIds(until);
      ({ statement, salt, cose } = await makeCoseRecord(sk, ids, { agent: this.cfg.agent, kid, kind, payload: Buffer.from(summary, "utf8") }));
    }
    const idem = idempotencyKey || statement.payload_sha256.slice(0, 32);
    pPath ??= this.pendingPath(`cose\n${idem}`);
    if (!pending) writePrivate(pPath, JSON.stringify({ idempotency_key: idem, kind, summary, approval_record: approvalRecord, salt_hex: salt.toString("hex"), statement, cose_hex: cose.toString("hex") }));

    // Governance hint (never logged): the EntryID of an earlier approval record.
    const send = { countKey: `cose\n${idem}`, retryKey: idem, pPath, resent: Boolean(pending) };
    const governance = await this.governanceOrRetry(kind, approvalRecord, until, send);
    const headers = { "idempotency-key": idem, ...(governance ? { "x-fabric-approval-record": governance.approval_record } : {}) };
    const { r, reply } = await this.appendCounted(send, { raw: cose, headers, retries: 3, until });
    const index = reply?.ack?.ack?.leaf_index;
    const entryId = createHash("sha256").update(cose).digest("hex");
    if (!Number.isSafeInteger(index) || index < 0) throw withRetryKey(new FabricError("Unexpected reply from Fabric Verify (no leaf index)."), idem);
    if (reply?.ack?.ack?.record_id !== entryId) throw withRetryKey(new FabricError("Unexpected reply from Fabric Verify (the acknowledgement names another record)."), idem);
    const balance = Number(r.headers.get("x-fabric-credit-balance-micros"));
    try {
      const dir = this.newRecordDir(index, statement.payload_sha256);
      writePrivate(join(dir, "record.json"), JSON.stringify({
        format: "cose", index, kind, ...(event ? { event: event.event, run_id: event.runId ?? null } : {}), client_time: statement.client_time,
        salt_hex: salt.toString("hex"), payload: summary, payload_sha256: statement.payload_sha256,
        statement, statement_cose_hex: cose.toString("hex"), entry_id: entryId, receipt: reply, api: this.cfg.api,
      }, null, 2));
      this.writeAgentRecord(dir, rawPublicKey(sk).toString("hex"), kid);
      const result = {
        index,
        entry_id: entryId,
        payload_sha256: statement.payload_sha256,
        client_time: statement.client_time,
        balance_usd: Number.isFinite(balance) ? balance / 1e6 : null,
        saved_to: dir,
      };
      this.markDone(idempotencyKey, { kind, summary, approvalRecord, format: "cose" }, result);
      rmSync(pPath, { force: true });
      return result;
    } catch { // the log has it, so a repeat must be able to send the same record
      throw withRetryKey(new FabricError("The record could not be saved on this machine. Check the free space and permissions of the Fabric Verify data folder (FABRIC_HOME)."), idem);
    }
  }

  /**
   * Sign and append one agent event (augmentev/fabric-agent-event/v1) as the
   * record's payload. Spends $0.005 of credit. The event is kept here with its
   * salt; `record` (its payload_sha256) is what later events link to.
   */
  async recordEvent({ event, kind, body, runId, stepId, parentRecord, delegationRecord, action, idempotencyKey }) {
    let built;
    try {
      kind = eventKind(event, kind);
      built = await buildEvent({ event, agentId: this.cfg.agent, keyId: this.cfg.kid, body, runId, stepId, parentRecord, delegationRecord, action });
    } catch (e) {
      if (e instanceof EventError) throw new FabricError(e.message, { code: "invalid_event" });
      throw e;
    }
    const approvalRecord = event === "tool_call" ? built.doc.body.approval_record : undefined;
    const res = await this.recordAction({ kind, summary: built.payload, idempotencyKey, approvalRecord, event: { event, runId } });
    return { ...res, record: res.payload_sha256, event, kind, ...(event === "tool_call" || event === "approval" ? { action_sha256: built.doc.body.action_sha256 } : {}) };
  }

  /**
   * Gather saved agent events that have proofs into one bundle
   * (augmentev/fabric-agent-events/v1) for `augmentev-verify agent-events`. Free.
   * Selects by run id or by log indices; refuses when a selected event has no
   * proof yet, since a bundle missing a linked record does not verify.
   */
  exportEvents({ runId, indices }) {
    if (!runId && !indices?.length) throw new FabricError("Give a run_id or a list of indices.");
    const root = this.recordsRoot();
    const want = indices ? new Set(indices.map(String)) : null;
    const picked = [];
    for (const name of readdirSync(root)) {
      if (!/^\d+$/.test(name) || (want && !want.has(name))) continue; // conflict folders are never bundled
      let rec;
      try { rec = JSON.parse(readFileSync(join(root, name, "record.json"), "utf8")); } catch { continue; }
      if (!rec.event || (runId && rec.run_id !== runId)) continue;
      picked.push({ index: Number(name), dir: join(root, name), rec });
    }
    if (want) {
      const found = new Set(picked.map((p) => String(p.index)));
      const absent = [...want].filter((i) => !found.has(i));
      if (absent.length) throw new FabricError(`No saved agent event at index ${absent.slice(0, 10).join(", ")} (only events recorded from this machine can be bundled).`);
    }
    if (!picked.length) throw new FabricError(`No saved agent events${runId ? ` for run ${clean(runId, 64)}` : ""}.`);
    if (picked.length > 1000) throw new FabricError("A bundle holds at most 1000 events; select fewer.");
    const unproven = picked.filter((p) => !existsSync(join(p.dir, "proof.json"))).map((p) => p.index);
    if (unproven.length) throw new FabricError(`Fetch the proofs first with get_proof for index ${unproven.slice(0, 20).join(", ")}${unproven.length > 20 ? " and more" : ""}.`, { code: "proof_pending" });
    picked.sort((a, b) => a.index - b.index);
    const records = picked.map(({ dir, rec }) => ({
      proof: JSON.parse(readFileSync(join(dir, "proof.json"), "utf8")),
      salt_hex: rec.salt_hex,
      payload_b64: Buffer.from(rec.payload, "utf8").toString("base64"),
      audit: JSON.parse(readFileSync(join(dir, "agent-record.json"), "utf8")),
    }));
    const outDir = join(this.cfg.home, "bundles");
    ensurePrivateDir(outDir);
    const file = join(outDir, `events-${runId ? runId.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64) : "selection"}-${Date.now()}.json`);
    writePrivate(file, JSON.stringify({ format: BUNDLE_FORMAT, records }, null, 2));
    return { saved_to: file, events: records.length, first_index: picked[0].index, last_index: picked.at(-1).index };
  }

  /** Fetch the proof for one record; optionally wait for it. Free. */
  async getProof({ index, waitSeconds = 0 }) {
    const deadline = Date.now() + waitSeconds * 1000;
    for (let polls = 0; ; polls++) {
      const r = await this.request("GET", `/v1/log/proof/${index}`, { retries: 2 });
      if (r.status === 200) {
        const proof = await r.json();
        const dir = this.recordDirFor(index);
        const ours = existsSync(join(dir, "record.json"));
        writePrivate(join(dir, "proof.json"), JSON.stringify(proof));
        return {
          status: "ready", index, format: clean(proof?.format, 64) || null, saved_to: dir,
          ...(ours ? {} : { note: "This record was not made from this machine, so there is no local agent record or salt for it." }),
        };
      }
      if (r.status !== 202) throw await this.errorFrom(r);
      const retryAfter = retryAfterSeconds(r.headers);
      // MCP clients usually time a tool call out at ~60 s, so poll briefly inside the
      // caller's (capped) wait instead of honouring a long Retry-After in one sleep.
      const step = Math.min(retryAfter, 5) * 1000;
      // Hard stop as well as the clock: at most one poll per second of the (≤ 45 s) wait.
      if (Date.now() + step > deadline || polls >= Math.ceil(waitSeconds)) return { status: "pending", index, retry_after_seconds: retryAfter };
      await this.sleep(step);
    }
  }

  async checkBalance() {
    const r = await this.request("GET", "/v1/credits", { retries: 2 });
    if (!r.ok) throw await this.errorFrom(r);
    const j = await r.json();
    const bal = Number(j.balance_micros);
    if (!Number.isFinite(bal)) throw new FabricError("Unexpected reply from Fabric Verify.");
    return {
      balance_usd: bal / 1e6,
      cap_usd: Number.isFinite(Number(j.cap_micros)) ? Number(j.cap_micros) / 1e6 : null,
      region: j.region == null ? null : clean(j.region, 8),
      records_left_approx: Math.floor(bal / PRICE_MICROS),
      session_spend_usd: this.spentMicros / 1e6,
      session_limit_usd: this.cfg.maxSpendMicros / 1e6,
    };
  }

  async buyCreditLink({ amountUsd }) {
    if (!TOPUP_AMOUNTS.includes(amountUsd)) throw new FabricError(`amount_usd must be one of ${TOPUP_AMOUNTS.join(", ")}`);
    if (!this.cfg.creditKey) return { checkout_url: BUY_URL, note: "No credit key yet: buy on this page; the key is shown once after payment." };
    const r = await this.request("POST", "/v1/credits/checkout", { body: { amount_usd: amountUsd } });
    if (!r.ok) throw await this.errorFrom(r);
    const j = await r.json();
    let url;
    try { url = new URL(j.checkout_url); } catch { throw new FabricError("Unexpected checkout link."); }
    if (url.protocol !== "https:" || !CHECKOUT_HOSTS.has(url.hostname)) throw new FabricError(`Unexpected checkout link. Buy credit at ${BUY_URL} instead.`);
    return { checkout_url: url.href, amount_usd: amountUsd, note: "A person must open this link and pay. Credit appears about a minute after payment." };
  }

  recordsRoot() {
    ensurePrivateDir(join(this.cfg.home, "records"));
    const root = join(this.cfg.home, "records", this.cfg.apiHost);
    ensurePrivateDir(root);
    return root;
  }

  recordDirFor(index) {
    const dir = join(this.recordsRoot(), String(index));
    ensurePrivateDir(dir);
    return dir;
  }

  /** Folder for a new record; never overwrites evidence of a different record at the same index. */
  newRecordDir(index, payloadSha256) {
    const dir = this.recordDirFor(index);
    const existing = join(dir, "record.json");
    if (!existsSync(existing)) return dir;
    try {
      if (JSON.parse(readFileSync(existing, "utf8")).payload_sha256 === payloadSha256) return dir;
    } catch { /* unreadable: keep it, write elsewhere */ }
    const alt = join(this.recordsRoot(), `${index}.conflict-${payloadSha256.slice(0, 12)}`);
    ensurePrivateDir(alt);
    return alt;
  }

  writeAgentRecord(dir, pubHex, kid = this.cfg.kid) {
    writePrivate(join(dir, "agent-record.json"), JSON.stringify({
      format: "augmentev/fabric-audit-entry/v1", agent: this.cfg.agent, kid, public_key_hex: pubHex,
    }));
  }
}
