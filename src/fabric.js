// Fabric Verify client core: agent key, record signing, REST calls, local evidence store.
// The agent's private key never leaves this machine. The credit key is sent only as a
// bearer header to the configured API and is never logged or returned to the model.
//
// What goes to the public log for each record (and stays there): the agent name, the key
// name (kid), the action kind, the agent's clock time, the public key, the signature and a
// salted SHA-256 fingerprint of the summary. The summary text and salt stay on this machine.
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, randomBytes, createHash } from "node:crypto";
import { chmodSync, closeSync, constants, existsSync, fsyncSync, linkSync, mkdirSync, openSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { BUNDLE_FORMAT, EventError, buildEvent, canonicalJson, eventKind } from "./agent-event.js";
import { MISMATCH_TEXT, PENDING_TEXT, findApproval } from "./approval.js";
import { ALG_ED25519, ALG_ML_DSA_65, ALG_ML_DSA_87, COSE_MEDIA_TYPE, DUAL_KEY_ALG, PROFILE_DUAL, parseSign1, toHex, saltedPreimage, signRecord } from "./cose.js";
import { dualKeyFromSeeds, signDual, testDualKey } from "./dual-key.js";
import { findSecrets } from "./secrets.js";

/** Per-attempt and whole-call time limits, so a slow API never holds a turn for long. */
export const ATTEMPT_TIMEOUT_MS = 8_000;
export const CALL_BUDGET_MS = 20_000;

/** How long a record whose answer was lost is remembered, so the same call without its key resends it. */
export const LOST_TTL_MS = 59 * 60_000;
const LOST_CLAIM_MS = 30_000; // longer than one whole call
const LOST_FILE = /^([0-9a-f]{32})\.([0-9a-f]{16})(?:\.(\d+))?\.json$/; // action.key[.claimed at].json
export const REPEAT_NOTE = "An identical call was made less than an hour ago and its answer was lost, so this call sent that same record again: one record, charged at most once. If this was a new, separate action, record it again with a new idempotency_key.";

export const VERSION = "0.2.9";
/** Record formats: "json" (signed JSON statement, the default) or "cose" (fabric-cose-profile-v1). */
export const RECORD_FORMATS = ["json", "cose"];
/** COSE signing algorithms: Ed25519 (COSE -19, default) or ML-DSA-65 (COSE -49) on a dedicated key. */
export const COSE_ALGS = ["ed25519", "ml-dsa-65"];
/**
 * FABRIC_RECORD_PQ: records signed with both ML-DSA-65 and ML-DSA-87 (profile v2).
 * "auto" (default): as soon as the log accepts them, and from then on nothing less;
 * "require": nothing less from the start; "off": FABRIC_RECORD_FORMAT as before.
 */
export const PQ_MODES = ["auto", "require", "off"];
/** Every format a record may already have been signed in. */
const SIGNED_FORMATS = ["dual", "cose", "json"];
/** Names files and spend counts per format; JSON keeps the plain key it always had. */
const scoped = (format, key) => (format === "json" ? key : `${format}\n${key}`);
const PQ_RECHECK_MS = 10 * 60_000; // how long "the log does not accept them yet" holds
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
/** Where the desktop extension's settings are. It offers the credit key, the assistant name and client details only. */
const EXT_SETTINGS = "Settings > Extensions > Fabric Verify";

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
  if (e.code === DUAL_PAUSED) return `${e.message} To send this same signed record later, repeat the same call with idempotency_key "${e.retryKey}".`;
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
    pq: env.FABRIC_RECORD_PQ || "auto",
    // ML-DSA-65 for COSE signs with the empty context, so it gets its own key and key id.
    coseMlDsaKid: env.FABRIC_COSE_MLDSA_KID || `${agent}-cose-mldsa65-1`,
    extension: env.FABRIC_EXTENSION === "1", // set by the desktop extension's launcher: name only settings it offers
  };
  if (!PQ_MODES.includes(cfg.pq)) throw new FabricError("FABRIC_RECORD_PQ must be auto, require or off");
  if (!NAME_RE.test(cfg.agent)) throw new FabricError("FABRIC_AGENT must be printable ASCII without spaces, up to 256 characters");
  if (!env.FABRIC_KID && !env.FABRIC_COSE_MLDSA_KID && agent.length > 240) throw new FabricError("FABRIC_AGENT must be at most 240 characters");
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

const NO_LINKS = ["ENOTSUP", "EOPNOTSUPP", "EPERM", "ENOSYS", "ERR_ACCESS_DENIED"]; // the last: Node's permission model

/** A rename or link lasts through a power cut only once its folder is on disk. Not every platform allows this. */
function syncDir(dir) {
  try { const fd = openSync(dir, "r"); try { fsyncSync(fd); } finally { closeSync(fd); } } catch { /* not possible here */ }
}

/** Create `path` (0600) with `data` on disk, or leave nothing. Throws EEXIST if it is there. */
function createPrivate(path, data) {
  // Node's permission model (the desktop extension with a separate Node.js) has no fsync, so the
  // file is opened to write through; fsync comes on top where it is allowed.
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_SYNC ?? 0), 0o600);
  const sync = () => { try { fsyncSync(fd); } catch (e) { if (e.code !== "ERR_ACCESS_DENIED") throw e; } };
  try { writeFileSync(fd, data); sync(); } catch (e) { rmSync(path, { force: true }); throw e; } finally { closeSync(fd); }
}

const KEY_TMP = /^agent-(?:ed25519\.pem|cose-mldsa65\.pem|dual\.json)\.tmp-(\d+)-[0-9a-f]{8}$/;
const KEY_TMP_MS = 60_000; // far longer than writing one small file takes
const running = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code !== "ESRCH"; } };

/**
 * Remove what a process that was killed while it made a key left behind: a file with private
 * keys that nothing uses, or a second name of the key file. One of a process that still runs is
 * left alone for a minute. A process in another container can look dead from here; if its file
 * goes, it makes another (see createKeyFile).
 */
function sweepKeyTemps(home) {
  for (const f of readdirSync(home)) {
    const [, pid] = KEY_TMP.exec(f) ?? [];
    if (!pid) continue;
    try { if (!running(Number(pid)) || Math.abs(Date.now() - statSync(join(home, f)).mtimeMs) > KEY_TMP_MS) rmSync(join(home, f), { force: true }); } catch { /* gone already, or not ours to remove */ }
  }
}

/** Create a key file that appears complete or not at all and never replaces another: the first process wins. `link`: for tests. */
function createKeyFile(path, home, data, link = linkSync) {
  for (let i = 0; i < 5 && !existsSync(path); i++) {
    const tmp = `${path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
    try {
      createPrivate(tmp, data); // on disk before the log ever hears of the key
      try { link(tmp, path); } catch (e) {
        if (!NO_LINKS.includes(e.code)) throw e;
        // No hard links here (exFAT, some network folders, Node's permission model). Not
        // atomic: readKeyFile waits for a file that is still being written.
        createPrivate(path, data);
      }
      syncDir(home);
      return;
    } catch (e) {
      if (e.code === "EEXIST") return; // another process was first: use its key
      if (e.code !== "ENOENT") throw e; // another process took our file for a leftover: make it again
    } finally { rmSync(tmp, { force: true }); }
  }
}

/**
 * Read a key file. `parse` returns the key or null. A file that was written just now may not be
 * complete yet (older versions and disks without hard links write it in place), so it is read
 * again for up to a second before it is called damaged. Resolves to null then.
 */
function readKeyFile(path, parse) {
  if (statSync(path).mode & 0o077) chmodSync(path, 0o600); // tighten if someone loosened it
  for (const end = Date.now() + 1_000; ;) {
    let key = null;
    const data = readFileSync(path, "utf8");
    try { key = parse(data); } catch { /* the caller's message; never the content */ }
    if (key || Date.now() > end || Math.abs(Date.now() - statSync(path).mtimeMs) > 10_000) return key;
    const wait = Date.now() + 20;
    try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20); } catch { while (Date.now() < wait); } // not allowed on every main thread
  }
}

const damaged = (path, advice) => new FabricError(`The key file ${path} is damaged. Nothing was recorded. Restore it from a backup, or move it away${advice}.`, { code: "key_file" });
/** What to do once an Ed25519 key is gone: its name at the log belongs to it for good. */
const newName = (cfg) => (cfg?.extension ? ` and choose a new Assistant name in ${EXT_SETTINGS}` : cfg?.kidFromKey ? ": a new key is then made, with its own name" : " and set a new FABRIC_KID");

/** Load the agent's Ed25519 key from FABRIC_HOME, creating it (0600) on first use. `cfg`: for the wording of an error. */
export function loadAgentKey(home, cfg, { link } = {}) {
  ensurePrivateDir(home);
  sweepKeyTemps(home);
  const path = join(home, "agent-ed25519.pem");
  if (!existsSync(path)) createKeyFile(path, home, generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }), link);
  const key = readKeyFile(path, createPrivateKey);
  if (!key) throw damaged(path, newName(cfg));
  return key;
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
  sweepKeyTemps(home);
  const path = join(home, "agent-cose-mldsa65.pem");
  if (!existsSync(path)) {
    let privateKey;
    try {
      ({ privateKey } = generateKeyPairSync("ml-dsa-65"));
    } catch {
      throw new FabricError("This Node.js has no ML-DSA-65 support (Node.js 24.7 or later has it). Use FABRIC_COSE_ALG=ed25519.");
    }
    createKeyFile(path, home, privateKey.export({ type: "pkcs8", format: "pem" }));
  }
  const key = readKeyFile(path, createPrivateKey);
  if (!key) throw damaged(path, " and set a new FABRIC_COSE_MLDSA_KID");
  return key;
}

const DUAL_KEY_FORMAT = "augmentev/fabric-dual-key/v1";
/**
 * Load (or create) the agent's dual key: two random 32-byte seeds in one owner-only file.
 * The file appears complete or not at all, and never replaces another. Existing key files
 * are not touched: they still belong to the records they signed. It also holds the hash of
 * the public key, so a damaged seed is never taken for another key. `link`: for tests.
 */
export function loadDualKey(home, { link } = {}) {
  ensurePrivateDir(home);
  sweepKeyTemps(home);
  const path = join(home, "agent-dual.json");
  if (!existsSync(path)) {
    const seeds = [randomBytes(32), randomBytes(32)];
    createKeyFile(path, home, JSON.stringify({
      format: DUAL_KEY_FORMAT, seed_ml_dsa_65_hex: seeds[0].toString("hex"), seed_ml_dsa_87_hex: seeds[1].toString("hex"),
      public_key_sha256: dualKeyHash(dualKeyFromSeeds(...seeds)),
    }), link);
  }
  const key = readKeyFile(path, (text) => {
    const j = JSON.parse(text);
    if (j?.format !== DUAL_KEY_FORMAT || !HEX64_RE.test(j.seed_ml_dsa_65_hex ?? "") || !HEX64_RE.test(j.seed_ml_dsa_87_hex ?? "")) return null;
    const k = dualKeyFromSeeds(Buffer.from(j.seed_ml_dsa_65_hex, "hex"), Buffer.from(j.seed_ml_dsa_87_hex, "hex")); // throws for equal seeds
    return dualKeyHash(k) === j.public_key_sha256 ? k : null;
  });
  // Its name at the log comes from the key, so a new one needs no new setting.
  if (!key) throw damaged(path, ": a new key is then made, with its own name");
  return key;
}
const dualKeyHash = (key) => createHash("sha256").update(Buffer.from(key.publicKeyHex, "hex")).digest("hex");

/**
 * The dual key's name at the log. A name belongs to one key for good, and machines that share
 * FABRIC_KID and its Ed25519 key each make their own dual key: so its name comes from the key.
 */
const dualKeyName = (kid, key) => `${kid.slice(0, 240)}-pq-${dualKeyHash(key).slice(0, 12)}`;

/** Raw public key (Ed25519: 32 bytes; ML-DSA-65: 1952 bytes; dual: both, 4544 bytes). */
export function rawPublicKey(sk) {
  if (sk.sign87) return Buffer.from(sk.publicKeyHex, "hex");
  const spki = createPublicKey(sk).export({ format: "der", type: "spki" });
  return spki.subarray(spki.length - (sk.asymmetricKeyType === "ml-dsa-65" ? 1952 : 32));
}

/** Check the log's key-registration answer for an agent key (`alg`: a COSE number, or "dual"). */
export function agentCoseIds(j, alg) {
  const algOk = alg === "dual" ? JSON.stringify(j?.alg) === "[-49,-50]" && j.profile === PROFILE_DUAL : j?.alg === alg;
  const ok = j?.format === "augmentev/fabric-cose-key/v1" && algOk && j.signer === "agent"
    && HEX64_RE.test(j.kid ?? "") && HEX64_RE.test(j.sub ?? "") && HEX64_RE.test(j.op ?? "") && j.iss === j.sub;
  if (!ok) throw new FabricError("Unexpected key registration from Fabric Verify.");
  return { kid: j.kid, sub: j.sub, op: j.op, iss: j.iss, signer: j.signer, alg };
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

/** As makeCoseRecord, signed with both halves of a dual key. Not a promise: it can sign where nothing may wait. */
export function makeDualRecord(key, ids, { agent, kid, kind, payload, approval, now = new Date(), salt = randomBytes(32) }) {
  if (!LOG_KINDS.includes(kind)) throw new FabricError(`kind must be one of: ${KINDS.join(", ")}`);
  if (ids.alg !== "dual") throw new FabricError("The registered key's algorithm differs from this key's.");
  const statement = {
    agent, kid, kind,
    payload_sha256: createHash("sha256").update(salt).update(payload).digest("hex"),
    client_time: utcSeconds(now), v: 1,
  };
  const digest = new Uint8Array(createHash("sha256").update(saltedPreimage(salt, statement)).digest());
  return { statement, cose: Buffer.from(signDual(key, { ids, kind, approval, payload: digest })), salt };
}

/** The logged bytes a proof is about, if it has the parts of a proof and names `index`; else null. The verifier checks the rest. */
function proofEntry(p, index) {
  const cose = COSE_PROOF_FORMATS.includes(p?.format);
  if (!cose && p?.format !== "augmentev/fabric-log-proof/v1") return null;
  const bytes = cose ? p.statement_b64 : p.leaf;
  if (typeof bytes !== "string" || !bytes || p.leaf_index !== index || !(p.tree_size > index) || !Array.isArray(p.inclusion_proof) || typeof p.checkpoint !== "string") return null;
  return Buffer.from(bytes, cose ? "base64" : "utf8");
}

/** Are these logged bytes the record saved in this file? */
function isProofOf(entry, recordFile) {
  try {
    const r = JSON.parse(readFileSync(recordFile, "utf8"));
    if (r.statement_cose_hex) return entry.equals(Buffer.from(r.statement_cose_hex, "hex"));
    const leaf = JSON.parse(entry.toString("utf8"));
    return leaf.payload_sha256 === r.payload_sha256 && leaf.sig === r.request.sig;
  } catch { return false; }
}

/** Proofs of COSE records: v2 for a dual-signed one. */
const COSE_PROOF_FORMATS = ["augmentev/fabric-cose-proof/v1", "augmentev/fabric-cose-proof/v2"];
function proofSigner(proof) {
  try {
    const { header } = parseSign1(new Uint8Array(Buffer.from(proof.statement_b64, "base64")));
    return { dual: header.get(1) === ALG_ML_DSA_87, kid: toHex(header.get(4)) };
  } catch { throw new FabricError("Unexpected proof from Fabric Verify."); }
}

/**
 * The log takes only dual-signed records (its FABRIC_RECORD_PQ=require), or none for now.
 * It looks for an exact resend before it answers either, so both mean: this record is not in
 * the log. Every format shares one scope of idempotency keys, so the same action may then be
 * signed in another format under the same key and can never be charged twice.
 */
export const DUAL_REQUIRED = "dual_signature_required";
export const DUAL_PAUSED = "dual_paused";
/** The log does not know the account id or key id under a record's signatures. Our own code for its text. */
export const IDS_REFUSED = "ids_refused";
const IDS_REFUSED_RE = /^record statement refused: (?:op is not this account's operator id|unknown-kid|sub is not the agent)/;
/** The ids a COSE or dual record was signed with. */
const signedIds = (cose) => {
  const { header } = parseSign1(new Uint8Array(cose)), claim = header.get(15).get(-70030), appr = claim.get("appr");
  return { kid: toHex(header.get(4)), op: claim.get("op"), sub: header.get(15).get(2), approval: appr ? toHex(appr[1]) : null };
};

/** Verifier 0.12.0 finds an event's approval by payload_sha256 only (FLOG_EVENT_LINK otherwise). */
const ENTRY_LINK_LIMIT = "verifier 0.12.0 and earlier do not accept an entry_id as the approval of an event in a bundle (FLOG_EVENT_LINK). To have that link checked with them, record the approval on this machine, in this data folder, and give its `record`.";

export const OTHER_ACCOUNT = "This record was signed and sent with another credit key, and its answer was lost. Put the earlier credit key back to settle it; it may already be recorded, so do not record it again under this one.";
/** Followed by the reason. The signed record is kept as it is. */
export const ACCOUNT_UNKNOWN = "This record was signed and sent with another credit key, and its answer was lost. Whether the present credit key is for the same account could not be checked. Nothing was sent, and the signed record is kept.";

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
    this.noDualUntil = 0; // the log said no (see newFormat)
    this.notice = null; // something to tell the user once (see policyKeepsOlder)
    // Ids and signed dual records belong to the account of the credit key they came with.
    this.account = createHash("sha256").update(cfg.creditKey).digest("hex");
  }

  get sk() {
    if (!this._sk) this._sk = loadAgentKey(this.cfg.home, this.cfg);
    return this._sk;
  }

  /** The key and key id a COSE record is signed with: the dual key, or the one of FABRIC_COSE_ALG. */
  coseSigner(format = "cose") {
    if (format === "dual") {
      this._dual ??= loadDualKey(this.cfg.home);
      return { sk: this._dual, kid: this.cfg.dualKid ?? dualKeyName(this.cfg.kid, this._dual), alg: "dual", algName: DUAL_KEY_ALG, file: "agent-dual.json" };
    }
    if (this.cfg.coseAlg === "ml-dsa-65") {
      this._mlsk ??= loadCoseMlDsaKey(this.cfg.home);
      return { sk: this._mlsk, kid: this.cfg.coseMlDsaKid, alg: ALG_ML_DSA_65, algName: "ml-dsa-65" };
    }
    return { sk: this.sk, kid: this.cfg.kid, alg: ALG_ED25519, algName: "ed25519" };
  }

  coseIdsPath({ sk, kid }) {
    const dir = join(this.cfg.home, "cose-ids");
    ensurePrivateDir(dir);
    return join(dir, `${this.cfg.apiHost}-${createHash("sha256").update(`${this.cfg.agent}\n${kid}\n${rawPublicKey(sk).toString("hex")}`).digest("hex").slice(0, 32)}.json`);
  }

  /** The ids this key already has from the log for this credit key, or null. */
  savedCoseIds(format = "cose") {
    const signer = this.coseSigner(format);
    try {
      const j = JSON.parse(readFileSync(this.coseIdsPath(signer), "utf8"));
      return j.credit_key_sha256 === this.account ? agentCoseIds(j, signer.alg) : null;
    } catch { return null; }
  }

  /**
   * Register the COSE key with the log (free, idempotent) and get the keyed
   * kid, sub and op it must sign: only the log can compute them. Cached on disk, for this
   * credit key: another account has other ids. `beforeSave` may still refuse them.
   */
  async coseIds(until, format = "cose", { fresh = false, beforeSave } = {}) {
    const saved = fresh ? null : this.savedCoseIds(format);
    if (saved) return saved;
    const signer = this.coseSigner(format);
    const { sk, kid, alg, algName } = signer;
    if (format === "dual") {
      try { await testDualKey(sk); } catch (e) { throw new FabricError(`Nothing was recorded: ${e.message}.`, { code: "dual_key_test" }); }
    }
    const ask = () => this.request("POST", "/v1/log/keys", { body: { agent: this.cfg.agent, kid, alg: algName, public_key: rawPublicKey(sk).toString("hex") }, retries: 2, until });
    const r = await ask();
    if (!r.ok) {
      const e = await this.errorFrom(r, signer);
      // How a log that does not take dual keys says so: it stops reading at 8 KiB, or names the
      // algorithms it knows. Not a 404 or 405: every log in use has this path, and its own
      // answer to an unknown path is no different from a proxy's.
      if (format === "dual" && r.status === 400 && e.code && /alg must be ed25519 or ml-dsa-65$|larger than 8192 bytes/.test(e.message)) {
        throw new FabricError("Fabric Verify does not accept records signed with both ML-DSA-65 and ML-DSA-87 yet. Nothing was recorded or charged.", { status: r.status, code: "dual_not_accepted" });
      }
      throw e;
    }
    const read = (x) => x.json().catch(() => { throw new FabricError("The answer from Fabric Verify was lost.", { retryable: true }); });
    const j = await read(r);
    const ids = agentCoseIds(j, alg);
    await beforeSave?.();
    // The ids are made with a secret of the log, so this machine cannot compute them, and a wrong
    // one would be signed into every later record. The log gives the same answer to the same
    // question (free), so it is asked twice and only an answer that stands is kept.
    const again = await ask();
    if (!again.ok) throw await this.errorFrom(again, signer);
    const second = agentCoseIds(await read(again), alg);
    if (["kid", "sub", "op"].some((k) => second[k] !== ids[k])) throw new FabricError("Fabric Verify gave two different answers about this agent's key. Nothing was recorded, charged or kept. Try again.", { code: "key_answer", retryable: true });
    writePrivate(this.coseIdsPath(signer), JSON.stringify({ ...j, credit_key_sha256: this.account }));
    return ids;
  }

  /**
   * Is a signed COSE or dual record of this credit key's account? A credit key can be replaced
   * on the same account. The log's ids tell: registering the record's own key, under the names
   * the record was signed with (free, idempotent), returns the same kid and op for the same
   * account only. Throws when the log gives no clear answer; that is never a yes.
   */
  async sameAccount({ statement, cose_hex }, format, until) {
    const cose = Buffer.from(cose_hex, "hex"), { header } = parseSign1(new Uint8Array(cose)), signed = signedIds(cose);
    const { agent, kid } = statement;
    const as = Object.assign(Object.create(this), {
      cfg: { ...this.cfg, agent, kid, dualKid: kid, coseMlDsaKid: kid, coseAlg: header.get(1) === ALG_ML_DSA_65 ? "ml-dsa-65" : "ed25519" },
    });
    const is = (ids) => ids?.kid === signed.kid && ids.op === signed.op;
    // A no from the saved answer is not enough: that one may be wrong.
    return is(as.savedCoseIds(format)) || is(await as.coseIds(until, format, { fresh: true }));
  }

  /**
   * The log refused the ids this record was signed with (see IDS_REFUSED). Ask it again. True:
   * they were wrong, so no log can have taken the record, and the right ones are saved now.
   */
  async idsWereWrong(cose, format, until) {
    const was = signedIds(cose), ids = await this.coseIds(until, format, { fresh: true });
    return ["kid", "op", "sub"].some((k) => ids[k] !== was[k]);
  }

  /**
   * The account's policy may list the key ids it accepts, or whose approvals count. If it
   * names this agent's present key id and not the dual one, a dual record would be refused, or
   * an approval not counted. Resolves to what to tell the user, or null.
   */
  async policyKeepsOlder(until) {
    const r = await this.request("GET", "/v1/governance/policy", { retries: 2, until });
    if (!r.ok) throw await this.errorFrom(r);
    const j = await r.json().catch(() => { throw new FabricError("The answer from Fabric Verify was lost.", { retryable: true }); });
    const now = this.cfg.format === "cose" ? this.coseSigner().kid : this.cfg.kid, dualKid = this.coseSigner("dual").kid;
    const lacks = (l) => Array.isArray(l) && l.includes(now) && !l.includes(dualKid);
    const where = [lacks(j?.policy?.allowed_kids) && "allowed_kids", lacks(j?.policy?.approval?.approver_kids) && "approver_kids"].filter(Boolean);
    return where.length ? `This account's governance policy names the key id "${now}" but not "${dualKid}", the key that signs with both ML-DSA-65 and ML-DSA-87. Add "${dualKid}" to ${where.join(" and ")}.` : null;
  }

  /** Say it once per data folder and key. */
  tellOnce(signer, text) {
    const told = `${this.coseIdsPath(signer)}.told`;
    if (existsSync(told)) return;
    writePrivate(told, text);
    this.notice = text;
  }

  /**
   * The format a NEW record is signed in. With FABRIC_RECORD_PQ=auto the log is asked by
   * registering the dual key. Once it took the key, this agent signs dual records only:
   * the saved registration is the memory of that. Only the log's clear "no" before then
   * leads to the older format, or a policy that does not know the dual key's id yet; any
   * other failure is an error, never a weaker record. The memory outlives a change of the
   * credit key. `required`: the log refused the older format.
   */
  async newFormat(until, { required = false } = {}) {
    const older = this.cfg.format === "cose" ? "cose" : "json";
    if (this.cfg.pq === "off") return older;
    if (this.savedCoseIds("dual")) return "dual";
    const signer = this.coseSigner("dual");
    const mayWait = this.cfg.pq === "auto" && !existsSync(this.coseIdsPath(signer));
    if (mayWait && !required && this.clock() < this.noDualUntil) return older;
    const beforeSave = mayWait ? async () => {
      const text = await this.policyKeepsOlder(until);
      if (text) throw new FabricError(`${text} Nothing was recorded or charged.`, { code: "policy_lacks_dual_key" });
    } : undefined;
    try {
      await this.coseIds(until, "dual", { beforeSave });
      return "dual";
    } catch (e) {
      if (!mayWait || required || !["dual_not_accepted", "policy_lacks_dual_key"].includes(e.code)) throw e;
      if (e.code === "policy_lacks_dual_key") this.tellOnce(signer, e.message.replace("Nothing was recorded or charged.", "Until then, records keep one signature."));
      this.noDualUntil = this.clock() + PQ_RECHECK_MS;
      return older;
    }
  }

  requireKey() {
    if (!this.cfg.creditKey) {
      throw new FabricError(`No credit key configured. Buy credit at ${BUY_URL} (the key is shown once after payment), then ${this.cfg.extension ? `enter it as the Credit key in ${EXT_SETTINGS}` : "set FABRIC_CREDIT_KEY in this server's environment"}.`, { code: "no_credit_key" });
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
      // "Paused" is an answer, not an outage: the record is not in the log, and waiting here does not help.
      if (r.status === 503 && (await r.clone().json().catch(() => null))?.error === DUAL_PAUSED) return this.hideKey(r);
      if (r.status >= 500) trace.unsure = true;
      const wait503 = Math.min(retryAfterSeconds(r.headers, 1), 10) * 1000 * (attempt + 1);
      if (r.status === 503 && attempt < retries && left() > wait503 + 1_000) {
        await this.sleep(wait503);
        continue;
      }
      return this.hideKey(r);
    }
  }

  /** What the service sends is shown, and saved with each record: never with the credit key in it, should a text repeat it. */
  hideKey(r) {
    const key = this.cfg.creditKey;
    if (key.length < 8) return r; // no real key, and it could be part of any word
    const forms = [...new Set([key, encodeURIComponent(key)])].map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const re = new RegExp(forms.join("|"), "gi"), hide = (x) => x.replace(re, "[credit key removed]");
    const walk = (x) => (typeof x === "string" ? hide(x) : Array.isArray(x) ? x.map(walk) : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [hide(k), walk(v)])) : x);
    const text = r.text.bind(r);
    r.text = async () => hide(await text());
    r.json = async () => walk(JSON.parse(await text()));
    return r;
  }

  async errorFrom(r, { kid = this.cfg.kid, file = "agent-ed25519.pem" } = {}) {
    let code, message, j = {};
    try {
      j = await r.json();
      code = clean(j.error ?? j.code, 64);
      message = clean(j.message ?? j.detail);
    } catch { /* non-JSON body */ }
    const map = {
      401: `The credit key was rejected (invalid_key). Check ${this.cfg.extension ? `the Credit key in ${EXT_SETTINGS}` : "FABRIC_CREDIT_KEY"}.`,
      402: `Not enough credit (or no key sent). Add credit with the buy_credit_link tool, or at ${BUY_URL}.`,
      403: "This account is frozen. Contact support@augmentev.com.",
      409: `Conflict with an earlier request${message ? `: ${message}` : ""}.`,
      413: "The request is too large.",
      429: "Too many requests. Wait and retry.",
      503: "Fabric Verify is temporarily unavailable.",
    };
    if (r.status === 403 && code === "governance_refused") {
      map[403] = `Refused by this account's governance policy or a halt (rule ${clean(j.rule_id, 32) || "unknown"}, reason ${clean(j.reason_code, 64) || "unknown"}). Nothing was charged or recorded.`;
      // An approval with two signatures shows the log only its entry_id, never its payload_sha256.
      if (code === "governance_refused" && j.reason_code === "approval_unknown") map[403] += " The log knows no approval by the name given. " +
        "If the approval was signed with both ML-DSA-65 and ML-DSA-87 on another machine, or by a hosted assistant, give its entry_id instead (a hosted assistant returns it as receipt.entry_sha256). " +
        `For a tool call event, know that ${ENTRY_LINK_LIMIT}`;
    }
    if (r.status === 429 && code === "daily_limit") {
      map[429] = !/agent keys/.test(message ?? "") ? `Daily limit reached. ${message ?? ""}`.trim()
        : "Daily limit on new agent keys reached: this account has registered as many as the log takes in 24 hours, so this new key cannot record yet. Nothing was recorded or charged. Keys already in use go on recording. " +
          `Try again in an hour or later: places free up bit by bit.${this.cfg.extension ? "" : " To need fewer new keys, keep FABRIC_HOME between runs. FABRIC_RECORD_PQ=off records with one signature meanwhile."}`;
    }
    if (r.status === 400 && IDS_REFUSED_RE.test(message ?? "")) code = IDS_REFUSED;
    if (r.status === 409 && /already registered with a different public key/.test(message ?? "")) {
      map[409] = `The key name "${kid}" is already bound to a different agent key (each key name belongs to one key, forever). ` +
        `Restore the original ${file} in ${this.cfg.home}, or ${this.cfg.extension ? `choose a new Assistant name in ${EXT_SETTINGS}` : `set a new FABRIC_KID such as "${this.cfg.agent}-key-2"`}.`;
    }
    if (code === DUAL_REQUIRED) {
      const min = clean(j.minimum_client, 64);
      map[r.status] = `Fabric Verify accepts only records signed with both ML-DSA-65 and ML-DSA-87${min ? ` (${min} or newer)` : ""}. This record had one signature; nothing was recorded or charged. ` +
        (this.cfg.pq === "off" ? `This version (${VERSION}) can sign both, but ${this.cfg.extension ? "that is switched off on this computer" : "FABRIC_RECORD_PQ is off: set it to auto"}.` : `This version (${VERSION}) signs new records with both.`);
    }
    if (code === DUAL_PAUSED) map[r.status] = `${(message || "Records signed with both algorithms are paused on this log; nothing was charged").replace(/[.]?$/, ".")}${this.cfg.extension ? "" : " Or set FABRIC_RECORD_PQ=off to record with one signature."}`;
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

  /** The approval a dual-signed record names: see approval.js. */
  async approvalFor(kind, ref, at, until) {
    if (!ref) return null;
    const found = await findApproval({ get: (path) => this.request("GET", path, { retries: 2, until }), fail: (r) => this.errorFrom(r), remembered: (...a) => this.ownApproval(...a), kind, ref, at });
    if (found?.mismatch) throw new FabricError(MISMATCH_TEXT, { code: "approval_mismatch" });
    if (found?.pending) throw new FabricError(PENDING_TEXT, { code: "approval_pending", retryable: true });
    return found;
  }

  /** The entry hash of an approval recorded from this machine, among these log indexes. */
  ownApproval(ref, indexes) {
    for (const i of indexes) {
      let r;
      try { r = JSON.parse(readFileSync(join(this.recordsRoot(), String(i), "record.json"), "utf8")); } catch { continue; }
      const entry = r.entry_id ?? r.receipt?.entry_sha256;
      if (r.payload_sha256 === ref && HEX64_RE.test(entry ?? "")) return entry;
    }
    return null;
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

  /** The log said this record is not in it, so an earlier count "it may be" was too careful. */
  uncountSpend(idem) {
    if (this.countedKeys.delete(idem)) this.spentMicros -= PRICE_MICROS;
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
      err.idem = retryKey;
      if (err.code === DUAL_REQUIRED || err.code === DUAL_PAUSED) {
        this.uncountSpend(countKey); // it is not in the log, whatever an earlier send left open
        if (err.code === DUAL_PAUSED && this.cfg.pq !== "off") throw withRetryKey(err, retryKey); // sent as it is, later
        rmSync(pPath, { force: true }); // recordAction may sign it in the other format
        throw err;
      }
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
    return createHash("sha256").update(JSON.stringify([format, this.account, this.cfg.agent, kid, format === "cose" ? this.cfg.coseAlg : null, kind, approvalRecord ?? null, summary])).digest("hex").slice(0, 32);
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
      const pending = this.readPending(this.pendingPath(scoped(action.format, key)), action);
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

  /**
   * Sign and append one record. Spends $0.005 of credit. `summaryFor(format)`: for a text
   * that names the signing key, and so depends on the format. `resign: false`: the caller
   * signs a refused record in the other format itself.
   */
  async recordAction(call) {
    let { summary } = call;
    const { kind, summaryFor = () => call.summary, idempotencyKey, approvalRecord, event } = call;
    this.requireKey();
    const secrets = [...new Set(SIGNED_FORMATS.flatMap((f) => findSecrets(summaryFor(f))))];
    if (secrets.length) {
      throw new FabricError(`Not recorded: the text appears to contain ${secrets.join(", ")}. Rewrite it without the secret value (name the system or document instead).`, { code: "secret_refused" });
    }
    const until = Date.now() + CALL_BUDGET_MS; // one limit for the whole call
    const actionIn = (format) => ({ kind, summary: summaryFor(format), approvalRecord, format });
    // A record signed earlier is sent again as it was, whatever format is current now.
    let format, pending = null, claim = null;
    if (idempotencyKey) {
      const held = SIGNED_FORMATS.map((f) => [f, this.readPending(this.pendingPath(scoped(f, idempotencyKey)), actionIn(f))]).find(([, p]) => p);
      for (const f of SIGNED_FORMATS) {
        const prior = this.replayDone(idempotencyKey, actionIn(f));
        if (prior) return prior;
      }
      if (held) [format, pending] = held;
    }
    for (const f of format ? [format] : SIGNED_FORMATS) {
      // The memory is a safety net: a full or unreadable disk must not stop a record.
      try { claim = this.claimLost(this.lostName(actionIn(f)), actionIn(f), idempotencyKey); } catch { /* as if nothing was lost */ }
      if (claim) { format = f; break; }
    }
    if (!format) {
      this.requireRoom(); // before the log is asked anything
      format = await this.newFormat(until);
    }
    summary = summaryFor(format);
    const name = this.lostName(actionIn(format));
    const key = idempotencyKey ?? claim?.key;
    pending ??= claim?.pending ?? null;
    try {
      const result = await this.recordActionOnce({ kind, summary, idempotencyKey: key, approvalRecord, event, pending, format, until, resign: call.resign });
      if (key) try { this.forgetLost(name, key); } catch { /* the done file covers it */ }
      if (this.notice) { result.notice = this.notice; this.notice = null; }
      return claim && !idempotencyKey ? { ...result, repeat_of_lost_call: REPEAT_NOTE } : result;
    } catch (e) {
      try {
        if (claim) renameSync(claim.path, join(this.lostDir(true), `${name}.${claim.id}.json`)); // hand it back
      } catch { /* taken back by another session, or answered */ }
      try { if (e?.retryKey) this.rememberLost(name, e.retryKey, format); } catch { /* the error still names the key */ }
      // The log does not have this record and refuses its format (see DUAL_REQUIRED): sign it
      // in the other one, under the same key. Never with less than FABRIC_RECORD_PQ allows.
      const off = this.cfg.pq === "off";
      if (call.resign === false || e?.retryKey || !(e?.code === DUAL_REQUIRED ? !off : e?.code === DUAL_PAUSED && off)) throw e;
      try { this.forgetLost(name, e.idem); } catch { /* its signed copy is gone */ }
      if (!off) await this.newFormat(until, { required: true });
      const result = await this.recordAction({ ...call, idempotencyKey: e.idem, resign: false });
      return claim && !idempotencyKey ? { ...result, repeat_of_lost_call: REPEAT_NOTE } : result;
    }
  }

  requireRoom(price = PRICE_MICROS) {
    if (this.spentMicros + this.reservedMicros + price > this.cfg.maxSpendMicros) {
      const limit = `$${(this.cfg.maxSpendMicros / 1e6).toFixed(3)}`;
      throw new FabricError(this.cfg.extension ? `Spend limit reached for this session (${limit}). A new session starts when Claude restarts. Ask the user before going on.` : `Spend limit reached for this session (${limit}, set by FABRIC_MAX_SPEND_USD). Ask the user before raising it.`, { code: "spend_limit" });
    }
  }

  async recordActionOnce({ kind, summary, idempotencyKey, approvalRecord, event, pending, format, until, resign }) {
    // Reserve before sending, so parallel calls cannot overshoot the session cap.
    // A record already counted (its answer was lost) needs no new room to be sent again.
    const counted = this.countedKeys.has(scoped(format, idempotencyKey));
    const price = counted ? 0 : PRICE_MICROS;
    this.requireRoom(price);
    this.reservedMicros += price;
    try {
      if (format !== "json") return await this.recordCose({ kind, summary, idempotencyKey, approvalRecord, event, pending, format, until, resign });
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
        throw withRetryKey(new FabricError(`The record could not be saved on this machine. Check the free space and permissions of the Fabric Verify data folder (${this.cfg.extension ? this.cfg.home : "FABRIC_HOME"}).`), idem);
      }
    } finally {
      this.reservedMicros -= price;
    }
  }

  /**
   * recordAction for a COSE record ("cose": fabric-cose-profile-v1; "dual": profile v2,
   * both signatures): the agent signs a record statement over SHA-256(salt || statement) and
   * the log stores exactly those bytes. Kept here: the salt, the JSON statement
   * (the audit pack's preimage), the summary and the COSE bytes. A retry with
   * the same idempotency key resends the same bytes (charged at most once).
   */
  async recordCose({ kind, summary, idempotencyKey, approvalRecord, event, pending, format, until, resign = true }) {
    const { sk, kid } = this.coseSigner(format);
    let pPath = idempotencyKey ? this.pendingPath(scoped(format, idempotencyKey)) : null;
    let statement, salt, cose, stated;
    if (pending) {
      // Another account does not know this record's key, and could not say that it is logged.
      if ((pending.credit_key_sha256 ?? this.account) !== this.account) {
        let same;
        // Its own code: the log's answer to this question says nothing about the record.
        try { same = await this.sameAccount(pending, format, until); } catch (e) {
          throw new FabricError(`${ACCOUNT_UNKNOWN} Try again with the same idempotency_key. Reason: ${e.message}`, { code: "account_unknown", status: e.status, retryable: e.retryable });
        }
        if (!same) throw new FabricError(OTHER_ACCOUNT, { code: "other_account" });
        pending = { ...pending, credit_key_sha256: this.account };
        writePrivate(pPath, JSON.stringify(pending));
      }
      stated = pending.approval_stated;
      ({ statement } = pending);
      salt = Buffer.from(pending.salt_hex, "hex");
      cose = Buffer.from(pending.cose_hex, "hex");
    } else {
      const ids = await this.coseIds(until, format);
      const now = new Date();
      const approval = format === "dual" ? await this.approvalFor(kind, approvalRecord, now, until) : undefined;
      stated = approval?.stated;
      ({ statement, salt, cose } = await (format === "dual" ? makeDualRecord : makeCoseRecord)(sk, ids, { agent: this.cfg.agent, kid, kind, payload: Buffer.from(summary, "utf8"), approval: approval?.signed, now }));
    }
    const idem = idempotencyKey || statement.payload_sha256.slice(0, 32);
    pPath ??= this.pendingPath(scoped(format, idem));
    if (!pending) writePrivate(pPath, JSON.stringify({ idempotency_key: idem, kind, summary, approval_record: approvalRecord, approval_stated: stated, credit_key_sha256: this.account, salt_hex: salt.toString("hex"), statement, cose_hex: cose.toString("hex") }));

    // Request field, never logged: the approval, where the record does not sign its name.
    const send = { countKey: scoped(format, idem), retryKey: idem, pPath, resent: Boolean(pending) };
    const governance = format === "dual" ? stated && { approval_record: stated } : await this.governanceOrRetry(kind, approvalRecord, until, send);
    const headers = { "idempotency-key": idem, ...(governance ? { "x-fabric-approval-record": governance.approval_record } : {}) };
    let answer;
    try { answer = await this.appendCounted(send, { raw: cose, headers, retries: 3, until }); } catch (e) {
      // `resign: false`: the caller holds the signed bytes, and signs them again itself.
      if (e?.code !== IDS_REFUSED || !resign) throw e;
      let wrong = false;
      try { wrong = await this.idsWereWrong(cose, format, until); } catch { /* no clear answer: the refusal stands, and the next call asks again */ }
      if (!wrong) throw e;
      this.uncountSpend(send.countKey);
      rmSync(pPath, { force: true });
      return this.recordCose({ kind, summary, idempotencyKey: idem, approvalRecord, event, format, until, resign: false });
    }
    const { r, reply } = answer;
    const index = reply?.ack?.ack?.leaf_index;
    const entryId = createHash("sha256").update(cose).digest("hex");
    if (!Number.isSafeInteger(index) || index < 0) throw withRetryKey(new FabricError("Unexpected reply from Fabric Verify (no leaf index)."), idem);
    if (reply?.ack?.ack?.record_id !== entryId) throw withRetryKey(new FabricError("Unexpected reply from Fabric Verify (the acknowledgement names another record)."), idem);
    const balance = Number(r.headers.get("x-fabric-credit-balance-micros"));
    try {
      const dir = this.newRecordDir(index, statement.payload_sha256);
      writePrivate(join(dir, "record.json"), JSON.stringify({
        format, index, kind, ...(event ? { event: event.event, run_id: event.runId ?? null } : {}), client_time: statement.client_time,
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
        ...(event?.event === "tool_call" && approvalRecord && signedIds(cose).approval === approvalRecord ? { approval_note: `The log checked and used the approval. It was named by its entry_id: ${ENTRY_LINK_LIMIT}` } : {}),
      };
      this.markDone(idempotencyKey, { kind, summary, approvalRecord, format }, result);
      rmSync(pPath, { force: true });
      return result;
    } catch { // the log has it, so a repeat must be able to send the same record
      throw withRetryKey(new FabricError(`The record could not be saved on this machine. Check the free space and permissions of the Fabric Verify data folder (${this.cfg.extension ? this.cfg.home : "FABRIC_HOME"}).`), idem);
    }
  }

  /**
   * Sign and append one agent event (augmentev/fabric-agent-event/v1) as the
   * record's payload. Spends $0.005 of credit. The event is kept here with its
   * salt; `record` (its payload_sha256) is what later events link to.
   */
  async recordEvent({ event, kind, body, runId, stepId, parentRecord, delegationRecord, action, idempotencyKey }) {
    // The event names the key that signs it, and the format decides which key that is.
    let built, dual;
    try {
      kind = eventKind(event, kind);
      const build = (keyId) => buildEvent({ event, agentId: this.cfg.agent, keyId, body, runId, stepId, parentRecord, delegationRecord, action });
      built = await build(this.cfg.kid);
      this.requireKey();
      // With "off", only a dual key that is already there can have signed this event before.
      const off = this.cfg.pq === "off";
      let keyId = this.cfg.kid;
      if (!off || existsSync(join(this.cfg.home, "agent-dual.json"))) {
        try { keyId = this.coseSigner("dual").kid; } catch (e) { if (!off) throw e; }
      }
      dual = await build(keyId);
    } catch (e) {
      if (e instanceof EventError) throw new FabricError(e.message, { code: "invalid_event" });
      throw e;
    }
    const approvalRecord = event === "tool_call" ? built.doc.body.approval_record : undefined;
    const res = await this.recordAction({ kind, summaryFor: (format) => (format === "dual" ? dual : built).payload, idempotencyKey, approvalRecord, event: { event, runId } });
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
      // The log holds only the hash of a COSE record's statement, so the bundle carries it.
      ...(rec.statement ? { statement: canonicalJson({ v: 1, ...rec.statement }) } : {}),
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
        const proof = await r.json().catch(() => null);
        const { dir, ours, kept } = this.proofPlace(index, proof);
        const cose = COSE_PROOF_FORMATS.includes(proof.format);
        // cose-proof names the signer from the account's audit keys. Single-signature
        // records get the older file, which every published verifier reads. Only the signer's
        // own key is kept: the verifier reads at most 256, and the others are nobody's business.
        let audit = null;
        if (cose) {
          const { dual, kid } = proofSigner(proof), known = this.knownSigner(dir, kid, ours);
          if (!kept || !known.saved) {
            const k = await this.request("GET", `/v1/log/audit-keys${dual ? "" : "?format=v1"}`, { retries: 2 });
            if (!k.ok) throw await this.errorFrom(k);
            const file = await k.json().catch(() => null), keys = (Array.isArray(file?.keys) ? file.keys : []).filter((x) => x?.kid_hex === kid);
            if (!keys.length) throw new FabricError("The key that signed this record is not among this account's audit keys.");
            if (known.publicKey && keys.some((x) => x.public_key_hex !== known.publicKey)) throw new FabricError("Fabric Verify sent another public key for this record's signer than the one saved on this machine. Nothing was saved.", { code: "proof_mismatch" });
            audit = canonicalJson({ ...file, keys });
          }
        }
        // Everything is checked before anything is written.
        if (!kept) writePrivate(join(dir, "proof.json"), JSON.stringify(proof));
        if (audit) writePrivate(join(dir, "audit-keys.json"), audit);
        return {
          status: "ready", index, format: clean(proof?.format, 64) || null, saved_to: dir,
          check_command: `augmentev-verify ${cose ? "cose-proof proof.json --pins fabric-log-v2.json --audit-keys audit-keys.json" : "log-proof proof.json --pins fabric-log-v2.json --audit agent-record.json"}`,
          ...(kept ? { kept: "The proof saved earlier is for this record and was kept. To replace it, move proof.json away and call again." } : {}),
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

  /**
   * Where the proof the log sent for `index` belongs, or an error: it must be about that index,
   * and about the record saved here under it. `kept`: a proof of the same entry is there
   * already. That one is never replaced, since only the verifier can tell which is good.
   */
  proofPlace(index, proof) {
    const no = (why) => new FabricError(`Fabric Verify sent ${why} instead of the proof of record ${index}. Nothing was saved or replaced. Try again later.`, { code: "proof_mismatch" });
    const entry = proofEntry(proof, index);
    if (!entry) throw no(proof?.leaf_index !== undefined && proof.leaf_index !== index ? "the proof of another record" : "something else");
    const root = this.recordsRoot(), saved = [String(index), ...readdirSync(root).filter((f) => f.startsWith(`${index}.conflict-`))]
      .map((f) => join(root, f)).filter((d) => existsSync(join(d, "record.json")));
    const dir = saved.length ? saved.find((d) => isProofOf(entry, join(d, "record.json"))) : this.recordDirFor(index);
    if (!dir) throw no("the proof of another record");
    let earlier = null;
    try { earlier = proofEntry(JSON.parse(readFileSync(join(dir, "proof.json"), "utf8")), index); } catch { /* none, or unreadable */ }
    const kept = earlier !== null && earlier.equals(entry);
    // Not our record, so nothing here says which of the two is right.
    if (earlier && !kept && !saved.length) throw new FabricError(`Fabric Verify sent a proof of another record than the one saved earlier for index ${index}. The saved one was kept.`, { code: "proof_mismatch" });
    return { dir, ours: saved.length > 0, kept };
  }

  /** The public key this machine knows for a proof's signer, and whether audit-keys.json has it. */
  knownSigner(dir, kid, ours) {
    const read = (f) => { try { return JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { return null; } };
    const own = ours ? read("agent-record.json")?.public_key_hex ?? null : null;
    const saved = [read("audit-keys.json")?.keys].flat().find((k) => k?.kid_hex === kid)?.public_key_hex ?? null;
    return { publicKey: own ?? saved, saved: saved !== null && (own === null || own === saved) };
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
