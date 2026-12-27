// fabric-cose-profile-v1 record statements (contract section 1), for connectors.
// Pure: deterministic CBOR (RFC 8949 section 4.2.1) and COSE_Sign1 assembly only.
// No keys and no hashing here; the caller signs the Sig_structure and hashes the
// preimage. This file is identical in ops/fabric/mcp and ops/fabric/mcp-remote.
//
// A record statement is a tagged COSE_Sign1 (tag 18) with an empty unprotected
// header, a 32-byte payload (SHA-256 of the preimage) and this protected header:
//   {1: alg, 4: kid, 15: {1: iss, 2: sub, -70030: {pv, op, [seq], kind, signer, assurance}},
//    258: -16, 259: preimage content type}
// The keyed ids (kid, sub, op) come from the log's key registration, because only
// the log holds the tenant secret they are keyed with.

export const PROFILE = "tag:augmentev.com,2026:fabric-cose/v1";
export const ALG_ED25519 = -19;
export const ALG_ML_DSA_65 = -49;
export const CT_SALTED = "application/vnd.augmentev.fabric-salted-statement";
export const COSE_MEDIA_TYPE = "application/cose";
export const MAX_STATEMENT = 8192;
const HASH_SHA256 = -16;
const C_FABRIC = -70030;
const HEX64 = /^[0-9a-f]{64}$/;
const PRINTABLE = /^[\x21-\x7e]{1,256}$/;
const MAX_SEQ = 2 ** 53 - 1;
const KINDS = new Set([
  "tool_call", "model_output", "message_sent", "data_read", "data_write", "file_write",
  "payment", "approval", "decision", "credential_use", "deployment", "other",
  "key_statement", "proxy_policy",
]);

const utf8 = new TextEncoder();

export const toHex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
export const fromHex = (s) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function head(major, n) {
  const m = major << 5;
  if (typeof n === "number") {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error("CBOR length or value out of range");
    if (n < 24) return Uint8Array.of(m | n);
    if (n < 0x100) return Uint8Array.of(m | 24, n);
    if (n < 0x10000) return Uint8Array.of(m | 25, n >> 8, n & 0xff);
    if (n < 0x100000000) return Uint8Array.of(m | 26, n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
    n = BigInt(n);
  }
  const b = new Uint8Array(9);
  b[0] = m | 27;
  new DataView(b.buffer).setBigUint64(1, n);
  return b;
}

function cmpBytes(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/** A CBOR tag (e.g. 18 for COSE_Sign1). */
export class Tag {
  constructor(tag, value) { this.tag = tag; this.value = value; }
}

/**
 * Deterministic CBOR. Integers are JS safe integers, text is a string, bytes are a
 * Uint8Array, maps are Map objects (keys sorted by their encoding here), null is null.
 */
export function cbor(v) {
  if (v === null) return Uint8Array.of(0xf6);
  if (typeof v === "boolean") return Uint8Array.of(v ? 0xf5 : 0xf4);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("CBOR: only safe integers");
    return v >= 0 ? head(0, v) : head(1, -1 - v);
  }
  if (typeof v === "string") { const b = utf8.encode(v); return concat([head(3, b.length), b]); }
  if (v instanceof Uint8Array) return concat([head(2, v.length), v]);
  if (Array.isArray(v)) return concat([head(4, v.length), ...v.map(cbor)]);
  if (v instanceof Map) {
    const pairs = [...v].map(([k, x]) => [cbor(k), cbor(x)]).sort((a, b) => cmpBytes(a[0], b[0]));
    for (let i = 1; i < pairs.length; i++) if (cmpBytes(pairs[i - 1][0], pairs[i][0]) === 0) throw new Error("CBOR: duplicate map key");
    return concat([head(5, pairs.length), ...pairs.flat()]);
  }
  if (v instanceof Tag) return concat([head(6, v.tag), cbor(v.value)]);
  throw new Error("CBOR: unsupported value");
}

/**
 * The protected header of a record statement. `ids` = { kid (hex), sub, op, iss, signer }
 * as the log's key registration returned them.
 */
export function recordProtected({ alg, ids, kind, seq, contentType = CT_SALTED }) {
  if (alg !== ALG_ED25519 && alg !== ALG_ML_DSA_65) throw new Error("alg must be -19 or -49");
  if (!HEX64.test(ids?.kid ?? "") || !HEX64.test(ids?.sub ?? "") || !HEX64.test(ids?.op ?? "")) throw new Error("kid, sub and op must be 64 lowercase hex characters");
  if (!PRINTABLE.test(ids.iss ?? "")) throw new Error("iss must be printable ASCII");
  if (ids.signer !== "agent" && ids.signer !== "intermediary") throw new Error("signer must be agent or intermediary");
  if (ids.signer === "agent" && (ids.iss !== ids.sub || contentType !== CT_SALTED)) throw new Error("agent mode: iss = sub and a salted-statement preimage");
  if (ids.signer === "intermediary" && !ids.iss.startsWith("intermediary:")) throw new Error("intermediary mode: iss starts with intermediary:");
  if (!KINDS.has(kind)) throw new Error("unknown kind");
  const claim = new Map([["pv", 1], ["op", ids.op], ["kind", kind], ["signer", ids.signer], ["assurance", null]]);
  if (seq !== undefined && seq !== null) {
    if (!Number.isSafeInteger(seq) || seq < 1 || seq > MAX_SEQ) throw new Error("seq out of range");
    claim.set("seq", seq);
  }
  return cbor(new Map([
    [1, alg],
    [4, fromHex(ids.kid)],
    [15, new Map([[1, ids.iss], [2, ids.sub], [C_FABRIC, claim]])],
    [258, HASH_SHA256],
    [259, contentType],
  ]));
}

/** Bytes to sign: ["Signature1", protected, h'' (external_aad), payload]. */
export function sigStructure(protectedBytes, payload) {
  return cbor(["Signature1", protectedBytes, new Uint8Array(0), payload]);
}

/** The tagged COSE_Sign1, unprotected header {}. */
export function assemble(protectedBytes, payload, signature) {
  const out = cbor(new Tag(18, [protectedBytes, new Map(), payload, signature]));
  if (out.length > MAX_STATEMENT) throw new Error("record statement exceeds 8192 bytes");
  return out;
}

/**
 * Build and sign one record statement. `payload` is the 32-byte P1 digest
 * SHA-256(salt || RFC 8785 statement); `sign(bytes)` returns the raw signature
 * (Ed25519, or ML-DSA-65 with the EMPTY context).
 */
export async function signRecord({ alg, ids, kind, seq, payload, sign }) {
  if (!(payload instanceof Uint8Array) || payload.length !== 32) throw new Error("payload must be 32 bytes");
  const prot = recordProtected({ alg, ids, kind, seq });
  const sig = await sign(sigStructure(prot, payload));
  return assemble(prot, payload, sig);
}

/** The preimage the payload hashes: salt || RFC 8785 statement (ASCII fields, keys sorted). */
export function saltedPreimage(salt, statement) {
  const canon = JSON.stringify(Object.fromEntries(Object.keys(statement).sort().map((k) => [k, statement[k]])));
  return concat([salt, utf8.encode(canon)]);
}

/**
 * Strict CBOR decoder for the shapes a record statement uses (unsigned and
 * negative ints, byte and text strings, arrays, maps, tags, null, booleans).
 * Definite lengths only; the whole input must be consumed. Maps come back as
 * Map, bytes as Uint8Array, tags as Tag.
 */
export function decodeCbor(bytes) {
  let i = 0;
  const need = (n) => { if (i + n > bytes.length) throw new Error("CBOR: truncated"); };
  const arg = (info) => {
    if (info < 24) return info;
    const n = { 24: 1, 25: 2, 26: 4, 27: 8 }[info];
    if (!n) throw new Error("CBOR: unsupported length");
    need(n);
    let v = 0;
    for (let k = 0; k < n; k++) v = v * 256 + bytes[i++];
    if (!Number.isSafeInteger(v)) throw new Error("CBOR: integer too large");
    return v;
  };
  const item = (depth) => {
    if (depth > 32) throw new Error("CBOR: nested too deeply");
    need(1);
    const b = bytes[i++], major = b >> 5, info = b & 31;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new Error("CBOR: unsupported simple value");
    }
    const n = arg(info);
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: need(n); return bytes.slice(i, (i += n));
      case 3: { need(n); const s = new TextDecoder("utf-8", { fatal: true }).decode(bytes.slice(i, (i += n))); return s; }
      case 4: { const a = []; for (let k = 0; k < n; k++) a.push(item(depth + 1)); return a; }
      case 5: { const m = new Map(); for (let k = 0; k < n; k++) { const key = item(depth + 1); if (m.has(key)) throw new Error("CBOR: duplicate map key"); m.set(key, item(depth + 1)); } return m; }
      case 6: return new Tag(n, item(depth + 1));
      default: throw new Error("CBOR: unsupported major type");
    }
  };
  const v = item(0);
  if (i !== bytes.length) throw new Error("CBOR: trailing bytes");
  return v;
}

/**
 * A tagged COSE_Sign1 record statement split into its parts: the protected
 * header bytes and their decoded map, the payload and the signature.
 */
export function parseSign1(bytes) {
  const t = decodeCbor(bytes);
  if (!(t instanceof Tag) || t.tag !== 18 || !Array.isArray(t.value) || t.value.length !== 4) throw new Error("not a tagged COSE_Sign1");
  const [protectedBytes, , payload, signature] = t.value;
  if (!(protectedBytes instanceof Uint8Array) || !(payload instanceof Uint8Array) || !(signature instanceof Uint8Array)) throw new Error("COSE_Sign1 parts must be byte strings");
  const header = decodeCbor(protectedBytes);
  if (!(header instanceof Map)) throw new Error("protected header is not a map");
  return { protectedBytes, header, payload, signature };
}
