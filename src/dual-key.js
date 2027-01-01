// A dual key: an ML-DSA-65 and an ML-DSA-87 key pair from two 32-byte seeds, in plain
// JavaScript (neither the Workers runtime nor every Node has native ML-DSA).
// This file is identical in ops/fabric/mcp and ops/fabric/mcp-remote.
import { fromHex, signDualRecord, toHex, verifyDualRecord } from "./cose.js";
import { ml_dsa65, ml_dsa87 } from "./noble-ml-dsa.js";

// Signing is deterministic, so the same record always has the same bytes: the hosted
// connector keeps no record and rebuilds it for a repeat.
const DETERMINISTIC = { extraEntropy: false };

/** Zeroes both seeds. The public key is pk65 || pk87. */
export function dualKeyFromSeeds(seed65, seed87) {
  if (seed65?.length !== 32 || seed87?.length !== 32) throw new Error("a dual key needs two 32-byte seeds");
  if (toHex(seed65) === toHex(seed87)) throw new Error("the two seeds must differ");
  const k65 = ml_dsa65.keygen(seed65), k87 = ml_dsa87.keygen(seed87);
  seed65.fill(0);
  seed87.fill(0);
  return {
    publicKeyHex: toHex(k65.publicKey) + toHex(k87.publicKey),
    sign65: (m) => ml_dsa65.sign(m, k65.secretKey, DETERMINISTIC),
    sign87: (m) => ml_dsa87.sign(m, k87.secretKey, DETERMINISTIC),
  };
}

export const signDual = (key, { ids, kind, seq, approval, payload }) => signDualRecord({ ids, kind, seq, approval, payload, sign65: key.sign65, sign87: key.sign87 });

/** Both signatures of a dual-signed record. Returns { kid, payload }, or null. */
export const checkDual = (bytes, publicKey) => verifyDualRecord(bytes, publicKey, {
  verify65: (sig, m, pk) => ml_dsa65.verify(sig, m, pk),
  verify87: (sig, m, pk) => ml_dsa87.verify(sig, m, pk),
});

/**
 * Sign and check a test record with this key, before it is registered: a key that cannot
 * be used must not be bound to a key name for good. The record names no real key or
 * account and goes nowhere.
 */
export async function testDualKey(key) {
  const zero = "0".repeat(64), payload = new Uint8Array(32);
  let ok = null;
  try { ok = await checkDual(signDual(key, { ids: { kid: zero, sub: zero, op: zero, iss: zero, signer: "agent" }, kind: "other", payload }), fromHex(key.publicKeyHex)); } catch { /* as a failed check */ }
  if (!ok) throw new Error("the dual key failed its own test on this machine");
}
