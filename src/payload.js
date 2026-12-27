// Record payloads with optional client details (founder decision 19 Dec 2026).
//
// Without client details the payload is the summary text itself, exactly as before,
// so old clients, old records and every published verifier are unchanged.
// With client details switched on (off by default), the payload is one line of
// canonical JSON (keys sorted, no spaces) in the format below. Either way only
// SHA-256(salt || payload) leaves the user's side for the public log; the client
// details are never sent in plain text, logged or stored by AugmentEV.
//
// Keep identical in ops/fabric/mcp/src/payload.js and ops/fabric/mcp-remote/src/payload.js.

export const PAYLOAD_FORMAT = "augmentev/fabric-record-payload/v1";
export const CLIENT_FIELDS = ["device", "os", "app"];
export const CLIENT_MAX = 80;

// Control characters, bidirectional overrides and zero-width characters are removed:
// they could make a stored payload display differently from what was hashed.
const STRIP = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;

/** Clean one reported value: NFC, invisible characters removed, spaces collapsed. Empty → null. */
export function cleanValue(v) {
  if (typeof v !== "string") return null;
  const s = v.normalize("NFC").replace(STRIP, " ").replace(/\s+/g, " ").trim();
  if (!s) return null;
  if ([...s].length > CLIENT_MAX) throw new RangeError(`each client detail must be at most ${CLIENT_MAX} characters`);
  return s;
}

/** The reported client details with only the known fields, cleaned; null if none remain. */
export function cleanClient(client) {
  if (!client || typeof client !== "object" || Array.isArray(client)) return null;
  const out = {};
  for (const k of CLIENT_FIELDS) {
    const v = cleanValue(client[k]);
    if (v) out[k] = v;
  }
  return Object.keys(out).length ? out : null;
}

const sortedJson = (v) => {
  if (Array.isArray(v)) return `[${v.map(sortedJson).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${sortedJson(v[k])}`).join(",")}}`;
  return JSON.stringify(v);
};

/**
 * The payload to fingerprint. `enabled` is the account or connection switch:
 * when false, `client` is ignored entirely and the payload is the summary.
 */
export function buildPayload(summary, client, enabled) {
  const c = enabled ? cleanClient(client) : null;
  if (!c) return { payload: summary, client: null };
  return { payload: sortedJson({ client: { ...c, as_reported: true }, format: PAYLOAD_FORMAT, summary }), client: c };
}
