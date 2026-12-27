// Refuse obvious secrets before a Fabric Verify record is sent.
// Returns the TYPES found, never the matched text, so a refusal message
// cannot itself leak the secret into the transcript.
//
// The same patterns run in the team plugin guard and the other connector. Keep in step:
// ops/fabric/team-plugin/plugins/fabric-verify/hooks/lib/secrets.mjs, ops/fabric/mcp/src/secrets.js, ops/fabric/mcp-remote/src/secrets.js.

const PATTERNS = [
  ["Fabric Verify credit key", /\bfvk_[A-Za-z0-9_-]{20,}/],
  ["private key block", /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/],
  ["OpenSSH private key", /\bb3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=]{20,}/],
  ["AWS access key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["GitHub token", /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/],
  ["Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ["Stripe secret", /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|\bwhsec_[A-Za-z0-9]{10,}/],
  ["Anthropic or OpenAI key", /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}/],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["JSON Web Token", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/],
  ["Proton Pass share link", /\bpass\.proton\.me\/s\/[A-Za-z0-9_-]{6,}/i],
  // The name may be quoted, as in JSON ("password":"..."): security review 22 Dec 2026, CL-9.
  ["password or secret assignment", /\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)['"]?\s*[:=]\s*['"]?[^\s'",;]{6,}/i],
  ["US social security number", /\b\d{3}-\d{2}-\d{4}\b/],
];

const CARD_CANDIDATE = /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/g;
const IBAN_CANDIDATE = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g;
const TOKEN_CANDIDATE = /[A-Za-z0-9_+=-]{32,}/g;

export function luhn(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// Issuer prefixes and lengths of the major card networks, so a 13-digit millisecond
// timestamp or a long run id is not mistaken for a card (same rule as the server package).
function issuerOk(d) {
  const n = d.length, p2 = Number(d.slice(0, 2)), p3 = Number(d.slice(0, 3)), p4 = Number(d.slice(0, 4)), p6 = Number(d.slice(0, 6));
  if (d[0] === "4") return n === 13 || n === 16 || n === 19; // Visa
  if ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) return n === 16; // Mastercard
  if (p2 === 34 || p2 === 37) return n === 15; // American Express
  if (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649) || (p6 >= 622126 && p6 <= 622925)) return n >= 16 && n <= 19; // Discover
  if (p4 >= 3528 && p4 <= 3589) return n >= 16 && n <= 19; // JCB
  if (p2 === 36 || p2 === 38 || p2 === 39 || (p3 >= 300 && p3 <= 305)) return n >= 14 && n <= 19; // Diners
  if (p2 === 62) return n >= 16 && n <= 19; // UnionPay
  return false;
}

// Written card numbers are grouped 4-4-4-4(-3), 4-6-5 or 4-6-4 with one kind of separator;
// "#41 1766218123456" (a counter, then a timestamp) is not a card number.
function groupingOk(m) {
  const seps = new Set(m.match(/[ -]/g) ?? []);
  if (seps.size === 0) return true;
  if (seps.size > 1) return false;
  const g = m.split(/[ -]/).map((x) => x.length).join(",");
  return /^4,6,[45]$/.test(g) || /^(?:4,){2,4}[1-4]$/.test(g);
}

function ibanValid(raw) {
  const s = raw.replace(/ /g, "");
  if (s.length < 15 || s.length > 34) return false;
  const moved = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of moved) {
    const v = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of v) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}

// A long token that mixes upper case, lower case and digits and is not hex
// (commit ids and SHA-256 fingerprints are legitimate in summaries).
function looksLikeToken(t) {
  if (/^[0-9a-f]+$/i.test(t)) return false;
  if (!/[A-Z]/.test(t) || !/[a-z]/.test(t) || !/[0-9]/.test(t)) return false;
  const counts = new Map();
  for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) { const p = n / t.length; h -= p * Math.log2(p); }
  return h >= 4.0;
}

/** Types of obvious secrets found in `text` (empty array = none). */
export function findSecrets(text) {
  const s = String(text ?? "");
  const found = new Set();
  for (const [name, re] of PATTERNS) if (re.test(s)) found.add(name);
  for (const m of s.matchAll(CARD_CANDIDATE)) {
    const digits = m[0].replace(/[ -]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && groupingOk(m[0]) && issuerOk(digits) && luhn(digits)) {
      found.add("payment card number");
      break;
    }
  }
  for (const m of s.matchAll(IBAN_CANDIDATE)) if (ibanValid(m[0])) { found.add("bank account number (IBAN)"); break; }
  for (const m of s.matchAll(TOKEN_CANDIDATE)) if (looksLikeToken(m[0])) { found.add("long random token"); break; }
  return [...found];
}

/** Every string inside a tool input, flattened (summary, body fields, action arguments). */
export function stringsIn(value, out = [], depth = 0) {
  if (depth > 8 || out.length > 2000) return out;
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) stringsIn(v, out, depth + 1);
  else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      // A name with its text value, on one line, so `{"password": "..."}` reads as
      // "password: ..." to the patterns above (CL-9); then the value's own strings.
      out.push(typeof v === "string" ? `${k}: ${v}` : k);
      stringsIn(v, out, depth + 1);
    }
  }
  return out;
}
