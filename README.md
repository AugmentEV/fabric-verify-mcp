# Fabric Verify MCP server

Give your AI agent a tamper-evident record of what it did.

Each time the agent records an action, this server signs a short record **on your machine, with the agent's own key**, and adds it to the Fabric Verify public log. Later you get a **proof** that anyone can check offline, without trusting you or us.

A proof shows that **this exact record existed, unchanged, by a certain time.** It does not show that what the record describes is true.

Your text stays with you. Each record sends a salted fingerprint of it, plus the signature. **Action details stay private. The public log holds only a salted fingerprint, the action kind and time, and coded identifiers that only you, or an auditor you give an audit pack to, can link to your agents.** You cannot edit or delete a record once it is logged. Records made before 9 November 2026 were in an earlier log that we retired and can no longer be fetched. AugmentEV keeps the agent name, key name and public key in an erasable store so they can go into your audit packs, so never put personal data in `FABRIC_AGENT` or `FABRIC_KID`.

## Price

| Tool | Cost |
|---|---|
| `record_action`, `record_event` | $0.005 per record, from prepaid credit |
| `get_proof`, `check_balance`, `buy_credit_link`, `export_events` | free |

Buy credit by card at <https://augmentev.com/pricing#buy>. Your credit key (`fvk_…`) is shown once after payment, so save it in a password manager.

## Install

You need Node.js 20 or later. Add this to your MCP client's configuration:

```json
{
  "mcpServers": {
    "fabric-verify": {
      "command": "npx",
      "args": ["-y", "@augmentev/fabric-verify-mcp"],
      "env": {
        "FABRIC_CREDIT_KEY": "fvk_...",
        "FABRIC_AGENT": "my-agent"
      }
    }
  }
}
```

In Claude Code:

```bash
claude mcp add fabric-verify --env FABRIC_CREDIT_KEY=fvk_... --env FABRIC_AGENT=my-agent -- npx -y @augmentev/fabric-verify-mcp
```

## Remote connector

The Cursor plugin (`.cursor-plugin/plugin.json` and `mcp.json`) and the Gemini CLI extension (`gemini-extension.json`) in this repository don't run this package. They connect to the hosted server at `https://mcp.augmentev.com/mcp`, the address chat apps use as a custom connector. There is nothing to install.

When an app connects, it sends you to a sign-in page where you enter your credit key, a name for the assistant and a daily spending limit ($0.50 to $20). The app gets an access token, not your key.

The remote connector has four tools: `record_action`, `record_event`, `get_proof` and `check_balance`. Records made through it are signed by a key AugmentEV hosts for your account and are labelled "augmentev-hosted"; only this connector can make records with that label. For records signed by a key only your agent holds, use the package above.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `FABRIC_CREDIT_KEY` | (required) | Your credit key. Keep it secret. |
| `FABRIC_AGENT` | `mcp-agent` | A stable name for this agent (printable ASCII, no spaces). |
| `FABRIC_KID` | `<agent>-key-1` | A name for the agent's signing key. Change it when you rotate the key. |
| `FABRIC_HOME` | `~/.fabric-verify` | Where the agent key and your records are kept (private to your user). |
| `FABRIC_MAX_SPEND_USD` | `1` | The most this server may spend in one session. |
| `FABRIC_CLIENT_DETAILS` | off | The one privacy switch. `on` adds this machine's device or chip, operating system and version, and the app's name and version, **as reported**, inside each record's salted fingerprint (never the host name or user name; never in plain text on the public log). Off by default. |
| `FABRIC_RECORD_FORMAT` | `json` | `json` (the default) sends the signed JSON statement, which every published verifier checks. `cose` (opt-in) signs each record as a COSE record statement instead, once the log accepts COSE records; check those with verifier 0.7.0 or later. The log accepts both formats side by side. |
| `FABRIC_RECORD_PQ` | `auto` | Records signed with both ML-DSA-65 and ML-DSA-87 (check them with verifier 0.12.0 or later). `auto`: as soon as the log accepts them, and from then on nothing less. `require`: no new record with less, from the start (a record signed earlier is still sent again as it was). `off`: `FABRIC_RECORD_FORMAT` decides. See "Dual-signed records" below. |
| `FABRIC_COSE_ALG` | `ed25519` | With `cose`: `ed25519`, using the agent key above, or `ml-dsa-65`, using a separate key `FABRIC_HOME/agent-cose-mldsa65.pem` (needs Node.js 24.7 or later). |
| `FABRIC_COSE_MLDSA_KID` | `<agent>-cose-mldsa65-1` | With `ml-dsa-65`: the name of that separate key. It must differ from `FABRIC_KID`. |

## Tools

- **`record_action`** (`kind`, `summary`, optional `idempotency_key`, optional `approval_record`, optional `client`): signs and logs one record, then returns its log index. `client` (`device`, `os`, `app`, each at most 80 characters, as reported) is used only when `FABRIC_CLIENT_DETAILS=on`; this machine fills any field you leave out. The record's payload is then one line of canonical JSON (`augmentev/fabric-record-payload/v1`: `client`, `format`, `summary`), returned as `payload`; check it with `--summary` exactly like a plain summary. A text that looks like it contains a secret (key, token, password, card or bank number) is refused before signing. The summary and its salt are saved under `FABRIC_HOME/records/<api host>/<index>/`, so you can later show what the record was about. If an answer is lost, the error names the `idempotency_key` to use. Call again with that key and the same `kind` and `summary`: the exact same signed record is resent and charged at most once. The exact same call without the key, within an hour, is treated the same way, and the result says so. For a new, separate action that happens to be identical, pass a new `idempotency_key`.
- **`record_event`** (`event`, `body`, optional `action`, `run_id`, `step_id`, `parent_record`, `delegation_record`, `kind`, `idempotency_key`): signs and logs one structured agent event: a tool call, its result, an approval, a delegation, a policy decision, a halt and so on (format `augmentev/fabric-agent-event/v1`). Same price as `record_action`. The event is the record's payload and stays on this machine. It returns `record`, which later events link to. For a tool call, pass `action` (tool, server, arguments), and pass the same `action` when recording its approval, so both name the same action. If your account's governance policy requires approval for tool calls, set `body.approval_record` and the approval is presented to the log, which uses it once. A tool result is signed as kind `other`, so that rule does not also gate results.
- **`export_events`** (`run_id` or `indices`): bundles events recorded from this machine, with their proofs, into one file that anyone can check offline with `augmentev-verify agent-events`. Free. Fetch the proofs first. The bundle shows that its events were logged unchanged and that every link points to an earlier event of the right type. It does not show that the bundle holds every event, or that a described tool result is true. Events recorded on another machine (another agent's approval, say) are in that machine's bundle; merge records in log order to check them together.
- **`get_proof`** (`index`, optional `wait_seconds` up to 45): fetches the proof and saves it next to the record. Proofs are usually ready a few minutes after recording.
- **`check_balance`**: shows your remaining credit and this session's spend.
- **`buy_credit_link`** (`amount_usd`: 25, 50, 100 or 500): returns a card checkout link for a person to open. This tool charges nothing.

## Changes in 0.2.9

- **Two signatures:** records can be signed with both ML-DSA-65 and ML-DSA-87, as soon as the log accepts them. Checking them needs verifier 0.12.0 or later. See "Dual-signed records" below and `FABRIC_RECORD_PQ`.
- `get_proof` saves only the key that signed the record in `audit-keys.json`, not your account's whole list.
- `export_events` now works for COSE and dual-signed events too: the file carries each record's signed statement.
- Another credit key: this package registers its keys again for that account. If a COSE or dual-signed record was sent under the earlier credit key and got no answer, repeat the call with its `idempotency_key`. On the same account (the credit key was replaced), the same signed record is sent again, charged at most once. On another account it is refused and waits for the earlier credit key. Without the `idempotency_key`, a repeat under another credit key is a new record with its own charge.
- The approval a record names is checked against the log's answer before anything is signed. If the log does not know an approval by the name given, the error says what to give instead.
- `get_proof` saves a proof only if it is about the record you asked for. A proof of another record is refused, and a good proof saved earlier is never replaced. To fetch a new one, move `proof.json` away first.
- The log's answer about a key is asked for twice and kept only if both answers agree. If the log later refuses saved key ids as wrong, this package asks again and signs the record again with the right ones, under the same `idempotency_key`.
- Key files are created in one step, so several first starts at once all work. Private key files that a killed start left behind are removed.
- If a text from the service repeats your credit key, the key is taken out before the text is shown or saved.

## Changes in 0.2.8

- **Safe repeat without the key:** when the answer to a record is lost, repeating the exact same call within an hour sends that same record again, charged at most once, even if the retry key is left out. The result says it was a repeat. A reworded call is a new record. For a new, separate action that happens to be identical, pass a new `idempotency_key`.
- If a record was logged but could not be saved on this machine, the error now names the key to retry with, so a retry is not charged twice.
- Several sessions can share one data folder safely when answers are lost.
- There is no 0.2.7 on npm: the package and the desktop extension now share one version number.

## Changes in 0.2.6

- **Safe retry:** when the answer to a record is lost, the error names the key that sends the same signed record again, charged at most once. Without that key, a repeat could be recorded and charged twice.
- A record whose answer was lost counts toward the session's spend limit, and sending it again needs no extra room.
- One 20-second limit covers the whole call.
- The secret filter also reads names in quotes, as in JSON (`"password": "..."`).

## Check a proof

Download the verifier and the published log keys from <https://augmentev.com/verify>, then run this in the record's folder:

```bash
augmentev-verify log-proof proof.json --pins fabric-log-v2.json --audit agent-record.json
```

That is for a JSON record. For a COSE or dual-signed record, `get_proof` also saves `audit-keys.json` (your account's public keys and key names; keep it private), and the command is:

```bash
augmentev-verify cose-proof proof.json --pins fabric-log-v2.json --audit-keys audit-keys.json
```

`get_proof` names the right command for each record.

## Dual-signed records

With `FABRIC_RECORD_PQ=auto`, this package asks the log once whether it takes records signed with both ML-DSA-65 and ML-DSA-87, by registering a second key. Every new record then carries both signatures, and both must verify.

- **Never a weaker record by accident.** Only the log's clear "no" leads to the older format, and it is asked again after ten minutes. No answer or any error means no record. Once the log took the key, this agent signs nothing less, also after a restart. If the log stops taking such records, calls fail and say so; set `FABRIC_RECORD_PQ=off` to go back to one signature on purpose. A new credit key does not change this.
- **A record already signed is sent again as it was**, whatever the setting says now. The exceptions are two clear answers from the log that it does not have the record: it takes only two signatures (then the record is signed again with both), or such records are paused (then, with `off` only, it is signed again with one). Both keep the same idempotency key, so it is charged at most once.
- **Key:** `FABRIC_HOME/agent-dual.json` holds two random seeds, readable by your user only. Its name at the log is `<FABRIC_KID>-pq-` and 12 characters derived from the key; `agent-record.json` beside each saved record shows it. It signs and checks a test record on this machine before it is registered. If your account's governance policy lists the older key id in `allowed_kids` or `approver_kids` but not this one, `auto` keeps one signature and tells you once which id to add. It looks again after ten minutes.
- **Approvals:** if the account's policy takes signed links, the record names its approval under its signatures. An approval recorded from this data folder is found by its `record` (`payload_sha256`). A COSE or dual-signed approval does not show that name in the log, so for one from another machine or a hosted assistant, give its `entry_id` (a hosted assistant returns it as `receipt.entry_sha256`). The log checks it and uses it once, as always. An approval without a proof yet may need a few minutes.
- **Approvals in event bundles:** verifier 0.12.0 and earlier find an event's approval by its `record` only. If `body.approval_record` is an `entry_id`, the record itself is valid, but `agent-events` reports `FLOG_EVENT_LINK`. To have that link checked with them, record the approval and the tool call from the same data folder and give the `record`.
- **Checking** needs verifier 0.12.0 or later, also for `agent-events`. Earlier verifiers refuse these records as an unknown format.
- **Several machines with one agent key:** copies of `agent-ed25519.pem` keep working. Each machine makes its own second key, with its own name at the log. If your governance policy lists key ids, add the one of each machine.
- **Daily limit on new keys:** each empty `FABRIC_HOME` makes a new key, and the log takes at most 500 new agent keys in any 24 hours per account. After that a new machine cannot record with both signatures and says "Daily limit on new agent keys reached"; keys already in use go on. With more fresh runners than that, keep `FABRIC_HOME` between runs. Until places free up, `FABRIC_RECORD_PQ=off` records with one signature.
- **Going back to an older version:** first repeat every call that failed, with its `idempotency_key`, while this version is still installed. Version 0.2.8 and earlier do not know these records. If you repeat such a call there **without its key, it is recorded and charged a second time**. With the key, the older version answers that it conflicts with an earlier request, and nothing is charged.
- **Library:** `src/noble-ml-dsa.js` carries `@noble/post-quantum` 0.7.1. Its authors state it has had no independent audit.

## Pin the version

For production agents, pin an exact version, such as `npx -y @augmentev/fabric-verify-mcp@0.2.9`, and update deliberately. The package ships a lockfile (`npm-shrinkwrap.json`) so its dependencies are fixed too.

## Keep your agent key

The agent key is `FABRIC_HOME/agent-ed25519.pem`, and for dual-signed records `FABRIC_HOME/agent-dual.json`. Back both up, and keep the first for the proofs of earlier records. Each key name (`FABRIC_KID`) belongs to one key for good. If you lose the key, set a new `FABRIC_KID`.

## Support

support@augmentev.com

## Licence

Apache-2.0. "Fabric Verify" and "AugmentEV" are trademarks of AugmentEV Inc.; the licence grants no rights to them.
