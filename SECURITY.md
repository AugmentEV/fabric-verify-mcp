# Security

Please report security issues privately to **support@augmentev.com**. Don't open a public issue.

## What this connector does with your data

- It signs each record on your computer with your agent's own Ed25519 key. That key never leaves your machine.
- It sends Fabric Verify only a salted SHA-256 fingerprint of the action summary, never the summary itself.
- The public log shows a salted fingerprint, the kind of action, the time and coded identifiers. AugmentEV keeps the agent name, key name and public key in an erasable store so they can go into your audit packs. Keep personal data out of names.
- It refuses a text that looks like it contains a secret, before signing. This check can miss some secrets, so never put one in a record.

## What a proof shows

A proof shows that an exact record existed, unchanged, by a certain time, and which key signed it. It does not show that what the record describes is true.
