# ShieldLens — See what a private payment hides

![ShieldLens](assets/og-1200x630.png)

**BNB Chain Privacy Hackathon · AnomaPay track ("Onchain Privacy Made Easy")**

Paying onchain shouldn't publish your payroll. ShieldLens is an interactive
explainer + onboarding tool that lets anyone *see* what an
[AnomaPay](https://docs.anoma.net/anoma-pay-introduction) shielded payment
hides, what it doesn't, and how selective disclosure keeps it auditable —
with a <1-minute guided tour, no wallet and no funds at risk.

### ▶ [Live demo](https://wwh001217.github.io/shieldlens-anomapay/) · 🎬 [Video pitch](https://youtu.be/eJnctdRlKkA) · 💻 [Code](https://github.com/wwh001217/shieldlens-anomapay)

[![ShieldLens video pitch](assets/video-thumbnail-1280x720.png)](https://youtu.be/eJnctdRlKkA)

**What makes ShieldLens different from a slide-deck explainer:**

- **Real Pay Addresses, generated in your browser** — same derivation as
  the official SDK's `createUserKeyring()`, zero dependencies, and
  **cross-validated both ways against `@anomaorg/anoma-app-sdk` 2.0.1 in
  CI**: browser-generated addresses must be accepted by the SDK, decode
  to identical public keys, and re-encode byte-for-byte (and vice versa).
- **Stricter validation than the SDK:** `isStrictlyValidPayAddress`
  requires all three embedded keys to be real secp256k1 points, so a
  crafted address with garbage keys and a correct CRC32 — which the SDK's
  length+CRC check accepts — is flagged "do not pay".
- **61 tests** (unit + seeded property/fuzz, 99.64% line coverage across
  the four modules), run in CI on every push.
- **Honest labelling throughout:** every feature is marked simulation vs
  real, with trust boundaries and [what this is not](#what-this-is-not)
  stated up front, not buried.

## Why this exists (real user value)

- **Teams / DAOs paying contributors:** on a public chain every salary is
  visible to colleagues and competitors, forever.
- **People sending gifts:** the amount becomes a public signal to anyone
  watching the wallet.
- **AI agents paying for data/compute:** public payouts leak strategy,
  suppliers and spend to competitors.

AnomaPay's shielded pool solves this — but most users can't picture *what*
is hidden and *who can still see what*. ShieldLens makes that tangible,
which is the first step to adoption.

## What you can do in the demo

1. **▶ Guided tour (<1 min)**, or pick a scenario yourself — team payroll,
   private gift, AI-agent payout. Rows are editable; add people or
   **import a payroll CSV** (`recipient,amount,memo` per line).
2. **Flip between three views of the same payment:**
   - 👁️ *Public observer* — only SHA-256 commitments; no names, amounts, memos.
   - 📩 *Recipient* — each person sees only their own payment, never a
     colleague's salary.
   - 🧾 *Auditor* — selective disclosure: reveal one payment's salt, verify
     it against the commitment, export an **Ed25519-signed** JSON disclosure
     receipt (WebCrypto; ECDSA P-256 fallback, labelled) — and **verify
     receipts others send you**, signature and issuer fingerprint included.
     Edit the amount and verification fails; the commitment catches
     tampering, the signature catches re-issuing. A signature proves who
     issued a receipt only if the fingerprint was checked out of band.
3. **Create a payment request link** from a strictly validated Pay
   Address. Amount/memo/address ride in the URL *fragment* (`#…`), which
   browsers never send to a server — request details stay out of server
   logs. Opening a link pre-fills and re-validates the address (a crafted
   off-curve address gets a "do not pay" warning); it never moves funds.
4. **Generate a real AnomaPay Pay Address in your browser** — 135 bytes
   (authority / discovery / encryption public keys + nullifier-key
   commitment + CRC32), base58-encoded to 184 characters. Validate or
   dissect any Pay Address segment-by-segment; tamper one character and
   the checksum rejects it.
5. **Read the honest trust boundaries** — shield/unshield boundary addresses
   are visible; the proving service sees submitted witness metadata but
   cannot steal funds; the indexer trade-off (your discovery *private* key is registered with
   it, per AnomaPay docs) and the leaks
   shielded payments *can't* hide (timing/amount correlation, address
   reuse, counterparty, network metadata) are stated, not buried.

Depth beyond the basics, each labelled simulation vs real:

- **Conservation (ARM delta):** the observer view explains the public
  trio — nullifiers, commitments, and a delta proving inputs − outputs
  = 0 per asset without revealing amounts (schematic here; Pedersen
  commitments in the real resource machine) — plus why the *effective*
  anonymity set grows with pool size and time shielded.
- **Witness data flow:** proving is zero-knowledge to the verifier, but
  the prover holds the witness. The trust section traces
  browser → transaction/proving service (sees metadata, cannot steal)
  → chain (nullifiers/commitments/proof only).
- **Disclosure tiers:** single-payment receipt vs incoming/full viewing
  keys (permanent, irrevocable) vs spending key (never) — disclose
  narrowly, in the spirit of Zcash ZIP 311. AnomaPay has no native
  viewing-key disclosure surface today; receipts fill that gap.
- **Enterprise payroll checks** (`payroll-check.js`, unit-tested):
  live duplicate-row double-pay warnings and exact per-asset batch
  totals for budget reconciliation. The page also explains role
  separation (preparer ≠ approver) and "privacy ≠ tax exemption"
  (guidance text, not code).
- **Quantified behaviour leaks:** Railgun pool measurements
  (arXiv:2606.25926) linked 17.65% of withdrawals to deposits via
  timing/amount/graph heuristics — behaviour breaks before cryptography.

## Architecture

Five static files, no build step, no backend, **zero network requests**
(the page makes no `fetch`/XHR/WebSocket calls; everything below runs in
the tab). The four JS modules are plain scripts with no dependencies, so
the same files are unit-tested in Node and loaded by `index.html`.

```mermaid
flowchart TD
    subgraph Browser tab (nothing leaves it)
        UI["index.html — guided tour, scenarios,<br/>three views, trust-boundary copy"]
        PA["pay-address.js — secp256k1 key derivation,<br/>Pay Address encode / validate / dissect"]
        SR["signed-receipt.js — Ed25519 disclosure<br/>receipts (WebCrypto, P-256 fallback)"]
        PL["payment-link.js — request links,<br/>amount/memo/address in URL fragment"]
        PC["payroll-check.js — CSV import,<br/>duplicate-pay warnings, batch totals"]
        UI --> PA & SR & PL & PC
        PL --> PA
    end
    subgraph CI / Node only (not shipped to the page)
        T["tests/*.test.mjs — 61 tests,<br/>property/fuzz included"]
        SDK["sdk/pay-address-demo.mjs —<br/>@anomaorg/anoma-app-sdk 2.0.1"]
        T --> PA & SR & PL & PC
        T -. "cross-validation:<br/>identical keys, byte-for-byte" .-> SDK
    end
```

Data flow for the headline feature: random 32 bytes →
`HMAC-SHA256(random32, "")` per key → compressed secp256k1 public keys
(authority / discovery / encryption) + SHA-256 nullifier-key commitment
+ CRC32 → 135-byte payload → base58 (184 chars). Private keys live only
in tab memory and are overwritten after use (best-effort; JS cannot
guarantee erasure).

## Threat model

**Assets:** the privacy of who was paid how much; the integrity of a
disclosure (an auditor must not be fooled); the safety of a payer who
copies a Pay Address from an untrusted source.

**Adversaries and what stops them here:**

- *Curious observer / competitor* scanning a public chain: in real
  AnomaPay they see nullifiers, commitments and proofs only; the demo's
  observer view simulates exactly that surface (SHA-256 commitments, no
  names/amounts/memos).
- *Tamperer* editing a disclosed amount or re-issuing a receipt: the
  commitment check catches amount edits; the Ed25519 signature catches
  re-issuing — but a signature proves *who issued* a receipt only if the
  issuer fingerprint was verified out of band. Stated in the UI.
- *Address crafter* handing you a Pay Address with garbage keys and a
  valid CRC32 (accepted by the SDK's length+CRC check): strict
  validation requires real secp256k1 points and flags it "do not pay";
  payment links re-validate on open and warn the same way.
- *Server / network observer:* nothing to observe — no backend, no
  analytics, no external requests; payment-request details ride in the
  URL fragment, which browsers never send to a server.

**Out of scope / not defended (real AnomaPay, stated in the demo):**
shield/unshield boundary addresses are visible; the proving service sees
submitted witness metadata (but cannot steal funds); your discovery
*private* key is registered with the indexer per AnomaPay docs; and
behaviour leaks — timing/amount correlation, address reuse, counterparty
and network metadata — can deanonymise shielded payments regardless of
cryptography (Railgun measurements linked 17.65% of withdrawals to
deposits). ShieldLens teaches these limits; it does not remove them.

## Real AnomaPay integration

Two layers, both real, both tested:

**In-browser generation (`pay-address.js`, zero dependencies).** The page
runs the same key derivation as the official SDK's `createUserKeyring()`
with no seed — `HMAC-SHA256(random32, "")` per key, compressed secp256k1
public keys (own Jacobian-coordinate implementation), `SHA-256` nullifier
commitment, CRC32, base58. Private keys exist only in memory, are
overwritten after use (best-effort — JS cannot guarantee erasure), and
are never stored or sent; the secp256k1 code is not constant-time and
not audited. Generated addresses are **demo-only and must not receive real
funds** (no backup exists, by design).

**Official SDK (`sdk/pay-address-demo.mjs`).** Uses
[`@anomaorg/anoma-app-sdk`](https://www.npmjs.com/package/@anomaorg/anoma-app-sdk)
**2.0.1** to generate a real Pay Address from an ephemeral keyring and
validate it with the SDK's own `isValidPayAddress`:

```bash
cd sdk && npm install --ignore-scripts && npm run demo
```

**Automated cross-validation** (`tests/pay-address.test.mjs`, run in CI):
addresses generated by the browser module must be accepted by the official
SDK's `isValidPayAddress`, decode to *identical* public keys, and
re-encode byte-for-byte — and vice versa. Plus known-vector secp256k1,
tamper, garbage-input, and uniqueness tests, and seeded property/fuzz
tests (`tests/fuzz-properties.test.mjs`: round-trips, mutation rejection,
parser agreement, batch permutation invariance, hostile-input safety —
99.64% line coverage across the four modules):

```bash
npm test        # 61 tests; SDK cross-check activates once sdk/ deps install
```

Validation goes one step beyond the SDK: `isStrictlyValidPayAddress`
also requires all three public keys to be real secp256k1 points, so a
crafted address with garbage keys and a correct CRC32 — which the SDK's
length+CRC check accepts — is flagged "do not pay". Developer API and
embedding guide: [docs/API.md](docs/API.md) (types in `pay-address.d.ts`).

Keyring / Pay Address derivation is pure JS and runs offline; `initSdk()`
(WASM proving bindings) is only needed for resource/proving operations.
Zero funds, nothing signed, no backend contacted.

## What this is not

- **Not AnomaPay itself.** The commitment views on the main page are
  a **local simulation** of the shielded-pool idea (WebCrypto SHA-256,
  domain-separated as `shieldlens/v1|` + JSON array). They teach the
  privacy model; they do not move funds, generate proofs, or talk to the
  AnomaPay ARM/resource machine. The "Conservation (ARM delta)" section
  is a schematic explanation, not a proof. (The separate
  [zk.html](zk.html) page does run a real Groth16 proof — generic and
  educational, still not ARM; see below.)
- Pay Address generation/validation **is** real format and real
  derivation, proven against the official SDK — but generated addresses
  are demo-only and must not receive real funds (no backup exists, by
  design; the secp256k1 code is not constant-time and not audited).
- Full mint → transfer → burn needs AnomaPay backend/indexer endpoints,
  which the docs currently gate behind contacting Heliax for credentials.
  That's the roadmap, stated plainly rather than faked.

### ZK demo page (real Groth16, honestly labelled)

[zk.html](zk.html) is a separate, lazy-loaded page that generates and
verifies a real Groth16 proof of "balance ≥ amount" with both values
hidden behind Poseidon commitments (circom circuit in
[zk/balance-gte-amount.circom](zk/balance-gte-amount.circom), 678
non-linear constraints, 64-bit range checks; amount > balance has no
valid witness and proving fails). Labels, plainly: **generic Groth16 ≠
AnomaPay ARM/resource machine**, and the proving key comes from a
**single-party trusted setup, demo-only** (the operator could forge
proofs). It lives on its own page so the main demo stays ~82 KB with
zero network requests; zk.html alone loads pinned snarkjs from a CDN
(SRI-checked, GPL-3.0 so not vendored) plus ~2.4 MB of circuit
artifacts. Rebuild/verify steps: [zk/README.md](zk/README.md).

### BSC testnet demo contract (submission material, not part of the app)

The HackQuest submission references a BSC **testnet** demo contract at
[`0x429B5D1628bA18Ce5d7f5E5842AC96ecAF838C60`](https://testnet.bscscan.com/address/0x429B5D1628bA18Ce5d7f5E5842AC96ecAF838C60).
To be explicit so reviewers are not misled:

- It is **not AnomaPay and not zero-knowledge** — a plain testnet demo
  contract, referenced in the submission as an on-chain artefact only.
- Its **source is not in this repository** (there is no `contracts/`
  directory and the app never calls it — the page makes zero network
  requests). We are not going to reconstruct or invent source after the
  fact; what is verifiable is the deployed address above on the BSC
  testnet explorer.
- Nothing in the live demo depends on it. The product being judged is
  the static explainer + real Pay Address tooling in this repo.

## Quality notes

- Accessibility: skip link, landmarks, labelled controls, `aria-pressed`
  toggles, `aria-live` verdicts, visible focus, ≥44px targets,
  `prefers-reduced-motion` respected.
- Security hygiene: all user input is HTML-escaped before rendering;
  nothing leaves the browser; no analytics, no external requests.
- Performance: five static files (~82 KB total), no build step, works from
  `file://` or any static host; deep-link states (`?shield=1&view=aud`,
  `?pay=generate`) for sharing and screenshots.
- Screenshots: not yet captured into the repo — the shot list and
  deterministic deep links are in [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md);
  until then the video pitch above shows the same states. (No placeholder
  or stock images are passed off as screenshots.)

## Roadmap

1. Backend/indexer access → Sepolia mint → transfer → burn, then BSC.
2. Payroll CSV → batch shielded payouts with per-recipient signed
   disclosure receipts for finance/audit (import, signed receipts and
   payment links already prototyped).

## Run locally

Open `index.html` in any browser, or serve it: `python3 -m http.server 8000`.

## License

MIT
