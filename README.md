# verifiable-ai-receipts

Zero-dependency Python 3 reference engine for **cryptographic AI inference receipts (`vai-receipt/1.0`)**, RFC-6962 domain-separated binary SHA-256 Merkle batching, and permanent storage amortization modeling across **Nosana GPU compute**, **Arweave permanent storage**, and **Solana Memo anchoring**.

Built as an open-source (MIT) technical prototype for open, user-owned AI infrastructure.

![3-Layer Open AI Provenance Stack](visuals/fig3_decentralized_ai_stack.png)

## Why It Exists

When an AI agent dispatches inference to an independent GPU worker, downstream callers need **tamper-evident attribution** without exposing private prompts on-chain or paying prohibitive zkML proving costs:

1. **Canonical Deterministic Serialization:** RFC-8785 (JCS)-style sorted-key UTF-8 JSON (`allow_nan=False`, minimal separators) makes receipts invariant to key insertion order.
2. **Privacy-Preserving Commitments:** Stores four fixed-size 32-byte SHA-256 hashes (`model_weights_sha256`, `prompt_sha256`, `params_sha256`, `output_sha256`) rather than raw prompts.
3. **Domain-Separated Binary Merkle Batching:** Follows RFC 6962 (`0x00` leaf prefix, `0x01` internal node prefix) to prevent second-preimage forgery. A batch of `100,000` receipts requires only a **544-byte** (`depth = 17`) inclusion proof.
4. **Arweave + Solana Cost Amortization:** Bundles receipts to eliminate Arweave's fixed L1 per-transaction base fee and anchors the 32-byte Merkle root + `arTxId` in a single `5,000`-lamport Solana Memo transaction.

## Measured Local Benchmark (`N = 1,000` Receipts, Pure Python Stdlib)

| Metric | Measured Result |
|---|---:|
| Average canonical receipt size (`vai-receipt/1.0`) | `822` bytes |
| Build + canonical SHA-256 + sign (`N = 1,000`) | `14.61 ms` (`68,448.6 receipts/s`) |
| Full receipt + raw artifact verification (`N = 1,000`) | `12.99 ms` (`76,993.0 receipts/s`) |
| Binary Merkle tree construction (`depth = 10`) | `1.41 ms` |
| Generate + verify all `1,000` inclusion proofs | `9.81 ms` (`1,000/1,000` verified) |

## Live Arweave + Solana Batch Economics (Snapshot `2026-12-06T13:04Z`)

Grounded in live `arweave.net/info` (`arweave.N.1`, height **`2,057,049`**, `255` peers) and strictly monotonic piecewise-linear interpolation across `arweave.net/price/{1024,1048576,1073741824}` (`1 KiB = 0.003152 AR`, `1 MiB = 0.012495 AR`, `1 GiB = 12.756204 AR`) with CoinGecko spot prices (`AR = $1.93`, `SOL = $61.50`):

| Batch Size (`N`) | Bundle Size (KiB) | Arweave (AR) | Arweave (USD) | Total USD (incl. Solana Memo) | Cost / Receipt (USD) | Receipts / `$1` | Proof Size |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `1` | `1.05` | `0.003153` | `$0.006085` | `$0.006393` | `$0.00639263` | **`156`** | `0 B` |
| `10` | `8.28` | `0.003219` | `$0.006212` | `$0.006520` | `$0.00065200` | **`1,533`** | `128 B` |
| `100` | `80.52` | `0.003879` | `$0.007486` | `$0.007793` | `$0.00007793` | **`12,831`** | `224 B` |
| `1,000` | `802.98` | `0.010477` | `$0.020220` | `$0.020528` | `$0.00002053` | **`48,714`** | `320 B` |
| `10,000` | `8,027.59` | `0.097696` | `$0.188553` | `$0.188860` | `$0.00001889` | **`52,949`** | `448 B` |
| `100,000` | `80,273.69` | `0.976586` | `$1.884811` | `$1.885118` | `$0.00001885` | **`53,047`** | `544 B` |

![Batch Amortization Benchmark](visuals/fig4_inference_receipt_benchmark.png)

## Quickstart

Requires Python 3.9+ with **zero external packages**:

```bash
python verifiable_ai_receipt.py           # read-only run (pass --save to overwrite JSON)
python -m unittest test_verifiable_ai_receipt.py -v
```

## Security Model & Roadmap

- **Demo signer vs. production:** To stay strictly zero-dependency, this reference build uses `HMAC-SHA256-DEMO` for deterministic verification tests. Production GPU workers should replace the HMAC call with asymmetric **Ed25519** signing (e.g., Solana/Nosana node identity keypairs) so third parties verify without shared secrets.
- **What receipts do *not* prove alone:** A signed receipt proves *attribution, ordering, and tamper-evidence* — not honest floating-point execution against a lazy worker substituting a smaller model. Combine with `1–5%` probabilistic spot-check audits, staked collateral slashing, and `gpu_class`-aware logprob tolerances.

## License

MIT — see [LICENSE](LICENSE).
