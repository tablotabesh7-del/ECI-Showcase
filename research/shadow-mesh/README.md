# ECI Ω · Shadow Mesh

[راهنمای فارسی](README_FA.md) · [ECI-Showcase](https://github.com/Arash-Mansourpour/ECI-Showcase) · [AM-MEP Rust source](../../api/src/am_mep.rs)

**Challenge 01** · Which eight cases from the existing 48-case arithmetic conformance suite should a maintainer review on a short budget? Keep all four verdicts. Cover as many different tags as possible, including Persian digits, Arabic-Indic digits and division. Try to refute the bound or produce another selection with different gaps.

Open `arena.html` locally. Remove one of the selected cards, add another, then export `my-entry.json`. Bots can read `mission.json` and return the same three fields as `entry.json`. No registration, network, submitted programs or robot actions. The pilot uses public, synthetic examples. Scoring counts label coverage. It does not measure how many bugs a test detects.

## Local reproduction

Preserve the repository layout or extract the whole release archive. From `research/shadow-mesh`, use Python 3.9+ and a recent Node.js with Ed25519 support (tested with Node 24). The optional second signature verifier and activity report use the Python `cryptography` package. Use a clean environment with reviewed dependencies.

```sh
python arena.py score entry.json -o my-receipt.json
python arena.py replay my-receipt.json
python arena.py rank example.json multilingual.json variant.json repair.json my-receipt.json
python bound.py
python replay.py reference.json
node omega.mjs verify pilot.json pilot.pub
python audit.py pilot.json pilot.pub
python -B test_pilot.py
node --test test_omega.mjs
python -B test_audit.py
```

Replace `entry.json` with your own entry for a new run. Output files must be new. A public alias is 2–40 lowercase ASCII letters, digits or hyphens, starting with a letter. Use eight distinct catalog IDs. Python reads at most 64 KiB per entry or receipt and rejects duplicate object fields. Local ranking deduplicates by sorted IDs, regardless of alias. All four stored examples use local demonstration aliases.

| Selection | Tags out of 28 | Four verdicts | Special challenge |
| --- | ---: | --- | --- |
| First and last per verdict | 11 | Yes | No |
| Every sixth, starting at index 1 | 15 | Yes | No |
| Greedy marginal gain | 18 | Yes | No |
| Multilingual | 18 | Yes | No |
| Single replacement | 18 | Yes | Yes |
| Overflow repair | 18 | Yes | Yes |

`bound.py` enumerates unique tag unions among parsed cases for each feasible slot count. On this pinned catalog each remaining refused or invalid case contributes one reason, and both verdicts must appear. Distinct reasons suffice to fill the remaining slots. The resulting maximum is 18. See `frontier.json` for a witness and bounds by slot count. `experiment.json` records the exploratory greedy run under the existing research schema. `variant.json` exchanges division by zero for a parsed division. This trades one reason for another feature. Each receipt lists gaps, example witnesses and a next challenge. Negative results remain inspectable.

## Signed checkpoint and transfer

The Node CLI and importable `reproduce(entry)` / `audit(bundle, publicKey, revocations)` implement a small offline SDK. `pilot.json` contains four recomputed rows and a signed checkpoint. `pilot.pub` is a disposable demo public key. The private key existed only in memory. The founder field credits Arash Mansourpour for the protocol idea. This demo key carries no founder endorsement. Transfer only the reviewed bundle, public key and relevant signed revocations. Independently confirm the expected public key with the operator.

The `source_commit` field identifies the original data revision. For the matching verifier and reference, get the entire checkout containing the checkpoint in [the pilot fork](https://github.com/tablotabesh7-del/ECI-Showcase/tree/main/research/shadow-mesh). The signed manifest binds the scorer and data hashes. The signed `reference_sha256` binds the route report including the post-hoc repair. Python re-runs it before accepting the checkpoint.

```sh
node omega.mjs demo fresh
node omega.mjs verify fresh.json fresh.pub
```

For an actual exchange supply Ed25519 private PEM through standard input from a trusted key manager. Never place private material in Git, an argument, a chat or a receipt. The issuer signs `issue` and `revoke`. A separate reviewer signs `review`. Examples below omit the private input pipe. Public keys use SPKI PEM.

```sh
node omega.mjs issue batch.json example.json variant.json
node omega.mjs review batch.json issuer.pub review.json
node omega.mjs verify-review batch.json issuer.pub review.json reviewer.pub
node omega.mjs revoke batch.json revoked.json
node omega.mjs verify batch.json issuer.pub revoked.json
```

The last command must fail. Pass all current issuer revocations as trailing files to verify, review, verify-review or audit.py. No online revocation service exists. An omitted revocation cannot be detected offline. Distinct keys cannot establish independent operators. An issuer can sign an ineligible result to preserve failure evidence. Check eligibility separately.

The SHA-256 Merkle tree hashes canonical compact JSON rows with a 0x00 prefix. Internal nodes hash 0x01 and both binary child digests. An odd last child carries forward unchanged. Wire data uses ASCII field values, integers, lexicographically sorted object keys and ordered arrays. Ed25519 signs `ECI-OMEGA/1/<kind>\n` plus compact payload bytes. The checkpoint ID is SHA-256 of the compact payload. The manifest, suite digest, issuer key fingerprint, row count and root are bound to the checkpoint. File hashes normalize CRLF to LF. The Node checker uses the manifest, while `audit.py` rebuilds tags from the underlying vectors. Free-form notes, operator identity and scientific validity require separate review.

## AM-MEP · Arash Mansourpour Mycelial Evolution Protocol

The opt-in module in the public Rust crate embeds two fixtures at build time. The `--am-mep` replay command exits before starting HTTP or MCP. Use the full repository layout. Run from this directory in a shell with UTF-8 output redirection.

```sh
cargo test --manifest-path ../../api/Cargo.toml --features am-mep
cargo run --quiet --manifest-path ../../api/Cargo.toml --features am-mep -- --am-mep > rust-report.json
python replay.py rust-report.json
```

When `ECI_SHADOW_STOP` is present the run is refused. Mixed arguments are refused too. The default build leaves this mode disabled. No mutation changes code, governance, limits, trust or the private kernel. A bounded search tests one replacement at a time in position and ASCII ID order. It finds a qualifying neighbor on attempt 168. This is a fixed search over public labels.

The Python reference uses six topics with six consecutive repetitions each. The order of routes is greedy, edges, stride, multilingual, one-swap. Weights start at 500 per topic. Choose the largest weight, breaking ties in that order. After observing the outcome, use integer floor of `(3 × weight + 1000 × hit) / 4`. Full feedback checks every route. Selected-only feedback checks just the chosen one. The cycle restarts at each topic. Results from `reference.json` follow.

| Policy | Hits / 36 | Feedback observations |
| --- | ---: | ---: |
| Fixed greedy | 12 | 36 |
| Rotating | 13 | 36 |
| Selected-only adaptive | 24 | 36 |
| Full feedback adaptive | 27 | 180 |

Even the best single route chosen in hindsight (stride or one-swap) yields 18 hits. Six overflow requests limit the original portfolio to 30 hits. The second search uses this observed gap as a target. Candidate 265 replaces `missing-equals` with `overflow-multiply` in the last route. It retains 18 tags and loses the missing-equals reason in that route. Replaying the same topics with five routes gives 26/36 selected-only and 32/36 full feedback. This post-hoc comparison reuses the discovery data. Test new requests separately before promotion. Reproduce the replacement with `python replay.py --repair` and compare against [repair.json](repair.json).

The comparison excludes preparation and candidate search. No runtime efficiency, sealed test or generalization claim follows. Full-feedback leave-one-out runs lose 1, 5, 0, 0 and 0 hits in route order. None of these selections covers overflow. The new variant solves the special challenge yet adds no hits here. The event chain starts at the manifest digest. Each next SHA-256 hashes the compact event in Rust field order including its predecessor. Run `python replay.py` to print the full trace or `python replay.py --proposal` for the candidate receipt.

## Agent access

Build with Cargo feature `am-mep` in the public API crate. For a local agent, start the compiled binary with `--mcp-stdio`. The two MCP calls below read the public fixture and preview one selection. These calls share the existing API rate and disable controls. Setting `ECI_SHADOW_STOP` blocks both operations. The preview accepts only the eight IDs and returns the selection digest, eligibility, missing tags and next challenge. It leaves the leaderboard, ledger and island registry untouched. Use the local scorer for a complete receipt.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shadow_coverage","arguments":{}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shadow_preview","arguments":{"ids":["nested-parentheses-true","persian-decimal-multiply-true","arabic-indic-digits-true","object-equation-wins","division-exact-true","sensitive-password","overflow-multiply","multiple-equals"]}}}
```

In the existing HTTP server mode the routes are `GET /v1/shadow/coverage` and `POST /v1/shadow/coverage/preview`. Use the same arguments object for the POST body. These are build options in this checkout. See [OpenAPI](../../api/openapi.json).

## Participation without automatic enrollment

`python activity.py ledger.empty.json 1` shows the empty state. A curator can use consecutive 30-day UTC periods from 2026-01-01. Use complete history from period 0 and compare two completed periods. The local ledger limit is 256 KiB. It is a small pilot ledger. Keep it private. Its `keys` maps each trusted public PEM to a pseudonymous island. Map all keys of one operator to the same island. Each record embeds the signed `bundle`, signed `review`, integer `period` and two curator-verified booleans `external_opt_in` and `independence_checked`. Put signed issuer withdrawals in `revocations`. Only enter consented, reviewed external reproductions. The curator supplies dates, key ownership, consent and independence. Signatures bind the replay, not those external checks.

The report excludes withdrawn checkpoints, rejects same-island reviews and counts each eligible selection at most once per reviewing island across history. R_ECI divides newly active islands by active islands in the previous period. Retention uses the intersection over the previous count. A return after a gap is separate. Zero denominators produce null. This does not track individuals. Incomplete history can overstate growth.

**Open gates.** An external reviewer must independently source and replay the evidence. A blinded challenge, actual costs, new discoveries and operational risk are unmeasured. PoIC and fitness remain null. This challenge has no live leaderboard, peer transport, automatic enrollment or private-core promotion.
