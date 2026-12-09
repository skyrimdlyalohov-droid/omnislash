# Python inventory and removal plan

Generated from the current tree. Total files: **60**, total lines: **20903**.
Group 1 (lab/offline only): **36** files. Group 2 (duplicates Go engine/runtime): **24** files.

## Full file list

| File | Lines | Purpose | Group |
|---|---:|---|---|
| `osint/caido_bridge.py` | 338 | Bridge confirmed findings into Caido Replay/notes | G1 — lab/offline |
| `osint/caido_client.py` | 229 | Minimal Caido GraphQL client | G1 — lab/offline |
| `osint/caido_ingest.py` | 1170 | Offline Caido request-surface ingest | G1 — lab/offline |
| `osint/diff_scanner.py` | 101 | Target list diff scanner | G1 — lab/offline |
| `osint/engine.py` | 553 | OSINT scoring/pre-flight engine | G1 — lab/offline |
| `osint/filter_nuclei.py` | 119 | Filter Nuclei JSONL soft-404/deception noise | G1 — lab/offline |
| `osint/global_projector.py` | 152 | Universal-key target projector | G1 — lab/offline |
| `osint/notifier.py` | 170 | Telegram/Caido notifier | G1 — lab/offline |
| `osint/planner.py` | 694 | job generation currently embeds Python WAF/adaptive/learning decisions | G2 — duplicate engine/runtime |
| `osint/route_expander.py` | 578 | JS/HTML route-map expander | G1 — lab/offline |
| `osint/test_caido_bridge.py` | 119 | unit test for an offline/lab module | G1 — lab/offline |
| `osint/test_caido_client.py` | 52 | unit test for an offline/lab module | G1 — lab/offline |
| `osint/test_caido_ingest.py` | 416 | unit test for an offline/lab module | G1 — lab/offline |
| `osint/test_diff_scanner.py` | 45 | unit test for an offline/lab module | G1 — lab/offline |
| `osint/test_engine.py` | 82 | unit test for an offline/lab module | G1 — lab/offline |
| `osint/test_filter_nuclei.py` | 52 | unit test for an offline/lab module | G1 — lab/offline |
| `osint/test_global_projector.py` | 41 | unit test for an offline/lab module | G1 — lab/offline |
| `osint/test_planner.py` | 184 | tests the Python planner/job-generation duplicate | G2 — duplicate engine/runtime |
| `osint/test_route_expander.py` | 247 | unit test for an offline/lab module | G1 — lab/offline |
| `research/__init__.py` | 0 | unit test for an offline/lab module | G1 — lab/offline |
| `research/adaptive_prober.py` | 1274 | adaptive planning belongs in Go probe/runner | G2 — duplicate engine/runtime |
| `research/game_arbitrage.py` | 455 | prioritisation overlaps Go orchestrator | G2 — duplicate engine/runtime |
| `research/knowledge_base.py` | 255 | Universal-key vault storage | G1 — lab/offline |
| `research/layer_analyzer.py` | 168 | normalization/grammar overlaps Go grammar_cegis | G2 — duplicate engine/runtime |
| `research/meta_controller.py` | 155 | Gittins/SPRT/Kelly overlaps Go decision layer | G2 — duplicate engine/runtime |
| `research/meta_ml.py` | 517 | Offline GBDT + Isolation Forest trainer/serializer | G1 — lab/offline |
| `research/native_pair_corpus.py` | 634 | Localhost proxy/backend calibration corpus | G1 — lab/offline |
| `research/online_loop.py` | 2099 | runtime loop started by Go; must be ported/removed | G2 — duplicate engine/runtime |
| `research/oracle.py` | 263 | mutation selection overlaps Go CEGIS/orchestrator | G2 — duplicate engine/runtime |
| `research/self_learning.py` | 1420 | runtime feedback started by Go/UI; must be ported/removed | G2 — duplicate engine/runtime |
| `research/semantic_analyzer.py` | 457 | response-shape/desync overlap Go semantic/deception | G2 — duplicate engine/runtime |
| `research/semantic_service.py` | 115 | Loopback structural skeleton service | G1 — lab/offline |
| `research/state_and_chains.py` | 717 | chain synthesis overlaps Go smuggle_chain | G2 — duplicate engine/runtime |
| `research/test_adaptive_prober.py` | 175 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_fsm_rewards.py` | 118 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_game_arbitrage.py` | 198 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_industry_benchmark.py` | 88 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_knowledge_base.py` | 113 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_layer_analyzer.py` | 137 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_load_soak.py` | 74 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_math_stress.py` | 162 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_meta_controller.py` | 67 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_model_manifest.py` | 58 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_native_pair_corpus.py` | 163 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_network_policy.py` | 117 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_online_loop.py` | 557 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_oracle.py` | 119 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_phase4.py` | 157 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_self_learning.py` | 276 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_semantic_analyzer.py` | 159 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_semantic_service.py` | 88 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_state_and_chains.py` | 219 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/test_train_corpus.py` | 255 | unit test for an offline/lab module | G1 — lab/offline |
| `research/test_waf_inference.py` | 56 | tests the duplicate engine module | G2 — duplicate engine/runtime |
| `research/train_corpus.py` | 1472 | Deterministic offline warmup corpus trainer | G1 — lab/offline |
| `research/verifier.py` | 143 | cross-proxy verification overlaps Go attribution | G2 — duplicate engine/runtime |
| `research/waf_inference.py` | 249 | WAF grammar overlaps Go grammar_cegis | G2 — duplicate engine/runtime |
| `research/waf_negative_templates.py` | 193 | Canonical negative WAF-stub templates | G1 — lab/offline |
| `scripts/industry_benchmark.py` | 784 | Local industry benchmark harness | G1 — lab/offline |
| `scripts/load_soak.py` | 835 | Gateway load/soak regression harness | G1 — lab/offline |

## Group 1 — keep as lab/offline only

These are allowed to stay as local tools, offline research, corpus generation, or tests:

- `osint/` collectors, Caido integration, route expansion, notifier, Nuclei filter, OSINT engine.
- `research/native_pair_corpus.py`, `research/train_corpus.py`, `research/meta_ml.py` (offline training/serialization only), `research/waf_negative_templates.py`, `research/knowledge_base.py`, `research/semantic_service.py` (loopback helper).
- `scripts/industry_benchmark.py`, `scripts/load_soak.py` — local harnesses, not engine.
- Tests for the above.

They must not be imported by the Go runtime, and they must not make probe/verdict decisions.

## Group 2 — remove or port to Go

These duplicate Go engine logic or are launched by Go at runtime:

- `research/online_loop.py` (2099 lines) — started by `online.go` / `serve.go`.
- `research/self_learning.py` (1420 lines) — feedback CLI called by `online.go` / UI.
- `research/semantic_analyzer.py` (457) — used by the Python learning loop; Go has semantic/deception logic.
- `research/adaptive_prober.py` (1274), `research/game_arbitrage.py` (455), `research/meta_controller.py` (155), `research/oracle.py` (263), `research/state_and_chains.py` (717), `research/verifier.py` (143) — planning/selection/verification overlaps Go.
- `research/waf_inference.py` (249), `research/layer_analyzer.py` (168) — WAF/grammar/normalization decisions; must live in Go `obfuscation/grammar_cegis.go`.
- `osint/planner.py` (693) — currently imports Python WAF/adaptive/self-learning; either delete or make it consume Go-produced decisions only.
- All tests for Group 2 modules, including `osint/test_planner.py`.

## Removal order

1. **Freeze runtime Python.** Remove Go starts of `online_loop.py` (`online.go`, `serve.go`) and `self_learning.py` feedback (`online.go`, UI). Keep the Go experience store/Go feedback path. `semantic_service.py` stays only as an optional loopback helper until its skeleton function is ported.
2. **Remove grammar duplication.** Delete `waf_inference.py` and `layer_analyzer.py`; move any still-used token rules into `obfuscation/grammar_cegis.go`. Make `osint/planner.py` stop importing them (or remove planner’s WAF adaptation).
3. **Remove decision/learning duplication.** Delete `adaptive_prober.py`, `game_arbitrage.py`, `meta_controller.py`, `oracle.py`, `state_and_chains.py`, `verifier.py`, `semantic_analyzer.py` once their Go equivalents are confirmed or the feature is dropped. Remove `osint/global_projector.py`’s import of `meta_controller` (or remove the projector). Keep `meta_ml.py`/`train_corpus.py` strictly offline.
4. **Delete matching tests and update policy.** Remove Group 2 tests, update `research/test_network_policy.py` local module list, and remove references from `osint` tests. `scripts/industry_benchmark.py` must stop importing any deleted module (it currently imports `train_corpus`/`meta_ml`, which are Group 1).
5. **Guardrails.** CI grep: no Go/Python runtime file may reference `online_loop.py`, `self_learning.py`, `waf_inference`, `layer_analyzer`, `adaptive_prober`, `meta_controller`, `oracle.py`, `state_and_chains`, `verifier.py`; no Python subprocess in `serve`/`daemon` except the explicitly approved semantic helper. Delete `state/learned_weights.json` Python writers after Go owns learning.

## Non-goals

- No new Python. No new grammar rules in Python.
- No H3/QPACK work until P0 #1/#2 are closed and raw baseline/candidate/canary dumps exist.
