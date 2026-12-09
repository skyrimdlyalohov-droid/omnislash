# Python inventory (Go is the single engine source)

Current tree: **37 Python files**, **13,084 lines**. Every remaining file is an
offline/lab tool or an external integration utility. No Python module is started
by the Go runtime and no Python module makes probe or verdict decisions.

## Allowed Python surfaces

- **Offline training** — `research/train_corpus.py`, `research/meta_ml.py`,
  `research/offline_primitives.py` (extracted stdlib math/parsing helpers),
  `research/native_pair_corpus.py`, `research/waf_negative_templates.py`.
- **Offline loopback helper** — `research/semantic_service.py` normalizes a body
  the Go caller already received; it never opens an outbound socket.
- **Knowledge base** — `research/knowledge_base.py` vault storage.
- **OSINT / Caido utilities** — `osint/caido_*`, `osint/engine.py`,
  `osint/route_expander.py`, `osint/diff_scanner.py`, `osint/filter_nuclei.py`,
  `osint/notifier.py`, `osint/planner.py` (offline job generation only).
- **Local harnesses** — `scripts/industry_benchmark.py`,
  `scripts/load_soak.py`.
- **Tests** for the above.

## Removed duplicate engine

The following Group 2 modules and their tests were deleted:

| Removed | Replaced by |
|---|---|
| `research/online_loop.py` | Go `daemon/online.go` hot-reload + offline `train_corpus.py` |
| `research/self_learning.py` | `research/train_corpus.py`, `research/offline_primitives.py` |
| `research/semantic_analyzer.py` | `research/offline_primitives.py` (offline), Go runtime classification |
| `research/adaptive_prober.py` | Go `probe/runner.go` |
| `research/game_arbitrage.py` | Go decision layer |
| `research/meta_controller.py` | Go decision layer |
| `research/state_and_chains.py` | Go `probe/smuggle_chain.go` |
| `research/waf_inference.py` | Go `obfuscation/grammar_cegis.go` |
| `research/oracle.py` | Go `probe/cegis_online.go` |
| `research/verifier.py` | Go `daemon/outcome.go` |
| `research/layer_analyzer.py` | Go `obfuscation/grammar_cegis.go` |
| `osint/global_projector.py` | Go daemon/CLI |

`osint/planner.py` was kept but reduced to an offline job generator: it no
longer imports WAF inference, adaptive probing or Python learning, and it emits
only the base probe set plus vault universal keys.

## Guardrails

- No Go file may start a Python engine worker. The only Go Python launchers are
  the approved offline/loopback helper (`semantic_service.py`) and the external
  Caido bridge.
- `lab/calibrate-brain.sh` calls `research/train_corpus.py`; it no longer calls
  `self_learning.py`.
- `lab/run-radar.sh` no longer runs a Python verifier and no longer exposes
  `--adaptive` planning.
- `make project` was removed with `osint/global_projector.py`.

## Non-goals

- No new Python. No new grammar rules in Python.
- No H3/QPACK work until P0 #1/#2 are closed and raw baseline/candidate/canary
  dumps exist.
