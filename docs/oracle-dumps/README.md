# P0 #1 CEGIS oracle dumps

Raw request/response dumps produced by:

```bash
go run ./cmd/cegis-oracle-dump -out runs/oracle-dumps
```

The tool is offline: it uses a scripted `probe.ConnSource` and never dials a
real network. Each file shows every byte written by the oracle, the scripted
peer response, the final rule verdict and whether the synthesizer produced a
finding.

| Dump | Expected |
|---|---|
| `01-clean-baseline` | 200, zero signal, no finding |
| `02-frontend-reject` | candidate 400 + clean-mutation 400, rule rejected, no finding |
| `03-backend-400-clean-victim-no-effect` | backend 400, clean victim, clean mutation 200, zero signal: strict NO_EFFECT, **no findings** |
| `04-canary-reached-backend` | inner canary reflected under 400, backend evidence + one finding |
| `05-queue-shift-extra-response` | two victim responses, backend evidence + one finding |
| `06-cegis-abort-third-transport-failure` | third consecutive transport failure returns `ErrCEGISAbort` |

CI runs the same command; the tool exits non-zero if any invariant breaks.
