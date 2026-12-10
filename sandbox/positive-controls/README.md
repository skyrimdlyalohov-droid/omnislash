# Positive controls

These are deliberately vulnerable, real-socket controls used to prove detector
recall. They are not mocks: every request crosses loopback TCP/TLS/QUIC.

| Protocol | Control | Test |
|---|---|---|
| H1 CL.TE | real TCP front-end (CL) -> origin (TE) | `TestH1PositiveControlCLTE` |
| H1 TE.CL | real TCP front-end (TE) -> origin (CL) | `TestH1PositiveControlTECL` |
| H2.CL | real TLS H2 front-end -> raw H1 origin | `TestH2CLPositiveControl` |
| H2.TE | real TLS H2 front-end -> raw H1 origin | `TestH2TEPositiveControl` |
| H2 CRLF | real TLS H2 front-end -> raw H1 origin | `TestH2CRLFPositiveControl` |
| H3.CL / H3.TE | Caddy + vulnerable H3->H1 translator | `bash lab/run-h3-stand.sh` |

Run all of them with:

```bash
bash scripts/run_positive_controls.sh
```

The H1/H2 controls live in `probe/h1_positive_test.go` and
`probe/h2_positive_test.go`; the H3 stand lives in `sandbox/h3/`.
