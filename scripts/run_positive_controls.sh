#!/usr/bin/env bash
# Run the real-socket positive controls: H1 CL.TE/TE.CL, H2 CL/TE/CRLF and the
# H3 Caddy + vulnerable-translator stand.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
go test ./probe -run 'TestH1PositiveControl|TestH2.*PositiveControl' -count=1 -v
bash lab/run-h3-stand.sh
