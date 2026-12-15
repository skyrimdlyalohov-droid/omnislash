# HAProxy -> WEBrick local lab summary

| Case | Port | Mode | Trials | Expected | Cross-user observed | Same backend peer port | Result |
|---|---:|---|---:|---:|---:|---:|---|
| [vuln-vuln](vuln-vuln.md) | 18223 | `positive` | 5 | 5 | 5 | 5 | PASS |
| [webrick-fixed](webrick-fixed.md) | 18224 | `reject` | 3 | 3 | 0 | 0 | PASS |
| [haproxy-fixed](haproxy-fixed.md) | 18225 | `reject` | 3 | 3 | 0 | 0 | PASS |
| [fixed-fixed](fixed-fixed.md) | 18226 | `reject` | 3 | 3 | 0 | 0 | PASS |
| [no-reuse](no-reuse.md) | 18227 | `no-reuse` | 3 | 3 | 0 | 0 | PASS |

Overall: **PASS**

Note: `no-reuse` keeps the attacker-side parser desync (outer 200) but uses a separate backend connection for the victim, so no cross-client effect is observed.
Note: `webrick-fixed` and `haproxy-fixed` reject the attacker request with 400 and leave the victim response clean.

Raw byte evidence: [`vuln-vuln.json`](vuln-vuln.json) and the other `*.json` files.
Provenance: [`provenance.txt`](provenance.txt).
Container logs: [`container-logs.txt`](container-logs.txt).
