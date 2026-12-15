# PoC evidence: haproxy-fixed

- Generated: `2026-12-14T20:32:08.847980+00:00`
- Target: `127.0.0.1:18225`
- Mode: `reject`
- Trials: `3`
- Trials meeting expectation: `3`
- Cross-user effect observed: `0`
- Delay between attacker and victim: `20.0 ms`

## Baseline clean GET

- Status: `200`
- OK: `True`
- Request len/sha256: `56` / `0c5b8811011751ece71021192c0dec8611c564c310c6fd9206bf428aa311eb32`
- Response len/sha256: `287` / `846342f071651c96531c798c9546f62021d5004acb215d2935b44a33b918a24d`

```text
"R0VUIC9iYXNlbGluZSBIVFRQLzEuMQ0KaG9zdDogbGFiDQpjb25uZWN0aW9uOiBjbG9zZQ0KDQo="
```

## Trials

### `t0`

- Frontend client ports: attacker `34598`, victim `34608`
- Attacker response status: `400`
- Victim response status: `200`
- Checks: `{"attacker_outer_ok": false, "backend_peer_port_same": false, "cross_user_effect": false, "separate_frontend_connections": true, "victim_clean": true, "victim_poisoned": false}`
- Expectation met: `True`

Attacker request (exact bytes in JSON as base64):

```text
"GET /outer-t0 HTTP/1.1\r\nhost: lab\r\ncontent-length: \r\ncontent-length: 57\r\n\r\nPOST /evil-t0 HTTP/1.1\r\nhost: lab\r\ncontent-length: 38\r\n\r\n"
```

Victim request (exact bytes in JSON as base64):

```text
"GET /victim-t0 HTTP/1.1\r\nhost: lab\r\nconnection: close\r\n\r\n"
```

Victim response summary:

```json
{
  "body_text": "{\"headers\":[[\"aG9zdA==\",\"bGFi\"]],\"method\":\"R0VU\",\"version\":\"MS4x\",\"uri\":\"L3ZpY3RpbS10MA==\",\"body\":\"\",\"peer_addr\":\"192.168.128.5\",\"peer_port\":60472}",
  "echo": {
    "body": "",
    "headers": [
      [
        "host",
        "lab"
      ]
    ],
    "method": "GET",
    "peer_addr": "192.168.128.5",
    "peer_port": 60472,
    "uri": "/victim-t0",
    "version": "1.1"
  },
  "headers": {
    "connection": [
      "close"
    ],
    "content-length": [
      "147"
    ],
    "date": [
      "Mon, 14 Dec 2026 20:32:08 GMT"
    ],
    "server": [
      "WEBrick/1.8.1 (Ruby/3.3.14/2026-11-19)"
    ]
  },
  "status": 200,
  "status_line": "HTTP/1.1 200 OK"
}
```

### `t1`

- Frontend client ports: attacker `34624`, victim `34636`
- Attacker response status: `400`
- Victim response status: `200`
- Checks: `{"attacker_outer_ok": false, "backend_peer_port_same": false, "cross_user_effect": false, "separate_frontend_connections": true, "victim_clean": true, "victim_poisoned": false}`
- Expectation met: `True`

Attacker request (exact bytes in JSON as base64):

```text
"GET /outer-t1 HTTP/1.1\r\nhost: lab\r\ncontent-length: \r\ncontent-length: 57\r\n\r\nPOST /evil-t1 HTTP/1.1\r\nhost: lab\r\ncontent-length: 38\r\n\r\n"
```

Victim request (exact bytes in JSON as base64):

```text
"GET /victim-t1 HTTP/1.1\r\nhost: lab\r\nconnection: close\r\n\r\n"
```

Victim response summary:

```json
{
  "body_text": "{\"headers\":[[\"aG9zdA==\",\"bGFi\"]],\"method\":\"R0VU\",\"version\":\"MS4x\",\"uri\":\"L3ZpY3RpbS10MQ==\",\"body\":\"\",\"peer_addr\":\"192.168.128.5\",\"peer_port\":60472}",
  "echo": {
    "body": "",
    "headers": [
      [
        "host",
        "lab"
      ]
    ],
    "method": "GET",
    "peer_addr": "192.168.128.5",
    "peer_port": 60472,
    "uri": "/victim-t1",
    "version": "1.1"
  },
  "headers": {
    "connection": [
      "close"
    ],
    "content-length": [
      "147"
    ],
    "date": [
      "Mon, 14 Dec 2026 20:32:08 GMT"
    ],
    "server": [
      "WEBrick/1.8.1 (Ruby/3.3.14/2026-11-19)"
    ]
  },
  "status": 200,
  "status_line": "HTTP/1.1 200 OK"
}
```

### `t2`

- Frontend client ports: attacker `34648`, victim `34656`
- Attacker response status: `400`
- Victim response status: `200`
- Checks: `{"attacker_outer_ok": false, "backend_peer_port_same": false, "cross_user_effect": false, "separate_frontend_connections": true, "victim_clean": true, "victim_poisoned": false}`
- Expectation met: `True`

Attacker request (exact bytes in JSON as base64):

```text
"GET /outer-t2 HTTP/1.1\r\nhost: lab\r\ncontent-length: \r\ncontent-length: 57\r\n\r\nPOST /evil-t2 HTTP/1.1\r\nhost: lab\r\ncontent-length: 38\r\n\r\n"
```

Victim request (exact bytes in JSON as base64):

```text
"GET /victim-t2 HTTP/1.1\r\nhost: lab\r\nconnection: close\r\n\r\n"
```

Victim response summary:

```json
{
  "body_text": "{\"headers\":[[\"aG9zdA==\",\"bGFi\"]],\"method\":\"R0VU\",\"version\":\"MS4x\",\"uri\":\"L3ZpY3RpbS10Mg==\",\"body\":\"\",\"peer_addr\":\"192.168.128.5\",\"peer_port\":60472}",
  "echo": {
    "body": "",
    "headers": [
      [
        "host",
        "lab"
      ]
    ],
    "method": "GET",
    "peer_addr": "192.168.128.5",
    "peer_port": 60472,
    "uri": "/victim-t2",
    "version": "1.1"
  },
  "headers": {
    "connection": [
      "close"
    ],
    "content-length": [
      "147"
    ],
    "date": [
      "Mon, 14 Dec 2026 20:32:08 GMT"
    ],
    "server": [
      "WEBrick/1.8.1 (Ruby/3.3.14/2026-11-19)"
    ]
  },
  "status": 200,
  "status_line": "HTTP/1.1 200 OK"
}
```
