"""Real Gunicorn WSGI origin for the CL.TE calibration stand.

Only the lab's canary method/path gets the marker. Production OmniSlash never
imports this module; it exists so the standard SmuggleChainProbe can observe a
real cross-connection parser divergence.
"""

from __future__ import annotations

from typing import Callable, Iterable

MARKER = b"OMNI-DOCKER-CLTE"


def app(environ: dict, start_response: Callable) -> Iterable[bytes]:
    method = str(environ.get("REQUEST_METHOD") or "")
    path = str(environ.get("PATH_INFO") or "/")
    if method == "GPOST" or path.startswith("/omni-clte") or path.startswith("/omni-tecl"):
        body = MARKER
    else:
        body = b"ok\n"
    start_response(
        "200 OK",
        [
            ("Content-Type", "text/plain"),
            ("Content-Length", str(len(body))),
            ("Connection", "keep-alive"),
        ],
    )
    return [body]
