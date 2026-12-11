// Lab-only HTTP/1.1 origin behind Envoy.
//
// /race contains a deliberate, observable TOCTOU: concurrent requests all see
// the free state during a short window, so H2RaceProbe reports race_success.
// /omni-h2cl-marker exists for the H2.CL canary; Envoy blocks the malformed
// request before it reaches this origin, which is the expected negative.
const http = require("http");

const MARKER = "OMNI-DOCKER-H2CL";
const raceUsed = new Map();

function race(path, req, res) {
  const now = Date.now();
  const usedAt = raceUsed.get(path) || 0;
  if (now >= usedAt) {
    // Deliberately non-atomic: mark the endpoint used after a 50 ms window.
    setTimeout(() => {
      raceUsed.set(path, Date.now() + 2_000);
    }, 50);
    res.writeHead(204);
    res.end();
    return;
  }
  res.writeHead(409);
  res.end();
}

const server = http.createServer((req, res) => {
  const path = (req.url || "/").split("?")[0];
  if (path.startsWith("/race")) {
    race(path, req, res);
    return;
  }
  if (path === "/omni-h2cl-marker") {
    const body = MARKER;
    res.writeHead(200, {
      "Content-Type": "text/plain",
      "Content-Length": Buffer.byteLength(body),
    });
    res.end(body);
    return;
  }
  if (path === "/slow") {
    setTimeout(() => {
      const body = "slow\n";
      res.writeHead(200, {
        "Content-Type": "text/plain",
        "Content-Length": Buffer.byteLength(body),
      });
      res.end(body);
    }, 80);
    return;
  }
  const body = "ok\n";
  res.writeHead(200, {
    "Content-Type": "text/plain",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
});

server.listen(19093, "0.0.0.0", () => {
  console.log("calibration h2 backend on 19093");
});
