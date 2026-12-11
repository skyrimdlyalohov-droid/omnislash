// Lab-only cache origin: reflects X-Forwarded-Host without any cache key
// awareness. Nginx caches the response under the path only, so the victim
// request sees the poison marker.
const http = require("http");

const server = http.createServer((req, res) => {
  const forwarded = req.headers["x-forwarded-host"] || "";
  const body = `ok\nx-forwarded-host=${forwarded}\npath=${req.url}\n`;
  res.writeHead(200, {
    "Content-Type": "text/plain",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "public, max-age=60",
  });
  res.end(body);
});

server.listen(19092, "0.0.0.0", () => {
  console.log("calibration cache origin on 19092");
});
