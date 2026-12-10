// Command bench-dynamic is a real HTTP origin with deliberately unstable
// responses: rotating CSRF/nonce values, random JSON fields, ±500 bytes of HTML
// padding, redirects and a 200 application/json error page. It is used to check
// that probes do not report a desync on normal dynamic content.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"
)

func nonce() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func padding() int {
	n, err := rand.Int(rand.Reader, big.NewInt(501))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

func main() {
	addr := flag.String("addr", "127.0.0.1:19090", "listen address")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, "<!doctype html><html><head><meta name=\"csrf\" content=\"%s\"><title>dynamic</title></head><body>", nonce())
		fmt.Fprintf(w, "<p>ts=%d nonce=%s</p><div id=\"ab\">variant-%d</div>", time.Now().UnixNano(), nonce(), padding()%3)
		fmt.Fprintf(w, "<p>%s</p></body></html>", strings.Repeat("x", padding()))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/?r="+nonce(), http.StatusFound)
	})
	mux.HandleFunc("/json200", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "rate limit", "nonce": nonce(), "ts": time.Now().UnixNano(),
			"padding": strings.Repeat("x", padding()),
		})
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	log.Printf("dynamic origin listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
