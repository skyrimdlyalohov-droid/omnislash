package probe

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type pathConfusionMock struct {
	requests atomic.Int32
	// changedPath, when present in the request line, switches to a different
	// response skeleton (simulating a back-end handler selected by a proxy).
	changedPath string
	// rotateValues only rotates volatile JSON values.
	rotateValues bool
}

func (m *pathConfusionMock) serve(conn net.Conn) {
	defer conn.Close()
	req, err := readGadgetRequest(conn)
	if err != nil {
		return
	}
	n := m.requests.Add(1)
	if m.changedPath != "" && strings.Contains(req.path, m.changedPath) {
		writeGadgetResponse(conn, 200, nil, `{"admin_panel":true,"secret":"new","items":[]}`)
		return
	}
	if m.rotateValues {
		writeGadgetResponse(conn, 200, nil,
			fmt.Sprintf(`{"admin_panel":true,"token":"%d","ts":%d,"items":[]}`, n, n))
		return
	}
	writeGadgetResponse(conn, 200, nil, `{"admin_panel":true,"items":[]}`)
}

func TestPathConfusionDetectsDifferentHandler(t *testing.T) {
	mock := &pathConfusionMock{changedPath: ";omnislash=1"}
	p := &PathConfusionProbe{Timeout: time.Second, Idle: time.Millisecond}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test", Path: "/api"},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range res.Findings {
		if f.Kind == "path_confusion" {
			found = true
			if !strings.Contains(f.Detail, ";omnislash=1") {
				t.Fatalf("finding detail = %q", f.Detail)
			}
		}
	}
	if !found {
		t.Fatalf("no path_confusion finding: %+v", res.Findings)
	}
}

func TestPathConfusionIgnoresRotatingValuesAndVolatileHeaders(t *testing.T) {
	mock := &pathConfusionMock{rotateValues: true}
	p := &PathConfusionProbe{Timeout: time.Second, Idle: time.Millisecond}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test", Path: "/api"},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "path_confusion" {
			t.Fatalf("rotating values produced a route-boundary finding: %+v", f)
		}
	}
	if mock.requests.Load() < 5 {
		t.Fatalf("not all variants were measured: %d requests", mock.requests.Load())
	}
}

func TestPathVariantsStayInsideCanonicalPath(t *testing.T) {
	for _, variant := range pathVariants("/api/v1/orders") {
		if strings.HasPrefix(variant, "http:") || strings.HasPrefix(variant, "//evil") {
			t.Fatalf("variant escaped the canonical path: %q", variant)
		}
		if !strings.Contains(variant, "api") {
			t.Fatalf("variant lost the original path: %q", variant)
		}
	}
}
