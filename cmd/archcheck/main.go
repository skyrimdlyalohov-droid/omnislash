// Command archcheck enforces the dependency edges and single-owner rules from
// docs/architecture/experiment-graph.md. It is a read-only static check over
// the repository; run it with `go run ./cmd/archcheck .` or `make arch`.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type sourceFile struct {
	rel  string
	pkg  string
	file *ast.File
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	files, err := collect(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "archcheck:", err)
		os.Exit(2)
	}
	problems := check(files, root)
	for _, problem := range problems {
		fmt.Println("VIOLATION:", problem)
	}
	if len(problems) > 0 {
		fmt.Fprintf(os.Stderr, "archcheck: %d violation(s)\n", len(problems))
		os.Exit(1)
	}
	fmt.Printf("archcheck: OK (%d Go files checked)\n", len(files))
}

func collect(root string) ([]sourceFile, error) {
	fset := token.NewFileSet()
	var out []sourceFile
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "bin":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		out = append(out, sourceFile{
			rel:  filepath.ToSlash(rel),
			pkg:  file.Name.Name,
			file: file,
		})
		return nil
	})
	return out, err
}

func check(files []sourceFile, root string) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	// 1. Forbidden package edges: probe never imports daemon/cmd; daemon never
	// imports cmd. cmd is the composition root and may import both.
	for _, sf := range files {
		for _, imp := range sf.file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(sf.rel, "probe/") &&
				(strings.Contains(path, "/daemon") || strings.Contains(path, "/cmd/")) {
				add("%s imports forbidden package %q", sf.rel, path)
			}
			if strings.HasPrefix(sf.rel, "daemon/") && strings.Contains(path, "/cmd/") {
				add("%s imports forbidden package %q", sf.rel, path)
			}
		}
	}

	// 2. Judge/replay purity: priors and learning must never influence a
	// confirmation or replay decision.
	banned := []string{"prior", "online", "learning", "orchestrator", "experiencestore", "learned_weights"}
	for _, sf := range files {
		if sf.rel != "probe/judges.go" && sf.rel != "probe/verdict.go" && sf.rel != "daemon/replay.go" {
			continue
		}
		ast.Inspect(sf.file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			lower := strings.ToLower(id.Name)
			for _, word := range banned {
				if strings.Contains(lower, word) {
					add("%s references forbidden prior/learning identifier %q", sf.rel, id.Name)
				}
			}
			return true
		})
	}

	// 3. Single connection owner: only Runner.Exchange (probe/exchange.go) may
	// call Dial. H3 uses a packet dialer and is not a TCP ConnSource.
	for _, sf := range files {
		if !strings.HasPrefix(sf.rel, "probe/") || sf.rel == "probe/exchange.go" {
			continue
		}
		ast.Inspect(sf.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Dial" {
				return true
			}
			if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "quic" {
				return true
			}
			add("%s calls Dial outside Runner.Exchange", sf.rel)
			return true
		})
	}

	// 4. Single victim renderer in probe.
	hasRenderer := false
	for _, sf := range files {
		for _, decl := range sf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			if fn.Name.Name == "renderVictimRequest" && sf.rel == "probe/victim.go" {
				hasRenderer = true
			} else if strings.HasPrefix(fn.Name.Name, "renderVictim") {
				add("%s defines a second victim renderer %s", sf.rel, fn.Name.Name)
			}
		}
	}
	if !hasRenderer {
		add("probe/victim.go no longer defines renderVictimRequest")
	}

	// 5. Composition root: daemon.New and probe.NewRunner are wired in cmd.
	// daemon.NewRunnerSet is the one allowed daemon-side factory.
	for _, sf := range files {
		if strings.HasPrefix(sf.rel, "cmd/") || strings.HasPrefix(sf.rel, "examples/") {
			continue
		}
		for _, fn := range functionDecls(sf.file) {
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				ident, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				switch {
				case ident.Name == "daemon" && (sel.Sel.Name == "New" || sel.Sel.Name == "NewRunnerSet"):
					add("%s calls %s.%s outside cmd", sf.rel, ident.Name, sel.Sel.Name)
				case ident.Name == "probe" && sel.Sel.Name == "NewRunner":
					if !(sf.rel == "daemon/daemon.go" && fn.Name.Name == "NewRunnerSet") {
						add("%s calls probe.NewRunner outside cmd", sf.rel)
					}
				}
				return true
			})
		}
	}

	// 6. Single success predicate: ObjectiveMet && ReplayPassed lives only in
	// daemon.verdictReplayed.
	gateCount := 0
	hasJobSucceeded := false
	for _, sf := range files {
		for _, fn := range functionDecls(sf.file) {
			if sf.rel == "daemon/daemon.go" && fn.Name.Name == "jobSucceeded" {
				hasJobSucceeded = true
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				expr, ok := n.(*ast.BinaryExpr)
				if !ok || expr.Op != token.LAND {
					return true
				}
				names := selectorNames(expr)
				if names["ObjectiveMet"] && names["ReplayPassed"] {
					if sf.rel != "daemon/daemon.go" || fn.Name.Name != "verdictReplayed" {
						add("%s:%s computes success outside daemon.verdictReplayed", sf.rel, fn.Name.Name)
					} else {
						gateCount++
					}
				}
				return true
			})
		}
	}
	if gateCount == 0 {
		add("daemon.verdictReplayed no longer gates ObjectiveMet && ReplayPassed")
	}
	if !hasJobSucceeded {
		add("daemon.jobSucceeded is missing")
	}

	// 6b. ReplayPassed may only be assigned by daemon/replay.go, and the typed
	// replay entry points must remain present.
	replayFns := map[string]bool{}
	for _, sf := range files {
		if sf.rel != "daemon/replay.go" {
			continue
		}
		for _, fn := range functionDecls(sf.file) {
			replayFns[fn.Name.Name] = true
		}
	}
	for _, name := range []string{"replayVerdict", "replayTyped"} {
		if !replayFns[name] {
			add("daemon/replay.go no longer defines %s", name)
		}
	}
	for _, sf := range files {
		for _, fn := range functionDecls(sf.file) {
			ast.Inspect(fn, func(n ast.Node) bool {
				assign, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for _, lhs := range assign.Lhs {
					sel, ok := lhs.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "ReplayPassed" {
						continue
					}
					allowed := sf.rel == "daemon/replay.go" ||
						(sf.rel == "probe/verdict.go" && fn.Name.Name == "RefreshVerdict")
					if !allowed {
						add("%s:%s assigns ReplayPassed outside daemon/replay.go", sf.rel, fn.Name.Name)
					}
				}
				return true
			})
		}
	}

	// 7. Single grammar catalog in obfuscation/grammar_catalog.go.
	foundCatalog := false
	for _, sf := range files {
		for _, fn := range functionDecls(sf.file) {
			if fn.Name.Name != "GrammarMutationCatalog" {
				continue
			}
			if sf.rel != "obfuscation/grammar_catalog.go" {
				add("%s defines a second GrammarMutationCatalog", sf.rel)
			} else {
				foundCatalog = true
			}
		}
	}
	if !foundCatalog {
		add("obfuscation/grammar_catalog.go no longer defines GrammarMutationCatalog")
	}

	// 8. Garden config: full standard matrix, no raw payload hints.
	problems = append(problems, checkGardenConfig(root)...)
	sort.Strings(problems)
	return problems
}

func functionDecls(file *ast.File) []*ast.FuncDecl {
	out := make([]*ast.FuncDecl, 0, len(file.Decls))
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			out = append(out, fn)
		}
	}
	return out
}

func selectorNames(node ast.Node) map[string]bool {
	names := map[string]bool{}
	ast.Inspect(node, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			names[sel.Sel.Name] = true
		}
		return true
	})
	return names
}

type gardenConfig struct {
	Jobs []struct {
		Name   string `json:"name"`
		Target struct {
			Addr string `json:"addr"`
		} `json:"target"`
		RawPayloadB64 string `json:"raw_payload_b64"`
		RawPayloadHex string `json:"raw_payload_hex"`
	} `json:"jobs"`
}

func checkGardenConfig(root string) []string {
	path := filepath.Join(root, "examples", "daemon", "http-garden-adaptive.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("garden config: %v", err)}
	}
	var cfg gardenConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return []string{fmt.Sprintf("garden config: invalid json: %v", err)}
	}
	var problems []string
	ports := make(map[int]bool)
	for _, job := range cfg.Jobs {
		if strings.TrimSpace(job.RawPayloadB64) != "" || strings.TrimSpace(job.RawPayloadHex) != "" {
			problems = append(problems, fmt.Sprintf("garden job %s carries a raw payload hint", job.Name))
		}
		if _, portStr, ok := splitHostPort(job.Target.Addr); ok {
			if port, err := strconv.Atoi(portStr); err == nil {
				ports[port] = true
			}
		}
	}
	for port := 18101; port <= 18116; port++ {
		if !ports[port] {
			problems = append(problems, fmt.Sprintf("garden config does not cover port %d", port))
		}
	}
	return problems
}

func splitHostPort(addr string) (string, string, bool) {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 || idx == len(addr)-1 {
		return "", "", false
	}
	return addr[:idx], addr[idx+1:], true
}
