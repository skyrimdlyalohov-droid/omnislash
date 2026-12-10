package probe

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

type corpusReport struct {
	Root              string         `json:"root"`
	Files             int            `json:"files"`
	H2SpecCases       int            `json:"h2spec_cases"`
	QIFSFiles         int            `json:"qifs_files"`
	QIFSHeaders       int            `json:"qifs_headers"`
	QPACKRoundTrips   int            `json:"qpack_roundtrips"`
	SmugglerMutations int            `json:"smuggler_mutations"`
	GoTestWAFPayloads int            `json:"gotestwaf_payloads"`
	TReqsPayloads     int            `json:"treqs_payloads"`
	WAFFLEDPayloads   int            `json:"waffled_payloads"`
	H2SmuglVariants   int            `json:"h2smugl_variants"`
	ParsedPayloads    int            `json:"parsed_payloads"`
	CEGISRuns         int            `json:"cegis_runs"`
	Panics            int            `json:"panics"`
	Hangs             int            `json:"hangs"`
	Errors            []string       `json:"errors,omitempty"`
	BySource          map[string]int `json:"by_source"`
}

func TestExternalCorpusRobustness(t *testing.T) {
	root := filepath.Join("..", "benchdata", "external")
	if _, err := os.Stat(root); err != nil {
		t.Skip("external corpora not present; run scripts/fetch_bench_corpora.sh")
	}
	report := corpusReport{Root: root, BySource: map[string]int{}}
	var payloads []struct {
		source string
		text   string
	}

	// h2spec: count declared test cases from the RFC test groups.
	h2spec := filepath.Join(root, "h2spec")
	_ = filepath.Walk(h2spec, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		report.Files++
		report.H2SpecCases += strings.Count(string(data), "Desc:")
		return nil
	})

	// qifs: static header blocks; round-trip every header through qpack.
	qifs := filepath.Join(root, "qifs")
	_ = filepath.Walk(qifs, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".qif") {
			return nil
		}
		report.Files++
		report.QIFSFiles++
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			name, value, ok := strings.Cut(line, "\t")
			if !ok || name == "" {
				continue
			}
			report.QIFSHeaders++
			var buf strings.Builder
			enc := qpack.NewEncoder(&buf)
			if err := enc.WriteField(qpack.HeaderField{Name: name, Value: value}); err != nil {
				report.Errors = append(report.Errors, path+": encode: "+err.Error())
				continue
			}
			_ = enc.Close()
			dec := qpack.NewDecoder().Decode([]byte(buf.String()))
			got, err := dec()
			if err != nil || got.Name != name || got.Value != value {
				report.Errors = append(report.Errors, path+": decode mismatch")
				continue
			}
			report.QPACKRoundTrips++
		}
		_ = f.Close()
		return nil
	})

	// GoTestWAF: extract payload: values from YAML test cases.
	gotestwaf := filepath.Join(root, "gotestwaf", "testcases")
	_ = filepath.Walk(gotestwaf, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || (!strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml")) {
			return nil
		}
		report.Files++
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		inPayload := false
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "payload:") {
				value := strings.TrimSpace(strings.TrimPrefix(trimmed, "payload:"))
				value = strings.Trim(value, `"'`)
				if value != "" {
					report.GoTestWAFPayloads++
					payloads = append(payloads, struct{ source, text string }{"gotestwaf", value})
				}
				inPayload = true
				continue
			}
			if inPayload {
				if strings.HasPrefix(trimmed, "- ") {
					value := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
					value = strings.Trim(value, `"'`)
					if value != "" {
						report.GoTestWAFPayloads++
						payloads = append(payloads, struct{ source, text string }{"gotestwaf", value})
					}
					continue
				}
				if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
					inPayload = false
				}
			}
		}
		return nil
	})

	// Smuggler: count mutation names and extract literal gadgets.
	smugglerRe := regexp.MustCompile(`render_template\("([^"]*)"\)`)
	smuggler := filepath.Join(root, "smuggler", "configs")
	_ = filepath.Walk(smuggler, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".py") {
			return nil
		}
		report.Files++
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		report.SmugglerMutations += strings.Count(string(data), "mutations[")
		for _, match := range smugglerRe.FindAllStringSubmatch(string(data), -1) {
			payloads = append(payloads, struct{ source, text string }{"smuggler", match[1]})
		}
		return nil
	})

	// T-Reqs: use the grammar examples as request payloads.
	treqs := filepath.Join(root, "t-reqs", "misc")
	_ = filepath.Walk(treqs, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		report.Files++
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		report.TReqsPayloads++
		payloads = append(payloads, struct{ source, text string }{"t-reqs", string(data)})
		return nil
	})

	// WAFFLED: publicwww study lines as payloads.
	waffled := filepath.Join(root, "waffled", "publicwww", "publicwww-study.txt")
	if data, err := os.ReadFile(waffled); err == nil {
		report.Files++
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "==") {
				continue
			}
			report.WAFFLEDPayloads++
			payloads = append(payloads, struct{ source, text string }{"waffled", line})
		}
	}

	// http2smugl: count variants from the source.
	if data, err := os.ReadFile(filepath.Join(root, "http2smugl", "smuggle.go")); err == nil {
		report.Files++
		report.H2SmuglVariants = strings.Count(string(data), "case ")
	}

	for _, payload := range payloads {
		report.BySource[payload.source]++
		if err := runWithTimeout(1*time.Second, func() {
			_ = obfuscation.ParseRequestAST([]byte(payload.text))
		}); err != nil {
			if strings.Contains(err.Error(), "panic") {
				report.Panics++
			} else {
				report.Hangs++
			}
			report.Errors = append(report.Errors, payload.source+": "+err.Error())
			continue
		}
		report.ParsedPayloads++
	}
	// Grammar synthesis is heavier: run it on a bounded sample.
	for i, payload := range payloads {
		if i >= 50 {
			break
		}
		if err := runWithTimeout(2*time.Second, func() {
			synth := &obfuscation.GrammarCEGISSynthesizer{
				Base:          []byte(payload.text),
				MaxCandidates: 8,
			}
			_, _ = synth.Synthesize()
		}); err != nil {
			if strings.Contains(err.Error(), "panic") {
				report.Panics++
			} else {
				report.Hangs++
			}
			report.Errors = append(report.Errors, payload.source+" cegis: "+err.Error())
			continue
		}
		report.CEGISRuns++
	}

	data, _ := json.MarshalIndent(report, "", "  ")
	out := filepath.Join(root, "corpus_report.json")
	_ = os.WriteFile(out, append(data, '\n'), 0o644)
	t.Logf("corpus report: %s", out)
	t.Logf("files=%d h2spec_cases=%d qifs=%d qpack_roundtrips=%d payloads=%d parsed=%d cegis=%d panics=%d hangs=%d",
		report.Files, report.H2SpecCases, report.QIFSFiles, report.QPACKRoundTrips,
		len(payloads), report.ParsedPayloads, report.CEGISRuns, report.Panics, report.Hangs)
	if report.Panics > 0 || report.Hangs > 0 {
		t.Fatalf("corpus robustness failures: panics=%d hangs=%d errors=%v", report.Panics, report.Hangs, report.Errors)
	}
}

func runWithTimeout(timeout time.Duration, fn func()) error {
	done := make(chan any, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- r
			}
		}()
		fn()
		done <- nil
	}()
	select {
	case result := <-done:
		if result != nil {
			return &panicError{value: result}
		}
		return nil
	case <-time.After(timeout):
		return &hangError{}
	}
}

type panicError struct{ value any }

func (e *panicError) Error() string { return fmt.Sprintf("panic: %v", e.value) }

type hangError struct{}

func (e *hangError) Error() string { return "hang" }
