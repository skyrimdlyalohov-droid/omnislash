package omnislash

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// OnlineStatus is the dashboard-facing view of the streaming feedback loop.
// Accuracy here is the EMA of freshly labeled attempts; holdout accuracy stays
// in the weights file's holdout.metrics block.
type OnlineStatus struct {
	Schema          string                `json:"schema,omitempty"`
	State           string                `json:"state"`
	Active          bool                  `json:"active"`
	Available       bool                  `json:"available"`
	Processed       int                   `json:"processed"`
	HoldoutSkipped  int                   `json:"holdout_skipped"`
	Accuracy        float64               `json:"accuracy"`
	AccuracyDelta   float64               `json:"accuracy_delta"`
	AccuracyHistory []OnlineAccuracyPoint `json:"accuracy_history,omitempty"`
	Examples        int                   `json:"examples"`
	Jobs            OnlineJobCounts       `json:"jobs"`
	Outcomes        map[string]int        `json:"outcomes,omitempty"`
	LastError       string                `json:"last_error,omitempty"`
	UpdatedAt       string                `json:"updated_at,omitempty"`
}

type OnlineAccuracyPoint struct {
	Time     string  `json:"time,omitempty"`
	Accuracy float64 `json:"accuracy"`
	Label    float64 `json:"label,omitempty"`
}

type OnlineJobCounts struct {
	Strike     int `json:"strike"`
	Candidates int `json:"candidates"`
}

// UIFeedbackRequest is one manual +/-2.0 label from the dashboard.
type UIFeedbackRequest struct {
	Kind     string            `json:"kind"` // confirm | false-positive
	Host     string            `json:"host,omitempty"`
	Tech     string            `json:"tech,omitempty"`
	CL       int               `json:"cl,omitempty"`
	Path     string            `json:"path,omitempty"`
	Finding  string            `json:"finding,omitempty"`
	Weight   float64           `json:"weight,omitempty"`
	Features map[string]string `json:"features,omitempty"`
}

// UIFeedbackResult is the compact reply from the (removed) feedback runtime.
type UIFeedbackResult struct {
	Weights     string  `json:"weights,omitempty"`
	Action      string  `json:"action,omitempty"`
	Applied     bool    `json:"applied"`
	Reason      string  `json:"reason,omitempty"`
	ScoreBefore float64 `json:"score_before,omitempty"`
	ScoreAfter  float64 `json:"score_after,omitempty"`
	ScoreDelta  float64 `json:"score_delta,omitempty"`
	Output      string  `json:"output,omitempty"`
}

// OnlineLoopOptions names every file owned by the streaming loop. Relative
// paths are resolved against WorkDir. ScriptPath is the streaming worker;
// FeedbackScriptPath is the CLI that applies manual labels to weights.
type OnlineLoopOptions struct {
	WorkDir     string
	AuditPath   string
	WeightsPath string
	JobsPath    string
	OffsetPath  string
	StatusPath  string
	ControlPath string
	// ScriptPath is the stdlib-only streaming worker. Empty keeps the
	// repository default installed by DefaultOnlineLoopOptions.
	ScriptPath string
	Interval   time.Duration
}

// DefaultOnlineLoopOptions returns the repository-relative state paths used by
// both omnislashd and omnislash serve.
func DefaultOnlineLoopOptions(workDir string) OnlineLoopOptions {
	return OnlineLoopOptions{
		WorkDir:     workDir,
		WeightsPath: "state/learned_weights.json",
		JobsPath:    "state/jobs_online.json",
		OffsetPath:  "state/online_offset.json",
		StatusPath:  "state/online_status.json",
		ControlPath: "state/online_control.json",
		ScriptPath:  "research/online_loop.py",
		Interval:    2 * time.Second,
	}
}

func (o OnlineLoopOptions) abs(path string) string {
	return uiResolve(o.WorkDir, path)
}

type onlineLogWriter struct{ logger *slog.Logger }

func (w *onlineLogWriter) Write(b []byte) (int, error) {
	if w.logger != nil {
		w.logger.Debug("python helper", "line", strings.TrimSpace(string(b)))
	}
	return len(b), nil
}

// ToggleOnline writes a monotonic control file that the dashboard reads.
func ToggleOnline(opts OnlineLoopOptions, enabled bool) error {
	path := opts.abs(opts.ControlPath)
	if path == "" {
		return fmt.Errorf("online control path is empty")
	}
	current, _ := readJSONFile(path)
	seq := 1
	if current != nil {
		if value, ok := current["seq"].(float64); ok {
			seq = int(value) + 1
		}
		if enabledValue, ok := current["enabled"].(bool); ok && enabledValue == enabled {
			// Still write a fresh seq so an observer can see the request.
			seq++
		}
	}
	return atomicWriteJSON(path, map[string]any{
		"enabled":      enabled,
		"seq":          seq,
		"requested_at": time.Now().UTC().Format(time.RFC3339),
	})
}

// OnlineSnapshot reads the status file published by the offline trainer. A
// missing status is reported honestly as unavailable; there is no runtime
// Python worker to query.
func OnlineSnapshot(opts OnlineLoopOptions) OnlineStatus {
	status := OnlineStatus{State: "PAUSED", Available: false}
	raw, err := readJSONFile(opts.abs(opts.StatusPath))
	if err == nil && raw != nil {
		status.Available = true
		if value, ok := raw["schema"].(string); ok {
			status.Schema = value
		}
		if value, ok := raw["state"].(string); ok {
			status.State = value
		}
		if value, ok := raw["active"].(bool); ok {
			status.Active = value
		}
		status.Processed = intField(raw, "processed")
		status.HoldoutSkipped = intField(raw, "holdout_skipped")
		status.Examples = intField(raw, "examples")
		status.Accuracy = floatField(raw, "accuracy")
		status.AccuracyDelta = floatField(raw, "accuracy_delta")
		if counts, ok := raw["outcomes"].(map[string]any); ok {
			status.Outcomes = make(map[string]int, len(counts))
			for name, value := range counts {
				status.Outcomes[name] = intField(map[string]any{name: value}, name)
			}
		}
		if value, ok := raw["last_error"].(string); ok {
			status.LastError = value
		}
		if value, ok := raw["updated_at"].(string); ok {
			status.UpdatedAt = value
		}
		if history, ok := raw["accuracy_history"].([]any); ok {
			for _, item := range history {
				point, ok := item.(map[string]any)
				if !ok {
					continue
				}
				entry := OnlineAccuracyPoint{
					Accuracy: floatField(point, "accuracy"),
					Label:    floatField(point, "label"),
				}
				if value, ok := point["time"].(string); ok {
					entry.Time = value
				}
				status.AccuracyHistory = append(status.AccuracyHistory, entry)
			}
		}
		if jobs, ok := raw["jobs"].(map[string]any); ok {
			status.Jobs = OnlineJobCounts{
				Strike:     intField(jobs, "strike"),
				Candidates: intField(jobs, "candidates"),
			}
		}
	}
	if control, err := readJSONFile(opts.abs(opts.ControlPath)); err == nil && control != nil {
		if enabled, ok := control["enabled"].(bool); ok && !enabled {
			status.State = "PAUSED"
			status.Active = false
		}
	}
	if status.State == "" {
		status.State = "PAUSED"
	}
	return status
}

// RunOnlineLoopOnce invokes one stdlib-only online_loop.py pass. The worker
// owns the audit offset, weights and status files; this function only supplies
// paths and a bounded timeout.
func RunOnlineLoopOnce(ctx context.Context, opts OnlineLoopOptions) error {
	script := opts.abs(opts.ScriptPath)
	if script == "" {
		return fmt.Errorf("online loop script path is empty")
	}
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("online loop script: %w", err)
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "python3", script,
		"--audit", opts.abs(opts.AuditPath),
		"--weights", opts.abs(opts.WeightsPath),
		"--offset", opts.abs(opts.OffsetPath),
		"--status", opts.abs(opts.StatusPath),
		"--control", opts.abs(opts.ControlPath),
		"--once",
	)
	cmd.Dir = opts.abs(opts.WorkDir)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("online loop: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// ApplyOnlineFeedback applies one dashboard label through the same stdlib
// worker. The script validates and atomically rewrites weights; the returned
// JSON is the compact dashboard reply.
func ApplyOnlineFeedback(ctx context.Context, opts OnlineLoopOptions, req UIFeedbackRequest) (UIFeedbackResult, error) {
	var result UIFeedbackResult
	script := opts.abs(opts.ScriptPath)
	if _, err := os.Stat(script); err != nil {
		return result, fmt.Errorf("online feedback script: %w", err)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return result, err
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "python3", script,
		"--feedback",
		"--weights", opts.abs(opts.WeightsPath),
		"--status", opts.abs(opts.StatusPath),
		"--control", opts.abs(opts.ControlPath),
	)
	cmd.Dir = opts.abs(opts.WorkDir)
	cmd.Stdin = bytes.NewReader(payload)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return result, fmt.Errorf("online feedback: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if err := json.Unmarshal(output, &result); err != nil {
		return result, fmt.Errorf("online feedback reply: %w", err)
	}
	// Validate the rewritten document before the daemon hot-reloads it.
	raw, err := os.ReadFile(opts.abs(opts.WeightsPath))
	if err != nil {
		return result, fmt.Errorf("online feedback weights: %w", err)
	}
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return result, fmt.Errorf("online feedback weights json: %w", err)
	}
	return result, nil
}

func intField(obj map[string]any, key string) int {
	if value, ok := obj[key].(float64); ok {
		return int(value)
	}
	return 0
}

func floatField(obj map[string]any, key string) float64 {
	if value, ok := obj[key].(float64); ok {
		return value
	}
	return 0
}

func readJSONFile(path string) (map[string]any, error) {
	if path == "" {
		return nil, fmt.Errorf("empty path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// atomicWriteJSON mirrors the python side so both processes use temp+replace.
func atomicWriteJSON(path string, value any) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(parent, ".tmp-omnislash-ctrl-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
