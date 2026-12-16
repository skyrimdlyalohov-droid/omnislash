// Package daemon turns probes into a long-running service: jobs are declared in
// a JSON file, scheduled on an interval, retried, and recorded as JSONL. Every
// attempt still goes through probe.Runner, so one attempt uses one pinned
// session and one set of sockets; the daemon never dials a target itself.
package daemon

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// Target is the probe target descriptor.
type Target = probe.Target

// Config is the daemon configuration file.
type Config struct {
	// OmnislashConfig is the transport config: trust tier, scope, pool.
	OmnislashConfig string `json:"omnislash_config"`
	// Proxies is an optional proxy list. Empty means direct egress, which
	// requires trust_tier=trusted and allow_direct=true in the transport config.
	Proxies string `json:"proxies"`
	// PoolStateFile is an optional last-good pool file. On startup its entries
	// are merged with Proxies before admission, and after admission the merged
	// accepted set is written back (0600) so proven exits survive between runs
	// instead of being re-admitted from scratch every time.
	PoolStateFile string `json:"pool_state_file,omitempty"`
	// LogFile receives one JSON object per attempt. Empty logs to stderr only.
	LogFile string `json:"log_file"`
	// PoCDir receives the byte-exact .http files exported for significant
	// findings. Empty means a poc/ directory next to log_file (relative paths
	// are resolved against this config's directory).
	PoCDir string `json:"poc_dir,omitempty"`
	// PollInterval is how often the scheduler looks for due jobs.
	PollInterval omnislash.Duration `json:"poll_interval"`
	// Concurrency bounds simultaneously running jobs.
	Concurrency int `json:"concurrency"`
	// ExitOnSuccess stops the daemon after the first successful job. This is the
	// CI/lab mode: one command, one verdict, process exit.
	ExitOnSuccess bool `json:"exit_on_success"`
	// ControlAddr enables a localhost control endpoint (/healthz, /status).
	ControlAddr string `json:"control_addr"`

	// LearningEnabled turns on the audit-log feedback loop. Nil means enabled:
	// the daemon reads its own JSONL audit log at startup and uses observed
	// success rates to rank variants and mutations on subsequent attempts.
	LearningEnabled *bool `json:"learning_enabled,omitempty"`
	// LearningPolicy controls epsilon-greedy exploration. One roll is taken per
	// attempt and shared by every ranking stage, so exploration never stacks to
	// ~22.5%. Epsilon decays exponentially until it reaches EpsilonMin.
	LearningPolicy LearningPolicy `json:"learning_policy,omitempty"`
	// LearningSources are additional audit JSONL files to replay at startup.
	// Paths are resolved against the daemon config directory. The daemon's own
	// log_file is always included in addition to these.
	LearningSources []string `json:"learning_sources,omitempty"`

	// OnlineLearning is retained for config compatibility. The runtime Python
	// worker was removed, so this no longer starts a subprocess.
	OnlineLearning *bool `json:"online_learning,omitempty"`
	// OnlinePaths overrides the state files produced by the offline trainer.
	// Relative paths are resolved against this config's directory.
	OnlinePaths OnlineLearningPaths `json:"online_paths,omitempty"`

	// FullAuto enables the safety-gated recon -> learning -> controlled attack
	// pipeline. It is off unless -full-auto or full_auto.enabled is set.
	FullAuto FullAutoConfig `json:"full_auto,omitempty"`

	// BizLogic declares the two-capsule authorized audit contour. Secrets are
	// read from the whitelisted OMNI_* environment variables at load time.
	BizLogic BizLogicConfig `json:"bizlogic,omitempty"`

	Jobs []JobConfig `json:"jobs"`
}

// FullAutoRoute is one explicitly authorized host/path pair. Unlike the legacy
// `targets` strings, a route keeps its path through recon, differential-fuzz,
// smuggling and gadget stages, so heterogeneous API/legacy routes can be
// tested independently on the same host.
type FullAutoRoute struct {
	Addr    string         `json:"addr"`
	Host    string         `json:"host,omitempty"`
	Path    string         `json:"path,omitempty"`
	Headers []probe.Header `json:"headers,omitempty"`
}

// FullAutoConfig is the -full-auto policy. Every default is deliberately
// conservative: one request per second, GET carriers, a five-minute WAF
// cooldown and a hard stop before any impact validation.
type FullAutoConfig struct {
	Enabled bool `json:"enabled"`
	// Targets are host:port strings. Empty means "every configured job target".
	Targets []string `json:"targets,omitempty"`
	// Routes are explicit host/path targets. When non-empty they replace both
	// Targets and the job fallback. Every route is still scope-checked.
	Routes []FullAutoRoute `json:"routes,omitempty"`
	// Endpoints are additional recon/attack paths. Empty means ["/"].
	Endpoints []string `json:"endpoints,omitempty"`
	// TLS is the transport mode for the probe session: h1 (default), h2 or none.
	TLS string `json:"tls,omitempty"`
	// TLSCandidates are the fingerprints ranked by self-learning. The transport
	// pins the actual ClientHello; the chosen label is audited.
	TLSCandidates []string `json:"tls_candidates,omitempty"`
	// MutationCandidates are grammar mutation names ranked by self-learning.
	// The defaults are GET-only framing mutations.
	MutationCandidates []string `json:"mutation_candidates,omitempty"`
	TechStack          []string `json:"tech_stack,omitempty"`
	// SmuggleVariants are the framing variants tried after differential-fuzz.
	SmuggleVariants []string `json:"smuggle_variants,omitempty"`
	// Pairs is the differential-fuzz pair count. Default 3.
	Pairs int `json:"pairs,omitempty"`
	// BaselineSamples is how many clean GETs calibrate the NCD baseline.
	BaselineSamples int `json:"baseline_samples,omitempty"`
	// RateLimit is the global probe interval. 0 means 1s; negative disables
	// the limiter (lab/test only).
	RateLimit omnislash.Duration `json:"rate_limit,omitempty"`
	// WAFCooldown pauses a target after a stop status. Default 5m.
	WAFCooldown omnislash.Duration `json:"waf_cooldown,omitempty"`
	// StopStatuses trigger an immediate cooldown. Default [429, 503].
	StopStatuses []int `json:"stop_statuses,omitempty"`
	// BlockStatuses trigger a cooldown after BlockThreshold occurrences.
	// Default [403] with threshold 1: the safe pipeline treats even one WAF
	// rejection as a stop, which is stricter than "repeated 403".
	BlockStatuses  []int `json:"block_statuses,omitempty"`
	BlockThreshold int   `json:"block_threshold,omitempty"`
	// ImpactPaths are escalation prefixes that require --force-impact.
	// Default ["/pay", "/admin"].
	ImpactPaths []string `json:"impact_paths,omitempty"`
	// SafePOSTPaths lists the only paths where a POST carrier is allowed.
	// Empty means GET-only.
	SafePOSTPaths []string `json:"safe_post_paths,omitempty"`
	// SafePOSTBody is the read-only body carried by POST framing mutations on
	// the paths above. Empty keeps the historical terminal chunk. A GraphQL
	// introspection body such as {"query":"{__typename}"} is safe because it
	// cannot create, update or delete application state.
	SafePOSTBody string `json:"safe_post_body,omitempty"`
	// ForceImpact is the manual escalation flag. It is never set by default and
	// must come from --force-impact.
	ForceImpact bool `json:"force_impact,omitempty"`
	// PoCDir receives raw PoC files. Default runs/full-auto/poc.
	PoCDir string `json:"poc_dir,omitempty"`
	// Timeout bounds each recon/attack request. Default 10s.
	Timeout omnislash.Duration `json:"timeout,omitempty"`
	// TargetTimeout bounds the whole pipeline for one target (recon+attack).
	// Zero means no per-target deadline: a stuck target keeps the sequential
	// loop busy and starves every later route when the outer run is bounded
	// by an external timeout. When set, the target's context is cancelled
	// after the deadline and the loop moves to the next route.
	TargetTimeout omnislash.Duration `json:"target_timeout,omitempty"`
	// Idle bounds the wait for late responses. Default 2s.
	Idle omnislash.Duration `json:"idle,omitempty"`
	// JitterMaxIQR bounds the differential-fuzz jitter gate. The probe default
	// is 25ms; noisy public proxy pools need an explicitly looser value.
	JitterMaxIQR omnislash.Duration `json:"jitter_max_iqr,omitempty"`
	// TransportRetries is how many extra probe attempts a transport failure
	// gets before the target is stopped. Each retry goes through the pool's
	// normal dial, so it can land on a different proxy. Default 2.
	TransportRetries int `json:"transport_retries,omitempty"`

	// GadgetMode selects the discovery stage: "chained" (default) waits for a
	// desync verdict; "standalone"/"unkeyed-cache" runs after recon on live
	// targets and verifies canary reflection plus cache persistence.
	GadgetMode        string   `json:"gadget_mode,omitempty"`
	GadgetHeaders     []string `json:"gadget_headers,omitempty"`
	GadgetBatchSize   int      `json:"gadget_batch_size,omitempty"`
	GadgetMaxRequests int      `json:"gadget_max_requests,omitempty"`
	// GadgetAfterDesync keeps the chained stage enabled in addition to the
	// configured standalone stage. Nil means true.
	GadgetAfterDesync *bool `json:"gadget_after_desync,omitempty"`
	// AutoCaidoPush forwards confirmed high-signal findings to the local Caido
	// bridge without an operator click. It is off by default.
	AutoCaidoPush bool `json:"auto_caido_push,omitempty"`
	// ContinueAfterFinding lets the remaining routes run after one confirmed
	// finding. Each finding still parks its own result at
	// AWAITING_HUMAN_VERIFICATION and never triggers impact validation; the
	// default false keeps the historical global stop.
	ContinueAfterFinding bool `json:"continue_after_finding,omitempty"`
}

// withDefaults fills the safety policy without mutating the caller's config.
func (c FullAutoConfig) withDefaults() FullAutoConfig {
	if len(c.Endpoints) == 0 {
		c.Endpoints = []string{"/"}
	}
	if c.TLS == "" {
		c.TLS = "h1"
	}
	if len(c.TLSCandidates) == 0 {
		c.TLSCandidates = []string{"chrome", "firefox"}
	}
	if len(c.MutationCandidates) == 0 {
		c.MutationCandidates = []string{"chunk_extensions", "boundary_shift"}
	}
	if len(c.SmuggleVariants) == 0 {
		c.SmuggleVariants = []string{string(probe.VariantCLTE)}
	}
	if c.Pairs <= 0 {
		c.Pairs = 3
	}
	if c.BaselineSamples <= 0 {
		c.BaselineSamples = 2
	}
	if c.RateLimit == 0 {
		c.RateLimit = omnislash.Duration(time.Second)
	}
	if c.RateLimit < 0 {
		c.RateLimit = 0
	}
	if c.WAFCooldown <= 0 {
		c.WAFCooldown = omnislash.Duration(5 * time.Minute)
	}
	if len(c.StopStatuses) == 0 {
		c.StopStatuses = []int{429, 503}
	}
	if len(c.BlockStatuses) == 0 {
		c.BlockStatuses = []int{403}
	}
	if c.BlockThreshold <= 0 {
		c.BlockThreshold = 1
	}
	if len(c.ImpactPaths) == 0 {
		c.ImpactPaths = []string{"/pay", "/admin"}
	}
	if c.PoCDir == "" {
		c.PoCDir = filepath.Join("runs", "full-auto", "poc")
	}
	if c.Timeout <= 0 {
		c.Timeout = omnislash.Duration(10 * time.Second)
	}
	if c.Idle <= 0 {
		c.Idle = omnislash.Duration(2 * time.Second)
	}
	if c.JitterMaxIQR <= 0 {
		c.JitterMaxIQR = omnislash.Duration(25 * time.Millisecond)
	}
	if c.TransportRetries < 0 {
		c.TransportRetries = 0
	}
	if c.TransportRetries == 0 {
		c.TransportRetries = 2
	}
	return c
}

// gadgetMode is the discovery stage selected for the safe pipeline. Chained is
// the default: no gadget bytes are sent until a desync verdict exists.
func (c FullAutoConfig) gadgetMode() probe.GadgetMode {
	if c.GadgetMode == "" {
		return probe.GadgetChained
	}
	return probe.GadgetMode(c.GadgetMode)
}

// gadgetAfterDesync reports whether the chained stage runs after a confirmed
// desync. It is on unless the operator explicitly disables it.
func (c FullAutoConfig) gadgetAfterDesync() bool {
	return c.GadgetAfterDesync == nil || *c.GadgetAfterDesync
}

// impactPath reports whether path is an escalation target. Comparison is
// case-insensitive and ignores the query string.
func (c FullAutoConfig) impactPath(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	for _, prefix := range c.ImpactPaths {
		prefix = strings.ToLower(strings.TrimSpace(prefix))
		if prefix == "" {
			continue
		}
		if p == prefix || strings.HasPrefix(p, strings.TrimRight(prefix, "/")+"/") {
			return true
		}
	}
	return false
}

// safePOST reports whether a POST carrier is allowed for path.
func (c FullAutoConfig) safePOST(path string) bool {
	p := path
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	for _, allowed := range c.SafePOSTPaths {
		if strings.TrimSpace(allowed) == p {
			return true
		}
	}
	return false
}

// LearningPolicy is the exploration schedule for learned rankings.
// Epsilon starts at 0.12 (inside the 10-15% band), decays per observed attempt
// and never drops below EpsilonMin. Explicit zeros mean "use the defaults".
type LearningPolicy struct {
	Epsilon      float64 `json:"epsilon,omitempty"`
	EpsilonMin   float64 `json:"epsilon_min,omitempty"`
	EpsilonDecay float64 `json:"epsilon_decay,omitempty"`
}

func (p LearningPolicy) withDefaults() LearningPolicy {
	if p.Epsilon <= 0 {
		p.Epsilon = 0.12
	}
	if p.EpsilonMin <= 0 {
		p.EpsilonMin = 0.02
	}
	if p.EpsilonDecay <= 0 {
		p.EpsilonDecay = 0.995
	}
	return p
}

// epsilonAt returns the exploration probability after n observed attempts.
func (p LearningPolicy) epsilonAt(n int64) float64 {
	p = p.withDefaults()
	if n < 0 {
		n = 0
	}
	value := p.EpsilonMin + (p.Epsilon-p.EpsilonMin)*math.Pow(p.EpsilonDecay, float64(n))
	if value < p.EpsilonMin {
		return p.EpsilonMin
	}
	if value > p.Epsilon {
		return p.Epsilon
	}
	return value
}

// OnlineLearningPaths names the files owned by the streaming feedback loop.
type OnlineLearningPaths struct {
	// WorkDir is the directory the offline trainer runs from (defaults to the
	// process CWD).
	WorkDir     string `json:"work_dir,omitempty"`
	WeightsPath string `json:"weights_path,omitempty"`
	JobsPath    string `json:"jobs_path,omitempty"`
	OffsetPath  string `json:"offset_path,omitempty"`
	StatusPath  string `json:"status_path,omitempty"`
	ControlPath string `json:"control_path,omitempty"`
	ScriptPath  string `json:"script_path,omitempty"`
}

// TargetConfig is the dial target and the request authority.
type TargetConfig struct {
	Addr string `json:"addr"`
	Host string `json:"host"`
	Path string `json:"path"`
	// Headers are injected into every request built from this target. The
	// bizlogic loader fills them from the authorized capsule; they are never
	// written to the audit log.
	Headers []probe.Header `json:"headers,omitempty"`
	// SafePOSTBody carries the pre-approved read-only body for POST framing
	// mutations on paths listed in safe_post_paths. It is never inferred from
	// untrusted input.
	SafePOSTBody string `json:"safe_post_body,omitempty"`
}

// JobConfig declares one automated probe.
type JobConfig struct {
	Name    string       `json:"name"`
	Enabled *bool        `json:"enabled,omitempty"`
	Target  TargetConfig `json:"target"`

	// TLS is "h1" (default), "h2" or "none".
	TLS string `json:"tls"`
	// Probe is "smuggle-chain", "smuggle", "race" or "h2race".
	Probe string `json:"probe"`

	Variant      string `json:"variant"`
	VictimMethod string `json:"victim_method"`
	VictimPath   string `json:"victim_path"`

	// Smuggled request fields for the TE.CL variant of smuggle-chain and the
	// H2.CL probe. Smuggled* describe the HTTP/1.1 request carried in the
	// surplus DATA; Body, when set, is written verbatim instead.
	SmuggledMethod string `json:"smuggled_method"`
	SmuggledPath   string `json:"smuggled_path"`
	SmuggledHost   string `json:"smuggled_host"`
	SmuggledBody   string `json:"smuggled_body"`
	SmuggledPrefix string `json:"smuggled_prefix"`
	Body           string `json:"body"`

	// H3.CL fields. VictimBurst is the number of parallel victim streams;
	// H3Insecure skips QUIC certificate verification for lab targets only.
	VictimBurst int  `json:"victim_burst,omitempty"`
	H3Insecure  bool `json:"h3_insecure,omitempty"`

	// H2.CL fields. DeclaredLength is the HTTP/2 content-length header; the
	// surplus DATA is the smuggled request. Authority overrides :authority.
	DeclaredLength  int    `json:"declared_length"`
	DeclaredLengths []int  `json:"declared_lengths"`
	Authority       string `json:"authority"`
	Scheme          string `json:"scheme"`
	// SameConnectionVictim reuses the poisoned h2 connection; SkipVictim leaves
	// the smuggled response for the lab's real browser.
	SameConnectionVictim bool               `json:"same_connection_victim"`
	SkipVictim           bool               `json:"skip_victim"`
	HoldAfterPoison      omnislash.Duration `json:"hold_after_poison"`
	ReadExtraStream      bool               `json:"read_extra_stream"`

	SuccessContains string `json:"success_contains"`
	// SuccessFinding requires a finding of this kind. It is how a job states
	// "cache_poisoned", not merely "the probe completed".
	SuccessFinding string `json:"success_finding"`
	PoisonPath     string `json:"poison_path"`
	// PoisonHeaders are extra request headers the cache-poison probe sends on
	// the poisoner request only. Empty values are replaced with the probe's
	// per-run marker so an operator passes names, not secrets.
	PoisonHeaders []string `json:"poison_headers,omitempty"`
	GadgetPath    string   `json:"gadget_path"`
	Host          string   `json:"host"`
	TunnelHost    string   `json:"tunnel_host"`
	PaddingPaths  []string `json:"padding_paths"`
	Count         int      `json:"count"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	SingleUse     bool     `json:"single_use"`

	// CEGIS enables the online counterexample-guided grammar loop for
	// smuggle-chain. Each candidate is sent over a fresh connection from the
	// same pinned session; 400/501 grammars are excluded. Opt-in because it
	// adds one request per candidate.
	CEGIS bool `json:"cegis,omitempty"`
	// Iterations is the probe-internal iteration budget. For smuggle-chain it
	// is the number of poison/victim chain attempts; differential-fuzz and
	// gadget use it only when pairs/gadget_max_requests are not set. Attempts
	// stays the outer scheduled retry count, so a deep probe run is not
	// multiplied by the scheduler.
	Iterations int `json:"iterations,omitempty"`
	// CEGISMaxCandidates bounds the grammar verification budget. Zero keeps the
	// synthesizer's conservative default.
	CEGISMaxCandidates int `json:"cegis_max_candidates,omitempty"`
	// CEGISOrder is the highest composition order (2 or 3). Zero keeps 3.
	CEGISOrder int `json:"cegis_order,omitempty"`
	// MPSPairWeights couples grammar classes for the CEGIS composition score.
	// The offline trainer writes them; an operator job may override them.
	MPSPairWeights map[string]float64 `json:"mps_pair_weights,omitempty"`

	// SplitWrites emits the carrier payload as two pivot-aligned records and
	// fits the Koopman DMD phase from the observed latency samples. DesyncPivot
	// overrides the detected CL/TE boundary; BufferPhaseOmega seeds the reset
	// frequency before the DMD fit is available.
	SplitWrites      bool    `json:"split_writes,omitempty"`
	DesyncPivot      int     `json:"desync_pivot,omitempty"`
	BufferPhaseOmega float64 `json:"buffer_phase_omega,omitempty"`

	// Differential-fuzz fields.
	Mutations        []string           `json:"mutations"`
	TechStack        []string           `json:"tech_stack"`
	Pairs            int                `json:"pairs"`
	JitterMaxIQR     omnislash.Duration `json:"jitter_max_iqr"`
	Hold             omnislash.Duration `json:"hold"`
	NeighborShiftNCD float64            `json:"neighbor_shift_ncd"`
	// RobustAlpha is the e-value false-alarm level; AnomalyShiftMS raises the
	// band that triggers an early sequential stop. Both are optional: the probe
	// keeps its conservative defaults when they are zero.
	RobustAlpha    float64 `json:"robust_alpha,omitempty"`
	AnomalyShiftMS float64 `json:"anomaly_shift_ms,omitempty"`

	// Gadget discovery fields. An empty GadgetMode means chained: the job is
	// only meaningful after FE_Closed_BE_Waiting. "standalone" and
	// "unkeyed-cache" test live targets directly and verify cache persistence.
	GadgetMode        string   `json:"gadget_mode,omitempty"`
	GadgetHeaders     []string `json:"gadget_headers,omitempty"`
	GadgetBatchSize   int      `json:"gadget_batch_size,omitempty"`
	GadgetMaxRequests int      `json:"gadget_max_requests,omitempty"`
	GadgetMaxAttempts int      `json:"gadget_max_attempts,omitempty"`
	GadgetThreshold   float64  `json:"gadget_structural_threshold,omitempty"`
	AutoCaidoPush     *bool    `json:"auto_caido_push,omitempty"`

	// Raw replay / universal key fields. For smuggle-chain the same fields
	// supply the exact carrier request bytes instead of the built-in variant.
	RawPayloadB64 string `json:"raw_payload_b64"`
	RawPayloadHex string `json:"raw_payload_hex"`

	// Upgrade-desync fields.
	UpgradeType string `json:"upgrade_type"` // websocket, grpc, h2c

	// New single-account mechanics. All of them use Target.Headers as the only
	// identity; OOB adds the OMNI_OOB_HOST collision headers when enabled.
	OOB bool `json:"oob,omitempty"`

	// WCD path-delimiter discovery. Verify defaults to true.
	WCDDelimiters []string `json:"wcd_delimiters,omitempty"`
	WCDVerify     *bool    `json:"wcd_verify,omitempty"`
	WCDThreshold  float64  `json:"wcd_threshold,omitempty"`

	// Error-driven schema miner.
	SchemaSeeds       []string `json:"schema_seeds,omitempty"`
	SchemaMaxFields   int      `json:"schema_max_fields,omitempty"`
	SchemaMaxRequests int      `json:"schema_max_requests,omitempty"`

	// Single-account IDOR / mass-assignment entropy diff.
	IDORObjectID   string   `json:"idor_object_id,omitempty"`
	IDORAllowWrite bool     `json:"idor_allow_write,omitempty"`
	IDORMassFields []string `json:"idor_mass_fields,omitempty"`
	IDORMaxPairs   int      `json:"idor_max_pairs,omitempty"`
	IDORThreshold  float64  `json:"idor_threshold,omitempty"`

	// Binary H2 smuggling generator. Modes default to all families and reuse
	// authority, scheme, declared_length, smuggled_body and success_contains.
	H2BinaryModes        []string `json:"h2_binary_modes,omitempty"`
	H2BinaryPseudoTarget string   `json:"h2_binary_pseudo_target,omitempty"`
	H2BinaryTag          string   `json:"h2_binary_tag,omitempty"`

	// Attempts is the number of probe runs inside one scheduled execution.
	Attempts int `json:"attempts"`
	// ProbeBudget is the absolute wall-clock budget for one probe execution.
	// Zero keeps the 30s transport default. Deep lab campaigns with thousands
	// of iterations set minutes so the safety clock does not cut the run.
	ProbeBudget omnislash.Duration `json:"probe_budget,omitempty"`
	// UntilSuccess stops retrying this job once it succeeds, and with
	// exit_on_success stops the daemon.
	UntilSuccess bool `json:"until_success"`

	Interval    omnislash.Duration `json:"interval"`
	Timeout     omnislash.Duration `json:"timeout"`
	Idle        omnislash.Duration `json:"idle"`
	RetryDelay  omnislash.Duration `json:"retry_delay"`
	VictimDelay omnislash.Duration `json:"victim_delay"`

	// skipLearning marks a job whose variant/mutation was already chosen by
	// an orchestrator (full-auto). execute still owns buildProbe, transport,
	// verdict and recording, but must not run a second ranking/action pass.
	skipLearning bool
	// auditAttempt preserves the orchestrator attempt label for jobs that
	// bypass execute's attempts loop (full-auto). Zero keeps the loop number.
	auditAttempt int
	// planAudit records why the per-attempt plan differs from the declared
	// job (declared / priors / exploration / orchestrator). It is attached by
	// execute and copied into the JSONL audit line.
	planAudit *PlanAudit
}

// LoadConfig reads path and resolves relative file paths against its directory.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("daemon: read config: %w", err)
	}
	b, err = expandBizLogicEnv(b)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("daemon: parse %s: %w", path, err)
	}
	base := filepath.Dir(path)
	cfg.OmnislashConfig = resolvePath(base, cfg.OmnislashConfig)
	cfg.Proxies = resolvePath(base, cfg.Proxies)
	cfg.PoolStateFile = resolvePath(base, cfg.PoolStateFile)
	cfg.LogFile = resolvePath(base, cfg.LogFile)
	if strings.TrimSpace(cfg.PoCDir) == "" {
		if cfg.LogFile != "" {
			cfg.PoCDir = filepath.Join(filepath.Dir(cfg.LogFile), "poc")
		} else {
			cfg.PoCDir = resolvePath(base, "poc")
		}
	} else {
		cfg.PoCDir = resolvePath(base, cfg.PoCDir)
	}
	for i, src := range cfg.LearningSources {
		cfg.LearningSources[i] = resolvePath(base, src)
	}
	cfg.OnlinePaths.WorkDir = resolvePath(base, cfg.OnlinePaths.WorkDir)
	cfg.OnlinePaths.WeightsPath = resolvePath(base, cfg.OnlinePaths.WeightsPath)
	cfg.OnlinePaths.JobsPath = resolvePath(base, cfg.OnlinePaths.JobsPath)
	cfg.OnlinePaths.OffsetPath = resolvePath(base, cfg.OnlinePaths.OffsetPath)
	cfg.OnlinePaths.StatusPath = resolvePath(base, cfg.OnlinePaths.StatusPath)
	cfg.OnlinePaths.ControlPath = resolvePath(base, cfg.OnlinePaths.ControlPath)
	cfg.FullAuto.PoCDir = resolvePath(base, cfg.FullAuto.PoCDir)
	if err := applyBizLogic(&cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func resolvePath(base, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

// pocDir is the export directory used when a Config is built in code instead
// of through LoadConfig (tests, dashboard-installed jobs).
func (c *Config) pocDir() string {
	if c == nil {
		return "poc"
	}
	if dir := strings.TrimSpace(c.PoCDir); dir != "" {
		return dir
	}
	if c.LogFile != "" {
		return filepath.Join(filepath.Dir(c.LogFile), "poc")
	}
	// A config built in code without either field has no export location; the
	// file loader always fills PoCDir before the daemon starts.
	return ""
}

// Validate checks the parts of the daemon config that do not need the network.
func (c *Config) Validate() error {
	if c.OmnislashConfig == "" {
		return fmt.Errorf("daemon: omnislash_config is required")
	}
	policy := c.LearningPolicy.withDefaults()
	if policy.Epsilon < 0 || policy.Epsilon > 1 {
		return fmt.Errorf("daemon: learning_policy.epsilon must be in [0,1]")
	}
	if policy.EpsilonMin < 0 || policy.EpsilonMin > policy.Epsilon {
		return fmt.Errorf("daemon: learning_policy.epsilon_min must be in [0,epsilon]")
	}
	if policy.EpsilonDecay <= 0 || policy.EpsilonDecay > 1 {
		return fmt.Errorf("daemon: learning_policy.epsilon_decay must be in (0,1]")
	}
	if c.PollInterval.Std() < 0 {
		return fmt.Errorf("daemon: poll_interval must not be negative")
	}
	if !probe.GadgetMode(c.FullAuto.GadgetMode).Valid() {
		return fmt.Errorf("daemon: full_auto.gadget_mode must be chained, standalone, unkeyed-cache or hadamard")
	}
	for i, route := range c.FullAuto.Routes {
		addr := strings.TrimSpace(route.Addr)
		if addr == "" {
			return fmt.Errorf("daemon: full_auto.routes[%d].addr is required", i)
		}
		if strings.ContainsAny(addr, "/?#") {
			return fmt.Errorf("daemon: full_auto.routes[%d].addr must be host:port, put the path in .path", i)
		}
		if p := strings.TrimSpace(route.Path); p != "" && !strings.HasPrefix(p, "/") {
			return fmt.Errorf("daemon: full_auto.routes[%d].path must start with /", i)
		}
	}
	if len(c.Jobs) == 0 {
		return fmt.Errorf("daemon: at least one job is required")
	}
	seen := make(map[string]bool, len(c.Jobs))
	for i := range c.Jobs {
		j := &c.Jobs[i]
		if j.Name == "" {
			return fmt.Errorf("daemon: jobs[%d].name is required", i)
		}
		if seen[j.Name] {
			return fmt.Errorf("daemon: duplicate job %q", j.Name)
		}
		seen[j.Name] = true
		if j.Target.Addr == "" {
			return fmt.Errorf("daemon: job %q: target.addr is required", j.Name)
		}
		switch j.TLS {
		case "", "h1", "h2", "none":
		default:
			return fmt.Errorf("daemon: job %q: tls must be h1, h2 or none", j.Name)
		}
		switch j.Probe {
		case "smuggle-chain", "smuggle", "race", "h2race", "h2-cl", "h2-tunnel",
			"h3-cl",
			"differential-fuzz", "gadget", "raw-replay", "upgrade-desync",
			"cache-poison",
			"wcd-path-delimiter", "error-schema-miner", "idor-entropy-diff", "h2-binary-smuggle",
			"pause-desync", "desync-pause", "h2c-smuggle", "h2c_smuggle", "h2-flow-desync", "h2_flow_desync":
		default:
			return fmt.Errorf("daemon: job %q: unsupported probe %q", j.Name, j.Probe)
		}
		if err := validateProbeOptions(j); err != nil {
			return fmt.Errorf("daemon: job %q: %w", j.Name, err)
		}
		if j.Probe == "gadget" && !probe.GadgetMode(j.GadgetMode).Valid() {
			return fmt.Errorf("daemon: job %q: invalid gadget_mode %q", j.Name, j.GadgetMode)
		}
		if j.Attempts < 0 {
			return fmt.Errorf("daemon: job %q: attempts must not be negative", j.Name)
		}
		if j.Iterations < 0 {
			return fmt.Errorf("daemon: job %q: iterations must not be negative", j.Name)
		}
		if j.ProbeBudget.Std() < 0 {
			return fmt.Errorf("daemon: job %q: probe_budget must not be negative", j.Name)
		}
		if j.CEGISMaxCandidates < 0 {
			return fmt.Errorf("daemon: job %q: cegis_max_candidates must not be negative", j.Name)
		}
		if j.CEGISOrder != 0 && j.CEGISOrder != 2 && j.CEGISOrder != 3 {
			return fmt.Errorf("daemon: job %q: cegis_order must be 2 or 3", j.Name)
		}
		if (j.SplitWrites || j.DesyncPivot != 0 || j.BufferPhaseOmega != 0) && j.Probe != "smuggle-chain" {
			return fmt.Errorf("daemon: job %q: split_writes/desync_pivot/buffer_phase_omega require smuggle-chain", j.Name)
		}
		if j.DesyncPivot < 0 {
			return fmt.Errorf("daemon: job %q: desync_pivot must not be negative", j.Name)
		}
		if j.BufferPhaseOmega < 0 {
			return fmt.Errorf("daemon: job %q: buffer_phase_omega must not be negative", j.Name)
		}
		if j.Probe == "h2race" && j.tlsMode() != "h2" {
			return fmt.Errorf("daemon: job %q: h2race requires tls=h2", j.Name)
		}
		if j.Probe == "h2-tunnel" && j.tlsMode() != "h2" {
			return fmt.Errorf("daemon: job %q: h2-tunnel requires tls=h2", j.Name)
		}
		if j.Probe == "h2-cl" && j.tlsMode() != "h2" {
			return fmt.Errorf("daemon: job %q: h2-cl requires tls=h2", j.Name)
		}
		if j.Probe == "smuggle" && j.Variant == string(probe.VariantH2Downgrade) && j.tlsMode() != "h2" {
			return fmt.Errorf("daemon: job %q: h2.downgrade requires tls=h2", j.Name)
		}
		if j.Interval.Std() < 0 || j.Timeout.Std() < 0 || j.Idle.Std() < 0 || j.RetryDelay.Std() < 0 || j.VictimDelay.Std() < 0 || j.HoldAfterPoison.Std() < 0 {
			return fmt.Errorf("daemon: job %q: durations must not be negative", j.Name)
		}
	}
	return nil
}

// validateProbeOptions checks the new single-account mechanics without dialing.
// It is shared by file configs and online-installed jobs so an invalid binary
// mode or an OOB job without a collision domain cannot reach a transport.
func validateProbeOptions(j *JobConfig) error {
	if j.CEGIS && j.Probe != "smuggle-chain" {
		return fmt.Errorf("cegis is only supported for smuggle-chain")
	}
	if j.OOB && probe.OOBHost() == "" {
		return fmt.Errorf("oob requires a valid %s environment variable", probe.OOBHostEnv)
	}
	for _, seed := range j.SchemaSeeds {
		if !validProbeFieldName(seed) {
			return fmt.Errorf("invalid schema seed %q", seed)
		}
	}
	for _, field := range j.IDORMassFields {
		if !validProbeFieldName(field) {
			return fmt.Errorf("invalid idor mass field %q", field)
		}
	}
	switch j.Probe {
	case "cache-poison":
		for _, header := range j.PoisonHeaders {
			if strings.TrimSpace(header) == "" || strings.ContainsAny(header, "\r\n: \t") {
				return fmt.Errorf("invalid cache-poison header %q", header)
			}
		}
	case "wcd-path-delimiter":
		for _, delimiter := range j.WCDDelimiters {
			if delimiter == "" || strings.ContainsAny(delimiter, "\r\n\t ") {
				return fmt.Errorf("invalid wcd delimiter %q", delimiter)
			}
		}
	case "idor-entropy-diff":
		if strings.TrimSpace(j.IDORObjectID) == "" {
			return fmt.Errorf("idor_object_id is required")
		}
	case "h2-binary-smuggle":
		if j.tlsMode() != "h2" {
			return fmt.Errorf("h2-binary-smuggle requires tls=h2")
		}
		for _, mode := range j.H2BinaryModes {
			if !obfuscation.IsH2SmuggleMode(mode) {
				return fmt.Errorf("invalid h2 binary mode %q", mode)
			}
		}
		switch strings.ToLower(strings.TrimSpace(j.H2BinaryPseudoTarget)) {
		case "", "path", "authority":
		default:
			return fmt.Errorf("invalid h2 binary pseudo target %q", j.H2BinaryPseudoTarget)
		}
	}
	return nil
}

// validProbeFieldName keeps generated query/JSON keys inside a strict, replayable
// alphabet. The same key is used in a deterministic request, so whitespace and
// URL delimiters would make the audit bytes ambiguous.
func validProbeFieldName(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_', r == '-', r == '.', i > 0 && r == ':':
		default:
			return false
		}
	}
	return true
}

// IsEnabled reports whether the job should run. Jobs are enabled by default.
func (j *JobConfig) IsEnabled() bool {
	return j.Enabled == nil || *j.Enabled
}

// IsLearningEnabled reports whether the audit feedback loop is active. Nil
// means enabled, so existing configs gain learning without a schema change.
func (c *Config) IsLearningEnabled() bool {
	return c.LearningEnabled == nil || *c.LearningEnabled
}

// IsOnlineLearningEnabled reports whether the streaming python loop is active.
// Nil means enabled; -once/-job modes still skip it because no worker survives
// a one-shot process.
func (c *Config) IsOnlineLearningEnabled() bool {
	return c.OnlineLearning == nil || *c.OnlineLearning
}

func (j *JobConfig) interval() time.Duration {
	if d := j.Interval.Std(); d > 0 {
		return d
	}
	return 30 * time.Second
}

func (j *JobConfig) attempts() int {
	if j.Attempts > 0 {
		return j.Attempts
	}
	if j.Probe == "smuggle-chain" {
		return 3
	}
	return 1
}

// probeIterations is the probe-internal budget. It is separate from attempts()
// so a 2500-iteration chain run is not multiplied by 2500 scheduler retries.
func (j *JobConfig) probeIterations() int {
	if j.Iterations > 0 {
		return j.Iterations
	}
	return j.attempts()
}

func (j *JobConfig) retryDelay() time.Duration {
	if d := j.RetryDelay.Std(); d > 0 {
		return d
	}
	return time.Second
}

func (j *JobConfig) tlsMode() string {
	if j.TLS == "" {
		return "h1"
	}
	return j.TLS
}

func (j *JobConfig) target() (target Target, err error) {
	if j.Target.Addr == "" {
		return target, fmt.Errorf("daemon: job %q: target.addr is required", j.Name)
	}
	path := j.Path
	if path == "" {
		path = j.Target.Path
	}
	return Target{
		Addr:         j.Target.Addr,
		Host:         j.Target.Host,
		Path:         path,
		Headers:      append([]probe.Header(nil), j.Target.Headers...),
		SafePOSTBody: j.Target.SafePOSTBody,
		Budget:       j.ProbeBudget.Std(),
	}, nil
}
