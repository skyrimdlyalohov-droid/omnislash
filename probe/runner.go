package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/util"
)

const (
	defaultMaxResponseBytes = 4 << 20
	defaultProbeReadTimeout = 10 * time.Second
	// RaceReadTimeout is deliberately a code-level default, not a per-job
	// dynamic value. Race probes measure scheduling windows; changing the read
	// deadline between runs would change the measured jitter.
	RaceReadTimeout = 1500 * time.Millisecond
)

// Runner wires probes to omnislash sessions. It is the only place in this
// package that opens connections, and it always opens them through a pinned
// Session: one probe run = one proxy = one exit IP.
type Runner struct {
	Dialer *omnislash.Dialer
	// TTL is the pinned session lifetime. Zero means two minutes.
	TTL time.Duration
	// TLS, when set, makes the runner dial TLS with exactly this config
	// (ALPN, SNI, verification). Nil dials plaintext.
	TLS *tls.Config

	// Warmer is optional. When set, TLS probes may reuse a pre-warmed tunnel,
	// but only one whose proxy matches the session's pinned exit.
	Warmer *omnislash.TunnelWarmer

	// ProxyRetries is the number of transparent retries after a proxy-only
	// transport failure. Zero means three retries (four total attempts).
	ProxyRetries int

	// SniperOnly pins every session to the SniperTier reserve. It is used for
	// cross-exit confirmation, where the second run must not use the same
	// Infantry exit as the first.
	SniperOnly bool

	// MaxResponseBytes bounds the bytes a probe may read from one connection.
	// Exceeding it returns ErrResponseTooLarge; the response is never truncated
	// and passed to NCD or framing analysis.
	MaxResponseBytes int64
	// ReadTimeout caps each read. Zero means defaultProbeReadTimeout.
	ReadTimeout time.Duration
	// RaceReadTimeout is the fixed per-read deadline for RaceProbe and
	// H2RaceProbe. Zero means the 1500 ms default. It is intentionally not
	// taken from the job's dynamic timeout.
	RaceReadTimeout time.Duration

	// mutation is opt-in. Without it, probes keep the byte-exact behavior the
	// existing differential-fuzz and smuggling jobs depend on.
	mutation *MutationPolicy
}

// MutationPolicy enables the additive raw-byte mutation pass. A scope guard is
// mandatory: enabling mutations without one is refused, never silently
// downgraded to "mutate everything".
type MutationPolicy struct {
	Enabled bool
	Scope   ScopeGuard
	Mode    MutationMode
	// Modes rotates through an explicit set, one mode per write. It is the
	// only way the opt-in rare framing families reach the runner; a nil or
	// empty set preserves the legacy single-mode behaviour.
	Modes []MutationMode
	Seed  int64
}

// SetMutationPolicy installs or removes the mutation pass on every path this
// runner owns. Nil/Disabled restores the legacy byte-exact pipeline.
func (r *Runner) SetMutationPolicy(p *MutationPolicy) error {
	if r == nil {
		return errors.New("probe: nil runner")
	}
	if p == nil || !p.Enabled {
		r.mutation = nil
		return nil
	}
	if p.Scope == nil {
		return errors.New("probe: mutation policy requires a scope guard")
	}
	copyPolicy := *p
	r.mutation = &copyPolicy
	return nil
}

// NewRunner creates a runner for dialer.
func NewRunner(d *omnislash.Dialer) *Runner {
	return &Runner{
		Dialer:           d,
		TTL:              2 * time.Minute,
		MaxResponseBytes: defaultMaxResponseBytes,
		ReadTimeout:      defaultProbeReadTimeout,
		RaceReadTimeout:  RaceReadTimeout,
	}
}

// SetLimits applies the transport config's probe section. Non-positive values
// keep the safe defaults instead of disabling the guard.
func (r *Runner) SetLimits(maxResponseBytes int64, readTimeout, raceReadTimeout time.Duration) {
	if r == nil {
		return
	}
	if maxResponseBytes > 0 {
		r.MaxResponseBytes = maxResponseBytes
	}
	if readTimeout > 0 {
		r.ReadTimeout = readTimeout
	}
	if raceReadTimeout > 0 {
		r.RaceReadTimeout = raceReadTimeout
	}
}

// Outcome is one probe result together with the error that stopped it.
type Outcome struct {
	Probe  string  `json:"probe"`
	Result *Result `json:"result,omitempty"`
	Err    error   `json:"-"`
}

// Run executes one probe on one pinned session and closes the session and every
// connection afterwards. Connections are never reused for another probe: a
// desync or a half-consumed response would poison the next run.
//
// A panic inside a probe is contained here. It becomes ErrPrecisionLost, the
// raw payload is appended to panic_audit.log, and the daemon keeps running.
// The error is explicitly not a WAF/proxy verdict and is never trainable.
func (r *Runner) Run(ctx context.Context, target Target, p Probe) (*Result, error) {
	if p == nil {
		return nil, errors.New("probe: nil probe")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	retries := r.ProxyRetries
	if retries == 0 {
		retries = 3
	}
	if retries < 0 {
		retries = 0
	}
	// Size the retry budget against the pool: with n distinct exits at most
	// n-1 rotations are needed to try every one of them once. The excluded
	// list below guarantees each failed exit is skipped on the next attempt,
	// so a larger pool no longer stalls a probe at three dead-first picks.
	if r.Dialer != nil && r.Dialer.Pool() != nil {
		if n := r.Dialer.Pool().Len(); n > retries+1 {
			retries = n - 1
		}
		if retries > 16 {
			retries = 16
		}
	}
	var (
		out    *Result
		runErr error
	)
	var excluded []*omnislash.Proxy
	for attempt := 0; attempt <= retries; attempt++ {
		var used *omnislash.Proxy
		out, used, runErr = r.runOnce(ctx, target, p, excluded)
		if used != nil {
			excluded = append(excluded, used)
		}
		// A fingerprint that cannot negotiate h2 is a local precondition
		// failure. Drop the baseline response so it cannot be mistaken for a
		// verdict, mark the proxy cooldown, then retry on a fresh session.
		if errors.Is(runErr, ErrNoH2ALPN) {
			if r.Dialer != nil && used != nil {
				r.Dialer.RecordFailure(used, runErr)
			}
			out = nil
		}
		// A mid-session reset, half-close or normalization failure that
		// produced no parsed response is a broken exit path, not target
		// evidence. Retire it through the same cooldown policy as a failed
		// handshake so a second job cannot immediately reuse it.
		if used != nil && r.Dialer != nil && !errors.Is(runErr, ErrNoH2ALPN) && isRetryableProxyFailure(out, runErr) {
			r.Dialer.RecordFailure(used, runErr)
		}
		if runErr == nil {
			return AttachVerdict(out), nil
		}
		if attempt == retries || ctx.Err() != nil {
			break
		}
		// A proxy-only failure says nothing about the target. Retry with a
		// freshly selected exit; a parsed response is never retried because it
		// would double-count a WAF verdict as training evidence.
		if !errors.Is(runErr, ErrNoH2ALPN) && !isRetryableProxyFailure(out, runErr) {
			break
		}
	}
	if errors.Is(runErr, util.ErrPrecisionLost) {
		return AttachVerdict(out), fmt.Errorf("probe %s: %w", p.Name(), runErr)
	}
	return AttachVerdict(out), runErr
}

func isRetryableProxyFailure(res *Result, err error) bool {
	if errors.Is(err, util.ErrPrecisionLost) || errors.Is(err, omnislash.ErrDeceptionUncertain) {
		return false
	}
	if res != nil && len(res.Responses) > 0 {
		return false
	}
	return omnislash.IsProxyTransportError(err)
}

func (r *Runner) runOnce(ctx context.Context, target Target, p Probe, exclude []*omnislash.Proxy) (*Result, *omnislash.Proxy, error) {
	sink := &payloadSink{}
	ctx = withPayloadSink(ctx, sink)

	var out *Result
	var used *omnislash.Proxy
	err := util.SafeCallDynamic(sink.snapshot, func() error {
		var runErr error
		if mp, ok := p.(MultiConnProbe); ok {
			session, err := r.newSession(target, exclude)
			if err != nil {
				return err
			}
			used = session.Proxy()
			defer session.Close()
			src := &sessionSource{
				session: session,
				tls:     r.tlsConfigFor(target),
				addr:    target.Addr,
				race:    isRaceProbe(p),
				runner:  r,
				ctx:     ctx,
				target:  target,
			}
			defer src.closeAll()
			out, runErr = mp.ExecuteMulti(ctx, target, src)
			if fault := src.finishAll(out, runErr); fault != nil {
				runErr = errors.Join(runErr, fault)
			}
			return runErr
		}
		session, conn, err := r.dial(ctx, target, exclude)
		if err != nil {
			if session != nil {
				used = session.Proxy()
			}
			return err
		}
		used = session.Proxy()
		defer session.Close()
		guarded := r.guardConn(conn, isRaceProbe(p))
		defer guarded.Close()
		mutated := r.wrapMutation(ctx, target, guarded)
		out, runErr = p.Execute(ctx, target, mutatedConn(guarded, mutated))
		if mutated != nil {
			if fault := mutated.finish(out, runErr); fault != nil {
				runErr = errors.Join(runErr, fault)
			}
		}
		return runErr
	})
	RecordTargetSafety(r.Dialer, target, used, out)
	return out, used, err
}

// Rotate runs one probe per fresh session, so every probe uses a different exit
// IP. This is how a gadget list is spread across the pool: the IP rotation is
// omnislash's job, the probe only sees a socket.
func (r *Runner) Rotate(ctx context.Context, target Target, probes []Probe) []Outcome {
	out := make([]Outcome, 0, len(probes))
	for _, p := range probes {
		if err := ctx.Err(); err != nil {
			out = append(out, Outcome{Probe: p.Name(), Err: err})
			break
		}
		res, err := r.Run(ctx, target, p)
		out = append(out, Outcome{Probe: p.Name(), Result: res, Err: err})
	}
	return out
}

// Fanout runs the same probe on n independent sessions in parallel. Combined
// with RaceProbe it spreads synchronized bursts across several exit IPs, which
// is the rate-limit bypass primitive: no single IP sees the whole volume.
func (r *Runner) Fanout(ctx context.Context, target Target, p Probe, n, concurrency int) []Outcome {
	if n <= 0 {
		n = 1
	}
	if concurrency <= 0 || concurrency > n {
		concurrency = n
	}
	out := make([]Outcome, n)
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res, err := r.Run(ctx, target, p)
			out[i] = Outcome{Probe: p.Name(), Result: res, Err: err}
		}(i)
	}
	wg.Wait()
	return out
}

func (r *Runner) newSession(target Target, exclude []*omnislash.Proxy) (*omnislash.Session, error) {
	if r == nil || r.Dialer == nil {
		return nil, errors.New("probe: runner has no dialer")
	}
	if target.Addr == "" {
		return nil, errors.New("probe: target address is required")
	}
	ttl := r.TTL
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	var (
		session *omnislash.Session
		err     error
	)
	switch {
	case r.SniperOnly:
		session, err = r.Dialer.NewSniperSessionExcluding(ttl, exclude)
	case len(exclude) == 0:
		session, err = r.Dialer.NewSession(ttl)
	default:
		session, err = r.Dialer.NewSessionExcluding(ttl, exclude)
	}
	if err != nil {
		return nil, fmt.Errorf("probe: create session: %w", err)
	}
	return session, nil
}

func (r *Runner) dial(ctx context.Context, target Target, exclude []*omnislash.Proxy) (*omnislash.Session, net.Conn, error) {
	session, err := r.newSession(target, exclude)
	if err != nil {
		return nil, nil, err
	}
	conn, err := r.dialSession(ctx, session, target)
	if err != nil {
		session.Close()
		// Return the session even on failure so the caller can exclude the
		// proxy that produced the transport error from the next attempt.
		return session, nil, err
	}
	return session, conn, nil
}

// tlsConfigFor keeps TLS bound to the original hostname even when the scope
// pins CONNECT to a literal IP. ServerName drives both SNI and certificate
// chain verification, so using the resolved address here would break IP SANs.
func (r *Runner) tlsConfigFor(target Target) *tls.Config {
	if r == nil || r.TLS == nil {
		return nil
	}
	cfg := r.TLS.Clone()
	if host := strings.TrimSpace(target.Host); host != "" && net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	return cfg
}

// takeWarm reuses a warmed tunnel only when it belongs to this session's
// pinned proxy. A tunnel from another exit would silently move the experiment
// to a different IP, which is forbidden.
func (r *Runner) takeWarm(ctx context.Context, session *omnislash.Session, target Target) (net.Conn, bool) {
	if r == nil || r.Warmer == nil || r.TLS == nil || session == nil || session.Proxy() == nil {
		return nil, false
	}
	// The warmer is keyed by the scope-checked host:port, not by the hostname:
	// resolve_locally may pin CONNECT to an IP while TLS still uses target.Host.
	addr := strings.TrimSpace(target.Addr)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, false
	}
	return r.Warmer.Take(ctx, addr, session.Proxy())
}

func (r *Runner) dialSession(ctx context.Context, session *omnislash.Session, target Target) (net.Conn, error) {
	if conn, ok := r.takeWarm(ctx, session, target); ok {
		return conn, nil
	}
	var conn net.Conn
	var err error
	if tlsCfg := r.tlsConfigFor(target); tlsCfg != nil {
		conn, err = session.DialTLSContext(ctx, "tcp", target.Addr, tlsCfg)
	} else {
		conn, err = session.DialContext(ctx, "tcp", target.Addr)
	}
	if err != nil {
		return nil, fmt.Errorf("probe: dial %s: %w", target.Addr, err)
	}
	return conn, nil
}

func (r *Runner) guardConn(conn net.Conn, race bool) net.Conn {
	maxRead := r.MaxResponseBytes
	if maxRead <= 0 {
		maxRead = defaultMaxResponseBytes
	}
	timeout := r.ReadTimeout
	if timeout <= 0 {
		timeout = defaultProbeReadTimeout
	}
	fixed := false
	if race {
		timeout = r.RaceReadTimeout
		if timeout <= 0 {
			timeout = RaceReadTimeout
		}
		fixed = true
	}
	return newGuardedConn(conn, maxRead, timeout, fixed)
}

// raceTimed is implemented only by probes whose timing analysis requires a
// fixed read deadline.
type raceTimed interface {
	fixedReadTimeout()
}

func (p *RaceProbe) fixedReadTimeout()   {}
func (p *H2RaceProbe) fixedReadTimeout() {}

func isRaceProbe(p Probe) bool {
	_, ok := p.(raceTimed)
	return ok
}

// sessionSource hands out connections from one pinned session and remembers
// them so Runner can close anything a probe forgot. All sockets therefore share
// the same proxy and exit IP.
type sessionSource struct {
	session *omnislash.Session
	tls     *tls.Config
	addr    string
	race    bool
	runner  *Runner
	ctx     context.Context
	target  Target

	mu        sync.Mutex
	conn      []net.Conn
	mutation  []*mutationConn
	excluded  []*omnislash.Proxy
	rotations int
}

const maxProxyRotations = 3

// RecordFailure marks the current proxy as failed in the pool cooldown. Probes
// call it for post-dial precondition failures such as ALPN mismatch.
func (s *sessionSource) RecordFailure(err error) {
	if s == nil || s.runner == nil || s.runner.Dialer == nil {
		return
	}
	s.mu.Lock()
	session := s.session
	s.mu.Unlock()
	if session == nil || session.Proxy() == nil {
		return
	}
	s.runner.Dialer.RecordFailure(session.Proxy(), err)
}

// Rotate replaces the current pinned session with a fresh one on a different
// proxy. It is used after a post-dial precondition failure (ALPN mismatch,
// CONNECT 502 seen through a probe) where no target response was obtained.
func (s *sessionSource) Rotate(ctx context.Context, cause error) error {
	if s == nil || s.runner == nil {
		if cause != nil {
			return cause
		}
		return errors.New("probe: cannot rotate proxy")
	}
	s.mu.Lock()
	if s.rotations >= maxProxyRotations {
		s.mu.Unlock()
		if cause != nil {
			return cause
		}
		return errors.New("probe: proxy rotation limit reached")
	}
	oldSession := s.session
	if oldSession != nil {
		if p := oldSession.Proxy(); p != nil {
			s.excluded = append(s.excluded, p)
		}
	}
	excluded := append([]*omnislash.Proxy(nil), s.excluded...)
	s.mu.Unlock()

	session, err := s.runner.newSession(s.target, excluded)
	if err != nil {
		if cause != nil {
			return cause
		}
		return err
	}
	s.mu.Lock()
	s.session = session
	s.rotations++
	s.mu.Unlock()
	if oldSession != nil {
		oldSession.Close()
	}
	return nil
}

func (s *sessionSource) Dial(ctx context.Context) (net.Conn, error) {
	return s.dial(ctx, true)
}

// DialOracle returns a pinned connection that is never wrapped by the mutation
// FSM and is never registered in s.mutation. CEGIS candidate traffic must not
// be fed into finishAll: it would fabricate parser findings for the outer
// chain.
func (s *sessionSource) DialOracle(ctx context.Context) (net.Conn, error) {
	return s.dial(ctx, false)
}

// MutationEnabled reports whether Dial would wrap the socket. It lets the
// online oracle fail closed when it is given a source that cannot bypass the
// mutation pass.
func (s *sessionSource) MutationEnabled() bool {
	return s != nil && s.runner != nil && s.runner.mutation != nil && s.runner.mutation.Enabled
}

func (s *sessionSource) dial(ctx context.Context, mutate bool) (net.Conn, error) {
	// Snapshot session inside the lock to avoid data race
	// with Rotate/RecordFailure which modify s.session under the same mutex.
	s.mu.Lock()
	session := s.session
	s.mu.Unlock()
	if session == nil {
		return nil, errors.New("probe: session source has no session")
	}

	track := func(conn net.Conn) (net.Conn, error) {
		s.mu.Lock()
		s.conn = append(s.conn, conn)
		s.mu.Unlock()
		return conn, nil
	}

	if conn, ok := s.runner.takeWarm(ctx, session, s.target); ok {
		conn = s.runner.guardConn(conn, s.race)
		if mutate {
			if mc := s.runner.wrapMutation(s.ctx, s.target, conn); mc != nil {
				conn = mc
				s.mu.Lock()
				s.mutation = append(s.mutation, mc)
				s.mu.Unlock()
			}
		}
		return track(conn)
	}

	var (
		conn net.Conn
		err  error
	)
	if s.tls != nil {
		conn, err = session.DialTLSContext(ctx, "tcp", s.addr, s.tls)
	} else {
		conn, err = session.DialContext(ctx, "tcp", s.addr)
	}
	if err != nil {
		return nil, fmt.Errorf("probe: dial %s: %w", s.addr, err)
	}
	if s.runner != nil {
		conn = s.runner.guardConn(conn, s.race)
		if mutate {
			if mc := s.runner.wrapMutation(s.ctx, s.target, conn); mc != nil {
				conn = mc
				s.mu.Lock()
				s.mutation = append(s.mutation, mc)
				s.mu.Unlock()
			}
		}
	}
	return track(conn)
}

// finishAll runs the FSM over every mutated connection in a multi-connection
// probe. A panic in the FSM is contained by safeAnalyze and returned as an
// ErrPrecisionLost fault; it is never allowed to escape the daemon.
func (s *sessionSource) finishAll(res *Result, runErr error) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	conns := s.mutation
	s.mutation = nil
	s.mu.Unlock()
	var fault error
	for _, mc := range conns {
		fault = errors.Join(fault, mc.finish(res, runErr))
	}
	return fault
}

func (s *sessionSource) closeAll() {
	s.mu.Lock()
	conns := s.conn
	s.conn = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

const maxMutationFSMBytes = 4 << 20

// wrapMutation returns nil when no policy is installed, so all existing probes
// keep writing the exact bytes they built.
func (r *Runner) wrapMutation(ctx context.Context, target Target, conn net.Conn) *mutationConn {
	if r == nil || r.mutation == nil || !r.mutation.Enabled || conn == nil {
		return nil
	}
	m := &PayloadMutator{
		Scope:  r.mutation.Scope,
		Target: target.Addr,
		Mode:   r.mutation.Mode,
		Modes:  append([]MutationMode(nil), r.mutation.Modes...),
		Ctx:    ctx,
	}
	return newMutationConn(conn, m, r.mutation.Seed, &ParserStateMachine{})
}

func mutatedConn(base net.Conn, mc *mutationConn) net.Conn {
	if mc == nil {
		return base
	}
	return mc
}

// mutationConn is a net.Conn decorator. It is the only place where a probe's
// raw bytes are rewritten before conn.Write, and where raw response bytes are
// captured for the FSM. No net/http value is involved on either path.
type mutationConn struct {
	net.Conn

	mut  *PayloadMutator
	seed int64

	mu       sync.Mutex
	fsm      *ParserStateMachine
	resp     []byte
	readErr  error
	fault    error
	wrote    bool
	read     bool
	finished bool
}

func newMutationConn(conn net.Conn, mut *PayloadMutator, seed int64, fsm *ParserStateMachine) *mutationConn {
	return &mutationConn{Conn: conn, mut: mut, seed: seed, fsm: fsm}
}

func (c *mutationConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.wrote = true
	c.mu.Unlock()
	if !looksLikeHTTP1Request(p) {
		// Binary frames (HTTP/2, WebSocket after upgrade) must never be
		// rewritten as an HTTP/1 header block.
		return c.Conn.Write(p)
	}
	c.mu.Lock()
	if c.fsm != nil && asciiContainsFold(p, "transfer-encoding:") {
		c.fsm.RequestHadTE = true
	}
	c.mu.Unlock()

	// A timing probe releases the final LF in a separate write. The first
	// fragment ends with a bare CR, which is not a complete HTTP payload and
	// must never be rewritten: the second fragment still belongs to it.
	if len(p) == 0 || p[len(p)-1] != '\n' || !validCRLF(p) {
		return c.Conn.Write(p)
	}

	mutated, err := safeMutate(c.mut, p, c.seed)
	if err != nil {
		c.mu.Lock()
		if c.fault == nil {
			c.fault = err
		}
		c.mu.Unlock()
		return 0, err
	}
	// Advance the per-session seed only for an explicit rotation. A single
	// fixed mode keeps the byte-exact reproducibility the lab probes rely on.
	if c.mut != nil && len(c.mut.Modes) > 1 {
		c.seed++
	}
	// A mutation may change the payload length. net.Conn.Write reports the
	// bytes consumed from the caller's buffer, so a fully written mutation is
	// len(p) rather than len(mutated); otherwise exec.write mistakes it for a
	// short write.
	n, werr := c.Conn.Write(mutated)
	if werr == nil && n != len(mutated) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		return 0, werr
	}
	return len(p), nil
}

func (c *mutationConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.read = true
	c.mu.Unlock()
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if len(c.resp) < maxMutationFSMBytes {
			remaining := maxMutationFSMBytes - len(c.resp)
			if n > remaining {
				c.resp = append(c.resp, p[:remaining]...)
			} else {
				c.resp = append(c.resp, p[:n]...)
			}
		}
		c.mu.Unlock()
	}
	if err != nil {
		c.mu.Lock()
		if c.readErr == nil {
			c.readErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

// parserStateRank orders verdicts for multi-connection aggregation. A successful
// or target-derived answer outranks a local fault from another socket; a timing
// verdict outranks a plain SyncOK but never a byte-level parser state.
func parserStateRank(state ParserState) int {
	switch state {
	case ParserFEClosedBEWaiting:
		return 5
	case ParserWAFBlocked:
		return 4
	case ParserTimingDesync:
		return 3
	case ParserSyncOK:
		return 2
	case ParserEngineFault:
		return 1
	default:
		return 0
	}
}

// finish is called once per probe run. It stores the FSM verdict on Result and
// escalates FE_Closed_BE_Waiting to a high-confidence desync finding.
func (c *mutationConn) finish(res *Result, runErr error) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.finished {
		fault := c.fault
		c.mu.Unlock()
		return fault
	}
	c.finished = true
	fsm := c.fsm
	if fsm == nil {
		fsm = &ParserStateMachine{}
	}
	// Snapshot the FSM: RequestHadTE is written by Write and read here.
	local := *fsm
	raw := append([]byte(nil), c.resp...)
	readErr := c.readErr
	fault := c.fault
	wrote := c.wrote
	read := c.read
	c.mu.Unlock()

	// A probe that owns its parser verdict already ran a control request or saw
	// a delivered marker. The generic raw-response FSM would otherwise label a
	// plain 400 Bad Request as FE_Closed_BE_Waiting and manufacture a finding.
	if res != nil && res.ParserVerdictOwned {
		return fault
	}
	// Attribution-only connections (for example the DialPlain probe opened to
	// fingerprint a path) never carry an exchange. Running the FSM on their
	// empty buffer would manufacture an engine_fault finding.
	if !wrote && !read && fault == nil {
		return nil
	}

	observedErr := runErr
	if observedErr == nil {
		observedErr = readErr
	}
	// A refused mutation means no bytes reached the wire. An empty response in
	// that case is a local correctness failure, never FE_Closed_BE_Waiting.
	if fault != nil {
		observedErr = errors.Join(observedErr, fault)
	}
	state, analyzeFault := safeAnalyze(&local, raw, observedErr)
	if analyzeFault != nil {
		fault = errors.Join(fault, analyzeFault)
	}
	if res != nil {
		// Multi-connection probes share one Result. A failed socket must not
		// erase a real verdict observed on another connection: aggregate by
		// evidence strength, with a local engine fault as the weakest state.
		current := ParserState(res.ParserDivergence)
		if res.ParserDivergence == "" || parserStateRank(state) > parserStateRank(current) {
			res.ParserDivergence = string(state)
		}
		fault := ClassifyParserFault(res, state, observedErr)
		switch state {
		case ParserFEClosedBEWaiting:
			if fault.EdgeReject {
				if fault.WAF {
					addFindingOnce(res, Finding{
						Kind:       "waf_blocked",
						Confidence: ConfidenceHigh,
						Detail:     "edge WAF rejected smuggle (e.g. Server: kittenx) with Connection: close; not a desync",
						Response:   fault.EdgeSeq,
					})
				}
				addFindingOnce(res, Finding{
					Kind:       "engine_fault",
					Confidence: ConfidenceMedium,
					Detail:     "edge/front-end rejected smuggle with Connection: close; FEClosedBEWaiting treated as false-positive/engine fault",
					Response:   fault.EdgeSeq,
				})
			} else if HasVictimStageEvidence(res) {
				addFindingOnce(res, Finding{
					Kind:       "desync_confirmed",
					Confidence: ConfidenceHigh,
					Detail:     "frontend closed the connection while the backend was still waiting for a smuggled body",
				})
			} else {
				// FE closed / BE waiting without any victim-stage evidence is a
				// lead, not a confirmed desync: a plain 400 with Connection:
				// keep-alive from an edge would otherwise surface as a high
				// finding (and a PoC) even when the victim request never ran.
				addFindingOnce(res, Finding{
					Kind:       "desync_signal",
					Confidence: ConfidenceMedium,
					Detail:     "frontend closed while backend was waiting, but no victim-stage evidence was collected; unconfirmed",
				})
			}
		case ParserEngineFault:
			if fault.TransportRetry {
				addFindingOnce(res, Finding{
					Kind:       "transport_retry",
					Confidence: ConfidenceLow,
					Detail:     "Transport Retry: proxy transport failure during retry; target response already observed",
				})
			} else {
				addFindingOnce(res, Finding{
					Kind:       "engine_fault",
					Confidence: ConfidenceHigh,
					Detail:     "FSM classified the exchange as a local correctness failure",
				})
			}
		}
	}
	return fault
}

// NetConn, Unwrap and ConnectionState keep the proxy/TLS introspection that
// probes and omnislash.ProxyOf rely on through this decorator.
func (c *mutationConn) NetConn() net.Conn { return c.Conn }
func (c *mutationConn) Unwrap() net.Conn  { return c.Conn }
func (c *mutationConn) ConnectionState() tls.ConnectionState {
	state, _ := omnislash.TLSState(c.Conn)
	return state
}

func addFindingOnce(res *Result, f Finding) {
	if res == nil {
		return
	}
	for _, existing := range res.Findings {
		if existing.Kind == f.Kind {
			return
		}
	}
	res.Findings = append(res.Findings, f)
}

// HasVictimStageEvidence reports whether the result carries evidence that a
// smuggling victim stage actually ran and observed something (marker echo,
// extra response, swallowed victim, prefix corruption). The generic FSM must
// not manufacture desync_confirmed without it: when the victim dial fails, no
// classify pass runs and a plain 400 would otherwise escalate to high.
func HasVictimStageEvidence(res *Result) bool {
	if res == nil {
		return false
	}
	for _, f := range res.Findings {
		switch f.Kind {
		case "extra_response", "victim_swallowed", "prefix_corruption", "canary_echo":
			return true
		}
	}
	return false
}

func hasValidHTTPResponse(res *Result) bool {
	if res == nil {
		return false
	}
	for _, r := range res.Responses {
		if r.Status > 0 {
			return true
		}
	}
	return false
}

func isProxyTransportCause(err error) bool {
	if err == nil {
		return false
	}
	if omnislash.IsProxyTransportError(err) || errors.Is(err, ErrNoH2ALPN) || errors.Is(err, omnislash.ErrProxyTransport) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func looksLikeHTTP1Request(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	limit := len(p)
	if limit > 128 {
		limit = 128
	}
	head := string(p[:limit])
	space := strings.IndexByte(head, ' ')
	return space > 0 && space < 12 && strings.Contains(head, "HTTP/1.")
}
