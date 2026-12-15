package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// DialMode selects how ExchangeRun obtains a socket from its pinned source.
type DialMode int

const (
	// DialPlain uses ConnSource.Dial as-is, so the Runner's mutation policy
	// (when enabled) wraps the socket.
	DialPlain DialMode = iota
	// DialH2 requires a TLS connection that negotiated the h2 ALPN. It never
	// rotates or retries: the caller owns the precondition error.
	DialH2
	// DialH2Rotate requires h2 ALPN and rotates the proxy on dial or ALPN
	// failure, retrying once, so a broken exit cannot mask a target response.
	DialH2Rotate
	// DialOracle asks the source for a connection that bypasses the mutation
	// FSM and fails closed when the source wraps mutations but cannot offer
	// an oracle dial.
	DialOracle
)

// ExchangeRun owns the socket lifecycle for one multi-connection probe run:
// it dials, closes and replaces poison/victim connections, and attaches them
// to the single exec that records the experiment. Probes supply bytes and
// timing; they never call ConnSource.Dial, net.Conn.Close or exec.attach
// themselves. Keeping one exec across reconnects preserves the result,
// sequence numbers and start time.
type ExchangeRun struct {
	ctx       context.Context
	target    Target
	source    ConnSource
	name      string
	timeout   time.Duration
	maxHeader int64
	maxBody   int64

	e        *exec
	conn     net.Conn
	borrowed bool
}

// Exchange creates the connection owner for one probe execution. The source
// is Runner's pinned session source, so every socket in the run still shares
// one proxy and one exit IP. Runner is the owner of this lifecycle; a probe
// may call it on a zero Runner because the source already carries the pinned
// session and ExchangeRun does not read any Runner fields.
func (r *Runner) Exchange(ctx context.Context, target Target, source ConnSource, name string, timeout time.Duration, maxHeader, maxBody int64) *ExchangeRun {
	return &ExchangeRun{
		ctx:       ctx,
		target:    target,
		source:    source,
		name:      name,
		timeout:   timeout,
		maxHeader: maxHeader,
		maxBody:   maxBody,
	}
}

// Borrow marks the run's sockets as caller-owned: Close detaches them without
// closing the underlying conn. It is used when Execute receives one already
// dialed connection from Runner.
func (x *ExchangeRun) Borrow() {
	if x != nil {
		x.borrowed = true
	}
}

// Exec returns the run's exec after Open.
func (x *ExchangeRun) Exec() *exec {
	if x == nil {
		return nil
	}
	return x.e
}

// Conn returns the currently attached socket, or nil when none is open.
func (x *ExchangeRun) Conn() net.Conn {
	if x == nil {
		return nil
	}
	return x.conn
}

// Open dials the initial connection and starts the run's exec. The caller
// wraps the error so each probe keeps its historical message.
func (x *ExchangeRun) Open() error {
	return x.OpenMode(DialPlain)
}

// OpenMode is Open with an explicit dial policy.
func (x *ExchangeRun) OpenMode(mode DialMode) error {
	if x == nil || x.source == nil {
		return errors.New("probe: nil source")
	}
	x.Close()
	conn, err := x.dial(mode)
	if err != nil {
		return err
	}
	x.conn = conn
	x.e = newExec(x.ctx, x.name, x.target, conn, x.timeout, x.maxHeader, x.maxBody)
	return nil
}

// Reconnect closes the current socket and attaches a fresh one to the same
// exec. Result, sequence counters and start time are preserved.
func (x *ExchangeRun) Reconnect() error {
	return x.ReconnectMode(DialPlain)
}

// ReconnectMode is Reconnect with an explicit dial policy.
func (x *ExchangeRun) ReconnectMode(mode DialMode) error {
	if x == nil || x.source == nil {
		return errors.New("probe: nil source")
	}
	x.Close()
	conn, err := x.dial(mode)
	if err != nil {
		return err
	}
	x.conn = conn
	if x.e != nil {
		x.e.attach(conn)
	}
	return nil
}

// OpenConn dials a socket owned by the run without creating an exec. It is
// used by callers (CEGIS oracle) that frame requests themselves while still
// delegating dial/close policy to Runner.Exchange.
func (x *ExchangeRun) OpenConn(mode DialMode) (net.Conn, error) {
	if x == nil || x.source == nil {
		return nil, errors.New("probe: nil source")
	}
	x.Close()
	conn, err := x.dial(mode)
	if err != nil {
		return nil, err
	}
	x.conn = conn
	return conn, nil
}

// ReconnectConn closes the current socket and dials a fresh owned one without
// an exec.
func (x *ExchangeRun) ReconnectConn(mode DialMode) (net.Conn, error) {
	return x.OpenConn(mode)
}

// Close closes the current socket if any and detaches the exec. It is
// idempotent and never closes a borrowed caller-owned socket.
func (x *ExchangeRun) Close() {
	if x == nil {
		return
	}
	conn := x.conn
	x.conn = nil
	if x.e != nil && (conn == nil || x.e.conn == conn || x.borrowed) {
		x.e.conn = nil
		x.e.br = nil
	}
	if conn != nil && !x.borrowed {
		_ = conn.Close()
	}
}

// Do dials an independent ephemeral connection with mode, runs fn and closes
// the connection. It does not change the run's current socket or exec.
func (x *ExchangeRun) Do(mode DialMode, fn func(net.Conn) error) error {
	if x == nil || x.source == nil {
		return errors.New("probe: nil source")
	}
	conn, err := x.dial(mode)
	if err != nil {
		return err
	}
	defer conn.Close()
	return fn(conn)
}

// RecordFailure forwards a post-dial precondition failure (for example an
// ALPN mismatch) to the source's proxy policy when it owns one.
func (x *ExchangeRun) RecordFailure(err error) {
	if x == nil {
		return
	}
	if rot, ok := x.source.(proxyRotator); ok {
		rot.RecordFailure(err)
	}
}

// Rotate replaces the pinned session with a fresh exit through the source's
// proxy policy. Sources without a rotator make it a no-op.
func (x *ExchangeRun) Rotate(cause error) error {
	if x == nil {
		return nil
	}
	if rot, ok := x.source.(proxyRotator); ok {
		return rot.Rotate(x.ctx, cause)
	}
	return nil
}

func (x *ExchangeRun) dial(mode DialMode) (net.Conn, error) {
	switch mode {
	case DialPlain:
		return x.source.Dial(x.ctx)
	case DialH2:
		conn, err := x.source.Dial(x.ctx)
		if err != nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, err
		}
		if err := requireALPNh2(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	case DialH2Rotate:
		return dialH2(x.ctx, x.source)
	case DialOracle:
		return dialOracle(x.ctx, x.source)
	default:
		return nil, fmt.Errorf("probe: unknown dial mode %d", mode)
	}
}

// OneShot sends request bytes on a fresh independent connection, reads one
// response and closes it. The response uses Seq 1 and is not recorded in the
// main run's exchanges/responses, matching the baseline victim contract.
func (x *ExchangeRun) OneShot(name string, request []byte) (*Response, error) {
	if x == nil || x.source == nil {
		return nil, errors.New("probe: nil source")
	}
	conn, err := x.source.Dial(x.ctx)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	defer conn.Close()
	e := newExec(x.ctx, name, x.target, conn, x.timeout, x.maxHeader, x.maxBody)
	if err := e.write(request); err != nil {
		return nil, err
	}
	resp, err := e.read()
	if resp != nil {
		resp.Seq = 1
	}
	return resp, err
}

func requireALPNh2(conn net.Conn) error {
	state, ok := connectionState(conn)
	if !ok {
		return fmt.Errorf("%w: requires a TLS connection", ErrNoH2ALPN)
	}
	if proto := state.NegotiatedProtocol; proto != "h2" {
		return fmt.Errorf("%w: got %q", ErrNoH2ALPN, proto)
	}
	return nil
}

type proxyRotator interface {
	RecordFailure(error)
	Rotate(context.Context, error) error
}

func dialH2(ctx context.Context, source ConnSource) (net.Conn, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		conn, err := source.Dial(ctx)
		if err != nil {
			lastErr = err
			if rot, ok := source.(proxyRotator); ok {
				rot.RecordFailure(err)
				if rotErr := rot.Rotate(ctx, err); rotErr != nil {
					lastErr = rotErr
				}
			}
			continue
		}
		if err := requireALPNh2(conn); err != nil {
			lastErr = err
			_ = conn.Close()
			if rot, ok := source.(proxyRotator); ok {
				rot.RecordFailure(err)
				if rotErr := rot.Rotate(ctx, err); rotErr != nil {
					lastErr = rotErr
				}
			}
			if attempt < 1 { // retry once on ALPN mismatch
				continue
			}
			return nil, err
		}
		return conn, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("%w: proxy rotation exhausted", ErrNoH2ALPN)
}

func dialOracle(ctx context.Context, source ConnSource) (net.Conn, error) {
	type oracleDialer interface {
		DialOracle(context.Context) (net.Conn, error)
	}
	if d, ok := source.(oracleDialer); ok {
		return d.DialOracle(ctx)
	}
	type mutationAware interface {
		MutationEnabled() bool
	}
	if m, ok := source.(mutationAware); ok && m.MutationEnabled() {
		return nil, errors.New("probe: online CEGIS requires DialOracle when mutation is enabled")
	}
	return source.Dial(ctx)
}
