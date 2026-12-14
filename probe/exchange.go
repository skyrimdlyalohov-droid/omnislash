package probe

import (
	"context"
	"errors"
	"net"
	"time"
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

	e    *exec
	conn net.Conn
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

// Exec returns the run's exec after Open.
func (x *ExchangeRun) Exec() *exec {
	if x == nil {
		return nil
	}
	return x.e
}

// Open dials the initial connection and starts the run's exec. The caller
// wraps the error so each probe keeps its historical message.
func (x *ExchangeRun) Open() error {
	if x == nil || x.source == nil {
		return errors.New("probe: nil source")
	}
	conn, err := x.source.Dial(x.ctx)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return err
	}
	x.conn = conn
	x.e = newExec(x.ctx, x.name, x.target, conn, x.timeout, x.maxHeader, x.maxBody)
	return nil
}

// Reconnect closes the current socket and attaches a fresh one to the same
// exec. Result, sequence counters and start time are preserved.
func (x *ExchangeRun) Reconnect() error {
	if x == nil || x.source == nil {
		return errors.New("probe: nil source")
	}
	x.Close()
	conn, err := x.source.Dial(x.ctx)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return err
	}
	x.conn = conn
	if x.e != nil {
		x.e.attach(conn)
	}
	return nil
}

// Close closes the current socket if any. It is idempotent.
func (x *ExchangeRun) Close() {
	if x == nil || x.conn == nil {
		return
	}
	conn := x.conn
	x.conn = nil
	_ = conn.Close()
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
