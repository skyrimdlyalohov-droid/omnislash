package probe

import (
	"context"
	"errors"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

// OnlineGrammarOracle turns the CEGIS verdict into one measured request per
// candidate. It only ever dials through the supplied ConnSource, which belongs
// to the probe's pinned session: the same proxy/exit IP, the same scope check
// and no direct fallback. A transport error is inconclusive (the CEGIS loop
// drops that candidate) rather than an acceptance or rejection.
type OnlineGrammarOracle struct {
	Source    ConnSource
	Target    Target
	Timeout   time.Duration
	MaxHeader int64
	MaxBody   int64
}

// Oracle returns a GrammarOracle bound to ctx. The caller owns the connection
// source and therefore the traffic policy; this type never dials a target
// directly.
func (o *OnlineGrammarOracle) Oracle(ctx context.Context) obfuscation.GrammarOracle {
	return func(candidate []byte) (int, error) {
		if o == nil || o.Source == nil {
			return 0, errors.New("probe: online CEGIS oracle has no connection source")
		}
		if len(candidate) == 0 {
			return 0, errors.New("probe: online CEGIS candidate is empty")
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		conn, err := o.Source.Dial(ctx)
		if err != nil {
			return 0, err
		}
		defer conn.Close()

		e := newExec(ctx, "cegis/online", o.Target, conn, o.Timeout, o.MaxHeader, o.MaxBody)
		if err := e.write(candidate); err != nil {
			return 0, err
		}
		resp, err := e.read()
		if err != nil {
			return 0, err
		}
		if resp == nil {
			return 0, ErrTransportEmptyResponse
		}
		return resp.Status, nil
	}
}
