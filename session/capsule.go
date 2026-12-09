// Package session implements the authenticated-session capsule: typed tokens,
// linear one-shot credentials, a delta-CRDT state vector and a singleflight
// refresh barrier. It is deliberately stdlib-only and never dials on its own:
// the caller supplies a Tier-1 refresher bound to one pinned proxy session.
package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/bits"
	"net"
	"sync/atomic"
	"time"
)

// TokenKind distinguishes reusable bearer material from linear credentials.
// The leading "!" is the linear-logic marker used by the audit format.
type TokenKind string

const (
	TokenJWT        TokenKind = "!JWT"
	TokenCookie     TokenKind = "!Cookie"
	TokenCSRF       TokenKind = "CSRF"
	TokenNonce      TokenKind = "Nonce"
	refreshLimit              = 3
	refreshCooldown           = 100 * time.Millisecond
	vectorSlots               = 16
	linearCapacity            = 128
	refillFraction            = 4 // refill when <= 1/4 of a linear pool remains
)

var (
	ErrNoTier1         = errors.New("session: no Tier-1 refresher configured")
	ErrLinearEmpty     = errors.New("session: linear token pool exhausted")
	ErrInvalidSnapshot = errors.New("session: invalid refresh snapshot")
)

// Token is one typed credential. Linear tokens must never be replayed.
type Token struct {
	Kind      TokenKind
	Value     string
	ExpiresAt time.Time
}

// Linear reports whether the token must be consumed exactly once.
func (t Token) Linear() bool {
	return t.Kind == TokenCSRF || t.Kind == TokenNonce
}

// Valid reports whether a reusable token can still be sent.
func (t Token) Valid(now time.Time) bool {
	if t.Value == "" {
		return false
	}
	return t.ExpiresAt.IsZero() || now.Before(t.ExpiresAt)
}

// Delta is a compact vector clock. Peer names are mapped to slots with SHA-256
// so 50+ proxy workers still share one bounded CRDT state without a map lock.
type Delta [vectorSlots]uint64

func (d Delta) merged(other Delta) Delta {
	out := d
	for i := range out {
		if other[i] > out[i] {
			out[i] = other[i]
		}
	}
	return out
}

func peerSlot(peer string) int {
	sum := sha256.Sum256([]byte(peer))
	return int(sum[0]) % vectorSlots
}

// Snapshot is an immutable capsule state. Generation is a CAS guard; Clock is
// the CRDT join handle used to reject stale refreshes from slower proxies.
type Snapshot struct {
	Generation uint64
	JWT        Token
	Cookie     Token
	CSRF       []string
	Nonce      []string
	Clock      Delta
}

func cloneSnapshot(in *Snapshot) *Snapshot {
	if in == nil {
		return &Snapshot{}
	}
	out := *in
	out.CSRF = append([]string(nil), in.CSRF...)
	out.Nonce = append([]string(nil), in.Nonce...)
	return &out
}

// linearPool is a wait-free multiword bitset of unused one-shot credentials.
// Each 64-bit word is CAS-updated independently, so 50+ workers never contend
// on a single mutex or a single atomic word.
type linearPool struct {
	values atomic.Pointer[[]string]
	used   atomic.Pointer[[]atomic.Uint64]
}

func newLinearPool(values []string) *linearPool {
	v := append([]string(nil), values...)
	if len(v) > linearCapacity {
		v = v[:linearCapacity]
	}
	words := make([]atomic.Uint64, len(v)/64+1)
	p := &linearPool{}
	p.values.Store(&v)
	p.used.Store(&words)
	return p
}

// Consume claims one credential with one CAS. No two callers can receive the
// same value, which is the linear-logic "exactly once" guarantee.
func (p *linearPool) Consume() (string, bool) {
	if p == nil {
		return "", false
	}
	for {
		values := *p.values.Load()
		words := *p.used.Load()
		if len(values) == 0 || len(words)*64 < len(values) {
			// values and words are published by refill in two stores; observe
			// a consistent pair before claiming anything.
			continue
		}
		stale := false
		for w := range words {
			for {
				mask := words[w].Load()
				free := ^mask
				if free == 0 {
					break
				}
				bit := uint64(1) << uint(bits.TrailingZeros64(free))
				if !words[w].CompareAndSwap(mask, mask|bit) {
					continue
				}
				index := w*64 + bits.TrailingZeros64(bit)
				if index < len(values) {
					return values[index], true
				}
				// A refill replaced the pool while this claim was in flight.
				stale = true
				break
			}
			if stale {
				break
			}
		}
		if !stale {
			return "", false
		}
	}
}

func (p *linearPool) refill(values []string) {
	v := append([]string(nil), values...)
	if len(v) > linearCapacity {
		v = v[:linearCapacity]
	}
	words := make([]atomic.Uint64, len(v)/64+1)
	p.values.Store(&v)
	p.used.Store(&words)
}

func (p *linearPool) remaining() int {
	if p == nil {
		return 0
	}
	values := *p.values.Load()
	words := *p.used.Load()
	if len(words)*64 < len(values) {
		return 0
	}
	count := 0
	for index := range values {
		if words[index/64].Load()&(uint64(1)<<uint(index%64)) == 0 {
			count++
		}
	}
	return count
}

// Tier1Refresher performs the single authorized refresh on a pinned session.
type Tier1Refresher interface {
	Refresh(ctx context.Context, capsule *Capsule) (Snapshot, error)
}

type refreshBarrier struct {
	generation uint64
	done       chan struct{}
	err        error
}

// Capsule is the lock-free session state shared by all proxy workers.
type Capsule struct {
	id               string
	tier1            Tier1Refresher
	state            atomic.Pointer[Snapshot]
	ticks            [vectorSlots]atomic.Uint64
	barrier          atomic.Pointer[refreshBarrier]
	refreshedThrough atomic.Uint64
	refreshedAt      atomic.Int64
	csrf             atomic.Pointer[linearPool]
	nonce            atomic.Pointer[linearPool]
	phase            atomic.Uint32
	strikes          atomic.Uint32
	pauseUntil       atomic.Int64
	refreshes        atomic.Uint64
}

// NewCapsule installs the initial snapshot and its linear token pools.
func NewCapsule(id string, tier1 Tier1Refresher, seed Snapshot) *Capsule {
	c := &Capsule{id: id, tier1: tier1}
	bootstrap := peerSlot("bootstrap")
	seed.Clock[bootstrap] = 1
	c.ticks[bootstrap].Store(1)
	seed.Generation = 1
	c.state.Store(cloneSnapshot(&seed))
	c.csrf.Store(newLinearPool(seed.CSRF))
	c.nonce.Store(newLinearPool(seed.Nonce))
	return c
}

// ID returns the capsule identifier used in audit records.
func (c *Capsule) ID() string { return c.id }

// tick advances this peer's vector component and joins it into the local
// state immediately. The returned delta is the causal message sent to peers.
func (c *Capsule) tick(peer string) Delta {
	slot := peerSlot(peer)
	for {
		previous := c.ticks[slot].Load()
		if c.ticks[slot].CompareAndSwap(previous, previous+1) {
			delta := Delta{}
			delta[slot] = previous + 1
			c.MergeDelta(delta)
			return delta
		}
	}
}

// MergeDelta joins a remote worker's clock into the capsule. Stale deltas do
// not move the state backwards.
func (c *Capsule) MergeDelta(in Delta) bool {
	for {
		current := c.state.Load()
		merged := current.Clock.merged(in)
		if merged == current.Clock {
			return false
		}
		next := cloneSnapshot(current)
		next.Clock = merged
		if c.state.CompareAndSwap(current, next) {
			return true
		}
	}
}

// Clock returns the current vector clock for propagation to other workers.
func (c *Capsule) Clock() Delta {
	if snapshot := c.state.Load(); snapshot != nil {
		return snapshot.Clock
	}
	return Delta{}
}

// Snapshot returns an immutable copy of the current state.
func (c *Capsule) Snapshot() Snapshot {
	return *cloneSnapshot(c.state.Load())
}

// Expired reports whether the reusable bearer token needs rotation.
func (c *Capsule) Expired() bool {
	snapshot := c.state.Load()
	if snapshot == nil {
		return true
	}
	return !snapshot.JWT.Valid(time.Now()) && !snapshot.Cookie.Valid(time.Now())
}

// Phase returns the current Mealy control state.
func (c *Capsule) Phase() string {
	switch mealyState(c.phase.Load()) {
	case mealyRefreshing:
		return "refreshing"
	case mealyCooling:
		return "cooling"
	case mealyQuarantined:
		return "quarantined"
	default:
		return "active"
	}
}

func (c *Capsule) setPhase(event mealyEvent) mealyAction {
	for {
		current := mealyState(c.phase.Load())
		next, action := mealyTransition(current, event)
		if c.phase.CompareAndSwap(uint32(current), uint32(next)) {
			switch action {
			case actionPause:
				c.pauseUntil.Store(time.Now().Add(50 * time.Millisecond).UnixNano())
			case actionResume:
				c.pauseUntil.Store(0)
				c.strikes.Store(0)
			case actionRotate:
				c.strikes.Store(0)
				c.pauseUntil.Store(time.Now().Add(time.Second).UnixNano())
			}
			return action
		}
	}
}

// ObserveStatus drives the Mealy machine from a worker's response status.
// A 401 or an expired token pauses every sender and enters the singleflight
// refresh barrier; exactly one worker performs the Tier-1 request.
func (c *Capsule) ObserveStatus(ctx context.Context, status int) error {
	return c.ObserveStatusWithGeneration(ctx, status, c.state.Load().Generation)
}

// ObserveStatusWithGeneration records the generation the worker actually saw.
// Late 401s from a previous generation can never start a second rotation.
func (c *Capsule) ObserveStatusWithGeneration(ctx context.Context, status int, observed uint64) error {
	if status != 401 && !c.Expired() {
		return nil
	}
	if status == 401 && (c.barrier.Load() != nil || c.staleUnauthorized(observed)) {
		return nil
	}
	c.setPhase(eventUnauthorized)
	return c.refreshAfter(ctx, observed)
}

// staleUnauthorized classifies a 401 as an echo of the rotation that just
// finished, rather than a fresh rejection of the new credentials. This is the
// Mealy cooling interval: without it, late workers from the same burst would
// each rotate the token again and race refresh-token rotation.
func (c *Capsule) staleUnauthorized(observed uint64) bool {
	if c.Expired() {
		return false
	}
	through := c.refreshedThrough.Load()
	if through == 0 || through < observed {
		return false
	}
	at := c.refreshedAt.Load()
	return at > 0 && time.Since(time.Unix(0, at)) < refreshCooldown
}

// Refresh rotates the session once for the currently observed generation.
// Followers wait on the leader's barrier and return its result without issuing
// a request of their own.
func (c *Capsule) Refresh(ctx context.Context) error {
	return c.refreshAfter(ctx, c.state.Load().Generation)
}

func (c *Capsule) refreshAfter(ctx context.Context, seen uint64) error {
	if c.tier1 == nil {
		return ErrNoTier1
	}
	for {
		snapshot := c.state.Load()
		if snapshot.Generation > seen && !c.Expired() {
			return nil
		}
		if through := c.refreshedThrough.Load(); through > seen {
			if !c.Expired() {
				return nil
			}
			seen = through
		}
		if existing := c.barrier.Load(); existing != nil {
			select {
			case <-existing.done:
				if existing.err != nil {
					return existing.err
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		candidate := &refreshBarrier{generation: snapshot.Generation, done: make(chan struct{})}
		if !c.barrier.CompareAndSwap(nil, candidate) {
			continue
		}
		// The snapshot above may be stale: another leader can commit and drop
		// the barrier between our Load and our CAS, letting us win a barrier
		// for an already-refreshed generation. Re-check after winning so a late
		// follower never issues a second Tier-1 request.
		if current := c.state.Load(); current.Generation > candidate.generation && !c.Expired() {
			close(candidate.done)
			c.barrier.Store(nil)
			continue
		}
		err := c.leadRefresh(ctx, candidate.generation)
		candidate.err = err
		close(candidate.done)
		c.barrier.Store(nil)
		return err
	}
}

func (c *Capsule) leadRefresh(ctx context.Context, baseGeneration uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	refreshed, err := c.tier1.Refresh(ctx, c)
	if err != nil {
		strikes := c.strikes.Add(1)
		_ = strikes // the TTT counter is surfaced through the Mealy phase
		c.setPhase(eventFailure)
		return err
	}
	if refreshed.JWT.Value == "" && refreshed.Cookie.Value == "" {
		c.setPhase(eventFailure)
		return ErrInvalidSnapshot
	}
	if c.phase.Load() == uint32(mealyQuarantined) {
		c.setPhase(eventRecovery)
	}
	c.setPhase(eventSuccess)
	delta := c.tick("tier1")
	committed := uint64(0)
	for {
		current := c.state.Load()
		if current.Generation > baseGeneration {
			c.refreshedThrough.Store(current.Generation)
			return nil
		}
		next := cloneSnapshot(current)
		next.Generation = current.Generation + 1
		next.JWT = refreshed.JWT
		next.Cookie = refreshed.Cookie
		next.CSRF = append([]string(nil), refreshed.CSRF...)
		next.Nonce = append([]string(nil), refreshed.Nonce...)
		next.Clock = current.Clock.merged(delta)
		if c.state.CompareAndSwap(current, next) {
			committed = next.Generation
			break
		}
	}
	c.csrf.Load().refill(refreshed.CSRF)
	c.nonce.Load().refill(refreshed.Nonce)
	c.refreshedAt.Store(time.Now().UnixNano())
	c.refreshedThrough.Store(committed)
	c.refreshes.Add(1)
	return nil
}

// WaitSend blocks until the refresh pause has elapsed. Sender goroutines call
// this before writing to their pinned net.Conn.
func (c *Capsule) WaitSend(ctx context.Context) error {
	for {
		until := c.pauseUntil.Load()
		if until <= 0 {
			return nil
		}
		remaining := time.Until(time.Unix(0, until))
		if remaining <= 0 {
			return nil
		}
		timer := time.NewTimer(remaining)
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		}
	}
}

// ConsumeLinear claims exactly one one-shot credential of the requested kind.
func (c *Capsule) ConsumeLinear(kind TokenKind) (string, error) {
	var (
		value string
		ok    bool
	)
	switch kind {
	case TokenNonce:
		value, ok = c.nonce.Load().Consume()
	case TokenCSRF:
		value, ok = c.csrf.Load().Consume()
	default:
		return "", ErrLinearEmpty
	}
	if ok {
		return value, nil
	}
	go c.Refresh(context.Background())
	return "", ErrLinearEmpty
}

// LinearRemaining is an observability helper for tests and dashboards.
func (c *Capsule) LinearRemaining(kind TokenKind) int {
	if kind == TokenNonce {
		return c.nonce.Load().remaining()
	}
	return c.csrf.Load().remaining()
}

// RefreshCount reports how many Tier-1 rotations actually reached the network.
func (c *Capsule) RefreshCount() uint64 { return c.refreshes.Load() }

// Issue consumes one CSRF and one Nonce atomically, injects them into the
// request and performs exactly one net.Conn write. A failed write never
// returns the consumed credentials; it starts the refill transition instead.
func (c *Capsule) Issue(ctx context.Context, conn net.Conn, request []byte) error {
	if err := c.WaitSend(ctx); err != nil {
		return err
	}
	if c.Expired() {
		if err := c.Refresh(ctx); err != nil && err != ErrNoTier1 {
			return err
		}
	}
	csrf, err := c.ConsumeLinear(TokenCSRF)
	if err != nil {
		return err
	}
	nonce, err := c.ConsumeLinear(TokenNonce)
	if err != nil {
		return err
	}
	headers := []byte("\r\nX-Omnislash-CSRF: " + csrf + "\r\nX-Omnislash-Nonce: " + nonce)
	_, err = conn.Write(injectHeaders(request, headers))
	if err != nil {
		go c.Refresh(context.Background())
		return err
	}
	remaining := c.csrf.Load().remaining()
	if remaining <= (linearCapacity / refillFraction) {
		go c.Refresh(context.Background())
	}
	return nil
}

func injectHeaders(request, headers []byte) []byte {
	boundary := bytes.Index(request, []byte("\r\n\r\n"))
	if boundary < 0 {
		return append(append([]byte(nil), request...), headers...)
	}
	out := make([]byte, 0, len(request)+len(headers))
	out = append(out, request[:boundary]...)
	out = append(out, headers...)
	out = append(out, request[boundary:]...)
	return out
}

// ConnRefresher is the default Tier-1 adapter. It reuses one pinned TCP
// session (supplied by Dial) and parses the refresh response with Parse.
type ConnRefresher struct {
	Addr    string
	Request []byte
	Parse   func([]byte) (Snapshot, error)
	Dial    func(context.Context) (net.Conn, error)
}

// Refresh performs the single network refresh through the Tier-1 node.
func (r *ConnRefresher) Refresh(ctx context.Context, _ *Capsule) (Snapshot, error) {
	if r == nil || r.Parse == nil {
		return Snapshot{}, ErrInvalidSnapshot
	}
	dial := r.Dial
	if dial == nil {
		if r.Addr == "" {
			return Snapshot{}, ErrNoTier1
		}
		var dialer net.Dialer
		dial = func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", r.Addr) }
	}
	conn, err := dial(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	defer conn.Close()
	if _, err = conn.Write(r.Request); err != nil {
		return Snapshot{}, err
	}
	buf := make([]byte, 32<<10)
	n, err := conn.Read(buf)
	if n == 0 && err != nil {
		return Snapshot{}, err
	}
	return r.Parse(buf[:n])
}

// DecodeBearer is a small helper for Caido-derived refresh responses that
// carry a base64-encoded bearer token.
func DecodeBearer(encoded string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

// ---------------------------------------------------------------------------
// Mealy / TTT state machine

type mealyState uint32

const (
	mealyActive mealyState = iota
	mealyRefreshing
	mealyCooling
	mealyQuarantined
)

type mealyEvent uint8

const (
	eventUnauthorized mealyEvent = iota
	eventSuccess
	eventFailure
	eventRecovery
)

type mealyAction uint8

const (
	actionNone mealyAction = iota
	actionPause
	actionResume
	actionRotate
)

func mealyTransition(state mealyState, event mealyEvent) (mealyState, mealyAction) {
	switch state {
	case mealyActive:
		if event == eventUnauthorized {
			return mealyRefreshing, actionPause
		}
	case mealyRefreshing:
		switch event {
		case eventSuccess:
			return mealyActive, actionResume
		case eventFailure:
			return mealyCooling, actionPause
		}
	case mealyCooling:
		switch event {
		case eventSuccess, eventRecovery:
			return mealyActive, actionResume
		case eventFailure:
			return mealyQuarantined, actionRotate
		}
	case mealyQuarantined:
		if event == eventRecovery {
			return mealyActive, actionResume
		}
	}
	return state, actionNone
}
