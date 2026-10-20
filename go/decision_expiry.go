package rights

import (
	"context"
	"sync"
	"time"
)

// expiryClock is the decision policy's one timer for rule expiry
// (RIGHTS-R23). through is the moment the last expiry pass covered: every
// rule whose expiry lies at or before it has been reported. The first arm
// sets it to the policy's time then, since a rule that expired before any
// owner registered kept nothing for it.
type expiryClock struct {
	// arming serializes each arm from its read of the state to its timer,
	// so an arm built on an older read never replaces a newer one.
	arming  sync.Mutex
	mu      sync.Mutex
	timer   *time.Timer
	through time.Time
	started bool
	closed  bool
}

// stop disarms the timer; an expiry pass already running finishes.
func (c *expiryClock) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopLocked()
}

func (c *expiryClock) stopLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}

// Timer installation holds expiry.mu. Seal both entry points while it is
// held, then return the work drain for the caller to join without locks.
func (p *DecisionPolicy) sealWorkAndExpiry() <-chan struct{} {
	c := &p.expiry
	c.mu.Lock()
	defer c.mu.Unlock()
	drained := p.lifetime.sealWork()
	c.closed = true
	c.stopLocked()
	return drained
}

// ruleExpiries calls each with the expiry of every rule in f that has one,
// exact and typed alike. An expiry that does not parse is skipped: decisions
// already read it as expired.
func ruleExpiries(f decisionFile, each func(time.Time)) {
	for _, r := range f.Rules {
		if t, err := time.Parse(StampFormat, r.Expires); r.Expires != "" && err == nil {
			each(t)
		}
	}
	for _, r := range f.SelectorRules {
		if t, err := time.Parse(StampFormat, r.Expires); r.Expires != "" && err == nil {
			each(t)
		}
	}
}

// armExpiry arms the timer for the earliest rule expiry after the last pass,
// replacing the one armed before. A policy with no OnChange function arms
// nothing. A state that cannot be read arms nothing and is logged; the next
// commit arms again, and a decision made after an expiry refuses whatever the
// timer does.
func (p *DecisionPolicy) armExpiry() {
	c := &p.expiry
	c.arming.Lock()
	defer c.arming.Unlock()
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return
	}
	p.changedMu.Lock()
	none := len(p.changed) == 0
	p.changedMu.Unlock()
	if none {
		p.expiry.stop()
		return
	}
	f, _, err := p.readDecisionAdmitted(context.Background())
	if err != nil {
		p.logExpiry(err)
		return
	}
	now := p.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if !c.started {
		c.through, c.started = now, true
	}
	var next time.Time
	ruleExpiries(f, func(t time.Time) {
		if t.After(c.through) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	})
	c.stopLocked()
	if next.IsZero() {
		return
	}
	c.timer = time.AfterFunc(max(next.Sub(now), 0), p.ExpireDue)
}

// ExpireDue reports every rule whose expiry has passed by the policy's clock
// since the last report: it runs the same reporting rounds as a commit and
// arms the timer for the next expiry
// (RIGHTS-R23). The policy's timer calls it at each expiry, so a late timer
// reports every overdue rule in one pass. A host calls it on resume from
// sleep where Go's timers can run late across sleep. Nothing due calls
// nothing. Errors from the functions have no editing caller; they go to
// Logger.
func (p *DecisionPolicy) ExpireDue() {
	work := p.lifetime.beginWork()
	if work == nil {
		return
	}
	defer work.finish()
	f, _, err := p.readDecisionAdmitted(context.Background())
	if err != nil {
		p.logExpiry(err)
		return
	}
	now := p.now()
	c := &p.expiry
	c.mu.Lock()
	if !c.started {
		c.through, c.started = now, true
	}
	due := false
	ruleExpiries(f, func(t time.Time) {
		due = due || t.After(c.through) && !t.After(now)
	})
	if due {
		c.through = now
	}
	c.mu.Unlock()
	if due {
		if err := p.reportChanges(); err != nil {
			p.logExpiry(err)
		}
		return
	}
	p.armExpiry()
}

func (p *DecisionPolicy) logExpiry(err error) {
	if p.Logger != nil {
		p.Logger.Warn("rights expiry settlement incomplete", "error", err)
	}
}
