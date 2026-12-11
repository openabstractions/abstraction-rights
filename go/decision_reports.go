package rights

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	cas "github.com/openabstractions/abstraction-cas/go"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

const maxChangeReportRounds = 8

var errChangeReportIncomplete = errors.New("rights: publisher changes left settlement incomplete")

// publisherReports observes writes from decisions, including binding-only saves.
// mu protects the counters and reporter admission. Saves, callbacks, and expiry
// work run outside it.
type publisherReports struct {
	mu            sync.Mutex
	active        int
	settled       chan struct{}
	saved         uint64
	covered       uint64
	reporter      chan struct{}
	reports       int
	lastReportEnd time.Time
	moves         map[publisherMove]*publisherMoveHold
}

type publisherMove struct {
	path, publisher wire.Subject
}

type publisherMoveHold struct {
	active     int
	unclearAt  time.Time
	generation uint64
}

const publisherRetryDelay = time.Minute

func (p *DecisionPolicy) publisherReportNow() time.Time {
	if p.Clock != nil {
		return p.Clock()
	}
	// Preserve the monotonic sample for the elapsed-time hold.
	return time.Now()
}

func (r *publisherReports) begin(move publisherMove, now time.Time) (generation uint64, started bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hold := r.moves[move]
	if hold == nil {
		if len(r.moves) >= maxRememberedPublishers {
			return 0, false
		}
		if r.moves == nil {
			r.moves = make(map[publisherMove]*publisherMoveHold)
		}
		hold = &publisherMoveHold{}
		r.moves[move] = hold
	} else if hold.generation != 0 {
		if hold.active != 0 || r.reporter != nil || r.reports != 0 ||
			now.Before(hold.unclearAt.Add(publisherRetryDelay)) ||
			now.Before(r.lastReportEnd.Add(publisherRetryDelay)) {
			return 0, false
		}
	}
	hold.active++
	if r.active == 0 {
		r.settled = make(chan struct{})
	}
	r.active++
	return hold.generation, true
}

func (r *publisherReports) finish(move publisherMove, generation uint64, outcome decisionSaveOutcome, now time.Time) (held bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hold := r.moves[move]
	hold.active--
	if outcome == decisionSaveUnclear {
		// Publish the hold before the saved generation can be observed.
		if hold.generation == 0 || now.After(hold.unclearAt) {
			hold.unclearAt = now
		}
		hold.generation = r.saved + 1
	} else if hold.generation == generation {
		// An overlapping clear failure cannot release a different try's hold.
		hold.unclearAt = time.Time{}
		hold.generation = 0
	}
	if hold.active == 0 && hold.generation == 0 {
		delete(r.moves, move)
	}
	if outcome == decisionSaveWritten || outcome == decisionSaveUnclear {
		r.saved++
	}
	r.active--
	if r.active == 0 {
		close(r.settled)
	}
	return hold.generation != 0
}

// noMoveNeeded releases only the hold seen before the rules read. A newer
// or still-active hold continues to govern the current decision.
func (r *publisherReports) noMoveNeeded(move publisherMove, generation uint64) (held bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hold := r.moves[move]
	if hold == nil || hold.generation == 0 {
		return false
	}
	if hold.active == 0 && hold.generation == generation {
		delete(r.moves, move)
		return false
	}
	return true
}

func (r *publisherReports) holdGeneration(move publisherMove) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if hold := r.moves[move]; hold != nil {
		return hold.generation
	}
	return 0
}

// heldPath can withhold authority when the current decision cannot prove a
// publisher. The result carries no publisher and cannot authorize a retry.
func (r *publisherReports) heldPath(path wire.Subject) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for move, hold := range r.moves {
		if move.path == path && hold.generation != 0 {
			return true
		}
	}
	return false
}

// observed waits for moves whose save result is still outstanding. It then
// takes the generation while holding the same lock used to admit moves.
func (r *publisherReports) observed() uint64 {
	for {
		r.mu.Lock()
		if r.active == 0 {
			saved := r.saved
			r.mu.Unlock()
			return saved
		}
		settled := r.settled
		r.mu.Unlock()
		<-settled
	}
}

func (r *publisherReports) cover(saved uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.covered = max(r.covered, saved)
}

// savePublisherChange puts the decision's save in the report's observation
// window before it can change the file. The save returns after the CAS lock
// has been released. Report execution belongs to a separate goroutine.
func (p *DecisionPolicy) savePublisherChange(ctx context.Context, move publisherMove, edit func([]byte) ([]byte, error)) (held bool, err error) {
	work := p.lifetime.beginWork()
	if work == nil {
		return false, errDecisionPolicyClosing
	}
	defer work.finish()
	r := &p.publisherReports
	generation, started := r.begin(move, p.publisherReportNow())
	if !started {
		return true, nil
	}
	var outcome decisionSaveOutcome
	defer func() {
		held = r.finish(move, generation, outcome, p.publisherReportNow())
		if outcome == decisionSaveWritten || outcome == decisionSaveUnclear {
			p.requestPublisherReport(work.deferReport(outcome))
		}
		if outcome == decisionSaveUnclear && p.Logger != nil {
			p.Logger.Warn("rights: publisher move result unclear; waiting before another try", "class", "replacement_unknown")
		}
	}()
	if err := p.regular(); err != nil {
		return false, err
	}
	err = p.saveContext(ctx, edit, &outcome)
	return false, err
}

type decisionSaveOutcome uint8

const (
	decisionSavePending decisionSaveOutcome = iota
	decisionSaveUnchanged
	decisionSaveWritten
	decisionSaveUnclear
)

func classifyDecisionSave(proposed bool, err error) decisionSaveOutcome {
	if !proposed {
		return decisionSaveUnchanged
	}
	if err == nil {
		return decisionSaveWritten
	}
	if beforeReplacement(err) {
		return decisionSaveUnchanged
	}
	return decisionSaveUnclear
}

// beforeReplacement requires every branch of a joined error to be a
// caller-visible CAS or context error that proves a pre-replacement failure.
func beforeReplacement(err error) bool {
	switch err.(type) {
	case *os.PathError, *os.LinkError, *os.SyscallError:
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := joined.Unwrap()
		if len(parts) == 0 {
			return false
		}
		for _, part := range parts {
			if !beforeReplacement(part) {
				return false
			}
		}
		return true
	}
	if cause := errors.Unwrap(err); cause != nil {
		return beforeReplacement(cause)
	}
	return errors.Is(err, cas.ErrMoved) || errors.Is(err, cas.ErrTooLarge) ||
		errors.Is(err, cas.ErrOutsideRoot) || errors.Is(err, cas.ErrRefused) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// reportChanges is the synchronous entry for an ordinary edit or expiry.
// It always runs its own first round.
// IdentityChanged reports a change of identity that rules depend on, such
// as a signer found revoked: it forgets every remembered publisher binding
// and runs the same reporting rounds as a commit, so each live holder
// decides again now with the signer's programs judged afresh.
func (p *DecisionPolicy) IdentityChanged() error {
	p.publishers.forgetAll()
	return p.reportChanges()
}

func (p *DecisionPolicy) reportChanges() error {
	_, more, err := p.reportRounds()
	if more {
		p.requestPublisherReport(nil)
	}
	return err
}

// reportRounds brackets each full callback round with observations of the
// saved generation. Only a stable, successful round covers moves. through
// is the generation seen before the last round, including a failed round.
func (p *DecisionPolicy) reportRounds() (through uint64, more bool, err error) {
	r := &p.publisherReports
	r.mu.Lock()
	r.reports++
	r.mu.Unlock()
	defer func() {
		now := p.publisherReportNow()
		r.mu.Lock()
		r.reports--
		if now.After(r.lastReportEnd) {
			r.lastReportEnd = now
		}
		r.mu.Unlock()
	}()
	defer p.armExpiry()
	for range maxChangeReportRounds {
		through = r.observed()
		roundErr := p.callChanged()
		err = errors.Join(err, roundErr)
		if through == r.observed() {
			if roundErr == nil {
				r.cover(through)
			}
			return through, false, err
		}
	}
	return through, true, errors.Join(err, errChangeReportIncomplete)
}

// requestPublisherReport takes the completion of an accepted move's deferred
// report. A round-limit continuation without its own move must admit work
// before it can start a reporter.
func (p *DecisionPolicy) requestPublisherReport(finish func()) {
	if finish == nil {
		work := p.lifetime.beginWork()
		if work == nil {
			return
		}
		finish = work.finish
	}
	r := &p.publisherReports
	r.mu.Lock()
	if r.reporter != nil || r.covered == r.saved {
		r.mu.Unlock()
		// A running reporter already owns the pending generations, or the
		// saves have been reported. This request owns no additional work.
		finish()
		return
	}
	r.reporter = make(chan struct{})
	r.mu.Unlock()
	go p.reportPublisherChanges(finish)
}

func (p *DecisionPolicy) reportPublisherChanges(finish func()) {
	defer finish()
	r := &p.publisherReports
	var through uint64
	for {
		r.mu.Lock()
		if r.covered == r.saved || r.saved <= through {
			close(r.reporter)
			r.reporter = nil
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
		settled, _, err := p.reportRounds()
		through = settled
		if err != nil && p.Logger != nil {
			p.Logger.Warn("rights publisher settlement incomplete", "error", err)
		}
	}
}

// Work has drained and no move may start. A stable final round either covers
// the remaining generation or logs the failed attempt. Reads still work.
func (p *DecisionPolicy) reportLastPublisherChanges() {
	r := &p.publisherReports
	r.mu.Lock()
	needed := r.covered < r.saved
	r.mu.Unlock()
	if !needed {
		return
	}
	if _, _, err := p.reportRounds(); err != nil && p.Logger != nil {
		p.Logger.Warn("rights final publisher settlement incomplete", "error", err)
	}
}

// saveDecidedChange is the save a decision makes of its own accord, such as
// moving an image pin. The decision returns once the state is saved; the
// OnChange functions run for it on a separate goroutine, never on the
// deciding caller's, which may hold a lock one of them takes. The next
// decision reads the saved state, whether or not that report has run.
func (p *DecisionPolicy) saveDecidedChange(ctx context.Context, edit func([]byte) ([]byte, error)) error {
	work := p.lifetime.beginWork()
	if work == nil {
		return errDecisionPolicyClosing
	}
	defer work.finish()
	r := &p.publisherReports
	r.mu.Lock()
	if r.active == 0 {
		r.settled = make(chan struct{})
	}
	r.active++
	r.mu.Unlock()
	var outcome decisionSaveOutcome
	defer func() {
		r.mu.Lock()
		if outcome == decisionSaveWritten || outcome == decisionSaveUnclear {
			r.saved++
		}
		r.active--
		if r.active == 0 {
			close(r.settled)
		}
		r.mu.Unlock()
		if outcome == decisionSaveWritten || outcome == decisionSaveUnclear {
			p.requestPublisherReport(work.deferReport(outcome))
		}
	}()
	return p.saveContext(ctx, edit, &outcome)
}
