package rights

import (
	"context"
	"errors"
	"sync"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

var errDeferredChangeNeedsPreparation = errors.New("rights: deferred change requires preparation")
var errDeferredChangeJoining = errors.New("rights: deferred change report is joining")

type deferredChangesKey struct {
	policy *DecisionPolicy
}

type deferredReportState uint8

const (
	deferredReportOpen deferredReportState = iota
	deferredReportJoining
	deferredReportFinished
)

type deferredChanges struct {
	mu        sync.Mutex
	state     deferredReportState
	saves     sync.WaitGroup
	reports   []func()
	proofLost bool
}

// DeferOnChange separates this policy's save from its [DecisionPolicy.OnChange]
// and [DecisionPolicy.OnChangeChecked] report. Defer the returned function
// before taking caller locks. Run it after releasing those locks and before
// replying. It joins admitted edits and reports completed or unclear saves
// once. Concurrent callers get the same report result.
//
// The save keeps the caller's deadline. The report runs after cancellation as
// well. An edit using this context while its report joins is refused. Edits
// with the context after the report returns run as ordinary edits.
func (p *DecisionPolicy) DeferOnChange(ctx context.Context) (context.Context, func() error) {
	changes := &deferredChanges{}
	report := sync.OnceValue(func() error {
		err := changes.report(p)
		// Normal return includes releasing all retained report admissions.
		changes.mu.Lock()
		changes.state = deferredReportFinished
		changes.mu.Unlock()
		return err
	})
	return context.WithValue(ctx, deferredChangesKey{policy: p}, changes), report
}

// DeferredUnsaved reports whether this policy's completed deferral proved
// that none of its saves replaced the decision file. Call it with the context
// returned by [DecisionPolicy.DeferOnChange] after the report, with no locks
// held. A later edit using that context invalidates the proof. A true result
// covers that deferral alone. Another call may have saved the same answer,
// so the caller still checks its Book receipt before releasing an Allow.
func (p *DecisionPolicy) DeferredUnsaved(ctx context.Context) bool {
	changes := p.deferredChanges(ctx)
	if changes == nil {
		return false
	}
	changes.mu.Lock()
	defer changes.mu.Unlock()
	return changes.state == deferredReportFinished && !changes.proofLost
}

func (p *DecisionPolicy) deferredChanges(ctx context.Context) *deferredChanges {
	changes, _ := ctx.Value(deferredChangesKey{policy: p}).(*deferredChanges)
	return changes
}

func (p *DecisionPolicy) guardsDeferredChange(ctx context.Context) bool {
	changes := p.deferredChanges(ctx)
	if changes == nil {
		return false
	}
	changes.mu.Lock()
	defer changes.mu.Unlock()
	return changes.state != deferredReportFinished
}

// Deferred native decisions refuse before path normalization or peer proof.
func (p *DecisionPolicy) deferredNativeDecision(ctx context.Context, subject wire.Subject) error {
	if !nativePathSubject(subject) || !boundedDecisionString(subject.Account, 128) ||
		!boundedDecisionString(subject.Program, 4096) || !p.guardsDeferredChange(ctx) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errDeferredChangeNeedsPreparation
}

func (d *deferredChanges) beginSave() deferredReportState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.state == deferredReportOpen {
		d.saves.Add(1)
	} else {
		d.proofLost = true
	}
	return d.state
}

func (d *deferredChanges) noteRefusedEdit() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.state != deferredReportOpen {
		d.proofLost = true
	}
}

func (d *deferredChanges) finishSave(outcome decisionSaveOutcome, finishReport func()) {
	d.mu.Lock()
	if outcome != decisionSaveUnchanged {
		d.proofLost = true
	}
	if finishReport != nil {
		d.reports = append(d.reports, finishReport)
	}
	d.mu.Unlock()
	d.saves.Done()
}

func (d *deferredChanges) report(p *DecisionPolicy) error {
	d.mu.Lock()
	d.state = deferredReportJoining
	d.mu.Unlock()
	d.saves.Wait()
	d.mu.Lock()
	reports := d.reports
	d.reports = nil
	d.mu.Unlock()
	defer func() {
		for _, finish := range reports {
			finish()
		}
	}()
	if len(reports) > 0 {
		return p.reportChanges()
	}
	return nil
}

// decisionEditAdmission owns preparation and the save result. The existing
// work admission can cover a later report without starting a second edit.
type decisionEditAdmission struct {
	policy   *DecisionPolicy
	work     *decisionWorkAdmission
	deferred *deferredChanges
	outcome  decisionSaveOutcome
}

func (p *DecisionPolicy) beginDecisionEdit(ctx context.Context) (*decisionEditAdmission, error) {
	changes := p.deferredChanges(ctx)
	work := p.lifetime.beginWork()
	if work == nil {
		if changes != nil {
			changes.noteRefusedEdit()
		}
		return nil, errDecisionPolicyClosing
	}
	if changes != nil {
		switch changes.beginSave() {
		case deferredReportJoining:
			work.finish()
			return nil, errDeferredChangeJoining
		case deferredReportFinished:
			changes = nil
		}
	}
	return &decisionEditAdmission{policy: p, work: work, deferred: changes, outcome: decisionSaveUnchanged}, nil
}

func (a *decisionEditAdmission) finish() {
	defer a.work.finish()
	if a.deferred != nil {
		// Attach the report before the save can let the deferral's join pass.
		a.deferred.finishSave(a.outcome, a.work.deferReport(a.outcome))
	}
}

func (a *decisionEditAdmission) save(ctx context.Context, edit func([]byte) ([]byte, error)) error {
	if a.deferred == nil {
		return a.policy.changeAdmitted(ctx, edit)
	}
	a.outcome = decisionSavePending
	return a.policy.saveContext(ctx, edit, &a.outcome)
}
