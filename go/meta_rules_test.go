package rights

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// metaFixture is a policy on a settable clock with the meta action and one
// target action catalogued, and four existing programs: the person's Panel,
// the enrolled holder and two apps.
type metaFixture struct {
	p                *DecisionPolicy
	now              time.Time
	mu               sync.Mutex
	panel, holder    wire.Subject
	appA, appB, appC wire.Subject
}

// Fixture inputs keep their original spellings; persisted subjects follow the
// same normalization owner as the receiving policy.
func normalizedFixtureSubject(t testing.TB, subject wire.Subject) wire.Subject {
	t.Helper()
	normalized, err := NormalizeDecisionSubject(subject)
	if err != nil {
		t.Fatal(err)
	}
	return normalized
}

func newMetaFixture(t *testing.T) *metaFixture {
	t.Helper()
	dir := personfolders.TempDir(t)
	program := func(name string) wire.Subject {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
		return wire.Subject{Account: "test-account", Program: path}
	}
	f := &metaFixture{now: time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC),
		panel: program("panel.exe"), holder: program("opencode.exe"),
		appA: program("comfyui.exe"), appB: program("lemonade.exe"), appC: program("other.exe")}
	p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{MetaAnswerAction, decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	p.Clock = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
	f.p = p
	return f
}

func (f *metaFixture) advance(d time.Duration) { f.mu.Lock(); f.now = f.now.Add(d); f.mu.Unlock() }

func (f *metaFixture) revision(t *testing.T) string {
	t.Helper()
	snap, err := f.p.OperatorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	return snap.Revision
}

// enroll is the person's yes: the Panel writes the holder's meta-rule.
func (f *metaFixture) enroll(t *testing.T, ttl time.Duration) wire.PolicyEdit {
	t.Helper()
	permit := true
	edit, err := f.p.ChangeRule(f.revision(t), f.holder, MetaAnswerAction, MetaScopeApps,
		RuleEdit{Permit: &permit, By: f.panel, TTL: ttl, Why: "Let opencode.exe answer", Exact: true}, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return edit
}

func (f *metaFixture) stop(t *testing.T) wire.PolicyEdit {
	t.Helper()
	edit, err := f.p.StopAnswerer(f.revision(t), f.holder, true, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return edit
}

func (f *metaFixture) answer(target wire.Subject) (wire.PolicyEdit, error) {
	return f.p.ChangeRuleUnder(f.holder, target, decisionAction, "output:image", true, "answered for the person", func() error { return nil })
}

func (f *metaFixture) decide(s wire.Subject) wire.DecisionOutcome {
	return f.p.Decide(s, decisionAction, "output:image").Outcome
}

// RIGHTS-R16: the service's own program, and a program the host's
// MetaHolder refuses, never hold a meta-rule: Stop would take the person's
// own rules they set.
func TestAnOperatorCannotHoldAMetaRule(t *testing.T) {
	f := newMetaFixture(t)
	f.p.MetaHolder = func(s wire.Subject) error {
		if s.Program == normalizedFixtureSubject(t, f.panel).Program {
			return errors.New("an operator program")
		}
		return nil
	}
	permit := true
	for _, holder := range []wire.Subject{f.panel, f.p.native} {
		edit, err := f.p.ChangeRule(f.revision(t), holder, MetaAnswerAction, MetaScopeApps,
			RuleEdit{Permit: &permit, By: f.panel, TTL: 0}, func() error { return nil })
		if err != nil || edit.Outcome != wire.PolicyEditOutcomeInvalid {
			t.Fatalf("enrolling %s: %+v %v", holder.Program, edit, err)
		}
	}
	if edit := f.enroll(t, 0); edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("enrolling an app: %v", edit.Outcome)
	}
}

// RIGHTS-R16: a holder writes only under a live meta-rule, never a
// meta-permission and never a rule about itself.
func TestAHolderWritesOnlyUnderALiveMetaRule(t *testing.T) {
	f := newMetaFixture(t)
	if edit, err := f.answer(f.appA); !errors.Is(err, ErrNoMetaRule) || edit.Outcome != wire.PolicyEditOutcomeForbidden {
		t.Fatalf("no meta-rule: %+v %v", edit, err)
	}
	f.enroll(t, 0)
	if edit, err := f.p.ChangeRuleUnder(f.holder, f.holder, decisionAction, "output:image", true, "", func() error { return nil }); !errors.Is(err, ErrMetaTarget) || edit.Outcome != wire.PolicyEditOutcomeForbidden {
		t.Fatalf("a rule about itself: %+v %v", edit, err)
	}
	if edit, err := f.p.ChangeRuleUnder(f.holder, f.appA, MetaAnswerAction, MetaScopeApps, true, "", func() error { return nil }); !errors.Is(err, ErrMetaTarget) || edit.Outcome != wire.PolicyEditOutcomeForbidden {
		t.Fatalf("passing the power on: %+v %v", edit, err)
	}
	if f.decide(f.appA) != wire.DecisionOutcomeNotGranted || f.decide(f.holder) != wire.DecisionOutcomeNotGranted {
		t.Fatal("a refused holder write landed")
	}
	if edit, err := f.answer(f.appA); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("an answer under the meta-rule: %+v %v", edit, err)
	}
	read := f.p.ReadRule(f.appA, decisionAction, "output:image")
	if read.Record == nil || read.Record.SetBy != normalizedFixtureSubject(t, f.holder) {
		t.Fatalf("the permit's provenance %+v", read.Record)
	}
}

// The answering right persists. 31 days
// after enrollment the holder answers, its permits carry no expiry, and Stop
// with cleanup removes them.
func TestAnsweringRightPersists(t *testing.T) {
	f := newMetaFixture(t)
	f.enroll(t, 0)
	if _, err := f.answer(f.appA); err != nil {
		t.Fatal(err)
	}
	f.advance(31 * 24 * time.Hour)
	if edit, err := f.answer(f.appB); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("an answer after 31 days: %+v %v", edit, err)
	}
	for _, s := range []wire.Subject{f.appA, f.appB} {
		if read := f.p.ReadRule(s, decisionAction, "output:image"); read.Record == nil || read.Record.Expires != "" || f.decide(s) != wire.DecisionOutcomePermitted {
			t.Fatalf("the permit for %s: %+v", s.Program, read.Record)
		}
	}
	f.stop(t)
	if f.decide(f.appA) != wire.DecisionOutcomeNotGranted || f.decide(f.appB) != wire.DecisionOutcomeNotGranted {
		t.Fatal("Stop with cleanup left a permit")
	}
}

// The repair: a current enrollment written with the old 30-day lapse
// and the permits sharing its expiry lose it in one audited edit; an expired
// enrollment stays expired and the person's own expiring permit keeps its.
func TestPersistAnsweringRightsRepairsLapsingEnrollments(t *testing.T) {
	f := newMetaFixture(t)
	lapse := 30 * 24 * time.Hour
	f.enroll(t, lapse)
	if _, err := f.answer(f.appA); err != nil {
		t.Fatal(err)
	}
	// Stamp the answer's permit as the old renewal did.
	meta := f.p.ReadRule(f.holder, MetaAnswerAction, MetaScopeApps).Record
	data, err := os.ReadFile(f.p.path)
	if err != nil {
		t.Fatal(err)
	}
	var file decisionFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for i := range file.Rules {
		if file.Rules[i].Action == decisionAction {
			file.Rules[i].Expires = meta.Expires
		}
	}
	if data, err = json.Marshal(file); err != nil {
		t.Fatal(err)
	}
	if err := f.p.change(func([]byte) ([]byte, error) { return data, nil }); err != nil {
		t.Fatal(err)
	}
	permit := true
	if _, err := f.p.ChangeRule(f.revision(t), f.appB, decisionAction, "output:image", RuleEdit{Permit: &permit, By: f.panel, TTL: lapse}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.p.PersistAnsweringRights(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := f.p.ReadRule(f.holder, MetaAnswerAction, MetaScopeApps).Record; r == nil || r.Expires != "" {
		t.Fatalf("the enrollment %+v", r)
	}
	if r := f.p.ReadRule(f.appA, decisionAction, "output:image").Record; r == nil || r.Expires != "" {
		t.Fatalf("the holder's permit %+v", r)
	}
	if r := f.p.ReadRule(f.appB, decisionAction, "output:image").Record; r == nil || r.Expires == "" {
		t.Fatalf("the person's expiring permit %+v", r)
	}
	revision := f.revision(t)
	if err := f.p.PersistAnsweringRights(context.Background()); err != nil || f.revision(t) != revision {
		t.Fatalf("a second repair changed the file: %v", err)
	}

	g := newMetaFixture(t)
	g.enroll(t, lapse)
	g.advance(lapse)
	if err := g.p.PersistAnsweringRights(context.Background()); err != nil {
		t.Fatal(err)
	}
	if edit, err := g.answer(g.appA); !errors.Is(err, ErrNoMetaRule) || edit.Outcome != wire.PolicyEditOutcomeForbidden {
		t.Fatalf("an expired enrollment answered: %+v %v", edit, err)
	}
}

// Opt-in cleanup removes the enrollment and every permit the holder set,
// and keeps the person's own rules and every deny.
func TestStopRemovesEveryPermitTheHolderSet(t *testing.T) {
	f := newMetaFixture(t)
	f.enroll(t, 0)
	for _, app := range []wire.Subject{f.appA, f.appB} {
		if edit, err := f.answer(app); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatalf("answer for %s: %+v %v", app.Program, edit, err)
		}
	}
	permit, deny := true, false
	if _, err := f.p.ChangeRule(f.revision(t), f.appC, decisionAction, "output:image", RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// A deny the holder set stays: narrowing needs no backer.
	if _, err := f.p.ChangeRule(f.revision(t), f.appC, decisionAction, "input:image", RuleEdit{Permit: &deny, By: f.holder}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if edit := f.stop(t); edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("stop %v", edit.Outcome)
	}
	if f.decide(f.appA) != wire.DecisionOutcomeNotGranted || f.decide(f.appB) != wire.DecisionOutcomeNotGranted {
		t.Fatal("a permit the holder gave outlived Stop")
	}
	if f.decide(f.appC) != wire.DecisionOutcomePermitted {
		t.Fatal("Stop removed the person's own permit")
	}
	if f.p.Decide(f.appC, decisionAction, "input:image").Outcome != wire.DecisionOutcomeDenied {
		t.Fatal("Stop removed a deny the holder set")
	}
	if edit, err := f.answer(f.appA); !errors.Is(err, ErrNoMetaRule) || edit.Outcome != wire.PolicyEditOutcomeForbidden {
		t.Fatalf("an answer after Stop: %+v %v", edit, err)
	}
}

// RIGHTS-R16: a person's rule on the target stays: a deny conflicts, and a
// permit is not replaced by the holder's, which only renews.
func TestTheHolderNeverReplacesThePersonsRule(t *testing.T) {
	f := newMetaFixture(t)
	f.enroll(t, 0)
	deny, permit := false, true
	if _, err := f.p.ChangeRule(f.revision(t), f.appA, decisionAction, "output:image", RuleEdit{Permit: &deny, By: f.panel}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if edit, err := f.answer(f.appA); err != nil || edit.Outcome != wire.PolicyEditOutcomeConflict || edit.Current == nil || edit.Current.Permit {
		t.Fatalf("over the person's deny: %+v %v", edit, err)
	}
	if f.decide(f.appA) != wire.DecisionOutcomeDenied {
		t.Fatal("the person's deny was replaced")
	}
	if _, err := f.p.ChangeRule(f.revision(t), f.appB, decisionAction, "output:image", RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if edit, err := f.answer(f.appB); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("beside the person's permit: %+v %v", edit, err)
	}
	if read := f.p.ReadRule(f.appB, decisionAction, "output:image"); read.Record == nil || read.Record.SetBy != normalizedFixtureSubject(t, f.panel) || read.Record.Expires != "" {
		t.Fatalf("the person's permit became the holder's %+v", read.Record)
	}
	f.stop(t)
	if f.decide(f.appB) != wire.DecisionOutcomePermitted {
		t.Fatal("Stop removed the person's permit")
	}
}

// RIGHTS-R16 meeting point: Stop arriving while the holder answers. Every
// interleaving ends with no permit the holder set and no meta-rule.
func TestStopDuringAnAnswerLeavesNoPermit(t *testing.T) {
	for round := 0; round < 20; round++ {
		f := newMetaFixture(t)
		f.enroll(t, 0)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); f.answer(f.appA) }()
		go func() {
			defer wg.Done()
			for {
				edit, err := f.p.StopAnswerer(f.revision(t), f.holder, true, func() error { return nil })
				if err != nil {
					t.Error(err)
					return
				}
				if edit.Outcome != wire.PolicyEditOutcomeConflict {
					return
				}
			}
		}()
		wg.Wait()
		if f.decide(f.appA) != wire.DecisionOutcomeNotGranted {
			t.Fatalf("round %d: a permit outlived Stop", round)
		}
	}
}

// RIGHTS-R16 meeting point: two apps' answers race; both land and both
// expire with the meta-rule.
func TestTwoAnswersRaceAndBothFollowTheMetaRule(t *testing.T) {
	f := newMetaFixture(t)
	f.enroll(t, 0)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, app := range []wire.Subject{f.appA, f.appB} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			edit, err := f.answer(app)
			if err == nil && edit.Outcome != wire.PolicyEditOutcomeApplied {
				err = errors.New(edit.Outcome.String())
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	meta := f.p.ReadRule(f.holder, MetaAnswerAction, MetaScopeApps)
	for _, app := range []wire.Subject{f.appA, f.appB} {
		if r := f.p.ReadRule(app, decisionAction, "output:image"); r.Record == nil || r.Record.Expires != meta.Record.Expires {
			t.Fatalf("%s: %+v, meta-rule %+v", app.Program, r.Record, meta.Record)
		}
	}
}
