package rights

import (
	"context"
	"errors"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	cas "github.com/openabstractions/abstraction-cas/go"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

func TestDeferredChangeJoinsAdmittedSaveAndSharesOneReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
		if err != nil {
			t.Fatal(err)
		}
		writeStarted, resumeWrite := make(chan struct{}), make(chan struct{})
		p.changeState = func(ctx context.Context, name string, limit int64, edit func([]byte) ([]byte, error)) error {
			close(writeStarted)
			<-resumeWrite
			return cas.ChangeLimitContext(ctx, name, limit, edit)
		}
		s := subject(t)
		revision := selectorRevision(t, p)
		ctx, report := p.DeferOnChange(t.Context())
		first, second := errors.New("first observer result"), errors.New("second observer result")
		var calls []int
		p.OnChangeChecked(func() error {
			calls = append(calls, 1)
			if got := p.Decide(s, decisionAction, "deferred").Outcome; got != wire.DecisionOutcomePermitted {
				t.Errorf("observer read %v", got)
			}
			return first
		})
		p.OnChangeChecked(func() error {
			calls = append(calls, 2)
			return second
		})
		saved := make(chan error, 1)
		go func() {
			permit := true
			edit, err := p.ChangeRuleContext(ctx, revision, s, decisionAction, "deferred", RuleEdit{By: s, Permit: &permit, Exact: true}, func() error { return nil })
			if err == nil && edit.Outcome != wire.PolicyEditOutcomeApplied {
				err = errors.New("deferred edit did not apply")
			}
			saved <- err
		}()
		<-writeStarted
		results := make(chan error, 2)
		go func() { results <- report() }()
		synctest.Wait()
		if len(results) != 0 || len(calls) != 0 {
			t.Error("the report ran before the admitted save finished")
		}
		if !p.guardsDeferredChange(ctx) {
			t.Error("the admitted save lost its deferred guard during the report's wait")
		}
		if p.DeferredUnsaved(ctx) {
			t.Error("an admitted save was still pending")
		}
		permit := true
		late, err := p.ChangeRuleContext(ctx, revision, s, decisionAction, "late", RuleEdit{By: s, Permit: &permit}, func() error {
			return errors.New("the late edit entered the save")
		})
		if late.Outcome != wire.PolicyEditOutcomeUnavailable || !errors.Is(err, errDeferredChangeJoining) {
			t.Errorf("the deferral waiting for a save accepted a late edit: %+v, %v", late, err)
		}
		secondCalling := make(chan struct{})
		go func() {
			close(secondCalling)
			results <- report()
		}()
		<-secondCalling
		close(resumeWrite)
		if err := <-saved; err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := <-results; !errors.Is(err, first) || !errors.Is(err, second) || errors.Is(err, errDeferredChangeNeedsPreparation) {
				t.Errorf("report returned %v", err)
			}
		}
		if err := report(); !errors.Is(err, first) || !errors.Is(err, second) {
			t.Errorf("repeated report returned %v", err)
		}
		if !slices.Equal(calls, []int{1, 2}) {
			t.Errorf("callback order and count = %v", calls)
		}
		if p.guardsDeferredChange(ctx) {
			t.Error("the completed report left the context guarded")
		}
	})
}

func TestDeferredChangeReportsUnclearSaveAfterCancellationAndUnlock(t *testing.T) {
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	saveErr := errors.New("controlled missing save result")
	p.changeState = func(ctx context.Context, name string, limit int64, edit func([]byte) ([]byte, error)) error {
		return unclearPolicySave(ctx, name, limit, edit, true, saveErr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx, report := p.DeferOnChange(ctx)
	var pin sync.Mutex
	calls := 0
	s := subject(t)
	reportErr := errors.New("controlled observer result")
	p.OnChangeChecked(func() error {
		calls++
		if !pin.TryLock() {
			t.Error("observer ran while the caller still held its lock")
			return reportErr
		}
		pin.Unlock()
		if got := p.Decide(s, decisionAction, "deferred").Outcome; got != wire.DecisionOutcomePermitted {
			t.Errorf("observer did not see the saved rule: %v", got)
		}
		return reportErr
	})
	revision := selectorRevision(t, p)
	pin.Lock()
	permit := true
	_, err = p.ChangeRuleContext(ctx, revision, s, decisionAction, "deferred", RuleEdit{By: s, Permit: &permit, Exact: true}, func() error { return nil })
	pin.Unlock()
	if !errors.Is(err, saveErr) || errors.Is(err, errDeferredChangeNeedsPreparation) || calls != 0 {
		t.Fatalf("save returned %v after %d observer calls", err, calls)
	}
	cancel()
	if err := report(); !errors.Is(err, reportErr) || errors.Is(err, errDeferredChangeNeedsPreparation) || calls != 1 {
		t.Fatalf("cancelled caller's report returned %v after %d observer calls", err, calls)
	}
	if p.DeferredUnsaved(ctx) {
		t.Error("an unclear save qualified after a failed report")
	}
}

func TestDeferredChangeKeepsAdmittedSaveAndReportThroughClose(t *testing.T) {
	unclear := errors.New("test lost the save result")
	for _, test := range []struct {
		name    string
		saveErr error
	}{{name: "written"}, {name: "unclear", saveErr: unclear}} {
		t.Run(test.name, func(t *testing.T) {
			p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			testCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			caller, cancelCaller := context.WithCancel(testCtx)
			ctx, report := p.DeferOnChange(caller)
			defer func() {
				cancel()
				cancelCaller()
				_ = report()
			}()
			saving, maySave := make(chan struct{}), make(chan struct{})
			p.changeState = func(saveCtx context.Context, path string, limit int64, edit func([]byte) ([]byte, error)) error {
				close(saving)
				select {
				case <-maySave:
				case <-testCtx.Done():
					return testCtx.Err()
				}
				return unclearPolicySave(saveCtx, path, limit, edit, true, test.saveErr)
			}
			reporting, mayReport := make(chan struct{}), make(chan struct{})
			reportErr := errors.New("test checked observer could not settle")
			remove := p.OnChangeChecked(func() error {
				applied, err := p.AppliedFirstUseAllow(operatorQ1)
				close(reporting)
				select {
				case <-mayReport:
					if err != nil || !applied {
						return errors.New("the report did not see its admitted edit's receipt")
					}
					return reportErr
				case <-testCtx.Done():
					return testCtx.Err()
				}
			})
			defer remove()
			s := subject(t)
			revision := selectorRevision(t, p)
			type saveResult struct {
				edit wire.PolicyEdit
				err  error
			}
			saved := make(chan saveResult, 1)
			go func() {
				permit := true
				rules := []wire.PolicyRule{{Subject: s, Action: decisionAction, Resource: "admitted", Permit: true}}
				edit, err := p.ApplyFirstUseAllow(ctx, revision, rules, RuleEdit{By: s, Permit: &permit}, operatorQ1, []string{operatorQ1}, func() error { return nil })
				saved <- saveResult{edit: edit, err: err}
			}()
			waitDecisionTestSignal(t, testCtx, saving, "the admitted deferred save")
			closed := make(chan struct{})
			go func() { p.Close(); close(closed) }()
			drained := waitDecisionAdmissionSeal(t, testCtx, p, false)
			assertDecisionLifetimeDrained(t, drained, false)
			close(maySave)
			select {
			case got := <-saved:
				if !errors.Is(got.err, test.saveErr) || test.saveErr == nil && got.edit.Outcome != wire.PolicyEditOutcomeApplied {
					t.Fatalf("deferred save = %+v, want %v", got, test.saveErr)
				}
			case <-testCtx.Done():
				t.Fatal("the deferred save did not return")
			}
			assertDecisionLifetimeDrained(t, drained, false)
			assertDecisionLifetimeDrained(t, reporting, false)
			cancelCaller()
			reportResult := make(chan error, 1)
			go func() { reportResult <- report() }()
			waitDecisionTestSignal(t, testCtx, reporting, "the deferred report after caller cancellation")
			assertDecisionLifetimeDrained(t, drained, false)
			assertDecisionLifetimeDrained(t, closed, false)
			close(mayReport)
			select {
			case err := <-reportResult:
				if !errors.Is(err, reportErr) || p.DeferredUnsaved(ctx) {
					t.Fatalf("report = %v, proof of no save = %t", err, p.DeferredUnsaved(ctx))
				}
			case <-testCtx.Done():
				t.Fatal("the deferred report did not finish")
			}
			waitDecisionTestSignal(t, testCtx, closed, "Close after deferred report")
		})
	}
}

func TestDeferredDecisionsRefuseBeforePublisherChecksAndSave(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	subject := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "app.exe")}
	if err := p.Set(subject, selectorUse, "name:allowed", true); err != nil {
		t.Fatal(err)
	}
	publisher := wire.Subject{Account: subject.Account, Program: testPublisher}
	p.publishers.remember(subject, publisher.Program, "fixture stamp")
	probes := 0
	originalStamp := programStamp
	programStamp = func(string) string {
		probes++
		return "fixture stamp"
	}
	t.Cleanup(func() { programStamp = originalStamp })
	saves := 0
	p.changeState = func(context.Context, string, int64, func([]byte) ([]byte, error)) error {
		saves++
		return errors.New("fixture publisher save should be refused before CAS")
	}
	typed, err := p.Definitions.PreparePermissionEffect(subject, []wire.PermissionSelection{testSelection(selectorUse, "allowed")}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := wire.PermissionEffect{Subject: subject, Selections: []wire.PermissionSelection{{
		Permission: wire.PermissionKey{Action: selectorUse, ResourceProfile: LegacyExactResourceProfile},
		Selector:   wire.ResourceSelector{Kind: wire.ResourceSelectorKindOne, Target: []byte(`"name:allowed"`)},
	}}}
	ctx, report := p.DeferOnChange(t.Context())
	req := wire.LegacyOperationRequest{LegacyAction: selectorUse, LegacyResource: "name:allowed"}
	d := p.CheckLegacyOperationContext(ctx, subject, req)
	e := p.ExplainForContext(ctx, subject, req.LegacyAction, req.LegacyResource)
	r := p.CheckLegacyOperationAtLeastRevisionContext(ctx, subject, req, "")
	if d.Outcome != wire.DecisionOutcomeUnavailable || d.PolicyRevision != "" ||
		e.Outcome != wire.DecisionOutcomeUnavailable || e.PolicyRevision != "" || e.Source != nil ||
		r.Decision.Outcome != wire.DecisionOutcomeUnavailable || r.Decision.PolicyRevision != "" || r.ObservedRevision != "" {
		t.Errorf("guarded decisions = %+v, %+v, %+v", d, e, r)
	}
	for _, batch := range []wire.BatchDecision{
		p.CheckBatchContext(ctx, subject, wire.CheckBatchRequest{Resources: []wire.ConcreteResource{useResource("allowed")}}),
		p.CheckPermissionEffectContext(ctx, typed, ""),
		p.CheckLegacyPermissionEffectContext(ctx, legacy, ""),
	} {
		if !refusedBatch(batch) {
			t.Errorf("guarded batch disclosed a result: %+v", batch)
		}
	}
	var refusal *enforce.DecisionError
	if err := p.Require(ctx, nil, req.LegacyAction, req.LegacyResource); !errors.As(err, &refusal) || refusal.Outcome != wire.DecisionOutcomeUnavailable.String() {
		t.Errorf("guarded native peer check returned %v", err)
	}
	if _, err := p.adoptPathRules(ctx, subject, publisher); !errors.Is(err, errDeferredChangeNeedsPreparation) {
		t.Errorf("publisher save returned %v", err)
	}
	if err := report(); err != nil || probes != 0 || saves != 0 || p.publisherReports.saved != 0 {
		t.Fatalf("guarded decisions ran work: %d publisher probes, %d saves, report %v", probes, saves, err)
	}
}

func TestDeferredPreparationReusesFactsAndKeepsCallerCancellation(t *testing.T) {
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	refreshes := 0
	p.RefreshMetaHolder = func(context.Context) error {
		refreshes++
		return nil
	}
	// This fixture verifies deadline propagation through one in-memory refresh
	// and then cancels explicitly. A minute leaves room for runner scheduling.
	const preparationDeadlineWindow = time.Minute
	deadline := time.Now().Add(preparationDeadlineWindow)
	parent, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	unprepared, finishUnprepared := p.DeferOnChange(parent)
	defer finishUnprepared()
	if _, err := p.PrepareMetaHolderContext(unprepared); !errors.Is(err, errDeferredChangeNeedsPreparation) || refreshes != 0 {
		t.Fatalf("unprepared guard returned %v after %d refreshes", err, refreshes)
	}
	prepared, err := p.PrepareMetaHolderContext(parent)
	if err != nil {
		t.Fatal(err)
	}
	ctx, report := p.DeferOnChange(prepared)
	if got, ok := ctx.Deadline(); !ok || !got.Equal(deadline) {
		t.Fatalf("nested deadline = %v, %t", got, ok)
	}
	if got, err := p.PrepareMetaHolderContext(ctx); err != nil || got != ctx || refreshes != 1 {
		t.Fatalf("prepared guard returned %v after %d refreshes", err, refreshes)
	}
	cancel()
	native := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "app.exe")}
	if err := p.deferredNativeDecision(ctx, native); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled guard returned %v", err)
	}
	if _, err := p.adoptPathRules(ctx, native, wire.Subject{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled publisher save returned %v", err)
	}
	if err := report(); err != nil {
		t.Errorf("report with no saves returned %v", err)
	}
}

func TestDeferredChangeDoesNotDelayOtherPolicyOrLaterEdits(t *testing.T) {
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	other, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	ctx, report := p.DeferOnChange(t.Context())
	calls, otherCalls := 0, 0
	p.OnChange(func() { calls++ })
	other.OnChange(func() { otherCalls++ })
	s := subject(t)
	permit := true
	edit := RuleEdit{By: s, Permit: &permit, Exact: true}
	check := func() error { return nil }
	result, err := other.ChangeRuleContext(ctx, selectorRevision(t, other), s, decisionAction, "other", edit, check)
	if err != nil || result.Outcome != wire.PolicyEditOutcomeApplied || otherCalls != 1 {
		t.Fatalf("unrelated policy edit = %+v, %v, observer calls = %d", result, err, otherCalls)
	}
	if err := report(); err != nil || calls != 0 {
		t.Fatalf("deferral with no save returned %v after %d observer calls", err, calls)
	}
	if !p.DeferredUnsaved(ctx) || other.DeferredUnsaved(ctx) || p.DeferredUnsaved(t.Context()) {
		t.Fatal("an unused deferral must prove its result only to its own policy")
	}
	result, err = p.ChangeRuleContext(ctx, selectorRevision(t, p), s, decisionAction, "later", edit, check)
	if err != nil || result.Outcome != wire.PolicyEditOutcomeApplied || calls != 1 {
		t.Fatalf("edit after deferral = %+v, %v, observer calls = %d", result, err, calls)
	}
	if p.DeferredUnsaved(ctx) {
		t.Fatal("an edit using a closed deferral left its save proof available")
	}
}

func TestDeferredChangeRefusesLateEditUntilReportReturns(t *testing.T) {
	p, s := testSelectorPolicy(t)
	testCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	ctx, report := p.DeferOnChange(testCtx)
	defer func() {
		cancel()
		_ = report()
	}()
	var preparations, reports atomic.Int32
	profiles := p.Definitions.selectors.profiles
	profile := profiles[selectorTestProfile]
	prepare := profile.Prepare
	profile.Prepare = func(target []byte) ([]byte, error) {
		preparations.Add(1)
		return prepare(target)
	}
	profiles[selectorTestProfile] = profile
	reporting, mayFinish := make(chan struct{}), make(chan struct{})
	remove := p.OnChangeChecked(func() error {
		if reports.Add(1) != 1 {
			return nil
		}
		close(reporting)
		select {
		case <-mayFinish:
			return nil
		case <-testCtx.Done():
			return testCtx.Err()
		}
	})
	defer remove()
	apply := func(name string) (wire.SelectorEdit, error) {
		rule := wire.SelectorRule{Subject: s, Selection: testSelection(selectorUse, name), Permit: false}
		return p.SetSelectorRuleContext(ctx, selectorRevision(t, p), rule, RuleEdit{By: s}, func() error { return nil })
	}
	if edit, err := apply("first"); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied || reports.Load() != 0 {
		t.Fatalf("initial edit = %+v, %v, reports %d", edit, err, reports.Load())
	}
	cleaning, mayClean := make(chan struct{}), make(chan struct{})
	changes := p.deferredChanges(ctx)
	changes.mu.Lock()
	if len(changes.reports) != 1 {
		changes.mu.Unlock()
		t.Fatal("the saved edit did not retain one report admission")
	}
	finishReport := changes.reports[0]
	changes.reports[0] = func() {
		defer finishReport()
		close(cleaning)
		select {
		case <-mayClean:
		case <-testCtx.Done():
		}
	}
	changes.mu.Unlock()
	reportResult := make(chan error, 1)
	go func() { reportResult <- report() }()
	waitDecisionTestSignal(t, testCtx, reporting, "the joining deferred report")
	if read := p.DecideContext(ctx, s, selectorUse, "name:first"); read.Outcome != wire.DecisionOutcomeUnavailable || read.PolicyRevision != "" {
		t.Fatalf("native decision during the report = %+v", read)
	}
	if edit, err := apply("late"); edit.Outcome != wire.PolicyEditOutcomeUnavailable || !errors.Is(err, errDeferredChangeJoining) || preparations.Load() != 1 {
		t.Fatalf("late edit = %+v, %v, preparations %d", edit, err, preparations.Load())
	}
	close(mayFinish)
	waitDecisionTestSignal(t, testCtx, cleaning, "the report admission cleanup")
	cleanupRule := wire.SelectorRule{Subject: s, Selection: testSelection(selectorUse, "cleanup"), Permit: false}
	edit, err := p.SetSelectorRuleContext(ctx, selectorRevision(t, p), cleanupRule, RuleEdit{By: s}, func() error {
		return errors.New("edit during cleanup reached the save")
	})
	if edit.Outcome != wire.PolicyEditOutcomeUnavailable || !errors.Is(err, errDeferredChangeJoining) || preparations.Load() != 1 {
		t.Fatalf("edit during report cleanup = %+v, %v, preparations %d", edit, err, preparations.Load())
	}
	close(mayClean)
	select {
	case err := <-reportResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-testCtx.Done():
		t.Fatal("the deferred report did not finish")
	}
	if edit, err := apply("after"); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied || reports.Load() != 2 || preparations.Load() != 2 {
		t.Fatalf("ordinary edit = %+v, %v, reports %d, preparations %d", edit, err, reports.Load(), preparations.Load())
	}
	if read := p.ReadSelectorRuleContext(testCtx, s, testSelection(selectorUse, "late")); read.Outcome != wire.RuleReadOutcomeUnknown {
		t.Fatalf("late edit saved %+v", read)
	}
}

func TestDeferredChangeRefusedByCloseHasNoReportDebt(t *testing.T) {
	p, s := testSelectorPolicy(t)
	revision := selectorRevision(t, p)
	ctx, report := p.DeferOnChange(t.Context())
	remove := p.OnChangeChecked(func() error { return errors.New("unexpected report for a refused edit") })
	defer remove()
	p.Close()
	permit := false
	authorize := func() error { return errors.New("unexpected authorization after Close") }
	apply := func() (wire.PolicyEdit, error) {
		return p.ChangeRuleContext(ctx, revision, s, selectorUse, "name:refused", RuleEdit{By: s, Permit: &permit}, authorize)
	}
	if edit, err := apply(); edit.Outcome != wire.PolicyEditOutcomeUnavailable || !errors.Is(err, errDecisionPolicyClosing) {
		t.Fatalf("edit after Close = %+v, %v", edit, err)
	}
	if err := report(); err != nil || !p.DeferredUnsaved(ctx) {
		t.Fatalf("refused edit report = %v, unsaved proof = %t", err, p.DeferredUnsaved(ctx))
	}
	if edit, err := apply(); edit.Outcome != wire.PolicyEditOutcomeUnavailable || !errors.Is(err, errDecisionPolicyClosing) || p.DeferredUnsaved(ctx) {
		t.Fatalf("late edit after Close = %+v, %v, unsaved proof = %t", edit, err, p.DeferredUnsaved(ctx))
	}
}

func TestDeferredUnsavedUsesReplacementEvidence(t *testing.T) {
	unknown := errors.New("test: unknown save result")
	pathError := &os.PathError{Op: "replace", Err: os.ErrPermission}
	for _, tc := range []struct {
		name         string
		err          error
		replaced     bool
		wantsUnsaved bool
	}{
		{name: "written", replaced: true},
		{name: "comparison", err: cas.ErrMoved, wantsUnsaved: true},
		{name: "size", err: cas.ErrTooLarge, wantsUnsaved: true},
		{name: "root", err: cas.ErrOutsideRoot, wantsUnsaved: true},
		{name: "refused", err: cas.ErrRefused, wantsUnsaved: true},
		{name: "cancelled", err: context.Canceled, wantsUnsaved: true},
		{name: "deadline", err: context.DeadlineExceeded, wantsUnsaved: true},
		{name: "joined clear", err: errors.Join(cas.ErrRefused, cas.ErrTooLarge), wantsUnsaved: true},
		{name: "joined unclear", err: errors.Join(cas.ErrMoved, unknown)},
		{name: "path error", err: pathError},
		{name: "unknown", err: unknown},
		{name: "replacement missing its result", err: unknown, replaced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			p.changeState = func(ctx context.Context, name string, limit int64, edit func([]byte) ([]byte, error)) error {
				return unclearPolicySave(ctx, name, limit, edit, tc.replaced, tc.err)
			}
			ctx, report := p.DeferOnChange(t.Context())
			s := subject(t)
			permit := true
			edit, err := p.ChangeRuleContext(ctx, selectorRevision(t, p), s, decisionAction, "deferred", RuleEdit{By: s, Permit: &permit, Exact: true}, func() error { return nil })
			if !errors.Is(err, tc.err) || tc.err == nil && edit.Outcome != wire.PolicyEditOutcomeApplied {
				t.Fatalf("edit = %+v, %v", edit, err)
			}
			if p.DeferredUnsaved(ctx) {
				t.Fatal("proof preceded the report")
			}
			if err := report(); err != nil {
				t.Fatal(err)
			}
			if got := p.DeferredUnsaved(ctx); got != tc.wantsUnsaved {
				t.Fatalf("DeferredUnsaved = %t, want %t", got, tc.wantsUnsaved)
			}
			want := wire.DecisionOutcomeNotGranted
			if tc.replaced {
				want = wire.DecisionOutcomePermitted
			}
			if got := p.Decide(s, decisionAction, "deferred").Outcome; got != want {
				t.Fatalf("saved decision = %v, want %v", got, want)
			}
		})
	}
}

func TestDeferredUnsavedKeepsProofLostAcrossSaves(t *testing.T) {
	for _, writtenFirst := range []bool{false, true} {
		name := "refusal first"
		if writtenFirst {
			name = "write first"
		}
		t.Run(name, func(t *testing.T) {
			p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			ctx, report := p.DeferOnChange(t.Context())
			s := subject(t)
			permit := true
			refused := errors.New("test: refused by the pre-save guard")
			for _, write := range []bool{writtenFirst, !writtenFirst} {
				result, err := p.ChangeRuleContext(ctx, selectorRevision(t, p), s, decisionAction, "deferred", RuleEdit{By: s, Permit: &permit}, func() error {
					if write {
						return nil
					}
					return refused
				})
				if write && (err != nil || result.Outcome != wire.PolicyEditOutcomeApplied) || !write && !errors.Is(err, refused) {
					t.Fatalf("edit with write=%t: %+v %v", write, result, err)
				}
			}
			if err := report(); err != nil || p.DeferredUnsaved(ctx) {
				t.Fatalf("report %v did not retain the completed save", err)
			}
		})
	}
}

func TestDeferredUnsavedAfterNoChangeAndRefusal(t *testing.T) {
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	s := subject(t)
	permit := true
	edit := RuleEdit{By: s, Permit: &permit}
	apply := func(ctx context.Context, authorize func() error) (wire.PolicyEdit, error) {
		return p.ChangeRuleContext(ctx, selectorRevision(t, p), s, decisionAction, "deferred", edit, authorize)
	}
	allow := func() error { return nil }
	if result, err := apply(t.Context(), allow); err != nil || result.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("initial edit = %+v, %v", result, err)
	}
	calls := 0
	remove := p.OnChange(func() { calls++ })
	defer remove()
	caller, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx, report := p.DeferOnChange(caller)
	// Revoking a rule that is not there changes nothing and writes nothing.
	if result, err := p.ChangeRuleContext(ctx, selectorRevision(t, p), s, decisionAction, "absent", RuleEdit{By: s}, allow); err != nil || result.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("no-change edit = %+v, %v", result, err)
	}
	refused := errors.New("test: refused by the pre-save guard")
	if _, err := apply(ctx, func() error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("refused edit = %v", err)
	}
	if p.DeferredUnsaved(ctx) {
		t.Fatal("an ended save supplied proof before the report")
	}
	cancel()
	if err := report(); err != nil || calls != 0 || !p.DeferredUnsaved(ctx) {
		t.Fatalf("clear saves after cancellation: report %v, callback calls %d, unsaved %t", err, calls, p.DeferredUnsaved(ctx))
	}
}

func TestDeferredUnsavedRefusesPanicBeforeCompletion(t *testing.T) {
	for _, phase := range []string{"save", "report"} {
		t.Run(phase, func(t *testing.T) {
			p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			fault := errors.New("test: deferred work panicked")
			if phase == "save" {
				p.changeState = func(context.Context, string, int64, func([]byte) ([]byte, error)) error { panic(fault) }
			} else {
				remove := p.OnChangeChecked(func() error { panic(fault) })
				defer remove()
			}
			ctx, report := p.DeferOnChange(t.Context())
			func() {
				defer func() {
					if got := recover(); got != fault {
						t.Errorf("panic during %s = %v", phase, got)
					}
				}()
				s := subject(t)
				permit := true
				edit, err := p.ChangeRuleContext(ctx, selectorRevision(t, p), s, decisionAction, "deferred", RuleEdit{By: s, Permit: &permit}, func() error { return nil })
				if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
					t.Fatalf("edit = %+v, %v", edit, err)
				}
				_ = report()
			}()
			if phase == "save" {
				if err := report(); err != nil {
					t.Fatal(err)
				}
			}
			if p.DeferredUnsaved(ctx) {
				t.Fatal("a panic left affirmative save proof")
			}
			done := make(chan struct{})
			go func() { p.Close(); close(done) }()
			closeCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			waitDecisionTestSignal(t, closeCtx, done, "Close after deferred panic")
		})
	}
}
