package rights

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cas "github.com/openabstractions/abstraction-cas/go"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func TestDecisionPolicyCloseDrainsSaveReportAndRead(t *testing.T) {
	p, subject := testSelectorPolicy(t)
	selection := testSelection(selectorUse, "blocked")
	setTestSelector(t, p, subject, selection, false)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	saving, saved := make(chan struct{}), make(chan struct{})
	p.changeState = func(saveCtx context.Context, path string, limit int64, edit func([]byte) ([]byte, error)) error {
		close(saving)
		select {
		case <-saved:
			return cas.ChangeLimitContext(saveCtx, path, limit, edit)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	reporting, reported := make(chan struct{}), make(chan struct{})
	remove := p.OnChangeChecked(func() error {
		err := p.CheckState(ctx)
		close(reporting)
		select {
		case <-reported:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer remove()
	matching, matched := make(chan struct{}), make(chan struct{})
	var matchStarted atomic.Bool
	profiles := p.Definitions.selectors.profiles
	profile := profiles[selectorTestProfile]
	equal := profile.Equal
	profile.Equal = func(a, b []byte) bool {
		if matchStarted.CompareAndSwap(false, true) {
			close(matching)
			select {
			case <-matched:
			case <-ctx.Done():
			}
		}
		return equal(a, b)
	}
	profiles[selectorTestProfile] = profile

	editResult := make(chan error, 1)
	go func() { editResult <- p.RegisterAction("close/admitted") }()
	waitDecisionTestSignal(t, ctx, saving, "the admitted save")
	first, second := make(chan struct{}), make(chan struct{})
	go func() { p.Close(); close(first) }()
	go func() { p.Close(); close(second) }()
	workDone := waitDecisionAdmissionSeal(t, ctx, p, false)
	assertDecisionLifetimeDrained(t, workDone, false)
	assertDecisionLifetimeDrained(t, first, false)
	assertDecisionLifetimeDrained(t, second, false)
	if err := p.RegisterAction("close/late"); !errors.Is(err, errDecisionPolicyClosing) {
		t.Fatalf("late registration returned %v", err)
	}
	late := p.OnChangeChecked(func() error { return errors.New("late callback was registered") })
	defer late()

	request := wire.CheckBatchRequest{Resources: []wire.ConcreteResource{{Permission: selection.Permission, Target: selection.Selector.Target}}}
	readResult := make(chan wire.BatchDecision, 1)
	go func() { readResult <- p.CheckBatchContext(ctx, subject, request) }()
	waitDecisionTestSignal(t, ctx, matching, "matching after the admitted snapshot")
	close(saved)
	waitDecisionTestSignal(t, ctx, reporting, "the admitted save's report")
	assertDecisionLifetimeDrained(t, workDone, false)
	close(reported)
	readsDone := waitDecisionAdmissionSeal(t, ctx, p, true)
	assertDecisionLifetimeDrained(t, readsDone, false)
	assertDecisionLifetimeDrained(t, first, false)
	assertDecisionLifetimeDrained(t, second, false)
	if got := p.CheckBatchContext(ctx, subject, request); got.Outcome != wire.BatchCheckOutcomeUnavailable || got.Revision != "" {
		t.Fatalf("late read returned %+v", got)
	}
	close(matched)
	select {
	case got := <-readResult:
		if got.Outcome != wire.BatchCheckOutcomeChecked || len(got.Outcomes) != 1 || got.Outcomes[0] != wire.DecisionOutcomeDenied {
			t.Fatalf("admitted read returned %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("the admitted read did not return")
	}
	select {
	case err := <-editResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("the admitted edit did not return")
	}
	waitDecisionTestSignal(t, ctx, first, "the first close")
	waitDecisionTestSignal(t, ctx, second, "the second close")
	p.Close()
	if err := p.CheckState(ctx); !errors.Is(err, errDecisionPolicyClosing) {
		t.Fatalf("read after Close returned %v", err)
	}
}

func TestDecisionPolicyCloseJoinsOverlappingEditAndPublisher(t *testing.T) {
	unclear := errors.New("test lost publisher save result")
	for _, test := range []struct {
		name    string
		saveErr error
	}{{name: "written"}, {name: "unclear", saveErr: unclear}} {
		t.Run(test.name, func(t *testing.T) {
			p, _ := testSelectorPolicy(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			publisherSaving, publisherMaySave := make(chan struct{}), make(chan struct{})
			p.changeState = func(saveCtx context.Context, path string, limit int64, edit func([]byte) ([]byte, error)) error {
				if auditCause(saveCtx) == AuditCausePublisher {
					close(publisherSaving)
					select {
					case <-publisherMaySave:
					case <-ctx.Done():
						return ctx.Err()
					}
					if test.saveErr != nil {
						return unclearPolicySave(saveCtx, path, limit, edit, true, test.saveErr)
					}
				}
				return cas.ChangeLimitContext(saveCtx, path, limit, edit)
			}
			ordinaryReporting, ordinaryMayReport := make(chan struct{}), make(chan struct{})
			publisherReporting, publisherMayReport := make(chan struct{}), make(chan struct{})
			ordinaryErr := errors.New("test captured ordinary observer failed")
			publisherErr := errors.New("test publisher observer failed")
			var calls, removedCalls atomic.Int32
			removeFirst := p.OnChangeChecked(func() error {
				switch calls.Add(1) {
				case 1:
					close(ordinaryReporting)
					select {
					case <-ordinaryMayReport:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				case 2:
					close(publisherReporting)
					select {
					case <-publisherMayReport:
						return publisherErr
					case <-ctx.Done():
						return ctx.Err()
					}
				default:
					return nil
				}
			})
			defer removeFirst()
			removeCaptured := p.OnChangeChecked(func() error {
				removedCalls.Add(1)
				return ordinaryErr
			})
			const action = "close/ordinary"
			editResult := make(chan error, 1)
			go func() { editResult <- p.RegisterAction(action) }()
			waitDecisionTestSignal(t, ctx, ordinaryReporting, "the committed ordinary edit's captured report")
			if catalog, err := p.Catalogue(); err != nil || !slices.Contains(catalog, action) {
				t.Fatalf("ordinary edit was not saved before the report: %v, %v", catalog, err)
			}
			removeCaptured()
			path := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "publisher.exe")}
			publisher := wire.Subject{Account: path.Account, Program: testPublisher}
			type saveResult struct {
				held bool
				err  error
			}
			moveResult := make(chan saveResult, 1)
			go func() {
				held, err := p.adoptPathRules(ctx, path, publisher)
				moveResult <- saveResult{held: held, err: err}
			}()
			waitDecisionTestSignal(t, ctx, publisherSaving, "the admitted publisher save")
			closed := make(chan struct{})
			go func() { p.Close(); close(closed) }()
			workDone := waitDecisionAdmissionSeal(t, ctx, p, false)
			assertDecisionLifetimeDrained(t, workDone, false)
			close(publisherMaySave)
			select {
			case got := <-moveResult:
				if !errors.Is(got.err, test.saveErr) || got.held != (test.saveErr != nil) {
					t.Fatalf("publisher save = %+v, want %v", got, test.saveErr)
				}
			case <-ctx.Done():
				t.Fatal("publisher save did not return independently of the reports")
			}
			waitDecisionTestSignal(t, ctx, publisherReporting, "the separate admitted publisher report")
			close(ordinaryMayReport)
			select {
			case err := <-editResult:
				if !errors.Is(err, ordinaryErr) || errors.Is(err, publisherErr) {
					t.Fatalf("ordinary edit returned %v", err)
				}
			case <-ctx.Done():
				t.Fatal("ordinary edit did not finish its report")
			}
			assertDecisionLifetimeDrained(t, workDone, false)
			assertDecisionLifetimeDrained(t, closed, false)
			if f, _, err := p.readDecision(); err != nil || !boundTo(f, path, publisher.Program) {
				t.Fatalf("the admitted publisher binding was not saved: %v", err)
			}
			close(publisherMayReport)
			waitDecisionTestSignal(t, ctx, closed, "Close after both reports")
			if calls.Load() != 3 || removedCalls.Load() != 1 {
				t.Fatalf("observer calls = %d, removed observer calls = %d", calls.Load(), removedCalls.Load())
			}
		})
	}
}

func TestDecisionPolicyCloseAttemptsUncoveredPublisherOnce(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	dir := filepath.Dir(p.path)
	path := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "admission.exe")}
	publisher := rememberTestPublisher(t, p, path)
	setTestSelector(t, p, path, testSelection(selectorUse, "path-block"), false)
	publisherBlock := wire.SelectorRule{Subject: publisher, Selection: testSelection(selectorUse, "publisher-block"), Permit: false}
	if edit, err := p.SetSelectorRuleContext(t.Context(), selectorRevision(t, p), publisherBlock, RuleEdit{By: path}, func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("publisher Block fixture edit = %+v, error %v", edit, err)
	}
	if err := p.Set(path, selectorUse, "name:local-permit", true); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	p.Logger = slog.New(slog.NewTextHandler(&log, nil))
	var calls atomic.Int32
	passErr := errors.New("test observer could not settle")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type decisions struct {
		batch  wire.BatchDecision
		legacy []wire.DecisionOutcome
	}
	final := make(chan decisions, 1)
	remove := p.OnChangeChecked(func() error {
		if calls.Add(1) != 2 {
			return passErr
		}
		// The last report reads while all new work is sealed. A move of this
		// path would be required to complete its current publisher binding.
		request := wire.CheckBatchRequest{}
		for _, name := range []string{"path-block", "publisher-block", "no-rule"} {
			selection := testSelection(selectorUse, name)
			request.Resources = append(request.Resources, wire.ConcreteResource{Permission: selection.Permission, Target: selection.Selector.Target})
		}
		result := decisions{batch: p.CheckBatchContext(ctx, path, request)}
		for _, name := range []string{"path-block", "publisher-block", "local-permit"} {
			decision := p.DecideContext(ctx, path, selectorUse, "name:"+name)
			result.legacy = append(result.legacy, decision.Outcome)
		}
		final <- result
		return passErr
	})
	defer remove()
	// An unrelated ordinary binding save leaves one uncovered generation when
	// its first observer fails. The file and the two subjects are test-owned.
	other := wire.Subject{Account: path.Account, Program: filepath.Join(dir, "ordinary.exe")}
	if held, err := p.adoptPathRules(ctx, other, publisher); err != nil || held {
		t.Fatalf("ordinary binding save = %t, %v", held, err)
	}
	waitPublisherReport(t, p)
	before, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { p.Close(); close(done) }()
	waitDecisionTestSignal(t, ctx, done, "the final publisher report")
	p.Close()
	select {
	case got := <-final:
		want := []wire.DecisionOutcome{wire.DecisionOutcomeDenied, wire.DecisionOutcomeDenied, wire.DecisionOutcomeUnavailable}
		if got.batch.Outcome != wire.BatchCheckOutcomeChecked || !slices.Equal(got.batch.Outcomes, want) || !slices.Equal(got.legacy, want) {
			t.Fatalf("read-only final decisions = %+v, want %v", got, want)
		}
	default:
		t.Fatal("Close did not try its final report")
	}
	if after, err := os.ReadFile(p.path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the final callback changed the policy file, error %v", err)
	}
	if calls.Load() != 2 || strings.Count(log.String(), "rights final publisher settlement incomplete") != 1 {
		t.Fatalf("final report attempts = %d, log = %q", calls.Load(), log.String())
	}
}

func TestDecisionPolicyCloseFinishesAfterAnEditReachesReportLimit(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan chan error, maxChangeReportRounds)
	remove := p.OnChangeChecked(func() error {
		finish := make(chan error, 1)
		select {
		case started <- finish:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case err := <-finish:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer remove()
	nextReport := func() chan error {
		t.Helper()
		select {
		case finish := <-started:
			return finish
		case <-ctx.Done():
			t.Fatal("the next report did not begin")
			return nil
		}
	}
	editResult := make(chan error, 1)
	const action = "close/report-limit"
	go func() { editResult <- p.RegisterAction(action) }()
	ordinaryErr := errors.New("test ordinary report failed")
	publisher := wire.Subject{Account: "test-account", Program: testPublisher}
	var firstPublisherReport chan error
	for round := 1; round <= maxChangeReportRounds; round++ {
		ordinaryReport := nextReport()
		// Each complete temporary binding is saved by this test owner while
		// the ordinary callback is held. The callback never edits the policy.
		path := wire.Subject{Account: publisher.Account, Program: filepath.Join(filepath.Dir(p.path), fmt.Sprintf("program-%d.exe", round))}
		if held, err := p.adoptPathRules(ctx, path, publisher); err != nil || held {
			t.Fatalf("publisher save in round %d = %t, %v", round, held, err)
		}
		if round == 1 {
			// The ordinary callback cannot start another round yet. The
			// report starting now is the independent publisher reporter.
			firstPublisherReport = nextReport()
			ordinaryReport <- ordinaryErr
		} else {
			ordinaryReport <- nil
		}
	}
	select {
	case err := <-editResult:
		if !errors.Is(err, errChangeReportIncomplete) || !errors.Is(err, ordinaryErr) {
			t.Fatalf("capped edit returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the capped ordinary edit did not return")
	}
	if catalog, err := p.Catalogue(); err != nil || !slices.Contains(catalog, action) {
		t.Fatalf("capped edit was not saved: %v, %v", catalog, err)
	}
	closed := make(chan struct{})
	go func() { p.Close(); close(closed) }()
	workDone := waitDecisionAdmissionSeal(t, ctx, p, false)
	assertDecisionLifetimeDrained(t, workDone, false)
	publisherErr := errors.New("test publisher report failed")
	firstPublisherReport <- publisherErr
	// The publisher's first round saw newer generations and repeats once.
	nextReport() <- publisherErr
	finalReport := nextReport()
	assertDecisionLifetimeDrained(t, workDone, true)
	assertDecisionLifetimeDrained(t, closed, false)
	if err := p.CheckState(ctx); err != nil {
		t.Fatalf("the final callback's read window closed early: %v", err)
	}
	finalReport <- nil
	waitDecisionTestSignal(t, ctx, closed, "Close after the final report")
	r := &p.publisherReports
	r.mu.Lock()
	saved, covered := r.saved, r.covered
	r.mu.Unlock()
	if saved != uint64(maxChangeReportRounds) || covered != saved {
		t.Fatalf("final report covered %d of %d publisher saves", covered, saved)
	}
	select {
	case <-started:
		t.Fatal("an additional report ran after the final report")
	default:
	}
}

func TestDecisionPolicyCloseSettlesPublisherWithNoRemainingObservers(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var calls atomic.Int32
	remove := p.OnChangeChecked(func() error {
		calls.Add(1)
		return errors.New("test publisher observer failed")
	})
	path := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "publisher.exe")}
	publisher := wire.Subject{Account: path.Account, Program: testPublisher}
	if held, err := p.adoptPathRules(ctx, path, publisher); err != nil || held {
		t.Fatalf("publisher save = %t, %v", held, err)
	}
	waitPublisherReport(t, p)
	remove()
	closed := make(chan struct{})
	go func() { p.Close(); close(closed) }()
	waitDecisionTestSignal(t, ctx, closed, "Close with observers removed")
	r := &p.publisherReports
	r.mu.Lock()
	saved, covered := r.saved, r.covered
	r.mu.Unlock()
	if calls.Load() != 1 || saved != 1 || covered != saved {
		t.Fatalf("removed observer ran %d times, covered %d of %d saves", calls.Load(), covered, saved)
	}
}

func TestDecisionPolicyCloseDrainsReadsWhenFinalReportPanics(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	passErr := errors.New("test observer could not settle")
	finalPanic := errors.New("test final observer panic")
	var calls atomic.Int32
	remove := p.OnChangeChecked(func() error {
		if calls.Add(1) == 1 {
			return passErr
		}
		panic(finalPanic)
	})
	defer remove()
	path := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "ordinary.exe")}
	publisher := wire.Subject{Account: path.Account, Program: testPublisher}
	if held, err := p.adoptPathRules(ctx, path, publisher); err != nil || held {
		t.Fatalf("ordinary binding save = %t, %v", held, err)
	}
	waitPublisherReport(t, p)
	finishRead := p.lifetime.beginRead()
	if finishRead == nil {
		t.Fatal("could not admit a read before Close")
	}
	defer finishRead()
	result := make(chan any, 1)
	go func() {
		defer func() { result <- recover() }()
		p.Close()
	}()
	drained := waitDecisionAdmissionSeal(t, ctx, p, true)
	assertDecisionLifetimeDrained(t, drained, false)
	select {
	case got := <-result:
		t.Fatalf("Close ended before the admitted read finished: %v", got)
	default:
	}
	finishRead()
	select {
	case got := <-result:
		if got != finalPanic {
			t.Fatalf("Close panic = %v, want %v", got, finalPanic)
		}
	case <-ctx.Done():
		t.Fatal("Close did not propagate the final report panic")
	}
	p.Close()
	if err := p.CheckState(ctx); calls.Load() != 2 || !errors.Is(err, errDecisionPolicyClosing) {
		t.Fatalf("repeated Close: reports = %d, read error = %v", calls.Load(), err)
	}
}

func TestDecisionPolicyCloseSealsExpiryThroughLastReport(t *testing.T) {
	f := newMetaFixture(t)
	permit := true
	edit, err := f.p.ChangeRule(f.revision(t), f.appA, decisionAction, "expires", RuleEdit{By: f.panel, Permit: &permit, TTL: time.Hour}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("expiring rule = %v, %v", edit.Outcome, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reporting, reported := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	remove := f.p.OnChangeChecked(func() error {
		if calls.Add(1) == 1 {
			close(reporting)
		}
		select {
		case <-reported:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer remove()
	clock := &f.p.expiry
	clock.mu.Lock()
	armed := clock.timer != nil
	clock.mu.Unlock()
	if !armed {
		t.Fatal("expiry was not armed before Close")
	}
	f.advance(2 * time.Hour)
	expired := make(chan struct{})
	go func() { f.p.ExpireDue(); close(expired) }()
	waitDecisionTestSignal(t, ctx, reporting, "the already admitted expiry report")
	closed := make(chan struct{})
	go func() { f.p.Close(); close(closed) }()
	drained := waitDecisionAdmissionSeal(t, ctx, f.p, false)
	assertDecisionLifetimeDrained(t, drained, false)
	clock.mu.Lock()
	sealed := clock.closed && clock.timer == nil
	clock.mu.Unlock()
	if !sealed {
		t.Fatal("expiry was not stopped at the work seal")
	}
	f.p.ExpireDue()
	close(reported)
	waitDecisionTestSignal(t, ctx, expired, "the admitted expiry")
	waitDecisionTestSignal(t, ctx, closed, "Close after expiry")
	clock.mu.Lock()
	sealed = clock.closed && clock.timer == nil
	clock.mu.Unlock()
	if !sealed || calls.Load() != 1 {
		t.Fatalf("expiry after Close = sealed %t, %d reports", sealed, calls.Load())
	}
}

func waitDecisionTestSignal(t *testing.T, ctx context.Context, done <-chan struct{}, want string) {
	t.Helper()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for %s", want)
	}
}

func waitDecisionAdmissionSeal(t *testing.T, ctx context.Context, p *DecisionPolicy, reads bool) <-chan struct{} {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		p.lifetime.mu.Lock()
		done := p.lifetime.work.drained
		if reads {
			done = p.lifetime.reads.drained
		}
		p.lifetime.mu.Unlock()
		if done != nil {
			return done
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("admission did not seal (reads %t)", reads)
		}
	}
}

func TestDecisionLifetimeDrainsWorkBeforeSealingReads(t *testing.T) {
	var lifetime decisionLifetime
	if lifetime.sealReads() != nil {
		t.Fatal("read admission sealed before work admission")
	}
	work := lifetime.beginWork()
	if work == nil {
		t.Fatal("initial work was refused")
	}
	workDone := lifetime.sealWork()
	if workDone != lifetime.sealWork() || lifetime.beginWork() != nil {
		t.Fatal("work seal did not hold across calls")
	}
	if lifetime.sealReads() != nil {
		t.Fatal("read admission sealed while work remained")
	}
	finishRead := lifetime.beginRead()
	if finishRead == nil {
		t.Fatal("report could not start a read during the work drain")
	}
	work.finish()
	assertDecisionLifetimeDrained(t, workDone, true)
	readsDone := lifetime.sealReads()
	if readsDone == nil || readsDone != lifetime.sealReads() || lifetime.beginRead() != nil {
		t.Fatal("read seal did not hold across calls")
	}
	assertDecisionLifetimeDrained(t, readsDone, false)
	finishRead()
	finishRead()
	assertDecisionLifetimeDrained(t, readsDone, true)
}

func TestDecisionLifetimeTransfersOnlyAcceptedReportWork(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome decisionSaveOutcome
		reports bool
	}{
		{name: "pending", outcome: decisionSavePending},
		{name: "unchanged", outcome: decisionSaveUnchanged},
		{name: "written", outcome: decisionSaveWritten, reports: true},
		{name: "unclear", outcome: decisionSaveUnclear, reports: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lifetime decisionLifetime
			work := lifetime.beginWork()
			if work == nil {
				t.Fatal("initial work was refused")
			}
			drained := lifetime.sealWork()
			finishReport := work.deferReport(tc.outcome)
			if (finishReport != nil) != tc.reports {
				t.Fatal("unexpected report admission")
			}
			work.finish()
			if lifetime.beginWork() != nil || work.deferReport(decisionSaveWritten) != nil {
				t.Fatal("sealed work or the same report was admitted again")
			}
			assertDecisionLifetimeDrained(t, drained, !tc.reports)
			if finishReport != nil {
				if lifetime.sealReads() != nil {
					t.Fatal("read admission sealed during the transferred report")
				}
				finishReport()
				finishReport()
				assertDecisionLifetimeDrained(t, drained, true)
			}
		})
	}
}

func TestDecisionLifetimeWaitsForSaveWhenReportEndsFirst(t *testing.T) {
	var lifetime decisionLifetime
	work := lifetime.beginWork()
	if work == nil {
		t.Fatal("initial work was refused")
	}
	finishReport := work.deferReport(decisionSaveWritten)
	if finishReport == nil {
		t.Fatal("accepted save could not transfer its report")
	}
	drained := lifetime.sealWork()
	finishReport()
	assertDecisionLifetimeDrained(t, drained, false)
	if work.deferReport(decisionSaveUnclear) != nil {
		t.Fatal("the same work was allowed to transfer another report")
	}
	work.finish()
	work.finish()
	assertDecisionLifetimeDrained(t, drained, true)
}

func assertDecisionLifetimeDrained(t *testing.T, drained <-chan struct{}, want bool) {
	t.Helper()
	if drained == nil {
		t.Fatal("admission was not sealed")
	}
	got := false
	select {
	case <-drained:
		got = true
	default:
	}
	if got != want {
		t.Fatalf("drained = %t, want %t", got, want)
	}
}
