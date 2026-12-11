package rights

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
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

func TestPublisherSaveUsesOnlyDefiniteFailureEvidence(t *testing.T) {
	dir := personfolders.TempDir(t)
	openErr := &os.PathError{Op: "open", Path: dir, Err: os.ErrPermission}
	for _, test := range []struct {
		name     string
		proposed bool
		err      error
		want     decisionSaveOutcome
	}{
		{name: "no-op", want: decisionSaveUnchanged},
		{name: "failure before proposal", err: openErr, want: decisionSaveUnchanged},
		{name: "completed save", proposed: true, want: decisionSaveWritten},
		{name: "changed comparison", proposed: true, err: fmt.Errorf("comparison: %w", cas.ErrMoved), want: decisionSaveUnchanged},
		{name: "missing next value", proposed: true, err: cas.ErrNoValue, want: decisionSaveUnclear},
		{name: "size refused", proposed: true, err: cas.ErrTooLarge, want: decisionSaveUnchanged},
		{name: "root refused", proposed: true, err: cas.ErrOutsideRoot, want: decisionSaveUnchanged},
		{name: "read refused", proposed: true, err: cas.ErrRefused, want: decisionSaveUnchanged},
		{name: "caller canceled", proposed: true, err: context.Canceled, want: decisionSaveUnchanged},
		{name: "deadline elapsed", proposed: true, err: context.DeadlineExceeded, want: decisionSaveUnchanged},
		{name: "every joined cause known", proposed: true, err: errors.Join(cas.ErrRefused, context.Canceled), want: decisionSaveUnchanged},
		{name: "nested unknown joined cause", proposed: true, err: fmt.Errorf("read: %w", errors.Join(cas.ErrRefused, openErr)), want: decisionSaveUnclear},
		{name: "comparison directory open without a stage result", proposed: true, err: openErr, want: decisionSaveUnclear},
		{name: "flush directory open without a stage result", proposed: true, err: openErr, want: decisionSaveUnclear},
		{name: "path error with a typed cause", proposed: true, err: &os.PathError{Op: "replace", Path: dir, Err: context.Canceled}, want: decisionSaveUnclear},
		{name: "rename error", proposed: true, err: &os.LinkError{Op: "rename", Err: os.ErrPermission}, want: decisionSaveUnclear},
		{name: "temporary file error", proposed: true, err: &os.PathError{Op: "write", Path: filepath.Join(dir, "temp"), Err: os.ErrPermission}, want: decisionSaveUnclear},
		{name: "flush error", proposed: true, err: &os.SyscallError{Syscall: "flush", Err: os.ErrPermission}, want: decisionSaveUnclear},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyDecisionSave(test.proposed, test.err); got != test.want {
				t.Fatalf("save outcome = %v, want %v", got, test.want)
			}
		})
	}
}

func TestPublisherSaveReturnsEditError(t *testing.T) {
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("edit refused before proposal")
	if held, err := p.savePublisherChange(t.Context(), publisherMove{}, func([]byte) ([]byte, error) {
		return nil, refused
	}); err != refused || held {
		t.Fatalf("save returned %v, want the edit error", err)
	}
	r := &p.publisherReports
	if r.active != 0 || r.saved != 0 || r.reporter != nil {
		t.Fatal("a refused edit queued a publisher report")
	}
}

// A changed proposal can be observed through the real file lock, with the
// private save result controlled before or after actual replacement.
func unclearPolicySave(ctx context.Context, path string, limit int64, edit func([]byte) ([]byte, error), replaced bool, result error) error {
	err := cas.ChangeLimitContext(ctx, path, limit, func(old []byte) ([]byte, error) {
		next, err := edit(old)
		if !replaced && err == nil && next != nil && !bytes.Equal(old, next) {
			return nil, result
		}
		return next, err
	})
	if err != nil {
		return err
	}
	return result
}

func waitPublisherReport(t *testing.T, p *DecisionPolicy) {
	t.Helper()
	r := &p.publisherReports
	r.mu.Lock()
	done := r.reporter
	r.mu.Unlock()
	if done == nil {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("publisher report did not finish")
	}
}

func rememberTestPublisher(t *testing.T, p *DecisionPolicy, path wire.Subject) wire.Subject {
	t.Helper()
	// File identity is read here. This plain text file is never executed.
	if err := os.WriteFile(path.Program, []byte("publisher policy input"), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := NormalizeDecisionSubject(path)
	if err != nil {
		t.Fatal(err)
	}
	stamp := programStamp(path.Program)
	if stamp == "" {
		t.Fatal("test publisher file has no identity")
	}
	p.publishers.remember(path, testPublisher, stamp)
	return wire.Subject{Account: path.Account, Program: testPublisher}
}

func TestUnclearPublisherMoveHoldsAcrossReportsAndRetry(t *testing.T) {
	dir := personfolders.TempDir(t)
	p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	// Loading the policy already reports. Keep elapsed time on that clock.
	start := p.publisherReportNow()
	var elapsed atomic.Int64
	p.Clock = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	path := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "app.exe")}
	if err := p.Set(path, decisionAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	publisher := rememberTestPublisher(t, p, path)
	expiring := wire.Subject{Account: path.Account, Program: filepath.Join(dir, "clock.exe")}
	permit := true
	expiryEdit, err := p.ChangeRule(selectorRevision(t, p), expiring, decisionAction, "chat", RuleEdit{Permit: &permit, By: path, TTL: time.Hour, Exact: true}, func() error { return nil })
	if err != nil || expiryEdit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("expiry fixture edit = %+v, error %v", expiryEdit, err)
	}
	var tries, rounds atomic.Int32
	var recoverSave atomic.Bool
	result := errors.New("controlled missing replacement receipt")
	p.changeState = func(ctx context.Context, name string, limit int64, edit func([]byte) ([]byte, error)) error {
		if auditCause(ctx) != AuditCausePublisher {
			return cas.ChangeLimitContext(ctx, name, limit, edit)
		}
		tries.Add(1)
		if recoverSave.Load() {
			return cas.ChangeLimitContext(ctx, name, limit, edit)
		}
		return unclearPolicySave(ctx, name, limit, edit, false, result)
	}
	passErr := errors.New("temporary observer could not confirm the permission")
	remove := p.OnChangeChecked(func() error {
		if rounds.Add(1) == 1 {
			elapsed.Store(int64(2 * time.Minute))
		}
		if p.Decide(path, decisionAction, "chat").Outcome == wire.DecisionOutcomeUnavailable {
			return passErr
		}
		return nil
	})
	defer remove()
	if got := p.Decide(path, decisionAction, "chat").Outcome; got != wire.DecisionOutcomeUnavailable {
		t.Fatalf("first decision = %v", got)
	}
	waitPublisherReport(t, p)
	if tries.Load() != 1 || rounds.Load() != 1 {
		t.Fatalf("after initial reporter, %d saves and %d rounds", tries.Load(), rounds.Load())
	}
	elapsed.Store(int64(2*time.Minute + 30*time.Second))
	if err := p.Set(publisher, decisionAction, "document", false); !errors.Is(err, passErr) {
		t.Fatalf("ordinary edit dropped the observer error: %v", err)
	}
	waitPublisherReport(t, p)
	if got := p.Decide(path, decisionAction, "document").Outcome; got != wire.DecisionOutcomeDenied {
		t.Fatalf("publisher's Block while held = %v", got)
	}
	if got := p.Decide(path, decisionAction, "other").Outcome; got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("no matching permit while held = %v", got)
	}
	if tries.Load() != 1 || rounds.Load() != 2 {
		t.Fatalf("ordinary report retried the move: %d saves and %d rounds", tries.Load(), rounds.Load())
	}
	elapsed.Store(int64(61 * time.Minute))
	p.ExpireDue()
	if tries.Load() != 1 || rounds.Load() != 3 {
		t.Fatalf("expiry report retried the move: %d saves and %d rounds", tries.Load(), rounds.Load())
	}
	elapsed.Store(int64(62 * time.Minute))
	if tries.Load() != 1 {
		t.Fatal("a move started without a new decision")
	}
	recoverSave.Store(true)
	if got := p.Decide(path, decisionAction, "chat").Outcome; got != wire.DecisionOutcomePermitted {
		t.Fatalf("successful retry = %v", got)
	}
	waitPublisherReport(t, p)
	if tries.Load() != 2 || rounds.Load() != 4 {
		t.Fatalf("after recovered save, %d saves and %d rounds", tries.Load(), rounds.Load())
	}
}

func TestUnclearPublisherMoveKeepsBothTypedAndExactBlocks(t *testing.T) {
	for _, block := range []struct {
		name        string
		atPublisher bool
		typed       bool
	}{
		{name: "path exact"},
		{name: "publisher exact", atPublisher: true},
		{name: "path typed", typed: true},
		{name: "publisher typed", typed: true, atPublisher: true},
	} {
		t.Run(block.name, func(t *testing.T) {
			p, _ := testSelectorPolicy(t)
			path := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "app.exe")}
			publisher := rememberTestPublisher(t, p, path)
			selection := testSelection(selectorUse, "document")
			if err := p.Set(path, selectorUse, "name:chat", true); err != nil {
				t.Fatal(err)
			}
			subject := path
			if block.atPublisher {
				subject = publisher
			}
			if block.typed {
				edit, err := p.SetSelectorRuleContext(t.Context(), selectorRevision(t, p), wire.SelectorRule{Subject: subject, Selection: selection, Permit: false}, RuleEdit{By: path}, func() error { return nil })
				if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
					t.Fatalf("typed Block fixture edit = %+v, error %v", edit, err)
				}
			} else if err := p.Set(subject, selectorUse, "name:document", false); err != nil {
				t.Fatal(err)
			}
			p.changeState = func(ctx context.Context, name string, limit int64, edit func([]byte) ([]byte, error)) error {
				return unclearPolicySave(ctx, name, limit, edit, false, errors.New("controlled receipt uncertainty"))
			}
			if got := p.Decide(path, selectorUse, "name:document").Outcome; got != wire.DecisionOutcomeDenied {
				t.Fatalf("held legacy decision = %v", got)
			}
			req := wire.CheckBatchRequest{Resources: []wire.ConcreteResource{{Permission: selection.Permission, Target: selection.Selector.Target}}}
			batch := p.CheckBatchContext(t.Context(), path, req)
			if batch.Outcome != wire.BatchCheckOutcomeChecked || !slices.Equal(batch.Outcomes, []wire.DecisionOutcome{wire.DecisionOutcomeDenied}) {
				t.Fatalf("held typed decision = %+v", batch)
			}
			waitPublisherReport(t, p)
		})
	}
}

func TestTypedBatchKeepsOneDefaultFactPerAction(t *testing.T) {
	p, path := testSelectorPolicy(t)
	facts := 0
	err := p.ConfigureDefaults(path.Account, []AccountDefault{{
		Name: "test-default", EveryAction: true, EveryResource: true,
		Covers: func(context.Context, wire.Subject, string) bool {
			facts++
			return facts == 1
		},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := testSelection(selectorUse, "").Permission
	req := wire.CheckBatchRequest{Resources: []wire.ConcreteResource{
		{Permission: key, Target: testTarget("alpha")},
		{Permission: key, Target: testTarget("beta")},
	}}
	batch := p.CheckBatchContext(t.Context(), path, req)
	want := []wire.DecisionOutcome{wire.DecisionOutcomePermitted, wire.DecisionOutcomePermitted}
	if batch.Outcome != wire.BatchCheckOutcomeChecked || facts != 1 || !slices.Equal(batch.Outcomes, want) {
		t.Fatalf("batch = %+v after %d default fact reads", batch, facts)
	}
}

func seedHeldPublisherMove(t *testing.T, p *DecisionPolicy, path, publisher wire.Subject) wire.Subject {
	t.Helper()
	path, err := NormalizeDecisionSubject(path)
	if err != nil {
		t.Fatal(err)
	}
	move := publisherMove{path: path, publisher: publisher}
	now := p.publisherReportNow()
	generation, started := p.publisherReports.begin(move, now)
	if !started {
		t.Fatal("could not register fixture hold")
	}
	p.publisherReports.finish(move, generation, decisionSaveUnclear, now)
	return path
}

func TestPublisherHoldWithholdsWithoutCurrentProof(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	path := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "app.exe")}
	publisher := rememberTestPublisher(t, p, path)
	if err := p.ConfigureDefaults(path.Account, []AccountDefault{{Name: "test-default", Action: selectorUse, Resource: "name:default"}}, nil); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []struct {
		resource string
		permit   bool
	}{{"name:allowed", true}, {"name:blocked", false}} {
		if err := p.Set(path, selectorUse, rule.resource, rule.permit); err != nil {
			t.Fatal(err)
		}
	}
	other := path
	other.Account = "other-account"
	if err := p.Set(other, selectorUse, "name:allowed", true); err != nil {
		t.Fatal(err)
	}
	path = seedHeldPublisherMove(t, p, path, publisher)
	p.publishers.forget(path)
	for _, test := range []struct {
		action   string
		resource string
		want     wire.DecisionOutcome
	}{
		{selectorUse, "name:allowed", wire.DecisionOutcomeUnavailable},
		{selectorUse, "name:default", wire.DecisionOutcomeUnavailable},
		{selectorUse, "name:blocked", wire.DecisionOutcomeDenied},
		{"example.other/unknown", "name:allowed", wire.DecisionOutcomeUnknownAction},
	} {
		if got := p.Decide(path, test.action, test.resource).Outcome; got != test.want {
			t.Errorf("%s %s = %v, want %v", test.action, test.resource, got, test.want)
		}
	}
	batch := p.CheckBatchContext(t.Context(), path, wire.CheckBatchRequest{
		Resources: []wire.ConcreteResource{useResource("allowed"), useResource("blocked")},
	})
	want := []wire.DecisionOutcome{wire.DecisionOutcomeUnavailable, wire.DecisionOutcomeDenied}
	if batch.Outcome != wire.BatchCheckOutcomeChecked || batch.Revision == "" || !slices.Equal(batch.Outcomes, want) {
		t.Errorf("held batch without current publisher = %+v", batch)
	}
	if got := p.Decide(other, selectorUse, "name:allowed").Outcome; got != wire.DecisionOutcomePermitted {
		t.Errorf("another account's own decision = %v", got)
	}
	if p.publisherReports.holdGeneration(publisherMove{path: path, publisher: publisher}) == 0 || p.publisherReports.saved != 1 {
		t.Fatal("an unproved decision cleared or retried the hold")
	}
}

func TestHeldTypedBatchKeepsLocalUnavailableAndKnownBlocks(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	path := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "app.exe")}
	publisher := rememberTestPublisher(t, p, path)
	setTestSelector(t, p, path, testSelection(selectorUse, "maybe"), true)
	if err := p.Set(path, selectorUse, "name:blocked", false); err != nil {
		t.Fatal(err)
	}
	profiles := p.Definitions.selectors.profiles
	profile := profiles[selectorTestProfile]
	profile.Equal = func(a, b []byte) bool {
		if bytes.Equal(a, testTarget("maybe")) && bytes.Equal(b, testTarget("unreadable")) {
			panic("fixture could not compare a Permit")
		}
		return bytes.Equal(a, b)
	}
	profiles[selectorTestProfile] = profile
	req := wire.CheckBatchRequest{Resources: []wire.ConcreteResource{
		useResource("unreadable"), useResource("maybe"), useResource("blocked"), useResource("absent"),
	}}
	path, err := NormalizeDecisionSubject(path)
	if err != nil {
		t.Fatal(err)
	}
	p.publishers.forget(path)
	ordinary := p.CheckBatchContext(t.Context(), path, req)
	want := []wire.DecisionOutcome{wire.DecisionOutcomeNotGranted, wire.DecisionOutcomePermitted, wire.DecisionOutcomeDenied, wire.DecisionOutcomeNotGranted}
	if ordinary.Outcome != wire.BatchCheckOutcomeChecked || !slices.Equal(ordinary.Outcomes, want) {
		t.Fatalf("ordinary typed batch = %+v", ordinary)
	}
	path = seedHeldPublisherMove(t, p, path, publisher)
	p.publishers.remember(path, publisher.Program, programStamp(path.Program))
	held := p.CheckBatchContext(t.Context(), path, req)
	want = []wire.DecisionOutcome{wire.DecisionOutcomeUnavailable, wire.DecisionOutcomeUnavailable, wire.DecisionOutcomeDenied, wire.DecisionOutcomeNotGranted}
	if held.Outcome != wire.BatchCheckOutcomeChecked || held.Revision != ordinary.Revision || !slices.Equal(held.Outcomes, want) {
		t.Fatalf("held typed batch = %+v, want %v", held, want)
	}
}

func TestPublisherDecisionObservesMatchingHoldAfterClearPathFallback(t *testing.T) {
	p, _ := testSelectorPolicy(t)
	path := wire.Subject{Account: "test-account", Program: filepath.Join(filepath.Dir(p.path), "app.exe")}
	publisher := rememberTestPublisher(t, p, path)
	if err := p.Set(path, selectorUse, "name:allowed", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(publisher, selectorUse, "name:blocked", false); err != nil {
		t.Fatal(err)
	}
	other := publisher
	other.Program = strings.ReplaceAll(testPublisher, "Example Software Ltd", "Other Software Ltd")
	path = seedHeldPublisherMove(t, p, path, other)
	p.changeState = func(context.Context, string, int64, func([]byte) ([]byte, error)) error {
		return cas.ErrMoved
	}
	ctx := p.withRuleSubject(t.Context(), path, selectorUse, "name:allowed")
	binding := ruleSubjectOf(ctx, path)
	if binding.rule != path || binding.publisher != publisher || p.observePublisherHold(binding).held {
		t.Fatalf("clear path fallback used a different publisher's hold: %+v", binding)
	}
	f, revision, err := p.readDecisionContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seedHeldPublisherMove(t, p, path, publisher)
	if got := p.observePublisherHold(binding); !got.held || got.rule != publisher {
		t.Fatalf("snapshot check missed the current publisher's matching hold: %+v", got)
	}
	for _, test := range []struct {
		resource string
		want     wire.DecisionOutcome
	}{
		{"name:allowed", wire.DecisionOutcomeUnavailable},
		{"name:blocked", wire.DecisionOutcomeDenied},
	} {
		req := wire.LegacyOperationRequest{LegacyAction: selectorUse, LegacyResource: test.resource}
		if got := p.legacyOperationExplained(ctx, f, revision, path, req, p.now()).Outcome; got != test.want {
			t.Errorf("snapshot %s = %v, want %v", test.resource, got, test.want)
		}
	}
}

func TestPublisherHoldKeepsLatestOverlappingTimeSample(t *testing.T) {
	r := publisherReports{}
	move := publisherMove{}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	first, firstStarted := r.begin(move, start)
	second, secondStarted := r.begin(move, start)
	if !firstStarted || !secondStarted {
		t.Fatal("could not reserve both fixture attempts")
	}
	newer := start.Add(30 * time.Second)
	r.finish(move, second, decisionSaveUnclear, newer)
	r.finish(move, first, decisionSaveUnclear, start.Add(10*time.Second))
	if _, started := r.begin(move, newer.Add(time.Minute-time.Second)); started {
		t.Fatal("the older sample shortened the latest hold")
	}
	retry, started := r.begin(move, newer.Add(time.Minute))
	if !started {
		t.Fatal("the latest sample did not allow a retry at the minute")
	}
	r.finish(move, retry, decisionSaveUnchanged, newer.Add(time.Minute))
}

func TestPublisherHoldBoundsOverlapAndReleasesMatchingGeneration(t *testing.T) {
	r := publisherReports{}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	moves := make([]publisherMove, maxRememberedPublishers+1)
	for i := range moves {
		moves[i].path.Program = fmt.Sprintf("test-program-%d", i)
	}
	for _, move := range moves[:maxRememberedPublishers] {
		if _, started := r.begin(move, now); !started {
			t.Fatal("a place was refused before reaching the hold limit")
		}
	}
	extra := moves[maxRememberedPublishers]
	if _, started := r.begin(extra, now); started {
		t.Fatal("an in-flight attempt must reserve its place at the limit")
	}
	key := moves[0]
	overlap, started := r.begin(key, now)
	if !started {
		t.Fatal("the already admitted key cannot exceed the key limit")
	}
	r.finish(key, 0, decisionSaveUnclear, now)
	hold := r.holdGeneration(key)
	r.finish(key, overlap, decisionSaveUnchanged, now)
	if hold == 0 || r.holdGeneration(key) != hold {
		t.Fatal("an older clear failure released an independent unclear result")
	}
	for _, move := range moves[1:maxRememberedPublishers] {
		r.finish(move, 0, decisionSaveUnchanged, now)
	}
	if generation, started := r.begin(extra, now); !started {
		t.Fatal("a new attempt did not use a released place")
	} else {
		r.finish(extra, generation, decisionSaveUnchanged, now)
	}
	retry, started := r.begin(key, now.Add(time.Minute))
	if !started || retry != hold {
		t.Fatal("the hold didn't allow one eligible retry")
	}
	r.finish(key, retry, decisionSaveUnclear, now.Add(time.Minute))
	r.noMoveNeeded(key, hold)
	newHold := r.holdGeneration(key)
	if newHold == 0 || newHold == hold {
		t.Fatal("an older observation released a newer hold")
	}
	r.noMoveNeeded(key, newHold)
	if r.holdGeneration(key) != 0 || r.active != 0 || r.saved != 2 {
		t.Fatal("a current no-move observation did not release its hold")
	}
}

func TestUnclearOrdinaryEditReportsAndKeepsItsError(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		t.Run(fmt.Sprint(replaced), func(t *testing.T) {
			dir := personfolders.TempDir(t)
			p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			saveErr, passErr := errors.New("controlled save result"), errors.New("controlled report result")
			path := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "app.exe")}
			p.changeState = func(ctx context.Context, name string, limit int64, edit func([]byte) ([]byte, error)) error {
				return unclearPolicySave(ctx, name, limit, edit, replaced, saveErr)
			}
			calls := 0
			remove := p.OnChangeChecked(func() error {
				calls++
				want := wire.DecisionOutcomeNotGranted
				if replaced {
					want = wire.DecisionOutcomePermitted
				}
				if got := p.Decide(path, decisionAction, "chat").Outcome; got != want {
					t.Errorf("observer decision = %v, want %v", got, want)
				}
				return passErr
			})
			defer remove()
			err = p.Set(path, decisionAction, "chat", true)
			if !errors.Is(err, saveErr) || !errors.Is(err, passErr) || calls != 1 {
				t.Fatalf("ordinary edit returned %v after %d report calls", err, calls)
			}
			if p.publisherReports.saved != 0 || len(p.publisherReports.moves) != 0 || p.publisherReports.reporter != nil {
				t.Fatal("ordinary edit changed the publisher hold or report count")
			}
		})
	}
}

func TestPublisherMovePanicIsHeldAndLoggedOnce(t *testing.T) {
	dir := personfolders.TempDir(t)
	p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	path := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "app.exe")}
	publisher := rememberTestPublisher(t, p, path)
	var log bytes.Buffer
	p.Logger = slog.New(slog.NewTextHandler(&log, nil))
	crash := errors.New("private fixture panic")
	p.changeState = func(ctx context.Context, name string, limit int64, edit func([]byte) ([]byte, error)) error {
		return cas.ChangeLimitContext(ctx, name, limit, func(old []byte) ([]byte, error) {
			next, err := edit(old)
			if err != nil || next == nil || bytes.Equal(old, next) {
				return next, err
			}
			panic(crash)
		})
	}
	func() {
		defer func() {
			if got := recover(); got != crash {
				t.Errorf("publisher move panic = %v", got)
			}
		}()
		_, _ = p.adoptPathRules(t.Context(), path, publisher)
	}()
	waitPublisherReport(t, p)
	if held, err := p.adoptPathRules(t.Context(), path, publisher); !held || err != nil {
		t.Fatalf("decision after panic held = %t, error = %v", held, err)
	}
	out := log.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, "level=WARN") ||
		!strings.Contains(out, "rights: publisher move result unclear; waiting before another try") ||
		!strings.Contains(out, "class=replacement_unknown") ||
		strings.Contains(out, crash.Error()) || strings.Contains(out, path.Program) ||
		strings.Contains(out, path.Account) || strings.Contains(out, publisher.Program) {
		t.Fatalf("unexpected publisher warning %q", out)
	}
}

func TestPublisherSaveReportsSavedRulesAndBindings(t *testing.T) {
	for _, withRule := range []bool{false, true} {
		name := "binding"
		if withRule {
			name = "rule and binding"
		}
		t.Run(name, func(t *testing.T) {
			dir := personfolders.TempDir(t)
			p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			path := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "app", "Chat.exe")}
			publisher := wire.Subject{Account: path.Account, Program: testPublisher}
			want := wire.DecisionOutcomeNotGranted
			if withRule {
				if err := p.Set(path, decisionAction, "chat", true); err != nil {
					t.Fatal(err)
				}
				want = wire.DecisionOutcomePermitted
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			called, release := make(chan wire.DecisionOutcome, 1), make(chan struct{})
			remove := p.OnChangeChecked(func() error {
				outcome := p.Decide(publisher, decisionAction, "chat").Outcome
				select {
				case called <- outcome:
				case <-ctx.Done():
					return ctx.Err()
				}
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			defer remove()

			// A temporary policy exercises the save owner with an ordinary
			// rule or binding. Neither branch starts an admitted operation.
			if held, err := p.adoptPathRules(ctx, path, publisher); err != nil || held {
				t.Fatalf("publisher move held = %t, error = %v", held, err)
			}
			select {
			case got := <-called:
				if got != want {
					t.Fatalf("callback read %v, want %v", got, want)
				}
			case <-ctx.Done():
				t.Fatal("the saved publisher change was not reported")
			}
			f, _, err := p.readDecision()
			if err != nil || !boundTo(f, path, publisher.Program) {
				t.Fatalf("publisher binding did not read back: %v", err)
			}
			if held, err := p.adoptPathRules(ctx, path, publisher); err != nil || held {
				t.Fatalf("publisher no-op held = %t, error = %v", held, err)
			}
			reports := &p.publisherReports
			reports.mu.Lock()
			done, saved := reports.reporter, reports.saved
			reports.mu.Unlock()
			if done == nil || saved != 1 {
				t.Fatalf("the running report saw %d saves", saved)
			}
			close(release)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("the report did not finish")
			}
			reports.mu.Lock()
			covered := reports.covered
			reports.mu.Unlock()
			if covered != 1 {
				t.Fatalf("the successful round covered %d saves", covered)
			}
		})
	}
}

func TestDecisionPolicyKeepsAdmittedWorkThroughReports(t *testing.T) {
	missingReceipt := errors.New("controlled missing save receipt")
	for _, test := range []struct {
		name      string
		publisher bool
		saveErr   error
	}{
		{name: "ordinary"},
		{name: "publisher saved", publisher: true},
		{name: "publisher unclear", publisher: true, saveErr: missingReceipt},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := personfolders.TempDir(t)
			p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			if test.saveErr != nil {
				p.changeState = func(ctx context.Context, path string, limit int64, edit func([]byte) ([]byte, error)) error {
					return unclearPolicySave(ctx, path, limit, edit, true, test.saveErr)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			called, release := make(chan struct{}, 1), make(chan struct{})
			remove := p.OnChangeChecked(func() error {
				select {
				case called <- struct{}{}:
				case <-ctx.Done():
					return ctx.Err()
				}
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			defer remove()
			saved := make(chan error, 1)
			go func() {
				if test.publisher {
					path := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "app.exe")}
					publisher := wire.Subject{Account: path.Account, Program: testPublisher}
					// Write a binding only in the temporary policy. No rule is granted.
					_, err := p.adoptPathRules(ctx, path, publisher)
					saved <- err
					return
				}
				saved <- p.RegisterAction("lifetime/check")
			}()
			select {
			case <-called:
			case <-ctx.Done():
				t.Fatal("the report did not start")
			}
			if test.publisher {
				select {
				case err := <-saved:
					if !errors.Is(err, test.saveErr) {
						t.Fatalf("publisher save returned %v, want %v", err, test.saveErr)
					}
				case <-ctx.Done():
					t.Fatal("publisher save waited for the report")
				}
			}
			drained := p.lifetime.sealWork()
			assertDecisionLifetimeDrained(t, drained, false)
			close(release)
			select {
			case <-drained:
			case <-ctx.Done():
				t.Fatal("work stayed admitted after the report returned")
			}
			if !test.publisher {
				select {
				case err := <-saved:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("ordinary edit did not finish")
				}
			}
		})
	}
}

func TestDecisionPolicyAdmitsExactRevokeBeforePreparingSave(t *testing.T) {
	dir := personfolders.TempDir(t)
	p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	subject := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "app.exe")}
	for _, resource := range []string{"early", "late"} {
		if err := p.Set(subject, decisionAction, resource, false); err != nil {
			t.Fatal(err)
		}
	}
	before, err := p.OperatorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	preparing, proceed := make(chan struct{}), make(chan struct{})
	now := p.now()
	var first atomic.Bool
	p.Clock = func() time.Time {
		if first.CompareAndSwap(false, true) {
			close(preparing)
			select {
			case <-proceed:
			case <-ctx.Done():
			}
		}
		return now
	}
	type editResult struct {
		edit wire.PolicyEdit
		err  error
	}
	saved := make(chan editResult, 1)
	go func() {
		edit, err := p.ChangeRuleContext(ctx, before.Revision, subject, decisionAction, "early", RuleEdit{By: subject}, func() error { return nil })
		saved <- editResult{edit: edit, err: err}
	}()
	select {
	case <-preparing:
	case <-ctx.Done():
		t.Fatal("the admitted revoke did not reach preparation")
	}
	drained := p.lifetime.sealWork()
	assertDecisionLifetimeDrained(t, drained, false)
	lateRefusal := errors.New("late request reached authorization")
	late, err := p.ChangeRuleContext(ctx, before.Revision, subject, decisionAction, "late", RuleEdit{By: subject}, func() error { return lateRefusal })
	if late.Outcome != wire.PolicyEditOutcomeUnavailable || !errors.Is(err, errDecisionPolicyClosing) {
		t.Fatalf("late revoke = %v, %v", late.Outcome, err)
	}
	close(proceed)
	select {
	case got := <-saved:
		if got.err != nil || got.edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatalf("admitted revoke = %v, %v", got.edit.Outcome, got.err)
		}
	case <-ctx.Done():
		t.Fatal("the admitted revoke did not finish")
	}
	assertDecisionLifetimeDrained(t, drained, true)
	after, err := p.OperatorSnapshot()
	if err != nil || len(after.Rules) != 1 || after.Rules[0].Resource != "late" || after.Rules[0].Permit {
		t.Fatalf("saved rules after both requests = %+v, %v", after.Rules, err)
	}
}

func TestPublisherReportKeepsErrorsAndStopsAtTheRoundLimit(t *testing.T) {
	dir := personfolders.TempDir(t)
	p, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	first := errors.New("first callback error")
	last := errors.New("last callback error")
	var calls []int
	var round int
	r := &p.publisherReports
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	release := make(chan struct{})
	removeFirst := p.OnChangeChecked(func() error {
		round++
		if round > maxChangeReportRounds {
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		calls = append(calls, 1)
		// Supply a newer generation to the accounting seam. The test
		// exercises report ordering without a nested policy edit.
		move := publisherMove{}
		now := p.now()
		if generation, started := r.begin(move, now); started {
			r.finish(move, generation, decisionSaveWritten, now)
		}
		if round == 1 {
			return first
		}
		return nil
	})
	defer removeFirst()
	removeLast := p.OnChangeChecked(func() error {
		if round > maxChangeReportRounds {
			return nil
		}
		calls = append(calls, 2)
		if round == maxChangeReportRounds {
			return last
		}
		return nil
	})
	defer removeLast()
	app := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "app.exe")}
	editErr := p.Set(app, decisionAction, "chat", true)
	if !errors.Is(editErr, errChangeReportIncomplete) || !errors.Is(editErr, first) || !errors.Is(editErr, last) ||
		!slices.Equal(calls, slices.Repeat([]int{1, 2}, maxChangeReportRounds)) {
		t.Fatalf("calls %v, edit error %v", calls, editErr)
	}
	if p.Decide(app, decisionAction, "chat").Outcome != wire.DecisionOutcomePermitted {
		t.Fatal("the edit did not stay saved")
	}
	r.mu.Lock()
	done, covered := r.reporter, r.covered
	r.mu.Unlock()
	if done == nil || covered != 0 {
		t.Fatalf("after the incomplete edit, reporter = %v, changes covered = %d", done != nil, covered)
	}
	close(release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("the reporter did not finish")
	}
	r.mu.Lock()
	covered = r.covered
	r.mu.Unlock()
	if covered != maxChangeReportRounds || !errors.Is(editErr, errChangeReportIncomplete) {
		t.Fatalf("the reporter covered %d saves; edit error %v", covered, editErr)
	}
}
