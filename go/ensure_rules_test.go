package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// Both barrier fixtures finished in under 100 ms in the focused Windows run.
// Five seconds covers slower CAS and goroutine scheduling under parallel load.
const exactRuleFixtureBudget = 5 * time.Second

func TestEnsureRulesExactKeepsSavedRowsAndReceipts(t *testing.T) {
	const read, activate = "example.service/read", "example.service/activate"
	for _, test := range []struct {
		name       string
		row        string
		permit     bool
		timed      bool
		receipt    bool
		done       bool
		writesRead bool
	}{
		{name: "both absent", done: true, writesRead: true},
		{name: "current permit", row: "path", permit: true, done: true},
		{name: "current block", row: "path", done: true},
		{name: "expired permit", row: "path", permit: true, timed: true, done: true},
		{name: "expired block", row: "path", timed: true, done: true},
		{name: "bound expired permit", row: "bound", permit: true, timed: true, done: true},
		{name: "bound block", row: "bound", done: true},
		{name: "another path block", row: "other"},
		{name: "another path expired block", row: "other", timed: true},
		{name: "another path expired permit", row: "other", permit: true, timed: true},
		{name: "another path permanent permit", row: "other", permit: true, done: true, writesRead: true},
		{name: "unbound publisher block", row: "publisher"},
		{name: "unbound publisher permanent permit", row: "publisher", permit: true, done: true, writesRead: true},
		{name: "other account block", row: "account", done: true, writesRead: true},
		{name: "another resource block", row: "resource", done: true, writesRead: true},
		{name: "same file", row: "alias", permit: true, done: true},
		{name: "removed permit", receipt: true},
		{name: "existing permit and receipt", row: "path", permit: true, receipt: true, done: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(personfolders.TempDir(t), "decisions.json")
			p, err := LoadDecisionPolicy(path, []string{read, activate})
			if err != nil {
				t.Fatal(err)
			}
			actor := subject(t)
			dir := personfolders.TempDir(t)
			panel := wire.Subject{Account: actor.Account, Program: filepath.Join(dir, "panel.exe")}
			publisher := wire.Subject{Account: actor.Account, Program: testPublisher}
			before := decisionFile{
				Profile:                DecisionProfile,
				AppliedOperatorAnswers: []string{strings.Repeat("a", 32)},
			}
			now := time.Date(2026, 12, 1, 13, 30, 0, 0, time.UTC)
			p.Clock = func() time.Time { return now }
			old := decisionRule{Subject: panel, Action: read, Resource: "app:sample", Permit: test.permit, SetBy: actor, SetAt: stamp(now.Add(-time.Hour)), Why: "person"}
			if test.timed {
				old.Expires = stamp(now)
			}
			switch test.row {
			case "bound":
				bindPublisher(&before, panel, publisher.Program, stamp(now.Add(-time.Hour)))
				old.Subject = publisher
			case "publisher":
				old.Subject = publisher
			case "other":
				old.Subject.Program = filepath.Join(dir, "other.exe")
			case "account":
				old.Subject.Account = "another-account"
			case "resource":
				old.Resource = "app:elsewhere"
			case "alias":
				old.Subject.Program = filepath.Join(dir, "alias.exe")
				if err := os.WriteFile(panel.Program, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(panel.Program, old.Subject.Program); err != nil {
					t.Skipf("hard links unavailable in test directory: %v", err)
				}
			}
			if test.row != "" {
				before.Rules = []decisionRule{old}
			}
			if err := p.change(func([]byte) ([]byte, error) { return json.Marshal(before) }); err != nil {
				t.Fatal(err)
			}
			a := wire.PolicyRule{Subject: panel, Action: read, Resource: "app:sample", Permit: true}
			b := wire.PolicyRule{Subject: panel, Action: activate, Resource: a.Resource, Permit: true}
			var changes int
			p.OnChange(func() { changes++ })
			p.BeforeRemoval = func(_ context.Context, rules []wire.PolicyRule) {
				t.Errorf("add-only removal callback: %v", rules)
			}
			rules := []wire.PolicyRule{a, b, b}
			want := []bool{test.done, true, true}
			edit := RuleEdit{By: actor, Why: "automatic add", Exact: true}
			authorize := func() error { return nil }
			done, err := p.EnsureRulesExcept(t.Context(), rules, edit, authorize, func(rule wire.PolicyRule) bool {
				if test.name == "both absent" && rule.Action == read {
					requireRemovalTestLock(t, p.path, true)
				}
				return test.receipt && rule.Action == read
			})
			if err != nil || !slices.Equal(done, want) || changes != 1 {
				t.Fatalf("done %v want %v changes %d err %v", done, want, changes, err)
			}
			after, _, err := p.readDecision()
			if err != nil {
				t.Fatal(err)
			}
			var kept, written []decisionRule
			for _, row := range after.Rules {
				if row.Why == edit.Why {
					written = append(written, row)
				} else {
					kept = append(kept, row)
				}
			}
			if !slices.Equal(kept, before.Rules) || !slices.Equal(after.PublisherBindings, before.PublisherBindings) ||
				!slices.Equal(after.AppliedOperatorAnswers, before.AppliedOperatorAnswers) {
				t.Fatalf("saved rows or bindings changed: before %+v after %+v", before, after)
			}
			expect := []decisionRule{{Subject: panel, Action: activate, Resource: a.Resource, Permit: true, SetBy: actor, SetAt: stamp(now), Why: edit.Why}}
			if test.writesRead {
				expect = append(expect, decisionRule{Subject: panel, Action: read, Resource: a.Resource, Permit: true, SetBy: actor, SetAt: stamp(now), Why: edit.Why})
			}
			if !slices.Equal(written, expect) {
				t.Fatalf("new rows %+v want %+v", written, expect)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			done, err = p.EnsureRulesExcept(t.Context(), []wire.PolicyRule{b, a}, edit, authorize, func(rule wire.PolicyRule) bool {
				return test.receipt && rule.Action == read
			})
			repeated, readErr := os.ReadFile(path)
			if err != nil || readErr != nil || !slices.Equal(done, []bool{true, test.done}) || changes != 1 || !bytes.Equal(data, repeated) {
				t.Fatalf("repeat %v err %v read %v changes %d", done, err, readErr, changes)
			}
		})
	}
}

func TestEnsureRulesExactKeepsTypedOverlapAndRefusesWholeBatch(t *testing.T) {
	for _, permit := range []bool{false, true} {
		p, panel := testSelectorPolicy(t)
		now := time.Date(2026, 12, 1, 13, 30, 0, 0, time.UTC)
		p.Clock = func() time.Time { return now }
		rule := wire.SelectorRule{Subject: panel, Selection: testSelection(selectorUse, "fixture"), Permit: permit}
		authorize := func() error { return nil }
		typed, err := p.SetSelectorRuleContext(t.Context(), selectorRevision(t, p), rule, RuleEdit{By: panel, TTL: time.Minute, Why: "person"}, authorize)
		if err != nil || typed.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatal(typed, err)
		}
		now = now.Add(time.Minute)
		before, _, err := p.readDecision()
		if err != nil {
			t.Fatal(err)
		}
		add := wire.PolicyRule{Subject: panel, Action: selectorUse, Resource: "name:fixture", Permit: true}
		other := wire.PolicyRule{Subject: panel, Action: selectorCreate, Resource: "name:fixture", Permit: true}
		edit := RuleEdit{By: panel, Why: "automatic add", Exact: true}
		noEntry := errors.New("test admission refused")
		rules := []wire.PolicyRule{other, add}
		data, err := os.ReadFile(p.path)
		if err != nil {
			t.Fatal(err)
		}
		refused, err := p.EnsureRules(t.Context(), rules, edit, func() error { return noEntry })
		if !errors.Is(err, noEntry) || !slices.Equal(refused, []bool{false, false}) {
			t.Fatalf("admission refused: %v %v", refused, err)
		}
		rules = append(rules, wire.PolicyRule{Subject: panel, Action: "example.service/unknown", Resource: "name:fixture", Permit: true})
		refused, err = p.EnsureRules(t.Context(), rules, edit, authorize)
		still, readErr := os.ReadFile(p.path)
		if !errors.Is(err, ErrUnknownRight) || readErr != nil || !slices.Equal(refused, []bool{false, false, false}) || !bytes.Equal(data, still) {
			t.Fatalf("unknown action changed the batch: %v %v %v", refused, err, readErr)
		}
		done, err := p.EnsureRules(t.Context(), rules[:2], edit, authorize)
		after, _, readErr := p.readDecision()
		if err != nil || readErr != nil || !slices.Equal(done, []bool{true, false}) || len(after.Rules) != 1 || after.Rules[0].Action != other.Action {
			t.Fatalf("typed overlap: %v %+v %v %v", done, after, err, readErr)
		}
		want, _ := json.Marshal(before.SelectorRules)
		got, _ := json.Marshal(after.SelectorRules)
		if !bytes.Equal(got, want) {
			t.Fatalf("typed rows changed: got %s want %s", got, want)
		}
	}
}

func TestEnsureRulesExactPreservesBundleAndAnswerRecordsOnLegacyOverlap(t *testing.T) {
	p, panel := testSelectorPolicy(t)
	ctx := t.Context()
	authorize := func() error { return nil }
	sel := testSelection(selectorUse, "fixture").Selector
	bundle, err := p.ApplyBundleContext(ctx, selectorRevision(t, p), panel, "example.resources/full-control@1", sel, RuleEdit{By: panel, Why: "person"}, authorize)
	if err != nil || bundle.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(bundle, err)
	}
	id := strings.Repeat("a", 32)
	if err := p.change(func(data []byte) ([]byte, error) {
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		f.SelectorRules[0].QuestionID = id
		f.AppliedTypedAnswers = []string{id}
		f.AppliedOperatorAnswers = []string{strings.Repeat("b", 32)}
		return json.Marshal(f)
	}); err != nil {
		t.Fatal(err)
	}
	before, _, err := p.readDecision()
	if err != nil || len(before.BundleOrigins) != 1 || len(before.SelectorRules) != 2 {
		t.Fatal(before, err)
	}
	rules := []wire.PolicyRule{
		{Subject: panel, Action: selectorManage, Resource: "account", Permit: true},
		{Subject: panel, Action: selectorManage, Resource: "app:unrelated", Permit: true},
	}
	done, err := p.EnsureRules(ctx, rules, RuleEdit{By: panel, Why: "automatic add", Exact: true}, authorize)
	after, _, readErr := p.readDecision()
	if err != nil || readErr != nil || !slices.Equal(done, []bool{false, true}) || len(after.Rules) != 1 || after.Rules[0].Resource != rules[1].Resource {
		t.Fatalf("mapped legacy overlap: done %v state %+v errors %v %v", done, after, err, readErr)
	}
	if before.AuditHead == nil || after.AuditHead == nil || after.AuditHead.Seq != before.AuditHead.Seq+1 {
		t.Fatalf("one rule addition should append one audit entry: before %+v after %+v", before.AuditHead, after.AuditHead)
	}
	if err := AuditMatchesState(AuditPathFor(p.path), p.path); err != nil {
		t.Fatal(err)
	}
	after.Rules = before.Rules
	after.AuditHead = before.AuditHead
	unchanged, _ := json.Marshal(after)
	want, _ := json.Marshal(before)
	if !bytes.Equal(unchanged, want) {
		t.Fatalf("bundle or answer records changed: got %s want %s", unchanged, want)
	}
}

func TestEnsureRulesExactDoesNotFreeCapacityByPruning(t *testing.T) {
	p := removalTestPolicy(t)
	panel := subject(t)
	now := time.Date(2026, 12, 1, 13, 30, 0, 0, time.UTC)
	p.Clock = func() time.Time { return now }
	before := decisionFile{Profile: DecisionProfile}
	for i := 0; i < MaxDecisionRules-1; i++ {
		before.Rules = append(before.Rules, decisionRule{
			Subject: panel, Action: decisionAction, Resource: fmt.Sprintf("fixture:%04d", i),
			SetBy: panel, SetAt: stamp(now.Add(-time.Hour)), Expires: stamp(now), Why: "person",
		})
	}
	// Seed a canonical full-size fixture as in TestDecisionPolicyCapacityAndBounds.
	// A single audited setup edit would record thousands of additions at once.
	slices.SortFunc(before.Rules, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
	data, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.path, data, 0600); err != nil {
		t.Fatal(err)
	}
	rules := []wire.PolicyRule{
		{Subject: panel, Action: decisionAction, Resource: "app:first", Permit: true},
		{Subject: panel, Action: decisionAction, Resource: "app:second", Permit: true},
	}
	done, err := p.EnsureRules(t.Context(), rules, RuleEdit{By: panel, Why: "automatic add", Exact: true}, func() error { return nil })
	got, readErr := os.ReadFile(p.path)
	if err == nil || err.Error() != "rights: rule capacity reached" || readErr != nil || !slices.Equal(done, []bool{false, false}) || !bytes.Equal(data, got) {
		t.Fatalf("capacity changed state: done %v err %v read %v", done, err, readErr)
	}
	if _, err := os.Stat(AuditPathFor(p.path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capacity refusal should leave the audit absent: %v", err)
	}
}

func TestEnsureRulesExactReportsNoReceiptAfterIncompleteSettlement(t *testing.T) {
	p := removalTestPolicy(t)
	panel := subject(t)
	rules := []wire.PolicyRule{
		{Subject: panel, Action: decisionAction, Resource: "app:first", Permit: true},
		{Subject: panel, Action: decisionAction, Resource: "app:second", Permit: true},
	}
	incomplete := errors.New("test settlement incomplete")
	var reports int
	remove := p.OnChangeChecked(func() error { reports++; return incomplete })
	t.Cleanup(remove)
	edit := RuleEdit{By: panel, Why: "automatic add", Exact: true}
	done, err := p.EnsureRules(t.Context(), rules, edit, func() error { return nil })
	if !errors.Is(err, incomplete) || !slices.Equal(done, []bool{false, false}) || reports != 1 {
		t.Fatalf("after settlement error: done %v err %v reports %d", done, err, reports)
	}
	for _, rule := range rules {
		got := p.ReadRule(panel, rule.Action, rule.Resource)
		if got.Outcome != wire.RuleReadOutcomeFound || got.Record == nil || !got.Record.Rule.Permit || got.Record.Why != edit.Why {
			t.Fatalf("saved rule after incomplete settlement: %+v", got)
		}
	}
}

func TestEnsureRulesExactKeepsAdmittedSaveAndReportThroughClose(t *testing.T) {
	p := removalTestPolicy(t)
	panel := subject(t)
	ctx, cancel := context.WithTimeout(t.Context(), exactRuleFixtureBudget)
	defer cancel()

	const resource = "app:admitted"
	preparing, mayPrepare := make(chan struct{}), make(chan struct{})
	if err := p.ConfigurePermitAdmission(decisionAction, func(ctx context.Context, _ wire.Subject, selection wire.PermissionSelection) (func() error, error) {
		var target string
		if err := json.Unmarshal(selection.Selector.Target, &target); err != nil {
			return nil, err
		}
		if target == resource {
			close(preparing)
			select {
			case <-mayPrepare:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return func() error { return nil }, nil
	}); err != nil {
		t.Fatal(err)
	}

	reporting, mayReport := make(chan struct{}), make(chan struct{})
	reports := 0
	remove := p.OnChangeChecked(func() error {
		if got := p.DecideContext(ctx, panel, decisionAction, resource); got.Outcome != wire.DecisionOutcomePermitted {
			return fmt.Errorf("checked observer saw %v for the admitted rule", got.Outcome)
		}
		reports++
		if reports != 1 {
			return errors.New("the add-only edit reported more than once")
		}
		close(reporting)
		select {
		case <-mayReport:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer remove()

	type editResult struct {
		done []bool
		err  error
	}
	edit := RuleEdit{By: panel, Why: "automatic add", Exact: true}
	rule := wire.PolicyRule{Subject: panel, Action: decisionAction, Resource: resource, Permit: true}
	result := make(chan editResult, 1)
	go func() {
		done, err := p.EnsureRules(ctx, []wire.PolicyRule{rule}, edit, ctx.Err)
		result <- editResult{done, err}
	}()
	select {
	case <-preparing:
	case got := <-result:
		t.Fatalf("edit finished before preparation: %+v", got)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	closed := make(chan struct{})
	go func() { p.Close(); close(closed) }()
	drained := waitDecisionAdmissionSeal(t, ctx, p, false)
	assertDecisionLifetimeDrained(t, drained, false)
	late := rule
	late.Resource = "app:late"
	done, err := p.EnsureRules(ctx, []wire.PolicyRule{late}, edit, func() error {
		t.Error("late edit reached authorization")
		return nil
	})
	if !errors.Is(err, errDecisionPolicyClosing) || !slices.Equal(done, []bool{false}) {
		t.Fatalf("late edit returned %v, %v", done, err)
	}

	close(mayPrepare)
	select {
	case <-reporting:
	case got := <-result:
		t.Fatalf("admitted edit finished before its report: %+v", got)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	assertDecisionLifetimeDrained(t, drained, false)
	assertDecisionLifetimeDrained(t, closed, false)
	close(mayReport)
	select {
	case got := <-result:
		if got.err != nil || !slices.Equal(got.done, []bool{true}) {
			t.Fatalf("admitted edit returned %+v", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	waitDecisionTestSignal(t, ctx, closed, "Close after the add-only edit's report")
	assertDecisionLifetimeDrained(t, drained, true)

	reopened, err := LoadDecisionPolicy(p.path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	saved, _, err := reopened.readDecision()
	if err != nil || len(saved.Rules) != 1 || saved.Rules[0].Resource != resource || !saved.Rules[0].Permit {
		t.Fatalf("reopened policy has rules %+v, error %v", saved.Rules, err)
	}
}

func TestEnsureRulesExactUsesThePolicyAfterPreparation(t *testing.T) {
	p := removalTestPolicy(t)
	panel := subject(t)
	rules := []wire.PolicyRule{
		{Subject: panel, Action: decisionAction, Resource: "app:first", Permit: true},
		{Subject: panel, Action: decisionAction, Resource: "app:second", Permit: true},
	}
	prepared, proceed := make(chan struct{}), make(chan struct{})
	if err := p.ConfigurePermitAdmission(decisionAction, func(ctx context.Context, _ wire.Subject, s wire.PermissionSelection) (func() error, error) {
		var resource string
		if err := json.Unmarshal(s.Selector.Target, &resource); err != nil {
			return nil, err
		}
		if resource == rules[0].Resource {
			close(prepared)
			select {
			case <-proceed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return func() error { return nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), exactRuleFixtureBudget)
	defer cancel()
	type editResult struct {
		done []bool
		err  error
	}
	complete := make(chan editResult, 1)
	go func() {
		done, err := p.EnsureRules(ctx, rules, RuleEdit{By: panel, Why: "automatic add", Exact: true}, ctx.Err)
		complete <- editResult{done, err}
	}()
	select {
	case <-prepared:
	case result := <-complete:
		t.Fatalf("edit finished before preparation: %+v", result)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := p.Set(panel, decisionAction, rules[0].Resource, false); err != nil {
		t.Fatal(err)
	}
	want := p.ReadRule(panel, decisionAction, rules[0].Resource).Record
	close(proceed)
	result := <-complete
	if result.err != nil || !slices.Equal(result.done, []bool{true, true}) || want == nil {
		t.Fatalf("edit after person saved Block: done %v err %v record %+v", result.done, result.err, want)
	}
	got := p.ReadRule(panel, decisionAction, rules[0].Resource).Record
	if got == nil || got.Rule.Permit || *got != *want {
		t.Fatalf("person's Block changed: got %+v want %+v", got, want)
	}
	if err := p.Set(panel, decisionAction, rules[1].Resource, false); err != nil {
		t.Fatal(err)
	}
	got = p.ReadRule(panel, decisionAction, rules[1].Resource).Record
	if got == nil || got.Rule.Permit || got.Why == "automatic add" {
		t.Fatalf("later person edit did not win: %+v", got)
	}
}

// EnsureRules writes every missing rule in one edit, keeps a target's
// existing rule (the person's deny included), and leaves out and names a rule
// it cannot write while writing the others.
func TestEnsureRulesWritesMissingRulesInOneEdit(t *testing.T) {
	path := filepath.Join(personfolders.TempDir(t), "policy.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	s := subject(t)
	if err := p.Set(s, decisionAction, "denied", false); err != nil {
		t.Fatal(err)
	}
	var changes int
	p.OnChange(func() { changes++ })
	rules := []wire.PolicyRule{
		{Subject: s, Action: decisionAction, Resource: "a", Permit: true},
		{Subject: s, Action: decisionAction, Resource: "denied", Permit: true},
		{Subject: s, Action: "uncatalogued/action", Resource: "b", Permit: true},
		{Subject: s, Action: decisionAction, Resource: "c", Permit: true},
	}
	by := wire.Subject{Account: s.Account, Program: s.Program}
	done, err := p.EnsureRules(context.Background(), rules, RuleEdit{By: by, Why: "installation"}, func() error { return nil })
	if err == nil {
		t.Fatal("an uncatalogued rule was not named")
	}
	if want := []bool{true, true, false, true}; len(done) != len(want) || done[0] != want[0] || done[1] != want[1] || done[2] != want[2] || done[3] != want[3] {
		t.Fatalf("done %v, want %v", done, want)
	}
	if changes != 1 {
		t.Fatalf("%d policy changes, want one edit", changes)
	}
	for _, resource := range []string{"a", "c"} {
		read := p.ReadRule(s, decisionAction, resource)
		if read.Outcome != wire.RuleReadOutcomeFound || !read.Record.Rule.Permit || read.Record.Why != "installation" {
			t.Fatalf("rule on %s: %+v %+v", resource, read, read.Record)
		}
	}
	if read := p.ReadRule(s, decisionAction, "denied"); read.Outcome != wire.RuleReadOutcomeFound || read.Record.Rule.Permit {
		t.Fatalf("the person's deny was replaced: %+v", read)
	}
	// Every target now holds a rule: a second call writes nothing.
	done, err = p.EnsureRules(context.Background(), []wire.PolicyRule{rules[0], rules[3]}, RuleEdit{By: by, Why: "installation"}, func() error { return nil })
	if err != nil || !done[0] || !done[1] || changes != 1 {
		t.Fatalf("repeat: done %v err %v changes %d", done, err, changes)
	}
}

func TestEnsureRulesNeverRenewsExpiredRulesInAMixedBatch(t *testing.T) {
	for _, withExcept := range []bool{false, true} {
		name := "EnsureRules"
		if withExcept {
			name = "EnsureRulesExcept"
		}
		for _, missingFirst := range []bool{true, false} {
			order := "existing first"
			if missingFirst {
				order = "missing first"
			}
			t.Run(name+"/"+order, func(t *testing.T) {
				ensureMixedExpiredRules(t, withExcept, missingFirst)
			})
		}
	}
}

func ensureMixedExpiredRules(t *testing.T, withExcept, missingFirst bool) {
	t.Helper()
	path := filepath.Join(personfolders.TempDir(t), "policy.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	p.Clock = func() time.Time { return now }
	by := subject(t)
	publisherPath := wire.Subject{Account: by.Account, Program: filepath.Join(personfolders.TempDir(t), "Chat", "Chat.exe")}
	publisher := wire.Subject{Account: by.Account, Program: testPublisher}
	if err := p.change(func(data []byte) ([]byte, error) {
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		bindPublisher(&f, publisherPath, publisher.Program, stamp(now))
		f.Profile = DecisionProfile
		return json.Marshal(f)
	}); err != nil {
		t.Fatal(err)
	}
	authorize := func() error { return nil }

	for _, rule := range []struct {
		subject  wire.Subject
		resource string
		permit   bool
		ttl      time.Duration
	}{
		{by, "expired", true, time.Minute},
		{publisher, "published", true, time.Minute},
		{by, "denied", false, 0},
	} {
		revision := p.ReadRule(rule.subject, decisionAction, rule.resource).Revision
		edit, err := p.ChangeRule(revision, rule.subject, decisionAction, rule.resource,
			RuleEdit{By: by, Permit: &rule.permit, TTL: rule.ttl, Why: "person"}, authorize)
		if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatalf("seed %s: %+v, %v", rule.resource, edit, err)
		}
	}
	now = now.Add(2 * time.Minute)

	existing := []struct {
		rule    wire.PolicyRule
		outcome wire.RuleReadOutcome
	}{
		{wire.PolicyRule{Subject: by, Action: decisionAction, Resource: "expired", Permit: true}, wire.RuleReadOutcomeExpired},
		{wire.PolicyRule{Subject: publisherPath, Action: decisionAction, Resource: "published", Permit: true}, wire.RuleReadOutcomeExpired},
		{wire.PolicyRule{Subject: by, Action: decisionAction, Resource: "denied", Permit: true}, wire.RuleReadOutcomeFound},
	}
	missing := wire.PolicyRule{Subject: by, Action: decisionAction, Resource: "missing", Permit: true}
	var rules []wire.PolicyRule
	if missingFirst {
		rules = append(rules, missing)
	}
	before := make([]wire.RuleRecord, len(existing))
	for i, entry := range existing {
		rule := entry.rule
		read := p.ReadRule(rule.Subject, rule.Action, rule.Resource)
		if read.Outcome != entry.outcome || read.Record == nil || read.Record.Why != "person" {
			t.Fatalf("before batch on %s: %+v", rule.Resource, read)
		}
		before[i] = *read.Record
		rules = append(rules, rule)
	}
	if !missingFirst {
		rules = append(rules, missing)
	}
	rules = append(rules, missing, wire.PolicyRule{Subject: by, Action: "uncatalogued/action", Resource: "refused", Permit: true})

	var changes int
	p.OnChange(func() { changes++ })
	receipts := make(map[wire.PolicyRule]bool)
	p.BeforeRemoval = func(_ context.Context, removed []wire.PolicyRule) {
		for _, rule := range removed {
			receipts[rule] = true
		}
	}
	except := func(rule wire.PolicyRule) bool { return receipts[rule] }
	edit := RuleEdit{By: by, Why: "provider add"}
	var done []bool
	if withExcept {
		done, err = p.EnsureRulesExcept(t.Context(), rules, edit, authorize, except)
	} else {
		done, err = p.EnsureRules(t.Context(), rules, edit, authorize)
	}
	if want := []bool{true, true, true, true, true, false}; !slices.Equal(done, want) || !errors.Is(err, ErrUnknownRight) || changes != 1 {
		t.Fatalf("batch: done %v, error %v, writes %d", done, err, changes)
	}
	if got := p.ReadRule(by, decisionAction, "missing"); got.Outcome != wire.RuleReadOutcomeFound || got.Record == nil ||
		!got.Record.Rule.Permit || got.Record.Why != "provider add" || got.Record.Expires != "" {
		t.Fatalf("new permanent rule: %+v", got)
	}
	for i, entry := range existing {
		rule := entry.rule
		after := p.ReadRule(rule.Subject, rule.Action, rule.Resource)
		if entry.outcome == wire.RuleReadOutcomeExpired && after.Outcome == wire.RuleReadOutcomeUnknown {
			if !receipts[rule] {
				t.Errorf("cleared expired permit %s has no removal receipt", rule.Resource)
			}
			continue
		}
		if after.Outcome != entry.outcome || after.Record == nil || *after.Record != before[i] {
			t.Errorf("batch changed the existing rule on %s: was %+v, now %+v (%s)", rule.Resource, before[i], after.Record, after.Outcome)
		}
	}
	reopened, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	reopened.Clock = p.Clock
	reopened.OnChange(func() { changes++ })
	for _, entry := range existing {
		rule := entry.rule
		before := reopened.ReadRule(rule.Subject, rule.Action, rule.Resource)
		done, err := reopened.EnsureRulesExcept(t.Context(), []wire.PolicyRule{rule}, edit, authorize, except)
		if err != nil || len(done) != 1 || done[0] != (before.Outcome != wire.RuleReadOutcomeUnknown) || changes != 1 {
			t.Fatalf("repeat %s: done %v, error %v, writes %d", rule.Resource, done, err, changes)
		}
	}
}

// The right to answer is given by the person's one yes (RIGHTS-R16): rules
// written once for an installation or a declaration never carry it, though
// it no longer expires.
func TestEnsureRulesNeverWritesTheAnsweringRight(t *testing.T) {
	path := filepath.Join(personfolders.TempDir(t), "policy.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction, MetaAnswerAction})
	if err != nil {
		t.Fatal(err)
	}
	s := subject(t)
	by := wire.Subject{Account: s.Account, Program: s.Program}
	rules := []wire.PolicyRule{{Subject: s, Action: MetaAnswerAction, Resource: MetaScopeApps, Permit: true}, {Subject: s, Action: decisionAction, Resource: "a", Permit: true}}
	done, err := p.EnsureRules(context.Background(), rules, RuleEdit{By: by, Why: "installation"}, func() error { return nil })
	if err == nil || done[0] {
		t.Fatalf("the answering right was written once: done %v err %v", done, err)
	}
	if read := p.ReadRule(s, MetaAnswerAction, MetaScopeApps); read.Outcome == wire.RuleReadOutcomeFound {
		t.Fatalf("the answering right is stored: %+v", read.Record)
	}
	if !done[1] {
		t.Fatal("the ordinary rule beside it was not written")
	}
}
