package rights

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func TestGroupedRightsIntakeOwnsPreparationAndReport(t *testing.T) {
	for _, test := range []struct {
		name     string
		firstUse bool
	}{{name: "grouped edit"}, {name: "first use", firstUse: true}} {
		t.Run(test.name, func(t *testing.T) {
			f := newMetaFixture(t)
			if err := f.p.RegisterAction(pairedWrite); err != nil {
				t.Fatal(err)
			}
			before := f.revision(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			preparing, proceed := make(chan struct{}), make(chan struct{})
			var preparationStarted atomic.Bool
			f.p.RefreshMetaHolder = func(ctx context.Context) error {
				if !preparationStarted.CompareAndSwap(false, true) {
					return errors.New("unexpected additional preparation")
				}
				close(preparing)
				select {
				case <-proceed:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			if err := f.p.ConfigurePermitAdmission(pairedWrite, func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error) {
				return func() error { return nil }, nil
			}); err != nil {
				t.Fatal(err)
			}
			reporting, reported := make(chan struct{}), make(chan struct{})
			var reportStarted atomic.Bool
			remove := f.p.OnChangeChecked(func() error {
				if !reportStarted.CompareAndSwap(false, true) {
					return errors.New("unexpected additional report")
				}
				close(reporting)
				select {
				case <-reported:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			defer remove()
			apply := func(id string, authorize func() error) (wire.PolicyEdit, error) {
				permit := true
				edit := RuleEdit{Permit: &permit, By: f.panel, Exact: true}
				rules := pairedBatch(f)
				if test.firstUse {
					return f.p.ApplyFirstUseAllow(ctx, before, rules, edit, id, []string{id}, authorize)
				}
				return f.p.ChangeRulesContext(ctx, before, rules, edit, authorize)
			}
			result := make(chan error, 1)
			go func() {
				edit, err := apply(operatorQ1, func() error { return nil })
				if err == nil && edit.Outcome != wire.PolicyEditOutcomeApplied {
					err = errors.New("the already admitted grouped edit did not apply")
				}
				result <- err
			}()
			select {
			case <-preparing:
			case <-ctx.Done():
				t.Fatal("the grouped edit did not start preparing")
			}
			f.p.lifetime.mu.Lock()
			active := f.p.lifetime.work.active
			f.p.lifetime.mu.Unlock()
			if active != 1 {
				t.Fatalf("work admissions during preparation = %d, want one", active)
			}
			drained := f.p.lifetime.sealWork()
			late, err := apply(operatorQ2, func() error { return errors.New("late edit reached the save") })
			if late.Outcome != wire.PolicyEditOutcomeUnavailable || !errors.Is(err, errDecisionPolicyClosing) {
				t.Fatalf("late grouped edit = %v, %v", late.Outcome, err)
			}
			close(proceed)
			select {
			case <-reporting:
			case <-ctx.Done():
				t.Fatal("the grouped edit did not start reporting")
			}
			assertDecisionLifetimeDrained(t, drained, false)
			close(reported)
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("the grouped edit did not finish")
			}
			assertDecisionLifetimeDrained(t, drained, true)
			for _, rule := range pairedBatch(f) {
				read := f.p.ReadRule(rule.Subject, rule.Action, rule.Resource)
				if read.Record == nil || !read.Record.Rule.Permit {
					t.Fatalf("grouped member was not saved: %s", rule.Action)
				}
			}
			for _, id := range []string{operatorQ1, operatorQ2} {
				want := id == operatorQ1 && test.firstUse
				if applied, err := f.p.AppliedFirstUseAllow(id); err != nil || applied != want {
					t.Fatalf("receipt %s = %t, %v, want %t", id, applied, err, want)
				}
			}
		})
	}
}

func TestGroupedRulesAcceptSameFileAliases(t *testing.T) {
	f := newMetaFixture(t)
	if err := f.p.RegisterAction(pairedWrite); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(filepath.Dir(f.appA.Program), "alias.exe")
	if err := os.Link(f.appA.Program, alias); err != nil {
		t.Fatal(err)
	}
	permit := true
	rules := pairedBatch(f)
	rules[1].Subject.Program = alias
	edit, err := f.p.ChangeRules(f.revision(t), rules, RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("same-file grouped subjects: %+v %v", edit, err)
	}
	for _, rule := range rules {
		if f.p.Decide(rule.Subject, rule.Action, rule.Resource).Outcome != wire.DecisionOutcomePermitted {
			t.Fatalf("group member was not written: %+v", rule)
		}
		if read := f.p.ReadRule(rule.Subject, rule.Action, rule.Resource); read.Record == nil || read.Record.Rule.Subject.Program != rule.Subject.Program {
			t.Fatalf("group member spelling was not retained: %+v", read)
		}
	}
	for _, different := range []wire.Subject{f.appB, {Account: "another-account", Program: alias}} {
		rules[1].Subject = different
		before := f.revision(t)
		edit, err := f.p.ChangeRules(before, rules, RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil })
		if err != nil || edit.Outcome != wire.PolicyEditOutcomeInvalid || f.revision(t) != before {
			t.Fatalf("different subject changed grouped state: %+v %v", edit, err)
		}
	}
	for _, alter := range []func(*wire.PolicyRule){
		func(r *wire.PolicyRule) { r.Resource = "other" },
		func(r *wire.PolicyRule) { r.Action = pairedWrite },
		func(r *wire.PolicyRule) { r.Permit = false },
	} {
		bad := pairedBatch(f)
		alter(&bad[1])
		before := f.revision(t)
		edit, err := f.p.ChangeRules(before, bad, RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil })
		if err != nil || edit.Outcome != wire.PolicyEditOutcomeInvalid || f.revision(t) != before {
			t.Fatalf("invalid group changed state: %+v %v", edit, err)
		}
	}
}

func pairedBatch(f *metaFixture) []wire.PolicyRule {
	return []wire.PolicyRule{
		{Subject: f.appA, Action: pairedWrite, Resource: "output:image", Permit: true},
		{Subject: f.appA, Action: decisionAction, Resource: "output:image", Permit: true},
	}
}

func TestGroupedAnswerAndExactDelegationNeverLeakWriteOverReadDeny(t *testing.T) {
	f := newMetaFixture(t)
	if err := f.p.RegisterAction(pairedWrite); err != nil {
		t.Fatal(err)
	}
	f.enroll(t, 0)
	deny, permit := false, true
	if _, err := f.p.ChangeRule(f.revision(t), f.appA, decisionAction, "output:image", RuleEdit{Permit: &deny, By: f.panel}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if edit, err := f.p.ChangeRulesUnderAnswer(f.holder, f.appA, []string{pairedWrite, decisionAction}, "output:image", "answered", "Q1", func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeConflict {
		t.Fatalf("enrolled pair %+v %v", edit, err)
	}
	if f.p.Decide(f.appA, pairedWrite, "output:image").Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatal("enrolled write leaked over read deny")
	}
	deadline := f.now.Add(5 * time.Minute)
	if edit, err := f.p.ChangeRules(f.revision(t), pairedBatch(f), RuleEdit{Permit: &permit, By: f.holder, TTL: 5 * time.Minute, Exact: true, PreserveOtherSetter: true, Deadline: deadline}, func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeConflict {
		t.Fatalf("exact pair %+v %v", edit, err)
	}
	if f.p.Decide(f.appA, pairedWrite, "output:image").Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatal("exact write leaked over read deny")
	}
	// A deliberate human operator allow may override its own earlier block;
	// it still commits the pair as one unit.
	if edit, err := f.p.ChangeRules(f.revision(t), pairedBatch(f), RuleEdit{Permit: &permit, By: f.panel, Exact: true}, func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("human pair %+v %v", edit, err)
	}
	if f.decide(f.appA) != wire.DecisionOutcomePermitted || f.p.Decide(f.appA, pairedWrite, "output:image").Outcome != wire.DecisionOutcomePermitted {
		t.Fatal("human pair did not land together")
	}
}

func TestGroupedExactDeadlineIsRecheckedAtEditTime(t *testing.T) {
	f := newMetaFixture(t)
	if err := f.p.RegisterAction(pairedWrite); err != nil {
		t.Fatal(err)
	}
	permit := true
	deadline := f.now.Add(time.Minute)
	edit, err := f.p.ChangeRules(f.revision(t), pairedBatch(f), RuleEdit{Permit: &permit, By: f.holder, TTL: 5 * time.Minute, Exact: true, PreserveOtherSetter: true, Deadline: deadline}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("bounded edit %+v %v", edit, err)
	}
	for _, rule := range pairedBatch(f) {
		read := f.p.ReadRule(rule.Subject, rule.Action, rule.Resource)
		if read.Record == nil {
			t.Fatalf("missing %s", rule.Action)
		}
		expiry, err := time.Parse(StampFormat, read.Record.Expires)
		if err != nil || !expiry.Before(deadline) {
			t.Fatalf("grant outlived delegation: %s %v", read.Record.Expires, err)
		}
	}
	// Simulate a delayed lock acquisition by advancing the service clock at
	// the in-edit authorization recheck. Neither target may be written.
	other := f.appB
	rules := pairedBatch(f)
	for i := range rules {
		rules[i].Subject = other
	}
	_, err = f.p.ChangeRules(f.revision(t), rules, RuleEdit{Permit: &permit, By: f.holder, TTL: 5 * time.Minute, Exact: true, PreserveOtherSetter: true, Deadline: deadline}, func() error { f.advance(2 * time.Minute); return nil })
	if !errors.Is(err, ErrRuleDeadline) || f.p.Decide(other, pairedWrite, "output:image").Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("late grouped edit %v", err)
	}
}

func TestRuleSetWritesAllOrNone(t *testing.T) {
	f := newMetaFixture(t)
	if err := f.p.RegisterAction(pairedWrite); err != nil {
		t.Fatal(err)
	}
	permit := true
	set := []wire.PolicyRule{
		{Subject: f.appA, Action: pairedWrite, Resource: "output:image", Permit: true},
		{Subject: f.appA, Action: decisionAction, Resource: "host:openrouter", Permit: true},
		{Subject: f.appA, Action: "vendor.example/not-catalogued", Resource: "account", Permit: true},
		{Subject: f.appA, Action: pairedWrite, Resource: "output:video", Permit: true},
	}
	before := f.revision(t)
	edit, _, err := f.p.ChangeRuleSet(context.Background(), before, set, RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeInvalid || f.revision(t) != before {
		t.Fatalf("a refused member must write none: %+v %v", edit, err)
	}
	for _, rule := range set {
		if read := f.p.ReadRule(rule.Subject, rule.Action, rule.Resource); read.Record != nil {
			t.Fatalf("member written from a refused set: %+v", read)
		}
	}
	set = append(set[:2], set[3])
	edit, written, err := f.p.ChangeRuleSet(context.Background(), before, set, RuleEdit{Permit: &permit, By: f.panel, Why: "one command"}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied || len(written) != len(set) {
		t.Fatalf("set: %+v %v %v", edit, written, err)
	}
	for i, rule := range set {
		if read := f.p.ReadRule(rule.Subject, rule.Action, rule.Resource); read.Record == nil || written[i] == "" || read.Record.SetAt != written[i] {
			t.Fatalf("member %d's written time %q, read %+v", i, written[i], read.Record)
		}
	}
	for _, rule := range set {
		if f.p.Decide(rule.Subject, rule.Action, rule.Resource).Outcome != wire.DecisionOutcomePermitted {
			t.Fatalf("set member was not written: %+v", rule)
		}
	}
	dup := []wire.PolicyRule{set[0], set[0]}
	if edit, _, _ := f.p.ChangeRuleSet(context.Background(), "", dup, RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil }); edit.Outcome != wire.PolicyEditOutcomeInvalid {
		t.Fatalf("a repeated pair must be invalid: %+v", edit)
	}
}
