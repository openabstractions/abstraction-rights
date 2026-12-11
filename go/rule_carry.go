package rights

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// RuleCarry names one answer of Subject on Action to carry to the resource
// To. A live Block on any resource in Blocks carries as a Block; otherwise a
// live permit on any resource in Permits carries as a permit. The carried
// rule keeps the source's expiry and, for a permit, its question. Nothing is
// written when Subject holds a rule on To, or when no live source rule is
// found, so a carry is safe to repeat. A live Block on a resource in Blocks
// set later than the rule held on To replaces that rule: the newest answer
// on any form of one question decides. The source rules stay. Label tags the
// carry for the rule write observer and is never stored.
type RuleCarry struct {
	Subject wire.Subject
	Action  string
	To      string
	Blocks  []string
	Permits []string
	Label   string
}

// CarriedRule is one rule a carry wrote and the resource of the rule it came
// from.
type CarriedRule struct {
	Subject wire.Subject
	Action  string
	To      string
	From    string
	Permit  bool
}

// CarryRules applies carries in one change of the state file and reports
// each rule it wrote. edit carries only By and Why; each written rule
// records them as its setter and reason. authorize is checked inside the
// edit.
func (p *DecisionPolicy) CarryRules(ctx context.Context, carries []RuleCarry, edit RuleEdit, authorize func() error) ([]CarriedRule, error) {
	work, admissionErr := p.beginDecisionEdit(ctx)
	if admissionErr != nil {
		return nil, admissionErr
	}
	defer work.finish()
	by, err := carryEdit(carries, edit)
	if err != nil {
		return nil, err
	}
	if authorize == nil {
		return nil, errors.New("rights: operator admission required")
	}
	if err := p.regular(); err != nil {
		return nil, err
	}
	var written []carriedRule
	noWrite := errors.New("rights: carry without write")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		if err := authorize(); err != nil {
			return nil, err
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		now := p.now().UTC()
		written = applyCarries(&f, carries, by, now.Format(StampFormat), edit.Why, now)
		if len(written) == 0 {
			return nil, noWrite
		}
		slices.SortFunc(f.Rules, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
		if err := p.observeRuleWrites(ctx, carryWrites(written, storedRules(f))); err != nil {
			return nil, err
		}
		return json.Marshal(f)
	})
	if errors.Is(err, noWrite) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return carriedRules(written), nil
}

// carriedRules reports written as the public CarriedRule.
func carriedRules(written []carriedRule) []CarriedRule {
	out := make([]CarriedRule, 0, len(written))
	for _, c := range written {
		out = append(out, CarriedRule{Subject: c.written.Subject, Action: c.written.Action, To: c.written.Resource, From: c.source.Resource, Permit: c.written.Permit})
	}
	return out
}

// carryEdit checks carries and edit and returns the normalized setter.
func carryEdit(carries []RuleCarry, edit RuleEdit) (wire.Subject, error) {
	by, err := normalizeActor(edit.By)
	if err != nil || !validWhy(edit.Why) || edit.Permit != nil || edit.TTL != 0 || edit.Exact || edit.QuestionID != "" ||
		!edit.Deadline.IsZero() || edit.PreserveOtherSetter || edit.HostBinding != "" {
		return wire.Subject{}, errors.New("rights: invalid rule carry")
	}
	for i := range carries {
		subject, err := NormalizeDecisionSubject(carries[i].Subject)
		if err != nil || !ValidDecisionQuery(carries[i].Action, carries[i].To) || IsMetaRule(carries[i].Action, carries[i].To) {
			return wire.Subject{}, errors.New("rights: invalid rule carry")
		}
		carries[i].Subject = subject
	}
	return by, nil
}

// applyCarries writes each carry into f and returns what it wrote.
func applyCarries(f *decisionFile, carries []RuleCarry, by wire.Subject, at, why string, now time.Time) []carriedRule {
	var written []carriedRule
	same := func(a, b wire.Subject) bool {
		return a.Account == b.Account && (a.Program == b.Program || identity.SameSubjectProgram(a.Program, b.Program))
	}
	for _, c := range carries {
		held, source, block := -1, -1, -1
		for i, r := range f.Rules {
			if !same(r.Subject, c.Subject) || r.Action != c.Action {
				continue
			}
			switch {
			case r.Resource == c.To:
				held = i
			case expired(r, now):
			case !r.Permit && slices.Contains(c.Blocks, r.Resource):
				if block < 0 || f.Rules[block].SetAt < r.SetAt {
					block = i
				}
			case r.Permit && source < 0 && slices.Contains(c.Permits, r.Resource):
				source = i
			}
		}
		if block >= 0 {
			source = block
		}
		if source < 0 {
			continue
		}
		if held >= 0 && (block < 0 || f.Rules[block].SetAt <= f.Rules[held].SetAt) {
			continue
		}
		from := f.Rules[source]
		rule := decisionRule{Subject: c.Subject, Action: c.Action, Resource: c.To, Permit: from.Permit, SetBy: by, SetAt: at,
			Why: why, Expires: from.Expires}
		if from.Permit {
			rule.QuestionID = from.QuestionID
		}
		if held >= 0 {
			f.Rules[held] = rule
		} else {
			f.Rules = append(f.Rules, rule)
		}
		written = append(written, carriedRule{label: c.Label, source: from, written: rule})
	}
	return written
}
