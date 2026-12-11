package rights

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// MovedSubjectRules counts what MoveSubjectRules changed.
type MovedSubjectRules struct {
	// Moved is the number of rules now written for the destination.
	Moved int
	// Dropped is the number of rules removed without a move: a source rule
	// on a target the destination keeps its rule on, an expired source
	// Block, or a destination permit a source Block replaced.
	Dropped int
	// Revoked is the number of the source's answering rights dropped because
	// the destination may not hold one.
	Revoked int
	// Carried is the number of rules a carry wrote before the move.
	Carried int
	// Setters is the number of rules the source set as answerer whose
	// setter is now the destination.
	Setters int
}

// MoveSubjectRules gives every rule of from, permits and blocks, legacy and
// typed, to to in one change of the state file. from's answering right moves
// with them when to may hold one, and the rules, plain and typed, from set
// as answerer then
// name to as their setter with decision, expiry and question unchanged; when
// to may not hold one (MetaHolder, the service's own program), the right is
// dropped and never copied. An expired answering right moves nowhere. A
// target to already holds a rule on keeps to's rule,
// and from's rule on it is removed. A live Block of from replaces a permit
// of to that expires no later than the Block; an expired Block of from is
// removed. from's image pin is removed; to's image is pinned at its first
// bound decision. Each moved rule records edit's setter and keeps its
// reason, expiry and provenance. Both subjects belong to one account, from
// and to differ, and edit carries only By and Why. authorize is checked
// inside the edit.
func (p *DecisionPolicy) MoveSubjectRules(ctx context.Context, from, to wire.Subject, edit RuleEdit, authorize func() error) (MovedSubjectRules, error) {
	return p.MoveSubjectRulesCarrying(ctx, from, to, nil, edit, authorize)
}

// MoveSubjectRulesCarrying applies carries (CarryRules) and then moves from's
// rules to to (MoveSubjectRules), in one change of the state file. A carried
// rule of from moves with from's other rules.
func (p *DecisionPolicy) MoveSubjectRulesCarrying(ctx context.Context, from, to wire.Subject, carries []RuleCarry, edit RuleEdit, authorize func() error) (MovedSubjectRules, error) {
	var out MovedSubjectRules
	work, admissionErr := p.beginDecisionEdit(ctx)
	if admissionErr != nil {
		return out, admissionErr
	}
	defer work.finish()
	src, err := NormalizeDecisionSubject(from)
	if err != nil {
		return out, err
	}
	dst, err := writableSubject(to)
	if err != nil {
		return out, err
	}
	by, err := normalizeActor(edit.By)
	if err != nil || !validWhy(edit.Why) || edit.Permit != nil || edit.TTL != 0 || edit.Exact || edit.QuestionID != "" ||
		!edit.Deadline.IsZero() || edit.PreserveOtherSetter || edit.HostBinding != "" {
		return out, errors.New("rights: invalid subject move")
	}
	if src.Account != dst.Account || src.Account != p.native.Account || identity.SameSubjectProgram(src.Program, dst.Program) {
		return out, errors.New("rights: invalid subject move")
	}
	if authorize == nil {
		return out, errors.New("rights: operator admission required")
	}
	if _, err := carryEdit(carries, edit); err != nil {
		return out, err
	}
	if err := p.regular(); err != nil {
		return out, err
	}
	isSource := func(s wire.Subject) bool {
		return s.Account == src.Account && identity.SameSubjectProgram(s.Program, src.Program)
	}
	isDest := func(s wire.Subject) bool {
		return s.Account == dst.Account && identity.SameSubjectProgram(s.Program, dst.Program)
	}
	permit := true
	holderErr := p.refuseHolder(dst, MetaAnswerAction, MetaScopeApps, &permit)
	if errors.Is(holderErr, ErrMetaHolderUnavailable) {
		return out, holderErr
	}
	metaMoves := holderErr == nil
	noWrite := errors.New("rights: subject move without write")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		out = MovedSubjectRules{}
		if err := authorize(); err != nil {
			return nil, err
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		now := p.now().UTC()
		at := now.Format(StampFormat)
		carried := applyCarries(&f, carries, by, at, edit.Why, now)
		out.Carried = len(carried)
		movedTo := map[string]decisionRule{}
		var moves []RuleWrite
		// A live Block of from replaces to's permit on its target when it
		// lasts at least as long as the permit, so the permit gives nothing
		// after the Block ends. An expired Block moves nowhere.
		outlasts := func(block, permit string) bool { return block == "" || permit != "" && permit <= block }
		blocks := map[string]string{}
		for _, r := range f.Rules {
			if isSource(r.Subject) && !r.Permit && !IsMetaRule(r.Action, r.Resource) && !expired(r, now) {
				blocks[r.Action+"\x00"+r.Resource] = r.Expires
			}
		}
		replaced := func(r decisionRule) bool {
			block, ok := blocks[r.Action+"\x00"+r.Resource]
			return ok && isDest(r.Subject) && r.Permit && outlasts(block, r.Expires)
		}
		metaMoved := false
		for _, r := range f.Rules {
			if metaMoves && isSource(r.Subject) && IsMetaRule(r.Action, r.Resource) && r.Permit && !expired(r, now) {
				metaMoved = true
			}
		}
		held := map[string]bool{}
		for _, r := range f.Rules {
			if replaced(r) {
				out.Dropped++
			} else if isDest(r.Subject) {
				held[r.Action+"\x00"+r.Resource] = true
			}
		}
		rules := f.Rules[:0:0]
		for _, r := range f.Rules {
			switch {
			case replaced(r):
				continue
			case !isSource(r.Subject):
				if metaMoved && isSource(r.SetBy) {
					r.SetBy = dst
					out.Setters++
				}
				rules = append(rules, r)
				continue
			case IsMetaRule(r.Action, r.Resource) && (!metaMoved || expired(r, now)):
				out.Revoked++
				continue
			case !r.Permit && expired(r, now), held[r.Action+"\x00"+r.Resource]:
				out.Dropped++
				continue
			}
			before := r
			r.Subject, r.SetBy, r.SetAt = dst, by, at
			if r.Why == "" {
				r.Why = edit.Why
			}
			movedTo[ruleKey(before)] = r
			moves = append(moves, ruleWrite("", true, before, r))
			held[r.Action+"\x00"+r.Resource] = true
			rules = append(rules, r)
			out.Moved++
		}
		selection := func(r selectorRule) string {
			key, _ := json.Marshal(r.Selection)
			return string(key)
		}
		typedBlocks := map[string]string{}
		for _, r := range f.SelectorRules {
			if isSource(r.Subject) && !r.Permit && !selectorExpired(r, now) {
				typedBlocks[selection(r)] = r.Expires
			}
		}
		typedReplaced := func(r selectorRule) bool {
			block, ok := typedBlocks[selection(r)]
			return ok && isDest(r.Subject) && r.Permit && outlasts(block, r.Expires)
		}
		typedHeld := map[string]bool{}
		for _, r := range f.SelectorRules {
			if typedReplaced(r) {
				out.Dropped++
			} else if isDest(r.Subject) {
				typedHeld[selection(r)] = true
			}
		}
		typed := f.SelectorRules[:0:0]
		for _, r := range f.SelectorRules {
			switch {
			case typedReplaced(r):
				continue
			case !isSource(r.Subject):
				if metaMoved && isSource(r.SetBy) {
					r.SetBy = dst
					out.Setters++
				}
				typed = append(typed, r)
				continue
			case !r.Permit && selectorExpired(r, now), typedHeld[selection(r)]:
				out.Dropped++
				continue
			}
			r.Subject, r.SetBy, r.SetAt = dst, by, at
			typedHeld[selection(r)] = true
			typed = append(typed, r)
			out.Moved++
		}
		pins := slices.DeleteFunc(slices.Clone(f.ImagePins), func(pin imagePin) bool {
			return pin.Account == src.Account && identity.SameSubjectProgram(pin.Program, src.Program)
		})
		if out.Carried == 0 && out.Moved == 0 && out.Dropped == 0 && out.Revoked == 0 && out.Setters == 0 && len(pins) == len(f.ImagePins) {
			return nil, noWrite
		}
		slices.SortFunc(rules, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
		slices.SortFunc(typed, func(a, b selectorRule) int { return strings.Compare(selectorRuleKey(a), selectorRuleKey(b)) })
		f.Rules, f.SelectorRules, f.ImagePins = rules, typed, pins
		stored := storedRules(f)
		after := func(r decisionRule) (decisionRule, bool) {
			if moved, ok := movedTo[ruleKey(r)]; ok {
				return moved, true
			}
			return stored(r)
		}
		if err := p.observeRuleWrites(ctx, append(carryWrites(carried, after), moves...)); err != nil {
			return nil, err
		}
		return json.Marshal(f)
	})
	if errors.Is(err, noWrite) {
		return out, nil
	}
	return out, err
}
