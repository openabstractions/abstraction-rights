package rights

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

const maxSelectorRuleEdits = 64

type selectorRemoval struct {
	wire.SelectorRuleKey
	legacyResource string
}

func (p *DecisionPolicy) batchRemoval(key wire.SelectorRuleKey, account string) (selectorRemoval, bool) {
	// Removal addresses the retained key. It neither prepares a target nor
	// follows a program alias into a different rule.
	if key.Subject.Account != account || !validStoredSubject(key.Subject) ||
		key.Origin != "" && !boundedDecisionString(key.Origin, 128) {
		return selectorRemoval{}, false
	}
	target := selectorRemoval{SelectorRuleKey: key}
	if key.Selection.Permission.ResourceProfile == LegacyExactResourceProfile {
		// Native edits can return legacy keys bearing an origin. This path
		// revokes only the exact row from that edit.
		if !validConnectRule(key.Origin) || key.Selection.Selector.Kind != wire.ResourceSelectorKindOne ||
			json.Unmarshal(key.Selection.Selector.Target, &target.legacyResource) != nil ||
			!ValidDecisionQuery(key.Selection.Permission.Action, target.legacyResource) ||
			IsMetaRule(key.Selection.Permission.Action, target.legacyResource) {
			return selectorRemoval{}, false
		}
		raw, _ := json.Marshal(target.legacyResource)
		return target, bytes.Equal(raw, key.Selection.Selector.Target)
	}
	return target, p.Definitions.ValidStoredSelection(key.Selection) &&
		(!remoteSubject(key.Subject) || key.Selection.Selector.Kind == wire.ResourceSelectorKindOne)
}

func (key selectorRemoval) apply(f *decisionFile, counts *wire.SelectorRulesResult) {
	match := func(origin string) bool {
		if key.Origin != "" && key.Origin != origin {
			counts.Kept++
			return false
		}
		counts.Removed++
		return true
	}
	if key.Selection.Permission.ResourceProfile == LegacyExactResourceProfile {
		f.Rules = slices.DeleteFunc(f.Rules, func(r decisionRule) bool {
			return r.Subject == key.Subject && r.Action == key.Selection.Permission.Action &&
				r.Resource == key.legacyResource && match(r.Connect)
		})
		return
	}
	f.SelectorRules = slices.DeleteFunc(f.SelectorRules, func(r selectorRule) bool {
		if r.Subject != key.Subject || r.Selection.Permission != key.Selection.Permission ||
			r.Selection.Selector.Kind != key.Selection.Selector.Kind ||
			!bytes.Equal(r.Selection.Selector.Target, key.Selection.Selector.Target) {
			return false
		}
		return match(r.OriginID)
	})
}

func completeConnectRemovals(f decisionFile, removals []selectorRemoval) bool {
	origins := map[string][]selectorRemoval{}
	for _, key := range removals {
		if key.Selection.Permission.ResourceProfile == LegacyExactResourceProfile {
			origins[key.Origin] = append(origins[key.Origin], key)
		}
	}
	for _, row := range f.Rules {
		keys := origins[row.Connect]
		if len(keys) != 0 && !slices.ContainsFunc(keys, func(key selectorRemoval) bool {
			return row.Subject == key.Subject && row.Action == key.Selection.Permission.Action && row.Resource == key.legacyResource
		}) {
			return false
		}
	}
	return true
}

// EditSelectorRulesContext applies one operator edit to the observed policy
// revision. Origins are assigned here and checked under the same CAS as the
// operator's admission and the rules themselves.
func (p *DecisionPolicy) EditSelectorRulesContext(ctx context.Context, edit wire.SelectorRulesEdit, by wire.Subject, authorize func() error) (wire.SelectorRulesResult, error) {
	refusal := func(out wire.PolicyEditOutcome) wire.SelectorRulesResult {
		return wire.SelectorRulesResult{Outcome: out}
	}
	invalid := refusal(wire.PolicyEditOutcomeInvalid)
	unavailable := refusal(wire.PolicyEditOutcomeUnavailable)
	if p.Definitions == nil || !validSelectorEdit(edit.ExpectedRevision, RuleEdit{By: by, Why: edit.Why}) ||
		len(edit.Set)+len(edit.Remove) > maxSelectorRuleEdits || len(wire.EncodeSelectorRulesEdit(&edit)) > MaxSelectorFrameBytes {
		return invalid, nil
	}
	if authorize == nil {
		return unavailable, errors.New("rights: operator admission required")
	}
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return unavailable, err
	}
	defer work.finish()
	if err := p.regular(); err != nil {
		return unavailable, err
	}

	sets := make([]selectorRule, 0, len(edit.Set))
	guards := make([]func() error, 0, len(edit.Set))
	seen := make(map[string]bool, len(edit.Set)+len(edit.Remove))
	for _, rule := range edit.Set {
		subject, err := writableSubject(rule.Subject)
		if err != nil || subject.Account != by.Account ||
			remoteSubject(subject) && rule.Selection.Selector.Kind != wire.ResourceSelectorKindOne {
			return invalid, nil
		}
		selection, err := p.Definitions.PrepareSelection(rule.Selection)
		if errors.Is(err, ErrPermissionUnavailable) {
			return unavailable, nil
		}
		if err != nil || !p.Definitions.ValidSelection(selection) {
			return invalid, nil
		}
		row := selectorRule{Subject: subject, Selection: selection, Permit: rule.Permit, SetBy: by, Why: edit.Why}
		key := selectorRuleKey(row)
		if seen[key] {
			return invalid, nil
		}
		seen[key] = true
		guard, err := p.preparePermit(ctx, subject, selection, &rule.Permit)
		if err != nil {
			return unavailable, err
		}
		guards = append(guards, guard)
		sets = append(sets, row)
	}
	removals := make([]selectorRemoval, 0, len(edit.Remove))
	for _, key := range edit.Remove {
		remove, ok := p.batchRemoval(key, by.Account)
		if !ok {
			return invalid, nil
		}
		id := selectorRuleKey(selectorRule{Subject: remove.Subject, Selection: remove.Selection})
		if seen[id] {
			return invalid, nil
		}
		seen[id] = true
		removals = append(removals, remove)
	}
	var origin string
	if len(sets) != 0 {
		var nonce [24]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return unavailable, err
		}
		origin = "edit:" + hex.EncodeToString(nonce[:])
	}
	result := unavailable
	noWrite := errors.New("rights: selector batch no write")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		if err := authorize(); err != nil {
			return nil, err
		}
		for _, guard := range guards {
			if err := guard(); err != nil {
				return nil, err
			}
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		revision := p.revision(f)
		if revision != edit.ExpectedRevision || !completeConnectRemovals(f, removals) {
			result = wire.SelectorRulesResult{Outcome: wire.PolicyEditOutcomeConflict, Revision: revision}
			return nil, noWrite
		}
		catalogue := p.catalogue(f)
		for i, row := range sets {
			if !slices.Contains(catalogue, row.Selection.Permission.Action) ||
				slices.ContainsFunc(sets[:i], func(prior selectorRule) bool {
					return p.sameSelector(prior, row.Subject, row.Selection, revision, false)
				}) {
				result = invalid
				return nil, noWrite
			}
			for _, remove := range removals {
				if p.sameSelector(row, remove.Subject, remove.Selection, revision, false) {
					result = invalid
					return nil, noWrite
				}
			}
		}
		result = wire.SelectorRulesResult{Outcome: wire.PolicyEditOutcomeApplied, Revision: revision, Origin: origin}
		for _, remove := range removals {
			remove.apply(&f, &result)
		}
		if len(sets) == 0 && result.Removed == 0 {
			return nil, noWrite
		}
		now := p.now()
		for _, row := range sets {
			row.OriginID, row.SetAt = origin, stamp(now)
			f.SelectorRules = slices.DeleteFunc(f.SelectorRules, func(prior selectorRule) bool {
				return p.sameSelector(prior, row.Subject, row.Selection, revision, false)
			})
			f.SelectorRules = append(f.SelectorRules, row)
			result.Set++
		}
		pruneSelectorState(&f, now)
		sortSelectorState(&f)
		f.Profile = DecisionProfile
		if err := p.validateSelectorState(f); err != nil {
			return nil, err
		}
		result.Revision = p.revision(f)
		return encodeSelectorState(f)
	})
	if err != nil && !errors.Is(err, noWrite) {
		return unavailable, err
	}
	return result, nil
}

func validSelectorEditOrigin(id string) bool {
	nonce, ok := strings.CutPrefix(id, "edit:")
	return ok && lowerHex(nonce, 48)
}
