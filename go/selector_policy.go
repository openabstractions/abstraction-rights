package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

type selectorRule struct {
	Subject    wire.Subject             `json:"subject"`
	Selection  wire.PermissionSelection `json:"selection"`
	Permit     bool                     `json:"permit"`
	SetBy      wire.Subject             `json:"set_by"`
	SetAt      string                   `json:"set_at"`
	Why        string                   `json:"why,omitempty"`
	Expires    string                   `json:"expires,omitempty"`
	OriginID   string                   `json:"origin_id,omitempty"`
	QuestionID string                   `json:"answer_question_id,omitempty"`
}
type storedBundleOrigin struct {
	ID        string               `json:"id"`
	Expansion wire.BundleExpansion `json:"expansion"`
}

func selectorRuleKey(r selectorRule) string {
	return r.Subject.Account + "\x00" + r.Subject.Program + "\x00" + permissionKeyString(r.Selection.Permission) + "\x00" + r.Selection.Selector.Kind.String() + "\x00" + string(r.Selection.Selector.Target)
}
func selectorExpired(r selectorRule, now time.Time) bool {
	return expired(decisionRule{Expires: r.Expires}, now)
}
func (p *DecisionPolicy) sameSelectorSubject(r selectorRule, s wire.Subject, revision string) bool {
	return sameTarget(decisionRule{Subject: r.Subject}, s, "", "", p.decisionKeys(revision, s.Program))
}

// selectorRuleReaches is sameSelectorSubject for a typed rule that decides:
// a deny matches the caller as sameRuleTarget does (ruling 2026-12-06
// program-key-links).
func (p *DecisionPolicy) selectorRuleReaches(r selectorRule, s wire.Subject, revision string) bool {
	return sameRuleTarget(decisionRule{Subject: r.Subject, Permit: r.Permit}, s, "", "", p.decisionKeys(revision, s.Program))
}
func (p *DecisionPolicy) sameSelector(r selectorRule, s wire.Subject, selection wire.PermissionSelection, revision string, exact bool) bool {
	if r.Selection.Permission != selection.Permission || r.Selection.Selector.Kind != selection.Selector.Kind || !p.sameSelectorSubject(r, s, revision) {
		return false
	}
	if r.Selection.Selector.Kind == wire.ResourceSelectorKindAll {
		return !remoteSubject(s)
	}
	if exact || remoteSubject(s) {
		return bytes.Equal(r.Selection.Selector.Target, selection.Selector.Target)
	}
	return p.Definitions.matchTarget(selection.Permission, r.Selection.Selector.Target, selection.Selector.Target)
}
func (p *DecisionPolicy) publicSelectorRecord(f decisionFile, r selectorRule) wire.SelectorRuleRecord {
	v := wire.SelectorRuleRecord{Rule: wire.SelectorRule{Subject: r.Subject, Selection: cloneSelection(r.Selection), Permit: r.Permit}, SetBy: r.SetBy, SetAt: r.SetAt, Why: r.Why, Expires: r.Expires}
	if r.OriginID != "" && !validSelectorEditOrigin(r.OriginID) {
		for _, o := range f.BundleOrigins {
			if o.ID == r.OriginID {
				x := wire.BundleOrigin{ID: o.ID, Expansion: cloneExpansion(o.Expansion)}
				v.BundleOrigin = &x
				break
			}
		}
	}
	return v
}
func (p *DecisionPolicy) validateSelectorState(f decisionFile) error {
	if len(f.Rules)+len(f.SelectorRules) > MaxDecisionRules || len(f.BundleOrigins) > MaxDecisionRules || len(f.AppliedOperatorAnswers)+len(f.AppliedTypedAnswers) > MaxAppliedOperatorAnswers {
		return errors.New("rights: combined state bound")
	}
	if profileVersion(f.Profile) < 6 && (len(f.SelectorRules) != 0 || len(f.BundleOrigins) != 0 || len(f.AppliedTypedAnswers) != 0) {
		return errors.New("rights: typed state in legacy profile")
	}
	for i, id := range f.AppliedTypedAnswers {
		if !validAnswerID(id) || i > 0 && f.AppliedTypedAnswers[i-1] >= id {
			return errors.New("rights: invalid typed completion")
		}
	}
	origins := map[string]bool{}
	for i, o := range f.BundleOrigins {
		if !boundedDecisionString(o.ID, 128) || i > 0 && f.BundleOrigins[i-1].ID >= o.ID || p.Definitions == nil || !p.Definitions.ValidateExpansion(o.Expansion) {
			return errors.New("rights: invalid bundle origin")
		}
		origins[o.ID] = true
	}
	previous := ""
	catalog := p.catalogue(f)
	for _, r := range f.SelectorRules {
		key := selectorRuleKey(r)
		if !validStoredSubject(r.Subject) || remoteSubject(r.Subject) && r.Selection.Selector.Kind != wire.ResourceSelectorKindOne || !validStoredActor(r.SetBy) || !validStamp(r.SetAt) || !validWhy(r.Why) || r.Expires != "" && !validStamp(r.Expires) || !slices.Contains(catalog, r.Selection.Permission.Action) || p.Definitions == nil || !p.Definitions.ValidStoredSelection(r.Selection) || key <= previous || !validSelectorOrigin(r, origins) || r.QuestionID != "" && (!r.Permit || !validAnswerID(r.QuestionID)) {
			return errors.New("rights: invalid selector state")
		}
		previous = key
	}
	return nil
}
func validSelectorOrigin(r selectorRule, bundles map[string]bool) bool {
	if validSelectorEditOrigin(r.OriginID) {
		return r.QuestionID == "" && r.Expires == ""
	}
	return r.OriginID == "" || r.Permit && bundles[r.OriginID]
}

func pruneSelectorState(f *decisionFile, now time.Time) {
	f.SelectorRules = slices.DeleteFunc(f.SelectorRules, func(r selectorRule) bool { return selectorExpired(r, now) })
	if len(f.SelectorRules) == 0 {
		f.SelectorRules = nil
	}
	pruneOrigins(f)
}
func pruneOrigins(f *decisionFile) {
	used := map[string]bool{}
	for _, r := range f.SelectorRules {
		if r.OriginID != "" {
			used[r.OriginID] = true
		}
	}
	f.BundleOrigins = slices.DeleteFunc(f.BundleOrigins, func(o storedBundleOrigin) bool { return !used[o.ID] })
	if len(f.BundleOrigins) == 0 {
		f.BundleOrigins = nil
	}
}

func (p *DecisionPolicy) checkBatchInput(req wire.CheckBatchRequest) bool {
	if p.Definitions == nil || p.Definitions.selectors == nil || len(req.Resources) > MaxBatchResources || len(req.Resources) == 0 && req.CollectionAdmission == nil || req.ExpectedRevision != "" && !boundedDecisionString(req.ExpectedRevision, 128) {
		return false
	}
	if req.CollectionAdmission != nil && !p.Definitions.ValidSelection(wire.PermissionSelection{Permission: *req.CollectionAdmission, Selector: wire.ResourceSelector{Kind: wire.ResourceSelectorKindAll}}) {
		return false
	}
	for _, r := range req.Resources {
		if !p.Definitions.ValidConcrete(r) {
			return false
		}
	}
	if len(wire.EncodeCheckBatchRequest(&req)) > MaxSelectorFrameBytes {
		return false
	}
	return true
}

// CheckBatchContext is quiet, receiver-canonical evaluation. One immutable
// snapshot and one service clock sample decide all resources; that read is the
// authority linearization boundary. No provider callback or Ask is made.
func (p *DecisionPolicy) CheckBatchContext(ctx context.Context, subject wire.Subject, req wire.CheckBatchRequest) wire.BatchDecision {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
	}
	defer finish()
	if p.deferredNativeDecision(ctx, subject) != nil {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
	}
	if p.Definitions == nil || !p.Definitions.HasSelectors() {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
	}
	for _, r := range req.Resources {
		selection := wire.PermissionSelection{Permission: r.Permission, Selector: wire.ResourceSelector{Kind: wire.ResourceSelectorKindOne, Target: r.Target}}
		if p.Definitions.ValidStoredSelection(selection) && !p.Definitions.ValidSelection(selection) {
			return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
		}
	}
	if req.CollectionAdmission != nil {
		selection := wire.PermissionSelection{Permission: *req.CollectionAdmission, Selector: wire.ResourceSelector{Kind: wire.ResourceSelectorKindAll}}
		if p.Definitions.ValidStoredSelection(selection) && !p.Definitions.ValidSelection(selection) {
			return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
		}
	}
	s, e := NormalizeDecisionSubject(subject)
	if e != nil || !p.checkBatchInput(req) {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeInvalid, Outcomes: []wire.DecisionOutcome{}}
	}
	// The caller's own typed rules are its rule subject's (RIGHTS-A8);
	// defaults stay the caller's.
	binding := p.ruleSubject(ctx, s, false)
	f, revision, e := p.readDecisionAdmitted(ctx)
	if e != nil {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
	}
	if req.ExpectedRevision != "" && req.ExpectedRevision != revision {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeConflict, Revision: revision, Outcomes: []wire.DecisionOutcome{}}
	}
	binding = p.observePublisherHold(binding)
	now := p.now()
	out := wire.BatchDecision{Outcome: wire.BatchCheckOutcomeChecked, Revision: revision, Outcomes: make([]wire.DecisionOutcome, len(req.Resources))}
	elevated := everyActionTyped{p: p, ctx: ctx, f: f, s: s}
	if req.CollectionAdmission != nil {
		selection := wire.PermissionSelection{Permission: *req.CollectionAdmission, Selector: wire.ResourceSelector{Kind: wire.ResourceSelectorKindAll}}
		v, ok := p.typedDecisionForBinding(f, revision, binding, selection, now, &elevated, false)
		if !ok {
			return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
		}
		out.CollectionOutcome = &v
	}
	for i, r := range req.Resources {
		selection := wire.PermissionSelection{Permission: r.Permission, Selector: wire.ResourceSelector{Kind: wire.ResourceSelectorKindOne, Target: r.Target}}
		v, ok := p.typedDecisionForBinding(f, revision, binding, selection, now, &elevated, false)
		if !ok {
			// RIGHTS-R26 with RIGHTS-R19: an unevaluable Block refuses the
			// whole reply, with no outcomes and no revision.
			return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
		}
		out.Outcomes[i] = v
	}
	return out
}

// CheckPermissionEffectContext is consent admission, not collection execution.
// An All proposal intersecting a live explicit block refuses without exposing
// blocked target names. Normal CheckBatch collection admission keeps One blocks
// as per-concrete restrictions. Both paths use the shared owner and one snapshot.
func (p *DecisionPolicy) CheckPermissionEffectContext(ctx context.Context, effect wire.PermissionEffect, expected string) wire.BatchDecision {
	return p.checkPermissionEffect(ctx, effect, expected, true)
}

// CheckExplicitPermissionEffectContext admits only stored, effective rules.
// The receiving surface uses it when an account default does not stand in
// for a person's exact Allow.
func (p *DecisionPolicy) CheckExplicitPermissionEffectContext(ctx context.Context, effect wire.PermissionEffect, expected string) wire.BatchDecision {
	return p.checkPermissionEffect(ctx, effect, expected, false)
}

func (p *DecisionPolicy) checkPermissionEffect(ctx context.Context, effect wire.PermissionEffect, expected string, useDefaults bool) wire.BatchDecision {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
	}
	defer finish()
	if p.deferredNativeDecision(ctx, effect.Subject) != nil {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
	}
	if p.Definitions == nil || !p.Definitions.ValidPermissionEffect(effect) || expected != "" && !boundedDecisionString(expected, 128) {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeInvalid, Outcomes: []wire.DecisionOutcome{}}
	}
	s, e := NormalizeDecisionSubject(effect.Subject)
	if e != nil {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeInvalid, Outcomes: []wire.DecisionOutcome{}}
	}
	binding := p.ruleSubject(ctx, s, false)
	f, revision, e := p.readDecisionAdmitted(ctx)
	if e != nil {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
	}
	if expected != "" && expected != revision {
		return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeConflict, Revision: revision, Outcomes: []wire.DecisionOutcome{}}
	}
	binding = p.observePublisherHold(binding)
	now := p.now()
	out := wire.BatchDecision{Outcome: wire.BatchCheckOutcomeChecked, Revision: revision, Outcomes: make([]wire.DecisionOutcome, len(effect.Selections))}
	var elevated *everyActionTyped
	if useDefaults {
		elevated = &everyActionTyped{p: p, ctx: ctx, f: f, s: s}
	}
	for i, selection := range effect.Selections {
		outcome, ok := p.typedDecisionForBinding(f, revision, binding, selection, now, elevated, true)
		if !ok {
			// RIGHTS-R26 with RIGHTS-R19: an unevaluable Block refuses the
			// whole admission, with no outcomes and no revision.
			return wire.BatchDecision{Outcome: wire.BatchCheckOutcomeUnavailable, Outcomes: []wire.DecisionOutcome{}}
		}
		out.Outcomes[i] = outcome
	}
	return out
}

// Consent admission and its atomic completion use the same live block
// intersection at their respective single policy snapshots. ok is false when a
// Block cannot be evaluated (RIGHTS-R26).
func (p *DecisionPolicy) consentBlockForSelection(f decisionFile, revision string, s wire.Subject, selection wire.PermissionSelection, now time.Time) (blocked, ok bool) {
	blocked, ok = p.consentBlockFor(f, revision, s, selection, now, false)
	app, isBox := boxAppOf(s)
	if !isBox || blocked || !ok {
		return blocked, ok
	}
	// A box with no rule of its own on the selection takes its app's
	// blocks (RIGHTS-B1).
	collection := selection.Selector.Kind == wire.ResourceSelectorKindAll
	if own, ok := p.typedDecisionFor(f, revision, s, selection.Permission, selection.Selector.Target, collection, now, false); !ok || own != wire.DecisionOutcomeNotGranted {
		return false, ok
	}
	return p.consentBlockFor(f, revision, app, selection, now, false)
}

func (p *DecisionPolicy) consentBlockFor(f decisionFile, revision string, s wire.Subject, selection wire.PermissionSelection, now time.Time, held bool) (blocked, ok bool) {
	if remoteSubject(s) {
		return p.remoteSelectorBlock(f, revision, s, selection.Permission, selection.Selector.Target, now), true
	}
	collection := selection.Selector.Kind == wire.ResourceSelectorKindAll
	blocked, evaluated := p.legacyBlockForTyped(f, revision, s, selection.Permission, selection.Selector.Target, collection, now, held)
	if blocked || !held && !evaluated {
		return blocked, evaluated
	}
	for _, r := range f.SelectorRules {
		if r.Permit || r.Selection.Permission != selection.Permission || selectorExpired(r, now) || !sameRuleTarget(decisionRule{Subject: r.Subject}, s, "", "", p.decisionKeys(revision, s.Program)) {
			continue
		}
		if collection || r.Selection.Selector.Kind == wire.ResourceSelectorKindAll {
			return true, true
		}
		equal, ok := p.Definitions.sameTarget(selection.Permission, r.Selection.Selector.Target, selection.Selector.Target)
		if !ok {
			if held {
				evaluated = false
				continue
			}
			return false, false
		}
		if equal {
			return true, true
		}
	}
	if collection && p.Definitions.selectors != nil {
		for _, link := range p.Definitions.selectors.equivalents {
			if link.Permission != selection.Permission {
				continue
			}
			for _, r := range f.Rules {
				if !r.Permit && r.Action == link.Action && !expired(r, now) && sameRuleTarget(decisionRule{Subject: r.Subject}, s, "", "", p.decisionKeys(revision, s.Program)) {
					if _, ok := equivalenceProjection(link, r.Resource); ok {
						return true, true
					}
				}
			}
		}
	}
	return false, evaluated
}
func (p *DecisionPolicy) DefinitionSnapshotContext(ctx context.Context) (string, []wire.SelectorPermissionDefinition, []wire.PermissionBundleDefinition, error) {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return "", nil, nil, errDecisionPolicyClosing
	}
	defer finish()
	_, revision, e := p.readDecisionAdmitted(ctx)
	if e != nil {
		return "", nil, nil, e
	}
	if p.Definitions == nil || !p.Definitions.HasSelectors() {
		return "", nil, nil, errors.New("rights: selector catalogue unavailable")
	}
	return revision, p.Definitions.SelectorDefinitions(), p.Definitions.PermissionBundles(), nil
}

// A hold can only refuse. Use the same snapshot for the path and publisher,
// and keep a known Block even if another check could not be evaluated.
func (p *DecisionPolicy) typedDecisionForBinding(f decisionFile, revision string, binding ruleSubjectBinding, selection wire.PermissionSelection, now time.Time, elevated *everyActionTyped, consent bool) (wire.DecisionOutcome, bool) {
	if binding.preparationNeeded {
		return wire.DecisionOutcomeUnavailable, false
	}
	binding = binding.blocksFirst()
	check := func(subject wire.Subject) (wire.DecisionOutcome, bool) {
		collection := selection.Selector.Kind == wire.ResourceSelectorKindAll
		var outcome wire.DecisionOutcome
		var ok bool
		if binding.held {
			outcome, ok = p.typedDecisionFor(f, revision, subject, selection.Permission, selection.Selector.Target, collection, now, true)
		} else {
			outcome, ok = p.typedDecision(f, revision, subject, selection.Permission, selection.Selector.Target, collection, now)
		}
		if outcome == wire.DecisionOutcomePermitted && binding.imageMoved && subject == binding.caller {
			// The path's permits belong to another image.
			outcome = wire.DecisionOutcomeNotGranted
		}
		if elevated != nil {
			outcome = elevated.apply(selection.Permission.Action, outcome)
		}
		if consent {
			if binding.held {
				if outcome == wire.DecisionOutcomeUnknownAction {
					return outcome, ok
				}
				blocked, evaluated := p.consentBlockFor(f, revision, subject, selection, now, true)
				if blocked || outcome == wire.DecisionOutcomeDenied {
					return wire.DecisionOutcomeDenied, true
				}
				return outcome, ok && evaluated
			}
			blocked, evaluated := p.consentBlockForSelection(f, revision, subject, selection, now)
			if !ok || !evaluated {
				return wire.DecisionOutcomeUnavailable, false
			}
			if blocked {
				outcome = wire.DecisionOutcomeDenied
			}
		}
		return outcome, ok
	}
	rule, ok := check(binding.rule)
	if !binding.held {
		return rule, ok
	}
	if binding.rule == binding.caller {
		// Still honor a known path Block or action error. Publisher
		// authority is unreadable, so the path alone cannot settle a permit.
		if rule == wire.DecisionOutcomeDenied || rule == wire.DecisionOutcomeUnknownAction {
			return rule, ok
		}
		return wire.DecisionOutcomeUnavailable, ok
	}
	path, pathOK := check(binding.caller)
	outcome := heldPublisherOutcome(path, rule)
	if outcome == wire.DecisionOutcomeDenied {
		return outcome, true
	}
	if binding.moveStopped && outcome != wire.DecisionOutcomeUnknownAction {
		outcome = wire.DecisionOutcomeUnavailable
	}
	// A target-local withheld permit is an evaluated refusal. An unknown
	// Block still refuses the batch without a revision (RIGHTS-R26).
	return outcome, ok && pathOK
}

// typedDecision evaluates one typed target. An unevaluable Block refuses the
// reply without a revision (RIGHTS-R26, RIGHTS-R19, RIGHTS-E2). A box with no
// rule of its own takes its app's outcome (RIGHTS-B1).
func (p *DecisionPolicy) typedDecision(f decisionFile, revision string, s wire.Subject, k wire.PermissionKey, target []byte, collection bool, now time.Time) (outcome wire.DecisionOutcome, ok bool) {
	outcome, ok = p.typedDecisionFor(f, revision, s, k, target, collection, now, false)
	if app, isBox := boxAppOf(s); isBox && ok && outcome == wire.DecisionOutcomeNotGranted {
		return p.typedDecisionFor(f, revision, app, k, target, collection, now, false)
	}
	return outcome, ok
}

func (p *DecisionPolicy) typedDecisionFor(f decisionFile, revision string, s wire.Subject, k wire.PermissionKey, target []byte, collection bool, now time.Time, held bool) (outcome wire.DecisionOutcome, ok bool) {
	if !slices.Contains(p.catalogue(f), k.Action) {
		return wire.DecisionOutcomeUnknownAction, true
	}
	if remoteSubject(s) {
		if collection {
			return wire.DecisionOutcomeNotGranted, true
		}
		if blocked, ok := p.legacyBlockForTyped(f, revision, s, k, target, false, now, false); !ok {
			return wire.DecisionOutcomeUnavailable, false
		} else if blocked {
			return wire.DecisionOutcomeDenied, true
		}
		permit := false
		for _, r := range f.SelectorRules {
			if r.Selection.Permission != k || r.Selection.Selector.Kind != wire.ResourceSelectorKindOne ||
				selectorExpired(r, now) || !p.selectorRuleReaches(r, s, revision) || !bytes.Equal(r.Selection.Selector.Target, target) {
				continue
			}
			if !r.Permit {
				return wire.DecisionOutcomeDenied, true
			}
			permit = true
		}
		if permit {
			return wire.DecisionOutcomePermitted, true
		}
		return wire.DecisionOutcomeNotGranted, true
	}
	blocked, evaluated := p.legacyBlockForTyped(f, revision, s, k, target, collection, now, held)
	if blocked {
		return wire.DecisionOutcomeDenied, true
	}
	if !held && !evaluated {
		return wire.DecisionOutcomeUnavailable, false
	}
	permit := false
	unknownPermit := false
	for _, r := range f.SelectorRules {
		if r.Selection.Permission != k || selectorExpired(r, now) || !p.selectorRuleReaches(r, s, revision) {
			continue
		}
		matches := r.Selection.Selector.Kind == wire.ResourceSelectorKindAll
		if !matches && !collection {
			equal, ok := p.Definitions.sameTarget(k, r.Selection.Selector.Target, target)
			if !ok {
				if r.Permit {
					unknownPermit = held
					continue
				}
				if held {
					evaluated = false
					continue
				}
				return wire.DecisionOutcomeUnavailable, false
			}
			matches = ok && equal
		}
		if !matches {
			continue
		}
		if !r.Permit {
			return wire.DecisionOutcomeDenied, true
		}
		permit = true
	}
	if !evaluated {
		return wire.DecisionOutcomeUnavailable, false
	}
	if unknownPermit {
		return wire.DecisionOutcomeUnavailable, true
	}
	if permit {
		return wire.DecisionOutcomePermitted, true
	}
	return wire.DecisionOutcomeNotGranted, true
}
func equivalenceProjection(e LegacyEquivalence, resource string) ([]byte, bool) {
	if e.Resource != "" {
		return nil, e.Resource == resource
	}
	return e.Concrete(resource)
}

// legacyBlockForTyped reports a live exact Block on the typed target; ok is
// false when one cannot be evaluated (RIGHTS-R26).
func (p *DecisionPolicy) legacyBlockForTyped(f decisionFile, revision string, s wire.Subject, k wire.PermissionKey, target []byte, collection bool, now time.Time, held bool) (blocked, ok bool) {
	if p.Definitions == nil || p.Definitions.selectors == nil {
		return false, true
	}
	evaluated := true
	for _, e := range p.Definitions.selectors.equivalents {
		if e.Permission != k {
			continue
		}
		if remoteSubject(s) && (collection || e.Resource != "") {
			continue
		}
		for _, r := range f.Rules {
			if r.Permit || r.Action != e.Action || expired(r, now) || !sameRuleTarget(decisionRule{Subject: r.Subject}, s, "", "", p.decisionKeys(revision, s.Program)) {
				continue
			}
			mapped, ok := equivalenceProjection(e, r.Resource)
			if !ok {
				continue
			}
			if remoteSubject(s) {
				if mapped != nil && bytes.Equal(mapped, target) {
					return true, true
				}
				continue
			}
			if mapped == nil || collection {
				if mapped == nil {
					return true, true
				}
				continue
			}
			equal, ok := p.Definitions.sameTarget(k, mapped, target)
			if !ok {
				if held {
					evaluated = false
					continue
				}
				return false, false
			}
			if equal {
				return true, true
			}
		}
	}
	return false, evaluated
}
func (p *DecisionPolicy) legacyOperationValid(req wire.LegacyOperationRequest, exact bool) bool {
	if !ValidDecisionQuery(req.LegacyAction, req.LegacyResource) {
		return false
	}
	if req.ConcreteOperation == nil {
		return true
	}
	if p.Definitions == nil || p.Definitions.selectors == nil || !p.Definitions.ValidConcrete(*req.ConcreteOperation) {
		return false
	}
	for _, e := range p.Definitions.selectors.equivalents {
		if e.Action != req.LegacyAction || e.Permission != req.ConcreteOperation.Permission {
			continue
		}
		target, ok := equivalenceProjection(e, req.LegacyResource)
		if exact {
			if ok && target != nil && bytes.Equal(target, req.ConcreteOperation.Target) {
				return true
			}
			continue
		}
		if ok && (target == nil || p.Definitions.matchTarget(e.Permission, target, req.ConcreteOperation.Target)) {
			return true
		}
	}
	return false
}

// typedBlockForLegacy reports a live typed Block on the legacy target; ok is
// false when one cannot be evaluated (RIGHTS-R26).
func (p *DecisionPolicy) typedBlockForLegacy(f decisionFile, revision string, s wire.Subject, req wire.LegacyOperationRequest, now time.Time, held bool) (blocked, ok bool) {
	if p.Definitions == nil || p.Definitions.selectors == nil {
		return false, true
	}
	evaluated := true
	for _, e := range p.Definitions.selectors.equivalents {
		if e.Action != req.LegacyAction || req.ConcreteOperation != nil && e.Permission != req.ConcreteOperation.Permission {
			continue
		}
		if remoteSubject(s) && e.Resource != "" {
			continue
		}
		target, ok := equivalenceProjection(e, req.LegacyResource)
		if !ok {
			continue
		}
		if req.ConcreteOperation != nil {
			target = req.ConcreteOperation.Target
		}
		for _, r := range f.SelectorRules {
			if r.Permit || r.Selection.Permission != e.Permission || selectorExpired(r, now) || !p.selectorRuleReaches(r, s, revision) {
				continue
			}
			if remoteSubject(s) {
				if target != nil && r.Selection.Selector.Kind == wire.ResourceSelectorKindOne && bytes.Equal(r.Selection.Selector.Target, target) {
					return true, true
				}
				continue
			}
			if target == nil || r.Selection.Selector.Kind == wire.ResourceSelectorKindAll {
				return true, true
			}
			equal, ok := p.Definitions.sameTarget(e.Permission, r.Selection.Selector.Target, target)
			if !ok {
				if held {
					evaluated = false
					continue
				}
				return false, false
			}
			if equal {
				return true, true
			}
		}
	}
	return false, evaluated
}

func (p *DecisionPolicy) remoteSelectorBlock(f decisionFile, revision string, s wire.Subject, k wire.PermissionKey, target []byte, now time.Time) bool {
	for _, r := range f.SelectorRules {
		if !r.Permit && r.Selection.Permission == k && r.Selection.Selector.Kind == wire.ResourceSelectorKindOne &&
			!selectorExpired(r, now) && p.selectorRuleReaches(r, s, revision) && bytes.Equal(r.Selection.Selector.Target, target) {
			return true
		}
	}
	return false
}

// CheckLegacyOperationContext requires original exact authority and imports only
// live equivalent blocks. A missing concrete effect conservatively checks the
// whole old collection. Receivers admit/validate actual membership before calling.
func (p *DecisionPolicy) CheckLegacyOperationContext(ctx context.Context, subject wire.Subject, req wire.LegacyOperationRequest) wire.Decision {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return wire.Decision{Outcome: wire.DecisionOutcomeUnavailable}
	}
	defer finish()
	return p.checkLegacyOperationAdmitted(ctx, subject, req)
}

func (p *DecisionPolicy) checkLegacyOperationAdmitted(ctx context.Context, subject wire.Subject, req wire.LegacyOperationRequest) wire.Decision {
	return p.checkLegacyWithImage(ctx, subject, req, nil, nil)
}

// checkLegacyWithImage decides req for subject. retained, when set, is a kept
// message's sender image; waits then reports a decision that is unavailable
// only because that image is not the one the path's pin names.
func (p *DecisionPolicy) checkLegacyWithImage(ctx context.Context, subject wire.Subject, req wire.LegacyOperationRequest, retained *programImage, waits *bool) wire.Decision {
	if p.deferredNativeDecision(ctx, subject) != nil {
		return wire.Decision{Outcome: wire.DecisionOutcomeUnavailable}
	}
	s, e := NormalizeDecisionSubject(subject)
	if e != nil || !p.legacyOperationValid(req, remoteSubject(s)) {
		return wire.Decision{Outcome: wire.DecisionOutcomeInvalid}
	}
	ctx, preparationErr := p.prepareMetaOperation(ctx, req.LegacyAction, req.LegacyResource)
	if p.preparationStopsRead(ctx, preparationErr) {
		return wire.Decision{Outcome: wire.DecisionOutcomeUnavailable}
	}
	ctx = p.withRuleSubject(ctx, s, req.LegacyAction, req.LegacyResource)
	f, revision, e := p.readDecisionAdmitted(ctx)
	if e != nil {
		return wire.Decision{Outcome: wire.DecisionOutcomeUnavailable}
	}
	imageOnly, imageWaits := false, false
	if retained != nil {
		// Compare against the same snapshot as the grant and any Blocks.
		binding := ruleSubjectOf(ctx, s)
		if pin, ok := imagePinOf(f, s); ok && binding.rule == s {
			binding.imageMoved = (retained.digest != pin.Image || retained.size != pin.Size) && !p.retainedImageContinues(ctx, f, s, pin, *retained)
			imageOnly = binding.imageMoved
			ctx = context.WithValue(ctx, ruleSubjectKey{}, binding)
		}
	}
	now := p.now()
	explained := p.legacyOperationExplained(ctx, f, revision, s, req, now)
	if imageOnly && explained.Outcome == wire.DecisionOutcomeNotGranted {
		// A kept message whose only obstacle is an image the pin does not
		// name waits: its sender's permission decides once the image and
		// the pin agree. A Block or a missing permit still answers.
		binding := ruleSubjectOf(ctx, s)
		binding.imageMoved = false
		permitsOn := context.WithValue(ctx, ruleSubjectKey{}, binding)
		if p.legacyOperationExplained(permitsOn, f, revision, s, req, now).Outcome == wire.DecisionOutcomePermitted {
			explained = legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: wire.DecisionOutcomeUnavailable}}
			imageWaits = true
		}
	}
	out := p.afterMetaPreparation(explained, preparationErr)
	p.logHostBindingMismatch(ctx, s, req, out)
	decision := p.decideBoxOwn(ctx, s, req, out.decision())
	if waits != nil {
		*waits = imageWaits && decision.Outcome == wire.DecisionOutcomeUnavailable
	}
	return decision
}
func (p *DecisionPolicy) legacyOperationDecision(ctx context.Context, f decisionFile, revision string, s wire.Subject, req wire.LegacyOperationRequest, now time.Time) wire.Decision {
	return p.legacyOperationExplained(ctx, f, revision, s, req, now).decision()
}

// legacyExplanation is one legacy decision with the step that decided it
// (RIGHTS-O14). The decision and the explanation an operator reads are the
// same evaluation.
type legacyExplanation struct {
	wire.DecisionExplanation
	hostBindingMismatch bool
}

func decisionSource(s wire.DecisionSource) *wire.DecisionSource { return &s }

func (e legacyExplanation) decision() wire.Decision {
	return wire.Decision{Outcome: e.Outcome, PolicyRevision: e.PolicyRevision}
}

func (p *DecisionPolicy) legacyOperationExplained(ctx context.Context, f decisionFile, revision string, s wire.Subject, req wire.LegacyOperationRequest, now time.Time) legacyExplanation {
	binding := p.observePublisherHold(ruleSubjectOf(ctx, s))
	if binding.preparationNeeded {
		return legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: wire.DecisionOutcomeUnavailable}}
	}
	binding = binding.blocksFirst()
	rule := p.legacyOperationExplainedFor(ctx, f, revision, s, binding.rule, req, now, binding.held, binding.imageMoved)
	if !binding.held {
		return rule
	}
	if binding.rule == binding.caller {
		switch rule.Outcome {
		case wire.DecisionOutcomeDenied, wire.DecisionOutcomeUnknownAction:
			return rule
		default:
			return legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: wire.DecisionOutcomeUnavailable}}
		}
	}
	path := p.legacyOperationExplainedFor(ctx, f, revision, s, binding.caller, req, now, true, binding.imageMoved)
	switch outcome := heldPublisherOutcome(path.Outcome, rule.Outcome); {
	case outcome == wire.DecisionOutcomeUnavailable || binding.moveStopped && outcome != wire.DecisionOutcomeDenied && outcome != wire.DecisionOutcomeUnknownAction:
		return legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: wire.DecisionOutcomeUnavailable}}
	case outcome == path.Outcome:
		if outcome == wire.DecisionOutcomeNotGranted {
			path.hostBindingMismatch = path.hostBindingMismatch || rule.hostBindingMismatch
		}
		return path
	default:
		return rule
	}
}

func heldPublisherOutcome(path, publisher wire.DecisionOutcome) wire.DecisionOutcome {
	switch {
	case path == wire.DecisionOutcomeDenied || publisher == wire.DecisionOutcomeDenied:
		return wire.DecisionOutcomeDenied
	case path == publisher && path != wire.DecisionOutcomePermitted:
		return path
	default:
		return wire.DecisionOutcomeUnavailable
	}
}

func (p *DecisionPolicy) legacyOperationExplainedFor(ctx context.Context, f decisionFile, revision string, s, rule wire.Subject, req wire.LegacyOperationRequest, now time.Time, held, imageMoved bool) legacyExplanation {
	out := legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: wire.DecisionOutcomeNotGranted, PolicyRevision: revision, Source: decisionSource(wire.DecisionSourceNone)}}
	if !slices.Contains(p.catalogue(f), req.LegacyAction) {
		out.Outcome = wire.DecisionOutcomeUnknownAction
		return out
	}
	// A box's own blocks and rule decide first; with none, its app-level
	// subject's do (RIGHTS-B1). A box receives no account default below.
	ruled := []wire.Subject{rule}
	if app, isBox := boxAppOf(s); isBox {
		ruled = append(ruled, app)
	}
	for _, subject := range ruled {
		blocked, evaluated := p.typedBlockForLegacy(f, revision, subject, req, now, held)
		if blocked {
			out.Outcome, out.Source = wire.DecisionOutcomeDenied, decisionSource(wire.DecisionSourceTypedBlock)
			return out
		}
		r, found, bindingKnown, mismatch := p.decidingHostRule(ctx, f, subject, req.LegacyAction, req.LegacyResource, now, p.decisionKeys(revision, subject.Program))
		live := found && !expired(r, now)
		if live && r.Permit && imageMoved && subject == s {
			// The path's permits belong to another image.
			live = false
		}
		if !bindingKnown || !evaluated && (!held || !live || r.Permit) {
			// RIGHTS-R26: a refusal carries no revision, source or name
			// (RIGHTS-E2, RIGHTS-O14).
			return legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: wire.DecisionOutcomeUnavailable}}
		}
		if live {
			out.Outcome, out.Source = wire.DecisionOutcomeDenied, decisionSource(wire.DecisionSourceOwnRule)
			if r.Permit {
				out.Outcome = wire.DecisionOutcomePermitted
			}
			if r.Permit {
				if outcome, refused := p.metaHolderDecision(s, req.LegacyAction, req.LegacyResource); refused {
					return legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: outcome}}
				}
			}
			return out
		}
		out.hostBindingMismatch = out.hostBindingMismatch || mismatch
	}
	if out.hostBindingMismatch {
		return out
	}
	// No live rule of the program's own: an account-wide default may permit
	// (RIGHTS-R22).
	switch name, verdict := p.defaultFor(ctx, f, s, req.LegacyAction, req.LegacyResource); verdict {
	case defaultPermits:
		out.Outcome, out.Source, out.DefaultName = wire.DecisionOutcomePermitted, decisionSource(wire.DecisionSourceAccountDefault), name
	case defaultExcludesProgram:
		out.Source, out.DefaultName = decisionSource(wire.DecisionSourceDefaultExcluded), name
	}
	if outcome, refused := p.metaHolderDecision(s, req.LegacyAction, req.LegacyResource); refused {
		return legacyExplanation{DecisionExplanation: wire.DecisionExplanation{Outcome: outcome}}
	}
	return out
}
func (p *DecisionPolicy) SelectorSnapshotContext(ctx context.Context) (string, []wire.SelectorRuleRecord, error) {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return "", nil, errDecisionPolicyClosing
	}
	defer finish()
	f, revision, e := p.readDecisionAdmitted(ctx)
	if e != nil {
		return "", nil, e
	}
	out := make([]wire.SelectorRuleRecord, 0, len(f.SelectorRules))
	for _, r := range f.SelectorRules {
		out = append(out, p.publicSelectorRecord(f, r))
	}
	return revision, out, nil
}
func (p *DecisionPolicy) ReadSelectorRuleContext(ctx context.Context, subject wire.Subject, selection wire.PermissionSelection) wire.SelectorRuleRead {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return wire.SelectorRuleRead{Outcome: wire.RuleReadOutcomeUnavailable}
	}
	defer finish()
	s, e := NormalizeDecisionSubject(subject)
	if e != nil || p.Definitions == nil || !p.Definitions.ValidStoredSelection(selection) {
		return wire.SelectorRuleRead{Outcome: wire.RuleReadOutcomeInvalid}
	}
	f, revision, e := p.readDecisionAdmitted(ctx)
	if e != nil {
		return wire.SelectorRuleRead{Outcome: wire.RuleReadOutcomeUnavailable}
	}
	out := wire.SelectorRuleRead{Outcome: wire.RuleReadOutcomeUnknown, Revision: revision}
	for _, r := range f.SelectorRules {
		if p.sameSelector(r, s, selection, revision, true) {
			v := p.publicSelectorRecord(f, r)
			out.Record = &v
			out.Outcome = wire.RuleReadOutcomeFound
			if selectorExpired(r, p.now()) {
				out.Outcome = wire.RuleReadOutcomeExpired
			}
			break
		}
	}
	return out
}
func sortSelectorState(f *decisionFile) {
	slices.SortFunc(f.SelectorRules, func(a, b selectorRule) int { return strings.Compare(selectorRuleKey(a), selectorRuleKey(b)) })
	slices.SortFunc(f.BundleOrigins, func(a, b storedBundleOrigin) int { return strings.Compare(a.ID, b.ID) })
}

// The private persistence format remains canonical JSON. Decode rejects unknown
// fields and canonical re-encoding catches duplicates. Target documents remain
// owning-codec bytes, not state-file-defined schemas.
func encodeSelectorState(f decisionFile) ([]byte, error) {
	data, e := json.Marshal(f)
	if e != nil {
		return nil, errors.New("rights: selector state byte bound")
	}
	return data, nil
}

// blocksFirst is binding for a decision whose pin could not be saved or whose
// image could not be read now: only the path's Blocks and action errors
// decide, and everything else is unavailable.
func (b ruleSubjectBinding) blocksFirst() ruleSubjectBinding {
	if !b.pinUnsaved {
		return b
	}
	b.held, b.imageMoved, b.rule = true, true, b.caller
	return b
}
