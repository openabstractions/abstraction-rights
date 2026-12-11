package rights

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// RuleWrite is one rule an edit wrote from another rule, both as they stand
// after the edit. Source and Written are their digests (RuleDigest);
// Subject, Action and Resource name the written rule and From the source
// rule's resource and FromSubject its subject. Label is a carry's label.
// Move marks a moved or copied rule.
type RuleWrite struct {
	Label    string
	Move     bool
	Source   string
	Written  string
	Subject  wire.Subject
	Action   string
	Resource string
	From     string
	// FromSubject is the source rule's subject.
	FromSubject wire.Subject
}

// ruleWrite is the write of written from source.
func ruleWrite(label string, move bool, source, written decisionRule) RuleWrite {
	return RuleWrite{Label: label, Move: move, Source: ruleDigest(source), Written: ruleDigest(written),
		Subject: written.Subject, Action: written.Action, Resource: written.Resource, From: source.Resource, FromSubject: source.Subject}
}

// RuleWriteObserver receives the rules one carry, subject move or
// installation move writes from other rules. It runs inside the save, after
// the new state is computed and before it replaces the file; an error aborts
// the edit.
type RuleWriteObserver func(context.Context, []RuleWrite) error

type ruleWriteObserverSlot struct{ fn RuleWriteObserver }

// ObserveRuleWrites sets the policy's one observer of rules written from
// other rules. Nil removes it.
func (p *DecisionPolicy) ObserveRuleWrites(fn RuleWriteObserver) {
	p.ruleWrites.Store(&ruleWriteObserverSlot{fn: fn})
}

// observeRuleWrites hands writes to the observer, if one is set.
func (p *DecisionPolicy) observeRuleWrites(ctx context.Context, writes []RuleWrite) error {
	slot := p.ruleWrites.Load()
	if slot == nil || slot.fn == nil || len(writes) == 0 {
		return nil
	}
	return slot.fn(ctx, writes)
}

// ruleDigest is the canonical digest of a stored rule, its setter, time and
// reason included.
func ruleDigest(r decisionRule) string {
	data, _ := json.Marshal(r)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// RuleDigest is the canonical digest of the live rule that decides subject's
// action on resource. found is false when no rule does; err is set when the
// state cannot be read or ctx has ended, and then nothing is known.
func (p *DecisionPolicy) RuleDigest(ctx context.Context, subject wire.Subject, action, resource string) (digest string, found bool, err error) {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return "", false, errors.New("rights: the policy is closed")
	}
	defer finish()
	s, err := NormalizeDecisionSubject(subject)
	if err != nil {
		return "", false, nil
	}
	if !ValidDecisionQuery(action, resource) {
		return "", false, nil
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	f, revision, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return "", false, err
	}
	r, found := decidingRule(f.Rules, s, action, resource, p.now(), p.decisionKeys(revision, s.Program))
	if !found {
		return "", false, nil
	}
	return ruleDigest(r), true, nil
}

// carriedRule is one rule a carry wrote, with the rule it came from.
type carriedRule struct {
	label           string
	source, written decisionRule
}

// carryWrites are the writes of carried, each rule looked up again through
// after, which gives a rule's stored form once the edit is done.
func carryWrites(carried []carriedRule, after func(decisionRule) (decisionRule, bool)) []RuleWrite {
	var out []RuleWrite
	for _, c := range carried {
		source, okSource := after(c.source)
		written, okWritten := after(c.written)
		if okSource && okWritten {
			out = append(out, ruleWrite(c.label, false, source, written))
		}
	}
	return out
}

// storedRules gives the rule f stores under a rule's key.
func storedRules(f decisionFile) func(decisionRule) (decisionRule, bool) {
	byKey := make(map[string]decisionRule, len(f.Rules))
	for _, r := range f.Rules {
		byKey[ruleKey(r)] = r
	}
	return func(r decisionRule) (decisionRule, bool) {
		got, ok := byKey[ruleKey(r)]
		return got, ok
	}
}

// Folder is the folder that holds the policy's state file, or "" for a
// policy without one.
func (p *DecisionPolicy) Folder() string {
	if p == nil || p.path == "" {
		return ""
	}
	return filepath.Dir(p.path)
}
