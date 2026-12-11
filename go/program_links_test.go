//go:build windows || darwin || linux

package rights

import (
	"context"
	"encoding/json"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// linkedProgram makes dir/real/app.exe and dir/alias, a link to dir/real
// (a junction on Windows and a symbolic link on macOS and Linux), and
// returns the program at its real path and spelled through the link.
func linkedProgram(t *testing.T) (target, viaLink string) {
	t.Helper()
	dir := identity.CanonicalProgramPath(personfolders.TempDir(t))
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	target = filepath.Join(real, "app.exe")
	if err := os.WriteFile(target, []byte("app"), 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := folderLink(alias, real); err != nil {
		t.Skipf("this volume will not hold a folder link: %v", err)
	}
	return target, filepath.Join(alias, "app.exe")
}

// linkPolicy loads a decision policy that holds rules.
func linkPolicy(t *testing.T, rules ...decisionRule) *DecisionPolicy {
	t.Helper()
	data, err := json.Marshal(decisionFile{Profile: DecisionProfile, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(personfolders.TempDir(t), "decisions.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func linkRule(program string, permit bool) decisionRule {
	subject := wire.Subject{Account: "test-account", Program: program}
	return decisionRule{Subject: subject, Action: decisionAction, Resource: "content", Permit: permit,
		SetBy: subject, SetAt: stamp(time.Now())}
}

// Ruling 2026-12-06 program-key-links: a permit matches only by the
// identity that refuses links, on both sides.
func TestAPermitDoesNotReachACallerThroughALink(t *testing.T) {
	target, viaLink := linkedProgram(t)
	p := linkPolicy(t, linkRule(target, true))
	caller := wire.Subject{Account: "test-account", Program: viaLink}
	if d := p.Decide(caller, decisionAction, "content"); d.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("a permit on the target, caller through a link: %v, want not_granted", d.Outcome)
	}
}

// The stored rule's path never follows a link.
func TestADenyStoredThroughALinkDoesNotReachTheTarget(t *testing.T) {
	target, viaLink := linkedProgram(t)
	p := linkPolicy(t, linkRule(viaLink, false))
	caller := wire.Subject{Account: "test-account", Program: target}
	if d := p.Decide(caller, decisionAction, "content"); d.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("a deny stored through a link, caller at the target: %v, want not_granted", d.Outcome)
	}
}

// A deny follows the caller's links, so a link does not escape it. The
// permit names the caller's own spelling, since one file holds one rule per
// spelling; the deny on the link's target still prevails.
func TestADenyReachesACallerThroughALink(t *testing.T) {
	target, viaLink := linkedProgram(t)
	p := linkPolicy(t, linkRule(viaLink, true), linkRule(target, false))
	caller := wire.Subject{Account: "test-account", Program: viaLink}
	if d := p.Decide(caller, decisionAction, "content"); d.Outcome != wire.DecisionOutcomeDenied {
		t.Fatalf("a permit and a deny on the target, caller through a link: %v, want denied", d.Outcome)
	}
}

// A typed selector deny follows the caller's links too: a selector permit
// under the link spelling and a deny at the link's target read denied, both
// for the typed decision and for the legacy action it is equivalent to.
func TestASelectorDenyReachesACallerThroughALink(t *testing.T) {
	target, viaLink := linkedProgram(t)
	p, actor := testSelectorPolicy(t)
	selection := testSelection(selectorUse, "alpha")
	caller := wire.Subject{Account: actor.Account, Program: viaLink}
	for _, r := range []wire.SelectorRule{
		{Subject: caller, Selection: selection, Permit: true},
		{Subject: wire.Subject{Account: actor.Account, Program: target}, Selection: selection, Permit: false},
	} {
		edit, err := p.SetSelectorRuleContext(context.Background(), selectorRevision(t, p), r, RuleEdit{By: actor}, func() error { return nil })
		if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatal(edit, err)
		}
	}
	f, rev, err := p.readDecision()
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := p.typedDecision(f, rev, caller, selection.Permission, testTarget("alpha"), false, time.Now()); !ok || got != wire.DecisionOutcomeDenied {
		t.Fatalf("typed decision through a link: %v %v, want denied", got, ok)
	}
	if d := p.Decide(caller, selectorUse, "name:alpha"); d.Outcome != wire.DecisionOutcomeDenied {
		t.Fatalf("legacy decision through a link: %v, want denied", d.Outcome)
	}
}
