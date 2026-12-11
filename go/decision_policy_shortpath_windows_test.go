//go:build windows

package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"golang.org/x/sys/windows"
)

// shortAlias returns the short DOS 8.3 spelling of an existing path, and
// false when the filesystem gives it no alias distinct from path itself.
func shortAlias(t *testing.T, path string) (string, bool) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 || n >= uint32(len(buf)) {
		t.Fatal("short path exceeds buffer")
	}
	short := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(short, path) {
		return "", false
	}
	return short, true
}

func TestEnsureRulesExactRefusesStateWhoseDecodingChangesAStoredRow(t *testing.T) {
	p := removalTestPolicy(t)
	panel := subject(t)
	dir := filepath.Join(personfolders.TempDir(t), "rule program")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(dir, "subject.exe")
	if err := os.WriteFile(long, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	short, ok := shortAlias(t, long)
	if !ok {
		t.Skip("filesystem has no distinct DOS alias for this file")
	}
	before, err := json.Marshal(decisionFile{Profile: DecisionProfile, Rules: []decisionRule{{
		Subject: wire.Subject{Account: panel.Account, Program: short},
		Action:  decisionAction, Resource: "app:earlier", SetBy: panel, SetAt: stamp(time.Now()), Why: "person",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.path, before, 0600); err != nil {
		t.Fatal(err)
	}
	decoded, err := p.decodeDecision(before)
	if err != nil || len(decoded.Rules) != 1 || decoded.Rules[0].Subject.Program == short {
		t.Fatalf("the saved fixture did not decode to a different spelling: %+v %v", decoded, err)
	}
	done, err := p.EnsureRules(t.Context(), []wire.PolicyRule{{
		Subject: panel, Action: decisionAction, Resource: "app:new", Permit: true,
	}}, RuleEdit{By: panel, Why: "automatic add", Exact: true}, func() error { return nil })
	after, readErr := os.ReadFile(p.path)
	if err == nil || readErr != nil || !slices.Equal(done, []bool{false}) || !bytes.Equal(before, after) {
		t.Fatalf("decoded rewrite was accepted: done %v err %v read %v", done, err, readErr)
	}
}

func TestPermitRetirementKeepsBlockWhenShortAndLongNamesMerge(t *testing.T) {
	p := removalTestPolicy(t)
	panel := subject(t)
	dir := filepath.Join(personfolders.TempDir(t), "rule program")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(dir, "subject.exe")
	if err := os.WriteFile(long, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	short, ok := shortAlias(t, long)
	if !ok {
		t.Skip("filesystem has no distinct DOS alias for this file")
	}
	at := stamp(time.Now())
	block := decisionRule{
		Subject: wire.Subject{Account: panel.Account, Program: short}, Action: decisionAction,
		Resource: "app:kept", SetBy: panel, SetAt: at, Why: "person blocked",
	}
	longPermit := block
	normalized, err := NormalizeDecisionSubject(wire.Subject{Account: panel.Account, Program: long})
	if err != nil {
		t.Fatal(err)
	}
	longPermit.Subject, longPermit.Permit, longPermit.Why = normalized, true, "fixture permit"
	retiring := longPermit
	retiring.Subject, retiring.Resource = panel, "app:retiring"
	rows := []decisionRule{block, longPermit, retiring}
	slices.SortFunc(rows, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
	before, err := json.Marshal(decisionFile{Profile: DecisionProfile, Rules: rows})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.path, before, 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigurePermitAdmission(decisionAction, func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error) {
		return func() error { return nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.InvalidateProviderPermitsContext(t.Context(), retiring.Resource); err != nil {
		t.Fatal(err)
	}
	after, _, err := p.readDecision()
	if err != nil || len(after.Rules) != 1 {
		t.Fatal(after, err)
	}
	block.Subject = longPermit.Subject
	if got := after.Rules[0]; got != block {
		t.Fatalf("the Block changed beyond its stored spelling: got %+v want %+v", got, block)
	}
}

// A rights rule names its subject's program by whatever spelling a client
// typed or a peer connection reported: a short DOS 8.3 alias when either was
// resolved that way. NormalizeDecisionSubject canonicalizes it
// (identity.CanonicalProgramPath), so a rule granted through one spelling of a
// file matches a decide naming the other, in both directions, while a
// different file that merely shares the real file's base name still does not
// (research/packaged-activation/SPACED-PATH-2026-09-22.md,
// CANONICAL-PATHS-2026-09-22.md).
func TestDecisionPolicyMatchesShortAndLongProgramSpellings(t *testing.T) {
	const account = "test-account"
	spaced := filepath.Join(personfolders.TempDir(t), "rule program")
	if err := os.Mkdir(spaced, 0o755); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(spaced, "subject.exe")
	if err := os.WriteFile(long, []byte("subject"), 0o755); err != nil {
		t.Fatal(err)
	}
	short, ok := shortAlias(t, long)
	if !ok {
		t.Skip("filesystem has no distinct DOS alias for this file")
	}
	lookalike := filepath.Join(personfolders.TempDir(t), "subject.exe")
	if err := os.WriteFile(lookalike, []byte("lookalike"), 0o755); err != nil {
		t.Fatal(err)
	}

	newPolicy := func(t *testing.T) *DecisionPolicy {
		t.Helper()
		p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("granted-short-decided-long", func(t *testing.T) {
		p := newPolicy(t)
		if err := p.Set(wire.Subject{Account: account, Program: short}, decisionAction, "content", true); err != nil {
			t.Fatal(err)
		}
		if d := p.Decide(wire.Subject{Account: account, Program: long}, decisionAction, "content"); d.Outcome != wire.DecisionOutcomePermitted {
			t.Fatalf("rule granted for the short alias %q: decide for the long path %q = %v, want permitted", short, long, d.Outcome)
		}
	})

	t.Run("granted-long-decided-short", func(t *testing.T) {
		p := newPolicy(t)
		if err := p.Set(wire.Subject{Account: account, Program: long}, decisionAction, "content", true); err != nil {
			t.Fatal(err)
		}
		if d := p.Decide(wire.Subject{Account: account, Program: short}, decisionAction, "content"); d.Outcome != wire.DecisionOutcomePermitted {
			t.Fatalf("rule granted for the long path %q: decide for the short alias %q = %v, want permitted", long, short, d.Outcome)
		}
		if d := p.Decide(wire.Subject{Account: account, Program: lookalike}, decisionAction, "content"); d.Outcome == wire.DecisionOutcomePermitted {
			t.Fatalf("rule granted for %q: decide for the lookalike file %q = permitted, want not_granted", long, lookalike)
		}
	})
}
