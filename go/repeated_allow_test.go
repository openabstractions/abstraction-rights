package rights

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// A repeated Allow by the person replaces the earlier rule whole: the new
// rule carries no Connect tag and no expiry the earlier one had. A new
// decision by the person stands by itself.
func TestRepeatedPersonAllowReplacesTheRuleWhole(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	path := filepath.Join(personfolders.TempDir(t), "decisions.json")
	p := defaultsPolicy(t, path, s)
	admit := func() error { return nil }
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	if _, err := p.WriteConnectRules(t.Context(), "editor", strings.Repeat("a", 48), []wire.PolicyRule{notify}, []ConnectProgram{{Path: s.Program}}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	stored := func() decisionRule {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f decisionFile
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		for _, r := range f.Rules {
			if r.Action == testNotifyAction && r.Resource == ResourceAccount {
				return r
			}
		}
		t.Fatal("no rule")
		return decisionRule{}
	}
	if r := stored(); r.Connect == "" {
		t.Fatalf("the Connect rule has no tag: %+v", r)
	}
	allow := true
	answer := func(ttl time.Duration) {
		t.Helper()
		edit, err := p.ChangeRule(p.ReadRule(s, testNotifyAction, ResourceAccount).Revision, s, testNotifyAction, ResourceAccount,
			RuleEdit{Permit: &allow, By: panel, Why: "person", TTL: ttl}, admit)
		if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatalf("allow: %+v %v", edit, err)
		}
	}
	answer(time.Hour)
	if r := stored(); r.Connect != "" || r.ConnectSlot != 0 || r.Expires == "" || r.Why != "person" {
		t.Fatalf("the Allow kept the Connect tag: %+v", r)
	}
	answer(0)
	if r := stored(); r.Expires != "" || !r.Permit {
		t.Fatalf("the Allow kept the earlier expiry: %+v", r)
	}
	// A repeated Allow with a lifetime over a permanent one sets the expiry.
	before := stored()
	answer(time.Hour)
	if r := stored(); r.Expires == "" || !r.Permit || r == before {
		t.Fatalf("the Allow with a lifetime was not written: %+v", r)
	}
}
