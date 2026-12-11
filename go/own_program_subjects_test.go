package rights

import (
	"path/filepath"
	"slices"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// Only the operator's installed rules return to its path: a rule granted to
// the publisher for another action stays there, and a typed rule of an
// installed action returns too.
func TestReturnOwnRulesCopiesOnlyTheOperatorsInstalledRules(t *testing.T) {
	const manage, other = "example.service/manage", "example.service/other"
	actor := wire.Subject{Account: "account", Program: filepath.Join(t.TempDir(), "runtime.exe")}
	panel := wire.Subject{Account: "account", Program: filepath.Join(t.TempDir(), "panel.exe")}
	publisher := wire.Subject{Account: "account", Program: testPublisher}
	var f decisionFile
	bindPublisher(&f, panel, publisher.Program, "2026-12-01T00:00:00.000Z")
	f.Rules = []decisionRule{
		{Subject: publisher, Action: manage, Resource: "account", Permit: true, SetBy: actor},
		{Subject: publisher, Action: other, Resource: "account", Permit: true, SetBy: actor},
	}
	blocked := []string{"app:moved-block", "app:path-block"}
	f.Rules = append(f.Rules,
		decisionRule{Subject: publisher, Action: other, Resource: blocked[0], SetBy: actor},
		decisionRule{Subject: panel, Action: other, Resource: blocked[0], Permit: true, SetBy: actor},
		decisionRule{Subject: publisher, Action: other, Resource: blocked[1], Permit: true, SetBy: actor},
		decisionRule{Subject: panel, Action: other, Resource: blocked[1], SetBy: actor})
	f.SelectorRules = []selectorRule{
		{Subject: publisher, Selection: testSelection(manage, ""), Permit: true, SetBy: actor},
		{Subject: publisher, Selection: testSelection(other, ""), Permit: true, SetBy: actor},
	}
	installed := []wire.PolicyRule{{Subject: panel, Action: manage, Resource: "account", Permit: true}}
	if !returnOwnRules(&f, panel, installed, func(_, resource string) bool { return slices.Contains(blocked, resource) }) {
		t.Fatal("nothing returned")
	}
	rules := map[string]bool{}
	denied := 0
	for _, r := range f.Rules {
		if slices.Contains(blocked, r.Resource) {
			if r.Subject == panel && r.Permit {
				t.Errorf("a permit stands over the Block on %s", r.Resource)
			} else if r.Subject == panel {
				denied++
			}
			continue
		}
		rules[r.Subject.Program+" "+r.Action] = true
	}
	if denied != len(blocked) {
		t.Errorf("%d Blocks on the Panel's path, want %d", denied, len(blocked))
	}
	typed := map[string]bool{}
	for _, r := range f.SelectorRules {
		typed[r.Subject.Program+" "+r.Selection.Permission.Action] = true
	}
	for _, want := range []string{panel.Program + " " + manage, publisher.Program + " " + manage, publisher.Program + " " + other} {
		if !rules[want] || !typed[want] {
			t.Fatalf("missing %q: rules %v typed %v", want, rules, typed)
		}
	}
	if rules[panel.Program+" "+other] || typed[panel.Program+" "+other] {
		t.Fatalf("the publisher's other rule reached the Panel: rules %v typed %v", rules, typed)
	}
	if f.PublisherBindings != nil {
		t.Fatalf("binding kept: %+v", f.PublisherBindings)
	}
}
