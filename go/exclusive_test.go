package rights

import (
	"errors"
	"path/filepath"
	"runtime"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// An exclusive action's resource is held by one subject: a second subject's
// permit is refused, a block is not, and removing the holder's permit frees
// the resource for the next subject.
func TestExclusivePermitHasOneHolder(t *testing.T) {
	const action = "abstraction.facade/application.receive"
	definitions, err := NewDefinitionCatalog([]wire.PermissionDefinition{{
		Action: action, OwnerContract: "abstraction.facade/applications@2", Operations: []string{"abstraction.facade/applications@2#Register"},
		ResourceProfile: LegacyExactResourceProfile, ResourceType: "string", EnforcedBy: []string{"abstraction.facade/applications@2"},
		Disclosure: "Receive", Lifecycle: "One name", FirstUse: wire.PermissionFirstUseExact, Served: true,
	}}, map[string]func(string) bool{LegacyExactResourceProfile: func(string) bool { return true }}, WithExclusiveActions(action))
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadDecisionPolicyWithDefinitions(filepath.Join(t.TempDir(), "policy.json"), []string{action}, definitions)
	if err != nil {
		t.Fatal(err)
	}
	program := func(name string) string {
		if runtime.GOOS == "windows" {
			return `C:\apps\` + name
		}
		return "/apps/" + name
	}
	first := wire.Subject{Account: "u", Program: program("first.exe")}
	second := wire.Subject{Account: "u", Program: program("second.exe")}
	other := wire.Subject{Account: "v", Program: program("second.exe")}
	if err := p.Set(first, action, "app:notes", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(second, action, "app:notes", true); !errors.Is(err, ErrExclusiveHeld) {
		t.Fatalf("a second holder: %v", err)
	}
	if err := p.Set(second, action, "app:notes", false); err != nil {
		t.Fatalf("a block on a held name: %v", err)
	}
	if err := p.Set(other, action, "app:notes", true); err != nil {
		t.Fatalf("another account's name: %v", err)
	}
	if holder, held, err := p.ExclusiveHolder(t.Context(), "u", action, "app:notes"); err != nil || !held || holder != first {
		t.Fatalf("holder %v %v %v", holder, held, err)
	}
	if err := p.Revoke(first, action, "app:notes"); err != nil {
		t.Fatal(err)
	}
	if err := p.Revoke(second, action, "app:notes"); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(second, action, "app:notes", true); err != nil {
		t.Fatalf("a freed name: %v", err)
	}
}
