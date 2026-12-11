package rights

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// countedAudit counts audited edits: every edit that changes the policy file
// is audited once before it commits.
type countedAudit struct {
	AuditLog
	mu sync.Mutex
	n  int
}

func (a *countedAudit) Append(ctx context.Context, head *AuditHead, state string, changes []AuditChange) (AuditHead, error) {
	a.mu.Lock()
	a.n++
	a.mu.Unlock()
	return a.AuditLog.Append(ctx, head, state, changes)
}

// countWrites counts the policy's writes from now on.
func countWrites(t *testing.T, p *DecisionPolicy) func() int {
	t.Helper()
	if p.Audit == nil {
		t.Fatal("the policy has no audit log")
	}
	a := &countedAudit{AuditLog: p.Audit}
	p.Audit = a
	return func() int { a.mu.Lock(); defer a.mu.Unlock(); return a.n }
}

func TestRegisterActionsWritesOnce(t *testing.T) {
	f := newMetaFixture(t)
	writes := countWrites(t, f.p)
	actions := []string{"example/a", "example/b", "example/c", "example/a"}
	if err := f.p.RegisterActions(actions); err != nil {
		t.Fatal(err)
	}
	if n := writes(); n != 1 {
		t.Fatalf("registering %d actions wrote the policy %d times", len(actions), n)
	}
	catalogue, err := f.p.Catalogue()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range actions {
		if !slices.Contains(catalogue, a) {
			t.Fatalf("%s missing from %v", a, catalogue)
		}
	}
	// Registered actions write nothing again.
	if err := f.p.RegisterActions(actions); err != nil {
		t.Fatal(err)
	}
	if n := writes(); n != 1 {
		t.Fatalf("re-registering wrote the policy: %d writes", n)
	}
	if err := f.p.RegisterActions([]string{"example/d", "not an action"}); err == nil {
		t.Fatal("an invalid action name was accepted")
	}
}

func TestRegisterActionsStopsAtFullCatalogue(t *testing.T) {
	f := newMetaFixture(t)
	catalogue, err := f.p.Catalogue()
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for i := len(catalogue); i < MaxDecisionActions+2; i++ {
		actions = append(actions, fmt.Sprintf("example/a%03d", i))
	}
	if err := f.p.RegisterActions(actions); !errors.Is(err, ErrCatalogueFull) {
		t.Fatalf("overfull registration: %v", err)
	}
	if catalogue, err = f.p.Catalogue(); err != nil || len(catalogue) != MaxDecisionActions {
		t.Fatalf("catalogue after a full registration holds %d: %v", len(catalogue), err)
	}
}

func TestInstallationActionNamesReserveTheirSlotsBeforeRegistration(t *testing.T) {
	f := newMetaFixture(t)
	const installation = "example/compiled"
	accepted, refused := f.p.ConfigureInstallationActions([]string{installation})
	if len(accepted) != 1 || accepted[0] != installation || len(refused) != 0 {
		t.Fatalf("reserve the installation action: %v, %v", accepted, refused)
	}
	snapshot, err := f.p.OperatorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	edit, err := f.p.EditAction(snapshot.Revision, installation, true, f.panel, func() error { return nil })
	if err != nil || edit.Outcome != wire.ActionEditOutcomeInvalid {
		t.Fatalf("an operator registration could occupy an installation slot: %+v, %v", edit, err)
	}
	catalogue, err := f.p.Catalogue()
	if err != nil {
		t.Fatal(err)
	}
	actions := make([]string, MaxDecisionActions-len(catalogue))
	for i := range actions {
		actions[i] = fmt.Sprintf("example/app%02d", i)
	}
	if err := f.p.RegisterActions(actions); !errors.Is(err, ErrCatalogueFull) {
		t.Fatalf("app registration used the reserved slot: %v", err)
	}
	if err := f.p.RegisterAction(installation); err != nil {
		t.Fatalf("register in the reserved slot: %v", err)
	}
	catalogue, err = f.p.Catalogue()
	if err != nil || len(catalogue) != MaxDecisionActions || !slices.Contains(catalogue, installation) ||
		slices.Contains(catalogue, actions[len(actions)-1]) {
		t.Fatalf("registered catalogue: %v, %v", catalogue, err)
	}
}
