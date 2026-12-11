package rights

import (
	"bytes"
	"context"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func TestBoxOwnDecisionNeedsProofAndTheExactOwnRow(t *testing.T) {
	const boxOwnResource = "app:opencode"
	const otherAction = "abstraction.facade/application.message_send"
	type boundProof struct{}
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "rights.json"), []string{boxOwnAction, otherAction})
	if err != nil {
		t.Fatal(err)
	}
	box := wire.Subject{Account: p.native.Account, Program: "box:opencode/0123456789abcdef"}
	sibling := wire.Subject{Account: box.Account, Program: "box:opencode/fedcba9876543210"}
	app := wire.Subject{Account: box.Account, Program: "box:opencode"}
	anotherApp := wire.Subject{Account: box.Account, Program: "box:other/0123456789abcdef"}
	proof := func(s wire.Subject) context.Context { return context.WithValue(t.Context(), boundProof{}, s) }
	if err := p.ConfigureBoxOwn([]BoxOwn{{App: "opencode", Proved: func(ctx context.Context, s wire.Subject) bool {
		return ctx.Value(boundProof{}) == s
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigureDefaults(box.Account, []AccountDefault{{Name: "generic", Action: otherAction, EveryResource: true}}, nil); err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	p.Logger = slog.New(slog.NewJSONHandler(&audit, nil))
	check := func(ctx context.Context, s wire.Subject, action, resource string, want wire.DecisionOutcome) {
		t.Helper()
		if got := p.DecideContext(ctx, s, action, resource); got.Outcome != want {
			t.Fatalf("%+v %s %s responded %+v, want %s", s, action, resource, got, want)
		}
	}
	check(t.Context(), box, boxOwnAction, boxOwnResource, wire.DecisionOutcomeNotGranted)
	check(proof(box), sibling, boxOwnAction, boxOwnResource, wire.DecisionOutcomeNotGranted)
	check(proof(app), app, boxOwnAction, boxOwnResource, wire.DecisionOutcomeNotGranted)
	check(proof(anotherApp), anotherApp, boxOwnAction, "app:other", wire.DecisionOutcomeNotGranted)
	check(proof(box), box, boxOwnAction, "app:other", wire.DecisionOutcomeNotGranted)
	check(proof(box), box, otherAction, boxOwnResource, wire.DecisionOutcomeNotGranted)
	check(proof(box), box, "example/unknown", boxOwnResource, wire.DecisionOutcomeUnknownAction)
	if audit.Len() != 0 {
		t.Fatalf("refused requests recorded a box-own decision: %s", audit.Bytes())
	}

	check(proof(box), box, boxOwnAction, boxOwnResource, wire.DecisionOutcomePermitted)
	if got := audit.String(); strings.Count(got, `"source":"box-own"`) != 1 ||
		!strings.Contains(got, `"outcome":"permitted"`) || !strings.Contains(got, `"resource":"app:opencode"`) {
		t.Fatalf("box-own audit %s", got)
	}
	if got := p.ExplainForContext(proof(box), box, boxOwnAction, boxOwnResource); got.Outcome != wire.DecisionOutcomeNotGranted ||
		got.Source == nil || *got.Source != wire.DecisionSourceNone {
		t.Fatalf("published explanation used native receiver evidence: %+v", got)
	}

	audit.Reset()
	for _, target := range []wire.Subject{box, app} {
		if err := p.Set(target, boxOwnAction, boxOwnResource, false); err != nil {
			t.Fatal(err)
		}
		check(proof(box), box, boxOwnAction, boxOwnResource, wire.DecisionOutcomeDenied)
		if err := p.Revoke(target, boxOwnAction, boxOwnResource); err != nil {
			t.Fatal(err)
		}
	}
	p.StateRequired = true
	if err := os.Rename(p.path, p.path+".away"); err != nil {
		t.Fatal(err)
	}
	check(proof(box), box, boxOwnAction, boxOwnResource, wire.DecisionOutcomeUnavailable)
	if strings.Contains(audit.String(), `"source":"box-own"`) {
		t.Fatalf("denied or unavailable requests recorded a box-own decision: %s", audit.Bytes())
	}
}

// Each compiled default is its configured app's own row, proved by that
// app's own callback: an unlisted app's boxes reach nothing, and an invalid
// or repeated app name configures nothing (RULING-2026-12-05-batch-2 7(c)).
func TestBoxOwnDecisionFollowsTheConfiguredApps(t *testing.T) {
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "rights.json"), []string{boxOwnAction})
	if err != nil {
		t.Fatal(err)
	}
	proved := func(context.Context, wire.Subject) bool { return true }
	refused := func(context.Context, wire.Subject) bool { return false }
	for _, invalid := range [][]BoxOwn{nil, {{App: "Not A Box App", Proved: proved}}, {{App: "example-app"}},
		{{App: "example-app", Proved: proved}, {App: "example-app", Proved: proved}}} {
		if err := p.ConfigureBoxOwn(invalid); err == nil {
			t.Fatalf("%+v configured the default", invalid)
		}
	}
	if err := p.ConfigureBoxOwn([]BoxOwn{{App: "example-app", Proved: proved}, {App: "another-app", Proved: refused}}); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigureBoxOwn([]BoxOwn{{App: "late-app", Proved: proved}}); err == nil {
		t.Fatal("a second configuration replaced the list")
	}
	if got := p.BoxOwnApplications(); len(got) != 2 || got[0] != "another-app" || got[1] != "example-app" {
		t.Fatalf("configured box applications = %q", got)
	}
	if got := p.CompiledDefaults(); len(got) != 2 || got[0].Resource != "app:another-app" || got[1].Resource != "app:example-app" || got[1].Action != boxOwnAction {
		t.Fatalf("compiled defaults = %+v", got)
	}
	unproved := wire.Subject{Account: p.native.Account, Program: "box:another-app/0123456789abcdef"}
	if got := p.DecideContext(t.Context(), unproved, boxOwnAction, "app:another-app"); got.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("another app's own proof did not decide its box: %+v", got)
	}
	box := wire.Subject{Account: p.native.Account, Program: "box:example-app/0123456789abcdef"}
	if got := p.DecideContext(t.Context(), box, boxOwnAction, "app:example-app"); got.Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("the configured app's box responded %+v", got)
	}
	other := wire.Subject{Account: box.Account, Program: "box:opencode/0123456789abcdef"}
	if got := p.DecideContext(t.Context(), other, boxOwnAction, "app:opencode"); got.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("another app's box responded %+v", got)
	}
}
