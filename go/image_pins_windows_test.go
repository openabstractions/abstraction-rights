//go:build oa_identitytest && windows

package rights

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// These tests run image pins through the production path of
// publisher_subjects_windows_test.go: a real child process at the program's
// path connects, identity binds it and reads its signature, and the policy
// decides from that peer with its real state file.

func (f *publisherFixture) pinOf(t *testing.T) (imagePin, bool) {
	t.Helper()
	return imagePinOf(f.stateFile(t), f.pathSubject(f.app))
}

func (f *publisherFixture) restart(t *testing.T) *bytes.Buffer {
	t.Helper()
	policy, err := LoadDecisionPolicy(f.state, []string{publisherAction})
	if err != nil {
		t.Fatal(err)
	}
	policy.OwnPublisher = f.policy.OwnPublisher
	var log bytes.Buffer
	policy.Logger = slog.New(slog.NewTextHandler(&log, nil))
	f.policy = policy
	return &log
}

func TestRewrittenUnsignedProgramLosesItsPermitsAndFirstUseAsks(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	first, second := f.builds["unsigned"], appBuild(t, "unsigned-2")
	install(t, f.app, first)
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.Set(path, publisherAction, "blocked", false); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the unsigned program the person allowed: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(first) || pin.Size != int64(len(first)) {
		t.Fatalf("pin %+v %v, want the running image", pin, ok)
	}
	stop()

	// A new image is written at the same path.
	install(t, f.app, second)
	// A check without a peer reads the path's permits off and saves nothing.
	if got := f.policy.Decide(path, publisherAction, "chat").Outcome; got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("peer-less decision for the rewritten file: %v", got)
	}
	if got := f.policy.Decide(path, publisherAction, "blocked").Outcome; got != wire.DecisionOutcomeDenied {
		t.Fatalf("the Block of the path for the rewritten file: %v", got)
	}
	peer, stop = connect(t, f.app)
	// not_granted is the outcome that asks the person.
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("the rewritten program at the allowed path: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the rewritten program escaped the Block: %s", got)
	}
	state := f.stateFile(t)
	if len(state.Rules) != 1 || state.Rules[0].Permit {
		t.Fatalf("the earlier image's permit left and the Block stayed: %+v", state.Rules)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("re-pin %+v %v", pin, ok)
	}
	// The person's Allow at first use holds for the new image.
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("after the person's Allow: %s", got)
	}
	stop()

	// A signed program put at the pinned path takes none of the unsigned
	// image's permits into its publisher subject; the Block moves with the
	// conversion.
	install(t, f.app, f.builds["1.0"])
	peer, _ = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("a signed program at the unsigned program's path: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the signed program escaped the Block: %s", got)
	}
	if _, ok := f.pinOf(t); ok {
		t.Fatal("a signed image kept the unsigned pin")
	}

	log, err := VerifyAuditLog(AuditPathFor(f.state))
	if err != nil {
		t.Fatal(err)
	}
	removed := false
	for _, e := range log.Entries {
		if e.Cause == AuditCauseImage && e.Change == "removed" {
			removed = true
		}
	}
	if !removed {
		t.Fatalf("no image re-pin in the audit: %+v", log.Entries)
	}
	if err := AuditMatchesState(AuditPathFor(f.state), f.state); err != nil {
		t.Fatalf("audit and state: %v", err)
	}
}

func TestUnchangedUnsignedProgramKeepsItsPermitsAcrossRestart(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first start: %s", got)
	}
	stop()
	before := f.stateFile(t)

	f.restart(t)
	peer, _ = connect(t, f.app)
	for i := 0; i < 2; i++ {
		if got := f.require(t, peer, "chat"); got != "permitted" {
			t.Fatalf("after a restart, check %d: %s", i, got)
		}
	}
	if got := f.policy.Decide(path, publisherAction, "chat").Outcome; got != wire.DecisionOutcomePermitted {
		t.Fatalf("peer-less decision with the pinned file in place: %v", got)
	}
	after := f.stateFile(t)
	if len(after.ImagePins) != 1 || after.ImagePins[0] != before.ImagePins[0] || len(after.Rules) != 1 {
		t.Fatalf("an unchanged image rewrote its pin or rules: %+v -> %+v", before, after)
	}
}

func TestPathPermitsFromBeforePinsArePinnedAtTheFirstProvenConnection(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	// A 0.9.1 state written before pins: a path permit and no pin.
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if state := f.stateFile(t); len(state.ImagePins) != 0 {
		t.Fatalf("an edit pinned without a proven image: %+v", state.ImagePins)
	}

	log := f.restart(t)
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the upgraded program's first connection: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(f.builds["unsigned"]) {
		t.Fatalf("migration pin %+v %v", pin, ok)
	}
	if !strings.Contains(log.String(), "pinned to its image") {
		t.Fatalf("no migration log line: %s", log.String())
	}
	stop()

	install(t, f.app, appBuild(t, "unsigned-2"))
	peer, _ = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("a rewritten program after the migration: %s", got)
	}
}

func TestSignedUpdateKeepsItsPermitsWithoutAPin(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("signed 1.0: %s", got)
	}
	stop()
	install(t, f.app, f.builds["1.1"])
	peer, _ = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("signed update 1.1: %s", got)
	}
	if state := f.stateFile(t); len(state.ImagePins) != 0 {
		t.Fatalf("a signed program was pinned: %+v", state.ImagePins)
	}
}
