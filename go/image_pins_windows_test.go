//go:build oa_identitytest && windows

package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/trustedpath"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// These tests run image pins through the production path of
// publisher_subjects_windows_test.go: a real child process at the program's
// path connects, identity binds it and reads its signature, and the policy
// decides from that peer with its real state file.

func (f *publisherFixture) pinOf(t *testing.T) (imagePin, bool) {
	t.Helper()
	// The flights a decision started end before the state is read.
	f.policy.waitPinFlights()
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

// A signature that could not be read is not "no signature": a live decision
// is unavailable and edits nothing, and the start leaves the pin for the
// next start.
func TestUnreadableSignatureKeepsPinAndEditsNothing(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	first := f.builds["unsigned"]
	install(t, f.app, first)
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	stop()
	// The flights a decision started end before the state is read.
	f.policy.waitPinFlights()
	before := f.stateFile(t)

	install(t, f.app, appBuild(t, "unsigned-unreadable"))
	saved := verifyHeldImage
	verifyHeldImage = func(*os.File, *identity.Options) (identity.Code, identity.Proof, error) {
		return identity.Code{}, identity.ProofInvalid, errors.New("signature could not be read")
	}
	t.Cleanup(func() { verifyHeldImage = saved })

	if got := f.policy.Decide(path, publisherAction, "chat").Outcome; got != wire.DecisionOutcomeUnavailable {
		t.Fatalf("live decision with an unreadable signature: %v", got)
	}
	after := f.stateFile(t)
	if len(after.Rules) != len(before.Rules) || len(after.ImagePins) != 1 || after.ImagePins[0] != before.ImagePins[0] {
		t.Fatalf("a live decision edited state on unreadable evidence: %+v -> %+v", before, after)
	}
	settled, err := f.policy.SettleOwnProgramImage(context.Background(), path)
	if err != nil || settled {
		t.Fatalf("settlement on an unreadable signature = %v, %v", settled, err)
	}
	if after = f.stateFile(t); len(after.Rules) != len(before.Rules) || len(after.ImagePins) != 1 || after.ImagePins[0] != before.ImagePins[0] {
		t.Fatalf("start settlement edited state on unreadable evidence: %+v -> %+v", before, after)
	}
}

func TestRewrittenUnsignedProgramAsksAndKeepsItsPermitsStored(t *testing.T) {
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

	install(t, f.app, second)
	peer, stop = connect(t, f.app)
	defer stop()
	var asked int
	f.policy.AskChangedProgram = func(_ context.Context, subject wire.Subject, approved string, now AppImage) bool {
		asked++
		if subject != path || approved != buildHash(first) || now.Digest != buildHash(second) || now.Size != int64(len(second)) {
			t.Fatalf("asked = %+v %s %+v", subject, approved, now)
		}
		return true
	}
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("the rewritten program at the allowed path: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the rewritten program escaped the Block: %s", got)
	}
	if asked == 0 {
		t.Fatal("the changed image asked nothing")
	}
	state := f.stateFile(t)
	if len(state.Rules) != 2 || state.Rules[0].Permit && state.Rules[1].Permit {
		t.Fatalf("Ask did not keep the permit stored and the Block: %+v", state.Rules)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(first) {
		t.Fatalf("Ask moved the pin: %+v %v", pin, ok)
	}
	if err := AuditMatchesState(AuditPathFor(f.state), f.state); err != nil {
		t.Fatalf("audit and state: %v", err)
	}
}

// A changed unsigned image in a user folder asks once and keeps the stored
// permits switched off; Allow moves the pin to the new digest and restores
// them, across a restart too.
func TestNewImageInUserFolderAsksOnceAndAllowRestores(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	first, second := f.builds["unsigned"], appBuild(t, "unsigned-allow-2")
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
		t.Fatalf("first image: %s", got)
	}
	stop()
	approvedPin, _ := f.pinOf(t)

	install(t, f.app, second)
	var asked []string
	f.policy.AskChangedProgram = func(_ context.Context, subject wire.Subject, approved string, now AppImage) bool {
		asked = append(asked, subject.Program+"\x00"+approved+"\x00"+now.Digest)
		return true
	}
	peer, stop = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("the changed program asked nothing: %s", got)
	}
	if len(asked) == 0 || asked[0] != path.Program+"\x00"+buildHash(first)+"\x00"+buildHash(second) {
		t.Fatalf("changed-program questions = %v", asked)
	}
	if pin, ok := f.pinOf(t); !ok || pin != approvedPin {
		t.Fatalf("Ask moved the pin: %+v -> %+v", approvedPin, pin)
	}
	if state := f.stateFile(t); len(state.Rules) != 2 || state.Rules[0].Permit && state.Rules[1].Permit {
		t.Fatalf("Ask changed the stored rules: %+v", state.Rules)
	}
	moved := make(chan string, 1)
	f.policy.PinMoved = func(subject wire.Subject, image string) {
		if subject.Program == path.Program {
			moved <- image
		}
	}
	if changed, err := f.policy.ResolveChangedProgram(context.Background(), path, buildHash(first), buildHash(second)); err != nil || !changed {
		t.Fatalf("Allow = %v, %v", changed, err)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) || pin.Size != int64(len(second)) {
		t.Fatalf("Allow did not move the pin: %+v %v", pin, ok)
	}
	// The enrollment's follower learns the pin that holds after the move.
	if image := <-moved; image != buildHash(second) {
		t.Fatalf("PinMoved named %s, want the new image", image)
	}
	f.policy.PinMoved = nil
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("after Allow: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("after Allow Block: %s", got)
	}
	stop()

	f.restart(t)
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("after Allow and restart: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("after Allow and restart Block: %s", got)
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
	// The flights a decision started end before the state is read.
	f.policy.waitPinFlights()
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

// A new unsigned image in an administrators-only folder continues: the pin
// moves in one audited edit and every permit and Block stays.
func TestNewImageInAdministratorsOnlyFolderKeepsEveryRule(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.Set(path, publisherAction, "blocked", false); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("first image Block: %s", got)
	}
	stop()

	saved := appTrustedExecutable
	appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
		if samePathName(program, f.app) {
			return nil
		}
		return saved(program, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })

	second := appBuild(t, "unsigned-admin-only-2")
	install(t, f.app, second)
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the administrators-only update lost its permit: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the administrators-only update lifted its Block: %s", got)
	}
	state := f.stateFile(t)
	if len(state.Rules) != 2 || !state.Rules[0].Permit && !state.Rules[1].Permit {
		t.Fatalf("rules after the continuing update: %+v", state.Rules)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("the pin did not move to the new image: %+v %v", pin, ok)
	}
	if err := AuditMatchesState(AuditPathFor(f.state), f.state); err != nil {
		t.Fatal(err)
	}
}

// Unsigned, then signed, then unsigned again in an administrators-only
// folder: the same permits and Block decide at every step, the pin kept for a
// signed image harms nothing, and the last unsigned program reads the
// publisher's rules by its binding.
func TestUnsignedSignedUnsignedInAdministratorsOnlyFolder(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.Set(path, publisherAction, "blocked", false); err != nil {
		t.Fatal(err)
	}
	saved := appTrustedExecutable
	appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
		if samePathName(program, f.app) {
			return nil
		}
		return saved(program, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })

	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("unsigned first image: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("unsigned first Block: %s", got)
	}
	stop()

	install(t, f.app, f.builds["1.0"])
	peer, stop = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("signed release lost the permit: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("signed release lifted the Block: %s", got)
	}
	stop()
	afterSigned := f.stateFile(t)
	if len(afterSigned.PublisherBindings) == 0 {
		t.Fatal("the signed release recorded no publisher binding")
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(f.builds["1.0"]) {
		t.Fatalf("the pin kept for the signed image: %+v %v", pin, ok)
	}

	unsignedAgain := appBuild(t, "unsigned-third")
	install(t, f.app, unsignedAgain)
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("unsigned after signed lost the publisher's permit: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("unsigned after signed lost the publisher's Block: %s", got)
	}
	after := f.stateFile(t)
	if len(after.PublisherBindings) == 0 {
		t.Fatal("the publisher binding was lost")
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(unsignedAgain) {
		t.Fatalf("the pin after unsigned again: %+v %v", pin, ok)
	}
}

// A pin changed between the check and the locked edit is not overwritten on
// the old answer.
func TestPinChangedBetweenCheckAndEditEndsWithoutChange(t *testing.T) {
	t.Run("saveImagePin", func(t *testing.T) {
		f := newPublisherFixture(t)
		f.restart(t)
		install(t, f.app, f.builds["unsigned"])
		path := f.pathSubject(f.app)
		if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
			t.Fatal(err)
		}
		peer, stop := connect(t, f.app)
		if got := f.require(t, peer, "chat"); got != "permitted" {
			t.Fatalf("first image: %s", got)
		}
		stop()
		// The first image's pin is written before the race is staged.
		f.policy.waitPinFlights()
		saved := appTrustedExecutable
		appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
			if samePathName(program, f.app) {
				return nil
			}
			return saved(program, owners)
		}
		t.Cleanup(func() { appTrustedExecutable = saved })

		second := appBuild(t, "unsigned-race-2")
		install(t, f.app, second)
		var once sync.Once
		changed := imagePin{Image: strings.Repeat("c", 64), Size: 99}
		imagePinBeforeEdit = func() {
			once.Do(func() {
				current, ok := imagePinOf(f.stateFile(t), path)
				if !ok {
					t.Fatal("no pin before the edit")
				}
				changed.Account, changed.Program, changed.At = current.Account, current.Program, stamp(time.Now())
				if f.policy.saveImagePin(context.Background(), path, imageObservation{image: programImage{digest: changed.Image, size: changed.Size}, unsigned: true}, true, current, f.policy.changeContext) != imagePinSaved {
					t.Fatal("the intervening pin was not saved")
				}
			})
		}
		t.Cleanup(func() { imagePinBeforeEdit = nil })

		peer, stop = connect(t, f.app)
		defer stop()
		if got := f.require(t, peer, "chat"); got == "permitted" {
			t.Fatal("a permit decided from the stale pin")
		}
		if pin, ok := f.pinOf(t); !ok || pin.Image != changed.Image || pin.Size != changed.Size {
			t.Fatalf("the old answer overwrote the changed pin: %+v %v", pin, ok)
		}
	})

	t.Run("SettleOwnProgramImage", func(t *testing.T) {
		f := newPublisherFixture(t)
		f.restart(t)
		install(t, f.app, f.builds["unsigned"])
		path := f.pathSubject(f.app)
		if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
			t.Fatal(err)
		}
		peer, stop := connect(t, f.app)
		if got := f.require(t, peer, "chat"); got != "permitted" {
			t.Fatalf("first image: %s", got)
		}
		stop()
		// The first image's pin is written before the race is staged.
		f.policy.waitPinFlights()
		saved := appTrustedExecutable
		appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
			if samePathName(program, f.app) {
				return nil
			}
			return saved(program, owners)
		}
		t.Cleanup(func() { appTrustedExecutable = saved })

		second := appBuild(t, "unsigned-settle-race-2")
		install(t, f.app, second)
		var once sync.Once
		changed := imagePin{Image: strings.Repeat("d", 64), Size: 88}
		imagePinBeforeEdit = func() {
			once.Do(func() {
				current, ok := imagePinOf(f.stateFile(t), path)
				if !ok {
					t.Fatal("no pin before the settlement")
				}
				changed.Account, changed.Program, changed.At = current.Account, current.Program, stamp(time.Now())
				if f.policy.saveImagePin(context.Background(), path, imageObservation{image: programImage{digest: changed.Image, size: changed.Size}, unsigned: true}, true, current, f.policy.changeContext) != imagePinSaved {
					t.Fatal("the intervening pin was not saved")
				}
			})
		}
		t.Cleanup(func() { imagePinBeforeEdit = nil })

		settled, err := f.policy.SettleOwnProgramImage(context.Background(), path)
		if err != nil || settled {
			t.Fatalf("settlement on a stale pin = %v, %v", settled, err)
		}
		if pin, ok := f.pinOf(t); !ok || pin.Image != changed.Image || pin.Size != changed.Size {
			t.Fatalf("the old answer overwrote the changed pin: %+v %v", pin, ok)
		}
	})
}

// SettleOwnProgramImage reads the publisher of the file itself, so a file
// signed by another publisher asks even in an administrators-only folder.
func TestSettleOwnProgramImageForeignPublisherAsksInAdministratorsOnlyFolder(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	saved := appTrustedExecutable
	appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
		if samePathName(program, f.app) {
			return nil
		}
		return saved(program, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })

	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("unsigned image: %s", got)
	}
	stop()
	install(t, f.app, f.builds["1.0"])
	peer, stop = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first publisher: %s", got)
	}
	stop()
	if len(f.stateFile(t).PublisherBindings) == 0 {
		t.Fatal("no publisher binding before the foreign publisher")
	}

	before, ok := f.pinOf(t)
	if !ok {
		t.Fatal("no pin before the foreign publisher")
	}
	asked := false
	f.policy.AskChangedProgram = func(_ context.Context, subject wire.Subject, approved string, now AppImage) bool {
		asked = subject == path && approved == before.Image && now.Digest != before.Image
		return asked
	}
	install(t, f.app, f.builds["other"])
	settled, err := f.policy.SettleOwnProgramImage(context.Background(), path)
	if err != nil || settled {
		t.Fatalf("settlement on a foreign publisher = %v, %v", settled, err)
	}
	if !asked {
		t.Fatal("settlement did not ask about the foreign publisher")
	}
	if pin, ok := f.pinOf(t); !ok || pin != before {
		t.Fatalf("settlement changed the pin on Ask: %+v -> %+v", before, pin)
	}
	if state := f.stateFile(t); len(state.Rules) != 1 || !state.Rules[0].Permit {
		t.Fatalf("settlement removed the permit on Ask: %+v", state.Rules)
	}
}

// The start's settlement of one of OA's own programs also keeps every rule
// when the new image continues in an administrators-only folder.
func TestSettleOwnProgramImageContinuesInAdministratorsOnlyFolder(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.Set(path, publisherAction, "blocked", false); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	stop()

	saved := appTrustedExecutable
	appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
		if samePathName(program, f.app) {
			return nil
		}
		return saved(program, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })

	second := appBuild(t, "unsigned-settled-2")
	install(t, f.app, second)
	settled, err := f.policy.SettleOwnProgramImage(context.Background(), path)
	if err != nil || !settled {
		t.Fatalf("SettleOwnProgramImage = %v, %v", settled, err)
	}
	state := f.stateFile(t)
	if len(state.Rules) != 2 {
		t.Fatalf("rules after settlement: %+v", state.Rules)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("the pin did not move: %+v %v", pin, ok)
	}
}

// An image OpenAbstractions staged for the path in its own accepted update
// continues even in a folder the person can write.
func TestStagedUpdateContinuesInUserFolder(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.Set(path, publisherAction, "blocked", false); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	stop()

	second := appBuild(t, "unsigned-staged-2")
	f.policy.StagedImage = func(subject wire.Subject) string {
		if samePathName(subject.Program, f.app) {
			return "sha256:" + buildHash(second)
		}
		return ""
	}
	t.Cleanup(func() { f.policy.StagedImage = nil })
	install(t, f.app, second)
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the staged update lost its permit: %s", got)
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the staged update lifted its Block: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("the pin did not move: %+v %v", pin, ok)
	}
}

// A new image signed by another publisher at the same path asks again, even
// though the earlier publisher's rules remain with the earlier publisher.
func TestOtherPublisherAtTheSamePathAsks(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the first publisher: %s", got)
	}
	stop()

	install(t, f.app, f.builds["other"])
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("another publisher at the same path: %s", got)
	}
	state := f.stateFile(t)
	for _, rule := range state.Rules {
		if strings.Contains(rule.Subject.Program, "Other Publisher Inc") {
			t.Fatalf("rule after a foreign publisher: %+v", state.Rules)
		}
	}
}

// A copy at another path and another account find none of the place's
// permissions.
func TestForeignPathAndAnotherAccountGetNothing(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the allowed place: %s", got)
	}
	stop()

	foreign := filepath.Join(personfolders.TempDir(t), "Elsewhere", "Chat.exe")
	install(t, foreign, f.builds["unsigned"])
	foreignPeer, stopForeign := connect(t, foreign)
	defer stopForeign()
	if got := f.require(t, foreignPeer, "chat"); got != "not_granted" {
		t.Fatalf("a copy at a foreign path: %s", got)
	}
	if got := f.policy.Decide(wire.Subject{Account: f.account + "-other", Program: f.app}, publisherAction, "chat").Outcome; got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("another account: %v", got)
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

func TestUpdatePinRequiresCapturedPair(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	f.require(t, peer, "chat")
	stop()
	old, _ := f.pinOf(t)
	second := appBuild(t, "unsigned-pair-2")
	install(t, f.app, second)
	next := buildHash(second)
	other := strings.Repeat("a", 64)
	for _, tc := range []struct {
		from, to string
		want     bool
	}{{old.Image, other, false}, {other, next, false}, {old.Image, next, true}, {old.Image, next, true}} {
		ok, err := f.policy.MoveProgramImage(context.Background(), path, tc.from, tc.to)
		if err != nil || ok != tc.want {
			t.Fatalf("%+v: %v %v", tc, ok, err)
		}
		if pin, _ := f.pinOf(t); (pin.Image == next) != tc.want {
			t.Fatal(pin)
		}
	}
}

func TestChangedAllowDropsOnlyDelegation(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.RegisterAction(MetaAnswerAction); err != nil {
		t.Fatal(err)
	}
	for _, r := range []decisionRule{{Action: publisherAction, Resource: "chat", Permit: true}, {Action: publisherAction, Resource: "blocked"}, {Action: MetaAnswerAction, Resource: MetaScopeApps, Permit: true}} {
		if err := f.policy.Set(path, r.Action, r.Resource, r.Permit); err != nil {
			t.Fatal(err)
		}
	}
	peer, stop := connect(t, f.app)
	f.require(t, peer, "chat")
	stop()
	old, _ := f.pinOf(t)
	second := appBuild(t, "unsigned-delegation")
	install(t, f.app, second)
	if ok, err := f.policy.ResolveChangedProgram(context.Background(), path, old.Image, buildHash(second)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	var chat, block bool
	for _, r := range f.stateFile(t).Rules {
		if r.Subject != path {
			continue
		}
		if IsMetaRule(r.Action, r.Resource) && r.Permit {
			t.Fatal("delegation survived")
		}
		chat = chat || r.Resource == "chat" && r.Permit
		block = block || r.Resource == "blocked" && !r.Permit
	}
	if !chat || !block {
		t.Fatal(f.stateFile(t).Rules)
	}
}

func TestContinuationRequiresCandidateEvidence(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	f.require(t, peer, "chat")
	stop()
	pin, _ := f.pinOf(t)
	file, err := os.Open(f.app)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	key, err := identity.FileKeyOf(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		k, h string
		want bool
	}{{key, pin.Image, true}, {"other", pin.Image, false}, {key, strings.Repeat("a", 64), false}, {key, "", false}} {
		ok, err := f.policy.ProgramImageContinues(context.Background(), path, "agent", tc.k, tc.h)
		if err != nil || ok != tc.want {
			t.Fatal(tc, ok, err)
		}
	}
}

func TestRefusalRetriesEnrollmentEndAfterRestart(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	f.require(t, peer, "chat")
	stop()
	old, _ := f.pinOf(t)
	ctx := context.Background()
	// A pin that ends the enrollment, as an earlier release's refusal wrote.
	if err := f.policy.change(func(data []byte) ([]byte, error) {
		state, err := f.policy.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		for i := range state.ImagePins {
			if state.ImagePins[i] == old {
				state.ImagePins[i].EndEnrollment = true
			}
		}
		return json.Marshal(state)
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.FinishEnrollmentEnds(ctx, path.Account, func(string) error { return errors.New("interrupted") }); err == nil {
		t.Fatal("missing cleanup")
	}
	f.restart(t)
	calls := 0
	for i := 0; i < 2; i++ {
		if err := f.policy.FinishEnrollmentEnds(ctx, path.Account, func(program string) error {
			if !samePathName(program, path.Program) {
				t.Fatal(program)
			}
			calls++
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
}
