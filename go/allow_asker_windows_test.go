//go:build oa_identitytest && windows

package rights

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// askerFixture is a place whose builds name a maker and no publisher
// subject, as OpenCode.exe and codex.exe: "a" and "b" by one maker, "other"
// by another, "runner" by the first maker and running other scripts.
func askerFixture(t *testing.T) *publisherFixture {
	t.Helper()
	maker := identity.Code{Organization: "Example Software Ltd", CommonName: "Example Software Ltd", Product: "Example Chat"}
	other := identity.Code{Organization: "Other Publisher Inc", CommonName: "Other Publisher Inc", Product: "Example Chat"}
	return newPublisherFixtureWith(t, map[string]publisherBuild{"a": {data: appBuild(t, "asker-a"), code: &maker}, "b": {data: appBuild(t, "asker-b"), code: &maker},
		"swap": {data: appBuild(t, "asker-other"), code: &other}, "electron-runner": {data: electronBuild(t, "asker-runner"), code: &maker}})
}

// ask is the first-use question's admission: the image of the program that
// asks, observed from its bound process.
func (f *publisherFixture) ask(t *testing.T) *AskerImage {
	t.Helper()
	peer, stop := connect(t, f.app)
	defer stop()
	asker, ok := ObserveAsker(peer, time.Now())
	if !ok {
		t.Fatalf("no asker image: %+v", asker)
	}
	return asker
}

// answerAllow is the person's Allow of the first-use question asker asked.
func (f *publisherFixture) answerAllow(t *testing.T, asker *AskerImage) (wire.PolicyEdit, error) {
	t.Helper()
	snapshot, err := f.policy.OperatorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	question := hex.EncodeToString(id)
	permit := true
	rules := []wire.PolicyRule{{Subject: f.pathSubject(f.app), Action: publisherAction, Resource: "chat", Permit: true}}
	by := f.pathSubject(filepath.Join(filepath.Dir(f.app), "Panel.exe"))
	return f.policy.ApplyFirstUseAllow(context.Background(), snapshot.Revision, rules, RuleEdit{Permit: &permit, By: by, Exact: true, Asker: asker},
		question, []string{question}, func() error { return nil })
}

// pin is the path's image pin.
func (f *publisherFixture) pin(t *testing.T) imagePin {
	t.Helper()
	// The flights a decision started end before the state is read.
	f.policy.waitPinFlights()
	pin, ok := imagePinOf(f.stateFile(t), f.pathSubject(f.app))
	if !ok {
		t.Fatal("the path has no pin")
	}
	return pin
}

// questions counts the changed-program questions and answers each Not now.
func (f *publisherFixture) questions() *int {
	asked := new(int)
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool { *asked++; return false }
	return asked
}

func digestOf(data []byte) string { return buildHash(data) }

// The Allow pins the image of the program that asked, with the admission
// time.
func TestAllowPinsTheAskersImage(t *testing.T) {
	f := askerFixture(t)
	install(t, f.app, f.builds["a"])
	asker := f.ask(t)
	if edit, err := f.answerAllow(t, asker); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("Allow: %+v %v", edit, err)
	}
	if pin := f.pin(t); pin.Image != digestOf(f.builds["a"]) || pin.At != asker.At {
		t.Fatalf("pin %+v, asked by %s at %s", pin, asker.Digest, asker.At)
	}
	asked := f.questions()
	if got := f.requireOnce(t, context.Background()); got != "permitted" || *asked != 0 {
		t.Fatalf("the program that asked: %s, %d questions", got, *asked)
	}
}

// The same maker's update lands while the question is open, and its process
// starts before the Allow. The yes carries on: the new image is allowed with
// no question and the pin moves to it.
func TestAllowAfterSameMakerUpdateCarriesOn(t *testing.T) {
	f := askerFixture(t)
	install(t, f.app, f.builds["a"])
	asker := f.ask(t)
	install(t, f.app, f.builds["b"])
	peer, stop := connect(t, f.app)
	defer stop()
	if edit, err := f.answerAllow(t, asker); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("Allow: %+v %v", edit, err)
	}
	asked := f.questions()
	if got := f.require(t, peer, "chat"); got != "permitted" || *asked != 0 {
		t.Fatalf("the same maker's update: %s, %d questions", got, *asked)
	}
	if pin := f.pin(t); pin.Image != digestOf(f.builds["b"]) {
		t.Fatalf("the pin did not move: %+v", pin)
	}
}

// Another maker's file swapped in while the question is open never gets the
// yes: the Allow pins the image that asked, and the swapped file's call
// meets the changed-program question naming both makers.
func TestAllowAfterOtherMakerSwapAsksOnce(t *testing.T) {
	f := askerFixture(t)
	install(t, f.app, f.builds["a"])
	asker := f.ask(t)
	install(t, f.app, f.builds["swap"])
	if edit, err := f.answerAllow(t, asker); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("Allow: %+v %v", edit, err)
	}
	if pin := f.pin(t); pin.Image != digestOf(f.builds["a"]) {
		t.Fatalf("the yes landed on the swapped file: %+v", pin)
	}
	var was, now string
	f.policy.AskChangedProgram = func(_ context.Context, _ wire.Subject, maker string, image AppImage) bool {
		was, now = maker, image.Maker
		return false
	}
	if got := f.requireOnce(t, context.Background()); got == "permitted" {
		t.Fatal("the swapped file was allowed")
	}
	if was == "" || now == "" || was == now {
		t.Fatalf("the changed-program question named %q and %q", was, now)
	}
}

// The same maker's program that runs other scripts, swapped in for the
// plain one that asked, asks.
func TestAllowAfterSwapToRunnerAsks(t *testing.T) {
	f := askerFixture(t)
	install(t, f.app, f.builds["a"])
	asker := f.ask(t)
	install(t, f.app, f.builds["electron-runner"])
	if edit, err := f.answerAllow(t, asker); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("Allow: %+v %v", edit, err)
	}
	asked := f.questions()
	if got := f.requireOnce(t, context.Background()); got == "permitted" || *asked != 1 {
		t.Fatalf("the runner: %s, %d questions", got, *asked)
	}
}

// A question kept before this build has no asking image: its Allow pins the
// image at the path at answer time. So does a kept image for another path.
func TestAllowWithoutAskerPinsThePathNow(t *testing.T) {
	for _, kept := range []string{"none", "another path"} {
		t.Run(kept, func(t *testing.T) {
			f := askerFixture(t)
			install(t, f.app, f.builds["a"])
			var asker *AskerImage
			if kept != "none" {
				asker = f.ask(t)
				asker.Program = filepath.Join(filepath.Dir(f.app), "Other.exe")
			}
			install(t, f.app, f.builds["b"])
			if edit, err := f.answerAllow(t, asker); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
				t.Fatalf("Allow: %+v %v", edit, err)
			}
			if pin := f.pin(t); pin.Image != digestOf(f.builds["b"]) {
				t.Fatalf("the pin is not the path's image now: %+v", pin)
			}
		})
	}
}

// The rules and the pin are saved together or not at all: when the pin's
// signer record cannot be saved, the Allow is not applied, its rules are not
// written and its answer stays for Retry (amendment 17 item 5).
func TestAllowWithUnsavedPinIsNotApplied(t *testing.T) {
	f := askerFixture(t)
	install(t, f.app, f.builds["a"])
	asker := f.ask(t)
	// A folder in the record's place refuses every save of the record.
	if err := os.Mkdir(f.policy.imageSignersPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	edit, err := f.answerAllow(t, asker)
	if !errors.Is(err, ErrAllowPinUnsaved) || edit.Outcome == wire.PolicyEditOutcomeApplied {
		t.Fatalf("Allow with an unsaved pin: %+v %v", edit, err)
	}
	if _, err := os.Stat(f.state); err == nil {
		for _, r := range f.stateFile(t).Rules {
			if samePathName(r.Subject.Program, f.pathSubject(f.app).Program) {
				t.Fatalf("the Allow's rule was written without its pin: %+v", r)
			}
		}
	}
	if err := os.Remove(f.policy.imageSignersPath()); err != nil {
		t.Fatal(err)
	}
	if edit, err := f.answerAllow(t, asker); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("Retry: %+v %v", edit, err)
	}
}

// With every pin slot held by a path with a permit, the Allow is not
// applied: no rule is written without its pin and the answer stays for
// Retry (amendment 17 review condition 6). The store's file is written once
// with the full set of pins.
func TestAllowWithFullPinsIsNotApplied(t *testing.T) {
	f := askerFixture(t)
	install(t, f.app, f.builds["a"])
	asker := f.ask(t)
	// One rule the policy wrote is the template of a permit for each held
	// path.
	if err := f.policy.Set(f.pathSubject(filepath.Join(filepath.Dir(f.app), "Held.exe")), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	state := f.stateFile(t)
	template := state.Rules[0]
	for i := range MaxImagePins {
		program := f.pathSubject(filepath.Join(filepath.Dir(f.app), fmt.Sprintf("Held%04d.exe", i)))
		rule := template
		rule.Subject = program
		state.Rules = append(state.Rules, rule)
		state.ImagePins = append(state.ImagePins, imagePin{Account: program.Account, Program: program.Program, Image: asker.Digest, Size: 1, At: stamp(time.Now())})
	}
	slices.SortFunc(state.Rules, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
	slices.SortFunc(state.ImagePins, func(a, b imagePin) int { return strings.Compare(imagePinKey(a), imagePinKey(b)) })
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.state, data, 0o600); err != nil {
		t.Fatal(err)
	}
	edit, err := f.answerAllow(t, asker)
	if !errors.Is(err, ErrAllowPinUnsaved) || edit.Outcome == wire.PolicyEditOutcomeApplied {
		t.Fatalf("Allow with full pins: %+v %v", edit, err)
	}
	after := f.stateFile(t)
	for _, r := range after.Rules {
		if samePathName(r.Subject.Program, f.pathSubject(f.app).Program) {
			t.Fatalf("the Allow's rule was written without its pin: %+v", r)
		}
	}
	if len(after.AppliedOperatorAnswers) != len(state.AppliedOperatorAnswers) {
		t.Fatal("the answer was recorded as applied")
	}
}
