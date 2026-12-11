//go:build oa_identitytest && windows

package rights

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// electronBuild is a build of the fixture app carrying Electron's fuse wire
// with RunAsNode on, as OpenCode Desktop ships: identity reads it as a
// program that runs other scripts and names no publisher subject for it.
func electronBuild(t *testing.T, tag string) []byte {
	t.Helper()
	sentinel := []byte("Xst9BaZBXHmKNWQjbbP697zNndGKp7Ld")
	slices.Reverse(sentinel)
	wire := append(sentinel, 1, 9, '1', '1', '0', '0', '1', '1', '0', '0', '1')
	return append(appBuild(t, "electron-"+tag), wire...)
}

// foreignCodeFixture is the publisher fixture with Electron builds: 1.0 and
// 1.1 signed by the app's publisher, other signed by another publisher, and
// unsigned.
func foreignCodeFixture(t *testing.T) (*publisherFixture, map[string][]byte) {
	t.Helper()
	signed := identity.Code{Organization: "Example Software Ltd", CommonName: "Example Software Ltd", Product: "Example Chat", OriginalName: "Chat.exe"}
	other := identity.Code{Organization: "Other Publisher Inc", CommonName: "Other Publisher Inc", Product: "Example Chat", OriginalName: "Chat.exe"}
	more := map[string]publisherBuild{}
	builds := map[string][]byte{}
	for tag, code := range map[string]*identity.Code{"1.0": &signed, "1.1": &signed, "other": &other, "unsigned": nil} {
		builds[tag] = electronBuild(t, tag)
		more["electron-"+tag] = publisherBuild{data: builds[tag], code: code}
	}
	return newPublisherFixtureWith(t, more), builds
}

// allowForeignCode installs build at the app's place, writes the person's Allow for
// its path and checks the build decides by it with no publisher subject.
func (f *publisherFixture) allowForeignCode(t *testing.T, build []byte) {
	t.Helper()
	install(t, f.app, build)
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	defer stop()
	if subject, ok := identity.PublisherSubjectOf(peer); ok {
		t.Fatalf("an Electron build with RunAsNode on was named %q", subject)
	}
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the allowed build: %s", got)
	}
	// The flights a decision started end before the state is read.
	f.policy.waitPinFlights()
}

// An update of a signed program that runs other scripts, at the same place
// and signed by the same publisher, keeps every permission.
func TestSignedElectronUpdateAtSamePlaceContinues(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	install(t, f.app, builds["1.1"])
	peer, stop := connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("1.1 at the same place: %s", got)
	}
}

// Another signer's image swapped in at that place does not keep the
// permissions.
func TestOtherSignerAtSamePlaceAsks(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	install(t, f.app, builds["other"])
	peer, stop := connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got == "permitted" {
		t.Fatalf("another signer's image at the place kept the Allow")
	}
}

// An unsigned image swapped in at that place does not keep the permissions.
func TestUnsignedImageAtSignedPlaceAsks(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	install(t, f.app, builds["unsigned"])
	peer, stop := connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got == "permitted" {
		t.Fatalf("an unsigned image at the place kept the Allow")
	}
}

// An installation allowed before this version, unchanged, sees no question
// after the update: a signed program that runs other scripts, an unsigned
// program already pinned, and a signed program decided by its publisher
// each keep their Allow. The first two are pinned at their first use and a
// later in-place update of the first continues with no question.
func TestUnchangedInstallationSeesNoNewQuestionAfterTheUpdate(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	var asked atomic.Int32
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		asked.Add(1)
		return true
	}
	dir := filepath.Dir(filepath.Dir(f.app))
	places := map[string][]byte{
		f.app:                                    builds["1.0"],
		filepath.Join(dir, "Tool", "Tool.exe"):   f.builds["unsigned"],
		filepath.Join(dir, "Signed", "Chat.exe"): f.builds["1.0"],
	}
	// The rights file as the earlier version left it: path rules, and the
	// unsigned program's pin from its earlier use.
	for place, build := range places {
		install(t, place, build)
		if err := f.policy.Set(f.pathSubject(place), publisherAction, "chat", true); err != nil {
			t.Fatal(err)
		}
	}
	tool := filepath.Join(dir, "Tool", "Tool.exe")
	peer, stop := connect(t, tool)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the unsigned tool before the update: %s", got)
	}
	stop()
	for place := range places {
		peer, stop := connect(t, place)
		if got := f.require(t, peer, "chat"); got != "permitted" {
			t.Fatalf("%s after the update: %s", place, got)
		}
		stop()
	}
	// The decision file keeps the shape an earlier runtime reads: its
	// strict reader takes it, and no pin carries a field it does not know.
	data, err := os.ReadFile(f.state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.policy.decodeDecision(data); err != nil || bytes.Contains(data, []byte(`"signer"`)) {
		t.Fatalf("the decision file changed shape: %v", err)
	}
	pinned := false
	for _, pin := range f.stateFile(t).ImagePins {
		if samePathName(pin.Program, f.pathSubject(f.app).Program) {
			pinned = f.policy.signerOfPin(t.Context(), pin) == "publisher:Example Software Ltd;Example Software Ltd;;;/Example Chat;Chat.exe"
		}
	}
	if !pinned {
		t.Fatal("the program that runs other scripts was not pinned with its signer")
	}
	install(t, f.app, builds["1.1"])
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("its in-place update: %s", got)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("an unchanged installation was asked %d times", n)
	}
}

// A signer record that cannot be read costs a question at the next image
// change and nothing else: every permission stands.
func TestUnreadableSignerRecordKeepsEveryPermission(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	if err := os.WriteFile(f.policy.imageSignersPath(), []byte(`{"signers":[{"account":"x","program":"relative","image":"no","signer":"bad"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the allowed image with an unreadable signer record: %s", got)
	}
}

// A valid signature with no original file name names no publisher; its
// image is pinned with its maker. Since amendment 14 the same maker's next
// image at that place continues, as OpenCode.exe's and claude.exe's do.
func TestUnnamedSignerPlaceContinuesForTheSameMaker(t *testing.T) {
	unnamed := identity.Code{Organization: "Example Software Ltd", CommonName: "Example Software Ltd", Product: "Example Chat"}
	first, second := appBuild(t, "unnamed-1.0"), appBuild(t, "unnamed-1.1")
	f := newPublisherFixtureWith(t, map[string]publisherBuild{"unnamed-1.0": {data: first, code: &unnamed}, "unnamed-1.1": {data: second, code: &unnamed}})
	install(t, f.app, first)
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if _, named := identity.PublisherSubjectOf(peer); named {
		t.Fatal("a signature with no original file name was named a publisher")
	}
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the allowed image: %s", got)
	}
	stop()
	// The flights a decision started end before the state is read.
	f.policy.waitPinFlights()
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(first) {
		t.Fatalf("the image was not pinned by its digest: %+v", pins)
	}
	install(t, f.app, second)
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the same maker's next image at its place: %s", got)
	}
}

// An earlier runtime that changes the decision file without the signer
// record leaves a record that no longer matches: it grants and refuses
// nothing by itself. A pin moved to another image ignores the record, and
// a removed Allow stays removed.
func TestStaleSignerRecordDecidesNothing(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	path := f.pathSubject(f.app)
	// As the earlier runtime keeps another image after the person's answer.
	install(t, f.app, builds["unsigned"])
	if ok, err := f.policy.MoveProgramImage(context.Background(), path, buildHash(builds["1.0"]), buildHash(builds["unsigned"])); err != nil || !ok {
		t.Fatalf("the earlier runtime's re-pin: %v %v", ok, err)
	}
	install(t, f.app, builds["1.1"])
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got == "permitted" {
		t.Fatal("a signer record of an image no longer pinned let a changed image continue")
	}
	stop()
}

// A removed Allow stays removed with the signer record of its image there.
func TestSignerRecordKeepsNoRemovedAllow(t *testing.T) {
	g, more := foreignCodeFixture(t)
	g.allowForeignCode(t, more["1.0"])
	if err := g.policy.Set(g.pathSubject(g.app), publisherAction, "chat", false); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, g.app)
	defer stop()
	if got := g.require(t, peer, "chat"); got == "permitted" {
		t.Fatal("a signer record kept an Allow the person removed")
	}
}
