package rights

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// A Connect of a signed image pins the held digest with its maker, so a
// later release of the same maker at that path continues and another
// maker's asks.
func TestEveryConnectBasisRecordsTheMaker(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	signed := signedEvidence(s.Program, "Fixture Maker")
	program := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("a", 64), Size: 10, Code: signed.Code, Proof: signed.Proof}
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	if _, err := p.WriteConnectRules(t.Context(), "editor", strings.Repeat("c", 48), []wire.PolicyRule{notify}, []ConnectProgram{program}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	f, _, err := p.readDecisionAdmitted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pin, ok := imagePinOf(f, s)
	if !ok || pin.Image != program.SHA256 || pin.Size != program.Size {
		t.Fatalf("the Connect pinned %+v, %v", pin, ok)
	}
	approved, _, err := p.approvedImage(t.Context(), f, s, pin)
	if err != nil {
		t.Fatal(err)
	}
	if approved.Maker == "" {
		t.Fatalf("the Connect recorded no maker: %+v", approved)
	}
	place := AppPlace{Account: s.Account, Program: s.Program}
	next := AppImage{Program: s.Program, Digest: strings.Repeat("b", 64), Size: 20, Maker: makerOf(signed.Code, signed.Proof)}
	if got := AppContinues(place, approved, next); got != AppContinuesAccepted {
		t.Fatalf("the same maker's next release: %v", got)
	}
	other := signedEvidence(s.Program, "Other Maker")
	next.Maker = makerOf(other.Code, other.Proof)
	if got := AppContinues(place, approved, next); got != AppContinuesAsked {
		t.Fatalf("another maker's release: %v", got)
	}
	_ = identity.ProofBound
}

// An update the runtime carries moves the pin a signed Connect wrote, for the
// same maker only: another maker, an unsigned image and a signature that
// cannot be read now leave the pin where it is.
func TestSignedUpdateInPersonsFolderKeepsAgentConnection(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	signer, failed := "Fixture Maker", false
	saved := verifyHeldImage
	verifyHeldImage = func(*os.File, *identity.Options) (identity.Code, identity.Proof, error) {
		if failed {
			return identity.Code{}, 0, errors.New("signature not readable now")
		}
		if signer == "" {
			return identity.Code{Status: "no signature"}, identity.ProofUnsigned, nil
		}
		e := signedEvidence(s.Program, signer)
		return e.Code, e.Proof, nil
	}
	t.Cleanup(func() { verifyHeldImage = saved })
	place := func(body string) (key, digest string) {
		t.Helper()
		_ = os.Remove(s.Program)
		if err := os.WriteFile(s.Program, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		if key, err = identity.FileKey(s.Program); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(body))
		return key, hex.EncodeToString(sum[:])
	}
	_, first := place("release N")
	e := signedEvidence(s.Program, signer)
	program := ConnectProgram{Path: s.Program, SHA256: first, Size: int64(len("release N")), Code: e.Code, Proof: e.Proof}
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("e", 48), []wire.PolicyRule{notify}, []ConnectProgram{program}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	pinned := func() string {
		t.Helper()
		f, _, err := p.readDecisionAdmitted(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		pin, _ := imagePinOf(f, s)
		return pin.Image
	}
	key, next := place("release N+1")
	if ok, err := p.FollowProgramImage(t.Context(), s, "agent", key, next); err != nil || !ok {
		t.Fatalf("the same maker's next release: %v %v", ok, err)
	}
	if pinned() != next {
		t.Fatal("the pin did not follow the accepted release")
	}
	// The directory records are written after the pin. When that write fails
	// or the runtime ends in between, the next registration asks again and
	// the moved pin accepts the same image at once.
	if ok, err := p.FollowProgramImage(t.Context(), s, "agent", key, next); err != nil || !ok || pinned() != next {
		t.Fatalf("the move did not finish at the next registration: %v %v", ok, err)
	}
	for _, tc := range []struct {
		name   string
		signer string
		failed bool
	}{{"other maker", "Other Maker", false}, {"signed to unsigned", "", false}, {"unreadable signature", signer, true}} {
		signer, failed = tc.signer, tc.failed
		key, image := place("release " + tc.name)
		if ok, err := p.FollowProgramImage(t.Context(), s, "agent", key, image); err != nil || ok {
			t.Fatalf("%s carried: %v %v", tc.name, ok, err)
		}
		if pinned() != next {
			t.Fatalf("%s moved the pin", tc.name)
		}
	}
}

// A Connect of another image that fails before its edit is saved leaves the
// maker of the pinned image recorded.
func TestAFailedConnectKeepsThePinnedImagesMaker(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	signed := signedEvidence(s.Program, "Fixture Maker")
	program := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("a", 64), Size: 10, Code: signed.Code, Proof: signed.Proof}
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	if _, err := p.WriteConnectRules(t.Context(), "editor", strings.Repeat("c", 48), []wire.PolicyRule{notify}, []ConnectProgram{program}, panel, false, func() error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	later := program
	later.SHA256, later.Size = strings.Repeat("b", 64), 20
	refused := errors.New("the Connect was refused")
	if _, err := p.WriteConnectRules(t.Context(), "editor", strings.Repeat("d", 48), []wire.PolicyRule{notify}, []ConnectProgram{later}, panel, false, func() error { return refused }, nil); !errors.Is(err, refused) {
		t.Fatalf("the failed Connect answered %v", err)
	}
	f, _, err := p.readDecisionAdmitted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pin, ok := imagePinOf(f, s)
	if !ok || pin.Image != program.SHA256 {
		t.Fatalf("the failed Connect moved the pin: %+v, %v", pin, ok)
	}
	if approved, _, err := p.approvedImage(t.Context(), f, s, pin); err != nil || approved.Maker == "" {
		t.Fatalf("the failed Connect erased the pinned image's maker: %+v", approved)
	}
}

// The person allowed an unsigned image and then connects the maker's signed
// update: the permits of the unsigned image leave with its pin, the pin names
// the signed image with its maker, and the same maker's next update
// continues with no Connect.
func TestSignedConnectAfterAnAllowedUnsignedImagePinsTheMaker(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	unsigned := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("a", 64), Size: 10}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("c", 48), []wire.PolicyRule{notify}, []ConnectProgram{unsigned}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterAction(testMessageAction); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(s, testMessageAction, ResourceAccount, true); err != nil {
		t.Fatal(err)
	}
	e := signedEvidence(s.Program, "Fixture Maker")
	signed := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("b", 64), Size: 20, Code: e.Code, Proof: e.Proof}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("d", 48), []wire.PolicyRule{notify}, []ConnectProgram{signed}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	f, _, err := p.readDecisionAdmitted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pin, ok := imagePinOf(f, s)
	if !ok || pin.Image != signed.SHA256 {
		t.Fatalf("the signed Connect left the pin at %+v, %v", pin, ok)
	}
	approved, _, approvedErr := p.approvedImage(t.Context(), f, s, pin)
	if approvedErr != nil {
		t.Fatal(approvedErr)
	}
	if approved.Maker == "" {
		t.Fatalf("the signed Connect recorded no maker: %+v", approved)
	}
	next := AppImage{Program: s.Program, Digest: strings.Repeat("e", 64), Size: 30, Maker: makerOf(e.Code, e.Proof)}
	if got := AppContinues(AppPlace{Account: s.Account, Program: s.Program}, approved, next); got != AppContinuesAccepted {
		t.Fatalf("the same maker's next update: %v", got)
	}
	declared, extra := false, false
	for _, r := range f.Rules {
		if r.Permit && sameSubjectPrograms(r.Subject.Program, s.Program) {
			declared = declared || r.Action == testNotifyAction && r.Connect != ""
			extra = extra || r.Action == testMessageAction
		}
	}
	if !declared {
		t.Fatal("the declared rule did not come back with the signed Connect")
	}
	if extra {
		t.Fatal("a permit given to the unsigned image stayed with the signed one")
	}
}

// A signed app's same-maker update connected again keeps every permit the
// person gave the app at its path.
func TestSameMakerConnectKeepsThePathPermits(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	e := signedEvidence(s.Program, "Fixture Maker")
	first := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("a", 64), Size: 10, Code: e.Code, Proof: e.Proof}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("c", 48), []wire.PolicyRule{notify}, []ConnectProgram{first}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterAction(testMessageAction); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(s, testMessageAction, ResourceAccount, true); err != nil {
		t.Fatal(err)
	}
	update := first
	update.SHA256, update.Size = strings.Repeat("b", 64), 20
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("d", 48), []wire.PolicyRule{notify}, []ConnectProgram{update}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	f, _, err := p.readDecisionAdmitted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(f.Rules, func(r decisionRule) bool {
		return r.Permit && r.Action == testMessageAction && sameSubjectPrograms(r.Subject.Program, s.Program)
	}) {
		t.Fatal("the same maker's update dropped a permit the person gave at the path")
	}
}
