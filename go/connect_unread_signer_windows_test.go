package rights

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// holdUnreadable opens path with no sharing, so nobody reads it until the
// returned release runs.
func holdUnreadable(t *testing.T, path string) func() {
	t.Helper()
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			syscall.CloseHandle(h)
		}
	}
	t.Cleanup(release)
	return release
}

// A signer record that cannot be read now is never a pin without a maker:
// a Connect of an unsigned image over a signed pin fails and changes
// nothing, ReadPin reports the error, and once the record reads again the
// maker's pin stays for the person's answer in the question's window.
func TestUnreadSignerRecordMovesNoMakerPin(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	e := signedEvidence(s.Program, "Fixture Maker")
	signed := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("a", 64), Size: 10, Code: e.Code, Proof: e.Proof}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("c", 48), []wire.PolicyRule{notify}, []ConnectProgram{signed}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterAction(testMessageAction); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(s, testMessageAction, ResourceAccount, true); err != nil {
		t.Fatal(err)
	}
	unsigned := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("b", 64), Size: 20}
	pinned := func(when string) {
		t.Helper()
		f, _, err := p.readDecisionAdmitted(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if pin, ok := imagePinOf(f, s); !ok || pin.Image != signed.SHA256 {
			t.Fatalf("%s: the pin is %+v, %v", when, pin, ok)
		}
		kept := false
		for _, r := range f.Rules {
			kept = kept || r.Permit && r.Action == testMessageAction && sameSubjectPrograms(r.Subject.Program, s.Program)
		}
		if !kept {
			t.Fatalf("%s: the person's permit left", when)
		}
	}
	release := holdUnreadable(t, p.imageSignersPath())
	if _, err := p.ReadPin(t.Context(), s, ""); err == nil {
		t.Fatal("ReadPin read no error from an unread signer record")
	}
	if _, err := p.PinConnectedImage(t.Context(), unsigned, admit); err == nil {
		t.Fatal("PinConnectedImage over an unread signer record answered no error")
	}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("d", 48), []wire.PolicyRule{notify}, []ConnectProgram{unsigned}, panel, false, admit, nil); err == nil {
		t.Fatal("the Connect over an unread signer record answered no error")
	}
	pinned("while the signer record is unread")
	release()
	if pin, err := p.ReadPin(t.Context(), s, ""); err != nil || pin.Maker == "" {
		t.Fatalf("ReadPin after the record reads again: %+v, %v", pin, err)
	}
	if changed, err := p.PinConnectedImage(t.Context(), unsigned, admit); err != nil || changed {
		t.Fatalf("PinConnectedImage over the maker's pin: %v, %v", changed, err)
	}
	pinned("after the record reads again")
}
