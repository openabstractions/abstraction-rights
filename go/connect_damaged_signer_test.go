package rights

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// A damaged signer record is one a Connect could not read: the Connect
// fails and moves no maker's pin, and the next signer write replaces a
// record that is not well formed, so a later Connect reads it again.
func TestDamagedSignerRecordMovesNoMakerPin(t *testing.T) {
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
	if err := os.WriteFile(p.imageSignersPath(), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	unsigned := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("b", 64), Size: 20}
	if _, err := p.ReadPin(t.Context(), s, ""); err == nil {
		t.Fatal("ReadPin read a damaged signer record as none")
	}
	if _, err := p.PinConnectedImage(t.Context(), unsigned, admit); err == nil {
		t.Fatal("PinConnectedImage over a damaged signer record answered no error")
	}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("d", 48), []wire.PolicyRule{notify}, []ConnectProgram{unsigned}, panel, false, admit, nil); err == nil {
		t.Fatal("the Connect over a damaged signer record answered no error")
	}
	f, _, err := p.readDecisionAdmitted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if pin, ok := imagePinOf(f, s); !ok || pin.Image != signed.SHA256 {
		t.Fatalf("the pin is %+v, %v", pin, ok)
	}
	if !p.recordImageSigner(t.Context(), s, signed.signerObservation()) {
		t.Fatal("the next signer write did not replace the damaged record")
	}
	if pin, err := p.ReadPin(t.Context(), s, ""); err != nil || pin.Maker == "" {
		t.Fatalf("ReadPin after the record was rewritten: %+v, %v", pin, err)
	}
}

// A damaged signer record leaves the pin of the image that is connected
// readable: the record is read only for an image other than the pinned one.
func TestDamagedSignerRecordLeavesTheConnectedImageReadable(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	unsigned := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("b", 64), Size: 20}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("c", 48), []wire.PolicyRule{notify}, []ConnectProgram{unsigned}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.imageSignersPath(), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pin, err := p.ReadPin(t.Context(), s, unsigned.SHA256); err != nil || pin.Digest != unsigned.SHA256 {
		t.Fatalf("the connected image's pin: %+v, %v", pin, err)
	}
	if _, err := p.ReadPin(t.Context(), s, strings.Repeat("e", 64)); err == nil {
		t.Fatal("ReadPin for another image read a damaged signer record as none")
	}
}
