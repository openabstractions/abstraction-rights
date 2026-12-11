package rights

import (
	"context"
	"path/filepath"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

func signedEvidence(program, signer string) identity.ImageEvidence {
	return identity.ImageEvidence{Program: program, Proof: identity.ProofBound,
		Code: identity.Code{Trusted: true, Status: "valid", Subject: signer, CommonName: signer, Organization: signer,
			Country: "LV", Product: "Launch Helper", OriginalName: "launch-helper.exe"}}
}

// A signed image stands as same_signer over a publisher pin only under the
// pin's publisher. A pin of OA's release publisher, as OA's integration
// catalogue records for its integrations, accepts only the runtime's own
// publisher.
func TestImageStandingComparesThePinPublisher(t *testing.T) {
	program := filepath.Join(t.TempDir(), "launch-helper.exe")
	p := &DecisionPolicy{OwnPublisher: func() (identity.Publisher, bool) {
		return identity.Publisher{CommonName: "OA Publisher", Organization: "OA Publisher", Country: "LV", Product: "OpenAbstractions"}, true
	}}
	kept, ok := identity.PublisherSubject(program, signedEvidence(program, "Fixture Publisher").Code, identity.ProofBound)
	if !ok {
		t.Fatal("the fixture names no publisher")
	}
	ctx := context.Background()
	t.Run("same signer", func(t *testing.T) {
		if got := p.ImageStanding(ctx, signedEvidence(program, "Fixture Publisher"), ImagePin{Publisher: kept}); got.Outcome != ImageSameSigner {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("another signer", func(t *testing.T) {
		if got := p.ImageStanding(ctx, signedEvidence(program, "Other Publisher"), ImagePin{Publisher: kept}); got.Outcome != ImageRefused {
			t.Fatalf("%+v", got)
		}
	})
}
