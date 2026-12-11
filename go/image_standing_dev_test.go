//go:build oa_identitytest

package rights

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// A record pinned to OA's release publisher refuses an image a development
// key signed, even a key listed for OA's development publisher, and the
// development image stands only over its own publisher's pin.
func TestReleasePinRefusesADevKeyImage(t *testing.T) {
	dev := identity.DevKey{KeyID: strings.Repeat("a", 64), Platform: "windows", Publisher: "openabstractions-release"}
	identity.IdentityTestDevTrust(t, []identity.DevKey{dev})
	p := &DecisionPolicy{}
	program := filepath.Join(t.TempDir(), "launch-helper.exe")
	release := signedEvidence(program, "OA Publisher")
	releasePin, ok := identity.PublisherSubject(program, release.Code, release.Proof)
	if !ok {
		t.Fatal("the release fixture names no publisher")
	}
	devImage := identity.ImageEvidence{Program: program, Proof: identity.ProofBound, Code: identity.Code{Trusted: true, Status: "valid",
		DevKeyID: dev.KeyID, DevPublisher: dev.Publisher, Product: "Launch Helper", OriginalName: "launch-helper.exe"}}
	if got := p.ImageStanding(context.Background(), devImage, ImagePin{Publisher: releasePin}); got.Outcome != ImageRefused {
		t.Fatalf("a dev-key image over the release pin: %+v", got)
	}
	devPin, ok := identity.PublisherSubject(program, devImage.Code, devImage.Proof)
	if !ok {
		t.Fatal("the dev image names no publisher")
	}
	if got := p.ImageStanding(context.Background(), devImage, ImagePin{Publisher: devPin}); got.Outcome != ImageSameSigner {
		t.Fatalf("a dev-key image over its own pin: %+v", got)
	}
}
