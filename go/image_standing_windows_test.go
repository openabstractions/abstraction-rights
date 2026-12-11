//go:build oa_identitytest && windows

package rights

import (
	"context"
	"os"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// standingAfterNewImage pins an unsigned image at the fixture's app path,
// installs another unsigned image there and returns the new image's
// standing.
func standingAfterNewImage(t *testing.T, f *publisherFixture) ImageStanding {
	t.Helper()
	path := f.pathSubject(f.app)
	install(t, f.app, f.builds["unsigned"])
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	stop()
	if _, ok := f.pinOf(t); !ok {
		t.Fatal("the first image was not pinned")
	}
	install(t, f.app, appBuild(t, "unsigned-2"))
	peer, stop = connect(t, f.app)
	defer stop()
	return f.policy.peerStanding(t, peer)
}

func TestImageStanding(t *testing.T) {
	t.Run("same_image", func(t *testing.T) {
		f := newPublisherFixture(t)
		install(t, f.app, f.builds["unsigned"])
		peer, stop := connect(t, f.app)
		defer stop()
		if got := f.policy.peerStanding(t, peer); got.Outcome != ImageSame {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("same_signer", func(t *testing.T) {
		f := newPublisherFixture(t)
		install(t, f.app, f.builds["1.0"])
		peer, stop := connect(t, f.app)
		defer stop()
		if got := f.policy.peerStanding(t, peer); got.Outcome != ImageSameSigner || got.Publisher == "" {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("refused_new_unsigned_image", func(t *testing.T) {
		f := newPublisherFixture(t)
		if got := standingAfterNewImage(t, f); got.Outcome != ImageRefused || got.Publisher != "" {
			t.Fatalf("%+v", got)
		}
	})
}

// On Ask the pin stays on the older image: the older process still matches
// it and keeps its permits, while the newer image is asked; the pin moves to
// the newer image only on the person's answer.
func TestOlderProcessKeepsRunningWhileNewerAsks(t *testing.T) {
	f := newPublisherFixture(t)
	path := f.pathSubject(f.app)
	install(t, f.app, f.builds["unsigned"])
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	older, _ := connect(t, f.app)
	if got := f.require(t, older, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	if err := os.Rename(f.app, f.app+".old"); err != nil {
		t.Fatal(err)
	}
	second := appBuild(t, "unsigned-2")
	install(t, f.app, second)
	newer, _ := connect(t, f.app)
	if got := f.require(t, newer, "chat"); got != "not_granted" {
		t.Fatalf("newer image: %s", got)
	}
	if got := f.require(t, older, "chat"); got != "permitted" {
		t.Fatalf("older process: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(f.builds["unsigned"]) {
		t.Fatalf("Ask moved the pin: %+v %v", pin, ok)
	}
	if changed, err := f.policy.ResolveChangedProgram(context.Background(), path, buildHash(f.builds["unsigned"]), buildHash(second)); err != nil || !changed {
		t.Fatalf("Allow = %v, %v", changed, err)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("Allow did not move the pin: %+v %v", pin, ok)
	}
}

// A signed process older than the pin of an unsigned image at its path
// matches no pinned signer: the pin keeps the path's permits from it.
func TestOlderSignedProcessDoesNotKeepPathPermits(t *testing.T) {
	f := newPublisherFixture(t)
	path := f.pathSubject(f.app)
	install(t, f.app, f.builds["other"])
	older, _ := connect(t, f.app)
	if err := os.Rename(f.app, f.app+".old"); err != nil {
		t.Fatal(err)
	}
	install(t, f.app, f.builds["unsigned"])
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	newer, _ := connect(t, f.app)
	if got := f.require(t, newer, "chat"); got != "permitted" {
		t.Fatalf("newer unsigned image: %s", got)
	}
	if _, ok := f.pinOf(t); !ok {
		t.Fatal("the newer image was not pinned")
	}
	if f.policy.imagePinMoved(WithBoundPeer(context.Background(), older), path) != imagePinMovedOff {
		t.Fatal("the pin of an unsigned image kept its path's permits for an older signed process")
	}
}

func (p *DecisionPolicy) peerStanding(t *testing.T, peer *identity.Peer) ImageStanding {
	t.Helper()
	ev, subject, ok := p.PeerImageEvidence(context.Background(), peer)
	if !ok {
		return ImageStanding{Outcome: ImageRefused}
	}
	return p.ImageStanding(context.Background(), ev, p.PinOf(context.Background(), subject))
}
