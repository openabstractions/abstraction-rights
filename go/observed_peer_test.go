package rights

import (
	"context"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// An observed peer lends its image digest only: the elevated-callers default
// never admits it, however elevated it is.
func TestObservedPeerAdmitsNoElevatedCaller(t *testing.T) {
	peer := &identity.Peer{}
	ctx := WithObservedPeer(context.Background(), peer)
	if BoundPeer(ctx) != nil {
		t.Fatal("an observed peer reads as the bound peer")
	}
	always := func(*identity.Peer) bool { return true }
	if ElevatedCallersDefault(always).Covers(ctx, wire.Subject{Account: "a", Program: `C:\p.exe`}, "") {
		t.Fatal("the elevated-callers default admitted an observed peer")
	}
}
