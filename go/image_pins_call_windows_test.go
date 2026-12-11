//go:build oa_identitytest && windows

package rights

import (
	"context"
	"os"
	"sync/atomic"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// The decisions of one call share one reading of the caller's program file,
// and each still decides on the rules as they stand: a permission withdrawn
// during the call stops its next decision.
func TestACallReadsTheProgramOnceAndDecidesEachTime(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the program the person allowed: %s", got)
	}
	stop()
	if _, ok := f.pinOf(t); !ok {
		t.Fatal("no pin after the first connection")
	}

	var reads atomic.Int32
	saved := verifyHeldImage
	verifyHeldImage = func(file *os.File, o *identity.Options) (identity.Code, identity.Proof, error) {
		reads.Add(1)
		return saved(file, o)
	}
	t.Cleanup(func() { verifyHeldImage = saved })

	const decisions = 5
	for range decisions {
		if got := f.policy.Decide(path, publisherAction, "chat").Outcome; got != wire.DecisionOutcomePermitted {
			t.Fatalf("a decision outside a call: %v", got)
		}
	}
	apart := reads.Swap(0)

	call, end := context.WithCancel(context.Background())
	defer end()
	ctx := identity.WithCallPrograms(call)
	for range decisions {
		if got := f.policy.DecideContext(ctx, path, publisherAction, "chat").Outcome; got != wire.DecisionOutcomePermitted {
			t.Fatalf("a decision in the call: %v", got)
		}
	}
	if err := f.policy.Set(path, publisherAction, "chat", false); err != nil {
		t.Fatal(err)
	}
	if got := f.policy.DecideContext(ctx, path, publisherAction, "chat").Outcome; got == wire.DecisionOutcomePermitted {
		t.Fatal("a permission withdrawn during the call still admitted its next decision")
	}
	inCall := reads.Load()
	t.Logf("program file reads for %d decisions: %d apart, %d in one call", decisions, apart, inCall)
	if apart < decisions || inCall != 1 {
		t.Fatalf("program file reads: %d for %d decisions apart, %d in one call; want one in the call", apart, decisions, inCall)
	}
}
