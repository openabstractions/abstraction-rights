package rights

import (
	"path/filepath"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// IdentityChanged reaches every OnChange function, as a commit does, and
// forgets the remembered publishers, so a live holder decides again now.
func TestIdentityChangedReachesLiveHolders(t *testing.T) {
	dir := personfolders.TempDir(t)
	policy, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{AwakeAction})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	policy.OnChange(func() { calls++ })
	app := wire.Subject{Account: "S-1-5-21-7-1001", Program: filepath.Join(dir, "app.exe")}
	policy.publishers.remember(app, "publisher:Example/App", "stamp")
	if err := policy.IdentityChanged(); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("IdentityChanged called OnChange %d times", calls)
	}
	if _, ok := policy.publishers.recall(app, func(string) string { return "stamp" }); ok {
		t.Fatal("a remembered publisher outlived the identity change")
	}
}
