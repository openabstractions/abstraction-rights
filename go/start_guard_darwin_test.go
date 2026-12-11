//go:build darwin

package rights

import (
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"testing"
)

// A macOS socket can never prove the calling program: Start returns the
// ceiling refusal and writes nothing into its state folder.
func TestStartRefusesDarwinSocketAndWritesNothing(t *testing.T) {
	state := personfolders.TempDir(t)
	s, err := Start(endpoint(t, personfolders.TempDir(t), "rights"), state, &person{})
	if err == nil {
		s.Close()
		t.Fatal("Start on a macOS socket started")
	}
	if entries, _ := os.ReadDir(state); len(entries) != 0 {
		t.Fatalf("a refused Start wrote %v", entries)
	}
}
