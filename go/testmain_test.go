package rights

import (
	"os"
	"path/filepath"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// TestMain runs this package's tests with the person's per-user folders
// inside a temporary folder (personfolders.Main).
// A child started by a publisher-subject test is a connecting app instead
// (publisherChildMain).
//
// The temporary folder takes its canonical program spelling first
// (identity.CanonicalProgramPath; /private/var on macOS), so a program a test
// places under personfolders.TempDir(t) is spelled as the policy stores it.
func TestMain(m *testing.M) {
	if ran, code := publisherChildMain(); ran {
		os.Exit(code)
	}
	if err := os.Setenv("TMPDIR", identity.CanonicalProgramPath(filepath.Clean(os.TempDir()))); err != nil {
		os.Exit(2)
	}
	os.Exit(personfolders.Main(m))
}
