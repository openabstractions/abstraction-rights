//go:build oa_identitytest

package rights

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

// MachineOwnedVariable names, in a runtime built with oa_identitytest, one
// folder whose programs count as lying where only machine owners can
// change them, as Program Files does on a real installation. A test that
// starts such a runtime as its own child sets it.
const MachineOwnedVariable = "OA_IDENTITYTEST_MACHINE_OWNED"

func init() {
	dir := os.Getenv(MachineOwnedVariable)
	if !filepath.IsAbs(dir) {
		return
	}
	root := strings.ToLower(filepath.Clean(dir)) + string(filepath.Separator)
	saved := appTrustedExecutable
	appTrustedExecutable = func(path string, owners trustedpath.Owners) error {
		if strings.HasPrefix(strings.ToLower(filepath.Clean(path)), root) {
			return nil
		}
		return saved(path, owners)
	}
}
