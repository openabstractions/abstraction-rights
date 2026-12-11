//go:build oa_identitytest

package rights

import (
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

// RightsTestMachineOwnedFolder makes every program under dir count as lying
// in a folder only machine owners can change, as Program Files does on a real
// installation, until t ends.
func RightsTestMachineOwnedFolder(t testing.TB, dir string) {
	t.Helper()
	saved := appTrustedExecutable
	appTrustedExecutable = func(path string, owners trustedpath.Owners) error {
		if inside, err := identity.Within(path, dir); err == nil && inside {
			return nil
		}
		return saved(path, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })
}
