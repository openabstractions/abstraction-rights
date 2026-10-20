package rights

import (
	"fmt"
	"os/exec"
)

// folderLink makes link a junction to the folder target.
func folderLink(link, target string) error {
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}
