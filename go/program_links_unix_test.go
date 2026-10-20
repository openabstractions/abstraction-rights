//go:build darwin || linux

package rights

import "os"

// folderLink makes link a symbolic link to the folder target.
func folderLink(link, target string) error { return os.Symlink(target, link) }
