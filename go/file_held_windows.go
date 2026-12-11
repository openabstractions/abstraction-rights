package rights

import (
	"errors"

	"golang.org/x/sys/windows"
)

// fileHeldByAnother reports an open refused because another writer holds the
// file, as a scanner or an installer does for a moment.
func fileHeldByAnother(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
