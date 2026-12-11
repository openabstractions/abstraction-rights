//go:build !windows

package rights

// fileHeldByAnother reports an open refused because another writer holds the
// file; other platforms do not refuse an open for that.
func fileHeldByAnother(error) bool { return false }
