//go:build windows

package rights

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// publisherChildEnv names the pipe a child app connects to.
const publisherChildEnv = "OA_RIGHTS_PUBLISHER_CHILD"

// publisherChildMain makes this binary, copied to an app's path, an app that
// connects to the pipe the environment names and stays connected until the
// test closes the pipe.
func publisherChildMain() (bool, int) {
	name := os.Getenv(publisherChildEnv)
	if name == "" {
		return false, 0
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return true, 2
	}
	deadline := time.Now().Add(15 * time.Second)
	var h windows.Handle
	for {
		h, err = windows.CreateFile(n, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(os.Stderr, "publisher child: %v\n", err)
			return true, 1
		}
		time.Sleep(5 * time.Millisecond)
	}
	defer windows.CloseHandle(h)
	// Windows names a pipe client only after the server read from it.
	var wrote uint32
	if err := windows.WriteFile(h, []byte{1}, &wrote, nil); err != nil {
		return true, 1
	}
	buf := make([]byte, 1)
	var got uint32
	// Blocks until the server closes its end.
	windows.ReadFile(h, buf, &got, nil)
	return true, 0
}
