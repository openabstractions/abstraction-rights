package rights

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// holdUnreadable opens path with no sharing, so nobody reads it until the
// returned release runs. The returned live reports whether the hold's
// handle is still open on the file path named when the hold began.
func holdUnreadable(t *testing.T, path string) (release func(), live func() bool) {
	t.Helper()
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := fileIndexOf(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release = func() {
		if !released {
			released = true
			syscall.CloseHandle(h)
		}
	}
	t.Cleanup(release)
	live = func() bool {
		var info syscall.ByHandleFileInformation
		return syscall.GetFileInformationByHandle(h, &info) == nil && fileIndex(info) == want
	}
	return release, live
}

// denyRead denies everyone the content of path until the returned release
// runs.
func denyRead(t *testing.T, path string) (release func()) {
	t.Helper()
	if out, err := exec.Command("icacls", path, "/deny", "*S-1-1-0:(RD)").CombinedOutput(); err != nil {
		t.Fatalf("icacls deny: %v: %s", err, out)
	}
	release = func() { exec.Command("icacls", path, "/reset").Run() }
	t.Cleanup(release)
	return release
}

// fileIndexOf is the volume and file index of the file name names.
func fileIndexOf(name *uint16) ([3]uint32, error) {
	h, err := syscall.CreateFile(name, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return [3]uint32{}, err
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return [3]uint32{}, err
	}
	return fileIndex(info), nil
}

func fileIndex(info syscall.ByHandleFileInformation) [3]uint32 {
	return [3]uint32{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow}
}

// A signer record that cannot be read now is never a pin without a maker:
// a Connect of an unsigned image over a signed pin fails and changes
// nothing, ReadPin reports the error, and once the record reads again the
// maker's pin stays for the person's answer in the question's window.
func TestUnreadSignerRecordMovesNoMakerPin(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	e := signedEvidence(s.Program, "Fixture Maker")
	signed := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("a", 64), Size: 10, Code: e.Code, Proof: e.Proof}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("c", 48), []wire.PolicyRule{notify}, []ConnectProgram{signed}, panel, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterAction(testMessageAction); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(s, testMessageAction, ResourceAccount, true); err != nil {
		t.Fatal(err)
	}
	unsigned := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("b", 64), Size: 20}
	pinned := func(when string) {
		t.Helper()
		f, _, err := p.readDecisionAdmitted(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if pin, ok := imagePinOf(f, s); !ok || pin.Image != signed.SHA256 {
			t.Fatalf("%s: the pin is %+v, %v", when, pin, ok)
		}
		kept := false
		for _, r := range f.Rules {
			kept = kept || r.Permit && r.Action == testMessageAction && sameSubjectPrograms(r.Subject.Program, s.Program)
		}
		if !kept {
			t.Fatalf("%s: the person's permit left", when)
		}
	}
	if pin, err := p.ReadPin(t.Context(), s, ""); err != nil || pin.Maker == "" {
		t.Fatalf("ReadPin before the record is held: %+v, %v", pin, err)
	}
	pinned("before the signer record is held")
	release, live := holdUnreadable(t, p.imageSignersPath())
	if f, err := os.Open(p.imageSignersPath()); err == nil {
		f.Close()
		stillHeld := live()
		// Tells a hold that ended early from a volume that lets a held
		// file open.
		control := filepath.Join(filepath.Dir(p.imageSignersPath()), "control.json")
		if err := os.WriteFile(control, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		holdUnreadable(t, control)
		c, controlErr := os.Open(control)
		if controlErr == nil {
			c.Close()
		}
		again, againErr := os.Open(p.imageSignersPath())
		if againErr == nil {
			again.Close()
		}
		if !stillHeld || againErr != nil || controlErr != nil {
			t.Fatalf("the signer record held without sharing still opens for reading; hold still open: %v; second open: %v; open of another held file: %v", stillHeld, againErr, controlErr)
		}
		// This machine opens every file held without sharing. A denied
		// read leaves the record just as unread.
		release()
		release, live = denyRead(t, p.imageSignersPath()), func() bool { return true }
		if f, err := os.Open(p.imageSignersPath()); err == nil {
			f.Close()
			t.Skip("this account opens files held without sharing and files that deny it")
		}
	}
	if _, err := p.ReadPin(t.Context(), s, ""); err == nil {
		if !live() {
			t.Fatal("the hold on the signer record was closed by someone else before ReadPin")
		}
		t.Fatal("ReadPin read no error from an unread signer record under a live hold")
	}
	if _, err := p.PinConnectedImage(t.Context(), unsigned, admit); err == nil {
		t.Fatal("PinConnectedImage over an unread signer record answered no error")
	}
	if _, err := p.WriteConnectRules(t.Context(), "agent", strings.Repeat("d", 48), []wire.PolicyRule{notify}, []ConnectProgram{unsigned}, panel, false, admit, nil); err == nil {
		t.Fatal("the Connect over an unread signer record answered no error")
	}
	if !live() {
		t.Fatal("the hold on the signer record was closed by someone else")
	}
	pinned("while the signer record is unread")
	release()
	if pin, err := p.ReadPin(t.Context(), s, ""); err != nil || pin.Maker == "" {
		t.Fatalf("ReadPin after the record reads again: %+v, %v", pin, err)
	}
	if changed, err := p.PinConnectedImage(t.Context(), unsigned, admit); err != nil || changed {
		t.Fatalf("PinConnectedImage over the maker's pin: %v, %v", changed, err)
	}
	pinned("after the record reads again")
}
