package rights

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

func testPublisherSubject(t *testing.T, p identity.Publisher) string {
	t.Helper()
	subject, ok := p.Subject()
	if !ok {
		t.Fatalf("publisher subject %+v", p)
	}
	return subject
}

// The place's account and another account, as Windows names them.
const (
	placeAccount = "S-1-5-21-1000-1000-1000-1001"
	otherAccount = "S-1-5-21-1000-1000-1000-1002"
)

func TestAppContinuesSignerAndStagedRules(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "Vendor")
	program := filepath.Join(root, "app-1.0", "App.exe")
	approvedPublisher := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example App", OriginalName: "App.exe"})
	otherPublisher := testPublisherSubject(t, identity.Publisher{Organization: "Other Inc", CommonName: "Other Inc", Product: "Example App", OriginalName: "App.exe"})
	otherName := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example App", OriginalName: "Other.exe"})
	place := AppPlace{Account: placeAccount, Program: program}
	digest := strings.Repeat("a", 64)
	approved := ApprovedImage{Place: place, Image: digest, Size: 10, Publisher: approvedPublisher, Roots: []string{root}}
	next := filepath.Join(root, "app-1.1", "App.exe")

	for _, tc := range []struct {
		name     string
		subject  AppPlace
		approved ApprovedImage
		now      AppImage
		want     AppContinuesOutcome
	}{
		{"same image", place, approved, AppImage{Program: program, Digest: digest, Size: 10}, AppContinuesAccepted},
		{"same signer in recorded root", place, approved, AppImage{Program: next, Digest: strings.Repeat("b", 64), Size: 11, Publisher: approvedPublisher}, AppContinuesAccepted},
		{"same signer outside root", place, approved, AppImage{Program: filepath.Join(base, "Elsewhere", "App.exe"), Digest: strings.Repeat("b", 64), Size: 11, Publisher: approvedPublisher}, AppContinuesAsked},
		{"another product or file name", place, approved, AppImage{Program: next, Digest: strings.Repeat("b", 64), Size: 11, Publisher: otherName}, AppContinuesAsked},
		{"another publisher in root", place, approved, AppImage{Program: next, Digest: strings.Repeat("b", 64), Size: 11, Publisher: otherPublisher}, AppContinuesAsked},
		{"another account", AppPlace{Account: otherAccount, Program: program}, approved, AppImage{Program: program, Digest: digest, Size: 10}, AppContinuesAsked},
		{"unsigned user folder", place, ApprovedImage{Place: place, Image: digest, Size: 10}, AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11}, AppContinuesAsked},
		{"staged digest", place, ApprovedImage{Place: place, Image: digest, Size: 10}, AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11, Staged: true}, AppContinuesAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := AppContinues(tc.subject, tc.approved, tc.now); got != tc.want {
				t.Fatalf("AppContinues = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAppContinuesAdministratorsOnlyFolderKeepsRulesWhateverTheSignature(t *testing.T) {
	base := t.TempDir()
	program := filepath.Join(base, "App.exe")
	place := AppPlace{Account: "account", Program: program}
	approved := ApprovedImage{Place: place, Image: strings.Repeat("a", 64), Size: 10}
	now := AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11}
	other := testPublisherSubject(t, identity.Publisher{Organization: "Other Inc", CommonName: "Other Inc", Product: "App", OriginalName: "App.exe"})
	published := ApprovedImage{Place: place, Image: strings.Repeat("a", 64), Size: 10, Publisher: testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "App", OriginalName: "App.exe"})}

	saved := appTrustedExecutable
	appTrustedExecutable = func(path string, owners trustedpath.Owners) error {
		if samePathName(path, program) {
			return nil
		}
		return os.ErrPermission
	}
	t.Cleanup(func() { appTrustedExecutable = saved })

	if got := AppContinues(place, approved, now); got != AppContinuesAccepted {
		t.Fatalf("administrators-only unsigned image = %q", got)
	}
	if got := AppContinues(place, published, AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11}); got != AppContinuesAccepted {
		t.Fatalf("administrators-only unsigned over publisher = %q", got)
	}
	if got := AppContinues(place, published, AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11, Publisher: other}); got != AppContinuesAsked {
		t.Fatalf("foreign publisher in administrators-only folder = %q", got)
	}
}

// Rule 2b compares the maker only: the same maker's renamed product or file
// at the pinned path continues.
func TestSameMakerRenamedProductContinues(t *testing.T) {
	program := filepath.Join(t.TempDir(), "Chat", "Chat.exe")
	made := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example Chat", OriginalName: "Chat.exe"})
	renamed := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example Chat Pro", OriginalName: "ChatPro.exe"})
	other := testPublisherSubject(t, identity.Publisher{Organization: "Other Inc", CommonName: "Other Inc", Product: "Example Chat", OriginalName: "Chat.exe"})
	place := AppPlace{Account: placeAccount, Program: program}
	approved := ApprovedImage{Place: place, Image: strings.Repeat("a", 64), Size: 10, Signer: made, Maker: made}
	now := AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11, Signer: renamed, Maker: renamed, RunsScripts: true}
	if got := AppContinues(place, approved, now); got != AppContinuesAccepted {
		t.Fatalf("the same maker's renamed product: %q", got)
	}
	now.Signer, now.Maker = other, other
	if got := AppContinues(place, approved, now); got != AppContinuesAsked {
		t.Fatalf("another maker: %q", got)
	}
}

// The same maker's script runner swapped in where the pinned image ran no
// other scripts asks; the same maker's script runner after a script runner
// continues.
func TestSameMakerScriptRunnerAsks(t *testing.T) {
	program := filepath.Join(t.TempDir(), "Chat", "Chat.exe")
	made := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example Chat", OriginalName: "Chat.exe"})
	runner := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example Shell", OriginalName: "Shell.exe"})
	place := AppPlace{Account: placeAccount, Program: program}
	now := AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11, Signer: runner, Maker: runner, RunsScripts: true}
	plain := ApprovedImage{Place: place, Image: strings.Repeat("a", 64), Size: 10, Signer: made, Maker: made, Plain: true}
	if got := AppContinues(place, plain, now); got != AppContinuesAsked {
		t.Fatalf("the same maker's script runner after a plain program: %q", got)
	}
	scripts := plain
	scripts.Plain = false
	if got := AppContinues(place, scripts, now); got != AppContinuesAccepted {
		t.Fatalf("the same maker's script runner after a script runner: %q", got)
	}
}
