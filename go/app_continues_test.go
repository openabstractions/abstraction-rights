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

func TestAppContinuesSignerAndStagedRules(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "Vendor")
	program := filepath.Join(root, "app-1.0", "App.exe")
	approvedPublisher := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example App", OriginalName: "App.exe"})
	otherPublisher := testPublisherSubject(t, identity.Publisher{Organization: "Other Inc", CommonName: "Other Inc", Product: "Example App", OriginalName: "App.exe"})
	otherName := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Product: "Example App", OriginalName: "Other.exe"})
	place := AppPlace{Account: "account", Program: program}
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
		{"another account", AppPlace{Account: "other", Program: program}, approved, AppImage{Program: program, Digest: digest, Size: 10}, AppContinuesAsked},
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
