package rights

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// realMaker is one real program's signer fields and whether it runs other
// scripts, as identity's fixture records them.
type realMaker struct {
	Program      string `json:"program"`
	Trusted      bool   `json:"trusted"`
	Catalog      bool   `json:"catalog"`
	Organization string `json:"organization"`
	CommonName   string `json:"common_name"`
	Country      string `json:"country"`
	State        string `json:"state"`
	Locality     string `json:"locality"`
	SerialNumber string `json:"serial_number"`
	Jurisdiction string `json:"jurisdiction"`
	Product      string `json:"product"`
	OriginalName string `json:"original_name"`
	RunsScripts  bool   `json:"runs_scripts"`
}

// realMakers reads identity's real-makers fixture and spells each maker.
func realMakers(t *testing.T) ([]realMaker, []string) {
	t.Helper()
	data, err := os.ReadFile(privateInput(t, "..", "..", "abstraction-identity", "testdata", "real-makers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var makers []realMaker
	if err := json.Unmarshal(data, &makers); err != nil || len(makers) != 4 {
		t.Fatalf("the fixture: %v", err)
	}
	spelled := make([]string, len(makers))
	for i, m := range makers {
		code := identity.Code{Trusted: m.Trusted, Catalog: m.Catalog, Organization: m.Organization, CommonName: m.CommonName, Country: m.Country, State: m.State, Locality: m.Locality,
			SerialNumber: m.SerialNumber, Jurisdiction: m.Jurisdiction, Product: m.Product, OriginalName: m.OriginalName}
		maker, ok := identity.MakerOfCode(code, identity.ProofBound)
		if !ok {
			t.Fatalf("%s names no maker", m.Program)
		}
		spelled[i], _ = maker.String()
	}
	return makers, spelled
}

// For each of the four real programs, a new image by the same maker at the
// same path continues with no question, whether or not it names a product.
func TestSameMakerUpdateContinuesForRealFiles(t *testing.T) {
	makers, spelled := realMakers(t)
	for i, m := range makers {
		program := filepath.Join(t.TempDir(), "App.exe")
		place := AppPlace{Account: placeAccount, Program: program}
		approved := ApprovedImage{Place: place, Image: strings.Repeat("a", 64), Size: 10, Maker: spelled[i], Plain: !m.RunsScripts}
		now := AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11, Maker: spelled[i], RunsScripts: m.RunsScripts}
		if got := AppContinues(place, approved, now); got != AppContinuesAccepted {
			t.Errorf("%s: the same maker's update: %q", m.Program, got)
		}
	}
}

// Another maker's image at a real program's path asks.
func TestOtherMakerAsksForRealFiles(t *testing.T) {
	makers, spelled := realMakers(t)
	for i, m := range makers {
		for j, other := range makers {
			if other.Organization == m.Organization {
				continue
			}
			program := filepath.Join(t.TempDir(), "App.exe")
			place := AppPlace{Account: placeAccount, Program: program}
			approved := ApprovedImage{Place: place, Image: strings.Repeat("a", 64), Size: 10, Maker: spelled[i], Plain: !m.RunsScripts}
			now := AppImage{Program: program, Digest: strings.Repeat("b", 64), Size: 11, Maker: spelled[j], RunsScripts: m.RunsScripts}
			if got := AppContinues(place, approved, now); got != AppContinuesAsked {
				t.Errorf("%s replaced by %s's image: %q", m.Program, other.Program, got)
			}
		}
	}
}

// privateInput guards a fixture of another repository: the private
// workspace runs the test, and a published checkout without the input skips.
func privateInput(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(parts...)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			t.Skipf("%s is private-workspace input this repository does not publish; the private gate runs this check", filepath.ToSlash(path))
		}
		t.Fatal(err)
	}
	return path
}
