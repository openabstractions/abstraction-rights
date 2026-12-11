//go:build oa_identitytest && windows

package rights

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"golang.org/x/sys/windows"
)

// legacySignerRecord rewrites the signer record as 0.9.0 and the .4 preview
// wrote it: the publisher subject alone, with no maker and no plain mark.
// signer replaces a record's empty publisher subject.
func (f *publisherFixture) legacySignerRecord(t *testing.T, signer string) {
	t.Helper()
	data, err := os.ReadFile(f.policy.imageSignersPath())
	if err != nil {
		t.Fatal(err)
	}
	var record imageSignerFile
	if err := json.Unmarshal(data, &record); err != nil || len(record.Signers) != 1 {
		t.Fatalf("the signer record: %s %v", data, err)
	}
	if record.Signers[0].Signer == "" {
		record.Signers[0].Signer = signer
	}
	record.Signers[0].Maker, record.Signers[0].Plain = "", false
	if data, err = json.Marshal(record); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.policy.imageSignersPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// signerRecord is the one record of the signer file.
func (f *publisherFixture) signerRecord(t *testing.T) imageSigner {
	t.Helper()
	data, err := os.ReadFile(f.policy.imageSignersPath())
	if err != nil {
		t.Fatal(err)
	}
	var record imageSignerFile
	if err := json.Unmarshal(data, &record); err != nil || len(record.Signers) != 1 {
		t.Fatalf("the signer record: %s %v", data, err)
	}
	return record.Signers[0]
}

// noQuestions fails the test at any changed-program question.
func (f *publisherFixture) noQuestions(t *testing.T) {
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		t.Error("a question was asked")
		return false
	}
}

// A record written before the maker was kept gains it with no question at
// the next check of the unchanged pinned image, read from those bytes with
// its true plain mark; the same maker's next image then continues.
func TestLegacyPinGainsMakerWithoutQuestion(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.legacySignerRecord(t, "")
	f.noQuestions(t)
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the unchanged pinned image: %s", got)
	}
	// The repair is written after the decision.
	f.policy.waitPinFlights()
	record := f.signerRecord(t)
	if maker, ok := identity.ParseMaker(record.Maker); !ok || maker.Organization != "Example Software Ltd" || record.Plain {
		t.Fatalf("the repaired record: %+v", record)
	}
	install(t, f.app, builds["1.1"])
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the same maker's next image after the repair: %s", got)
	}
}

// A record without its maker has an unknown plain mark: a change to an image
// that runs other scripts asks, while the same maker's plain image
// continues (amendment 15 item 2).
func TestPlainToRunnerAsks(t *testing.T) {
	// No original file name, as OpenCode.exe and codex.exe: no publisher
	// subject, so the image is pinned with its maker.
	signed := identity.Code{Organization: "Example Software Ltd", CommonName: "Example Software Ltd", Product: "Example Chat"}
	plain, plainNext, runner := appBuild(t, "plain-1.0"), appBuild(t, "plain-1.1"), electronBuild(t, "runner")
	f := newPublisherFixtureWith(t, map[string]publisherBuild{"plain-1.0": {data: plain, code: &signed}, "plain-1.1": {data: plainNext, code: &signed},
		"electron-runner": {data: runner, code: &signed}})
	install(t, f.app, plain)
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the allowed plain image: %s", got)
	}
	if record := f.signerRecord(t); record.Maker == "" || !record.Plain {
		t.Fatalf("a plain image recorded as a runner: %+v", record)
	}
	f.legacySignerRecord(t, testPublisherSubject(t, identity.Publisher{Organization: "Example Software Ltd", CommonName: "Example Software Ltd",
		Product: "Example Chat", OriginalName: "Chat.exe"}))
	asked := 0
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool { asked++; return false }
	install(t, f.app, runner)
	if got := f.requireOnce(t, context.Background()); got == "permitted" || asked == 0 {
		t.Fatalf("the same maker's runner over a legacy record: %s, %d questions", got, asked)
	}
	install(t, f.app, plainNext)
	asked = 0
	if got := f.requireOnce(t, context.Background()); got != "permitted" || asked != 0 {
		t.Fatalf("the same maker's plain image over a legacy record: %s, %d questions", got, asked)
	}
}

// The signer record has the decision file's protection: the same owner and
// the same access list (amendment 15 item 3). A writer who can change it
// can already change the rules.
func TestImageSignersFileHasTheDecisionFilesProtection(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	protection := func(path string) string {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	if state, signers := protection(f.state), protection(f.policy.imageSignersPath()); state != signers {
		t.Fatalf("the decision file %s and the signer record %s differ", state, signers)
	}
}
