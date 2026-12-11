//go:build oa_identitytest && windows

package rights

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/go/trustedpath"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// holdExclusively opens path with no sharing, as a scanner or backup tool
// does, until the returned function runs.
func holdExclusively(t *testing.T, path string) func() {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { _ = windows.CloseHandle(h) }
}

// A signer record another program holds is not read: the same signer's
// update answers unavailable, asks nothing, keeps the pin and the record, and
// the next call moves the pin with no question.
func TestHeldSignerRecordAsksNothing(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		t.Error("an unread signer record asked a question")
		return false
	}
	before, err := os.ReadFile(f.policy.imageSignersPath())
	if err != nil {
		t.Fatal(err)
	}
	install(t, f.app, builds["1.1"])
	release := holdExclusively(t, f.policy.imageSignersPath())
	got := f.requireOnce(t, context.Background())
	release()
	if got != "unavailable" {
		t.Fatalf("the update with its signer record held: %s", got)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(builds["1.0"]) {
		t.Fatalf("the pin moved while its signer record was unread: %+v", pins)
	}
	if after, err := os.ReadFile(f.policy.imageSignersPath()); err != nil || string(after) != string(before) {
		t.Fatalf("the signer record changed: %s %v", after, err)
	}
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the next call: %s", got)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(builds["1.1"]) {
		t.Fatalf("the next call did not move the pin: %+v", pins)
	}
}

// The pinned image itself decides without its signer record: a record
// another program holds leaves it permitted.
func TestHeldSignerRecordKeepsThePinnedImage(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	release := holdExclusively(t, f.policy.imageSignersPath())
	defer release()
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the pinned image with its signer record held: %s", got)
	}
}

// A caller whose time has ended reads no signer record: the answer is
// unread, never "no record".
func TestEndedCallerReadsNoSignerRecord(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	path := f.pathSubject(f.app)
	pin := imagePin{Account: path.Account, Program: path.Program, Image: buildHash(builds["1.0"])}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.policy.signerRecordOf(ended, pin); !errors.Is(err, errSignerRecordUnread) {
		t.Fatalf("an ended caller's read: %v", err)
	}
	if record, err := f.policy.signerRecordOf(context.Background(), pin); err != nil || record.Signer == "" && record.Maker == "" {
		t.Fatalf("the record after the ended read: %+v %v", record, err)
	}
}

// A damaged signer record is no record: the update asks, as before.
func TestDamagedSignerRecordStillAsks(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	if err := os.WriteFile(f.policy.imageSignersPath(), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	asked := false
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		asked = true
		return false
	}
	install(t, f.app, builds["1.1"])
	if got := f.requireOnce(t, context.Background()); got == "permitted" || got == "unavailable" {
		t.Fatalf("the update with a damaged signer record: %s", got)
	}
	if !asked {
		t.Fatal("a damaged signer record asked nothing")
	}
}

// A folder in the signer record's place is a damaged record, never "not
// read": the update asks, as with no record.
func TestSignerRecordFolderIsDamaged(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	if err := os.Remove(f.policy.imageSignersPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.policy.imageSignersPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	asked := false
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		asked = true
		return false
	}
	install(t, f.app, builds["1.1"])
	if got := f.requireOnce(t, context.Background()); got == "permitted" || got == "unavailable" {
		t.Fatalf("the update with a folder for its signer record: %s", got)
	}
	if !asked {
		t.Fatal("a folder for the signer record asked nothing")
	}
}

// Checks of an unchanged signed program start one signer record flight:
// once its record was read whole, no flight starts for that pin again.
func TestUnchangedProgramStartsOneSignerFlight(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.policy.waitPinFlights()
	var flights atomic.Int32
	signerFlightHook = func() { flights.Add(1) }
	t.Cleanup(func() { signerFlightHook = nil })
	peer, stop := connect(t, f.app)
	defer stop()
	for range 1000 {
		if err := f.policy.Require(context.Background(), peer, publisherAction, "chat"); err != nil {
			t.Fatalf("an unchanged program: %v", err)
		}
	}
	f.policy.waitPinFlights()
	if n := flights.Load(); n != 1 {
		t.Fatalf("1000 checks of an unchanged program started %d signer flights", n)
	}
}

// A pin that moves while a signer repair runs keeps its new record: the
// repair writes nothing over a record of another image at its path, and
// nothing is asked.
func TestPinMovedDuringSignerRepairKeepsItsRecord(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.policy.waitPinFlights()
	path := f.pathSubject(f.app)
	data, err := os.ReadFile(f.policy.imageSignersPath())
	if err != nil {
		t.Fatal(err)
	}
	var record imageSignerFile
	if err := json.Unmarshal(data, &record); err != nil || len(record.Signers) != 1 {
		t.Fatalf("the record: %s %v", data, err)
	}
	maker, signer := record.Signers[0].Maker, record.Signers[0].Signer
	record.Signers[0].Maker = ""
	if data, err = json.Marshal(record); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.policy.imageSignersPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		t.Error("a pin move during a signer repair asked a question")
		return false
	}
	moved := buildHash(builds["1.1"])
	signerRepairHook = func() {
		// The pin's move records the new image's signer first, then moves
		// the pin to it.
		if !f.policy.recordImageSigner(t.Context(), path, imageObservation{image: programImage{digest: moved, size: int64(len(builds["1.1"]))},
			signer: signer, maker: maker}) {
			t.Error("the moved pin's record was not written")
		}
		state := f.stateFile(t)
		for i, pin := range state.ImagePins {
			if pin.Account == path.Account && samePathName(pin.Program, path.Program) {
				state.ImagePins[i].Image, state.ImagePins[i].Size = moved, int64(len(builds["1.1"]))
			}
		}
		data, err := json.Marshal(state)
		if err == nil {
			err = os.WriteFile(f.state, data, 0o600)
		}
		if err != nil {
			t.Error("the pin did not move:", err)
		}
	}
	t.Cleanup(func() { signerRepairHook = nil })
	var logged strings.Builder
	var logMu sync.Mutex
	f.policy.Logger = slog.New(slog.NewTextHandler(writerFunc(func(b []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logged.Write(b)
	}), nil))
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the unchanged program: %s", got)
	}
	f.policy.waitPinFlights()
	logMu.Lock()
	text := logged.String()
	logMu.Unlock()
	if strings.Contains(text, "recorded again") || strings.Contains(text, "gained its maker") {
		t.Fatalf("a repair that wrote nothing logged a repair: %s", text)
	}
	pin := imagePin{Account: path.Account, Program: path.Program, Image: buildHash(builds["1.0"])}
	if _, settled := f.policy.signerSettled.Load(signerSettledKey{pinFlightName("signer", path), pin.Image}); settled {
		t.Fatal("a repair that wrote nothing settled its pin; the next check would not try again")
	}
	signers, err := f.policy.readImageSigners(t.Context())
	// The moved pin's record stands with its maker. The earlier image's
	// record stays as the test left it, without a maker, until the next
	// signer record drops it.
	if err != nil {
		t.Fatal(err)
	}
	var movedKept bool
	for _, s := range signers {
		switch s.Image {
		case moved:
			movedKept = s.Maker == maker
		case pin.Image:
			if s.Maker != "" {
				t.Fatalf("the repair wrote the earlier image's maker: %+v", signers)
			}
		default:
			t.Fatalf("an unexpected record after the repair: %+v", signers)
		}
	}
	if !movedKept {
		t.Fatalf("the moved pin's record after the repair: %+v", signers)
	}
}

// A publisher binding whose signer record is not read is not known: the
// rule subject is held, so the decision is unavailable unless a path Block
// decides.
func TestBoundPublisherWithUnreadRecordIsHeld(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	saved := appTrustedExecutable
	appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
		if samePathName(program, f.app) {
			return nil
		}
		return saved(program, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })
	for _, build := range []string{"unsigned", "1.0"} {
		install(t, f.app, f.builds[build])
		peer, stop := connect(t, f.app)
		if got := f.require(t, peer, "chat"); got != "permitted" {
			t.Fatalf("%s: %s", build, got)
		}
		stop()
	}
	f.policy.waitPinFlights()
	install(t, f.app, appBuild(t, "unsigned-third"))
	peer, stop := connect(t, f.app)
	defer stop()
	release := holdExclusively(t, f.policy.imageSignersPath())
	defer release()
	binding := f.policy.publisherRuleSubject(WithBoundPeer(context.Background(), peer), path, false)
	if !binding.held || binding.publisher != (wire.Subject{}) {
		t.Fatalf("a bound publisher with its record unread: %+v", binding)
	}
}

// writerFunc is an io.Writer from a function.
type writerFunc func([]byte) (int, error)

func (w writerFunc) Write(b []byte) (int, error) { return w(b) }
