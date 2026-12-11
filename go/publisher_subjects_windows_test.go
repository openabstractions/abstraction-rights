//go:build oa_identitytest && windows

package rights

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
	"golang.org/x/sys/windows"
)

// These tests run the production path from a connecting process to a
// decision: a real child process at an app's path connects over a named
// pipe, identity binds it (Bind: the held image, the path checks, the
// signature read), and the decision policy decides from that peer with its
// real state file and schema. Windows' trust anchor is replaced by
// identity.IdentityTestTrust for the test's own builds: a test certificate
// would have to be added to the machine's trusted roots, a system security
// setting. The positive OS path is identity's
// TestWindowsSignedProgramNamesItsPublisherAndProduct, over a program
// Windows itself signed.

const publisherAction = "test.publisher/use"

var publisherPipes atomic.Int64

// appBuild is one build of the test app: this test binary's bytes plus a
// tail naming the build, so each build has its own hash.
func appBuild(t *testing.T, tag string) []byte {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	return append(data, []byte("\x00oa-publisher-test-build:"+tag)...)
}

func buildHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// install puts a build at path, replacing what is there.
func install(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	staged := path + ".new"
	if err := os.WriteFile(staged, data, 0o700); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := os.Rename(staged, path)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("install %s: %v", path, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// connect starts the app at path, accepts its connection and binds it as a
// receiving service does. The app exits when the test ends or stop is
// called.
func connect(t *testing.T, path string) (*identity.Peer, func()) {
	t.Helper()
	return connectThrough(t, path, "")
}

// connectThrough is connect for the program path, started by the host
// program when host is set.
func connectThrough(t *testing.T, path, host string) (*identity.Peer, func()) {
	t.Helper()
	name := fmt.Sprintf(`\\.\pipe\oa-rights-publisher-%d-%d`, os.Getpid(), publisherPipes.Add(1))
	n, _ := windows.UTF16PtrFromString(name)
	server, err := windows.CreateNamedPipe(n, windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path)
	cmd.Env = append(os.Environ(), publisherChildEnv+"="+name)
	if host != "" {
		cmd = exec.Command(host)
		cmd.Env = append(os.Environ(), publisherChildEnv+"="+name, publisherHostEnv+"="+path)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(server)
		t.Fatal(err)
	}
	connected := make(chan error, 1)
	go func() {
		err := windows.ConnectNamedPipe(server, nil)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			err = nil
		}
		connected <- err
	}()
	select {
	case err := <-connected:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the app did not connect")
	}
	at := time.Now()
	hello := make([]byte, 1)
	var read uint32
	if err := windows.ReadFile(server, hello, &read, nil); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		windows.CloseHandle(server)
		cmd.Wait()
	}
	t.Cleanup(stop)
	binding, err := identity.Bind(identity.Handle(server), &identity.Options{ConnectedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := binding.Peer()
	if err != nil {
		t.Fatal(err)
	}
	return peer, stop
}

type publisherFixture struct {
	policy  *DecisionPolicy
	state   string
	account string
	app     string
	builds  map[string][]byte
}

func newPublisherFixture(t *testing.T) *publisherFixture {
	t.Helper()
	return newPublisherFixtureWith(t, nil)
}

// publisherBuild is one more build of the fixture app and the signature the
// test trust gives it; a nil code leaves it unsigned.
type publisherBuild struct {
	data []byte
	code *identity.Code
}

// newPublisherFixtureWith is newPublisherFixture with more builds, by tag.
func newPublisherFixtureWith(t *testing.T, more map[string]publisherBuild) *publisherFixture {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := personfolders.TempDir(t)
	state := filepath.Join(dir, "state", "rights", "decisions.json")
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadDecisionPolicy(state, []string{publisherAction})
	if err != nil {
		t.Fatal(err)
	}
	policy.OwnPublisher = func() (identity.Publisher, bool) {
		return identity.Publisher{Organization: "OpenAbstractions Test", CommonName: "OpenAbstractions Test", Product: "OpenAbstractions"}, true
	}
	f := &publisherFixture{policy: policy, state: state, account: current.Uid, app: filepath.Join(dir, "Apps", "Chat", "Chat.exe"), builds: map[string][]byte{}}
	// A flight a decision left running ends before its folder
	// is removed.
	t.Cleanup(func() { f.policy.waitPinFlights() })
	signed := identity.Code{Organization: "Example Software Ltd", CommonName: "Example Software Ltd", Product: "Example Chat", OriginalName: "Chat.exe"}
	other := identity.Code{Organization: "Other Publisher Inc", CommonName: "Other Publisher Inc", Product: "Example Chat", OriginalName: "Chat.exe"}
	own := identity.Code{Organization: "OpenAbstractions Test", CommonName: "OpenAbstractions Test", Product: "OpenAbstractions", OriginalName: "Chat.exe"}
	trust := map[string]identity.Code{}
	for tag, code := range map[string]*identity.Code{"1.0": &signed, "1.1": &signed, "2.0": &signed, "unsigned": nil, "other": &other, "own": &own} {
		data := appBuild(t, tag)
		f.builds[tag] = data
		if code != nil {
			trust[buildHash(data)] = *code
		}
	}
	for tag, build := range more {
		f.builds[tag] = build.data
		if build.code != nil {
			trust[buildHash(build.data)] = *build.code
		}
	}
	identity.IdentityTestTrust(t, trust)
	return f
}

func (f *publisherFixture) pathSubject(path string) wire.Subject {
	return wire.Subject{Account: f.account, Program: identity.CanonicalProgramPath(filepath.Clean(path))}
}

const publisherSubjectWant = "publisher:Example Software Ltd;Example Software Ltd;;;/Example Chat;Chat.exe"

// require decides one use for peer as an in-process receiving service does
// (DecisionPolicy.Require), returning the outcome.
func (f *publisherFixture) require(t *testing.T, peer *identity.Peer, resource string) string {
	t.Helper()
	err := f.policy.Require(context.Background(), peer, publisherAction, resource)
	if err == nil {
		return "permitted"
	}
	var d *enforce.DecisionError
	if errors.As(err, &d) {
		return d.Outcome
	}
	t.Fatalf("decision: %v", err)
	return ""
}

func (f *publisherFixture) stateFile(t *testing.T) decisionFile {
	t.Helper()
	data, err := os.ReadFile(f.state)
	if err != nil {
		t.Fatal(err)
	}
	var file decisionFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestSignedAppKeepsItsGrantAcrossUpdatesAndPathRuleConverts(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	// A rule written before publisher subjects: it names the path.
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}

	peer, stop := connect(t, f.app)
	if got, ok := identity.PublisherSubjectOf(peer); !ok || got != publisherSubjectWant {
		t.Fatalf("publisher subject %q %v (code %v)", got, ok, peer.Code)
	}
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("1.0 at its next proven connection: %s", got)
	}
	state := f.stateFile(t)
	if len(state.Rules) != 1 || state.Rules[0].Subject.Program != publisherSubjectWant {
		t.Fatalf("the path rule did not convert: %+v", state.Rules)
	}
	stop()

	// An update replaces the program at the same path, signed by the same
	// publisher.
	install(t, f.app, f.builds["1.1"])
	peer, stop = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("1.1 at the same path: %s", got)
	}
	stop()

	// A Squirrel-style update installs into a new folder.
	moved := filepath.Join(filepath.Dir(filepath.Dir(f.app)), "Chat", "app-2.0", "Chat.exe")
	install(t, moved, f.builds["2.0"])
	peer, _ = connect(t, moved)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("2.0 in a new folder: %s", got)
	}
	if got := f.require(t, peer, "other-resource"); got != "not_granted" {
		t.Fatalf("an ungranted resource: %s", got)
	}

	// A copy of the signed program outside the publisher's install roots
	// (beside libraries its signature does not cover) keeps its path
	// subject and its own rules: none.
	copied := filepath.Join(personfolders.TempDir(t), "Elsewhere", "Chat.exe")
	install(t, copied, f.builds["2.0"])
	elsewhere, _ := connect(t, copied)
	if got := f.require(t, elsewhere, "chat"); got != "not_granted" {
		t.Fatalf("a copy outside the install roots: %s", got)
	}

	// Reads and revokes that name the converted path reach the publisher's
	// rule.
	if read := f.policy.ReadRule(f.pathSubject(f.app), publisherAction, "chat"); read.Outcome != wire.RuleReadOutcomeFound || read.Record.Rule.Subject != f.pathSubject(f.app) {
		t.Fatalf("read by path: %+v", read)
	}

	// The conversion is in the hash-chained audit.
	log, err := VerifyAuditLog(AuditPathFor(f.state))
	if err != nil {
		t.Fatal(err)
	}
	converted := false
	for _, e := range log.Entries {
		if e.Cause == AuditCausePublisher && e.Change == "added" && strings.Contains(string(e.After), publisherSubjectWant) {
			converted = true
		}
	}
	if !converted {
		t.Fatalf("no publisher conversion in the audit: %+v", log.Entries)
	}
	if err := AuditMatchesState(AuditPathFor(f.state), f.state); err != nil {
		t.Fatalf("audit and state: %v", err)
	}
	if err := f.policy.Revoke(f.pathSubject(f.app), publisherAction, "chat"); err != nil {
		t.Fatal(err)
	}
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("after a revoke by path: %s", got)
	}
}

func TestUnsignedReplacementGetsNothing(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("signed app: %s", got)
	}
	stop()

	install(t, f.app, f.builds["unsigned"])
	peer, _ = connect(t, f.app)
	if _, ok := identity.PublisherSubjectOf(peer); ok {
		t.Fatal("an unsigned program named a publisher")
	}
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("an unsigned program at the signed app's path: %s", got)
	}
	// A decision that carries no peer, after the file changed, reads the
	// path's own rules: none.
	if got := f.policy.Decide(f.pathSubject(f.app), publisherAction, "chat").Outcome; got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("peer-less decision for the replaced file: %v", got)
	}
}

func TestDifferentPublisherGetsNothingAndIsAskedAgain(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("signed app: %s", got)
	}
	stop()

	install(t, f.app, f.builds["other"])
	peer, stop = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("a build signed by another publisher: %s", got)
	}
	// not_granted is the outcome that asks the person (RIGHTS-R4, asks
	// ASK-A6). Their Allow writes the rule for the asking program, and the
	// next proven connection keys it on the new publisher, leaving the first
	// publisher's rules with the first publisher.
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("after the person's Allow: %s", got)
	}
	stop()
	state := f.stateFile(t)
	if len(state.Rules) != 2 {
		t.Fatalf("each publisher keeps its own rule: %+v", state.Rules)
	}

	// OA's own publisher names no publisher subject: its path rules decide.
	install(t, f.app, f.builds["own"])
	peer, _ = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("OA's own program reads the path's rules, of which there are none: %s", got)
	}
}

func TestColdPublisherGrantNeedsMatchingPeer(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, _ := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("initial conversion: %s", got)
	}
	f.policy.Close()
	state := f.stateFile(t)
	if !boundTo(state, path, publisherSubjectWant) || !installedUnder(state, path, publisherSubjectWant) ||
		len(state.Rules) != 1 || state.Rules[0].Subject.Program != publisherSubjectWant {
		t.Fatal("expected a durable publisher binding, approved root and publisher rule")
	}

	// Reopen the policy while the same signed process is still connected.
	// Only the second decision carries its identity.
	cold, err := LoadDecisionPolicy(f.state, []string{publisherAction})
	if err != nil {
		t.Fatal(err)
	}
	defer cold.Close()
	cold.OwnPublisher = f.policy.OwnPublisher
	f.policy = cold
	if got := cold.Decide(path, publisherAction, "chat"); got.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("cold peerless decision: %+v", got)
	}
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("matching signed process: %s", got)
	}
}

func TestPeerlessDecisionUsesTheProvenPublisherWhileTheFileIsUnchanged(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("signed app: %s", got)
	}
	// A resource owner deciding a held lease again carries no peer.
	if got := f.policy.Decide(f.pathSubject(f.app), publisherAction, "chat").Outcome; got != wire.DecisionOutcomePermitted {
		t.Fatalf("peer-less decision with the proven file in place: %v", got)
	}
	stop()
	install(t, f.app, f.builds["unsigned"])
	if got := f.policy.Decide(f.pathSubject(f.app), publisherAction, "chat").Outcome; got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("peer-less decision after the file changed: %v", got)
	}
}

func TestPublisherRulesDecideTheLegacyPermissionEffectAndExplanation(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", false); err != nil {
		t.Fatal(err)
	}
	peer, _ := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "denied" {
		t.Fatalf("converted block: %s", got)
	}
	ctx := WithBoundPeer(context.Background(), peer)
	explained := f.policy.ExplainForContext(ctx, f.pathSubject(f.app), publisherAction, "chat")
	if explained.Outcome != wire.DecisionOutcomeDenied {
		t.Fatalf("explanation of the converted block: %+v", explained)
	}
	// Without a peer, while the proven file is unchanged.
	if got := f.policy.ExplainForContext(context.Background(), f.pathSubject(f.app), publisherAction, "chat").Outcome; got != wire.DecisionOutcomeDenied {
		t.Fatalf("peer-less explanation: %v", got)
	}
}

// An unsigned image at a path a publisher took over gets nothing.
func TestUnsignedImageAtPublisherPathGetsNothing(t *testing.T) {
	f := newPublisherFixture(t)
	path := f.pathSubject(f.app)
	install(t, f.app, f.builds["1.0"])
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("signed app: %s", got)
	}
	stop()
	install(t, f.app, f.builds["unsigned"])
	peer, stop = connect(t, f.app)
	defer stop()
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("unsigned image: %s, want not_granted", got)
	}
}
