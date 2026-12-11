//go:build oa_identitytest && linux

package rights

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

const linuxPeerSocket = "OA_RIGHTS_LINUX_PEER_SOCKET"

// TestLinuxRightsPeerHelper is the app: a copy of this test binary that
// connects and holds the connection until its stdin closes.
func TestLinuxRightsPeerHelper(t *testing.T) {
	path := os.Getenv(linuxPeerSocket)
	if path == "" {
		return
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.Copy(io.Discard, os.Stdin)
}

// linuxApp is a real decision policy and an app path in a new folder under
// the home folder.
type linuxApp struct {
	policy  *DecisionPolicy
	app     string
	account string
}

func newLinuxApp(t *testing.T) linuxApp {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "oa-rights-linux-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state", "decisions.json")
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadDecisionPolicy(state, []string{publisherAction})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { policy.waitPinFlights() })
	return linuxApp{policy: policy, app: filepath.Join(dir, "apps", "chat"), account: current.Uid}
}

const publisherAction = "test.publisher/use"

// linuxBuild is this test binary's bytes with a tail naming the build.
func linuxBuild(t *testing.T, tag string) []byte {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	return append(data, []byte("\x00oa-linux-build:"+tag)...)
}

// install puts build at the app path with its signature, or none.
func (a linuxApp) install(t *testing.T, build, sig []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(a.app), 0o700); err != nil {
		t.Fatal(err)
	}
	staged := a.app + ".new"
	if err := os.WriteFile(staged, build, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, a.app); err != nil {
		t.Fatal(err)
	}
	os.Remove(a.app + identity.DetachedSignatureSuffix)
	if sig != nil {
		if err := os.WriteFile(a.app+identity.DetachedSignatureSuffix, sig, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// connect starts the app, accepts its connection, binds it as a receiving
// service does and is the peer.
func (a linuxApp) connect(t *testing.T) *identity.Peer {
	t.Helper()
	dir, err := os.MkdirTemp("", "oarl")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cmd := exec.CommandContext(t.Context(), a.app, "-test.run=^TestLinuxRightsPeerHelper$")
	cmd.Env = append(os.Environ(), linuxPeerSocket+"="+socket)
	hold, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hold.Close(); cmd.Wait() })
	if deadline, ok := t.Deadline(); ok {
		l.SetDeadline(deadline)
	}
	conn, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	t.Cleanup(func() { conn.Close() })
	binding, err := identity.BindConn(conn, &identity.Options{ConnectedAt: at})
	if errors.Is(err, identity.ErrNoBinding) {
		t.Skip("this kernel cannot bind a peer")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { binding.Close() })
	peer, err := binding.Peer()
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func (a linuxApp) require(t *testing.T, peer *identity.Peer) string {
	t.Helper()
	err := a.policy.Require(context.Background(), peer, publisherAction, "chat")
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

func (a linuxApp) standing(t *testing.T, peer *identity.Peer) ImageStanding {
	t.Helper()
	ev, subject, ok := a.policy.PeerImageEvidence(context.Background(), peer)
	if !ok {
		return ImageStanding{Outcome: ImageRefused}
	}
	return a.policy.ImageStanding(context.Background(), ev, a.policy.PinOf(context.Background(), subject))
}

// allow is the person's Allow for the app path, then one permitted use.
func (a linuxApp) allow(t *testing.T) {
	t.Helper()
	if err := a.policy.Set(wire.Subject{Account: a.account, Program: a.app}, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if got := a.require(t, a.connect(t)); got != "permitted" {
		t.Fatalf("the allowed build: %s", got)
	}
}

// An unsigned plug in a home folder stands by its image: the person's one
// Allow lets it connect, and a rebuild asks again.
func TestLinuxPlugInHomeFolderAsksAndPins(t *testing.T) {
	a := newLinuxApp(t)
	a.install(t, linuxBuild(t, "1"), nil)
	if got := a.require(t, a.connect(t)); got == "permitted" {
		t.Fatal("an unsigned plug was permitted before the Allow")
	}
	if s := a.standing(t, a.connect(t)); s.Outcome != ImageSame || s.Publisher != "" {
		t.Fatalf("first image: %+v", s)
	}
	a.allow(t)
	a.install(t, linuxBuild(t, "2"), nil)
	if got := a.require(t, a.connect(t)); got == "permitted" {
		t.Fatal("a rebuild of an unsigned plug kept the Allow")
	}
}

// A release-signed upgrade, signed with a renewed certificate of the same
// subject from the release authority, keeps the rules of the earlier build.
func TestLinuxReleaseSignedUpgradeKeepsRules(t *testing.T) {
	subject := pkix.Name{Organization: []string{"OpenAbstractions Test"}, CommonName: "OpenAbstractions Test"}
	ca := identity.IdentityTestNewSigner(t, pkix.Name{CommonName: "OA Test Release CA"}, nil, true)
	rawSubject, err := asn1.Marshal(subject.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	identity.SetReleaseSigner([]*x509.Certificate{ca.Cert}, rawSubject)
	t.Cleanup(func() { identity.SetReleaseSigner(nil, nil) })
	a := newLinuxApp(t)
	first := linuxBuild(t, "1.0")
	leaf := identity.IdentityTestNewSigner(t, subject, &ca, false)
	a.install(t, first, leaf.Sign(t, first))
	s := a.standing(t, a.connect(t))
	if s.Outcome != ImageSameSigner || !strings.HasPrefix(s.Publisher, identity.PublisherSubjectPrefix) {
		t.Fatalf("release build: %+v", s)
	}
	a.allow(t)
	upgrade := linuxBuild(t, "1.1")
	renewed := identity.IdentityTestNewSigner(t, subject, &ca, false)
	a.install(t, upgrade, renewed.Sign(t, upgrade))
	if got := a.require(t, a.connect(t)); got != "permitted" {
		t.Fatalf("the upgrade: %s", got)
	}
	stranger := identity.IdentityTestNewSigner(t, subject, nil, false)
	a.install(t, upgrade, stranger.Sign(t, upgrade))
	if s := a.standing(t, a.connect(t)); s.Outcome == ImageSameSigner {
		t.Fatalf("a self-signed certificate with the release subject stands: %+v", s)
	}
}
