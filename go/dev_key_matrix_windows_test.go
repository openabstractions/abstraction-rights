//go:build oa_identitytest && windows

package rights

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// devSigning signs each build with one new self-signed code-signing key
// named oa-test-<random> in this account's certificate store, as dev trust
// makes one, and returns the signed builds and the key's list entry for
// publisher. The script removes only the certificate it made, by its
// thumbprint, with its key.
const devSigningScript = `$ErrorActionPreference = 'Stop'
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject ('CN=' + $env:OA_TEST_SUBJECT) -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(1)
try {
  foreach ($f in ($env:OA_FILES -split '\|')) {
    $r = Set-AuthenticodeSignature -FilePath $f -Certificate $c -HashAlgorithm SHA256
    if ($r.SignerCertificate -eq $null) { throw ('not signed: ' + $f + ' ' + $r.StatusMessage) }
  }
  [Convert]::ToBase64String($c.RawData)
} finally {
  Remove-Item ('Cert:\CurrentUser\My\' + $c.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue
  Remove-Item ('Cert:\CurrentUser\CA\' + $c.Thumbprint) -ErrorAction SilentlyContinue
}`

func devSignBuilds(t *testing.T, publisher string, builds ...[]byte) ([][]byte, identity.DevKey) {
	t.Helper()
	dir := t.TempDir()
	var files []string
	for i, data := range builds {
		path := filepath.Join(dir, "build"+string(rune('a'+i))+".exe")
		if err := os.WriteFile(path, data, 0o700); err != nil {
			t.Fatal(err)
		}
		files = append(files, path)
	}
	var tag [6]byte
	if _, err := rand.Read(tag[:]); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", devSigningScript)
	cmd.Env = append(os.Environ(), "OA_FILES="+strings.Join(files, "|"), "OA_TEST_SUBJECT=oa-test-"+hex.EncodeToString(tag[:]))
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("no Authenticode signing here: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	key := identity.DevKey{Platform: "windows", PublicKey: der, Publisher: publisher, Created: time.Now().UTC()}
	name, _, err := identity.EncodeDevTrustEntry(key)
	if err != nil {
		t.Fatal(err)
	}
	key.KeyID = strings.TrimSuffix(name, ".json")
	signed := make([][]byte, len(files))
	for i, path := range files {
		if signed[i], err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}
	return signed, key
}

// devMatrix is the publisher fixture with a path rule for the app and the
// development trust list under the test's control.
type devMatrix struct {
	*publisherFixture
	list func([]identity.DevKey)
}

func newDevMatrix(t *testing.T) devMatrix {
	t.Helper()
	f := newPublisherFixture(t)
	return devMatrix{publisherFixture: f, list: identity.IdentityTestDevTrust(t, nil)}
}

// run installs build at the app path, starts it and decides one use.
func (m devMatrix) run(t *testing.T, build []byte) string {
	t.Helper()
	install(t, m.app, build)
	peer, stop := connect(t, m.app)
	defer stop()
	return m.require(t, peer, "chat")
}

// allow grants the use to the subject the build stands for: a rule
// written for its path, which its first proven connection converts to its
// publisher subject when it has one.
func (m devMatrix) allow(t *testing.T, build []byte) {
	t.Helper()
	install(t, m.app, build)
	if err := m.policy.Set(m.pathSubject(m.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, m.app)
	defer stop()
	if got := m.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("the granted build: %s", got)
	}
}

// A rebuild signed with a listed key keeps the rules of its dev-publisher
// subject.
func TestDevKeyRebuildKeepsRules(t *testing.T) {
	m := newDevMatrix(t)
	builds, key := devSignBuilds(t, "oa-test-dev", versionedBuild(t, "dev-1"), versionedBuild(t, "dev-2"))
	m.list([]identity.DevKey{key})
	install(t, m.app, builds[0])
	peer, stop := connect(t, m.app)
	standing := m.policy.peerStanding(t, peer)
	stop()
	if standing.Outcome != ImageSameSigner || !strings.HasPrefix(standing.Publisher, identity.DevPublisherSubjectPrefix+"oa-test-dev/") {
		t.Fatalf("listed key: %+v", standing)
	}
	m.allow(t, builds[0])
	if got := m.run(t, builds[1]); got != "permitted" {
		t.Fatalf("rebuild: %s", got)
	}
}

// A build signed with an unlisted key, or a tampered signed build, stands
// as unsigned: it pins its image, and the next image is refused.
func TestUnlistedOrTamperedDevBuildIsPinnedAsUnsigned(t *testing.T) {
	builds, key := devSignBuilds(t, "oa-test-dev", versionedBuild(t, "dev-1"), versionedBuild(t, "dev-2"))
	tampered := append([]byte(nil), builds[1]...)
	tampered[len(tampered)/3] ^= 0xff
	for name, listed := range map[string][]identity.DevKey{"unlisted": nil, "tampered": {key}} {
		t.Run(name, func(t *testing.T) {
			m := newDevMatrix(t)
			m.list(listed)
			first, second := builds[0], builds[1]
			if name == "tampered" {
				first, second = tampered, appBuild(t, "unsigned-2")
			}
			install(t, m.app, first)
			peer, stop := connect(t, m.app)
			standing := m.policy.peerStanding(t, peer)
			stop()
			if standing.Outcome != ImageSame || standing.Publisher != "" {
				t.Fatalf("first image: %+v", standing)
			}
			if err := m.policy.Set(m.pathSubject(m.app), publisherAction, "chat", true); err != nil {
				t.Fatal(err)
			}
			if got := m.run(t, first); got != "permitted" {
				t.Fatalf("pinned image: %s", got)
			}
			if got := m.run(t, second); got != "not_granted" {
				t.Fatalf("next image: %s", got)
			}
		})
	}
}

// Moving from a development build to a release build asks again, and so
// does moving back: the path's pin names the newest signer, and the two
// subjects share no rules.
func TestDevToReleaseAndBackAsksAgain(t *testing.T) {
	m := newDevMatrix(t)
	builds, key := devSignBuilds(t, "oa-test-dev", versionedBuild(t, "dev-1"), versionedBuild(t, "dev-2"))
	m.list([]identity.DevKey{key})
	m.allow(t, builds[0])
	if got := m.run(t, m.builds["1.0"]); got != "not_granted" {
		t.Fatalf("release build after dev: %s", got)
	}
	m.allow(t, m.builds["1.0"])
	if got := m.run(t, builds[1]); got != "not_granted" {
		t.Fatalf("dev build after release: %s", got)
	}
}

// Removing the entry while the program runs ends its standing at its next
// call.
func TestRemovedDevKeyLosesStandingAtTheNextCall(t *testing.T) {
	m := newDevMatrix(t)
	builds, key := devSignBuilds(t, "oa-test-dev", versionedBuild(t, "dev-1"))
	m.list([]identity.DevKey{key})
	m.allow(t, builds[0])
	install(t, m.app, builds[0])
	peer, stop := connect(t, m.app)
	defer stop()
	if got := m.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("listed: %s", got)
	}
	m.list(nil)
	if got := m.require(t, peer, "chat"); got == "permitted" {
		t.Fatal("a removed key kept its standing")
	}
}

// After rotation a build signed with the new key for the same publisher
// keeps the rules.
func TestRotatedDevKeyKeepsRules(t *testing.T) {
	m := newDevMatrix(t)
	old, oldKey := devSignBuilds(t, "oa-test-dev", versionedBuild(t, "dev-1"))
	rotated, newKey := devSignBuilds(t, "oa-test-dev", versionedBuild(t, "dev-2"))
	m.list([]identity.DevKey{oldKey})
	m.allow(t, old[0])
	m.list([]identity.DevKey{newKey})
	if got := m.run(t, rotated[0]); got != "permitted" {
		t.Fatalf("new key: %s", got)
	}
	if got := m.run(t, old[0]); got == "permitted" {
		t.Fatal("the rotated-out key kept its standing")
	}
}

// Removing a key and adding the same key back leaves the app's grants as
// they were: while the key is off the list the app is refused, and its
// rules and pin stay untouched.
func TestReaddedDevKeyKeepsTheGrants(t *testing.T) {
	m := newDevMatrix(t)
	builds, key := devSignBuilds(t, "oa-test-dev", versionedBuild(t, "dev-1"))
	m.list([]identity.DevKey{key})
	m.allow(t, builds[0])
	before := m.stateFile(t)
	m.list(nil)
	if got := m.run(t, builds[0]); got == "permitted" {
		t.Fatal("a removed key kept its standing")
	}
	m.list([]identity.DevKey{key})
	if got := m.run(t, builds[0]); got != "permitted" {
		t.Fatalf("the same key added back: %s", got)
	}
	after := m.stateFile(t)
	if len(after.Rules) != len(before.Rules) || len(after.Rules) == 0 || after.Rules[0].Subject != before.Rules[0].Subject {
		t.Fatalf("rules changed: before %+v after %+v", before.Rules, after.Rules)
	}
	// The program's claim is unchanged: it still binds to the dev publisher
	// subject, and no unsigned image pin took it over while the key was off
	// the list.
	if len(before.PublisherBindings) == 0 || len(after.PublisherBindings) != len(before.PublisherBindings) {
		t.Fatalf("publisher bindings: before %+v after %+v", before.PublisherBindings, after.PublisherBindings)
	}
	for i := range before.PublisherBindings {
		b, a := before.PublisherBindings[i], after.PublisherBindings[i]
		if a.Program != b.Program || a.Publisher != b.Publisher || a.Root != b.Root {
			t.Fatalf("the claim moved: before %+v after %+v", b, a)
		}
	}
	for _, pin := range after.ImagePins {
		if pin.Program == before.PublisherBindings[0].Program {
			t.Fatalf("an unsigned image pin claims the dev build: %+v", pin)
		}
	}
}
