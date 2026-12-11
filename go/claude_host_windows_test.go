//go:build oa_identitytest && windows

package rights

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// A host is not a subject. Claude Code's claude.exe starts OA's helper from one
// version folder and, after an update, from a new one. The helper keeps its
// rules, no question is raised, and no image pin is written for either host
// path.
func TestClaudeHostUpdateAsksNothing(t *testing.T) {
	signed := identity.Code{Organization: "Example Software Ltd", CommonName: "Example Software Ltd", Product: "Example Helper"}
	maker := identity.Code{Organization: "Anthropic, PBC", CommonName: "Anthropic, PBC", Product: "Claude Code"}
	helperBuild, oldHost, newHost := appBuild(t, "helper"), appBuild(t, "claude-2.1.354"), appBuild(t, "claude-2.1.360")
	f := newPublisherFixtureWith(t, map[string]publisherBuild{"helper": {data: helperBuild, code: &signed}, "claude-2.1.354": {data: oldHost, code: &maker},
		"claude-2.1.360": {data: newHost, code: &maker}})
	root := filepath.Dir(filepath.Dir(f.app))
	hosts := []string{filepath.Join(root, "Claude-Data", "claude-code", "2.1.354", "3c0bcad9fa80", "claude.exe"),
		filepath.Join(root, "Claude-Data", "claude-code", "2.1.360", "7d41e2b09c11", "claude.exe")}
	install(t, hosts[0], oldHost)
	install(t, hosts[1], newHost)
	install(t, f.app, helperBuild)
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		t.Error("a question was asked")
		return false
	}
	for _, host := range hosts {
		peer, stop := connectThrough(t, f.app, host)
		if got := f.require(t, peer, "chat"); got != "permitted" {
			t.Fatalf("the helper started by %s: %s", host, got)
		}
		stop()
	}
	for _, pin := range f.stateFile(t).ImagePins {
		for _, host := range hosts {
			if strings.EqualFold(pin.Program, identity.CanonicalProgramPath(host)) {
				t.Fatalf("a host path was pinned: %+v", pin)
			}
		}
	}
}
