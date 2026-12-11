package rights

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// The permissions 0.9.0 wrote for Codex and Claude toward each other
// (testdata/codex-090/decisions-090.json, printed by 0.9.0's own writer)
// are read, kept and answered by this release. The file this release then
// writes stays readable for 0.9.0 and preview .4: their readers refuse an
// unknown field, and testdata/codex-090/read_after_test.go.txt is that
// check, run in each release's worktree against decisions-after.json.
// OA_WRITE_GOLDEN=1 records decisions-after.json again.
func TestCodexRightsFrom090AreReadKeptAndAnswered(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "codex-090", "decisions-090.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "decisions.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	const message = "abstraction.facade/application.message"
	const start = "abstraction.facade/application.message_start"
	const fullTools = "abstraction.facade/application.message_full_tools"
	const retain = "abstraction.facade/application.message_retain"
	p, err := LoadDecisionPolicy(path, []string{message, start, fullTools, retain})
	if err != nil {
		t.Fatal(err)
	}
	const account = "S-1-5-21-1000000000-1000000000-1000000000-1001"
	const folder = `C:\Users\person\AppData\Local\OpenAbstractions\agents\`
	codex := wire.Subject{Account: account, Program: folder + "oa-codex-integration.exe"}
	claude := wire.Subject{Account: account, Program: folder + "oa-claude-integration.exe"}
	rules := []struct {
		s                wire.Subject
		action, resource string
		permit           bool
	}{
		{codex, message, "app:oa-claude-integration", true},
		{claude, message, "app:oa-codex-integration", true},
		{claude, start, "app:oa-codex-integration/start:4c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d", true},
		{codex, fullTools, "app:oa-claude-integration", true},
		{codex, retain, "app:oa-claude-integration", false},
	}
	check := func(when string) {
		t.Helper()
		for _, r := range rules {
			read := p.ReadRule(r.s, r.action, r.resource)
			if read.Record == nil || read.Record.Rule.Permit != r.permit {
				t.Fatalf("%s: rule %s %s read %+v", when, r.action, r.resource, read)
			}
			want := wire.DecisionOutcomeDenied
			if r.permit {
				want = wire.DecisionOutcomePermitted
			}
			if got := p.Decide(r.s, r.action, r.resource); got.Outcome != want {
				t.Fatalf("%s: %s %s answered %+v", when, r.action, r.resource, got)
			}
		}
	}
	check("read")
	// This release writes the file once, as any later answer does.
	other := wire.Subject{Account: account, Program: folder + "other.exe"}
	if err := p.Set(other, message, "app:oa-codex-integration", true); err != nil {
		t.Fatal(err)
	}
	check("written")
	after, err := LoadDecisionPolicy(path, []string{message, start, fullTools, retain})
	if err != nil {
		t.Fatal(err)
	}
	p = after
	check("loaded again")
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "codex-090", "decisions-after.json")
	if os.Getenv("OA_WRITE_GOLDEN") == "1" {
		// The recorded file names no real account or program.
		native, err := serviceSubject()
		if err != nil {
			t.Fatal(err)
		}
		quoted := func(s string) []byte { q, _ := json.Marshal(s); return q }
		neutral := bytes.ReplaceAll(written, quoted(native.Account), quoted(account))
		neutral = bytes.ReplaceAll(neutral, quoted(native.Program), quoted(`C:\Program Files\OpenAbstractions\openabstractions.exe`))
		if err := os.WriteFile(golden, neutral, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	recorded, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !sameDecisionFields(written, recorded) {
		t.Fatalf("the written file's fields changed from the recorded file:\n%s", written)
	}
}

// sameDecisionFields reports whether a and b carry the same JSON field
// names: values such as times and revisions differ between runs.
func sameDecisionFields(a, b []byte) bool {
	names := func(raw []byte) []byte {
		var out bytes.Buffer
		for i := 0; i < len(raw); i++ {
			if raw[i] == '"' {
				j := bytes.IndexByte(raw[i+1:], '"')
				if j < 0 {
					break
				}
				if k := i + 1 + j + 1; k < len(raw) && raw[k] == ':' {
					out.Write(raw[i : k+1])
				}
				i += j + 1
			}
		}
		return out.Bytes()
	}
	return bytes.Equal(names(a), names(b))
}
