package rights

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

const testPublisher = "publisher:Example Software Ltd;Example Software Ltd;;;/Example Chat;Chat.exe"

func TestPublisherSubjectIsAStoredNameAndNeverAnAuthority(t *testing.T) {
	s, err := NormalizeDecisionSubject(wire.Subject{Account: "a", Program: testPublisher})
	if err != nil || s.Program != testPublisher {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []string{"publisher:x", "publisher:Example;Example;;;/Chat;c.exe/x", "publisher:Example;Example;;;/Dis‮cord;d.exe"} {
		if _, err := NormalizeDecisionSubject(wire.Subject{Account: "a", Program: bad}); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, err := normalizeActor(wire.Subject{Account: "a", Program: testPublisher}); err == nil {
		t.Fatal("a publisher subject acted as native authority")
	}
	if !sameSubjectPrograms(testPublisher, testPublisher) || sameSubjectPrograms(testPublisher, testPublisher+"x") {
		t.Fatal("publisher subjects compare by their exact spelling")
	}
}

func TestPublisherRulesSetDecideAndRefuseMetaRules(t *testing.T) {
	path := filepath.Join(personfolders.TempDir(t), "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction, MetaAnswerAction})
	if err != nil {
		t.Fatal(err)
	}
	pub := wire.Subject{Account: "test-account", Program: testPublisher}
	if err := p.Set(pub, decisionAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if got := p.Decide(pub, decisionAction, "chat").Outcome; got != wire.DecisionOutcomePermitted {
		t.Fatalf("publisher rule: %v", got)
	}
	if err := p.Set(pub, MetaAnswerAction, MetaScopeApps, true); err == nil {
		t.Fatal("a publisher subject held a meta rule")
	}
	reopened, err := LoadDecisionPolicy(path, []string{decisionAction, MetaAnswerAction})
	if err != nil || reopened.Decide(pub, decisionAction, "chat").Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("the stored publisher rule reads back: %v", err)
	}
}

func TestConvertPathRulesKeepsTheLatestAnswerAndMetaRules(t *testing.T) {
	path := wire.Subject{Account: "a", Program: filepath.Join(personfolders.TempDir(t), "Chat.exe")}
	pub := wire.Subject{Account: "a", Program: testPublisher}
	other := wire.Subject{Account: "a", Program: filepath.Join(personfolders.TempDir(t), "Other.exe")}
	f := decisionFile{Rules: []decisionRule{
		{Subject: path, Action: "x/use", Resource: "chat", Permit: true, SetAt: "2026-11-20T00:00:00.000Z"},
		{Subject: pub, Action: "x/use", Resource: "chat", Permit: false, SetAt: "2026-11-01T00:00:00.000Z"},
		{Subject: path, Action: "x/use", Resource: "image", Permit: true, SetAt: "2026-11-01T00:00:00.000Z"},
		{Subject: pub, Action: "x/use", Resource: "image", Permit: false, SetAt: "2026-11-20T00:00:00.000Z"},
		{Subject: path, Action: MetaAnswerAction, Resource: MetaScopeApps, Permit: true, SetAt: "2026-11-20T00:00:00.000Z"},
		{Subject: other, Action: "x/use", Resource: "chat", Permit: true, SetAt: "2026-11-20T00:00:00.000Z"},
	}}
	same := func(r selectorRule, s wire.Subject) bool { return r.Subject == s }
	if !convertPathRules(&f, path, pub, same) {
		t.Fatal("nothing converted")
	}
	got := map[string]bool{}
	for _, r := range f.Rules {
		got[r.Subject.Program+" "+r.Action+" "+r.Resource+" "+map[bool]string{true: "allow", false: "deny"}[r.Permit]] = true
	}
	for _, want := range []string{
		// The person's Allow at the path came after the publisher's Block.
		testPublisher + " x/use chat allow",
		// The publisher's later Block stays.
		testPublisher + " x/use image deny",
		path.Program + " " + MetaAnswerAction + " " + MetaScopeApps + " allow",
		other.Program + " x/use chat allow",
	} {
		if !got[want] {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
	if len(f.Rules) != 4 {
		t.Fatalf("the rules of one target merge: %+v", f.Rules)
	}
	if convertPathRules(&f, path, pub, same) {
		t.Fatal("a second conversion changed something")
	}
}

func writeAuditEntries(t *testing.T, log *FileAuditLog, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		change := AuditChange{Cause: AuditCauseEdit, Kind: "rule", Change: "added", After: []byte(`{"n":` + strings.Repeat("1", i%5+1) + `}`)}
		if _, err := log.Append(context.Background(), nil, "", []AuditChange{change}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditEntriesChainAndTamperingIsDetected(t *testing.T) {
	dir := personfolders.TempDir(t)
	path := filepath.Join(dir, "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(dir, "Chat.exe")
	subject := wire.Subject{Account: "test-account", Program: program}
	if err := p.Set(subject, decisionAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(subject, decisionAction, "chat", false); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(subject, decisionAction, "image", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Revoke(subject, decisionAction, "image"); err != nil {
		t.Fatal(err)
	}
	auditPath := AuditPathFor(path)
	log, err := VerifyAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var changes []string
	for i, e := range log.Entries {
		if e.Seq != uint64(i+1) {
			t.Fatalf("sequence %d at %d", e.Seq, i)
		}
		if i == 0 && e.Prev != auditGenesis || i > 0 && e.Prev != log.Entries[i-1].Hash {
			t.Fatalf("entry %d does not name the previous hash", e.Seq)
		}
		changes = append(changes, e.Kind+" "+e.Change)
	}
	if strings.Join(changes, ",") != "rule added,rule changed,rule added,rule removed" {
		t.Fatalf("audit %v", changes)
	}

	good, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(good, []byte("\n")), []byte("\n"))
	join := func(ls [][]byte) []byte { return append(bytes.Join(ls, []byte("\n")), '\n') }
	tamper := map[string][]byte{
		// The permit of the second entry flipped back to allow.
		"edited":    bytes.Replace(good, []byte(`"permit":false`), []byte(`"permit":true`), 1),
		"removed":   join(append(append([][]byte{}, lines[:1]...), lines[2:]...)),
		"reordered": join([][]byte{lines[0], lines[2], lines[1], lines[3]}),
	}
	for name, data := range tamper {
		if bytes.Equal(data, good) {
			t.Fatalf("%s: the tampering changed nothing", name)
		}
		if err := os.WriteFile(auditPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAuditLog(auditPath); !errors.Is(err, ErrAuditBroken) {
			t.Fatalf("%s: tampering not detected: %v", name, err)
		}
	}
	if err := os.WriteFile(auditPath, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AuditMatchesState(auditPath, path); err != nil {
		t.Fatal(err)
	}
	// The tail cut, or the decision file edited outside the policy.
	if err := os.WriteFile(auditPath, join(lines[:3]), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AuditMatchesState(auditPath, path); !errors.Is(err, ErrAuditBehindState) {
		t.Fatalf("a cut tail: %v", err)
	}
	if err := os.WriteFile(auditPath, good, 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(state, []byte(`"permit":false`), []byte(`"permit":true`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AuditMatchesState(auditPath, path); !errors.Is(err, ErrAuditBehindState) {
		t.Fatalf("a decision file edited outside the policy: %v", err)
	}
}

func TestInstallRootKeepsUpdatesAndRefusesSharedFolders(t *testing.T) {
	base := personfolders.TempDir(t)
	if err := personfolders.Under(base, t.Setenv); err != nil {
		t.Fatal(err)
	}
	local := os.Getenv("LOCALAPPDATA")
	t.Setenv("ProgramFiles", filepath.Join(base, "Program Files"))
	squirrel := filepath.Join(local, "Discord", "app-1.0.9", "Discord.exe")
	if got := installRoot(squirrel); got != filepath.Join(local, "Discord") {
		t.Fatalf("Squirrel root %q", got)
	}
	if !underRoot(filepath.Join(local, "Discord", "app-1.0.10", "Discord.exe"), installRoot(squirrel)) {
		t.Fatal("the next Squirrel version is outside the root")
	}
	direct := filepath.Join(base, "Program Files", "Vendor", "App.exe")
	if got := installRoot(direct); got != filepath.Join(base, "Program Files", "Vendor") {
		t.Fatalf("a program directly in its vendor folder: %q", got)
	}
	inPrograms := filepath.Join(local, "Programs", "Tool", "tool.exe")
	if got := installRoot(inPrograms); got != filepath.Join(local, "Programs", "Tool") {
		t.Fatalf("a program in LOCALAPPDATA Programs: %q", got)
	}
	if underRoot(filepath.Join(local, "Discordia", "Discord.exe"), installRoot(squirrel)) {
		t.Fatal("a sibling folder with a shared prefix is inside the root")
	}
}

func TestBindingsAreValidatedAndBounded(t *testing.T) {
	var f decisionFile
	path := wire.Subject{Account: "a", Program: filepath.Join(personfolders.TempDir(t), "App", "app.exe")}
	if !bindPublisher(&f, path, testPublisher, "2026-11-23T00:00:00.000Z") || bindPublisher(&f, path, testPublisher, "2026-11-23T00:00:01.000Z") {
		t.Fatal("a binding is recorded once")
	}
	if err := validPublisherBindings(f.PublisherBindings); err != nil {
		t.Fatal(err)
	}
	if bound, ok := publisherBound(f, path); !ok || bound.Program != testPublisher {
		t.Fatalf("bound %+v %v", bound, ok)
	}
	if !installedUnder(f, wire.Subject{Account: "a", Program: filepath.Join(filepath.Dir(path.Program), "next", "app.exe")}, testPublisher) {
		t.Fatal("a program under the root is installed there")
	}
	if installedUnder(f, wire.Subject{Account: "b", Program: path.Program}, testPublisher) {
		t.Fatal("another account's program is installed under this account's root")
	}
	bad := f.PublisherBindings[0]
	bad.Publisher = "publisher:x"
	if validPublisherBindings([]publisherBinding{bad}) == nil {
		t.Fatal("an invalid binding was accepted")
	}
}

func TestAuditSegmentsKeepTheChain(t *testing.T) {
	dir := personfolders.TempDir(t)
	log := &FileAuditLog{Path: filepath.Join(dir, "decisions.audit.jsonl")}
	big := AuditChange{Cause: AuditCauseEdit, Kind: "rule", Change: "added", After: []byte(`"` + strings.Repeat("x", 200<<10) + `"`)}
	var head *AuditHead
	for i := 0; i < 14; i++ {
		next, err := log.Append(context.Background(), head, "", []AuditChange{big})
		if err != nil {
			t.Fatal(err)
		}
		head = &next
	}
	segments, err := log.segments()
	if err != nil || len(segments) == 0 {
		t.Fatalf("no closed segment: %v %v", segments, err)
	}
	v, err := VerifyAuditLog(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	if v.Entries[len(v.Entries)-1].Seq != 14 {
		t.Fatalf("last entry %d", v.Entries[len(v.Entries)-1].Seq)
	}
	writeAuditEntries(t, log, 3)
	if _, err := VerifyAuditLog(log.Path); err != nil {
		t.Fatal(err)
	}
}

func TestDroppedAuditSegmentsTakeTheirLocks(t *testing.T) {
	dir := personfolders.TempDir(t)
	log := &FileAuditLog{Path: filepath.Join(dir, "decisions.audit.jsonl")}
	for seq := 1; seq <= MaxAuditSegmentsKept+2; seq++ {
		if err := log.close([]byte(fmt.Sprintf("{\"seq\":%d}\n", seq))); err != nil {
			t.Fatal(err)
		}
	}
	segments, err := log.segments()
	if err != nil || len(segments) != MaxAuditSegmentsKept {
		t.Fatalf("segments %v %v", segments, err)
	}
	names, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{}
	for _, s := range segments {
		kept[s], kept[s+".lock"] = true, true
	}
	for _, name := range names {
		if !kept[name] {
			t.Errorf("left beside the kept segments: %s", filepath.Base(name))
		}
	}
}

func TestPublisherMemoryNeedsTheSameFile(t *testing.T) {
	var m publisherMemory
	s := wire.Subject{Account: "a", Program: filepath.Join(personfolders.TempDir(t), "Chat.exe")}
	stamp := "one"
	read := func(string) string { return stamp }
	m.remember(s, testPublisher, "one")
	if got, ok := m.recall(s, read); !ok || got != testPublisher {
		t.Fatalf("recall %q %v", got, ok)
	}
	stamp = "two"
	if _, ok := m.recall(s, read); ok {
		t.Fatal("a changed file kept the proven publisher")
	}
	stamp = "one"
	if _, ok := m.recall(s, read); ok {
		t.Fatal("a forgotten binding came back")
	}
	m.remember(s, testPublisher, "")
	if _, ok := m.recall(s, func(string) string { return "" }); ok {
		t.Fatal("an unreadable file proved a publisher")
	}
	_ = identity.PublisherSubjectPrefix
}
