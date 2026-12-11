package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// auditSeam is the audit store seam: it passes each append to the file log
// unless fail is set, and runs after once an append landed.
type auditSeam struct {
	log   *FileAuditLog
	fail  error
	after func()
}

func (a *auditSeam) Append(ctx context.Context, head *AuditHead, state string, changes []AuditChange) (AuditHead, error) {
	if a.fail != nil {
		return AuditHead{}, a.fail
	}
	out, err := a.log.Append(ctx, head, state, changes)
	if err == nil && a.after != nil {
		a.after()
		a.after = nil
	}
	return out, err
}

func storedHead(t *testing.T, path string) *AuditHead {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f decisionFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f.AuditHead
}

// TestAuditFailureRefusesTheEdit: the decision, its audit entry and the chain
// head commit as one record (ruling 49.2). An append that fails at the store
// seam refuses the edit, the decision file keeps its bytes, and no change is
// announced.
func TestAuditFailureRefusesTheEdit(t *testing.T) {
	dir := personfolders.TempDir(t)
	path := filepath.Join(dir, "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	subject := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "Chat.exe")}
	if err := p.Set(subject, decisionAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	head := storedHead(t, path)
	if head == nil || head.Seq != 1 {
		t.Fatalf("the state's chain head: %+v", head)
	}
	if err := AuditMatchesState(AuditPathFor(path), path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("audit store refused")
	p.Audit = &auditSeam{log: &FileAuditLog{Path: AuditPathFor(path)}, fail: refused}
	changed := 0
	p.OnChange(func() { changed++ })
	if err := p.Set(subject, decisionAction, "chat", false); !errors.Is(err, refused) {
		t.Fatalf("an edit whose audit failed: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) || changed != 0 {
		t.Fatalf("the refused edit changed the decision file or announced a change (%d)", changed)
	}
	if d := p.Decide(subject, decisionAction, "chat"); d.Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("the refused deny decides: %+v", d)
	}
}

// TestAuditRecordsAStateTheChainDoesNotEndAt: an append landed and the state
// write after it did not, and later a tail entry is cut. Each next edit first
// records the break as a replaced state naming the head the state held, so
// the chain verifies and matches the state again, and nothing is removed.
func TestAuditRecordsAStateTheChainDoesNotEndAt(t *testing.T) {
	dir := personfolders.TempDir(t)
	path := filepath.Join(dir, "decisions.json")
	auditPath := AuditPathFor(path)
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	subject := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "Chat.exe")}
	if err := p.Set(subject, decisionAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A writer outside the lock replaces the file after the append, so the
	// state write fails and the appended entry never commits.
	p.Audit = &auditSeam{log: &FileAuditLog{Path: auditPath}, after: func() {
		if err := os.WriteFile(path, append(bytes.Clone(kept), ' '), 0o600); err != nil {
			t.Error(err)
		}
	}}
	if err := p.Set(subject, decisionAction, "image", true); !errors.Is(err, ErrDecisionWrittenOutsideLock) {
		t.Fatalf("a state write that failed after its append: %v", err)
	}
	if err := os.WriteFile(path, kept, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AuditMatchesState(auditPath, path); !errors.Is(err, ErrAuditBehindState) {
		t.Fatalf("an entry that never committed: %v", err)
	}
	head := *storedHead(t, path)
	if err := p.Set(subject, decisionAction, "video", true); err != nil {
		t.Fatal(err)
	}
	v, err := VerifyAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := AuditMatchesState(auditPath, path); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range v.Entries {
		kinds = append(kinds, e.Kind+" "+e.Change)
	}
	want := []string{"rule added", "rule added", "state replaced", "rule added"}
	if len(kinds) != len(want) {
		t.Fatalf("audit %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("audit %v, want %v", kinds, want)
		}
	}
	var named AuditHead
	if err := json.Unmarshal(v.Entries[2].Before, &named); err != nil || named != head {
		t.Fatalf("the replaced entry names %+v, the state held %+v (%v)", named, head, err)
	}

	// A cut tail: the state's head names an entry the log no longer holds.
	good, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(good, []byte("\n")), []byte("\n"))
	if err := os.WriteFile(auditPath, append(bytes.Join(lines[:len(lines)-1], []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AuditMatchesState(auditPath, path); !errors.Is(err, ErrAuditBehindState) {
		t.Fatalf("a removed last entry: %v", err)
	}
	cutHead := *storedHead(t, path)
	if err := p.Revoke(subject, decisionAction, "video"); err != nil {
		t.Fatal(err)
	}
	v, err = VerifyAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	marker := v.Entries[len(v.Entries)-2]
	if err := json.Unmarshal(marker.Before, &named); err != nil || marker.Change != "replaced" || named != cutHead {
		t.Fatalf("the cut tail was not recorded: %+v", marker)
	}
	if err := AuditMatchesState(auditPath, path); err != nil {
		t.Fatal(err)
	}
}

// TestAuditRefusesAMalformedPriorState: a decision file that does not read
// refuses the edit; no entry records every rule as added or removed.
func TestAuditRefusesAMalformedPriorState(t *testing.T) {
	dir := personfolders.TempDir(t)
	path := filepath.Join(dir, "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	subject := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "Chat.exe")}
	if err := p.Set(subject, decisionAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	broken := append(bytes.Clone(data[:len(data)-1]), []byte(`,"unknown":1}`)...)
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := VerifyAuditLog(AuditPathFor(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Set(subject, decisionAction, "image", true); err == nil {
		t.Fatal("an edit of a malformed state")
	}
	after, err := VerifyAuditLog(AuditPathFor(path))
	if err != nil || len(after.Entries) != len(before.Entries) {
		t.Fatalf("the refused edit was audited: %d entries, then %d (%v)", len(before.Entries), len(after.Entries), err)
	}
}

// TestAuditedEditOfAnOlderProfileStaysReadable: an edit that keeps a state
// file's profile before @7 writes the current profile with its chain head,
// and the state reads again.
func TestAuditedEditOfAnOlderProfileStaysReadable(t *testing.T) {
	dir := personfolders.TempDir(t)
	path := filepath.Join(dir, "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	subject := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "Chat.exe")}
	if err := p.Set(subject, decisionAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f decisionFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	f.Profile, f.AuditHead = typedDecisionProfile, nil
	if data, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err = LoadDecisionPolicy(path, []string{decisionAction}); err != nil {
		t.Fatal(err)
	}
	// An edit that keeps the profile it read, as RemoveRemoteSubject does.
	if err := p.change(func(data []byte) ([]byte, error) {
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		f.Rules = nil
		return json.Marshal(f)
	}); err != nil {
		t.Fatal(err)
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := p.decodeDecision(cur)
	if err != nil {
		t.Fatalf("the state does not read after the edit: %v", err)
	}
	if stored.Profile != DecisionProfile || stored.AuditHead == nil {
		t.Fatalf("profile %s, head %+v", stored.Profile, stored.AuditHead)
	}
	if err := AuditMatchesState(AuditPathFor(path), path); err != nil {
		t.Fatal(err)
	}
}
