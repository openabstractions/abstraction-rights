package rights

import (
	"context"
	"encoding/json"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// IntegrityAtOrBefore proves a factory reset's backup only while the record's
// baseline is at or before the backup's audit head and the audit still ends
// there. A state from before the audit is proven by a record without a
// baseline and an audit without entries.
func TestIntegrityAtOrBeforeAResetBackup(t *testing.T) {
	dir := personfolders.TempDir(t)
	path := filepath.Join(dir, "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	subject := wire.Subject{Account: "test-account", Program: filepath.Join(dir, "Chat.exe")}
	for _, resource := range []string{"chat", "image"} {
		if err := p.Set(subject, decisionAction, resource, false); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "decisions.json.backup")
	writeTestFile(t, backup, data)
	audit := AuditPathFor(path)
	v, err := VerifyAuditLog(audit)
	if err != nil || len(v.Entries) < 2 {
		t.Fatalf("the fixture audit: %d entries, %v", len(v.Entries), err)
	}
	last, earlier := v.Entries[len(v.Entries)-1], v.Entries[len(v.Entries)-2]
	record := filepath.Join(dir, "integrity.json")
	check := func(head *AuditHead, state, audit string) bool {
		t.Helper()
		data, err := json.Marshal(integrityRecord{Profile: IntegrityRecordProfile, Head: head})
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, record, data)
		return IntegrityAtOrBefore(context.Background(), record, state, audit)
	}
	for _, tc := range []struct {
		name string
		head *AuditHead
		want bool
	}{
		{"lower", &AuditHead{Seq: earlier.Seq, Hash: earlier.Hash}, true},
		{"equal", &AuditHead{Seq: last.Seq, Hash: last.Hash}, true},
		{"higher", &AuditHead{Seq: last.Seq + 1, Hash: last.Hash}, false},
		{"no baseline", nil, false},
	} {
		if got := check(tc.head, backup, audit); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
	if err := p.Set(subject, decisionAction, "video", false); err != nil {
		t.Fatal(err)
	}
	if check(&AuditHead{Seq: last.Seq, Hash: last.Hash}, backup, audit) {
		t.Error("an audited edit after the backup left the proof in place")
	}

	// 0.8: no audit head in the state and no audit beside it.
	headless := filepath.Join(dir, "headless.json")
	writeTestFile(t, headless, regexp.MustCompile(`,"audit_head":\{[^}]*\}`).ReplaceAll(data, nil))
	none := filepath.Join(dir, "none", "decisions.audit.jsonl")
	if !check(nil, headless, none) {
		t.Error("a state from before the audit with a record without a baseline was not proven")
	}
	if check(&AuditHead{Seq: earlier.Seq, Hash: earlier.Hash}, headless, none) {
		t.Error("a record with a baseline proved a state from before the audit")
	}
	if check(nil, headless, audit) {
		t.Error("an audit with entries proved a state from before the audit")
	}
	writeTestFile(t, record, []byte("{"))
	if IntegrityAtOrBefore(context.Background(), record, headless, none) {
		t.Error("an unreadable record proved a reset")
	}
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
