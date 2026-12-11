//go:build windows

package rights

import (
	"encoding/json"
	"errors"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	watch "github.com/openabstractions/abstraction-watch/go"
	"golang.org/x/sys/windows"
)

var procHeldIOCounters = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIoCounters")

func heldReads(t *testing.T) uint64 {
	t.Helper()
	var c windows.IO_COUNTERS
	if r, _, err := procHeldIOCounters.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&c))); r == 0 {
		t.Fatal(err)
	}
	return c.ReadOperationCount
}

// Decisions on an unchanged state read no file: the process read counter
// stays where it was across a hundred decisions. A save by the policy is seen
// at the next decision, and a same-size rewrite in place that keeps the
// file's time, made by another writer, once its change is read.
func TestHeldDecisionStateEndsAtEveryChange(t *testing.T) {
	p, caller := costPolicy(t)
	t.Cleanup(p.Close)
	s := subject(t)
	if d := p.Decide(caller, decisionAction, "content"); d.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("warm decision: %v", d.Outcome)
	}
	if err := p.Set(s, decisionAction, "content", true); err != nil {
		t.Fatal(err)
	}
	if d := p.Decide(s, decisionAction, "content"); d.Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("decision after the policy's own save: %v", d.Outcome)
	}
	before := heldReads(t)
	for range 100 {
		if d := p.Decide(caller, decisionAction, "content"); d.Outcome != wire.DecisionOutcomeNotGranted {
			t.Fatalf("idle decision: %v", d.Outcome)
		}
	}
	if reads := heldReads(t) - before; reads != 0 {
		t.Fatalf("100 decisions on an unchanged state made %d reads", reads)
	}

	// Another program moves the rule to another resource of the same length,
	// rewriting the file in place: same size, same file, same time.
	info, err := os.Stat(p.path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	var f decisionFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	for i, r := range f.Rules {
		if r.Subject == s {
			f.Rules[i].Resource = "contenx"
		}
	}
	flipped, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(flipped) != len(data) {
		t.Fatalf("rewrite changed size: %d != %d", len(flipped), len(data))
	}
	if err := os.WriteFile(p.path, flipped, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p.path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	// A write by another program takes effect when the folder's notice is
	// read, which under load can come after the next decision; CheckState
	// takes the file now, as a caller with its own notice of the change does.
	//unchecked: the decision below checks what it read
	p.CheckState(t.Context())
	if d := p.Decide(s, decisionAction, "content"); d.Outcome == wire.DecisionOutcomePermitted {
		t.Fatalf("the decision after the rewrite still permits: %v", d.Outcome)
	}
}

// CheckState reads the file while the hold has not yet reported a change, and
// the decisions after it use what it read. A hold on an unrelated folder
// stands for a hold whose notice arrives after the caller's own watch.
func TestCheckStateReadsAChangeTheHoldHasNotReported(t *testing.T) {
	quiet := personfolders.TempDir(t)
	armed := armDecisionHold
	armDecisionHold = func(string) (*watch.DirHold, error) {
		return watch.NativeDirHold(quiet, []string{filepath.Join(quiet, "decisions.json")})
	}
	t.Cleanup(func() { armDecisionHold = armed })
	p, _ := costPolicy(t)
	t.Cleanup(p.Close)
	s := subject(t)
	if err := p.Set(s, decisionAction, "content", true); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckState(t.Context()); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckState(t.Context()); err == nil {
		t.Fatal("CheckState reported the held state after the file broke")
	}
	if err := os.WriteFile(p.path, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckState(t.Context()); err != nil {
		t.Fatalf("CheckState after the file was restored: %v", err)
	}
	if d := p.Decide(s, decisionAction, "content"); d.Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("decision after the restored state was checked: %v", d.Outcome)
	}
}

// A state whose folder cannot be watched holds nothing: every decision reads
// the file.
func TestUnwatchedDecisionStateIsReadAtEveryDecision(t *testing.T) {
	armed := armDecisionHold
	armDecisionHold = func(string) (*watch.DirHold, error) { return nil, errors.New("no notification") }
	t.Cleanup(func() { armDecisionHold = armed })
	p, caller := costPolicy(t)
	t.Cleanup(p.Close)
	p.Decide(caller, decisionAction, "content")
	before := heldReads(t)
	for range 10 {
		if d := p.Decide(caller, decisionAction, "content"); d.Outcome != wire.DecisionOutcomeNotGranted {
			t.Fatalf("decision: %v", d.Outcome)
		}
	}
	if reads := heldReads(t) - before; reads < 10 {
		t.Fatalf("10 decisions on an unwatched state made %d reads", reads)
	}
}
