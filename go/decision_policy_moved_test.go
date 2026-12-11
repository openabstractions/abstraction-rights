package rights

import (
	"bytes"
	"context"
	"errors"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// otherDecisionState returns a valid state file for the same seed that holds
// one rule more than the file at path will, as a writer outside the lock
// would leave it.
func otherDecisionState(t *testing.T, s wire.Subject) []byte {
	t.Helper()
	path := filepath.Join(personfolders.TempDir(t), "other.json")
	q, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"a", "b"} {
		if err := q.Set(s, decisionAction, resource, true); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Every writer of the decision state edits it under cas's lock (ruling
// 49.2). A file written between an edit's read and its write came from a
// writer outside that lock: the edit runs once and fails with an error that
// names it, and the outside content stays.
func TestDecisionEditRefusesAFileWrittenOutsideTheLock(t *testing.T) {
	s := subject(t)
	other := otherDecisionState(t, s)
	native, err := serviceSubject()
	if err != nil {
		t.Fatal(err)
	}
	remote := remoteTestSubject(native.Account, "a")
	for _, edit := range []string{"rule", "action", "remote"} {
		t.Run(edit, func(t *testing.T) {
			path := filepath.Join(personfolders.TempDir(t), "decisions.json")
			p, err := LoadDecisionPolicy(path, []string{decisionAction})
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Set(s, decisionAction, "a", true); err != nil {
				t.Fatal(err)
			}
			if err := p.Set(remote, decisionAction, "a", true); err != nil {
				t.Fatal(err)
			}
			before, err := p.OperatorSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			runs, notifications := 0, 0
			p.OnChange(func() { notifications++ })
			authorize := func() error {
				runs++
				return os.WriteFile(path, other, 0o600)
			}
			switch edit {
			case "rule":
				permit := true
				_, err = p.ChangeRule(before.Revision, s, decisionAction, "c", RuleEdit{Permit: &permit, By: s}, authorize)
			case "action":
				_, err = p.EditAction(before.Revision, "owner/registered", true, s, authorize)
			case "remote":
				_, err = p.RemoveRemoteSubjectContext(context.Background(), before.Revision, remote, authorize)
			}
			if !errors.Is(err, ErrDecisionWrittenOutsideLock) || !strings.Contains(err.Error(), path) {
				t.Fatalf("an edit over a file written outside the lock: %v", err)
			}
			if runs != 1 || notifications != 0 {
				t.Fatalf("the edit ran %d times and notified %d", runs, notifications)
			}
			if data, _ := os.ReadFile(path); !bytes.Equal(data, other) {
				t.Fatal("the edit wrote over the outside change")
			}
		})
	}
}
