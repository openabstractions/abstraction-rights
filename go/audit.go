package rights

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	cas "github.com/openabstractions/abstraction-cas/go"
)

// The rights audit (RIGHTS-R28, ruling SIGNER-PINNED-GRANTS-AUDIT). Every
// change to the decision state appends one hash-chained entry per rule, typed
// rule and default switch it added, removed or changed. Each entry names the
// hash of the entry before it, so an entry changed, removed or reordered
// inside the kept log breaks the chain at that entry (VerifyAuditLog).
//
// The decision state, its audit entries and the chain head commit as one
// record (ruling 49.2). Under the state file's lock the edit appends its
// entries, and then writes the state carrying the new head. A failed append
// refuses the edit and leaves the state unchanged. A state the chain does not
// end at (FileAuditLog.Append) is recorded as replaced before the edit's
// entries.
//
// The audit stays with the account's rights store, beside the policy it
// records (FileAuditLog). Recorded limit: until Design C's machine service
// keeps each account's chain head and sequence in its SYSTEM-owned folder,
// the head lives in the decision state. A program of the same account can
// then rewrite the state and the whole log consistently; the chain and the
// head detect partial edits, a removed entry and a cut tail.

// AuditHead names the chain's last entry: its sequence number and hash.
type AuditHead struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

func validAuditHead(h *AuditHead) bool {
	return h == nil || h.Seq > 0 && lowerHex(h.Hash, 64)
}

// AuditLog receives the changes of one edit, in order. head is the chain's
// last entry as the decision state before the edit recorded it, nil for a
// state that recorded none, and state is the SHA-256 of that state without
// its head. Append returns the head after the new entries.
type AuditLog interface {
	Append(ctx context.Context, head *AuditHead, state string, changes []AuditChange) (AuditHead, error)
}

// Audit causes: an ordinary edit, and the conversion of a path's rules to
// its publisher subject (RIGHTS-A8).
const (
	AuditCauseEdit      = "edit"
	AuditCausePublisher = "publisher"
)

// AuditChange is one added, removed or changed record. Before and After are
// the stored record as the decision file held it, absent for an addition
// and a removal respectively. State is the SHA-256 of the whole decision
// file the edit committed: the last entry's State names the file as it
// should be now (AuditMatchesState). An edit that changed no rule, typed
// rule or switch records one entry of kind "state".
type AuditChange struct {
	Cause  string          `json:"cause"`
	Kind   string          `json:"kind"`
	Change string          `json:"change"`
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
	State  string          `json:"state,omitempty"`
}

// auditBody is the hashed part of an entry.
type auditBody struct {
	Seq  uint64 `json:"seq"`
	At   string `json:"at"`
	Prev string `json:"prev"`
	AuditChange
}

// AuditEntry is one line of the log: its body and the SHA-256 of the body's
// canonical JSON (lowercase hex).
type AuditEntry struct {
	Seq  uint64 `json:"seq"`
	At   string `json:"at"`
	Prev string `json:"prev"`
	AuditChange
	Hash string `json:"hash"`
}

// auditGenesis is the Prev of the first entry ever written.
var auditGenesis = strings.Repeat("0", 64)

func (b auditBody) hash() (string, error) {
	data, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

type auditCauseKey struct{}

// withAuditCause names the cause of the edits ctx carries.
func withAuditCause(ctx context.Context, cause string) context.Context {
	return context.WithValue(ctx, auditCauseKey{}, cause)
}

// AuditCause is the cause of the edit ctx carries: AuditCauseImage for an
// image pin's revocation, AuditCauseEdit when none is named. BeforeRemoval
// reads it to tell a revocation from the person's own removal.
func AuditCause(ctx context.Context) string { return auditCause(ctx) }

func auditCause(ctx context.Context) string {
	if c, ok := ctx.Value(auditCauseKey{}).(string); ok && c != "" {
		return c
	}
	return AuditCauseEdit
}

// audited appends the change from data to next to the audit and returns next
// carrying the new chain head. It runs under the state file's lock, before the
// state is written; an error refuses the edit. Either state failing to read
// refuses it too, so no edit is recorded as every rule added or removed.
func (p *DecisionPolicy) audited(ctx context.Context, data, next []byte) ([]byte, error) {
	if p.Audit == nil {
		return next, nil
	}
	var before, after decisionFile
	if len(data) > 0 {
		if err := json.Unmarshal(data, &before); err != nil {
			return nil, fmt.Errorf("rights: the decision state before the edit does not read: %w", err)
		}
	}
	if err := json.Unmarshal(next, &after); err != nil {
		return nil, fmt.Errorf("rights: the edited decision state does not read: %w", err)
	}
	cause := auditCause(ctx)
	changes, err := auditChanges(before, after, cause)
	if err != nil {
		return nil, err
	}
	if len(changes) == 0 {
		changes = []AuditChange{{Cause: cause, Kind: "state", Change: "changed"}}
	}
	recorded := before.AuditHead
	from := []byte{}
	if len(data) > 0 {
		before.AuditHead = nil
		if from, err = json.Marshal(before); err != nil {
			return nil, err
		}
	}
	// A profile before @7 cannot hold a head; the edit writes the current
	// profile, as a real edit does.
	if profileVersion(after.Profile) < 7 {
		after.Profile = DecisionProfile
	}
	after.AuditHead = nil
	body, err := json.Marshal(after)
	if err != nil {
		return nil, err
	}
	// The state the edit writes is validated, at its largest head, before
	// the append: a state the store would refuse records no entry.
	after.AuditHead = &AuditHead{Seq: math.MaxUint64, Hash: strings.Repeat("f", 64)}
	largest, err := json.Marshal(after)
	if err != nil {
		return nil, err
	}
	if len(largest) > MaxDecisionBytes {
		return nil, errors.New("rights: state byte bound")
	}
	if _, err := p.decodeDecision(largest); err != nil {
		return nil, err
	}
	state := stateHash(body)
	for i := range changes {
		changes[i].State = state
	}
	head, err := p.Audit.Append(ctx, recorded, stateHash(from), changes)
	if err != nil {
		return nil, fmt.Errorf("rights: the audit refused the edit: %w", err)
	}
	after.AuditHead = &head
	return json.Marshal(after)
}

// auditChanges lists what changed between two decision states, by kind and
// then by stored key.
func auditChanges(b, a decisionFile, cause string) ([]AuditChange, error) {
	var out []AuditChange
	diff := func(kind string, old, new map[string]json.RawMessage) {
		keys := make([]string, 0, len(old)+len(new))
		for k := range old {
			keys = append(keys, k)
		}
		for k := range new {
			if _, ok := old[k]; !ok {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			o, inOld := old[k]
			n, inNew := new[k]
			switch {
			case inOld && !inNew:
				out = append(out, AuditChange{Cause: cause, Kind: kind, Change: "removed", Before: o})
			case !inOld && inNew:
				out = append(out, AuditChange{Cause: cause, Kind: kind, Change: "added", After: n})
			case !bytes.Equal(o, n):
				out = append(out, AuditChange{Cause: cause, Kind: kind, Change: "changed", Before: o, After: n})
			}
		}
	}
	var failed error
	raw := func(v any) json.RawMessage {
		data, err := json.Marshal(v)
		failed = errors.Join(failed, err)
		return data
	}
	rules := func(f decisionFile) map[string]json.RawMessage {
		m := map[string]json.RawMessage{}
		for _, r := range f.Rules {
			m[ruleKey(r)] = raw(r)
		}
		return m
	}
	typed := func(f decisionFile) map[string]json.RawMessage {
		m := map[string]json.RawMessage{}
		for _, r := range f.SelectorRules {
			m[selectorRuleKey(r)] = raw(r)
		}
		return m
	}
	switches := func(f decisionFile) map[string]json.RawMessage {
		m := map[string]json.RawMessage{}
		for _, d := range f.DefaultSwitches {
			m[d.Name] = raw(d)
		}
		return m
	}
	diff("rule", rules(b), rules(a))
	diff("typed_rule", typed(b), typed(a))
	diff("default_switch", switches(b), switches(a))
	if cause == AuditCauseDeveloperMachine {
		pins := func(f decisionFile) map[string]json.RawMessage {
			m := map[string]json.RawMessage{}
			for _, pin := range f.ImagePins {
				m[imagePinKey(pin)] = raw(pin)
			}
			return m
		}
		diff("image_pin", pins(b), pins(a))
	}
	if failed != nil {
		return nil, failed
	}
	return out, nil
}

// stateHash is the SHA-256 of a decision file's bytes (lowercase hex). An
// entry's State hashes the file without its chain head, which the entry
// itself determines.
func stateHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// emptyStateHash is the state hash an edit records before the first save.
var emptyStateHash = stateHash([]byte{})

// ErrAuditBehindState reports a decision file that is not the one the
// audit's last entry recorded: an edit made outside the policy, or an entry
// removed or cut from the tail.
var ErrAuditBehindState = errors.New("rights: the decision file is not the one the audit last recorded")

// AuditMatchesState verifies the log at auditPath (VerifyAuditLog), compares
// the chain head the decision file at statePath records with the log's last
// entry, and that entry's State with the file.
func AuditMatchesState(auditPath, statePath string) error {
	v, err := VerifyAuditLog(auditPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var f decisionFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	head := f.AuditHead
	f.AuditHead = nil
	body, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(v.Entries) == 0 {
		return ErrAuditBehindState
	}
	last := v.Entries[len(v.Entries)-1]
	if head != nil && (last.Seq != head.Seq || last.Hash != head.Hash) || last.State != stateHash(body) {
		return ErrAuditBehindState
	}
	return nil
}

// AuditPathFor is the file audit log beside a decision state file:
// decisions.json keeps decisions.audit.jsonl.
func AuditPathFor(statePath string) string {
	return strings.TrimSuffix(statePath, filepath.Ext(statePath)) + ".audit.jsonl"
}

const (
	// MaxAuditFileBytes bounds the current log file. A longer one moves to a
	// closed segment, named by its first entry's sequence number, and the
	// chain continues in a new current file.
	MaxAuditFileBytes = 1 << 20
	// MaxAuditSegmentsKept bounds the closed segments kept; the oldest leaves
	// first, and verification starts at the oldest kept entry.
	MaxAuditSegmentsKept = 8
	// auditFileReadMax bounds one read or write of the current file or a
	// closed segment: a full file plus one append's entries.
	auditFileReadMax = 2*MaxAuditFileBytes + 1<<20
)

// FileAuditLog is the per-user audit store: one JSON line per entry at Path,
// edited under the CAS lock, with closed segments beside it.
type FileAuditLog struct {
	Path string
	// Clock supplies entry times; nil uses time.Now.
	Clock func() time.Time
	// Replaced, when set, saves the mismatch an edit found before Append
	// records the state as replaced (RIGHTS-R29). It receives the state and
	// head the replaced entry holds. An error refuses the edit. A state with
	// no bytes before the edit is the policy's first save and calls nothing.
	Replaced func(ctx context.Context, state string, head *AuditHead) error
}

func (l *FileAuditLog) now() time.Time {
	if l.Clock != nil {
		return l.Clock()
	}
	return time.Now()
}

// segmentPath is the closed segment whose first entry is seq.
func (l *FileAuditLog) segmentPath(seq uint64) string {
	return strings.TrimSuffix(l.Path, ".jsonl") + "." + fmt.Sprintf("%020d", seq) + ".jsonl"
}

// segments lists the closed segments, oldest first.
func (l *FileAuditLog) segments() ([]string, error) {
	pattern := strings.TrimSuffix(l.Path, ".jsonl") + ".*.jsonl"
	found, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	slices.Sort(found)
	return found, nil
}

// Append adds one entry per change after the log's last entry. head and state
// are what the decision state before the edit records: the chain head it
// committed (nil for none) and the SHA-256 of the state without its head.
// When the log's last entry is not that head, or names another state, the
// state was replaced outside the chain: a failed state write left entries
// after the head, a factory reset or restore replaced the file, or the log
// lost entries. Append then first writes one entry of kind state and change
// replaced, holding the head the state recorded as Before and the state
// as State, so the break stays visible in the chain. Entries are never
// removed.
func (l *FileAuditLog) Append(ctx context.Context, head *AuditHead, state string, changes []AuditChange) (AuditHead, error) {
	if len(changes) == 0 {
		return AuditHead{}, errors.New("rights: an audit append needs a change")
	}
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
		return AuditHead{}, err
	}
	at := stamp(l.now())
	var out AuditHead
	err := cas.ChangeLimitContext(ctx, l.Path, auditFileReadMax, func(cur []byte) ([]byte, error) {
		last, found, err := l.tail(cur)
		if err != nil {
			return nil, err
		}
		seq, prev := uint64(0), auditGenesis
		if found {
			seq, prev = last.Seq, last.Hash
		}
		entries := changes
		if found && (head != nil && (last.Seq != head.Seq || last.Hash != head.Hash) || last.State != state) || !found && head != nil {
			if l.Replaced != nil && (head != nil || state != emptyStateHash) {
				if err := l.Replaced(ctx, state, head); err != nil {
					return nil, fmt.Errorf("rights: save the integrity mismatch: %w", err)
				}
			}
			marker := AuditChange{Cause: changes[0].Cause, Kind: "state", Change: "replaced", State: state}
			if head != nil {
				if marker.Before, err = json.Marshal(head); err != nil {
					return nil, err
				}
			}
			entries = append([]AuditChange{marker}, changes...)
		}
		if len(cur) >= MaxAuditFileBytes {
			if err := l.close(cur); err != nil {
				return nil, err
			}
			cur = nil
		}
		next := bytes.Clone(cur)
		for _, c := range entries {
			seq++
			body := auditBody{Seq: seq, At: at, Prev: prev, AuditChange: c}
			hash, err := body.hash()
			if err != nil {
				return nil, err
			}
			line, err := json.Marshal(AuditEntry{Seq: body.Seq, At: body.At, Prev: body.Prev, AuditChange: c, Hash: hash})
			if err != nil {
				return nil, err
			}
			next = append(append(next, line...), '\n')
			prev = hash
		}
		out = AuditHead{Seq: seq, Hash: prev}
		return next, nil
	})
	if err != nil {
		return AuditHead{}, err
	}
	return out, nil
}

// tail is the log's last entry: the current file's last line, else the
// newest closed segment's. found is false for a log with no entry.
func (l *FileAuditLog) tail(cur []byte) (last AuditEntry, found bool, err error) {
	if e, ok := lastEntry(cur); ok {
		return e, true, nil
	}
	if len(bytes.TrimSpace(cur)) > 0 {
		return AuditEntry{}, false, errors.New("rights: the audit log's last entry does not parse")
	}
	segments, err := l.segments()
	if err != nil {
		return AuditEntry{}, false, err
	}
	if len(segments) == 0 {
		return AuditEntry{}, false, nil
	}
	data, err := os.ReadFile(segments[len(segments)-1])
	if err != nil {
		return AuditEntry{}, false, err
	}
	if e, ok := lastEntry(data); ok {
		return e, true, nil
	}
	return AuditEntry{}, false, errors.New("rights: the newest audit segment's last entry does not parse")
}

func lastEntry(data []byte) (AuditEntry, bool) {
	data = bytes.TrimRight(data, "\n")
	if len(data) == 0 {
		return AuditEntry{}, false
	}
	line := data[bytes.LastIndexByte(data, '\n')+1:]
	var e AuditEntry
	if json.Unmarshal(line, &e) != nil || e.Hash == "" {
		return AuditEntry{}, false
	}
	return e, true
}

// close writes cur as a closed segment and drops the oldest segments
// beyond MaxAuditSegmentsKept.
func (l *FileAuditLog) close(cur []byte) error {
	var first AuditEntry
	line, _, _ := bytes.Cut(cur, []byte("\n"))
	if err := json.Unmarshal(line, &first); err != nil {
		return fmt.Errorf("rights: the audit log's first entry does not parse: %w", err)
	}
	// cas makes the segment durable before the current file is emptied, so a
	// crash between the two keeps every entry.
	segment := l.segmentPath(first.Seq)
	if err := cas.ReplaceLimit(segment, auditFileReadMax, cur); err != nil {
		return err
	}
	segments, err := l.segments()
	if err != nil {
		return err
	}
	for len(segments) > MaxAuditSegmentsKept {
		if err := os.Remove(segments[0]); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// The segment's cas lock goes with it. The audit file's lock is held,
		// and no other writer opens a closed segment.
		if err := os.Remove(segments[0] + ".lock"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		segments = segments[1:]
	}
	return nil
}

// ErrAuditBroken reports a log whose chain does not hold.
var ErrAuditBroken = errors.New("rights: the audit chain is broken")

// AuditVerification is a verified log: its kept entries, oldest first.
type AuditVerification struct {
	Entries []AuditEntry
}

// VerifyAuditLog reads the kept segments and the current file at path and
// checks every entry: canonical JSON, its own hash, the previous entry's
// hash and the next sequence number. The oldest kept entry starts the
// check; the genesis entry, when kept, must name the genesis hash. A
// failure is ErrAuditBroken naming the first entry that breaks the chain.
func VerifyAuditLog(path string) (AuditVerification, error) {
	l := &FileAuditLog{Path: path}
	files, err := l.segments()
	if err != nil {
		return AuditVerification{}, err
	}
	files = append(files, path)
	var out AuditVerification
	var prev *AuditEntry
	for _, file := range files {
		data, err := os.ReadFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		for n, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
			if len(line) == 0 && len(data) == 0 {
				break
			}
			where := filepath.Base(file) + " line " + strconv.Itoa(n+1)
			var e AuditEntry
			if err := json.Unmarshal(line, &e); err != nil {
				return out, fmt.Errorf("%w: %s does not parse", ErrAuditBroken, where)
			}
			if canonical, err := json.Marshal(e); err != nil || !bytes.Equal(canonical, line) {
				return out, fmt.Errorf("%w: %s is not in its written form", ErrAuditBroken, where)
			}
			body := auditBody{Seq: e.Seq, At: e.At, Prev: e.Prev, AuditChange: e.AuditChange}
			if hash, err := body.hash(); err != nil || hash != e.Hash {
				return out, fmt.Errorf("%w: entry %d (%s) does not match its hash", ErrAuditBroken, e.Seq, where)
			}
			switch {
			case prev == nil && e.Seq == 1 && e.Prev != auditGenesis:
				return out, fmt.Errorf("%w: entry 1 does not begin the chain", ErrAuditBroken)
			case prev != nil && (e.Seq != prev.Seq+1 || e.Prev != prev.Hash):
				return out, fmt.Errorf("%w: entry %d (%s) does not follow entry %d", ErrAuditBroken, e.Seq, where, prev.Seq)
			}
			out.Entries = append(out.Entries, e)
			prev = &out.Entries[len(out.Entries)-1]
		}
	}
	return out, nil
}
