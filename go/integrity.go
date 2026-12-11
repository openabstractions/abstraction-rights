package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	cas "github.com/openabstractions/abstraction-cas/go"
)

// The interim integrity check (RIGHTS-R29,
// decisions/RULING-2026-12-05-interim-check.md). Until the machine service
// owns the policy and its audit, the
// runtime compares the decision state with its audit at start, on a change
// notice of either file, and before each edit. A mismatch is saved as due in
// the integrity record, then reported once by its owner. Decisions keep
// following the saved policy, because a crash, a failed save, a restore or a
// downgrade leaves the same mismatch. Recorded limit: a program of the same
// account can rewrite the policy, the audit and the integrity record together,
// and the check then sees nothing. It finds some changes, after they happen.

// IntegrityRecordProfile names the integrity record's format.
const IntegrityRecordProfile = "openabstractions.rights.integrity/v1"

const (
	maxIntegrityRecord = 16 << 10
	maxIntegrityKeys   = 16
)

// IntegrityMismatch is one detected difference between the decision state
// and its audit. Key names it: the same state and head give the same key,
// whether the check or an edit found it.
type IntegrityMismatch struct {
	Key string `json:"key"`
}

// integrityRecord is the saved baseline and report state. Head is the newest
// audit head the state matched. Due mismatches wait for their report;
// Reported keeps the last keys already reported, newest last.
type integrityRecord struct {
	Profile  string              `json:"profile"`
	Head     *AuditHead          `json:"head,omitempty"`
	Due      []IntegrityMismatch `json:"due,omitempty"`
	Reported []string            `json:"reported,omitempty"`
}

func (r integrityRecord) knows(key string) bool {
	return slices.Contains(r.Reported, key) || slices.ContainsFunc(r.Due, func(m IntegrityMismatch) bool { return m.Key == key })
}

func mismatchKey(parts ...string) string {
	var b bytes.Buffer
	for _, p := range parts {
		b.WriteString(p)
		b.WriteByte(0)
	}
	return stateHash(b.Bytes())
}

// stateMismatchKey names a state whose recorded head or hash is not the
// audit's last entry. FileAuditLog.Append's replaced entry carries the same
// state and head, so an edit and a check name one mismatch alike.
func stateMismatchKey(state string, head *AuditHead) string {
	if head == nil {
		return mismatchKey("changed", state)
	}
	return mismatchKey("changed", state, strconv.FormatUint(head.Seq, 10), head.Hash)
}

// UseIntegrityRecord turns on the interim check with its record at path, a
// file outside the rights folder's inventory. Each edit then saves a mismatch
// it finds before the audit records it as replaced. Call it before the policy
// serves.
func (p *DecisionPolicy) UseIntegrityRecord(path string) {
	p.integrityPath = path
	if audit, ok := p.Audit.(*FileAuditLog); ok {
		audit.Replaced = func(ctx context.Context, state string, head *AuditHead) error {
			return noteIntegrity(ctx, path, nil, &IntegrityMismatch{Key: stateMismatchKey(state, head)})
		}
	}
}

// CheckIntegrity compares the decision state with its audit under the state
// file's lock, so OA's own edit, which appends before it saves, is never
// half seen. A new mismatch is saved as due; a match advances the baseline.
// A valid state with neither, such as 0.8's before its first audited edit,
// still creates an absent record: OA repairs its own record, and the record
// shows the account has saved permissions. A missing or unreadable state is
// left to the decision rules' own refusal.
func (p *DecisionPolicy) CheckIntegrity(ctx context.Context) error {
	if p.integrityPath == "" {
		return nil
	}
	return cas.ChangeLimitContext(ctx, p.path, MaxDecisionBytes, func(cur []byte) ([]byte, error) {
		if cur == nil {
			return cur, nil
		}
		data, err := cas.ReadLimitContext(ctx, p.integrityPath, maxIntegrityRecord)
		if err != nil {
			return nil, err
		}
		mismatch, matched, err := integrityOf(cur, AuditPathFor(p.path), decodeIntegrity(data).Head)
		if err != nil || mismatch == nil && matched == nil && data != nil {
			return cur, err
		}
		return cur, noteIntegrity(ctx, p.integrityPath, matched, mismatch)
	})
}

// integrityOf compares one state's bytes with the audit. It returns the
// mismatch, or the audit head the state matched. A state that does not
// decode is the decision rules' to refuse, and it reports nothing here.
func integrityOf(cur []byte, auditPath string, baseline *AuditHead) (*IntegrityMismatch, *AuditHead, error) {
	var f decisionFile
	if json.Unmarshal(cur, &f) != nil {
		return nil, nil, nil
	}
	head := f.AuditHead
	f.AuditHead = nil
	body, err := json.Marshal(f)
	if err != nil {
		return nil, nil, err
	}
	state := stateHash(body)
	v, err := VerifyAuditLog(auditPath)
	if errors.Is(err, ErrAuditBroken) {
		return &IntegrityMismatch{Key: mismatchKey("broken", err.Error())}, nil, nil
	}
	if err != nil {
		// An audit OA can't read is a mismatch too: a program that blocks
		// the read, or puts a folder in its place, must not turn the report
		// into a log line only. OA's own appends run under the lock held here.
		return &IntegrityMismatch{Key: mismatchKey("unreadable", state)}, nil, nil
	}
	if len(v.Entries) == 0 {
		switch {
		case head != nil:
			return &IntegrityMismatch{Key: stateMismatchKey(state, head)}, nil, nil
		case baseline != nil:
			// The audit was removed along with the state's head.
			return &IntegrityMismatch{Key: mismatchKey("lost", state, strconv.FormatUint(baseline.Seq, 10), baseline.Hash)}, nil, nil
		}
		// A state from before the audit, such as 0.8's, is the baseline.
		return nil, nil, nil
	}
	last := v.Entries[len(v.Entries)-1]
	if head != nil && (last.Seq != head.Seq || last.Hash != head.Hash) || last.State != state {
		return &IntegrityMismatch{Key: stateMismatchKey(state, head)}, nil, nil
	}
	if baseline != nil && last.Seq < baseline.Seq {
		// Both files went back to an earlier matching pair.
		return &IntegrityMismatch{Key: mismatchKey("earlier", last.Hash, strconv.FormatUint(baseline.Seq, 10), baseline.Hash)}, nil, nil
	}
	return nil, &AuditHead{Seq: last.Seq, Hash: last.Hash}, nil
}

// decodeIntegrity reads the record. OA repairs its own record: an unreadable
// one restarts the baseline at the next match.
func decodeIntegrity(data []byte) integrityRecord {
	record := integrityRecord{Profile: IntegrityRecordProfile}
	if data == nil {
		return record
	}
	if err := json.Unmarshal(data, &record); err != nil || record.Profile != IntegrityRecordProfile || !validAuditHead(record.Head) {
		return integrityRecord{Profile: IntegrityRecordProfile}
	}
	return record
}

// noteIntegrity saves a matched baseline or a new due mismatch, and creates
// an absent record with neither. Nothing already due or reported is saved
// again.
func noteIntegrity(ctx context.Context, path string, matched *AuditHead, mismatch *IntegrityMismatch) error {
	return cas.ChangeLimitContext(ctx, path, maxIntegrityRecord, func(cur []byte) ([]byte, error) {
		record := decodeIntegrity(cur)
		switch {
		case mismatch != nil && !record.knows(mismatch.Key):
			record.Due = append(record.Due, *mismatch)
			if len(record.Due) > maxIntegrityKeys {
				record.Due = record.Due[len(record.Due)-maxIntegrityKeys:]
			}
		case matched != nil && (record.Head == nil || *record.Head != *matched):
			record.Head = matched
		case cur != nil:
			return cur, nil
		}
		return json.Marshal(record)
	})
}

// IntegrityAtOrBefore reports whether the integrity record at recordPath and
// the audit at auditPath have seen nothing newer than the decision state saved
// at statePath, such as a factory reset's backup of the policy. The audit's
// last entry must be that state's audit head, so any audited edit after it
// ends the proof at once, and the record's baseline must be at or before that
// head. A state saved before the audit, as 0.8's was, qualifies when the
// record has no baseline and the audit has no entries. A file that cannot be
// read, or a record OA did not write, proves nothing.
func IntegrityAtOrBefore(ctx context.Context, recordPath, statePath, auditPath string) bool {
	data, err := cas.ReadLimitContext(ctx, recordPath, maxIntegrityRecord)
	var record integrityRecord
	if err != nil || data == nil || json.Unmarshal(data, &record) != nil || record.Profile != IntegrityRecordProfile || !validAuditHead(record.Head) {
		return false
	}
	state, err := cas.ReadLimitContext(ctx, statePath, MaxDecisionBytes)
	var f decisionFile
	if err != nil || state == nil || json.Unmarshal(state, &f) != nil || !validAuditHead(f.AuditHead) || ctx.Err() != nil {
		return false
	}
	v, err := VerifyAuditLog(auditPath)
	if err != nil {
		return false
	}
	if f.AuditHead == nil {
		return record.Head == nil && len(v.Entries) == 0
	}
	if record.Head == nil || len(v.Entries) == 0 {
		return false
	}
	last := v.Entries[len(v.Entries)-1]
	if last.Seq != f.AuditHead.Seq || last.Hash != f.AuditHead.Hash {
		return false
	}
	return record.Head.Seq < f.AuditHead.Seq || *record.Head == *f.AuditHead
}

// DueMismatches lists the mismatches saved and not yet reported, oldest first.
func (p *DecisionPolicy) DueMismatches(ctx context.Context) ([]IntegrityMismatch, error) {
	if p.integrityPath == "" {
		return nil, nil
	}
	data, err := cas.ReadLimitContext(ctx, p.integrityPath, maxIntegrityRecord)
	if err != nil {
		return nil, err
	}
	return decodeIntegrity(data).Due, nil
}

// MismatchReported records that key's report was written. Its owner writes
// the report first, holding no lock, so a crash between the two repeats it.
func (p *DecisionPolicy) MismatchReported(ctx context.Context, key string) error {
	if p.integrityPath == "" {
		return nil
	}
	return cas.ChangeLimitContext(ctx, p.integrityPath, maxIntegrityRecord, func(cur []byte) ([]byte, error) {
		record := decodeIntegrity(cur)
		due := slices.DeleteFunc(slices.Clone(record.Due), func(m IntegrityMismatch) bool { return m.Key == key })
		if len(due) == len(record.Due) {
			return cur, nil
		}
		record.Due = due
		record.Reported = append(record.Reported, key)
		if len(record.Reported) > maxIntegrityKeys {
			record.Reported = record.Reported[len(record.Reported)-maxIntegrityKeys:]
		}
		data, err := json.Marshal(record)
		if err != nil {
			return nil, fmt.Errorf("rights: integrity record: %w", err)
		}
		return data, nil
	})
}
