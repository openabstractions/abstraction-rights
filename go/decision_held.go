package rights

import (
	"path/filepath"
	"sync"

	watch "github.com/openabstractions/abstraction-watch/go"
)

// armDecisionHold arms a native change hold on the decision state's folder
// for the state file. Tests replace it to stand for a folder that cannot be
// watched.
var armDecisionHold = func(path string) (*watch.DirHold, error) {
	return watch.NativeDirHold(filepath.Dir(path), []string{path})
}

// heldDecision is the decision state's bytes as last read, kept while a
// native change hold on the state's folder reports no change. A save by this
// policy, in this process, drops the held bytes when the save returns. A
// write, replace, removal, attribute or security change by another process
// takes effect when its folder notification is read: decisions use the held
// bytes until a decision takes that notification from the hold
// (watch.DirHold), and under load it can arrive after the other process's
// call returns and after another watch on the folder reported the change.
// CheckState drops the held bytes and reads the file for that caller. An
// overflowed notification counts as a change. A folder that
// cannot be held, and every platform without a hold, holds nothing: every
// decision reads the file. In the product one policy owns the file: the
// runtime holding the account's state claim loads it once and saves every
// change itself.
type heldDecision struct {
	mu     sync.Mutex
	hold   *watch.DirHold
	closed bool
	// gen counts ends of the hold on the bytes. A read keeps its bytes only
	// when no end came between the start of the read and its keep.
	gen  uint64
	data []byte
	// absent holds a read that found no state file.
	absent bool
}

// take returns the held bytes while the hold reports no change. A held
// absent state returns nil bytes.
func (h *heldDecision) take() ([]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.data == nil && !h.absent || h.changedLocked() {
		return nil, false
	}
	return h.data, true
}

// changedLocked takes what the hold has queued. A change ends the hold on
// the bytes, and an ended hold is released for begin to arm again.
func (h *heldDecision) changedLocked() bool {
	if h.hold == nil {
		return true
	}
	if !h.hold.Changed() {
		return false
	}
	h.gen++
	h.data, h.absent = nil, false
	if h.hold.Ended() {
		h.hold.Close()
		h.hold = nil
	}
	return true
}

// begin readies the hold for a read of path and returns the generation the
// read starts under. It arms a hold when none is live and takes what was
// queued, so a change after begin returns is reported to the next take.
func (h *heldDecision) begin(path string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.changedLocked()
	if h.hold == nil && !h.closed && path != "" {
		if hold, err := armDecisionHold(path); err == nil {
			h.hold = hold
		}
	}
	return h.gen
}

// keep holds data read under gen, unless the hold on the bytes ended since.
// Nil data holds an absent state.
func (h *heldDecision) keep(gen uint64, data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hold != nil && gen == h.gen {
		h.data, h.absent = data, data == nil
	}
}

// drop ends the hold on the bytes.
func (h *heldDecision) drop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gen++
	h.data, h.absent = nil, false
}

// close releases the hold; later reads hold nothing.
func (h *heldDecision) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.data, h.absent = nil, false
	if h.hold != nil {
		h.hold.Close()
		h.hold = nil
	}
}
