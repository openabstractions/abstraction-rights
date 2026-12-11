package rights

import (
	"context"
	"sync"
	"time"
)

// decisionLifetime counts policy work separately from reads. The stop owner
// seals work first and keeps reads open through the last change report.
type decisionLifetime struct {
	close sync.Once
	mu    sync.Mutex
	work  decisionAdmissions
	reads decisionAdmissions
	// ended closes when Close starts; made on first use under mu.
	ended chan struct{}
}

// endedLocked is the channel Close closes. Callers hold l.mu.
func (l *decisionLifetime) endedLocked() chan struct{} {
	if l.ended == nil {
		l.ended = make(chan struct{})
	}
	return l.ended
}

// context is a context that ends when the policy's Close starts.
func (l *decisionLifetime) context() context.Context {
	l.mu.Lock()
	defer l.mu.Unlock()
	return lifetimeContext{done: l.endedLocked()}
}

// end closes the lifetime context; later calls do nothing.
func (l *decisionLifetime) end() {
	l.mu.Lock()
	defer l.mu.Unlock()
	ended := l.endedLocked()
	select {
	case <-ended:
	default:
		close(ended)
	}
}

// lifetimeContext is a context with no deadline and no values that is
// canceled when its done channel closes.
type lifetimeContext struct{ done <-chan struct{} }

func (c lifetimeContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c lifetimeContext) Done() <-chan struct{}       { return c.done }
func (c lifetimeContext) Value(any) any               { return nil }
func (c lifetimeContext) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

// Close ends the policy's lifetime context, stops policy writes, expiry, and
// callback registration, and waits for admitted work and its reports. It
// makes one final attempt on uncovered publisher saves and logs any error.
// Reads remain available through that report. Close then stops and drains
// reads. Concurrent and later calls wait
// for the same completion without a deadline. The policy cannot reopen.
// The Rights service's [Service.Close] also stops admission before waiting
// for its connections.
//
// Call Close without holding any policy, Book, marker, provider or directory
// lock. Callbacks and work it joins must never call Close. The runtime keeps
// its files and callback dependencies open until Close returns.
func (p *DecisionPolicy) Close() {
	p.lifetime.close.Do(func() {
		p.lifetime.end()
		p.pinFlights.close()
		<-p.sealWorkAndExpiry()
		// A panicking observer must unwind through the read drain too.
		defer func() {
			<-p.lifetime.sealReads()
			p.held.close()
		}()
		p.reportLastPublisherChanges()
	})
}

// decisionAdmissions is used only under decisionLifetime.mu. A non-nil
// drained channel means admission has sealed, including when no work remains.
type decisionAdmissions struct {
	active  int
	drained chan struct{}
}

func (a *decisionAdmissions) begin() bool {
	if a.drained != nil {
		return false
	}
	a.active++
	return true
}

func (a *decisionAdmissions) finish() {
	a.active--
	if a.active == 0 && a.drained != nil {
		close(a.drained)
	}
}

func (a *decisionAdmissions) seal() <-chan struct{} {
	if a.drained == nil {
		a.drained = make(chan struct{})
		if a.active == 0 {
			close(a.drained)
		}
	}
	return a.drained
}

func (l *decisionLifetime) beginWork() *decisionWorkAdmission {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.work.begin() {
		return nil
	}
	return &decisionWorkAdmission{lifetime: l}
}

func (l *decisionLifetime) beginRead() func() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.reads.begin() {
		return nil
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.reads.finish()
	})
}

func (l *decisionLifetime) sealWork() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.work.seal()
}

// sealReads is called by the stop owner after the work drain and final report.
// It returns nil if the work boundary has yet to drain.
func (l *decisionLifetime) sealReads() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.work.drained == nil || l.work.active != 0 {
		return nil
	}
	return l.reads.seal()
}

type decisionWorkAdmission struct {
	lifetime *decisionLifetime
	// These fields are protected by lifetime.mu.
	saveFinished   bool
	reportOwed     bool
	reportFinished bool
}

func (w *decisionWorkAdmission) finish() {
	l := w.lifetime
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.saveFinished {
		return
	}
	w.saveFinished = true
	if !w.reportOwed || w.reportFinished {
		l.work.finish()
	}
}

// deferReport transfers an already admitted save to its outstanding report.
// It retains the same count until both the save and report end, even if work
// admission has sealed.
func (w *decisionWorkAdmission) deferReport(outcome decisionSaveOutcome) func() {
	if outcome != decisionSaveWritten && outcome != decisionSaveUnclear {
		return nil
	}
	l := w.lifetime
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.saveFinished || w.reportOwed {
		return nil
	}
	w.reportOwed = true
	return w.finishReport
}

func (w *decisionWorkAdmission) finishReport() {
	l := w.lifetime
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.reportFinished {
		return
	}
	w.reportFinished = true
	if w.saveFinished {
		l.work.finish()
	}
}
