package rights

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/callwait"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// pinFlights runs the rights records a decision saves as OpenAbstractions'
// own work: one save per subject and record at a time, on the policy's
// lifetime, apart from the caller that started it. A caller that finds one
// running joins it.
type pinFlights struct {
	mu      sync.Mutex
	running map[string]*pinFlight
	closed  bool
	// all counts running flights; Close and tests wait for it.
	all sync.WaitGroup
	// kept holds, by flight name, the image of a pin flight whose save
	// failed; only that image's next save reads it (keptFor).
	kept map[string]keptPin
}

// keptPin is the image a failed pin flight would have pinned and the stored
// pin it judged against (none for a first pin).
type keptPin struct {
	image  programImage
	judged imagePin
	at     string
}

// pinFlight is one running save.
type pinFlight struct {
	done   chan struct{}
	result imagePinSave
	// image is the image the flight pins, kept by value; judged is the
	// stored pin it was judged against.
	image  programImage
	judged imagePin
	// cancel ends the save's wait for a lock. Once the save writes, Close
	// leaves it to finish (writing, under pinFlights.mu).
	cancel  context.CancelFunc
	writing bool
	// slow is set once a caller's time ended while the save ran, so the
	// log says so once.
	slow atomic.Bool
}

// pinFlightKey carries the running flight in its save's context.
type pinFlightKey struct{}

// pinFlightName is the flight key of record for s: the account and the path
// compared as the pin compares them (samePathName), so two spellings of one
// path share one flight.
func pinFlightName(record string, s wire.Subject) string {
	return record + "\x00" + s.Account + "\x00" + identity.PathNameKey(s.Program)
}

// start joins the flight running under name or starts one that runs save.
// The save's context keeps the starting caller's values, for its audit
// entry, and none of its cancellation or deadline: the save has no bound of
// its own beyond the state lock's wait and the store's write, and its reads
// take no step budget (callerTimeKey). It returns nil once the policy closes;
// joined reports a flight another caller started.
func (fs *pinFlights) start(ctx context.Context, name string, image programImage, judged imagePin, save func(context.Context) imagePinSave) (_ *pinFlight, joined bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.closed {
		return nil, false
	}
	if f, ok := fs.running[name]; ok {
		if pinFlightJoinHook != nil {
			pinFlightJoinHook()
		}
		return f, true
	}
	if fs.running == nil {
		fs.running = map[string]*pinFlight{}
	}
	f := &pinFlight{done: make(chan struct{}), image: image, judged: judged}
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	f.cancel = cancel
	work = context.WithValue(context.WithValue(work, pinFlightKey{}, f), callerTimeKey{}, true)
	fs.running[name] = f
	fs.all.Add(1)
	go func() {
		defer fs.all.Done()
		defer cancel()
		result := save(work)
		fs.mu.Lock()
		// A failed save is kept before the flight leaves running.
		switch {
		case result == imagePinNotSaved && image.digest != "":
			if fs.kept == nil {
				fs.kept = map[string]keptPin{}
			}
			fs.kept[name] = keptPin{image: image, judged: judged, at: stamp(time.Now())}
		default:
			delete(fs.kept, name)
		}
		delete(fs.running, name)
		f.result = result
		fs.mu.Unlock()
		close(f.done)
	}()
	return f, false
}

// writing marks the flight in ctx as writing: from here Close waits for it
// to end instead of cancelling it.
func (fs *pinFlights) writing(ctx context.Context) {
	f, ok := ctx.Value(pinFlightKey{}).(*pinFlight)
	if !ok {
		return
	}
	fs.mu.Lock()
	f.writing = true
	fs.mu.Unlock()
}

// close refuses new flights, cancels each flight still waiting for a lock
// and waits for every flight to end; a flight that writes writes to its end.
func (fs *pinFlights) close() {
	fs.mu.Lock()
	fs.closed = true
	for _, f := range fs.running {
		if !f.writing {
			f.cancel()
		}
	}
	fs.mu.Unlock()
	if pinFlightCloseHook != nil {
		pinFlightCloseHook()
	}
	fs.all.Wait()
}

// runningFor is the flight running under name, if any.
func (fs *pinFlights) runningFor(name string) (*pinFlight, bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	f, ok := fs.running[name]
	return f, ok
}

// keptFor is the kept image of name's failed flight while the stored pin is
// still the one it judged; otherwise the kept image is dropped.
func (fs *pinFlights) keptFor(name string, stored imagePin, pinned bool) (keptPin, bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	k, ok := fs.kept[name]
	if !ok {
		return keptPin{}, false
	}
	judgedNone := k.judged.Image == ""
	if pinned == judgedNone || pinned && (stored.Image != k.judged.Image || stored.Size != k.judged.Size) {
		delete(fs.kept, name)
		return keptPin{}, false
	}
	return k, true
}

// waitPinFlights returns when no flight is running.
func (p *DecisionPolicy) waitPinFlights() { p.pinFlights.all.Wait() }

// imagePinPending: the caller's time ended while its pin was being saved.
const imagePinPending imagePinSave = imagePinNotSaved + 1

// savePinFlight saves the pin a decision needs as a flight and waits for it
// within the caller's own time. A caller whose preparation defers the change
// starts no flight.
func (p *DecisionPolicy) savePinFlight(ctx context.Context, s wire.Subject, observed imageObservation, continues bool, judged imagePin) imagePinSave {
	if p.guardsDeferredChange(ctx) {
		if p.Logger != nil {
			p.Logger.Info("rights: an image pin waits for its caller's preparation; the path's permits stay off", "program", s.Program)
		}
		return imagePinNotSaved
	}
	name := pinFlightName("pin", s)
	f, joined := p.pinFlights.start(ctx, name, observed.image, judged, func(work context.Context) imagePinSave {
		return p.saveImagePin(work, s, observed, continues, judged, p.saveDecidedChange)
	})
	if f == nil {
		return imagePinNotSaved
	}
	return p.waitPinFlight(ctx, s, f, joined)
}

// waitPinFlight waits for f within the caller's own time. A joined caller
// gets imagePinStale when f ends and checks again against the saved state.
func (p *DecisionPolicy) waitPinFlight(ctx context.Context, s wire.Subject, f *pinFlight, joined bool) imagePinSave {
	// A caller without a deadline waits until it hangs up; the hang-up is
	// watched only here, where the check must wait.
	var hangUp <-chan struct{}
	if _, bounded := ctx.Deadline(); !bounded {
		if call, ok := ctx.Value(callwait.Key{}).(callwait.Lifetime); ok {
			hangUp = call.WaitContext().Done()
		}
	}
	result := imagePinPending
	wait := func() error {
		select {
		case <-hangUp:
		case <-f.done:
			result = f.result
			if joined {
				// A joined caller never takes another caller's save as its
				// decision: it checks again against the saved state.
				result = imagePinStale
			}
		case <-ctx.Done():
			if !f.slow.Swap(true) && p.Logger != nil {
				p.Logger.Info("rights: a program's image pin is still being saved; its call is unavailable until it is", "program", s.Program)
			}
		}
		return nil
	}
	// A received call gives back its place while it waits, charged as a
	// declared wait; without room for the charge in its time it is
	// unavailable.
	if call, ok := ctx.Value(callwait.Key{}).(callwait.Unplaced); ok {
		bound, stop := waitBound(ctx, hangUp)
		defer stop()
		if err := call.WaitUnplaced(bound, wait); err != nil {
			if p.Logger != nil {
				p.Logger.Info("rights: a program's call found no room to wait for its image pin; it is unavailable", "program", s.Program, "cause", err)
			}
			return imagePinPending
		}
		return result
	}
	_ = wait()
	return result
}

// waitBound is ctx, ended also when hangUp closes; stop ends it.
func waitBound(ctx context.Context, hangUp <-chan struct{}) (context.Context, context.CancelFunc) {
	bound, cancel := context.WithCancel(ctx)
	if hangUp != nil {
		go func() {
			select {
			case <-hangUp:
				cancel()
			case <-bound.Done():
			}
		}()
	}
	return bound, cancel
}

// repairSignerFlight records the signer of a pinned image as a flight the
// decision does not wait for.
// Once a pin's record was read whole or repaired in this runtime, no flight
// starts for that pin again; after a record not read, the next check starts
// one. One flight runs per path at a time.
func (p *DecisionPolicy) repairSignerFlight(ctx context.Context, s wire.Subject, observed imageObservation, pin imagePin) {
	settled := signerSettledKey{pinFlightName("signer", s), pin.Image}
	if _, done := p.signerSettled.Load(settled); done {
		return
	}
	p.pinFlights.start(ctx, settled.name, programImage{}, imagePin{}, func(work context.Context) imagePinSave {
		if signerFlightHook != nil {
			signerFlightHook()
		}
		record, err := p.signerRecordOf(work, pin)
		if err != nil {
			// A record not read now is repaired at a later check.
			return imagePinNotSaved
		}
		if record.Maker != "" {
			p.signerSettled.Store(settled, true)
			if observed.maker != record.Maker && p.Logger != nil {
				// The recorded maker stays (amendment 15 item 3).
				p.Logger.Warn("rights: a pinned image names another maker than its signer record; the record stays", "program", s.Program,
					"image", pin.Image[:12], "recorded", record.Maker, "observed", observed.maker)
			}
			return imagePinSaved
		}
		lost := record.Signer == ""
		if signerRepairHook != nil {
			signerRepairHook()
		}
		if !p.repairImageSigner(work, s, observed) {
			return imagePinNotSaved
		}
		p.signerSettled.Store(settled, true)
		if p.Logger != nil {
			// OpenAbstractions repairs its own record from the pinned bytes
			// themselves: the pinned image is the one there now, and its
			// signer record was lost, or was written before it kept the
			// maker.
			if lost {
				p.Logger.Info("rights: a pinned image's lost signer record was recorded again", "program", s.Program, "image", pin.Image[:12])
			} else {
				p.Logger.Info("rights: a pinned image's signer record gained its maker", "program", s.Program, "image", pin.Image[:12])
			}
		}
		return imagePinSaved
	})
}

// signerRepairHook, when set by a test, runs as a signer repair starts.
var signerRepairHook func()

// signerFlightHook, when set by a test, runs as a signer record flight
// starts.
var signerFlightHook func()

// signerSettledKey is a path's signer flight name and its pinned image.
type signerSettledKey struct{ name, image string }

// pinFlightJoinHook and pinFlightCloseHook, when set by a test, run as a
// caller joins a running flight and as Close has cancelled the waiting
// flights.
var pinFlightJoinHook, pinFlightCloseHook func()
