package rights

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/openabstractions/abstraction-identity/go/budget"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/fileid"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

// Image pins. The permits of an unsigned program's path subject belong to the image the
// platform proved for it: the SHA-256 and size of the file at the path when
// a bound peer whose signature the platform examined and did not accept
// first decided with permits there. A later bound peer at that path running
// another image that AppContinues accepts moves the pin in one locked edit,
// and every permit and Block stays. Another image asks the person once; until
// the answer, the pin stays and the path's permits are off for that image.
// The person's Allow moves the pin and keeps the permits; Don't allow moves it
// and removes them, keeping the Blocks. A check without a bound peer, or whose
// re-pin could not be saved, decides with the path's permits off while the
// file at the path differs from its pin. Signed programs decide by their
// publisher subject.

// AuditCauseImage is the cause of a pin or re-pin of an unsigned program's
// path to its image.
const AuditCauseImage = "image"

// MaxImagePins bounds the pins the decision state keeps. A pin whose path
// has permits is never removed; the oldest of the others leaves first.
const MaxImagePins = 1024

// imagePin is the image an unsigned program's path permits belong to.
type imagePin struct {
	Account       string `json:"account"`
	Program       string `json:"program"`
	Image         string `json:"image"`
	Size          int64  `json:"size"`
	At            string `json:"at"`
	EndEnrollment bool   `json:"end_enrollment,omitempty"`
	// Signer names the signature of a signed image that identity names no
	// publisher subject for, as a program that runs other scripts: its
	// publisher, product and original file name in publisher-subject form.
	// It is kept in the signer
	// record beside the decision file (imageSigners), which earlier
	// runtimes do not read, and is empty for an unsigned image.
	Signer string `json:"-"`
	// Plain marks a signed image that does not run other scripts, kept in the
	// signer record beside Signer.
	Plain bool `json:"-"`
	// Maker is who signed the image, without its product (identity
	// MakerOfCode), kept in the signer record (amendment 14).
	Maker string `json:"-"`
}

func imagePinKey(p imagePin) string { return p.Account + "\x00" + p.Program }

// validImagePins checks the stored pins: bounded, sorted and unique by
// account and path, each naming an absolute path, a SHA-256 and a size.
func validImagePins(pins []imagePin) error {
	if len(pins) > MaxImagePins {
		return errors.New("rights: image pin bound")
	}
	last := ""
	for _, p := range pins {
		key := imagePinKey(p)
		if !boundedDecisionString(p.Account, 128) || !boundedDecisionString(p.Program, 4096) || !filepath.IsAbs(p.Program) ||
			!lowerHex(p.Image, 64) || p.Size <= 0 || !validStamp(p.At) || key <= last {
			return errors.New("rights: invalid/duplicate image pin")
		}
		last = key
	}
	return nil
}

// imagePinOf is the pin of s's path, if it has one.
func imagePinOf(f decisionFile, s wire.Subject) (imagePin, bool) {
	if !nativePathSubject(s) {
		return imagePin{}, false
	}
	for _, p := range f.ImagePins {
		if p.Account == s.Account && samePathName(p.Program, s.Program) {
			return p, true
		}
	}
	return imagePin{}, false
}

// ErrAllowPinUnsaved is an Allow whose image pin could not be saved: the
// Allow is not applied and its answer stays for Retry.
var ErrAllowPinUnsaved = errors.New("rights: the Allow's image pin could not be saved")

// firstPinFor is the first image pin of subject's path for the Allow the person
// gives it, when identity names no publisher subject for the image. asker, the
// image of the program that asked at admission, is pinned whatever file is at
// the path now, with the admission time: a later image then meets AppContinues
// against it at its first call. A question kept without an asker, or with one
// for another path, pins the image at the path now. The pin's signer is
// recorded first. nil with no error when the path needs no pin or its image
// cannot be read; ErrAllowPinUnsaved when the signer record cannot be saved.
func (p *DecisionPolicy) firstPinFor(ctx context.Context, subject wire.Subject, asker *AskerImage) (*imagePin, error) {
	s, err := NormalizeDecisionSubject(subject)
	if err != nil || !nativePathSubject(s) {
		return nil, nil
	}
	var observed imageObservation
	at := stamp(p.now())
	if asker.asks(s) {
		observed, at = asker.observation(), asker.At
	} else {
		if p.Logger != nil {
			why := "the question was opened before the asking image was kept"
			if asker != nil {
				why = "the kept asking image is not this program's or is unreadable"
			}
			p.Logger.Info("rights: the Allow pins the image at the path at answer time: "+why, "program", s.Program)
		}
		var ok bool
		if observed, ok = observeProgram(s.Program); !ok || observed.unavailable {
			return nil, nil
		}
	}
	if !observed.unsigned && observed.publisher != "" {
		return nil, nil
	}
	if observed.maker != "" && !p.recordImageSigner(ctx, s, observed) {
		return nil, ErrAllowPinUnsaved
	}
	return &imagePin{Account: s.Account, Program: s.Program, Image: observed.image.digest, Size: observed.image.size, At: at, Signer: observed.signer,
		Maker: observed.maker, Plain: observed.maker != "" && !observed.scripts}, nil
}

// addFirstPin adds receipt's first pin to f inside the Allow's edit, when
// its path has no pin yet. The rules and the pin are saved together or not
// at all: a full set of pins fails the edit, and the answer stays for Retry.
func (p *DecisionPolicy) addFirstPin(f *decisionFile, receipt *operatorAllowReceipt) error {
	if receipt == nil || receipt.pin == nil {
		return nil
	}
	pin := *receipt.pin
	if _, pinned := imagePinOf(*f, wire.Subject{Account: pin.Account, Program: pin.Program}); pinned {
		return nil
	}
	if _, err := p.setImagePin(f, pin); err != nil {
		if p.Logger != nil {
			p.Logger.Warn("rights: the Allow is not applied: its image pin cannot be saved", "program", pin.Program, "error", err)
		}
		return errors.Join(ErrAllowPinUnsaved, err)
	}
	return nil
}

// recordFirstPinSigner records pin's signer again once the Allow's edit has
// saved the pin: a signer record written for another path in between read
// no pin for this one and dropped its record (review of e882b04caf).
func (p *DecisionPolicy) recordFirstPinSigner(ctx context.Context, pin *imagePin) {
	if pin == nil || pin.Maker == "" {
		return
	}
	p.recordImageSigner(ctx, wire.Subject{Account: pin.Account, Program: pin.Program},
		imageObservation{image: programImage{digest: pin.Image, size: pin.Size}, signer: pin.Signer, maker: pin.Maker, scripts: !pin.Plain})
}

// pinMoved tells PinMoved that s's saved pin moved. The call runs on its
// own goroutine under the policy's work admission, dropped once the policy
// closes, and passes the pin read there. The read runs under the policy's
// lifetime: Close ends a read still in flight: calls are unordered, and the last
// read names the pin that holds.
func (p *DecisionPolicy) pinMoved(s wire.Subject) {
	if p.PinMoved == nil {
		return
	}
	work := p.lifetime.beginWork()
	if work == nil {
		return
	}
	go func() {
		defer work.finish()
		ctx := p.lifetime.context()
		f, _, err := p.readDecisionAdmitted(ctx)
		if err != nil {
			if p.Logger != nil && ctx.Err() == nil {
				p.Logger.Warn("rights: a moved image pin could not be read; its follower is not told", "program", s.Program, "error", err)
			}
			return
		}
		pin, ok := imagePinOf(f, s)
		if !ok {
			return
		}
		p.PinMoved(s, pin.Image)
	}()
}

// errImagePinsFull refuses a new pin when every kept pin's path has
// permits.
var errImagePinsFull = errors.New("rights: every image pin belongs to a program with permits")

// setImagePin records next for its path, replacing an earlier pin. It
// reports whether anything changed. A new pin past MaxImagePins removes the
// oldest pin whose path has no permits, an end-of-enrollment pin last; when
// every pin's path has permits it adds nothing and returns
// errImagePinsFull.
func (p *DecisionPolicy) setImagePin(f *decisionFile, next imagePin) (bool, error) {
	for i, pin := range f.ImagePins {
		if pin.Account == next.Account && samePathName(pin.Program, next.Program) {
			if pin.Image == next.Image && pin.Size == next.Size {
				return false, nil
			}
			f.ImagePins[i] = next
			return true, nil
		}
	}
	if len(f.ImagePins) >= MaxImagePins {
		revision := p.revision(*f)
		// One key reader for the whole scan: each program's file identity
		// is read once, not once per pin.
		key := keyOnce()
		oldest := -1
		for i, pin := range f.ImagePins {
			if p.pathHasPermitKeyed(*f, revision, wire.Subject{Account: pin.Account, Program: pin.Program}, key) {
				continue
			}
			if oldest < 0 || !pin.EndEnrollment && (f.ImagePins[oldest].EndEnrollment || pin.At < f.ImagePins[oldest].At) {
				oldest = i
			}
		}
		if oldest < 0 {
			return false, errImagePinsFull
		}
		f.ImagePins = slices.Delete(f.ImagePins, oldest, oldest+1)
	}
	f.ImagePins = append(f.ImagePins, next)
	slices.SortFunc(f.ImagePins, func(a, b imagePin) int { return strings.Compare(imagePinKey(a), imagePinKey(b)) })
	return true, nil
}

// dropImagePin removes the pin of s's path. It reports whether one was
// there.
func dropImagePin(f *decisionFile, s wire.Subject) bool {
	n := len(f.ImagePins)
	f.ImagePins = slices.DeleteFunc(f.ImagePins, func(p imagePin) bool {
		return p.Account == s.Account && samePathName(p.Program, s.Program)
	})
	if len(f.ImagePins) == 0 {
		f.ImagePins = nil
	}
	return len(f.ImagePins) != n
}

// dropPathPermits removes every permit of s, exact (meta rules included)
// and typed, and keeps its Blocks. It returns how many left.
func dropPathPermits(f *decisionFile, s wire.Subject, sameSelector func(selectorRule, wire.Subject) bool) int {
	key := keyOnce()
	n := len(f.Rules) + len(f.SelectorRules)
	f.Rules = slices.DeleteFunc(f.Rules, func(r decisionRule) bool {
		return r.Permit && sameTarget(decisionRule{Subject: r.Subject}, s, "", "", key)
	})
	f.SelectorRules = slices.DeleteFunc(f.SelectorRules, func(r selectorRule) bool {
		return r.Permit && sameSelector(r, s)
	})
	if len(f.SelectorRules) == 0 {
		f.SelectorRules = nil
	}
	return n - len(f.Rules) - len(f.SelectorRules)
}

// pathHasPermit reports whether f holds a permit of s, exact or typed.
func (p *DecisionPolicy) pathHasPermit(f decisionFile, revision string, s wire.Subject) bool {
	return p.pathHasPermitKeyed(f, revision, s, keyOnce())
}

// pathHasPermitKeyed is pathHasPermit reading file identities through key.
func (p *DecisionPolicy) pathHasPermitKeyed(f decisionFile, revision string, s wire.Subject, key programKeys) bool {
	for _, r := range f.Rules {
		if r.Permit && sameTarget(decisionRule{Subject: r.Subject}, s, "", "", key) {
			return true
		}
	}
	for _, r := range f.SelectorRules {
		if r.Permit && p.sameSelectorSubject(r, s, revision) {
			return true
		}
	}
	return false
}

// ErrSenderImageWaits is DecideRetainedMessageContext's error for a kept
// message whose sender's permits would allow it and whose only obstacle is an
// image at the sender's path that its pin does not name. The message waits;
// the decision is unavailable.
var ErrSenderImageWaits = errors.New("rights: the kept message's sender image is not the pinned one")

// DecideRetainedMessageContext rechecks a stored message, never a live send.
// The host supplies the digest and size from the current verified enrollment
// of the sender at subject.Program. The receiving call cannot prove the sender.
// This observation can match an existing pin but cannot create or move one.
// An image AppContinues accepts against the pin decides by the path's permits.
func (p *DecisionPolicy) DecideRetainedMessageContext(ctx context.Context, subject wire.Subject, receiver, digest string, size int64) (wire.Decision, error) {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return wire.Decision{Outcome: wire.DecisionOutcomeUnavailable}, nil
	}
	defer finish()
	ctx = context.WithValue(ctx, boundPeerKey{}, (*identity.Peer)(nil))
	req := wire.LegacyOperationRequest{LegacyAction: "abstraction.facade/application.message", LegacyResource: receiver}
	waits := false
	decision := p.checkLegacyWithImage(ctx, subject, req, &programImage{digest: digest, size: size}, &waits)
	if waits {
		return decision, ErrSenderImageWaits
	}
	return decision, nil
}

// retainedImageContinues reports whether AppContinues accepts the image a
// kept message's sender holds at its path now, digest and size given, as the
// app whose image pin names another image. The file at the path must be that
// image. Nothing moves.
func (p *DecisionPolicy) retainedImageContinues(ctx context.Context, f decisionFile, s wire.Subject, pin imagePin, given programImage) bool {
	if pin.EndEnrollment {
		return false
	}
	observed, ok := p.observation(ctx, nil, s.Program)
	if !ok || observed.unavailable || observed.image != given {
		return false
	}
	approved, _, err := p.approvedImage(ctx, f, s, pin)
	if err != nil {
		return false
	}
	return AppContinues(AppPlace{Account: s.Account, Program: s.Program}, approved, p.currentAppImage(s, observed)) == AppContinuesAccepted
}

// boundPeerOf is the peer ctx carries when it binds s, nil otherwise.
func boundPeerOf(ctx context.Context, s wire.Subject) *identity.Peer {
	peer := BoundPeer(ctx)
	if peer == nil {
		return nil
	}
	bound, err := enforce.SubjectFromPeer(peer)
	if err != nil {
		return nil
	}
	if n, err := NormalizeDecisionSubject(bound); err != nil || n != s {
		return nil
	}
	return peer
}

// observedPeerOf is the peer WithObservedPeer attached to ctx when it binds
// s, or nil.
func observedPeerOf(ctx context.Context, s wire.Subject) *identity.Peer {
	peer, _ := ctx.Value(observedPeerKey{}).(*identity.Peer)
	if peer == nil {
		return nil
	}
	bound, err := enforce.SubjectFromPeer(peer)
	if err != nil {
		return nil
	}
	if n, err := NormalizeDecisionSubject(bound); err != nil || n != s {
		return nil
	}
	return peer
}

// unsignedPeer reports a peer whose image signature the platform examined
// and did not accept: none, refused, or not meeting the requirement. A peer
// whose signature was never examined reports none of these.
func unsignedPeer(peer *identity.Peer) bool {
	_, proof := peer.Code.Get()
	return unsignedProof(proof)
}

// unsignedProof reports a proof that proves no signer.
func unsignedProof(proof identity.Proof) bool {
	return proof == identity.ProofInvalid || proof == identity.ProofUnsigned || proof == identity.ProofUnmet
}

// programImage is the SHA-256 and size of one file.
type programImage struct {
	digest string
	size   int64
}

// imageObservation is one held file's digest, size and signature verdict. A
// signature that could not be read is unavailable, apart from an unsigned
// file whose signature was examined and found absent.
type imageObservation struct {
	image     programImage
	publisher string
	signer    string
	// maker is the image's maker (identity MakerOfCode), and scripts
	// identity's RunsForeignCode for a signed image.
	maker       string
	product     string
	scripts     bool
	unsigned    bool
	unavailable bool
	// unchecked: the peer's code check was due and could not be performed.
	unchecked bool
	// busy: another writer held the file, or it changed while it was read.
	busy bool
}

// verifyHeldImage is identity.VerifyHeldFile; tests replace it to make the
// signature unreadable.
var verifyHeldImage = identity.VerifyHeldFile

// observeProgram reads the digest, size and signature verdict of the file at
// program through one held handle.
func observeProgram(program string) (imageObservation, bool) { return observeCandidate(program, "") }
func observeCandidate(program, key string) (imageObservation, bool) {
	if !filepath.IsAbs(program) || identity.LocalPath(program) != nil {
		return imageObservation{}, false
	}
	f, err := os.Open(program)
	if err != nil {
		return imageObservation{busy: fileHeldByAnother(err)}, false
	}
	defer f.Close()
	if key != "" {
		if actual, err := fileid.FileKeyOf(f); err != nil || key != actual {
			return imageObservation{}, false
		}
	}
	before, info, err := identity.FileStamp(f)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return imageObservation{}, false
	}
	code, proof, verifyErr := verifyHeldImage(f, nil)
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(f, 0, info.Size()))
	if err != nil || n != info.Size() {
		return imageObservation{}, false
	}
	after, _, err := identity.FileStamp(f)
	if err != nil || after != before {
		return imageObservation{busy: err == nil}, false
	}
	observed := imageObservation{image: programImage{digest: hex.EncodeToString(hash.Sum(nil)), size: n}}
	if verifyErr != nil {
		observed.unavailable = true
		return observed, true
	}
	observed.unsigned = unsignedProof(proof)
	if !observed.unsigned {
		if publisher, ok := identity.PublisherSubject(program, code, proof); ok {
			observed.publisher = publisher
		}
		observed.signer, observed.maker, observed.product = signerOf(code, proof), makerOf(code, proof), code.Product
		observed.scripts = identity.ClassifyProgram(program, code).RunsForeignCode
	}
	return observed, true
}

// maxRememberedImages bounds the image digests a policy remembers.
const maxRememberedImages = 256

// imageMemory keeps the image digest of each path read, by the stamp of the
// file it was read from (identity.FileStamp), so a decision hashes a file
// once per change.
type imageMemory struct {
	mu     sync.Mutex
	byPath map[string]rememberedImage
}

type rememberedImage struct {
	stamp string
	image programImage
}

// read is the image at program now, false when the file cannot be read as a
// local regular file.
func (m *imageMemory) read(program string) (programImage, bool) {
	if !filepath.IsAbs(program) || identity.LocalPath(program) != nil {
		return programImage{}, false
	}
	f, err := os.Open(program)
	if err != nil {
		return programImage{}, false
	}
	defer f.Close()
	before, info, err := identity.FileStamp(f)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return programImage{}, false
	}
	m.mu.Lock()
	r, ok := m.byPath[program]
	m.mu.Unlock()
	if ok && r.stamp == before {
		return r.image, true
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(f, 0, info.Size()))
	if err != nil || n != info.Size() {
		return programImage{}, false
	}
	after, _, err := identity.FileStamp(f)
	if err != nil || after != before {
		return programImage{}, false
	}
	image := programImage{digest: hex.EncodeToString(hash.Sum(nil)), size: n}
	m.mu.Lock()
	if m.byPath == nil || len(m.byPath) >= maxRememberedImages {
		m.byPath = map[string]rememberedImage{}
	}
	m.byPath[program] = rememberedImage{stamp: before, image: image}
	m.mu.Unlock()
	return image, true
}

// imagePinState is what the image pin of a native path subject lets its
// permits do in one check.
type imagePinState uint8

const (
	// imagePinHolds: the permits decide.
	imagePinHolds imagePinState = iota
	// imagePinMovedOff: the file at the path is not the image the permits
	// were pinned to. They are off, and the path's Blocks still decide.
	imagePinMovedOff
	// imagePinUnsaved: the path needs a first pin that could not be saved. The
	// check is unavailable and asks nothing.
	imagePinUnsaved
	// imagePinRaced: another edit pinned the path between the read and the
	// save.
	imagePinRaced
	// imagePinPendingState: the caller's time ended while the pin it needs
	// was being saved. The check is unavailable; the save goes on.
	imagePinPendingState
)

// imagePinMoved reports what the permits of s, a native path subject, may
// do in this check. With a bound peer for s it pins an unpinned path that
// has permits to the image of a peer identity names no publisher for, the
// first proven connection after an upgrade included, and re-pins a pinned
// path whose image changed. The path's permits decide only after its first
// pin is saved.
//
// The check and the pin's save are OpenAbstractions' own work the decision
// waits for: the wait takes the caller's own time (callerTime), and each
// state read keeps its own read budget.
func (p *DecisionPolicy) imagePinMoved(ctx context.Context, s wire.Subject) imagePinState {
	ctx, done := callerTime(ctx)
	defer done()
	state := p.imagePinCheck(ctx, s)
	if state == imagePinRaced {
		// Decide on the pin the other edit saved.
		state = p.imagePinCheck(ctx, s)
	}
	if state == imagePinRaced || state == imagePinPendingState {
		return imagePinUnsaved
	}
	return state
}

// callerTimeKey marks a context whose waits take its caller's own time
// (callerTime).
type callerTimeKey struct{}

// callerTime is ctx with its values, ended by its caller's own deadline or
// cancellation (budget.Caller) instead of by a decision step's budget. A
// caller without a deadline waits for a pin until it hangs up: the received
// call it serves (callwait.Lifetime) bounds the wait, and only when the check
// must wait (savePinFlight). OpenAbstractions' own work, with no call and no
// deadline, waits for the outcome.
func callerTime(ctx context.Context) (context.Context, context.CancelFunc) {
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(budget.Caller(ctx), cancel)
	return context.WithValue(work, callerTimeKey{}, true), func() {
		stop()
		cancel()
	}
}

// imagePinReadHook, when set by a test, runs after the pin check's state
// read with its error.
var imagePinReadHook func(error)

func (p *DecisionPolicy) imagePinCheck(ctx context.Context, s wire.Subject) imagePinState {
	f, revision, err := p.readDecisionAdmitted(context.WithValue(ctx, unloggedReadKey{}, true))
	if imagePinReadHook != nil {
		imagePinReadHook(err)
	}
	if err != nil {
		// The image was not compared with its pin: the permits decide
		// nothing in this check (amendment 9). The decision's own read
		// logs the failure once.
		return imagePinUnsaved
	}
	peer := boundPeerOf(ctx, s)
	pin, pinned := imagePinOf(f, s)
	// The stored pin of a path whose pin is being written is not yet the
	// one that decides: every caller waits for it within its own time and
	// checks again.
	if running, ok := p.pinFlights.runningFor(pinFlightName("pin", s)); ok {
		if pinFlightJoinHook != nil {
			pinFlightJoinHook()
		}
		if p.waitPinFlight(ctx, s, running, true) == imagePinStale {
			return imagePinRaced
		}
		return imagePinPendingState
	}
	if kept, ok := p.pinFlights.keptFor(pinFlightName("pin", s), pin, pinned); ok {
		if state, retried := p.keptPinRetry(ctx, s, peer, pin, pinned, kept); retried {
			return state
		}
	}
	if !pinned {
		if peer != nil && peer.CodeUnavailable() {
			// A check that could not be performed names no publisher
			// subject: neither the path's nor the publisher's permits can
			// decide, and the next check reads again.
			return p.unprovenImage(s, peer, imageObservation{unchecked: true})
		}
		if peer == nil || !p.pathHasPermit(f, revision, s) {
			return imagePinHolds
		}
		// A signed image identity names no publisher subject for is pinned
		// as an unsigned one is: with its signer when the signature names
		// one, by its digest alone otherwise.
		if !unsignedPeer(peer) {
			if _, named := identity.PublisherSubjectOf(peer); named {
				return imagePinHolds
			}
		}
		observed, ok := p.observation(ctx, peer, s.Program)
		if !ok || observed.unavailable {
			return p.unprovenImage(s, peer, observed)
		}
		switch p.savePinFlight(ctx, s, observed, false, imagePin{}) {
		case imagePinSaved:
			return imagePinHolds
		case imagePinStale:
			return imagePinRaced
		case imagePinPending:
			return imagePinPendingState
		default:
			return imagePinUnsaved
		}
	}
	observer := peer
	if observer == nil {
		observer = observedPeerOf(ctx, s)
	}
	observed, ok := p.observation(ctx, observer, s.Program)
	if (observed.unchecked || observed.unavailable) && observed.image.digest != "" && observed.image.digest == pin.Image && observed.image.size == pin.Size {
		if _, bound := publisherBound(f, s); bound {
			// Rules written for a publisher decide only on a finished check.
			return p.unprovenImage(s, observer, observed)
		}
		// The bytes are the pinned image; only the signature check did not
		// finish. The pin holds, with no signer repair.
		p.checkedImage(s)
		return imagePinHolds
	}
	if !ok || observed.unavailable {
		return p.unprovenImage(s, observer, observed)
	}
	if observed.image.digest == pin.Image && observed.image.size == pin.Size {
		p.checkedImage(s)
		// The pinned image decides without its signer record. The record is
		// read, and repaired when it lacks the maker, after the decision.
		if observed.maker != "" && !p.guardsDeferredChange(ctx) {
			p.repairSignerFlight(ctx, s, observed, pin)
		}
		return imagePinHolds
	}
	approved, _, err := p.approvedImage(ctx, f, s, pin)
	if err != nil {
		return p.unreadSignerRecord(s, err)
	}
	p.checkedImage(s)
	if peer == nil {
		return imagePinMovedOff
	}
	// A process older than the pin keeps running as its subject, moves no
	// pin and decides with the path's permits off.
	if startedBeforePin(peer, pin) {
		return imagePinMovedOff
	}
	now := p.currentAppImage(s, observed)
	if AppContinues(AppPlace{Account: s.Account, Program: s.Program}, approved, now) != AppContinuesAccepted {
		if approved.Maker == "" && now.Maker != "" && p.Logger != nil {
			p.Logger.Warn("rights: a changed image at a pinned path asks because the pinned image's maker was never recorded", "program", s.Program, "image", observed.image.digest[:12])
		}
		if p.AskChangedProgram != nil {
			now.PinnedMaker = approved.Maker
			p.AskChangedProgram(ctx, s, pin.Image, now)
		}
		return imagePinMovedOff
	}
	if approved.Maker != "" && approved.Signer != now.Signer && p.Logger != nil {
		// The same maker renamed its product or file (amendment 11).
		made, _ := identity.ParsePublisherSubject(approved.Signer)
		renamed, _ := identity.ParsePublisherSubject(now.Signer)
		p.Logger.Info("rights: the same maker's program at a pinned path has another product name; its permits continue", "program", s.Program,
			"product", made.Product+";"+made.OriginalName, "now", renamed.Product+";"+renamed.OriginalName)
	}
	if imagePinBeforeEdit != nil {
		imagePinBeforeEdit()
	}
	switch p.savePinFlight(ctx, s, observed, true, pin) {
	case imagePinSaved:
		return imagePinHolds
	case imagePinStale:
		// Decide on the pin the flight or another edit saved.
		return imagePinRaced
	case imagePinPending:
		return imagePinPendingState
	default:
		return imagePinMovedOff
	}
}

// keptPinRetry saves again the pin a failed flight kept, when the caller's
// proven image is that image, judged against the stored pin. Every other
// caller is checked against the stored pin alone (retried false).
func (p *DecisionPolicy) keptPinRetry(ctx context.Context, s wire.Subject, peer *identity.Peer, stored imagePin, pinned bool, kept keptPin) (imagePinState, bool) {
	if peer == nil {
		return 0, false
	}
	observed, ok := p.observation(ctx, peer, s.Program)
	if !ok || observed.unavailable || observed.image != kept.image {
		return 0, false
	}
	judged := imagePin{}
	if pinned {
		judged = stored
	}
	switch p.savePinFlight(ctx, s, observed, pinned, judged) {
	case imagePinSaved:
		return imagePinHolds, true
	case imagePinStale:
		return imagePinRaced, true
	case imagePinPending:
		return imagePinPendingState, true
	default:
		return imagePinUnsaved, true
	}
}

// imagePinBeforeEdit, when set by a test, runs between the pin check and the
// locked edit.
var imagePinBeforeEdit func()

// imagePinSaveHook, when set by a test, runs in a pin's save before it waits
// for any lock.
var imagePinSaveHook func()

// imagePinWriteHook, when set by a test, runs in a pin's save once it holds
// the state lock, after its signer record is written.
var imagePinWriteHook func()

// approvedImage is the approved image at s's place from pin and the
// publisher binding that path may carry, with the signer record it was read
// from. A signer record not read now answers errSignerRecordUnread.
func (p *DecisionPolicy) approvedImage(ctx context.Context, f decisionFile, s wire.Subject, pin imagePin) (ApprovedImage, imageSigner, error) {
	record, err := p.signerRecordOf(ctx, pin)
	if err != nil {
		return ApprovedImage{}, imageSigner{}, err
	}
	approved := ApprovedImage{Place: AppPlace{Account: s.Account, Program: s.Program}, Image: pin.Image, Size: pin.Size, Signer: record.Signer,
		Maker: record.makerOf(), Plain: record.plainOf()}
	if bound, ok := publisherBound(f, s); ok {
		approved.Publisher = bound.Program
		for _, b := range f.PublisherBindings {
			if b.Account == s.Account && b.Publisher == bound.Program {
				approved.Roots = append(approved.Roots, b.Root)
			}
		}
	}
	return approved, record, nil
}

// unreadSignerRecord is the decision for a check whose signer record was not
// read now: the image is neither proven the pinned program's nor another's,
// so the check is unavailable. Nothing is granted, removed, moved, saved or
// asked, and the next check reads again. Each program is logged once until a
// check of it succeeds.
func (p *DecisionPolicy) unreadSignerRecord(s wire.Subject, err error) imagePinState {
	if p.Logger != nil {
		if _, logged := p.uncheckedLogged.LoadOrStore(uncheckedLogKey{pinFlightName("pin", s), unprovenSignerRecord}, true); !logged {
			p.Logger.Warn("rights: a program could not be checked now; its calls are unavailable until a check succeeds", "program", s.Program,
				"cause", unprovenSignerRecord.String(), "error", err)
		}
	}
	return imagePinUnsaved
}

// currentAppImage is the image running at s's path now, with the observed
// publisher and whether it is the image OA staged for this path.
func (p *DecisionPolicy) currentAppImage(s wire.Subject, observed imageObservation) AppImage {
	now := AppImage{Program: s.Program, Digest: observed.image.digest, Size: observed.image.size, Publisher: observed.publisher, Signer: observed.signer,
		Maker: observed.maker, Product: observed.product, RunsScripts: observed.maker != "" && observed.scripts}
	if p.StagedImage != nil {
		staged := strings.TrimPrefix(p.StagedImage(s), "sha256:")
		if staged != "" && strings.EqualFold(staged, observed.image.digest) {
			now.Staged = true
		}
	}
	return now
}

// observation is the image evidence for a decision about program: the image
// the bound peer's own process runs with the publisher its code proves. A
// bound process that gives no image gives no evidence. A decision no peer is
// bound to compares the file on disk with the pin and moves no pin.
func (p *DecisionPolicy) observation(ctx context.Context, peer *identity.Peer, program string) (imageObservation, bool) {
	if peer == nil {
		// The decisions of one call read the file once
		// (identity.CallRemembered); each still decides on its own.
		// A reading whose signature could not be read is not kept.
		return identity.CallRemembered(ctx, "image:"+program, func() (imageObservation, bool) {
			observed, ok := observeProgram(program)
			return observed, ok && !observed.unavailable
		})
	}
	return observationOfPeer(peer, program)
}

// observationOfPeer is the image of peer's process with the code it was
// admitted with: ImageDigest and Code, one held observation.
func observationOfPeer(peer *identity.Peer, program string) (imageObservation, bool) {
	observed := imageObservation{unsigned: unsignedPeer(peer)}
	if peer.CodeUnavailable() {
		// A check that could not be performed proves nothing about the
		// program: it is neither the pinned image nor another one.
		observed.unavailable, observed.unchecked = true, true
	}
	if !observed.unsigned {
		if publisher, ok := identity.PublisherSubjectOf(peer); ok {
			observed.publisher = publisher
		}
		code, proof := peer.Code.Get()
		observed.signer, observed.maker, observed.product = signerOf(code, proof), makerOf(code, proof), code.Product
		observed.scripts = identity.ClassifyProgram(program, code).RunsForeignCode
	}
	digest, size, ok := peer.ImageDigest()
	if !ok {
		return imageObservation{}, false
	}
	observed.image = programImage{digest: digest, size: size}
	return observed, true
}

// unprovenCause is why a live check's reading could not be used. Only the
// passing causes answer unavailable; every other one keeps the path's
// permits off for the call, with the usual questions and nothing saved.
type unprovenCause uint8

const (
	// unprovenLasting: no later reading can succeed as things stand: no
	// image path, no image record, or a file gone or off a local volume.
	unprovenLasting unprovenCause = iota
	// unprovenSignature: a signature check started and did not finish.
	unprovenSignature
	// unprovenSignerRecord: the signer record was not read now.
	unprovenSignerRecord
)

// passing reports whether a later reading can succeed.
func (c unprovenCause) passing() bool { return c == unprovenSignature }

func (c unprovenCause) String() string {
	if c == unprovenSignerRecord {
		return "the program's signer record could not be read now"
	}
	if c == unprovenSignature {
		return "the program's signature check did not finish"
	}
	return "the program's image could not be read"
}

// unprovenCauseOf is the cause of a reading that could not be used.
func unprovenCauseOf(observed imageObservation) unprovenCause {
	if observed.unchecked || observed.busy || observed.unavailable && observed.image.digest != "" {
		return unprovenSignature
	}
	return unprovenLasting
}

// unprovenImage is the decision for a live check whose reading could not be
// used. A passing cause is unavailable: nothing is granted, removed, moved,
// saved or asked. Any other cause decides with the path's permits off.
// Each program and cause is logged once until a check of it succeeds.
func (p *DecisionPolicy) unprovenImage(s wire.Subject, _ *identity.Peer, observed imageObservation) imagePinState {
	cause := unprovenCauseOf(observed)
	if !cause.passing() {
		if p.Logger != nil {
			if _, logged := p.uncheckedLogged.LoadOrStore(uncheckedLogKey{pinFlightName("pin", s), cause}, true); !logged {
				p.Logger.Warn("rights: a program's image could not be read; its permits are off for this call", "program", s.Program, "cause", cause.String())
			}
		}
		return imagePinMovedOff
	}
	if p.Logger != nil {
		if _, logged := p.uncheckedLogged.LoadOrStore(uncheckedLogKey{pinFlightName("pin", s), cause}, true); !logged {
			p.Logger.Warn("rights: a program could not be checked now; its calls are unavailable until a check succeeds", "program", s.Program, "cause", cause.String())
		}
	}
	return imagePinUnsaved
}

// uncheckedLogKey is one program and cause in uncheckedLogged.
type uncheckedLogKey struct {
	program string
	cause   unprovenCause
}

// checkedImage forgets the logged causes of s once a check of it succeeds.
func (p *DecisionPolicy) checkedImage(s wire.Subject) {
	name := pinFlightName("pin", s)
	p.uncheckedLogged.Delete(uncheckedLogKey{name, unprovenSignature})
	p.uncheckedLogged.Delete(uncheckedLogKey{name, unprovenLasting})
	p.uncheckedLogged.Delete(uncheckedLogKey{name, unprovenSignerRecord})
}

// startedBeforePin reports whether peer's process was created before pin was
// written.
func startedBeforePin(peer *identity.Peer, pin imagePin) bool {
	process, _ := peer.Process.Get()
	at, err := time.Parse(StampFormat, pin.At)
	return err == nil && !process.StartTime.IsZero() && process.StartTime.Before(at)
}

// imagePinSave is how one image pin edit ended.
type imagePinSave uint8

const (
	// imagePinSaved: the state holds the pin.
	imagePinSaved imagePinSave = iota
	// imagePinStale: another edit changed the path's pin first.
	imagePinStale
	// imagePinNotSaved: the edit was not made. It was inside its own
	// deferred change, or the signer record or the state was not saved.
	imagePinNotSaved
)

// saveImagePin pins s's path to image in one locked, audited edit. It creates
// the pin of an unsigned program's first connected image, and for a pinned
// path it moves the pin only when continues accepts the new image, keeping
// every permit and Block. A pinned path that asks or is denied is left to
// ResolveChangedProgram; this function never removes permits. save is the
// edit's way to the state: a decision's own save reports its change apart
// from the decision (saveDecidedChange).
func (p *DecisionPolicy) saveImagePin(ctx context.Context, s wire.Subject, observed imageObservation, continues bool, judged imagePin,
	save func(context.Context, func([]byte) ([]byte, error)) error) imagePinSave {
	image, unsigned := observed.image, observed.unsigned
	// A first pin is for an image that names no publisher subject.
	first := unsigned || observed.publisher == ""
	if p.guardsDeferredChange(ctx) {
		if p.Logger != nil {
			p.Logger.Info("rights: an image pin waits for its caller's preparation; the path's permits stay off", "program", s.Program)
		}
		return imagePinNotSaved
	}
	if imagePinSaveHook != nil {
		imagePinSaveHook()
	}
	if ctx.Err() != nil {
		// Close ended the save before it took any lock: nothing is written.
		return imagePinNotSaved
	}
	// The signer is recorded first, then the pin. A pin without its signer
	// would make the next update ask.
	if observed.maker != "" && !p.recordImageSigner(ctx, s, observed) {
		return imagePinNotSaved
	}
	at := stamp(p.now())
	var repinned, stale, aborted bool
	err := save(withAuditCause(ctx, AuditCauseImage), func(data []byte) ([]byte, error) {
		// The save holds the state lock: from here it writes to its end.
		p.pinFlights.writing(ctx)
		if imagePinWriteHook != nil {
			imagePinWriteHook()
		}
		repinned, stale, aborted = false, false, false
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		current, pinned := imagePinOf(f, s)
		if current.EndEnrollment || judged.Image != "" && (!pinned || current.Image != judged.Image || current.Size != judged.Size || !samePathName(current.Program, judged.Program)) {
			stale = true
			return data, nil
		}
		if pinned && !continues {
			aborted = true
			return data, nil
		}
		if pinned && current.Image == image.digest && current.Size == image.size {
			return data, nil
		}
		next := imagePin{Account: s.Account, Program: s.Program, Image: image.digest, Size: image.size, At: at, Signer: observed.signer, Maker: observed.maker}
		changed := false
		if pinned || first {
			repinned = pinned
			if changed, err = p.setImagePin(&f, next); err != nil {
				return nil, err
			}
		}
		if !changed {
			return data, nil
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
	if err != nil {
		if p.Logger != nil {
			p.Logger.Warn("rights: a program's image pin was not saved; its permits stay off", "program", s.Program, "error", err)
		}
		return imagePinNotSaved
	}
	if stale || aborted {
		return imagePinStale
	}
	if repinned {
		p.pinMoved(s)
	}
	if p.Logger != nil {
		if repinned {
			p.Logger.Info("rights: a new image at an approved program's path continues; its permits stay",
				"program", s.Program, "image", image.digest[:12])
		} else if observed.signer != "" {
			p.Logger.Info("rights: a signed program that names no publisher has its permits pinned to its image and signer",
				"program", s.Program, "image", image.digest[:12], "signer", observed.signer)
		} else {
			p.Logger.Info("rights: an unsigned program's permits are pinned to its image", "program", s.Program, "image", image.digest[:12])
		}
	}
	return imagePinSaved
}

// SettleOwnProgramImage settles the pin of path, one of OA's own operator
// programs, when an update put another file there: when AppContinues accepts
// the new image the pin moves and every permit and Block stays; otherwise the
// pin stays on the old image, the permits stay stored and switched off, and
// the changed-program question is raised. The runtime calls it at its start,
// before it writes the program's installed permits, so those belong to the
// new file. It reports whether anything
// changed.
func (p *DecisionPolicy) SettleOwnProgramImage(ctx context.Context, path wire.Subject) (bool, error) {
	if !nativePathSubject(path) {
		return false, nil
	}
	// A path without a pin, a signed program's among them, reads no file.
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return false, err
	}
	pin, pinned := imagePinOf(f, path)
	if !pinned {
		return false, nil
	}
	observed, ok := observeProgram(path.Program)
	if !ok || observed.unavailable {
		return false, nil
	}
	approved, _, err := p.approvedImage(ctx, f, path, pin)
	if err != nil {
		// The next check of the program settles it.
		p.unreadSignerRecord(path, err)
		return false, nil
	}
	now := p.currentAppImage(path, observed)
	if AppContinues(AppPlace{Account: path.Account, Program: path.Program}, approved, now) != AppContinuesAccepted {
		if p.AskChangedProgram != nil {
			now.PinnedMaker = approved.Maker
			p.AskChangedProgram(ctx, path, pin.Image, now)
		}
		return false, nil
	}
	if imagePinBeforeEdit != nil {
		imagePinBeforeEdit()
	}
	at := stamp(p.now())
	settled := false
	err = p.changeContext(withAuditCause(ctx, AuditCauseImage), func(data []byte) ([]byte, error) {
		settled = false
		if len(data) == 0 {
			return data, nil
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		current, pinned := imagePinOf(f, path)
		if !pinned || current.EndEnrollment || current.Image != pin.Image || current.Size != pin.Size || !samePathName(current.Program, pin.Program) {
			return data, nil
		}
		if current.Image == observed.image.digest && current.Size == observed.image.size {
			return data, nil
		}
		settled = true
		if changed, err := p.setImagePin(&f, imagePin{Account: path.Account, Program: path.Program, Image: observed.image.digest, Size: observed.image.size, At: at, Signer: observed.signer, Maker: observed.maker}); err != nil {
			return nil, err
		} else if !changed {
			return data, nil
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
	if err != nil {
		return false, err
	}
	if settled {
		p.pinMoved(path)
	}
	if settled && p.Logger != nil {
		p.Logger.Info("rights: an update replaced one of OpenAbstractions' own programs; the new image continues and its permits stay",
			"program", path.Program, "image", observed.image.digest[:12])
	}
	return settled, nil
}

// ResolveChangedProgram applies the person's Allow of the changed-image
// review for subject: the pin moves from approved to now, keeping ordinary
// permits and Blocks. A stale pin or a file that changed again applies
// nothing.
func (p *DecisionPolicy) ResolveChangedProgram(ctx context.Context, subject wire.Subject, approved, now string) (bool, error) {
	s, err := NormalizeDecisionSubject(subject)
	if err != nil || !nativePathSubject(s) || !lowerHex(approved, 64) || !lowerHex(now, 64) {
		return false, nil
	}
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return false, err
	}
	pin, pinned := imagePinOf(f, s)
	if !pinned || !strings.EqualFold(pin.Image, approved) {
		return false, nil
	}
	observed, ok := observeProgram(s.Program)
	if !ok || observed.unavailable || !strings.EqualFold(observed.image.digest, now) {
		return false, nil
	}
	if approved == now || p.guardsDeferredChange(ctx) {
		return false, nil
	}
	changed := false
	at := stamp(p.now())
	err = p.changeContext(withAuditCause(ctx, AuditCauseImage), func(data []byte) ([]byte, error) {
		changed = false
		if len(data) == 0 {
			return data, nil
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		current, pinned := imagePinOf(f, s)
		if !pinned || current.EndEnrollment || !strings.EqualFold(current.Image, approved) || !samePathName(current.Program, s.Program) {
			return data, nil
		}
		// Selector edits reject meta rules. Only exact rules can delegate.
		key := keyOnce()
		f.Rules = slices.DeleteFunc(f.Rules, func(r decisionRule) bool {
			return r.Permit && IsMetaRule(r.Action, r.Resource) && sameTarget(r, s, r.Action, r.Resource, key)
		})
		if _, err := p.setImagePin(&f, imagePin{Account: s.Account, Program: s.Program, Image: observed.image.digest, Size: observed.image.size, At: at}); err != nil {
			return nil, err
		}
		f.Profile = DecisionProfile
		changed = true
		return json.Marshal(f)
	})
	if err != nil {
		return false, err
	}
	if changed {
		p.pinMoved(s)
	}
	return changed, nil
}

// ProgramPinImage is the image digest pinned at path's program, "" when the
// path holds no pin or its pin ends the app's enrollment.
func (p *DecisionPolicy) ProgramPinImage(ctx context.Context, path wire.Subject) (string, error) {
	s, err := NormalizeDecisionSubject(path)
	if err != nil || !nativePathSubject(s) {
		return "", nil
	}
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return "", err
	}
	pin, pinned := imagePinOf(f, s)
	if !pinned || pin.EndEnrollment {
		return "", nil
	}
	return pin.Image, nil
}

// ProgramImageContinues reports whether AppContinues accepts the image now at
// path's program for the place's approved image and publisher binding. It
// changes nothing.
func (p *DecisionPolicy) ProgramImageContinues(ctx context.Context, path wire.Subject, name, key, digest string) (bool, error) {
	if name == "" || key == "" || !lowerHex(digest, 64) || !nativePathSubject(path) {
		return false, nil
	}
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return false, err
	}
	observed, ok := observeCandidate(path.Program, key)
	if !ok || observed.unavailable || observed.image.digest != digest {
		return false, nil
	}
	pin, _ := imagePinOf(f, path)
	if pin.EndEnrollment {
		return false, nil
	}
	approved, _, err := p.approvedImage(ctx, f, path, pin)
	if err != nil {
		return false, err
	}
	approved.Place.Name = name
	return AppContinues(AppPlace{Account: path.Account, Program: path.Program, Name: name}, approved, p.currentAppImage(path, observed)) == AppContinuesAccepted, nil
}

// FollowProgramImage is ProgramImageContinues for an update the runtime
// carries: when AppContinues accepts the image now at path's program, a pin
// on the approved image moves to it with its signer record, so the next
// update is compared with this release. An unpinned path moves nothing.
func (p *DecisionPolicy) FollowProgramImage(ctx context.Context, path wire.Subject, name, key, digest string) (bool, error) {
	accepted, err := p.ProgramImageContinues(ctx, path, name, key, digest)
	if err != nil || !accepted {
		return accepted, err
	}
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return false, err
	}
	pin, pinned := imagePinOf(f, path)
	if !pinned || pin.Image == digest {
		return true, nil
	}
	observed, ok := observeCandidate(path.Program, key)
	if !ok || observed.unavailable || observed.image.digest != digest {
		return false, nil
	}
	if imagePinBeforeEdit != nil {
		imagePinBeforeEdit()
	}
	if p.saveImagePin(ctx, path, observed, true, pin, p.saveDecidedChange) != imagePinSaved {
		return false, nil
	}
	if p.Logger != nil {
		p.Logger.Info("rights: an updated app continues; its image pin follows", "app", name, "program", path.Program, "image", digest[:12])
	}
	return true, nil
}

// MoveProgramImage accepts only the captured update pair, including on retry.
func (p *DecisionPolicy) MoveProgramImage(ctx context.Context, path wire.Subject, old, staged string) (bool, error) {
	if !nativePathSubject(path) || !lowerHex(old, 64) || !lowerHex(staged, 64) {
		return false, nil
	}
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return false, err
	}
	pin, pinned := imagePinOf(f, path)
	observed, ok := observeProgram(path.Program)
	if !ok || observed.unavailable || observed.image.digest != staged {
		return false, nil
	}
	if pin.EndEnrollment {
		return false, nil
	}
	if !pinned || pin.Image == staged {
		return true, nil
	}
	if pin.Image != old {
		return false, nil
	}
	if imagePinBeforeEdit != nil {
		imagePinBeforeEdit()
	}
	return p.saveImagePin(ctx, path, observed, true, pin, p.saveDecidedChange) == imagePinSaved, nil
}

// unloggedReadKey marks a read whose failure the same check reads and logs
// again.
type unloggedReadKey struct{}

// FinishEnrollmentEnds replays the durable half of a refusal. The callback
// runs outside the rights edit and must tolerate an already cleared mark.
func (p *DecisionPolicy) FinishEnrollmentEnds(ctx context.Context, account string, end func(string) error) error {
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return err
	}
	for _, pending := range f.ImagePins {
		if pending.Account != account || !pending.EndEnrollment {
			continue
		}
		if err := end(pending.Program); err != nil {
			return err
		}
		if err := p.changeContext(withAuditCause(ctx, AuditCauseImage), func(data []byte) ([]byte, error) {
			current, err := p.decodeDecision(data)
			if err != nil {
				return nil, err
			}
			for i, pin := range current.ImagePins {
				if pin == pending {
					current.ImagePins[i].EndEnrollment = false
					return json.Marshal(current)
				}
			}
			return data, nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// signerOf is the signature code and proof name in publisher-subject form,
// whether or not identity gives the program a publisher subject: the
// publisher, product and original file name of a signature the platform
// accepted. Empty for any other code.
// makerOf is the maker of code in its one spelling, "" for none.
func makerOf(code identity.Code, proof identity.Proof) string {
	maker, ok := identity.MakerOfCode(code, proof)
	if !ok {
		return ""
	}
	spelled, _ := maker.String()
	return spelled
}

func signerOf(code identity.Code, proof identity.Proof) string {
	publisher, ok := identity.PublisherOfCode(code, proof)
	if !ok {
		return ""
	}
	subject, _ := publisher.Subject()
	return subject
}
