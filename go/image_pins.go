package rights

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
// another image re-pins the path in one locked edit: the permits leave, and
// the path's Blocks stay. The new image then meets the defaults and the
// first-use questions of any program, and the person's Allow writes a permit
// for it. A check without a bound peer, or whose re-pin could not be saved,
// decides with the path's permits off while the file at the path differs
// from its pin. Signed programs decide by their publisher subject.

// AuditCauseImage is the cause of a pin or re-pin of an unsigned program's
// path to its image.
const AuditCauseImage = "image"

// MaxImagePins bounds the pins the decision state keeps; the oldest leaves
// first.
const MaxImagePins = 1024

// imagePin is the image an unsigned program's path permits belong to.
type imagePin struct {
	Account       string `json:"account"`
	Program       string `json:"program"`
	Image         string `json:"image"`
	Size          int64  `json:"size"`
	At            string `json:"at"`
	EndEnrollment bool   `json:"end_enrollment,omitempty"`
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

// setImagePin records next for its path, replacing an earlier pin. It
// reports whether anything changed.
func setImagePin(f *decisionFile, next imagePin) bool {
	for i, p := range f.ImagePins {
		if p.Account == next.Account && samePathName(p.Program, next.Program) {
			if p.Image == next.Image && p.Size == next.Size {
				return false
			}
			f.ImagePins[i] = next
			return true
		}
	}
	f.ImagePins = append(f.ImagePins, next)
	for len(f.ImagePins) > MaxImagePins {
		oldest := 0
		for i, p := range f.ImagePins {
			if !p.EndEnrollment && (f.ImagePins[oldest].EndEnrollment || p.At < f.ImagePins[oldest].At) {
				oldest = i
			}
		}
		f.ImagePins = slices.Delete(f.ImagePins, oldest, oldest+1)
	}
	slices.SortFunc(f.ImagePins, func(a, b imagePin) int { return strings.Compare(imagePinKey(a), imagePinKey(b)) })
	return true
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
	key := keyOnce()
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

// DecideRetainedMessageContext rechecks a stored message, never a live send.
// The host supplies the digest and size from the current verified enrollment
// of the sender at subject.Program. The receiving call cannot prove the sender.
// This observation can match an existing pin but cannot create or move one.
func (p *DecisionPolicy) DecideRetainedMessageContext(ctx context.Context, subject wire.Subject, receiver, digest string, size int64) wire.Decision {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return wire.Decision{Outcome: wire.DecisionOutcomeUnavailable}
	}
	defer finish()
	ctx = context.WithValue(ctx, boundPeerKey{}, (*identity.Peer)(nil))
	req := wire.LegacyOperationRequest{LegacyAction: "abstraction.facade/application.message", LegacyResource: receiver}
	return p.checkLegacyWithImage(ctx, subject, req, &programImage{digest: digest, size: size})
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

// unsignedPeer reports a peer whose image signature the platform examined
// and did not accept: none, refused, or not meeting the requirement. A platform that examines no signature, as on Linux,
// reports none of these.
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
	image       programImage
	publisher   string
	unsigned    bool
	unavailable bool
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
		return imageObservation{}, false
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
		return imageObservation{}, false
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

// imagePinMoved reports whether the permits of s, a native path subject,
// must not decide this check: the file at the path is not the image they
// were pinned to. With a bound peer for s it pins an unpinned path that has
// permits to the image of an unsigned peer, the first proven connection
// after an upgrade included, and re-pins a pinned path whose image changed.
func (p *DecisionPolicy) imagePinMoved(ctx context.Context, s wire.Subject) bool {
	f, revision, err := p.readDecisionAdmitted(context.WithValue(ctx, unloggedReadKey{}, true))
	if err != nil {
		// The check's own read of the state refuses it.
		return false
	}
	peer := boundPeerOf(ctx, s)
	pin, pinned := imagePinOf(f, s)
	if !pinned {
		if peer == nil || !unsignedPeer(peer) || !p.pathHasPermit(f, revision, s) {
			return false
		}
		observed, ok := p.observation(peer, s.Program)
		if !ok || observed.unavailable {
			return true
		}
		p.saveImagePin(ctx, s, observed.image, observed.unsigned, false, imagePin{}, p.saveDecidedChange)
		return false
	}
	observed, ok := p.observation(peer, s.Program)
	if !ok || observed.unavailable {
		return true
	}
	if observed.image.digest == pin.Image && observed.image.size == pin.Size {
		return false
	}
	if peer == nil {
		return true
	}
	// A process older than the pin keeps running as its subject, moves no
	// pin and decides with the path's permits off.
	if startedBeforePin(peer, pin) {
		return true
	}
	now := p.currentAppImage(s, observed)
	if AppContinues(AppPlace{Account: s.Account, Program: s.Program}, p.approvedImage(f, s, pin), now) != AppContinuesAccepted {
		if p.AskChangedProgram != nil {
			p.AskChangedProgram(ctx, s, pin.Image, now)
		}
		return true
	}
	if imagePinBeforeEdit != nil {
		imagePinBeforeEdit()
	}
	return !p.saveImagePin(ctx, s, observed.image, observed.unsigned, true, pin, p.saveDecidedChange)
}

// imagePinBeforeEdit, when set by a test, runs between the pin check and the
// locked edit.
var imagePinBeforeEdit func()

// approvedImage is the approved image at s's place from pin and the
// publisher binding that path may carry.
func (p *DecisionPolicy) approvedImage(f decisionFile, s wire.Subject, pin imagePin) ApprovedImage {
	approved := ApprovedImage{Place: AppPlace{Account: s.Account, Program: s.Program}, Image: pin.Image, Size: pin.Size}
	if bound, ok := publisherBound(f, s); ok {
		approved.Publisher = bound.Program
		for _, b := range f.PublisherBindings {
			if b.Account == s.Account && b.Publisher == bound.Program {
				approved.Roots = append(approved.Roots, b.Root)
			}
		}
	}
	return approved
}

// currentAppImage is the image running at s's path now, with the observed
// publisher and whether it is the image OA staged for this path.
func (p *DecisionPolicy) currentAppImage(s wire.Subject, observed imageObservation) AppImage {
	now := AppImage{Program: s.Program, Digest: observed.image.digest, Size: observed.image.size, Publisher: observed.publisher}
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
func (p *DecisionPolicy) observation(peer *identity.Peer, program string) (imageObservation, bool) {
	if peer == nil {
		return observeProgram(program)
	}
	observed := imageObservation{unsigned: unsignedPeer(peer)}
	if !observed.unsigned {
		if publisher, ok := identity.PublisherSubjectOf(peer); ok {
			observed.publisher = publisher
		}
	}
	digest, size, ok := peer.ImageDigest()
	if !ok {
		return imageObservation{}, false
	}
	observed.image = programImage{digest: digest, size: size}
	return observed, true
}

// startedBeforePin reports whether peer's process was created before pin was
// written.
func startedBeforePin(peer *identity.Peer, pin imagePin) bool {
	process, _ := peer.Process.Get()
	at, err := time.Parse(StampFormat, pin.At)
	return err == nil && !process.StartTime.IsZero() && process.StartTime.Before(at)
}

// saveImagePin pins s's path to image in one locked, audited edit. It creates
// the pin of an unsigned program's first connected image, and for a pinned
// path it moves the pin only when continues accepts the new image, keeping
// every permit and Block. A pinned path that asks or is denied is left to
// ResolveChangedProgram; this function never removes permits. save is the
// edit's way to the state: a decision's own save reports its change apart
// from the decision (saveDecidedChange).
func (p *DecisionPolicy) saveImagePin(ctx context.Context, s wire.Subject, image programImage, unsigned, continues bool, judged imagePin,
	save func(context.Context, func([]byte) ([]byte, error)) error) bool {
	if p.guardsDeferredChange(ctx) {
		return false
	}
	at := stamp(p.now())
	var repinned, stale, aborted bool
	err := save(withAuditCause(ctx, AuditCauseImage), func(data []byte) ([]byte, error) {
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
		changed := false
		if pinned {
			repinned = true
			changed = setImagePin(&f, imagePin{Account: s.Account, Program: s.Program, Image: image.digest, Size: image.size, At: at}) || changed
		} else if unsigned {
			changed = setImagePin(&f, imagePin{Account: s.Account, Program: s.Program, Image: image.digest, Size: image.size, At: at}) || changed
		}
		if !changed {
			return data, nil
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
	if err != nil {
		if p.Logger != nil {
			p.Logger.Warn("rights: an unsigned program's image pin was not saved; its permits stay off", "program", s.Program, "error", err)
		}
		return false
	}
	if stale || aborted {
		return false
	}
	if p.Logger != nil {
		if repinned {
			p.Logger.Info("rights: a new image at an approved program's path continues; its permits stay",
				"program", s.Program, "image", image.digest[:12])
		} else {
			p.Logger.Info("rights: an unsigned program's permits are pinned to its image", "program", s.Program, "image", image.digest[:12])
		}
	}
	return true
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
	now := p.currentAppImage(path, observed)
	if AppContinues(AppPlace{Account: path.Account, Program: path.Program}, p.approvedImage(f, path, pin), now) != AppContinuesAccepted {
		if p.AskChangedProgram != nil {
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
		if !setImagePin(&f, imagePin{Account: path.Account, Program: path.Program, Image: observed.image.digest, Size: observed.image.size, At: at}) {
			return data, nil
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
	if err != nil {
		return false, err
	}
	if settled && p.Logger != nil {
		p.Logger.Info("rights: an update replaced one of OpenAbstractions' own programs; the new image continues and its permits stay",
			"program", path.Program, "image", observed.image.digest[:12])
	}
	return settled, nil
}

// ResolveChangedProgram applies the person's answer to the changed-image
// review for subject. Allow moves the pin from approved to now, keeping ordinary
// permits and Blocks. Don't allow removes the permits, keeps Blocks and pins the
// new image. A stale pin or a file that changed again applies nothing.
func (p *DecisionPolicy) ResolveChangedProgram(ctx context.Context, subject wire.Subject, approved, now string, allow bool) (bool, error) {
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
		if allow {
			// Selector edits reject meta rules. Only exact rules can delegate.
			key := keyOnce()
			f.Rules = slices.DeleteFunc(f.Rules, func(r decisionRule) bool {
				return r.Permit && IsMetaRule(r.Action, r.Resource) && sameTarget(r, s, r.Action, r.Resource, key)
			})
		} else {
			dropPathPermits(&f, s, p.sameSelectorSubjectNow)
		}
		setImagePin(&f, imagePin{EndEnrollment: !allow, Account: s.Account, Program: s.Program, Image: observed.image.digest, Size: observed.image.size, At: at})
		f.Profile = DecisionProfile
		changed = true
		return json.Marshal(f)
	})
	if err != nil {
		return false, err
	}
	if changed && !allow && p.Logger != nil {
		p.Logger.Info("rights: the person did not allow the changed program; its earlier permits left and the new image is pinned",
			"program", s.Program, "image", observed.image.digest[:12])
	}
	return changed, nil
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
	approved := p.approvedImage(f, path, pin)
	approved.Place.Name = name
	return AppContinues(AppPlace{Account: path.Account, Program: path.Program, Name: name}, approved, p.currentAppImage(path, observed)) == AppContinuesAccepted, nil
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
	return p.saveImagePin(ctx, path, observed.image, observed.unsigned, true, pin, p.saveDecidedChange), nil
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
