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

	identity "github.com/openabstractions/abstraction-identity"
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

// AuditCauseDeveloperMachine is the cause of a re-pin that kept every rule
// of the path because NewImageKeepsRules answered yes. Its one audit line
// is the pin's change: the program and its earlier and new image.
const AuditCauseDeveloperMachine = "developer machine"

// MaxImagePins bounds the pins the decision state keeps; the oldest leaves
// first.
const MaxImagePins = 1024

// imagePin is the image an unsigned program's path permits belong to.
type imagePin struct {
	Account string `json:"account"`
	Program string `json:"program"`
	Image   string `json:"image"`
	Size    int64  `json:"size"`
	At      string `json:"at"`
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
			if p.At < f.ImagePins[oldest].At {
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
	return proof == identity.ProofInvalid || proof == identity.ProofUnsigned || proof == identity.ProofUnmet
}

// programImage is the SHA-256 and size of one file.
type programImage struct {
	digest string
	size   int64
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
		if image, ok := p.images.read(s.Program); ok {
			p.saveImagePin(ctx, s, image, true, false)
		}
		return false
	}
	image, ok := p.images.read(s.Program)
	if ok && image.digest == pin.Image && image.size == pin.Size {
		return false
	}
	if peer == nil || !ok {
		return true
	}
	return !p.saveImagePin(ctx, s, image, unsignedPeer(peer), true)
}

// saveImagePin pins s's path to image in one locked, audited edit. When the
// path was pinned to another image, the path's permits leave in the same
// edit and its Blocks stay. A signed image removes the pin, and its publisher
// subject decides it. On a re-pin (repin) that NewImageKeepsRules allows,
// every rule stays and only the pin moves. It reports whether the state now holds the result.
func (p *DecisionPolicy) saveImagePin(ctx context.Context, s wire.Subject, image programImage, unsigned, repin bool) bool {
	if p.guardsDeferredChange(ctx) {
		return false
	}
	at := stamp(p.now())
	var repinned bool
	var dropped int
	// Asked once per re-pin, before the locked edit: a new image of a
	// program the host vouches for keeps every rule of its path, as a
	// same-signer update does.
	carry := repin && unsigned && p.NewImageKeepsRules != nil && p.NewImageKeepsRules(s.Program)
	cause := AuditCauseImage
	if carry {
		cause = AuditCauseDeveloperMachine
	}
	err := p.changeContext(withAuditCause(ctx, cause), func(data []byte) ([]byte, error) {
		repinned, dropped = false, 0
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		current, pinned := imagePinOf(f, s)
		if pinned && current.Image == image.digest && current.Size == image.size {
			return data, nil
		}
		changed := false
		if pinned && !carry {
			repinned = true
			dropped = dropPathPermits(&f, s, p.sameSelectorSubjectNow)
			changed = dropped != 0
		}
		if unsigned {
			changed = setImagePin(&f, imagePin{Account: s.Account, Program: s.Program, Image: image.digest, Size: image.size, At: at}) || changed
		} else {
			changed = dropImagePin(&f, s) || changed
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
	if p.Logger != nil {
		if carry {
			p.Logger.Info("rights: developer machine; a new image of an OA program keeps its rules", "program", s.Program, "image", image.digest[:12])
		} else if repinned {
			p.Logger.Warn("rights: a new image runs at an unsigned program's path; the permits made for the earlier image left and first use asks again",
				"program", s.Program, "image", image.digest[:12], "permits", dropped)
		} else {
			p.Logger.Info("rights: an unsigned program's permits are pinned to its image", "program", s.Program, "image", image.digest[:12])
		}
	}
	return true
}

// unloggedReadKey marks a read whose failure the same check reads and logs
// again.
type unloggedReadKey struct{}
