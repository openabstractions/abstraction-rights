package rights

import (
	"context"
	"strings"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

// ImageStandingOutcome names why the image a peer runs stands, or that it
// does not.
type ImageStandingOutcome string

const (
	// ImageSame is the image the path's pin names, or the first image of an
	// unpinned path.
	ImageSame ImageStandingOutcome = "same_image"
	// ImageSameSigner is a signed image; its publisher decides for it.
	ImageSameSigner ImageStandingOutcome = "same_signer"
	// ImageRefused is every other image.
	ImageRefused ImageStandingOutcome = "refused"
)

// ImageStanding is the standing of the image a peer runs and the publisher
// subject it stands for, empty when none is proven.
type ImageStanding struct {
	Outcome   ImageStandingOutcome
	Publisher string
}

// ImagePin is the image a subject's rules are bound to, from OA's own
// records: the publisher subject a registration or kept hold recorded, or
// the SHA-256 digest of the unsigned image rights pinned for the path
// (PinOf). The empty pin is a subject with no record: its first image
// stands.
type ImagePin struct {
	Publisher string
	Digest    string
	// Signer is the publisher subject recorded with the pinned image of a
	// signed program, when it named a product. Maker is who signed it
	// (identity MakerOfCode, amendment 14).
	Signer string
	Maker  string
}

// PinOf is the pin rights records for subject: the digest of the unsigned
// image pinned at its path, or the empty pin when there is none or the
// policy cannot be read.
func (p *DecisionPolicy) PinOf(ctx context.Context, subject wire.Subject) ImagePin {
	s, err := NormalizeDecisionSubject(subject)
	if err != nil || !nativePathSubject(s) {
		return ImagePin{}
	}
	f, _, err := p.readDecisionAdmitted(context.WithValue(ctx, unloggedReadKey{}, true))
	if err != nil {
		return ImagePin{}
	}
	if pin, ok := imagePinOf(f, s); ok {
		// A signer record not read now leaves the pin's digest, which
		// alone decides an unsigned image's standing.
		record, _ := p.signerRecordOf(ctx, pin)
		return ImagePin{Digest: pin.Image, Signer: record.Signer, Maker: record.makerOf()}
	}
	return ImagePin{}
}

// ReadPin is PinOf for a caller that must tell an unread record from none:
// it returns the error of a policy or signer record it could not read, and
// takes a damaged signer record for one it could not read. The signer record
// is read only when the pin names another image than image, the digest of
// the image the caller holds; a pin of that image answers its digest alone.
func (p *DecisionPolicy) ReadPin(ctx context.Context, subject wire.Subject, image string) (ImagePin, error) {
	s, err := NormalizeDecisionSubject(subject)
	if err != nil || !nativePathSubject(s) {
		return ImagePin{}, nil
	}
	f, _, err := p.readDecisionAdmitted(context.WithValue(ctx, unloggedReadKey{}, true))
	if err != nil {
		return ImagePin{}, err
	}
	pin, ok := imagePinOf(f, s)
	if !ok {
		return ImagePin{}, nil
	}
	if image != "" && strings.EqualFold(pin.Image, image) {
		return ImagePin{Digest: pin.Image}, nil
	}
	record, err := p.connectSignerRecordOf(ctx, pin)
	if err != nil {
		return ImagePin{}, err
	}
	return ImagePin{Digest: pin.Image, Signer: record.Signer, Maker: record.makerOf()}, nil
}

// PeerImageEvidence is the evidence of the image peer's process runs, and
// the subject it is bound to: its code identity, and the image identity
// captured for the process, or the file at its path now. A reading of the
// file takes ctx's time.
func (p *DecisionPolicy) PeerImageEvidence(ctx context.Context, peer *identity.Peer) (identity.ImageEvidence, wire.Subject, bool) {
	if peer == nil {
		return identity.ImageEvidence{}, wire.Subject{}, false
	}
	bound, err := enforce.SubjectFromPeer(peer)
	if err != nil {
		return identity.ImageEvidence{}, wire.Subject{}, false
	}
	s, err := NormalizeDecisionSubject(bound)
	if err != nil || !nativePathSubject(s) {
		return identity.ImageEvidence{}, wire.Subject{}, false
	}
	code, proof := peer.Code.Get()
	ev := identity.ImageEvidence{Program: s.Program, Code: code, Proof: proof, Platform: peer.Platform}
	ev.FileKey, _ = peer.ImageFileKey()
	if unsignedProof(proof) {
		observed, ok := p.observation(ctx, peer, s.Program)
		if !ok || observed.unavailable {
			return identity.ImageEvidence{}, wire.Subject{}, false
		}
		ev.SHA256, ev.Size = observed.image.digest, observed.image.size
	}
	return ev, s, true
}

// ImageStanding decides the standing of the image evidence describes
// against pin: same_signer, same_image or refused. A signed image stands as
// same_signer for its own publisher over a pin with no publisher, and over a
// publisher pin only when its publisher is the pin's. An unsigned image
// stands as same_image when its digest is the pin's digest, or over the
// empty pin as the path's first image. On Linux, where identity examines no
// signature, every image at a path holds that path's standing. Every other
// image is refused.
func (p *DecisionPolicy) ImageStanding(ctx context.Context, ev identity.ImageEvidence, pin ImagePin) ImageStanding {
	refused := ImageStanding{Outcome: ImageRefused}
	if !nativePathSubject(wire.Subject{Program: ev.Program}) {
		return refused
	}
	if !unsignedProof(ev.Proof) {
		publisher, ok := identity.PublisherSubject(ev.Program, ev.Code, ev.Proof)
		switch {
		case !ok && ev.Platform == "linux":
			return ImageStanding{Outcome: ImageSame}
		case !ok:
			return refused
		case pin.Publisher == "" || pin.Publisher == publisher:
			return ImageStanding{Outcome: ImageSameSigner, Publisher: publisher}
		}
		return refused
	}
	if !lowerHex(ev.SHA256, 64) || ev.Size <= 0 {
		return refused
	}
	switch {
	case pin.Digest != "" && strings.EqualFold(pin.Digest, ev.SHA256):
		return ImageStanding{Outcome: ImageSame}
	case pin.Digest == "" && pin.Publisher == "":
		return ImageStanding{Outcome: ImageSame}
	}
	return refused
}
