package rights

import (
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// AskerImage is the image of the bound program that asked a first-use
// question, observed at trusted admission from one held observation of the
// peer's process: its image digest and the code it was admitted with.
// The question's record keeps it; it is never on the wire. The Allow pins
// it, whatever file is at the path when the person answers.
type AskerImage struct {
	Account   string `json:"account"`
	Program   string `json:"program"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Publisher string `json:"publisher,omitempty"`
	Signer    string `json:"signer,omitempty"`
	Maker     string `json:"maker,omitempty"`
	Scripts   bool   `json:"scripts,omitempty"`
	Unsigned  bool   `json:"unsigned,omitempty"`
	// At is the admission time, the pin's time: a process started after it
	// meets AppContinues against the pin.
	At string `json:"at"`
}

// ObserveAsker is the image of peer's process at admission, at. False when
// the peer names no program or gives no image.
func ObserveAsker(peer *identity.Peer, at time.Time) (*AskerImage, bool) {
	if peer == nil {
		return nil, false
	}
	s, err := identity.SubjectOf(peer, listen.Program)
	if err != nil {
		return nil, false
	}
	observed, ok := observationOfPeer(peer, s.Program)
	if !ok || observed.unavailable {
		return nil, false
	}
	image := &AskerImage{Account: s.Account, Program: s.Program, Digest: observed.image.digest, Size: observed.image.size, Publisher: observed.publisher,
		Signer: observed.signer, Maker: observed.maker, Scripts: observed.scripts, Unsigned: observed.unsigned, At: stamp(at)}
	return image, image.Valid()
}

// Valid reports a well formed observation: an absolute program, a SHA-256
// digest in lowercase hex, a size above zero, a maker that reads back, a
// signer and publisher that are empty or publisher subjects, and a stamp.
// The record it was read from is the person's own; an invalid one is
// treated as absent.
func (a *AskerImage) Valid() bool {
	if a == nil || a.Account == "" || !nativePathSubject(wire.Subject{Account: a.Account, Program: a.Program}) || !lowerHex(a.Digest, 64) || a.Size <= 0 ||
		!validStamp(a.At) {
		return false
	}
	if a.Maker != "" {
		if _, ok := identity.ParseMaker(a.Maker); !ok {
			return false
		}
	}
	for _, subject := range []string{a.Signer, a.Publisher} {
		if subject != "" {
			if _, ok := identity.ParsePublisherSubject(subject); !ok {
				return false
			}
		}
	}
	return !a.Unsigned || a.Signer == "" && a.Maker == "" && a.Publisher == ""
}

// asks reports whether a is the observation of subject's program: the same
// account and path (samePathName).
func (a *AskerImage) asks(subject wire.Subject) bool {
	return a.Valid() && a.Account == subject.Account && samePathName(a.Program, subject.Program)
}

// observation is a as the image evidence firstPinFor pins.
func (a *AskerImage) observation() imageObservation {
	return imageObservation{image: programImage{digest: a.Digest, size: a.Size}, publisher: a.Publisher, signer: a.Signer, maker: a.Maker,
		scripts: a.Scripts, unsigned: a.Unsigned}
}
