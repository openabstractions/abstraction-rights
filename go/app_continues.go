package rights

import (
	"path/filepath"
	"strings"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

// AppPlace is one app place: its account, its registered name if any and its
// normalized program path.
type AppPlace struct {
	Account string
	Name    string
	Program string
}

// ApprovedImage is the image the person approved for a place, with the
// publisher subject and the install roots that publisher's bindings record.
type ApprovedImage struct {
	Place     AppPlace
	Image     string
	Size      int64
	Publisher string
	Roots     []string
	// Signer is the publisher subject pinned with the image, when it had
	// one (imagePin.Signer). Maker is who signed the pinned image
	// (identity MakerOfCode, amendment 14).
	Signer string
	Maker  string
	// Plain marks a pinned signed image that does not run other scripts.
	Plain bool
}

// AppImage is the image running at a place now. Staged reports that Digest is
// the digest OpenAbstractions staged for this path in its own accepted update.
type AppImage struct {
	Program   string
	Digest    string
	Size      int64
	Publisher string
	Staged    bool
	// Signer is the image's signature in publisher-subject form, when it
	// names a product (signerOf). Maker is who signed it (identity
	// MakerOfCode). RunsScripts is identity's RunsForeignCode for a signed
	// image. Product is its signed product name, "" for none.
	Signer      string
	Maker       string
	Product     string
	RunsScripts bool
	// PinnedMaker is the maker recorded for the pinned image the change is
	// judged against, set on the image a changed-program question names.
	PinnedMaker string
}

// SameMaker reports whether two signers name the same proven identity:
// organization, common name, country, registration number, jurisdiction,
// team or development key, whatever the product or file name. Each is a
// maker (identity.ParseMaker) or a publisher subject. A publisher subject
// holds no state or locality, so against one only the parts it holds are
// compared.
func SameMaker(a, b string) bool {
	made, ok := MakerOf(a)
	now, nowOK := MakerOf(b)
	if !ok || !nowOK {
		return false
	}
	if !identity.IsMaker(a) || !identity.IsMaker(b) {
		return made.WithoutPlace() == now.WithoutPlace()
	}
	return made == now
}

// MakerOf is the maker a signer names: a maker itself, or the maker of a
// publisher subject.
func MakerOf(signer string) (identity.Maker, bool) {
	if maker, ok := identity.ParseMaker(signer); ok {
		return maker, true
	}
	if publisher, ok := identity.ParsePublisherSubject(signer); ok {
		return publisher.Maker(), true
	}
	return identity.Maker{}, false
}

// AppContinuesOutcome is the answer AppContinues gives for one app place.
type AppContinuesOutcome string

const (
	AppContinuesAccepted AppContinuesOutcome = "continues"
	AppContinuesAsked    AppContinuesOutcome = "ask"
)

// appTrustedExecutable is trustedpath.CheckExecutable; tests replace it to
// name an administrators-only folder without owning one.
var appTrustedExecutable = trustedpath.CheckExecutable

// AppContinues reports whether a place's approved permissions continue for
// the image running there now. The first matching rule decides:
//
//  1. now is the approved image;
//  2. now has a valid signature of the approved publisher, with the same
//     product and file name, inside one of the approved publisher's recorded
//     install roots;
//     2b. the approved image was pinned with its maker and now is at the
//     same path with a valid signature of the same maker, whatever its
//     product or original file name, or whether it names one; another
//     maker asks, and so does a new image that runs other scripts where the
//     pinned one did not;
//  3. the approved image had a publisher and now has a valid signature of
//     another one: ask, in every folder;
//  4. the program and every folder above it can be changed by machine owners
//     only: continues, whatever its signature;
//  5. now has the digest OpenAbstractions staged for this path in its own
//     accepted update: continues;
//  6. anything else: ask.
func AppContinues(subject AppPlace, approved ApprovedImage, now AppImage) AppContinuesOutcome {
	if approved.Place.Account == "" || subject.Account != approved.Place.Account || subject.Name != approved.Place.Name {
		return AppContinuesAsked
	}
	program := now.Program
	if program == "" {
		program = subject.Program
	}
	if approved.Image != "" && now.Digest != "" && strings.EqualFold(approved.Image, now.Digest) && approved.Size == now.Size &&
		approved.Place.Program != "" && subject.Program != "" && samePathName(approved.Place.Program, subject.Program) {
		return AppContinuesAccepted
	}
	if approved.Maker != "" && now.Maker != "" {
		if !SameMaker(approved.Maker, now.Maker) || approved.Plain && now.RunsScripts {
			return AppContinuesAsked
		}
		if approved.Place.Program != "" && samePathName(approved.Place.Program, subject.Program) && samePathName(program, subject.Program) {
			return AppContinuesAccepted
		}
	}
	approvedPublisher, approvedSigned := identity.ParsePublisherSubject(approved.Publisher)
	nowPublisher, nowSigned := identity.ParsePublisherSubject(now.Publisher)
	if approvedSigned && nowSigned && !samePublisher(approvedPublisher, nowPublisher) {
		return AppContinuesAsked
	}
	if approvedSigned && nowSigned && samePublisher(approvedPublisher, nowPublisher) &&
		approvedPublisher.Product == nowPublisher.Product && approvedPublisher.OriginalName == nowPublisher.OriginalName {
		for _, root := range approved.Roots {
			if root != "" && underRoot(program, root) {
				return AppContinuesAccepted
			}
		}
	}
	if program != "" && filepath.IsAbs(program) && appTrustedExecutable(program, trustedpath.MachineOwners()) == nil {
		return AppContinuesAccepted
	}
	if now.Staged && now.Digest != "" {
		return AppContinuesAccepted
	}
	return AppContinuesAsked
}
