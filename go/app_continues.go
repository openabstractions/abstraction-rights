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
}

// AppImage is the image running at a place now. Staged reports that Digest is
// the digest OpenAbstractions staged for this path in its own accepted update.
type AppImage struct {
	Program   string
	Digest    string
	Size      int64
	Publisher string
	Staged    bool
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
