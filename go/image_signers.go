package rights

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	cas "github.com/openabstractions/abstraction-cas/go"
	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// The signer record keeps, beside the decision file, the signer of each
// pinned image of a signed program that identity names no publisher
// subject for. The decision
// file keeps its earlier shape, so an earlier runtime still reads every
// permission; it ignores this file. A record names the image it belongs
// to: it says nothing about another image at that path.

// imageSignersName is the signer record's file name in the decision
// file's folder.
const imageSignersName = "image-signers.json"

type imageSigner struct {
	Account string `json:"account"`
	Program string `json:"program"`
	Image   string `json:"image"`
	// Signer is the image's publisher subject when it has one, and may be
	// empty. Maker is who signed it, without its product (identity
	// MakerOfCode, amendment 14); a record written before it has only
	// Signer, whose maker is its own.
	Signer string `json:"signer"`
	Maker  string `json:"maker,omitempty"`
	// Plain marks a signed image that does not run other scripts. A record
	// without it, written before amendment 11, is of an image that runs them:
	// identity names no publisher subject for such an image, the reason a
	// signed image is pinned at all.
	Plain bool `json:"plain,omitempty"`
}

type imageSignerFile struct {
	Signers []imageSigner `json:"signers"`
}

func (p *DecisionPolicy) imageSignersPath() string {
	return filepath.Join(filepath.Dir(p.path), imageSignersName)
}

// errSignerRecordUnread is a signer record that was not read now: the file
// is there and its bytes were not read, for any cause. Nothing is known
// about the records it holds, and a later reading can succeed.
var errSignerRecordUnread = errors.New("rights: the image signer record could not be read now")

// readImageSigners reads the signer record. A missing file has no records.
// A file too large or not well formed, and each record that is not well
// formed, is left out with a log line: a pin without its signer asks at the
// next image change. A file whose bytes were not read answers
// errSignerRecordUnread, with a log line naming the cause.
func (p *DecisionPolicy) readImageSigners(ctx context.Context) ([]imageSigner, error) {
	return p.readImageSignersFor(ctx, false)
}

// errSignerRecordDamaged is a signer record that is not a file, too large
// or not well formed, read for a Connect.
var errSignerRecordDamaged = errors.New("rights: the image signer record is damaged")

// readImageSignersFor is readImageSigners. With connect, a damaged record
// answers errSignerRecordUnread instead of no records: a Connect moves no
// pin on a record it could not read. The changed-program question still
// reads such a record as no records, so the person's Allow there moves the
// pin, and the next signer write replaces a record that is not well formed.
func (p *DecisionPolicy) readImageSignersFor(ctx context.Context, connect bool) ([]imageSigner, error) {
	damaged := func() ([]imageSigner, error) {
		if connect {
			return nil, errors.Join(errSignerRecordUnread, errSignerRecordDamaged)
		}
		return nil, nil
	}
	data, err := cas.ReadLimitContext(ctx, p.imageSignersPath(), unboundedState)
	if err != nil && !errors.Is(err, cas.ErrTooLarge) {
		// A folder or link in the record's place is a damaged record: it
		// is never followed. Record writes fail while it is there, so
		// changed images are asked about, as with no record.
		if info, statErr := os.Lstat(p.imageSignersPath()); statErr == nil && !info.Mode().IsRegular() {
			p.logImageSigners("rights: the image signer record is not a file; changed images will be asked about", err)
			return damaged()
		}
	}
	if errors.Is(err, cas.ErrTooLarge) {
		p.logImageSigners("rights: the image signer record could not be read; changed images will be asked about", err)
		return damaged()
	}
	if err != nil {
		p.logImageSigners("rights: the image signer record was not read now; checks that need it are unavailable", err)
		return nil, errors.Join(errSignerRecordUnread, err)
	}
	if len(data) == 0 {
		return nil, nil
	}
	var f imageSignerFile
	if err := json.Unmarshal(data, &f); err != nil {
		p.logImageSigners("rights: the image signer record could not be read; changed images will be asked about", err)
		return damaged()
	}
	return slices.DeleteFunc(f.Signers, func(s imageSigner) bool {
		if validImageSigner(s) {
			return false
		}
		p.logImageSigners("rights: an image signer record is not well formed and is left out", nil, "program", s.Program)
		return true
	}), nil
}

func validImageSigner(s imageSigner) bool {
	return boundedDecisionString(s.Account, 128) && boundedDecisionString(s.Program, 4096) && filepath.IsAbs(s.Program) &&
		lowerHex(s.Image, 64) && len(s.Signer) <= 4096 && len(s.Maker) <= 4096 &&
		(s.Signer == "" || identity.ValidPublisherSubject(s.Signer)) && (s.Maker == "" || validMaker(s.Maker)) && (s.Signer != "" || s.Maker != "")
}

func validMaker(s string) bool {
	_, ok := identity.ParseMaker(s)
	return ok
}

// makerOf is the record's maker: its own, else its publisher subject, which
// SameMaker compares on the parts it holds (amendment 15 item 5).
func (s imageSigner) makerOf() string {
	if s.Maker != "" {
		return s.Maker
	}
	return s.Signer
}

// plainOf is whether the pinned image is known to run no other scripts for
// AppContinues: a record without its maker has an unknown Plain, read as
// plain, so a change to an image that runs scripts asks (amendment 15
// item 2).
func (s imageSigner) plainOf() bool { return s.Plain || s.Maker == "" }

func (p *DecisionPolicy) logImageSigners(msg string, err error, attrs ...any) {
	if p.Logger == nil {
		return
	}
	if err != nil {
		attrs = append(attrs, "error", err)
	}
	p.Logger.Warn(msg, attrs...)
}

// signerOfPin is the signer recorded for pin's image, "" for none or a
// record not read now.
func (p *DecisionPolicy) signerOfPin(ctx context.Context, pin imagePin) string {
	record, _ := p.signerRecordOf(ctx, pin)
	return record.Signer
}

// signerRecordOf is the signer record of pin's image, empty for none. A
// record not read now answers errSignerRecordUnread.
func (p *DecisionPolicy) signerRecordOf(ctx context.Context, pin imagePin) (imageSigner, error) {
	return p.signerRecordFor(ctx, pin, false)
}

// connectSignerRecordOf is signerRecordOf for a Connect: a damaged record
// answers errSignerRecordUnread.
func (p *DecisionPolicy) connectSignerRecordOf(ctx context.Context, pin imagePin) (imageSigner, error) {
	return p.signerRecordFor(ctx, pin, true)
}

func (p *DecisionPolicy) signerRecordFor(ctx context.Context, pin imagePin, connect bool) (imageSigner, error) {
	signers, err := p.readImageSignersFor(ctx, connect)
	if err != nil {
		return imageSigner{}, err
	}
	for _, s := range signers {
		if s.Account == pin.Account && samePathName(s.Program, pin.Program) && s.Image == pin.Image {
			return s, nil
		}
	}
	return imageSigner{}, nil
}

// recordImageSigner records observed's signer for its image at s's path.
// A record leaves only with its pin: records of images the state pins
// nothing for are dropped, and all are kept while the state cannot be
// read. The pinned image's record stays beside a newer one until the pin
// moves. It reports whether the record holds it.
func (p *DecisionPolicy) recordImageSigner(ctx context.Context, s wire.Subject, observed imageObservation) bool {
	return p.writeImageSigner(ctx, s, observed, false)
}

// errRecordHoldsAnotherImage is a repair that wrote nothing: the record
// holds another image at its path.
var errRecordHoldsAnotherImage = errors.New("rights: the signer record holds another image at the path")

// repairImageSigner is recordImageSigner for the pinned image observed: it
// writes nothing while the record holds another image at s's path, which a
// pin move wrote, so a moved pin keeps its record. It reports whether it
// wrote the record.
func (p *DecisionPolicy) repairImageSigner(ctx context.Context, s wire.Subject, observed imageObservation) bool {
	return p.writeImageSignerErr(ctx, s, observed, true) == nil
}

func (p *DecisionPolicy) writeImageSigner(ctx context.Context, s wire.Subject, observed imageObservation, repair bool) bool {
	return p.writeImageSignerErr(ctx, s, observed, repair) == nil
}

func (p *DecisionPolicy) writeImageSignerErr(ctx context.Context, s wire.Subject, observed imageObservation, repair bool) error {
	next := imageSigner{Account: s.Account, Program: s.Program, Image: observed.image.digest, Signer: observed.signer, Maker: observed.maker,
		Plain: !observed.scripts}
	if !validImageSigner(next) {
		return errors.New("rights: the signer record is not well formed")
	}
	skipped := false
	state, _, stateErr := p.readDecisionAdmitted(context.WithValue(ctx, unloggedReadKey{}, true))
	err := cas.ChangeLimitContext(ctx, p.imageSignersPath(), unboundedState, func(data []byte) ([]byte, error) {
		// The record's lock is held: a pin's save writes to its end.
		p.pinFlights.writing(ctx)
		skipped = false
		var f imageSignerFile
		if len(data) > 0 && json.Unmarshal(data, &f) != nil {
			f = imageSignerFile{}
		}
		if repair && slices.ContainsFunc(f.Signers, func(r imageSigner) bool {
			return validImageSigner(r) && r.Account == next.Account && samePathName(r.Program, next.Program) && r.Image != next.Image
		}) {
			skipped = true
			return data, nil
		}
		f.Signers = slices.DeleteFunc(f.Signers, func(r imageSigner) bool {
			if !validImageSigner(r) || r.Account == next.Account && samePathName(r.Program, next.Program) && r.Image == next.Image {
				return true
			}
			pin, pinned := imagePinOf(state, wire.Subject{Account: r.Account, Program: r.Program})
			return stateErr == nil && (!pinned || pin.Image != r.Image)
		})
		f.Signers = append(f.Signers, next)
		slices.SortFunc(f.Signers, func(a, b imageSigner) int {
			return strings.Compare(a.Account+"\x00"+a.Program+"\x00"+a.Image, b.Account+"\x00"+b.Program+"\x00"+b.Image)
		})
		return json.Marshal(f)
	})
	if err != nil {
		p.logImageSigners("rights: the image signer record was not saved", err, "program", s.Program)
		return err
	}
	if skipped {
		return errRecordHoldsAnotherImage
	}
	return nil
}
