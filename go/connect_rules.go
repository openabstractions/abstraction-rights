package rights

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"strings"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// ConnectProgram describes the native image that the registry held and checked.
// The path is used to evaluate defaults even if the rule names a publisher.
type ConnectProgram struct {
	Path   string
	SHA256 string
	Size   int64
	// Code and Proof are the signature verdict of the same held bytes, from
	// their one verification. A Connect of a signed image pins its digest
	// with its maker, so a later image at the path meets AppContinues.
	Code  identity.Code
	Proof identity.Proof
}

// maker is who signed the held image, "" for an image without a trusted
// signature bound to it.
func (c ConnectProgram) maker() string {
	if !c.Code.Trusted || c.Proof != identity.ProofBound {
		return ""
	}
	return makerOf(c.Code, c.Proof)
}

// signerObservation is the held image as a pin's signer record reads it.
func (c ConnectProgram) signerObservation() imageObservation {
	return imageObservation{image: programImage{digest: c.SHA256, size: c.Size}, signer: signerOf(c.Code, c.Proof), maker: c.maker(),
		scripts: identity.ClassifyProgram(c.Path, c.Code).RunsForeignCode}
}

// connectSignedPin is the pin a Connect of a signed image writes at its path:
// the held digest with its signer record. A path already pinned to that image
// changes nothing. A path pinned to another image moves to this one only when
// no permit is saved for the path itself: a Connect never extends a path's
// permits to another image.
func connectSignedPin(f decisionFile, account string, program ConnectProgram, at string) (imagePin, bool) {
	if program.SHA256 == "" || program.maker() == "" {
		return imagePin{}, false
	}
	native := wire.Subject{Account: account, Program: program.Path}
	if pin, ok := imagePinOf(f, native); ok {
		if pin.Image == program.SHA256 && pin.Size == program.Size {
			return imagePin{}, false
		}
		if slices.ContainsFunc(f.Rules, func(r decisionRule) bool {
			return r.Permit && r.Subject.Account == account && sameSubjectPrograms(r.Subject.Program, native.Program)
		}) || slices.ContainsFunc(f.SelectorRules, func(r selectorRule) bool {
			return r.Permit && r.Subject.Account == account && sameSubjectPrograms(r.Subject.Program, native.Program)
		}) {
			return imagePin{}, false
		}
	}
	observed := program.signerObservation()
	return imagePin{Account: account, Program: native.Program, Image: program.SHA256, Size: program.Size, At: at, Signer: observed.signer,
		Maker: observed.maker, Plain: !observed.scripts}, true
}

// MaxConnectRules bounds one atomic Connect and its Undo.
const MaxConnectRules = 64

// ConnectUndoEdit reports the committed revision and number of Connect grants
// removed. A grant carried to another installation path still counts once.
type ConnectUndoEdit struct {
	Outcome  wire.PolicyEditOutcome
	Revision string
	Removed  int32
}

// imagesCarrySignatures is whether identity examines a program's signature
// on this platform. On Linux it examines none, and every image at a path
// holds the path's standing (ImageStanding).
var imagesCarrySignatures = runtime.GOOS != "linux"

type connectRuleEdit struct {
	source   string
	programs []ConnectProgram
	migrate  bool
	// extend adds rules to source's receipt after the held slots it owns;
	// held is how many of them must still stand.
	extend  bool
	held    int
	base    uint8
	written []wire.PolicyRule
	hold    func(func() error) error
	// answer is the person's answer that this Connect carries out; its id
	// is saved as applied in the same edit, and a saved id writes nothing.
	answer *operatorAllowReceipt
	// dropped counts the permits of an earlier unsigned image that the
	// edit removed with that image's pin.
	dropped int
	// administrator marks a Connect no person made: where images carry
	// signatures, an unsigned image over a pin without a maker drops the
	// earlier image's permits.
	administrator bool
	// replaced is set when the edit removed the earlier receipt's rules or
	// an earlier image's pin; the edit then saves even when it adds nothing.
	replaced bool
}

// ErrAnswerApplied is a Connect for an answer already carried out.
var ErrAnswerApplied = errors.New("rights: the answer was already carried out")

// ErrConnectWithdrawn is an extension of a Connect whose receipt no longer
// holds the rules it held: the person took the Connect back, or part of it.
var ErrConnectWithdrawn = errors.New("rights: the Connect was taken back")

// connectSlots is how many slots of source's receipt stand in f and the
// highest of them.
func connectSlots(f decisionFile, source string) (int, uint8) {
	var seen [MaxConnectRules + 1]bool
	held, last := 0, uint8(0)
	for _, r := range f.Rules {
		if r.Connect != source || int(r.ConnectSlot) > MaxConnectRules || seen[r.ConnectSlot] {
			continue
		}
		seen[r.ConnectSlot] = true
		held++
		last = max(last, r.ConnectSlot)
	}
	return held, last
}

// ConnectReceiptHeld is how many slots of the app's Connect receipt id stand.
func (p *DecisionPolicy) ConnectReceiptHeld(ctx context.Context, app, id string) (int, error) {
	source := app + "/" + id
	if !validConnectRule(source) {
		return 0, errors.New("rights: invalid Connect receipt")
	}
	finish := p.lifetime.beginRead()
	if finish == nil {
		return 0, errors.New("rights: the policy is closed")
	}
	defer finish()
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return 0, err
	}
	held, _ := connectSlots(f, source)
	return held, nil
}

func validConnectRule(source string) bool {
	app, id, ok := strings.Cut(source, "/")
	return ok && actionPart(app, 64) && lowerHex(id, 48)
}

func validConnectProvenance(r decisionRule) bool {
	if r.Connect == "" {
		return r.ConnectSlot == 0
	}
	return validConnectRule(r.Connect) && r.ConnectSlot > 0 && r.ConnectSlot <= MaxConnectRules && r.Permit && r.Why == "connect" &&
		r.Expires == "" && r.QuestionID == "" && r.SetBy.Account == r.Subject.Account &&
		(nativePathSubject(r.Subject) || publisherSubject(r.Subject))
}

func connectApp(source string) string {
	app, _, _ := strings.Cut(source, "/")
	return app
}

func validAppliedConnects(receipts []string) bool {
	if len(receipts) > MaxDecisionRules {
		return false
	}
	previous := ""
	for _, source := range receipts {
		app := connectApp(source)
		if !validConnectRule(source) || app <= previous {
			return false
		}
		previous = app
	}
	return true
}

func recordAppliedConnect(receipts *[]string, source string) error {
	app := connectApp(source)
	for i, current := range *receipts {
		if connectApp(current) == app {
			(*receipts)[i] = source
			return nil
		}
	}
	if len(*receipts) >= MaxDecisionRules {
		return errors.New("rights: Connect receipt capacity reached")
	}
	*receipts = append(*receipts, source)
	slices.SortFunc(*receipts, func(a, b string) int { return strings.Compare(connectApp(a), connectApp(b)) })
	return nil
}

// ConnectSubject uses the same publisher eligibility as the decision path.
// The caller obtains code and proof from the held native image.
func (p *DecisionPolicy) ConnectSubject(account, program string, code identity.Code, proof identity.Proof) wire.Subject {
	s := wire.Subject{Account: account, Program: program}
	if publisher, ok := identity.PublisherSubject(program, code, proof); ok {
		if !p.isOwnPublisher(publisher) {
			s.Program = publisher
		}
	}
	return s
}

// WriteConnectRules saves only previously absent permits and returns only the
// rules actually added. Switch checks and the ownership marker share the
// policy commit. The admission callback must recheck the Connect authority.
// Migration only restores active defaults that the program is now excluded from.
func (p *DecisionPolicy) WriteConnectRules(ctx context.Context, app, id string, rules []wire.PolicyRule, programs []ConnectProgram, by wire.Subject, migrate bool, authorize func() error, hold func(func() error) error) ([]wire.PolicyRule, error) {
	return p.writeConnectRules(ctx, app, id, rules, programs, by, connectRuleEdit{migrate: migrate}, authorize, hold)
}

// WriteAdministratorConnectRules is WriteConnectRules for a Connect that an
// administrator's entry made. Where the platform examines signatures, an
// unsigned program that stands at another image than a pin without a maker
// loses the permits given to the earlier image as its pin moves to the
// connected one. Where it examines none, every image at the path holds the
// path's standing, and the pin moves with every permit kept.
func (p *DecisionPolicy) WriteAdministratorConnectRules(ctx context.Context, app, id string, rules []wire.PolicyRule, programs []ConnectProgram, by wire.Subject, authorize func() error, hold func(func() error) error) ([]wire.PolicyRule, error) {
	return p.writeConnectRules(ctx, app, id, rules, programs, by, connectRuleEdit{administrator: true}, authorize, hold)
}

// WriteAnsweredConnectRules is WriteConnectRules for the person's answer
// id: the edit also saves id as an applied operator answer, keeping the
// receipts of the retained answers, and an id already saved answers
// ErrAnswerApplied and writes nothing.
func (p *DecisionPolicy) WriteAnsweredConnectRules(ctx context.Context, app, id string, rules []wire.PolicyRule, programs []ConnectProgram, by wire.Subject, answer string, retained []string, authorize func() error, hold func(func() error) error) ([]wire.PolicyRule, error) {
	receipt, ok := firstUseAllowReceipt(answer, retained)
	if !ok || len(rules) == 0 {
		return nil, errors.New("rights: invalid Connect edit")
	}
	return p.writeConnectRules(ctx, app, id, rules, programs, by, connectRuleEdit{answer: receipt}, authorize, hold)
}

// ExtendConnectRules adds rules that a Connect deferred to its receipt id,
// in the slots after the ones it holds, and returns the rules it added. The
// receipt must still hold held slots; otherwise it answers
// ErrConnectWithdrawn and writes nothing. An Undo or a removal of the receipt
// takes back the added rules with the others.
func (p *DecisionPolicy) ExtendConnectRules(ctx context.Context, app, id string, held int, rules []wire.PolicyRule, programs []ConnectProgram, by wire.Subject, authorize func() error, hold func(func() error) error) ([]wire.PolicyRule, error) {
	if held < 0 || held > MaxConnectRules {
		return nil, errors.New("rights: invalid Connect edit")
	}
	return p.writeConnectRules(ctx, app, id, rules, programs, by, connectRuleEdit{extend: true, held: held}, authorize, hold)
}

func (p *DecisionPolicy) writeConnectRules(ctx context.Context, app, id string, rules []wire.PolicyRule, programs []ConnectProgram, by wire.Subject, mode connectRuleEdit, authorize func() error, hold func(func() error) error) ([]wire.PolicyRule, error) {
	source := app + "/" + id
	if !validConnectRule(source) || by.Account != p.defaultAccount || len(rules) != len(programs) || authorize == nil {
		return nil, errors.New("rights: invalid Connect edit")
	}
	for i, r := range rules {
		program := programs[i]
		s := wire.Subject{Account: by.Account, Program: program.Path}
		if !r.Permit || r.Subject.Account != by.Account || !nativePathSubject(s) ||
			!publisherSubject(r.Subject) && !sameSubjectPrograms(r.Subject.Program, program.Path) ||
			(program.SHA256 != "" || program.Size != 0) && (!lowerHex(program.SHA256, 64) || program.Size <= 0 || !nativePathSubject(r.Subject) && program.maker() == "") {
			return nil, errors.New("rights: invalid Connect target")
		}
		// One held image per program: a rule checked against one image is
		// never pinned to another.
		if slices.ContainsFunc(programs[:i], func(prior ConnectProgram) bool {
			return sameSubjectPrograms(prior.Path, program.Path) && (prior.SHA256 != program.SHA256 || prior.Size != program.Size)
		}) {
			return nil, errors.New("rights: invalid Connect target")
		}
	}
	if len(rules) == 0 && hold != nil {
		return nil, hold(authorize)
	}
	// The signer record is written before the pin, and again once the
	// edit saved it: a record written for another path in between reads no
	// pin for this one and drops its record.
	var signed []ConnectProgram
	for _, program := range programs {
		if program.SHA256 != "" && program.maker() != "" && !slices.ContainsFunc(signed, func(prior ConnectProgram) bool {
			return sameSubjectPrograms(prior.Path, program.Path)
		}) {
			signed = append(signed, program)
		}
	}
	for _, program := range signed {
		if !p.recordImageSigner(ctx, wire.Subject{Account: by.Account, Program: program.Path}, program.signerObservation()) {
			return nil, ErrAllowPinUnsaved
		}
	}
	defer func() {
		for _, program := range signed {
			p.recordImageSigner(ctx, wire.Subject{Account: by.Account, Program: program.Path}, program.signerObservation())
		}
	}()
	connect := connectRuleEdit{source: source, programs: programs, migrate: mode.migrate, extend: mode.extend, held: mode.held, hold: hold, answer: mode.answer, administrator: mode.administrator}
	if _, err := p.ensureRules(ctx, rules, nil, RuleEdit{By: by, Why: "connect", Exact: true}, authorize, nil, &connect, nil); err != nil {
		return nil, err
	}
	if connect.dropped > 0 && p.Logger != nil {
		p.Logger.Info("rights: Connect of a changed image removed the permits of the earlier unsigned image; each asks again at first use", "app", app, "count", connect.dropped)
	}
	return connect.written, nil
}

// carriedConnectTarget refuses a Connect copy onto a path whose pin names
// another image than the source's pin. A copy moves no pin: rights pins the
// first image it identifies at the target.
func carriedConnectTarget(f decisionFile, source, target wire.Subject) error {
	pin, ok := imagePinOf(f, source)
	if !ok {
		return nil
	}
	if current, exists := imagePinOf(f, target); exists && (current.Image != pin.Image || current.Size != pin.Size) {
		return errors.New("rights: moved Connect target has a different image pin")
	}
	return nil
}

func (p *DecisionPolicy) canWriteConnectRule(ctx context.Context, f decisionFile, rule wire.PolicyRule, program ConnectProgram, migrate bool, at string) (imagePin, bool) {
	native := wire.Subject{Account: rule.Subject.Account, Program: program.Path}
	matches := func(d AccountDefault) bool {
		if migrate {
			switch d.Name {
			case DefaultRegister, DefaultAsk, DefaultAnnounce, DefaultNotify, DefaultDownload:
			default:
				return false
			}
		}
		return !d.EveryAction && d.Action == rule.Action && (d.EveryResource || d.Resource == rule.Resource)
	}
	for _, d := range p.defaults {
		if matches(d) && !switchOn(f, d) && (d.Covers == nil || d.Covers(ctx, native, rule.Resource)) {
			return imagePin{}, false
		}
	}
	_, verdict := p.firstDefault(ctx, f, native, rule.Action, rule.Resource, matches)
	if verdict == defaultPermits || migrate && verdict != defaultExcludesProgram {
		return imagePin{}, false
	}
	key := keyOnce()
	bound, hasBinding := publisherBound(f, native)
	applies := func(s wire.Subject) bool {
		return s.Account == native.Account && (sameSubjectPrograms(s.Program, native.Program) ||
			sameSubjectPrograms(s.Program, rule.Subject.Program) || hasBinding && sameSubjectPrograms(s.Program, bound.Program))
	}
	for _, saved := range f.Rules {
		if saved.Action == rule.Action && saved.Resource == rule.Resource && applies(saved.Subject) {
			return imagePin{}, false
		}
	}
	for _, saved := range f.SelectorRules {
		if applies(saved.Subject) && (saved.Selection.Permission.Action == rule.Action ||
			slices.ContainsFunc(p.Definitions.selectors.equivalents, func(link LegacyEquivalence) bool {
				return link.Permission == saved.Selection.Permission && link.Action == rule.Action && (link.Resource == "" || link.Resource == rule.Resource)
			})) {
			return imagePin{}, false
		}
	}
	if program.SHA256 == "" || program.maker() != "" {
		return imagePin{}, true
	}
	if pin, ok := imagePinOf(f, native); ok {
		return imagePin{}, pin.Image == program.SHA256 && pin.Size == program.Size
	}
	// A Connect must never extend previously saved permits to a new image.
	if slices.ContainsFunc(f.Rules, func(r decisionRule) bool {
		return r.Permit && sameTarget(decisionRule{Subject: r.Subject}, native, "", "", key)
	}) || slices.ContainsFunc(f.SelectorRules, func(r selectorRule) bool {
		return r.Permit && sameSubjectPrograms(r.Subject.Program, native.Program) && r.Subject.Account == native.Account
	}) {
		return imagePin{}, false
	}
	return imagePin{Account: native.Account, Program: native.Program, Image: program.SHA256, Size: program.Size, At: at}, true
}

// RemoveConnectRules removes the still-current rules from one Connect, or
// every Connect for an entry when id is empty. It leaves later edits and other
// entries untouched, including entries that share the same publisher.
func (p *DecisionPolicy) RemoveConnectRules(ctx context.Context, app, id string, by wire.Subject, authorize func() error) ([]wire.PolicyRule, error) {
	if !actionPart(app, 64) || id != "" && !lowerHex(id, 48) || by.Account != p.defaultAccount || !validStoredActor(by) || authorize == nil {
		return nil, errors.New("rights: invalid Connect removal")
	}
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return nil, err
	}
	defer work.finish()
	var removed []wire.PolicyRule
	noWrite := errors.New("rights: no Connect rules to remove")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		removed = nil
		if err := authorize(); err != nil {
			return nil, err
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		f.Rules = slices.DeleteFunc(slices.Clone(f.Rules), func(r decisionRule) bool {
			name, receipt, _ := strings.Cut(r.Connect, "/")
			if name != app || id != "" && id != receipt || r.Subject.Account != by.Account {
				return false
			}
			removed = append(removed, publicRule(r))
			return true
		})
		receiptsBefore := len(f.AppliedConnects)
		if id == "" {
			f.AppliedConnects = slices.DeleteFunc(slices.Clone(f.AppliedConnects), func(receipt string) bool {
				return connectApp(receipt) == app
			})
		}
		if len(removed) == 0 && receiptsBefore == len(f.AppliedConnects) {
			return nil, noWrite
		}
		return json.Marshal(f)
	})
	if err != nil && !errors.Is(err, noWrite) {
		return nil, err
	}
	return removed, nil
}

// UndoConnectRules removes the still-current rules named by the receipt at the
// Panel's observed policy revision. If targets is empty, the service expands
// the receipt against that revision. Activity needs to retain only the receipt
// and the original count. A subsequent edit cannot acquire receipt ownership.
func (p *DecisionPolicy) UndoConnectRules(ctx context.Context, expected, receipt, account string, targets []wire.PolicyRule, authorize func() error) (ConnectUndoEdit, error) {
	if !validConnectRule(receipt) || !boundedDecisionString(expected, 128) || account != p.defaultAccount || len(targets) > MaxConnectRules || authorize == nil {
		return ConnectUndoEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	targets = slices.Clone(targets)
	for i := range targets {
		s, err := writableSubject(targets[i].Subject)
		if err != nil || s.Account != account || !ValidDecisionQuery(targets[i].Action, targets[i].Resource) {
			return ConnectUndoEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
		}
		targets[i].Subject = s
	}
	result := ConnectUndoEdit{Outcome: wire.PolicyEditOutcomeUnavailable}
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return result, err
	}
	defer work.finish()
	noWrite := errors.New("rights: no Connect Undo to write")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		if err := authorize(); err != nil {
			return nil, err
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		current := p.revision(f)
		if current != expected {
			result = ConnectUndoEdit{Outcome: wire.PolicyEditOutcomeConflict, Revision: current}
			return nil, noWrite
		}
		// Native installation moves can carry one slot to another path. A
		// receipt still owns one grant in the displayed count and Undo takes
		// back all still-owned paths when it expands the receipt.
		var removed int32
		var removedSlots [MaxConnectRules + 1]bool
		key := keyOnce()
		f.Rules = slices.DeleteFunc(slices.Clone(f.Rules), func(r decisionRule) bool {
			if r.Connect != receipt || r.Subject.Account != account || len(targets) != 0 && !slices.ContainsFunc(targets, func(target wire.PolicyRule) bool {
				return sameTarget(r, target.Subject, target.Action, target.Resource, key)
			}) {
				return false
			}
			if !removedSlots[r.ConnectSlot] {
				removedSlots[r.ConnectSlot] = true
				removed++
			}
			return true
		})
		result = ConnectUndoEdit{Outcome: wire.PolicyEditOutcomeApplied, Revision: p.revision(f), Removed: removed}
		if removed == 0 {
			return nil, noWrite
		}
		return json.Marshal(f)
	})
	if err != nil && !errors.Is(err, noWrite) {
		return ConnectUndoEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
	}
	return result, nil
}

// replaceConnectReceipt prepares f for a Connect act of the app: the rules
// of the app's earlier receipt leave, and the act writes its own. When the
// act finds a signed program at another image than a pin without a maker,
// the permits given to the earlier image leave and the signed pin with its
// maker replaces it. An unsigned program's pin without a maker moves to the
// connected image here, with every permit kept when the person connected
// it and, where images carry signatures, without the earlier image's
// permits for an administrator's entry. The person's own
// Blocks, Nevers and switches stay. It reports whether f changed and how
// many permits left beyond the earlier receipt's rules. A pin it cannot
// write fails the edit.
func (p *DecisionPolicy) replaceConnectReceipt(ctx context.Context, f *decisionFile, connect *connectRuleEdit) (bool, int, error) {
	changedFile := false
	app := connectApp(connect.source)
	if i := slices.IndexFunc(f.AppliedConnects, func(source string) bool { return connectApp(source) == app }); i >= 0 && f.AppliedConnects[i] != connect.source {
		previous := f.AppliedConnects[i]
		before := len(f.Rules)
		f.Rules = slices.DeleteFunc(slices.Clone(f.Rules), func(r decisionRule) bool { return r.Connect == previous })
		changedFile = len(f.Rules) != before
	}
	dropped := 0
	for _, program := range connect.programs {
		if program.SHA256 == "" {
			continue
		}
		s := wire.Subject{Account: p.defaultAccount, Program: program.Path}
		if program.maker() != "" {
			// A signed image connected over a pin without a maker: the
			// permits of the earlier image leave with its pin, so the
			// signed pin with its maker replaces it (connectSignedPin).
			if pin, ok := imagePinOf(*f, s); ok && (pin.Image != program.SHA256 || pin.Size != program.Size) {
				record, err := p.connectSignerRecordOf(ctx, pin)
				if err != nil {
					return false, 0, err
				}
				if record.makerOf() != "" {
					continue
				}
				if n := dropPathPermits(f, s, p.sameSelectorSubjectNow); n > 0 {
					dropped += n
					changedFile = true
				}
			}
			continue
		}
		// The person's Connect is the yes to the unsigned image it holds:
		// every permit and Block stays. A pin that records a maker stays
		// until the person answers the changed-program question itself.
		if pin, ok := imagePinOf(*f, s); ok && (pin.Image != program.SHA256 || pin.Size != program.Size) {
			record, err := p.connectSignerRecordOf(ctx, pin)
			if err != nil {
				return changedFile, dropped, err
			}
			if record.makerOf() != "" {
				continue
			}
			if connect.administrator && imagesCarrySignatures {
				if n := dropPathPermits(f, s, p.sameSelectorSubjectNow); n > 0 {
					dropped += n
				}
			}
			// The pin moves to exactly the image the person connected, so a
			// process of the earlier image pins nothing in its place.
			if _, err := p.setImagePin(f, imagePin{Account: s.Account, Program: s.Program, Image: program.SHA256, Size: program.Size, At: stamp(p.now())}); err != nil {
				return changedFile, dropped, err
			}
			changedFile = true
		}
	}
	return changedFile, dropped, nil
}

// StandingConnectReceipt is the id of the app's standing Connect receipt.
func (p *DecisionPolicy) StandingConnectReceipt(ctx context.Context, app string) (string, bool) {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return "", false
	}
	defer finish()
	f, _, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		return "", false
	}
	for _, source := range f.AppliedConnects {
		if connectApp(source) == app {
			_, id, _ := strings.Cut(source, "/")
			return id, true
		}
	}
	return "", false
}

// PinConnectedImage moves the pin of an unsigned program the person
// connected to exactly the held image, when the program stands at another
// image than a pin without a maker. Every permit and Block stays. A Connect that writes no rules moves the pin here.
// It reports whether anything changed.
func (p *DecisionPolicy) PinConnectedImage(ctx context.Context, program ConnectProgram, authorize func() error) (bool, error) {
	s := wire.Subject{Account: p.defaultAccount, Program: program.Path}
	if program.maker() != "" || !lowerHex(program.SHA256, 64) || program.Size <= 0 || !nativePathSubject(s) || authorize == nil {
		return false, nil
	}
	changed := false
	err := p.changeContext(withAuditCause(ctx, AuditCauseImage), func(data []byte) ([]byte, error) {
		changed = false
		if err := authorize(); err != nil {
			return nil, err
		}
		if len(data) == 0 {
			return data, nil
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		pin, pinned := imagePinOf(f, s)
		if !pinned || (pin.Image == program.SHA256 && pin.Size == program.Size) {
			return data, nil
		}
		record, err := p.connectSignerRecordOf(ctx, pin)
		if err != nil {
			return nil, err
		}
		if record.makerOf() != "" {
			return data, nil
		}
		if _, err := p.setImagePin(&f, imagePin{Account: s.Account, Program: s.Program, Image: program.SHA256, Size: program.Size, At: stamp(p.now())}); err != nil {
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
