package rights

import (
	"context"
	"encoding/json"
	"errors"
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
}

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
			(program.SHA256 != "" || program.Size != 0) && (!lowerHex(program.SHA256, 64) || program.Size <= 0 || !nativePathSubject(r.Subject)) {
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
	connect := connectRuleEdit{source: source, programs: programs, migrate: mode.migrate, extend: mode.extend, held: mode.held, hold: hold}
	if _, err := p.ensureRules(ctx, rules, nil, RuleEdit{By: by, Why: "connect", Exact: true}, authorize, nil, &connect, nil); err != nil {
		return nil, err
	}
	return connect.written, nil
}

// A Connect copy keeps any original image condition. A destination pin
// owned by a different image, or unrelated existing permits, must not be
// changed by this copy.
func (p *DecisionPolicy) carriedConnectPin(f decisionFile, source, target wire.Subject) (imagePin, error) {
	pin, ok := imagePinOf(f, source)
	if !ok {
		return imagePin{}, nil
	}
	if current, exists := imagePinOf(f, target); exists {
		if current.Image == pin.Image && current.Size == pin.Size {
			return imagePin{}, nil
		}
		return imagePin{}, errors.New("rights: moved Connect target has a different image pin")
	}
	if !nativePathSubject(target) || len(f.ImagePins) >= MaxImagePins ||
		slices.ContainsFunc(f.Rules, func(r decisionRule) bool {
			return r.Permit && r.Subject.Account == target.Account && sameSubjectPrograms(r.Subject.Program, target.Program)
		}) || slices.ContainsFunc(f.SelectorRules, func(r selectorRule) bool {
		return r.Permit && r.Subject.Account == target.Account && sameSubjectPrograms(r.Subject.Program, target.Program)
	}) {
		return imagePin{}, errors.New("rights: cannot preserve the moved Connect image pin")
	}
	pin.Account, pin.Program = target.Account, target.Program
	return pin, nil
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
	if program.SHA256 == "" {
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
