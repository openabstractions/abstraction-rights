package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	cas "github.com/openabstractions/abstraction-cas/go"
	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/budget"
	"github.com/openabstractions/abstraction-identity/remote"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// DecisionProfile adds account-wide default switches (RIGHTS-R22); @6 added typed
// selector rules and frozen bundle origins. Versions 2..6 remain readable; a
// real edit/canonicalization writes the current version.
const DecisionProfile = "rights-decisions@7"
const typedDecisionProfile = "rights-decisions@6"
const describedDecisionProfile = "rights-decisions@5"
const completedAnswerDecisionProfile = "rights-decisions@4"
const answerIdentityDecisionProfile = "rights-decisions@3"
const previousDecisionProfile = "rights-decisions@2"
const MaxDecisionBytes = 4 << 20
const MaxDecisionRules = 4096

// MaxDecisionActions bounds the action names of one operator@1 policy page.
// The catalogue itself is bounded by MaxDecisionBytes.
const MaxDecisionActions = 64

// MaxRuleTTL bounds a rule's expiry after its edit time.
const MaxRuleTTL = 365 * 24 * time.Hour

// MaxRuleWhy bounds the operator's recorded reason in bytes.
const MaxRuleWhy = 256

// StampFormat is the UTC service time carried by provenance and expiry.
const StampFormat = "2006-01-02T15:04:05.000Z"

// ErrCatalogueFull reports a registration that would take the operator-registered
// actions and descriptions past MaxDecisionBytes.
var ErrCatalogueFull = errors.New("rights: The permissions store is full: registered actions and descriptions use 4 MiB.")

// actionCost is the encoded size an added registration takes in the file.
func actionCost(entry registeredAction) int {
	raw, _ := json.Marshal(entry)
	return len(raw) + 1
}

type decisionRule struct {
	Subject     wire.Subject `json:"subject"`
	Action      string       `json:"action"`
	Resource    string       `json:"resource"`
	Permit      bool         `json:"permit"`
	SetBy       wire.Subject `json:"set_by"`
	SetAt       string       `json:"set_at"`
	Why         string       `json:"why,omitempty"`
	Expires     string       `json:"expires,omitempty"`
	QuestionID  string       `json:"answer_question_id,omitempty"`
	HostBinding string       `json:"host_binding,omitempty"`
	Connect     string       `json:"connect,omitempty"`
	ConnectSlot uint8        `json:"connect_slot,omitempty"`
}
type registeredAction struct {
	Action string       `json:"action"`
	By     wire.Subject `json:"by"`
	At     string       `json:"at"`
}
type decisionFile struct {
	Order                  *decisionOrder         `json:"order,omitempty"`
	Profile                string                 `json:"profile"`
	Actions                []registeredAction     `json:"actions"`
	Rules                  []decisionRule         `json:"rules"`
	AppliedOperatorAnswers []string               `json:"applied_operator_answers,omitempty"`
	Descriptions           []publishedDescription `json:"descriptions,omitempty"`
	SelectorRules          []selectorRule         `json:"selector_rules,omitempty"`
	BundleOrigins          []storedBundleOrigin   `json:"bundle_origins,omitempty"`
	AppliedTypedAnswers    []string               `json:"applied_typed_answers,omitempty"`
	DefaultSwitches        []defaultSwitch        `json:"default_switches,omitempty"`
	AppliedConnects        []string               `json:"applied_connects,omitempty"`
	MigratedConnects       []string               `json:"migrated_connects,omitempty"`
	// PublisherBindings are the paths whose rules a publisher subject took
	// over and the install roots that subject's programs run from
	// (RIGHTS-A8).
	PublisherBindings []publisherBinding `json:"publisher_bindings,omitempty"`
	// ImagePins are the images unsigned programs' path permits belong to.
	ImagePins []imagePin `json:"image_pins,omitempty"`
	// AuditHead is the audit chain's last entry, committed with the state it
	// records (ruling 49.2). Like Order it is no part of the revision.
	AuditHead *AuditHead `json:"audit_head,omitempty"`
}

// profileVersion is the version of a readable decision profile, 0 for any
// other spelling.
func profileVersion(profile string) int {
	switch profile {
	case hostDecisionProfile:
		return 9
	case orderedDecisionProfile:
		return 8
	case DecisionProfile:
		return 7
	case typedDecisionProfile:
		return 6
	case describedDecisionProfile:
		return 5
	case completedAnswerDecisionProfile:
		return 4
	case answerIdentityDecisionProfile:
		return 3
	case previousDecisionProfile:
		return 2
	}
	return 0
}

// DecisionPolicy owns a separate service-only state file. Native Set/Revoke and
// RegisterAction are operator authority, never application methods. The catalogue
// is the configured seed plus actions registered in the file.
type DecisionPolicy struct {
	revisionConfiguration       string
	revisionConfigurationDigest string
	path                        string
	seed                        []string
	installationActions         []string
	native                      wire.Subject
	// Clock supplies service time for provenance and expiry. Nil uses time.Now.
	// Assign before the policy is shared.
	Clock func() time.Time
	// Definitions is the trusted immutable full-key catalogue. Configure at load
	// with LoadDecisionPolicyWithDefinitions; never replace it while serving.
	Definitions *DefinitionCatalog
	// StateRequired makes an absent state file an outage: decisions read
	// unavailable, and edits and registrations refuse. A host sets it once its
	// installation has created the file, so a removed file never reads as an
	// empty policy. Assign before the policy is shared.
	StateRequired bool
	// CurrentHostBinding reads the runtime's current serving host binding.
	// An empty binding with ok true means the host is absent. False means
	// the view is unavailable. Assign before sharing; callbacks must only
	// read the published snapshot, including during writes under the CAS.
	CurrentHostBinding func(name string) (binding string, ok bool)
	// HostDamaged reports a host declaration that is present but unreadable.
	// Permits on that host decide unavailable and Blocks stay in force until it
	// is repaired. Assign before sharing; the callback reads the published view.
	HostDamaged func(name string) bool
	// Revoking, when set, names the rules a host is revoking and has not yet
	// saved: each decision reads such a rule as absent. It must only read
	// memory. Assign before the policy is shared.
	Revoking func(subject wire.Subject, action, resource string) bool
	// MetaHolder, when set, refuses a program as the holder of a class-scoped
	// meta-rule (RIGHTS-R16). A host names its operator programs here, and
	// any other program whose own rules optional cleanup must never take; the
	// service's own program is always refused. Assign before the policy is
	// shared. The callback must be safe under the policy CAS and acquire no
	// directory/RPC locks. ErrMetaHolder opts into a current quiet veto;
	// ErrMetaHolderUnavailable reports unavailable eligibility metadata.
	MetaHolder func(wire.Subject) error
	// ResourceFamily, when set, names the family of resources one answer of
	// the person covers for action: the prefix every resource of that family
	// starts with, or "" when resource belongs to none. An operator edit with
	// RuleEdit.Family removes the subject's other rules of the family, so
	// the person's change covers every form a resource was stored in. It
	// must only read its arguments. Assign before the policy is shared.
	ResourceFamily func(action, resource string) string
	// RefreshMetaHolder, when configured before sharing, refreshes the host's
	// immutable holder facts at outer admissions. It honors ctx and runs before
	// policy/Book locks. MetaHolder itself remains a lock-free current read.
	RefreshMetaHolder func(context.Context) error
	// Logger records unavailable decisions at WARN with stage (config,
	// meta-holder or read) and error attributes. Assign before sharing.
	// Nil writes no record; decisions and refusals are unchanged.
	Logger                *slog.Logger
	permitAdmissionAction string
	permitAdmission       func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error)
	// defaults, defaultAccount and defaultExcluded are the account-wide
	// defaults ConfigureDefaults set (RIGHTS-R22).
	defaults        []AccountDefault
	defaultAccount  string
	defaultExcluded func(wire.Subject) bool
	// boxOwn maps each box application ConfigureBoxOwn set to its proof.
	boxOwn map[string]func(context.Context, wire.Subject) bool
	// stored holds stored programs' file identities for decisions, and
	// decoded the last state read.
	stored  storedKeys
	decoded decodedState
	// held is the state's bytes as last read (decision_held.go).
	held heldDecision
	// OwnPublisher, when set before sharing, names the publisher of OA's own
	// programs, whose peers keep their path subjects (RIGHTS-A8). Nil reads
	// the signature of the service's own program once.
	OwnPublisher func() (identity.Publisher, bool)
	// StagedImage, when set before sharing, returns the SHA-256 digest (with
	// or without the "sha256:" prefix) OpenAbstractions staged for subject's
	// program in its own accepted update, or "" when none does. Assign before
	// sharing; the callback must be safe under the policy CAS and acquire no
	// directory/RPC locks.
	StagedImage func(subject wire.Subject) string
	// AskChangedProgram, when set before sharing, admits the person's one
	// review of a changed image at subject's path that AppContinues refused.
	// It runs without the policy CAS held and must not edit the policy.
	AskChangedProgram func(ctx context.Context, subject wire.Subject, approved string, now AppImage) bool
	// PinMoved, when set before sharing, learns that the saved pin of
	// subject's path moved to another image: a re-pin that continues, an
	// update of OA's own program, or the person's answer to the
	// changed-program question. image is the path's pin as read after the
	// move, since calls are unordered. It runs on its own goroutine under
	// the policy's work admission, never on the deciding caller's.
	PinMoved func(subject wire.Subject, image string)
	// Audit receives every rights change before it commits (RIGHTS-R28). Load
	// sets the file log beside the state file; a host may replace it before
	// sharing, and nil records nothing.
	Audit AuditLog
	// BeforeRemoval records exact legacy permits whose targets lose their last
	// rule, including covered publisher paths and cleared expired permits.
	// Assign before sharing the policy. It runs after audit and before save,
	// under the rights file lock. It only uses the host's receipt store and
	// must never call the policy or its observers. The save can still fail.
	BeforeRemoval func(context.Context, []wire.PolicyRule)
	// integrityPath is the interim check's record (integrity.go), set by
	// UseIntegrityRecord. Empty turns the check off.
	integrityPath string

	ownMu      sync.Mutex
	ownRead    bool
	own        identity.Publisher
	ownOK      bool
	publishers publisherMemory
	images     imageMemory
	// changed holds the functions OnChange added, each called after every
	// committed change and at every rule's expiry; changedMu guards the
	// slice, never a call.
	changedMu sync.Mutex
	changed   []*func() error
	// lifetime counts admitted saves and their reports.
	lifetime decisionLifetime
	// ruleWrites is the observer of rules written from other rules.
	ruleWrites atomic.Pointer[ruleWriteObserverSlot]
	// pinFlights runs the rights records decisions save.
	pinFlights pinFlights
	// publisherReports tracks decisions that save a move or a binding.
	publisherReports publisherReports
	// uncheckedLogged holds the programs whose failed code check was logged.
	uncheckedLogged sync.Map
	// signerSettled holds the pins whose signer record was read whole or
	// repaired (signerSettledKey).
	signerSettled sync.Map
	// changeState is a private save-result hook for package tests.
	changeState func(context.Context, string, int64, func([]byte) ([]byte, error)) error
	// expiry is the one timer armed for the earliest rule expiry
	// (decision_expiry.go).
	expiry expiryClock
}

// OnChange adds changed, called after a policy save. An ordinary edit, such
// as a revoke, Block, removal, switch or grant, waits for its own report
// before returning (RIGHTS-R23). Each owner that keeps something alive adds
// its own function to end what a revoked rule kept: the resource service's
// leases, inference's running operations. The functions run in the order they
// were added and must not edit this policy. Each edit starts a reporting
// round on its own goroutine. A rule expiry starts a round on the timer's
// goroutine. A save a decision makes, a publisher or image pin move,
// starts a separate report: no function runs on the deciding caller's
// goroutine, so a caller may decide while holding a lock its function takes. A
// publisher save during a round can make the report repeat all callbacks,
// up to eight rounds. Callbacks run in order even when an earlier one fails.
// The returned function removes changed from future rounds. An owner that
// closes after removing its function tolerates an already captured call.
// A nil changed or a call after Close starts returns an empty remove function.
func (p *DecisionPolicy) OnChange(changed func()) (remove func()) {
	if changed == nil {
		return func() {}
	}
	return p.OnChangeChecked(func() error { changed(); return nil })
}

// OnChangeChecked adds a post-save check using OnChange's reporting and close
// rules. An ordinary edit waits for its report and returns its own errors.
// The caller reconciles the saved policy after incomplete settlement (RIGHTS-O6).
// Removal has the same captured-callback semantics as OnChange.
func (p *DecisionPolicy) OnChangeChecked(changed func() error) (remove func()) {
	if changed == nil {
		return func() {}
	}
	work := p.lifetime.beginWork()
	if work == nil {
		return func() {}
	}
	defer work.finish()
	entry := &changed
	p.changedMu.Lock()
	p.changed = append(p.changed, entry)
	first := len(p.changed) == 1
	p.changedMu.Unlock()
	if first {
		p.armExpiry()
	}
	return func() {
		p.changedMu.Lock()
		p.changed = slices.DeleteFunc(slices.Clone(p.changed), func(e *func() error) bool { return e == entry })
		none := len(p.changed) == 0
		p.changedMu.Unlock()
		if none {
			p.expiry.stop()
		}
	}
}

// callChanged calls every OnChange function in the order they were added
// and joins their errors.
func (p *DecisionPolicy) callChanged() error {
	p.changedMu.Lock()
	changed := p.changed
	p.changedMu.Unlock()
	var err error
	for _, call := range changed {
		err = errors.Join(err, (*call)())
	}
	return err
}

// ErrDecisionStateMissing reports an absent state file under StateRequired.
var ErrDecisionStateMissing = errors.New("rights: decision state is missing")

func boundedDecisionString(v string, max int) bool {
	return len(v) > 0 && len(v) <= max && utf8.ValidString(v) && strings.IndexFunc(v, unicode.IsControl) < 0
}
func validWhy(v string) bool {
	return v == "" || boundedDecisionString(v, MaxRuleWhy)
}

// NormalizeDecisionSubject also canonicalizes a plain program path: a rule
// granted or matched against a short DOS 8.3 launch alias compares equal to
// the same file's long spelling (identity.CanonicalProgramPath), on both the
// stored side (grant, revoke, register/retire) and the query side (decide,
// read). A path CanonicalProgramPath cannot resolve, including one naming no
// existing file, comes back unchanged, so a different file still refuses.
func NormalizeDecisionSubject(s wire.Subject) (wire.Subject, error) {
	// A maker is never a subject: no rule is written for it or read by it.
	if identity.IsMaker(s.Program) {
		return wire.Subject{}, errors.New("rights: a maker is not a subject")
	}
	if strings.HasPrefix(s.Program, identity.BoxSubjectPrefix) {
		if !boundedDecisionString(s.Account, 128) || !identity.ValidBoxSubject(s.Program) {
			return wire.Subject{}, errors.New("rights: invalid box subject")
		}
		return s, nil
	}
	if strings.HasPrefix(s.Program, remote.SubjectPrefix) {
		if !boundedDecisionString(s.Account, 128) || !remote.ValidSubjectProgram(s.Program) {
			return wire.Subject{}, errors.New("rights: invalid remote subject")
		}
		return s, nil
	}
	if strings.HasPrefix(s.Program, identity.PackagedProgramPrefix) {
		if !boundedDecisionString(s.Account, 128) || !identity.ValidSubjectProgram(s.Program) {
			return wire.Subject{}, errors.New("rights: invalid subject")
		}
		return s, nil
	}
	// A publisher subject (RIGHTS-A8) is a name in its one spelling.
	if identity.IsPublisherSubject(s.Program) {
		if !boundedDecisionString(s.Account, 128) || !boundedDecisionString(s.Program, 4096) || !identity.ValidPublisherSubject(s.Program) {
			return wire.Subject{}, errors.New("rights: invalid publisher subject")
		}
		return s, nil
	}
	if !boundedDecisionString(s.Account, 128) || !boundedDecisionString(s.Program, 4096) || !filepath.IsAbs(s.Program) {
		return wire.Subject{}, errors.New("rights: invalid subject")
	}
	s.Program = identity.NormalizeSubjectProgram(s.Program)
	return s, nil
}

// ErrUnresolvedShortName refuses a rule edit whose program path keeps a short
// (8.3) alias that names no existing file or folder. Once a file appears
// there its canonical spelling differs, and a rule stored under the alias
// would match nothing: a deny would be lost.
var ErrUnresolvedShortName = errors.New("rights: the program path names a short (8.3) alias that does not exist; name the program by its long path")

// writableSubject is NormalizeDecisionSubject for a subject an edit stores:
// it also refuses a spelling identity.UnresolvedShortName reports.
func writableSubject(s wire.Subject) (wire.Subject, error) {
	n, e := NormalizeDecisionSubject(s)
	if e != nil {
		return n, e
	}
	if remoteSubject(n) || boxSubject(n) || publisherSubject(n) {
		return n, nil
	}
	if identity.UnresolvedShortName(n.Program) {
		return wire.Subject{}, fmt.Errorf("%w: %s", ErrUnresolvedShortName, n.Program)
	}
	return n, nil
}

// validStoredSubject reports whether s is a subject as the state file stores
// one: a bounded account and a valid subject program
// (identity.ValidSubjectProgram: a package family, or a clean absolute path).
// Every edit canonicalizes its subjects before writing (writableSubject), the
// policy canonicalizes the whole file once when it loads
// (LoadDecisionPolicy), and every decision canonicalizes its query, so a read
// resolves only stored spellings shaped like a short alias
// (canonicalizeStored); every other stored subject is checked by syntax, with
// no filesystem call per rule.
func validStoredSubject(s wire.Subject) bool {
	return !identity.IsMaker(s.Program) && boundedDecisionString(s.Account, 128) && boundedDecisionString(s.Program, 4096) &&
		(identity.ValidSubjectProgram(s.Program) || remote.ValidSubjectProgram(s.Program) || identity.ValidBoxSubject(s.Program) || identity.ValidPublisherSubject(s.Program))
}

func remoteSubject(s wire.Subject) bool { return remote.ValidSubjectProgram(s.Program) }

// boxSubject reports a box subject (RIGHTS-B1): box:<app>/<workspace>, the
// one box identity names (ID-O1), or box:<app>, the rule for every box of
// the app. A box is a target alone: it never sets rules or holds a
// meta-rule.
func boxSubject(s wire.Subject) bool { return identity.ValidBoxSubject(s.Program) }

// boxAppOf is the app-level subject a box subject falls back to when no rule
// of the box's own decides (RIGHTS-B1): box:<app> for box:<app>/<workspace>.
func boxAppOf(s wire.Subject) (wire.Subject, bool) {
	app, ok := identity.BoxAppSubject(s.Program)
	if !ok {
		return wire.Subject{}, false
	}
	return wire.Subject{Account: s.Account, Program: app}, true
}

func sameSubjectPrograms(a, b string) bool {
	if strings.HasPrefix(a, identity.BoxSubjectPrefix) || strings.HasPrefix(b, identity.BoxSubjectPrefix) {
		return identity.ValidBoxSubject(a) && a == b
	}
	if identity.IsPublisherSubject(a) || identity.IsPublisherSubject(b) {
		return identity.ValidPublisherSubject(a) && a == b
	}
	if strings.HasPrefix(a, remote.SubjectPrefix) || strings.HasPrefix(b, remote.SubjectPrefix) {
		return remote.ValidSubjectProgram(a) && remote.ValidSubjectProgram(b) && a == b
	}
	return identity.SameSubjectProgram(a, b)
}

// A policy target may be remote; setters and administrative actors stay native.
func validStoredActor(s wire.Subject) bool {
	return boundedDecisionString(s.Account, 128) && boundedDecisionString(s.Program, 4096) && identity.ValidSubjectProgram(s.Program)
}
func normalizeActor(s wire.Subject) (wire.Subject, error) {
	if strings.HasPrefix(s.Program, remote.SubjectPrefix) {
		return wire.Subject{}, errors.New("rights: remote subject cannot act as native authority")
	}
	if strings.HasPrefix(s.Program, identity.BoxSubjectPrefix) {
		return wire.Subject{}, errors.New("rights: a box cannot act as native authority")
	}
	if identity.IsPublisherSubject(s.Program) {
		return wire.Subject{}, errors.New("rights: a publisher subject cannot act as native authority")
	}
	return NormalizeDecisionSubject(s)
}

// canonicalizeStored brings the stored subjects of f to their canonical
// spelling: every one when all is set, else those spelled like a short
// (8.3) alias, which a file created since the write can make resolve. Two
// rules that then name the same target merge, and a deny wins over a permit,
// so a deny is never lost to a spelling change. It reports whether anything
// changed.
func canonicalizeStored(f *decisionFile, all bool) bool {
	changed := false
	fix := func(s *wire.Subject) {
		if !all && !identity.HasShortNameComponent(s.Program) {
			return
		}
		if n, e := NormalizeDecisionSubject(*s); e == nil && n != *s {
			*s, changed = n, true
		}
	}
	for i := range f.Actions {
		fix(&f.Actions[i].By)
	}
	for i := range f.Descriptions {
		fix(&f.Descriptions[i].Description.FeatureApp)
		fix(&f.Descriptions[i].By)
	}
	for i := range f.Rules {
		fix(&f.Rules[i].Subject)
		fix(&f.Rules[i].SetBy)
	}
	if changed || all {
		merged := mergeRules(f.Rules)
		changed = changed || len(merged) != len(f.Rules)
		f.Rules = merged
	}
	return changed
}

// sameTarget reports whether r is a rule on the target (s, action, resource):
// the same account, action and resource exactly, and the same program as
// identity.SameNormalizedSubjectProgramKeyed compares two stored spellings:
// byte-equal names are one program; otherwise file identity decides when
// both exist on a local drive, and the name rule when either does not
// (RIGHTS-R10). Stored spellings stay as written. Account, action and
// resource are compared first and the bytes of the names next, so only a
// rule on the target's own action and resource whose name differs asks key
// for a file identity.
func sameTarget(r decisionRule, s wire.Subject, action, resource string, key programKeys) bool {
	return sameProgramTarget(r, s, action, resource,
		func() string { return key(r.Subject.Program, false) }, func() string { return key(s.Program, false) })
}

// sameRuleTarget is sameTarget for a stored rule that decides (ruling
// 2026-12-06 program-key-links). The stored program is always read by the
// identity that refuses links. A permit matches the caller by that identity
// too, so a program cannot take on another's permit by swapping a folder for
// a link after its proof. A deny, or a standing Block, matches the caller by
// its file identity with links followed when the caller's own path holds a
// link, so a program cannot escape a deny through a junction or symbolic
// link; the caller's links can only add denies to that caller.
func sameRuleTarget(r decisionRule, s wire.Subject, action, resource string, key programKeys) bool {
	caller := func() string { return key(s.Program, false) }
	if !r.Permit {
		caller = func() string {
			if k := key(s.Program, false); k != "" {
				return k
			}
			return key(s.Program, true)
		}
	}
	return sameProgramTarget(r, s, action, resource, func() string { return key(r.Subject.Program, false) }, caller)
}

// sameProgramTarget is sameTarget with each side's file identity read by
// stored and caller.
func sameProgramTarget(r decisionRule, s wire.Subject, action, resource string, stored, caller func() string) bool {
	if remoteSubject(r.Subject) || remoteSubject(s) {
		return remoteSubject(r.Subject) && remoteSubject(s) && !IsMetaRule(action, resource) && r.Subject == s && r.Action == action && r.Resource == resource
	}
	if boxSubject(r.Subject) || boxSubject(s) {
		return boxSubject(r.Subject) && boxSubject(s) && !IsMetaRule(action, resource) && r.Subject == s && r.Action == action && r.Resource == resource
	}
	if publisherSubject(r.Subject) || publisherSubject(s) {
		return publisherSubject(r.Subject) && publisherSubject(s) && !IsMetaRule(action, resource) && r.Subject == s && r.Action == action && r.Resource == resource
	}
	return r.Subject.Account == s.Account && r.Action == action && r.Resource == resource &&
		identity.SameNormalizedSubjectProgramKeyed(r.Subject.Program, s.Program, stored, caller)
}

// programKeys gives a program's file identity, "" for none: with follow,
// identity.FollowedProgramKey, otherwise identity.ProgramKey, which refuses
// links.
type programKeys func(program string, follow bool) string

// programKeyOf reads one program's file identity as programKeys names it.
func programKeyOf(program string, follow bool) string {
	if follow {
		return identity.FollowedProgramKey(program)
	}
	return identity.ProgramKey(program)
}

// programKeyName keys a cache of programKeys readings.
func programKeyName(program string, follow bool) string {
	if follow {
		return "follow\x00" + program
	}
	return program
}

// keyOnce is a programKeys that reads each program's file identity once, for
// one pass of an edit or a merge over the rules.
func keyOnce() programKeys {
	read := map[string]string{}
	return func(program string, follow bool) string {
		name := programKeyName(program, follow)
		key, ok := read[name]
		if !ok {
			key = programKeyOf(program, follow)
			read[name] = key
		}
		return key
	}
}

// StoredKeyReuse bounds how long a decision reuses a stored program's file
// identity within one policy revision (RIGHTS-R10). A program installed,
// removed or replaced after a reading is seen by name at once and by file
// identity within this time.
const StoredKeyReuse = 2 * time.Second

// storedKeys holds the file identities of stored rule programs for one
// policy revision, by stored spelling, each reused for StoredKeyReuse.
type storedKeys struct {
	mu       sync.Mutex
	revision string
	keys     map[string]storedKey
}

type storedKey struct {
	key  string
	read time.Time
}

func (c *storedKeys) key(revision, program string, follow bool) string {
	now := time.Now()
	name := programKeyName(program, follow)
	c.mu.Lock()
	if c.revision != revision || c.keys == nil {
		c.revision, c.keys = revision, map[string]storedKey{}
	}
	if k, ok := c.keys[name]; ok && now.Sub(k.read) < StoredKeyReuse {
		c.mu.Unlock()
		return k.key
	}
	c.mu.Unlock()
	key := programKeyOf(program, follow)
	c.mu.Lock()
	if c.revision == revision {
		c.keys[name] = storedKey{key: key, read: now}
	}
	c.mu.Unlock()
	return key
}

// decisionKeys is the programKeys of one decision at revision: the caller's
// own program's file identity is read at most once, and every stored
// program's comes from the policy's storedKeys.
func (p *DecisionPolicy) decisionKeys(revision, caller string) programKeys {
	var callerKeys [2]string
	var callerRead [2]bool
	return func(program string, follow bool) string {
		if program == caller {
			i := 0
			if follow {
				i = 1
			}
			if !callerRead[i] {
				callerKeys[i], callerRead[i] = programKeyOf(caller, follow), true
			}
			return callerKeys[i]
		}
		return p.stored.key(revision, program, follow)
	}
}

// prevails reports whether rule a decides a target over rule b on the same
// target: a deny over a permit, and of two alike the later edit.
func prevails(a, b decisionRule) bool {
	if a.Permit != b.Permit {
		return !a.Permit
	}
	return a.SetAt > b.SetAt
}

// decidingRule is the rule that decides the target at now among the rules on
// it, which spellings that compare equal can make more than one: a rule in
// force before an expired one, then as prevails orders them. False when no
// rule names the target.
func decidingRule(rules []decisionRule, s wire.Subject, action, resource string, now time.Time, key programKeys) (decisionRule, bool) {
	return decidingMatchingRule(rules, s, action, resource, now, key, nil)
}

func decidingMatchingRule(rules []decisionRule, s wire.Subject, action, resource string, now time.Time, key programKeys, matches func(decisionRule) bool) (decisionRule, bool) {
	var best decisionRule
	found := false
	for _, r := range rules {
		if !sameRuleTarget(r, s, action, resource, key) || matches != nil && !matches(r) {
			continue
		}
		if !found {
			best, found = r, true
			continue
		}
		rLive, bestLive := !expired(r, now), !expired(best, now)
		if rLive != bestLive {
			if rLive {
				best = r
			}
			continue
		}
		if prevails(r, best) {
			best = r
		}
	}
	return best, found
}

// mergeRules keeps one rule per target, sorted by key. Of two rules on one
// target (sameTarget) a deny wins over a permit; of two alike, the later
// edit stays.
func mergeRules(rules []decisionRule) []decisionRule {
	buckets := map[string][]int{}
	key := keyOnce()
	var out []decisionRule
	for _, r := range rules {
		bucket := r.Subject.Account + "\x00" + r.Action + "\x00" + r.Resource
		merged := false
		for _, i := range buckets[bucket] {
			if sameTarget(out[i], r.Subject, r.Action, r.Resource, key) {
				if prevails(r, out[i]) {
					out[i] = r
				}
				merged = true
				break
			}
		}
		if !merged {
			buckets[bucket] = append(buckets[bucket], len(out))
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
	return out
}
func ValidDecisionQuery(action, resource string) bool {
	return boundedDecisionString(action, 128) && boundedDecisionString(resource, 1024)
}

// ValidActionName reports whether action is a registrable <owner>/<name>.
func ValidActionName(action string) bool {
	owner, name, ok := strings.Cut(action, "/")
	return ok && actionPart(owner, 64) && actionPart(name, 63)
}
func actionPart(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return false
	}
	return true
}
func validStamp(s string) bool {
	t, e := time.Parse(StampFormat, s)
	return e == nil && t.UTC().Format(StampFormat) == s
}
func stamp(t time.Time) string { return t.UTC().Format(StampFormat) }

// LoadDecisionPolicy configures the seed catalogue and validates the file. The
// seed may be any bounded exact strings; registered actions use <owner>/<name>.
// A file whose rules name an action outside seed and registrations refuses.
// A readable file is brought to canonical spellings once (canonicalizeState).
func LoadDecisionPolicy(path string, seed []string) (*DecisionPolicy, error) {
	return LoadDecisionPolicyWithDefinitions(path, seed, nil)
}
func LoadDecisionPolicyWithDefinitions(path string, seed []string, definitions *DefinitionCatalog) (*DecisionPolicy, error) {
	if len(seed) == 0 {
		return nil, errors.New("rights: seed catalogue needs an action")
	}
	seed = slices.Clone(seed)
	slices.Sort(seed)
	for i, a := range seed {
		if !boundedDecisionString(a, 128) || (i > 0 && seed[i-1] == a) {
			return nil, errors.New("rights: invalid/duplicate catalogue action")
		}
	}
	native, e := serviceSubject()
	if e != nil {
		return nil, e
	}
	p := &DecisionPolicy{path: path, seed: seed, native: native, Definitions: definitions, Audit: &FileAuditLog{Path: AuditPathFor(path)}}
	if _, _, e = p.readDecision(); e != nil {
		return p, e
	}
	return p, p.canonicalizeState()
}
func serviceSubject() (wire.Subject, error) {
	u, e := user.Current()
	if e != nil {
		return wire.Subject{}, e
	}
	exe, e := os.Executable()
	if e != nil {
		return wire.Subject{}, e
	}
	return NormalizeDecisionSubject(wire.Subject{Account: u.Uid, Program: exe})
}
func (p *DecisionPolicy) now() time.Time {
	if p.Clock != nil {
		return p.Clock().UTC()
	}
	return time.Now().UTC()
}
func (p *DecisionPolicy) regular() error {
	info, e := os.Lstat(p.path)
	if errors.Is(e, os.ErrNotExist) {
		if p.StateRequired {
			return ErrDecisionStateMissing
		}
		return nil
	}
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() {
		return errDecisionNotRegular
	}
	return nil
}

var errDecisionNotRegular = errors.New("rights: decision state must be regular")

func ruleKey(r decisionRule) string {
	return r.Subject.Account + "\x00" + r.Subject.Program + "\x00" + r.Action + "\x00" + r.Resource
}
func (p *DecisionPolicy) catalogue(f decisionFile) []string {
	all := slices.Clone(p.seed)
	for _, a := range f.Actions {
		if !slices.Contains(all, a.Action) {
			all = append(all, a.Action)
		}
	}
	slices.Sort(all)
	return all
}
func expired(r decisionRule, now time.Time) bool {
	if r.Expires == "" {
		return false
	}
	t, e := time.Parse(StampFormat, r.Expires)
	return e != nil || !now.Before(t)
}
func (p *DecisionPolicy) decodeDecision(data []byte) (decisionFile, error) {
	var f decisionFile
	if data == nil {
		return decisionFile{Profile: DecisionProfile}, nil
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e := d.Decode(&f); e != nil {
		return f, e
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return f, errors.New("rights: trailing state")
	}
	version := profileVersion(f.Profile)
	if version == 8 && f.Order == nil || f.Order != nil && (version < 8 || !validDecisionOrder(f.Order)) {
		return f, errors.New("rights: invalid decision order")
	}
	if version < 2 || len(f.Rules) > MaxDecisionRules || len(f.AppliedOperatorAnswers) > MaxAppliedOperatorAnswers || (version < 4 && len(f.AppliedOperatorAnswers) != 0) || (version < 5 && len(f.Descriptions) != 0) || (version < 7 && len(f.DefaultSwitches) != 0) {
		return f, errors.New("rights: incompatible decision state")
	}
	if e := validDefaultSwitches(f.DefaultSwitches); e != nil {
		return f, e
	}
	if !validAuditHead(f.AuditHead) || version < 7 && f.AuditHead != nil {
		return f, errors.New("rights: invalid audit head")
	}
	for i, id := range f.AppliedOperatorAnswers {
		if !validAnswerID(id) || i > 0 && f.AppliedOperatorAnswers[i-1] >= id {
			return f, errors.New("rights: invalid/duplicate applied operator answer")
		}
	}
	for i, a := range f.Actions {
		if !validStoredActor(a.By) || !ValidActionName(a.Action) || !validStamp(a.At) || (i > 0 && f.Actions[i-1].Action >= a.Action) {
			return f, errors.New("rights: invalid/duplicate registered action")
		}
	}
	catalogue := p.catalogue(f)
	for i, d := range f.Descriptions {
		if !validStoredDescription(d.Description) || !validStoredActor(d.By) || !validStamp(d.At) || !slices.Contains(catalogue, d.Description.Action) || (i > 0 && f.Descriptions[i-1].Description.Action >= d.Description.Action) {
			return f, errors.New("rights: invalid/duplicate action description")
		}
	}
	last := ""
	for _, r := range f.Rules {
		key := ruleKey(r)
		if !validStoredSubject(r.Subject) || (remoteSubject(r.Subject) || boxSubject(r.Subject) || publisherSubject(r.Subject)) && IsMetaRule(r.Action, r.Resource) || !validStoredActor(r.SetBy) || !ValidDecisionQuery(r.Action, r.Resource) ||
			!slices.Contains(catalogue, r.Action) || key <= last || !validStamp(r.SetAt) || !validWhy(r.Why) ||
			(r.Expires != "" && !validStamp(r.Expires)) ||
			!validConnectProvenance(r) ||
			(r.HostBinding != "" && (version < 9 || !validRuleHostBinding(r.Resource, r.Permit, r.HostBinding))) ||
			(r.QuestionID != "" && (!boundedDecisionString(r.QuestionID, 128) || !r.Permit || IsMetaRule(r.Action, r.Resource) || f.Profile == previousDecisionProfile)) {
			return f, errors.New("rights: invalid/duplicate rule")
		}
		last = key
	}
	if e := validPublisherBindings(f.PublisherBindings); e != nil {
		return f, e
	}
	if e := validImagePins(f.ImagePins); e != nil {
		return f, e
	}
	if !validAppliedConnects(f.AppliedConnects) || !validAppliedConnects(f.MigratedConnects) {
		return f, errors.New("rights: invalid Connect receipts")
	}
	canonical, e := json.Marshal(f)
	if e != nil || !bytes.Equal(data, canonical) {
		return f, errors.New("rights: noncanonical decision state")
	}
	if e := p.validateSelectorState(f); e != nil {
		return f, e
	}
	canonicalizeStored(&f, false)
	return f, nil
}

// canonicalizeState rewrites the state file, under its lock, with every stored
// subject in its canonical spelling, once when the policy loads: a file
// created since a rule was written then reads under the spelling queries use.
// A file already canonical is left as it is.
func (p *DecisionPolicy) canonicalizeState() error {
	return p.change(func(data []byte) ([]byte, error) {
		if data == nil {
			return nil, nil
		}
		f, e := p.decodeDecision(data)
		if e != nil {
			return nil, e
		}
		canonicalizeStored(&f, true)
		before, e := json.Marshal(f)
		if e != nil {
			return nil, e
		}
		if bytes.Equal(before, data) {
			return data, nil
		}
		f.Profile = DecisionProfile
		next, e := json.Marshal(f)
		if e != nil || bytes.Equal(next, data) {
			return data, e
		}
		return next, nil
	})
}

// DecisionReadBudget is the least time one read of the decision state has,
// and its bound when the caller set no deadline. A caller deadline with more
// time remaining bounds the read instead (budget.Within), so a read a person
// waits for finishes under load. A readable file reads in milliseconds. An
// open that a writer holding the file refuses with a sharing violation is
// retried until that bound. An open refused with access denied is retried for
// DecisionDeniedRetry only: a writer's replace denies the name for an instant,
// and an ACL that denies the read denies every retry. Either way the
// decision, rule read or listing is unavailable, and the call is refused.
const DecisionReadBudget = 500 * time.Millisecond

// DecisionDeniedRetry bounds the retry of a policy open answered with access
// denied. It covers a writer's replace and answers a policy whose ACL denies
// the read promptly, well inside the caller's deadline.
const DecisionDeniedRetry = 200 * time.Millisecond

func (p *DecisionPolicy) readDecision() (decisionFile, string, error) {
	return p.readDecisionContext(context.Background())
}

// CheckState reads the decision state within ctx and DecisionReadBudget and
// returns why it cannot decide: a missing file under StateRequired, an
// unreadable, oversize or malformed file. Nil means decisions read the file.
// A host reports its decision point not ready while this fails. CheckState
// ends the hold on the held bytes and reads the file, and the decisions after
// it use what it read: a caller checks after its own notice of a change to
// the state's folder, and the hold's notice of that change can arrive later
// (decision_held.go).
func (p *DecisionPolicy) CheckState(ctx context.Context) error {
	p.held.drop()
	_, _, e := p.readDecisionContext(ctx)
	return e
}

func (p *DecisionPolicy) readDecisionContext(ctx context.Context) (decisionFile, string, error) {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return decisionFile{}, "", errDecisionPolicyClosing
	}
	defer finish()
	return p.readDecisionAdmitted(ctx)
}

// readDecisionAdmitted reads the state within the existing deadline and
// DecisionReadBudget. Its caller owns a read or work admission.
func (p *DecisionPolicy) readDecisionAdmitted(ctx context.Context) (file decisionFile, revision string, failure error) {
	defer func() {
		if failure != nil && ctx.Value(unloggedReadKey{}) == nil {
			p.logUnavailable("read", failure)
		}
	}()
	// A pin flight's own reads take no deadline; every other read keeps its
	// step's budget.
	if ctx.Value(pinFlightKey{}) == nil {
		var cancel context.CancelFunc
		ctx, cancel = budget.Within(ctx, DecisionReadBudget, DecisionReadBudget)
		defer cancel()
	}
	data, e := p.readDecisionHeld(ctx)
	if e != nil {
		return decisionFile{}, "", e
	}
	definitionDigest := p.Definitions.DefinitionDigest()
	if f, revision, ok := p.decoded.get(data, definitionDigest); ok {
		return f, revision, nil
	}
	aliased := storedShortNames(data)
	f, e := p.decodeDecision(data)
	if e != nil {
		return f, "", e
	}
	revision = p.revision(f)
	p.decoded.put(data, f, revision, definitionDigest, aliased)
	return f, revision, nil
}

func (p *DecisionPolicy) logUnavailable(stage string, err error) {
	if p != nil && p.Logger != nil {
		p.Logger.Warn("rights decision unavailable", "stage", stage, "error", err)
	}
}

// readDecisionHeld returns the held bytes while the hold reports no change,
// and otherwise checks and reads the file within ctx (decision_held.go).
func (p *DecisionPolicy) readDecisionHeld(ctx context.Context) ([]byte, error) {
	if data, ok := p.held.take(); ok {
		return data, nil
	}
	if e := p.regular(); e != nil {
		return nil, e
	}
	gen := p.held.begin(p.path)
	data, e := p.readDecisionBytes(ctx)
	if e == nil {
		p.held.keep(gen, data)
	}
	return data, e
}

// readDecisionBytes reads the policy file within ctx. The first read retries a
// refused open for at most DecisionDeniedRetry. Access denied ends the read
// there; a sharing violation, a writer holding the file, retries until ctx ends.
func (p *DecisionPolicy) readDecisionBytes(ctx context.Context) ([]byte, error) {
	first, cancel := context.WithTimeout(ctx, DecisionDeniedRetry)
	data, e := cas.ReadLimitContext(first, p.path, unboundedState)
	shortened := first.Err() != nil
	cancel()
	// The short bound is for a denied open; a read it cut off reads again
	// within the caller's budget.
	cutOff := shortened && errors.Is(e, context.DeadlineExceeded) && !errors.Is(e, cas.ErrRefused)
	if (cutOff || errors.Is(e, cas.ErrRefused) && !errors.Is(e, os.ErrPermission)) && ctx.Err() == nil {
		data, e = cas.ReadLimitContext(ctx, p.path, unboundedState)
	}
	if e == nil && data == nil && p.StateRequired {
		return nil, ErrDecisionStateMissing
	}
	return data, e
}

// decodedState is the last decision state a read decoded, reused while the
// bytes and the definition digest stay the same. Decoding reads no filesystem
// except to resolve a stored spelling shaped like a short alias; a state with
// such a spelling is reused for at most StoredKeyReuse, as often as a stored
// program's file identity is read again. Catalogue
// replacement before Serve changes validation and the effective revision.
// Readers never change a decoded state.
type decodedState struct {
	mu               sync.Mutex
	data             []byte
	f                decisionFile
	revision         string
	definitionDigest string
	read             time.Time
	aliased          bool
	decodes          int
}

func (c *decodedState) get(data []byte, definitionDigest string) (decisionFile, string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if data == nil || c.data == nil || c.definitionDigest != definitionDigest || c.aliased && time.Since(c.read) >= StoredKeyReuse || !bytes.Equal(c.data, data) {
		return decisionFile{}, "", false
	}
	return c.f, c.revision, true
}

// reset forgets the last decoded state, so the next read computes its revision
// under the current configuration.
func (c *decodedState) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = nil
}

func (c *decodedState) put(data []byte, f decisionFile, revision, definitionDigest string, aliased bool) {
	if data == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data, c.f, c.revision, c.definitionDigest, c.read, c.aliased = data, f, revision, definitionDigest, time.Now(), aliased
	c.decodes++
}

// storedShortNames reports whether the state's bytes may hold a program
// spelling shaped like a short (8.3) alias: a tilde followed by a digit. It
// errs towards true, which only shortens reuse.
func storedShortNames(data []byte) bool {
	for i := 0; i+1 < len(data); i++ {
		if data[i] == '~' && data[i+1] >= '0' && data[i+1] <= '9' {
			return true
		}
	}
	return false
}

// change runs edit as one locked change of the state file.
func (p *DecisionPolicy) change(edit func([]byte) ([]byte, error)) error {
	return p.changeContext(context.Background(), edit)
}

// ErrDecisionWrittenOutsideLock reports a state file that changed between the
// edit's read and its write under cas's lock. Every writer of the state is a
// DecisionPolicy edit under that lock (ruling 49.2), so the change came from
// a program that wrote or removed the file without it.
var ErrDecisionWrittenOutsideLock = errors.New("rights: the decision state was written or removed outside cas's lock by a program other than OA's rights policy")

var errDecisionPolicyClosing = errors.New("rights: the decision policy is closing")

func (p *DecisionPolicy) changeContext(ctx context.Context, edit func([]byte) ([]byte, error)) error {
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return err
	}
	defer work.finish()
	return work.save(ctx, edit)
}

// changeAdmitted runs edit once under the CAS lock with ctx bounding the lock
// wait. Its caller holds work admission through the save and report. Audit
// and removal receipts precede the save, and observers run after unlock.
func (p *DecisionPolicy) changeAdmitted(ctx context.Context, edit func([]byte) ([]byte, error)) (err error) {
	var outcome decisionSaveOutcome
	defer func() {
		if outcome == decisionSaveUnclear {
			reportErr := p.reportChanges()
			if err != nil {
				err = errors.Join(err, reportErr)
			} else if reportErr != nil && p.Logger != nil {
				p.Logger.Warn("rights edit settlement incomplete", "error", reportErr)
			}
		}
	}()
	if err := p.saveContext(ctx, edit, &outcome); err != nil {
		return err
	}
	return p.reportChanges()
}

// saveContext owns the Rights CAS and its existing audit and receipt order.
// It records the CAS outcome before attaching Rights' public error context.
func (p *DecisionPolicy) saveContext(ctx context.Context, edit func([]byte) ([]byte, error), outcome *decisionSaveOutcome) error {
	proposed := false
	defer func() {
		// If execution panicked after returning changed bytes to CAS, the
		// caller still owns an unclear result and the panic continues.
		if proposed && *outcome == decisionSavePending {
			*outcome = decisionSaveUnclear
		}
	}()
	checked := p.checkedChange(edit)
	change := cas.ChangeLimitContext
	if p.changeState != nil {
		change = p.changeState
	}
	err := change(ctx, p.path, unboundedState, func(data []byte) ([]byte, error) {
		if data == nil && p.StateRequired {
			return nil, ErrDecisionStateMissing
		}
		next, err := checked(data)
		if err != nil || next == nil || bytes.Equal(data, next) {
			return next, err
		}
		next, err = p.audited(ctx, data, next)
		if err != nil {
			return nil, err
		}
		if p.BeforeRemoval != nil {
			if removed := removedPermits(data, next); len(removed) != 0 {
				p.BeforeRemoval(ctx, removed)
			}
		}
		proposed = true
		return next, nil
	})
	// The state may have changed whatever the outcome.
	p.held.drop()
	*outcome = classifyDecisionSave(proposed, err)
	if errors.Is(err, cas.ErrMoved) {
		err = fmt.Errorf("%w: %s: %w", ErrDecisionWrittenOutsideLock, p.path, err)
	}
	return err
}

// Every writer validates the complete resulting state before the shared CAS
// commits. Legacy writers also preserve the combined typed/legacy limits.
func (p *DecisionPolicy) checkedChange(edit func([]byte) ([]byte, error)) func([]byte) ([]byte, error) {
	return func(data []byte) ([]byte, error) {
		next, err := edit(data)
		if err != nil || next == nil {
			return next, err
		}
		var stampErr error
		next, stampErr = p.orderChange(data, next)
		if stampErr != nil {
			return nil, stampErr
		}
		decoded, err := p.decodeDecision(next)
		if err != nil {
			return nil, err
		}
		if p.Definitions != nil {
			var prev decisionFile
			if data != nil {
				if prev, err = p.decodeDecision(data); err != nil {
					prev = decisionFile{}
				}
			}
			if err := exclusiveConflict(p.Definitions, prev, decoded); err != nil {
				return nil, err
			}
		}
		return next, nil
	}
}

// ruleChange is one edit of an exact rule. A nil permit revokes.
type ruleChange struct {
	permit      *bool
	by          wire.Subject
	at          time.Time
	ttl         time.Duration
	why         string
	missing     error
	questionID  string
	hostBinding string
	connect     string
	connectSlot uint8
	// family is the resource prefix whose other rules of the subject and
	// action this change removes; "" removes none.
	family string
	// repeat marks the runtime's own write: one that leaves the live rule's
	// answer unchanged writes nothing.
	repeat bool
}

func (p *DecisionPolicy) editDecision(subject wire.Subject, action, resource string, permit *bool) error {
	work := p.lifetime.beginWork()
	if work == nil {
		return errDecisionPolicyClosing
	}
	defer work.finish()
	// A revoke names the stored rule as it is; only a written rule must have a
	// spelling that can still match once its file appears.
	normalize := NormalizeDecisionSubject
	if permit != nil {
		normalize = writableSubject
	}
	s, e := normalize(subject)
	if errors.Is(e, ErrUnresolvedShortName) {
		return e
	}
	if e != nil || !ValidDecisionQuery(action, resource) {
		return errors.New("rights: invalid exact rule")
	}
	if permit != nil && *permit {
		if _, e := p.prepareMetaOperation(context.Background(), action, resource); e != nil {
			return e
		}
	}
	if e = p.refuseHolder(s, action, resource, permit); e != nil {
		return e
	}
	permitGuard, e := p.prepareLegacyPermit(context.Background(), s, action, resource, permit)
	if e != nil {
		return e
	}
	if e = p.regular(); e != nil {
		return e
	}
	change := ruleChange{permit: permit, by: p.native, at: p.now()}
	return p.changeAdmitted(context.Background(), func(data []byte) ([]byte, error) {
		if e := permitGuard(); e != nil {
			return nil, e
		}
		if e := p.refuseHolder(s, action, resource, permit); e != nil {
			return nil, e
		}
		f, e := p.decodeDecision(data)
		if e != nil {
			return nil, e
		}
		if !slices.Contains(p.catalogue(f), action) {
			return nil, ErrUnknownRight
		}
		changed, e := applyDecisionRule(&f, s, action, resource, change)
		if e != nil {
			return nil, e
		}
		if !changed {
			return data, nil
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
}
func (p *DecisionPolicy) Set(subject wire.Subject, action, resource string, permit bool) error {
	return p.editDecision(subject, action, resource, &permit)
}
func (p *DecisionPolicy) Revoke(subject wire.Subject, action, resource string) error {
	return p.editDecision(subject, action, resource, nil)
}

// RegisterAction adds a <owner>/<name> action to the catalogue with the service's
// own subject as registrant. An action already in the catalogue writes nothing.
func (p *DecisionPolicy) RegisterAction(action string) error {
	return p.RegisterActions([]string{action})
}

// ConfigureInstallationActions reserves the runtime's compiled action names
// before it enables revision decisions or shares the policy. Only native
// registration can fill a reserved slot. Return the names that could not be
// reserved: those with invalid names.
func (p *DecisionPolicy) ConfigureInstallationActions(actions []string) (accepted, refused []string) {
	var extra []string
	for _, action := range actions {
		if slices.Contains(accepted, action) || slices.Contains(refused, action) {
			continue
		}
		if !ValidActionName(action) {
			refused = append(refused, action)
			continue
		}
		if !slices.Contains(p.seed, action) {
			extra = append(extra, action)
		}
		accepted = append(accepted, action)
	}
	slices.Sort(extra)
	p.installationActions = extra
	return accepted, refused
}

// RegisterActions registers each action as RegisterAction does, in one edit:
// a runtime registers its whole catalogue with one write. Actions already in
// the catalogue write nothing. An action that would take the file past
// MaxDecisionBytes is refused, and ErrCatalogueFull reports that the
// registration was partial.
func (p *DecisionPolicy) RegisterActions(actions []string) error {
	work := p.lifetime.beginWork()
	if work == nil {
		return errDecisionPolicyClosing
	}
	defer work.finish()
	for _, action := range actions {
		if !ValidActionName(action) {
			return errors.New("rights: invalid action name")
		}
	}
	if e := p.regular(); e != nil {
		return e
	}
	at := stamp(p.now())
	full := false
	err := p.changeAdmitted(context.Background(), func(data []byte) ([]byte, error) {
		f, e := p.decodeDecision(data)
		if e != nil {
			return nil, e
		}
		full = false
		added := false
		size := p.operatorShare(f)
		held := map[string]bool{}
		for _, action := range p.catalogue(f) {
			held[action] = true
		}
		for _, action := range actions {
			if held[action] {
				continue
			}
			entry := registeredAction{Action: action, By: p.native, At: at}
			counted := !p.compiledAction(action)
			if counted && size+actionCost(entry) > MaxDecisionBytes {
				full = true
				continue
			}
			f.Actions = append(f.Actions, entry)
			held[action] = true
			if counted {
				size += actionCost(entry)
			}
			added = true
		}
		if !added {
			if full {
				return nil, ErrCatalogueFull
			}
			return data, nil
		}
		slices.SortFunc(f.Actions, func(a, b registeredAction) int { return strings.Compare(a.Action, b.Action) })
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
	if err == nil && full {
		return ErrCatalogueFull
	}
	return err
}

// Catalogue returns the current seed plus registered actions, sorted.
func (p *DecisionPolicy) Catalogue() ([]string, error) {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return nil, errDecisionPolicyClosing
	}
	defer finish()
	f, _, e := p.readDecisionAdmitted(context.Background())
	if e != nil {
		return nil, e
	}
	return p.catalogue(f), nil
}
func addAction(f *decisionFile, entry registeredAction) {
	i, _ := slices.BinarySearchFunc(f.Actions, entry.Action, func(a registeredAction, action string) int { return strings.Compare(a.Action, action) })
	f.Actions = slices.Insert(f.Actions, i, entry)
}
func (p *DecisionPolicy) Decide(subject wire.Subject, action, resource string) wire.Decision {
	return p.DecideContext(context.Background(), subject, action, resource)
}

// DecideContext is Decide with its state read bounded by ctx as well as
// DecisionReadBudget. A read that does not finish in time is unavailable.
func (p *DecisionPolicy) DecideContext(ctx context.Context, subject wire.Subject, action, resource string) wire.Decision {
	return p.CheckLegacyOperationContext(ctx, subject, wire.LegacyOperationRequest{LegacyAction: action, LegacyResource: resource})
}

// pruneExpired removes every rule at or past its expiry.
func pruneExpired(f *decisionFile, now time.Time) {
	f.Rules = slices.DeleteFunc(f.Rules, func(r decisionRule) bool { return expired(r, now) })
	if len(f.Rules) == 0 {
		f.Rules = nil
	}
	pruneSelectorState(f, now)
}

// applyDecisionRule edits the rule on the target (s, action, resource). Every
// stored rule on that target (sameTarget) is the one rule an edit replaces or
// a revoke removes; a written rule takes the edit's own spelling.
func applyDecisionRule(f *decisionFile, s wire.Subject, action, resource string, change ruleChange) (bool, error) {
	key := ruleKey(decisionRule{Subject: s, Action: action, Resource: resource})
	programs := keyOnce()
	var matches []int
	for i, r := range f.Rules {
		if sameTarget(r, s, action, resource, programs) {
			matches = append(matches, i)
		}
	}
	if change.family != "" && strings.HasPrefix(resource, change.family) {
		kept := f.Rules[:0:0]
		removed := false
		for _, r := range f.Rules {
			if r.Action == action && r.Resource != resource && strings.HasPrefix(r.Resource, change.family) && sameTarget(r, s, action, r.Resource, programs) {
				removed = true
				continue
			}
			kept = append(kept, r)
		}
		if removed {
			f.Rules = kept
			matches = matches[:0]
			for i, r := range f.Rules {
				if sameTarget(r, s, action, resource, programs) {
					matches = append(matches, i)
				}
			}
			if change.permit == nil && len(matches) == 0 {
				pruneExpired(f, change.at)
				return true, nil
			}
		}
	}
	others := func() []decisionRule {
		return slices.DeleteFunc(slices.Clone(f.Rules), func(r decisionRule) bool { return sameTarget(r, s, action, resource, programs) })
	}
	// A revoke that names a path a publisher subject took over also removes
	// that subject's rule on the target (RIGHTS-A8).
	if bound, ok := publisherBound(*f, s); change.permit == nil && ok && !IsMetaRule(action, resource) {
		named := func(r decisionRule) bool {
			return sameTarget(r, s, action, resource, programs) || sameTarget(r, bound, action, resource, programs)
		}
		matches = matches[:0]
		for i, r := range f.Rules {
			if named(r) {
				matches = append(matches, i)
			}
		}
		others = func() []decisionRule { return slices.DeleteFunc(slices.Clone(f.Rules), named) }
	}
	if change.permit == nil {
		if len(matches) == 0 {
			return false, change.missing
		}
		f.Rules = others()
		pruneExpired(f, change.at)
		return true, nil
	}
	r := decisionRule{Subject: s, Action: action, Resource: resource, Permit: *change.permit, SetBy: change.by, SetAt: stamp(change.at),
		Why: change.why, QuestionID: change.questionID, HostBinding: change.hostBinding, Connect: change.connect, ConnectSlot: change.connectSlot}
	if change.ttl > 0 {
		r.Expires = stamp(change.at.Add(change.ttl))
	}
	if len(matches) == 1 {
		// Every applied edit writes its setter, time and reason, also when
		// the answer is unchanged, and replaces the rule whole.
		old := f.Rules[matches[0]]
		if old.Permit == r.Permit && old.HostBinding == r.HostBinding && !expired(old, change.at) {
			if change.repeat {
				return false, nil
			}
		}
		f.Rules[matches[0]] = r
	} else {
		f.Rules = others()
		pruneExpired(f, change.at)
		if len(f.Rules)+len(f.SelectorRules) >= MaxDecisionRules {
			return false, errors.New("rights: rule capacity reached")
		}
		f.Rules = append(f.Rules, r)
	}
	pruneKeep(f, key, change.at)
	slices.SortFunc(f.Rules, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
	return true, nil
}

// pruneKeep removes expired rules other than the rule just written.
func pruneKeep(f *decisionFile, key string, now time.Time) {
	f.Rules = slices.DeleteFunc(f.Rules, func(r decisionRule) bool { return ruleKey(r) != key && expired(r, now) })
	pruneSelectorState(f, now)
}
