package rights

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

// Publisher subjects (RIGHTS-A8, ruling SIGNER-PINNED-GRANTS-AUDIT, owner
// decision 2026-11-23 item 1). A signed application's rules name
// publisher:<publisher>/<product> (identity ID-G1), so the person's answers
// follow the publisher across updates that replace or move the program. An
// unsigned program, a program that runs foreign code, a catalog-signed or
// operating-system program and OA's own programs keep their path subjects.
//
// The decision keeps the caller's path subject for everything about the
// caller (account defaults, the elevated-callers default, meta-rule
// holders). Only the lookup of the caller's own rules and Blocks uses the
// rule subject ruleSubject gives.

// publisherSubject reports a subject whose program is a publisher subject.
func publisherSubject(s wire.Subject) bool {
	return identity.IsPublisherSubject(s.Program) && identity.ValidPublisherSubject(s.Program)
}

// nativePathSubject reports a subject whose program is a plain absolute
// path: the one kind a publisher subject replaces.
func nativePathSubject(s wire.Subject) bool {
	return filepath.IsAbs(s.Program) && !strings.HasPrefix(s.Program, identity.PackagedProgramPrefix) &&
		!strings.HasPrefix(s.Program, identity.BoxSubjectPrefix) && !identity.IsPublisherSubject(s.Program)
}

// maxRememberedPublishers bounds the proven bindings a policy remembers.
const maxRememberedPublishers = 256

// rememberedPublisher is a publisher a bound peer proved for a path, and
// the path's file stamp (identity.ProgramStamp) when it did.
type rememberedPublisher struct {
	publisher string
	stamp     string
}

// publisherMemory holds the last proven publisher of each path subject. A
// decision that carries no bound peer for its subject, such as a resource
// owner deciding a held lease again after a change, uses it while the file
// at the path is the file the proof saw: same identity, size and change
// time.
type publisherMemory struct {
	mu   sync.Mutex
	byID map[string]rememberedPublisher
}

func publisherKey(s wire.Subject) string { return s.Account + "\x00" + s.Program }

func (m *publisherMemory) remember(s wire.Subject, publisher, stamp string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if stamp == "" {
		delete(m.byID, publisherKey(s))
		return
	}
	if m.byID == nil {
		m.byID = map[string]rememberedPublisher{}
	}
	if _, ok := m.byID[publisherKey(s)]; !ok && len(m.byID) >= maxRememberedPublishers {
		for k := range m.byID {
			delete(m.byID, k)
			break
		}
	}
	m.byID[publisherKey(s)] = rememberedPublisher{publisher: publisher, stamp: stamp}
}

// forgetAll drops every remembered binding.
func (m *publisherMemory) forgetAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byID = nil
}

func (m *publisherMemory) forget(s wire.Subject) {
	m.mu.Lock()
	delete(m.byID, publisherKey(s))
	m.mu.Unlock()
}

func (m *publisherMemory) recall(s wire.Subject, stamp func(string) string) (string, bool) {
	m.mu.Lock()
	r, ok := m.byID[publisherKey(s)]
	m.mu.Unlock()
	if !ok {
		return "", false
	}
	if now := stamp(s.Program); now == "" || now != r.stamp {
		m.forget(s)
		return "", false
	}
	return r.publisher, true
}

// programStamp is identity.ProgramStamp; tests replace it.
var programStamp = identity.ProgramStamp

// ownPublisher reads the publisher of the deciding service's own program
// once. OA's own programs keep their own subjects (ruling C): a peer signed
// by the same publisher names no publisher subject here.
//
// A verdict is kept once read; a verification that could not be performed is
// read again at the next decision.
func (p *DecisionPolicy) ownPublisher() (identity.Publisher, bool) {
	p.ownMu.Lock()
	defer p.ownMu.Unlock()
	if p.ownRead {
		return p.own, p.ownOK
	}
	if p.OwnPublisher != nil {
		p.own, p.ownOK = p.OwnPublisher()
		p.ownRead = true
		return p.own, p.ownOK
	}
	if !filepath.IsAbs(p.native.Program) {
		p.ownRead = true
		return p.own, p.ownOK
	}
	code, proof, err := identity.VerifyFile(p.native.Program, nil)
	if err != nil {
		return identity.Publisher{}, false
	}
	p.own, p.ownOK = identity.PublisherOfCode(code, proof)
	p.ownRead = true
	return p.own, p.ownOK
}

// samePublisher compares the publisher half of two publishers.
func samePublisher(a, b identity.Publisher) bool {
	return a.Organization == b.Organization && a.CommonName == b.CommonName && a.Country == b.Country &&
		a.SerialNumber == b.SerialNumber && a.Jurisdiction == b.Jurisdiction && a.Team == b.Team && a.Dev == b.Dev
}

// peerPublisher is the publisher subject peer proves, false for a peer that
// names none or is signed by OA's own publisher.
func (p *DecisionPolicy) peerPublisher(peer *identity.Peer) (string, bool) {
	subject, ok := identity.PublisherSubjectOf(peer)
	if !ok || p.isOwnPublisher(subject) {
		return "", false
	}
	return subject, true
}

func (p *DecisionPolicy) isOwnPublisher(subject string) bool {
	if own, ok := p.ownPublisher(); ok {
		named, parsed := identity.ParsePublisherSubject(subject)
		return !parsed || samePublisher(named, own)
	}
	return false
}

// publisherFor is the publisher subject of s, a native path subject: the
// one the peer ctx carries proves when it binds s, else the one remembered
// for s while its file is unchanged.
func (p *DecisionPolicy) publisherFor(ctx context.Context, s wire.Subject) (string, bool) {
	if peer := BoundPeer(ctx); peer != nil {
		if bound, err := enforce.SubjectFromPeer(peer); err == nil {
			if n, err := NormalizeDecisionSubject(bound); err == nil && n == s {
				publisher, ok := p.peerPublisher(peer)
				if !ok {
					p.publishers.forget(s)
					return "", false
				}
				p.publishers.remember(s, publisher, programStamp(s.Program))
				return publisher, true
			}
		}
	}
	return p.publishers.recall(s, programStamp)
}

// ruleSubject is the subject whose rules decide for s (RIGHTS-A8). For a
// native path subject with a proven publisher it answers the publisher
// subject when the program lies in an install root of that subject's
// (publisherBinding), or when the path has rules of its own: those convert
// and the path's root joins the subject's roots (adoptPathRules). A Windows
// signature covers the program file alone, not the libraries beside it, so
// a copy of a signed program in another folder keeps its path subject until
// the person answers for it there. A macOS publisher covers its sealed
// bundle wherever it lies. A meta rule stays with the exact program, and
// every other subject is its own rule subject. A conversion that fails
// answers the publisher subject when the program lies in a recorded root,
// whose denies and Blocks then still decide, and the path otherwise. For
// an unclear conversion, the hold uses both subjects and cannot permit.
//
// An unsigned program's path is first checked against its image pin: a
// re-pin removes the earlier image's permits before a
// conversion could move them.
func (p *DecisionPolicy) ruleSubject(ctx context.Context, s wire.Subject, meta bool) ruleSubjectBinding {
	pin := imagePinHolds
	if nativePathSubject(s) && p.deferredNativeDecision(ctx, s) == nil {
		pin = p.imagePinMoved(ctx, s)
	}
	binding := p.publisherRuleSubject(ctx, s, meta)
	binding.imageMoved = pin == imagePinMovedOff && binding.rule == binding.caller
	binding.pinUnsaved = pin == imagePinUnsaved
	return binding
}

func (p *DecisionPolicy) publisherRuleSubject(ctx context.Context, s wire.Subject, meta bool) ruleSubjectBinding {
	binding := ruleSubjectBinding{caller: s, rule: s}
	if p.deferredNativeDecision(ctx, s) != nil {
		binding.preparationNeeded = true
		return binding
	}
	if meta || !nativePathSubject(s) {
		return binding
	}
	publisher, ok := p.publisherFor(ctx, s)
	if !ok {
		f, _, err := p.readDecisionAdmitted(context.WithValue(ctx, unloggedReadKey{}, true))
		if err == nil {
			if bound, found := publisherBound(f, s); found {
				continues, err := p.boundImageContinues(ctx, s, f, bound)
				if err != nil {
					// Not known now: unavailable unless a path Block decides.
					binding.held = true
					return binding
				}
				if continues {
					target := wire.Subject{Account: s.Account, Program: bound.Program}
					binding.publisher, binding.rule = target, target
					return binding
				}
			}
		}
		binding.publisherUnproved = true
		return p.observePublisherHold(binding)
	}
	target := wire.Subject{Account: s.Account, Program: publisher}
	binding.publisher = target
	move := publisherMove{path: s, publisher: target}
	hold := p.publisherReports.holdGeneration(move)
	f, revision, err := p.readDecisionAdmitted(ctx)
	if err != nil {
		if hold != 0 || p.publisherReports.holdGeneration(move) != 0 {
			binding.rule, binding.held = target, true
		}
		return binding
	}
	anchored := installedUnder(f, s, publisher)
	convertible := p.convertible(f, revision, s)
	if !anchored && !convertible {
		if p.publisherReports.noMoveNeeded(move, hold) {
			binding.rule, binding.held = target, true
		}
		return binding
	}
	if convertible || !boundTo(f, s, publisher) {
		held, err := p.adoptPathRules(ctx, s, target)
		if errors.Is(err, errDeferredChangeNeedsPreparation) {
			binding.preparationNeeded = true
			return binding
		}
		if errors.Is(err, errDecisionPolicyClosing) {
			// Use both proven subjects' Blocks without performing the move.
			binding.rule, binding.held, binding.moveStopped = target, true, true
			return binding
		}
		if held {
			binding.rule, binding.held = target, true
			return binding
		}
		if err != nil {
			if anchored {
				binding.rule = target
			}
			return binding
		}
	} else {
		binding.held = p.publisherReports.noMoveNeeded(move, hold)
	}
	binding.rule = target
	return binding
}

// boundImageContinues reports whether an unsigned image running at a path
// bound to a publisher continues under AppContinues: it may then read that
// publisher's rules by its binding. A signer record not read now answers
// its cause.
func (p *DecisionPolicy) boundImageContinues(ctx context.Context, s wire.Subject, f decisionFile, bound wire.Subject) (bool, error) {
	peer := BoundPeer(ctx)
	if peer != nil {
		subject, err := enforce.SubjectFromPeer(peer)
		if err != nil {
			peer = nil
		} else if n, err := NormalizeDecisionSubject(subject); err != nil || n != s {
			peer = nil
		}
	}
	// A publisher's rules need the running process as evidence: the file at
	// the path shows what is on disk, and another image may still run.
	if peer == nil {
		return false, nil
	}
	observed, ok := p.observation(ctx, peer, s.Program)
	if !ok || observed.unavailable {
		return false, nil
	}
	pin, _ := imagePinOf(f, s)
	approved, _, err := p.approvedImage(ctx, f, s, pin)
	if err != nil {
		return false, err
	}
	return AppContinues(AppPlace{Account: s.Account, Program: s.Program}, approved, p.currentAppImage(s, observed)) == AppContinuesAccepted, nil
}

type ruleSubjectKey struct{}

// ruleSubjectBinding is the rule subject withRuleSubject found for caller.
// A hold with rule equal to caller has no currently proven publisher.
type ruleSubjectBinding struct {
	caller, rule      wire.Subject
	publisher         wire.Subject
	held              bool
	moveStopped       bool
	publisherUnproved bool
	preparationNeeded bool
	// imageMoved turns the caller's own permits off: its path is pinned to
	// another image. Its Blocks still decide.
	imageMoved bool
	// pinUnsaved makes the check unavailable: the caller's path needs a
	// first pin that could not be saved.
	pinUnsaved bool
}

// observePublisherHold also runs after the rules read, so an unclear move
// reported during that read can withhold authority from the path.
func (p *DecisionPolicy) observePublisherHold(binding ruleSubjectBinding) ruleSubjectBinding {
	if binding.held {
		return binding
	}
	if binding.publisherUnproved {
		binding.held = p.publisherReports.heldPath(binding.caller)
	} else if binding.publisher.Program != "" {
		move := publisherMove{path: binding.caller, publisher: binding.publisher}
		if p.publisherReports.holdGeneration(move) != 0 {
			binding.rule, binding.held = binding.publisher, true
		}
	}
	return binding
}

// withRuleSubject finds the rule subject of s for one legacy decision and
// carries it in ctx for legacyOperationExplained.
func (p *DecisionPolicy) withRuleSubject(ctx context.Context, s wire.Subject, action, resource string) context.Context {
	binding := p.ruleSubject(ctx, s, IsMetaRule(action, resource))
	if binding == ruleSubjectOf(ctx, s) {
		return ctx
	}
	return context.WithValue(ctx, ruleSubjectKey{}, binding)
}

// ruleSubjectOf is the rule subject ctx carries for s, and s itself when it
// carries none for s.
func ruleSubjectOf(ctx context.Context, s wire.Subject) ruleSubjectBinding {
	if b, ok := ctx.Value(ruleSubjectKey{}).(ruleSubjectBinding); ok && b.caller == s {
		return b
	}
	return ruleSubjectBinding{caller: s, rule: s}
}

// convertible reports whether f holds a rule or typed rule of path that a
// conversion moves: every exact rule but a meta rule, and every typed rule.
func (p *DecisionPolicy) convertible(f decisionFile, revision string, path wire.Subject) bool {
	key := keyOnce()
	for _, r := range f.Rules {
		if !IsMetaRule(r.Action, r.Resource) && sameTarget(decisionRule{Subject: r.Subject}, path, "", "", key) {
			return true
		}
	}
	for _, r := range f.SelectorRules {
		if p.sameSelectorSubject(r, path, revision) {
			return true
		}
	}
	return false
}

// adoptPathRules converts the rules of path to target, a publisher subject,
// in one locked edit: the conversion at the app's next proven connection
// (RIGHTS-A8). A rule target already holds on the same action and resource
// merges with it as two spellings of one target do: a deny wins, and of two
// alike the later edit. Meta rules stay. The audit records the edit with
// the cause "publisher".
func (p *DecisionPolicy) adoptPathRules(ctx context.Context, path, target wire.Subject) (held bool, err error) {
	if p.guardsDeferredChange(ctx) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return false, errDeferredChangeNeedsPreparation
	}
	at := stamp(p.now())
	return p.savePublisherChange(withAuditCause(ctx, AuditCausePublisher), publisherMove{path: path, publisher: target}, func(data []byte) ([]byte, error) {
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		converted := convertPathRules(&f, path, target, p.sameSelectorSubjectNow)
		bound := bindPublisher(&f, path, target.Program, at)
		if !converted && !bound {
			return data, nil
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
}

// sameSelectorSubjectNow compares a typed rule's subject with s outside one
// revision's stored-key reuse.
func (p *DecisionPolicy) sameSelectorSubjectNow(r selectorRule, s wire.Subject) bool {
	return sameTarget(decisionRule{Subject: r.Subject}, s, "", "", keyOnce())
}

// convertPathRules moves f's rules of path to target and merges the result.
func convertPathRules(f *decisionFile, path, target wire.Subject, sameSelector func(selectorRule, wire.Subject) bool) bool {
	changed := false
	key := keyOnce()
	for i, r := range f.Rules {
		if !IsMetaRule(r.Action, r.Resource) && sameTarget(decisionRule{Subject: r.Subject}, path, "", "", key) {
			f.Rules[i].Subject, changed = target, true
		}
	}
	for i, r := range f.SelectorRules {
		if sameSelector(r, path) {
			f.SelectorRules[i].Subject, changed = target, true
		}
	}
	if !changed {
		return false
	}
	f.Rules = mergeConverted(f.Rules)
	f.SelectorRules = mergeSelectorRules(f.SelectorRules)
	return true
}

// mergeConverted keeps one rule per target after a conversion: the later
// edit, which is the person's latest answer, and of two edits at one
// instant the deny. Unlike two spellings of one program (mergeRules), a
// path rule and a publisher rule are two answers given at different times.
func mergeConverted(rules []decisionRule) []decisionRule {
	buckets := map[string][]int{}
	key := keyOnce()
	var out []decisionRule
	for _, r := range rules {
		bucket := r.Subject.Account + "\x00" + r.Action + "\x00" + r.Resource
		merged := false
		for _, i := range buckets[bucket] {
			if sameTarget(out[i], r.Subject, r.Action, r.Resource, key) {
				if r.SetAt > out[i].SetAt || r.SetAt == out[i].SetAt && !r.Permit {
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

// mergeSelectorRules keeps one typed rule per key (selectorRuleKey) after a
// conversion: the later edit, and of two at one instant the deny.
func mergeSelectorRules(rules []selectorRule) []selectorRule {
	byKey := map[string]int{}
	var out []selectorRule
	for _, r := range rules {
		k := selectorRuleKey(r)
		if i, ok := byKey[k]; ok {
			if r.SetAt > out[i].SetAt || r.SetAt == out[i].SetAt && !r.Permit {
				out[i] = r
			}
			continue
		}
		byKey[k] = len(out)
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b selectorRule) int { return strings.Compare(selectorRuleKey(a), selectorRuleKey(b)) })
	if len(out) == 0 {
		return nil
	}
	return out
}

// MaxPublisherBindings bounds the bindings the decision state keeps; the
// oldest leaves first.
const MaxPublisherBindings = 1024

// publisherBinding records one path whose rules a publisher subject took
// over at a proven connection, and the install root that connection gave
// the subject (RIGHTS-A8). A read or revoke naming the path reaches the
// subject's rules through it, and a program of the subject decides by the
// subject's rules while it lies under one of the subject's roots.
type publisherBinding struct {
	Account   string `json:"account"`
	Program   string `json:"program"`
	Publisher string `json:"publisher"`
	Root      string `json:"root"`
	At        string `json:"at"`
}

func bindingKey(b publisherBinding) string { return b.Account + "\x00" + b.Program }

// validPublisherBindings checks the stored bindings: bounded, sorted and
// unique by account and path, each naming an absolute path and root and a
// valid publisher subject.
func validPublisherBindings(bindings []publisherBinding) error {
	if len(bindings) > MaxPublisherBindings {
		return errors.New("rights: publisher binding bound")
	}
	last := ""
	for _, b := range bindings {
		key := bindingKey(b)
		if !boundedDecisionString(b.Account, 128) || !boundedDecisionString(b.Program, 4096) || !filepath.IsAbs(b.Program) ||
			!boundedDecisionString(b.Root, 4096) || !filepath.IsAbs(b.Root) || !identity.ValidPublisherSubject(b.Publisher) ||
			!validStamp(b.At) || key <= last {
			return errors.New("rights: invalid/duplicate publisher binding")
		}
		last = key
	}
	return nil
}

// publisherBound is the publisher subject that took over path's rules, if
// one did.
func publisherBound(f decisionFile, path wire.Subject) (wire.Subject, bool) {
	if !nativePathSubject(path) {
		return wire.Subject{}, false
	}
	for _, b := range f.PublisherBindings {
		if b.Account == path.Account && samePathName(b.Program, path.Program) {
			return wire.Subject{Account: b.Account, Program: b.Publisher}, true
		}
	}
	return wire.Subject{}, false
}

// boundTo reports whether path is bound to publisher.
func boundTo(f decisionFile, path wire.Subject, publisher string) bool {
	bound, ok := publisherBound(f, path)
	return ok && bound.Program == publisher
}

// installedUnder reports whether path lies under an install root of
// publisher for its account. A macOS publisher (a team id) covers its
// sealed bundle anywhere.
func installedUnder(f decisionFile, path wire.Subject, publisher string) bool {
	if named, ok := identity.ParsePublisherSubject(publisher); ok && named.Team != "" {
		return true
	}
	for _, b := range f.PublisherBindings {
		if b.Account == path.Account && b.Publisher == publisher && underRoot(path.Program, b.Root) {
			return true
		}
	}
	return false
}

// bindPublisher records that publisher took over path, with path's install
// root. It reports whether anything changed.
func bindPublisher(f *decisionFile, path wire.Subject, publisher, at string) bool {
	next := publisherBinding{Account: path.Account, Program: path.Program, Publisher: publisher, Root: installRoot(path.Program), At: at}
	for i, b := range f.PublisherBindings {
		if b.Account == path.Account && samePathName(b.Program, path.Program) {
			if b.Publisher == publisher && b.Root == next.Root {
				return false
			}
			f.PublisherBindings[i] = next
			return true
		}
	}
	f.PublisherBindings = append(f.PublisherBindings, next)
	for len(f.PublisherBindings) > MaxPublisherBindings {
		oldest := 0
		for i, b := range f.PublisherBindings {
			if b.At < f.PublisherBindings[oldest].At {
				oldest = i
			}
		}
		f.PublisherBindings = slices.Delete(f.PublisherBindings, oldest, oldest+1)
	}
	slices.SortFunc(f.PublisherBindings, func(a, b publisherBinding) int { return strings.Compare(bindingKey(a), bindingKey(b)) })
	return true
}

// samePathName compares two canonical program paths by name, as the
// platform's file names compare (identity.SamePathName).
func samePathName(a, b string) bool { return a == b || identity.SamePathName(a, b) }

// underRoot reports whether program lies inside root, by canonical name.
func underRoot(program, root string) bool {
	return identity.PathNameWithin(filepath.Clean(program), filepath.Clean(root))
}

// installRoot is the folder a program's updates stay inside: the parent of
// the program's own folder, as with app-1.2.3 version folders, unless that
// parent is a folder many programs share (a drive root, Program Files, the
// per-user application data folders, the profile, its Desktop and
// Downloads, the temporary folder or the Windows directory); the program's
// own folder then.
func installRoot(program string) string {
	folder := filepath.Dir(filepath.Clean(program))
	parent := filepath.Dir(folder)
	if parent == folder || sharedFolder(parent) {
		return folder
	}
	return parent
}

// sharedFolder reports a folder many programs share.
func sharedFolder(folder string) bool {
	if filepath.Dir(folder) == folder {
		return true
	}
	profile := os.Getenv("USERPROFILE")
	if profile == "" {
		profile = os.Getenv("HOME")
	}
	var shared []string
	for _, name := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "LOCALAPPDATA", "APPDATA", "SystemRoot", "TEMP", "TMP", "PUBLIC", "TMPDIR"} {
		if v := os.Getenv(name); v != "" {
			shared = append(shared, v)
		}
	}
	if v := os.Getenv("LOCALAPPDATA"); v != "" {
		shared = append(shared, filepath.Join(v, "Programs"), filepath.Join(v, "Temp"))
	}
	if profile != "" {
		shared = append(shared, profile, filepath.Join(profile, "Desktop"), filepath.Join(profile, "Downloads"), filepath.Join(profile, "Applications"))
	}
	shared = append(shared, "/Applications", "/usr/bin", "/usr/local/bin", "/opt", "/tmp")
	for _, s := range shared {
		if samePathName(filepath.Clean(s), filepath.Clean(folder)) {
			return true
		}
	}
	return false
}
