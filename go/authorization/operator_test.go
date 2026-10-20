package authorization

import (
	"context"
	"errors"
	"fmt"
	cas "github.com/openabstractions/abstraction-cas/go"
	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
	rights "github.com/openabstractions/abstraction-rights/go"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/client"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func liveOperator(t *testing.T, p *rights.DecisionPolicy, authorize AuthorizeOperator) (*Host, *client.Client, *client.Operator, string) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		t.Skip("Program process/path evidence is not implemented on macOS")
	}
	endpoint := listen.Endpoint(fmt.Sprintf("rights-operator-%d-%d", os.Getpid(), serial.Add(1)))
	h, err := Listen(endpoint, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authorize != nil {
		if err = h.EnableOperator(authorize); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- h.Serve(context.Background()) }()
	t.Cleanup(func() {
		h.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("operator failed to drain")
		}
	})
	return h, client.NewWithTransport(listen.FrameClient{Endpoint: endpoint}), client.NewOperatorWithTransport(listen.FrameClient{Endpoint: endpoint}), endpoint
}

func TestOperatorQuietMetaHolderRefusalAndAuthority(t *testing.T) {
	p, _ := policy(t)
	if err := p.RegisterAction(rights.MetaAnswerAction); err != nil {
		t.Fatal(err)
	}
	target := nativeSubject(t)
	target.Program = filepath.Join(t.TempDir(), "own-app.exe")
	if err := os.WriteFile(target.Program, []byte("ordinary"), 0700); err != nil {
		t.Fatal(err)
	}
	var unavailable, denied atomic.Bool
	p.MetaHolder = func(wire.Subject) error {
		if unavailable.Load() {
			return rights.ErrMetaHolderUnavailable
		}
		return rights.ErrMetaHolder
	}
	_, _, op, _ := liveOperator(t, p, func(context.Context, *identity.Peer) error {
		if denied.Load() {
			return ErrOperatorForbidden
		}
		return nil
	})
	for _, enrolled := range []bool{false, true} {
		if enrolled {
			p.MetaHolder = nil
			snapshot, err := p.OperatorSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			permit := true
			got, err := p.ChangeRule(snapshot.Revision, target, rights.MetaAnswerAction, rights.MetaScopeApps, rights.RuleEdit{Permit: &permit, By: nativeSubject(t), TTL: rights.MetaRuleLapse}, func() error { return nil })
			if err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
				t.Fatal(got, err)
			}
			p.MetaHolder = func(wire.Subject) error {
				if unavailable.Load() {
					return rights.ErrMetaHolderUnavailable
				}
				return rights.ErrMetaHolder
			}
		}
		for _, outage := range []bool{false, true} {
			unavailable.Store(outage)
			want := wire.DecisionOutcomeForbidden
			if outage {
				want = wire.DecisionOutcomeUnavailable
			}
			got, err := op.ExplainForContext(context.Background(), target, rights.MetaAnswerAction, rights.MetaScopeApps)
			if err != nil || got.Outcome != want || got.PolicyRevision != "" || got.Source != nil {
				t.Fatal(enrolled, outage, got, err)
			}
		}
	}
	p.RefreshMetaHolder = func(context.Context) error { return errors.New("declaration reload unavailable") }
	if err := p.Set(target, rights.MetaAnswerAction, rights.MetaScopeApps, false); err != nil {
		t.Fatal(err)
	}
	blocked, err := op.ExplainForContext(context.Background(), target, rights.MetaAnswerAction, rights.MetaScopeApps)
	if err != nil || blocked.Outcome != wire.DecisionOutcomeDenied || blocked.Source == nil || *blocked.Source != wire.DecisionSourceOwnRule || blocked.PolicyRevision == "" {
		t.Fatal("native refresh outage masked Block", blocked, err)
	}
	denied.Store(true)
	got, err := op.ExplainForContext(context.Background(), target, rights.MetaAnswerAction, rights.MetaScopeApps)
	if err != nil || got.Outcome != wire.DecisionOutcomeForbidden || got.Source != nil || got.PolicyRevision != "" {
		t.Fatal("operator auth", got, err)
	}
}
func TestOperatorGrantRevokeScopeHistoryAndRestart(t *testing.T) {
	p, path := policy(t)
	subject := nativeSubject(t)
	var all, denied, outage atomic.Bool
	authorize := func(_ context.Context, peer *identity.Peer) error {
		if outage.Load() {
			return errors.New("policy unavailable")
		}
		got, err := enforce.SubjectFromPeer(peer)
		if err != nil {
			return err
		}
		if denied.Load() || (!all.Load() && got != subject) {
			return ErrOperatorForbidden
		}
		return nil
	}
	h, decisions, op, endpoint := liveOperator(t, p, authorize)
	page, err := op.ListPolicyContext(context.Background(), "", 1)
	if err != nil || !page.Complete || len(page.Rules) != 0 {
		t.Fatal(page, err)
	}
	originalRevision := page.Revision
	rule := wire.PolicyRule{Subject: subject, Action: action, Resource: "x", Permit: true}
	applied, err := op.SetRuleContext(context.Background(), page.Revision, rule)
	if err != nil || applied.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(applied, err)
	}
	decision, err := decisions.DecideContext(context.Background(), action, "x")
	if err != nil || decision.Outcome != wire.DecisionOutcomePermitted {
		t.Fatal(decision, err)
	}
	replay, err := op.SetRuleContext(context.Background(), originalRevision, rule)
	if err != nil || replay.Outcome != wire.PolicyEditOutcomeConflict || replay.Revision != applied.Revision || replay.Current == nil || !replay.Current.Permit {
		t.Fatal(replay, err)
	}
	rule.Resource = "y"
	rule.Permit = false
	second, err := op.SetRuleContext(context.Background(), applied.Revision, rule)
	if err != nil || second.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(second, err)
	}
	page, err = op.ListPolicyContext(context.Background(), "", 1)
	if err != nil || page.Next == "" {
		t.Fatal(page, err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "ordinary.exe")
	if err = os.WriteFile(copied, data, 0700); err != nil {
		t.Fatal(err)
	}
	child := func(want string) {
		t.Helper()
		cmd := exec.Command(copied, "-test.run=^TestOperatorCallerProcess$")
		cmd.Env = append(os.Environ(), "OA_RIGHTS_OPERATOR="+endpoint, "OA_RIGHTS_CURSOR="+page.Next, "OA_RIGHTS_REVISION="+page.Revision, "OA_RIGHTS_WANT="+want)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child: %v %s", err, out)
		}
	}
	child("forbidden")
	all.Store(true)
	child("gap")
	all.Store(false)
	denied.Store(true)
	refused, err := op.RevokeRuleContext(context.Background(), page.Revision, subject, action, "x")
	if err != nil || refused.Outcome != wire.PolicyEditOutcomeForbidden {
		t.Fatal(refused, err)
	}
	denied.Store(false)
	outage.Store(true)
	unavailable, err := op.ListPolicyContext(context.Background(), "", 1)
	if err != nil || unavailable.Outcome != wire.PolicyPageOutcomeUnavailable {
		t.Fatal(unavailable, err)
	}
	outage.Store(false)
	if d, _ := decisions.DecideContext(context.Background(), action, "x"); d.Outcome != wire.DecisionOutcomePermitted {
		t.Fatal("denied operator changed rule", d)
	}
	revoked, err := op.RevokeRuleContext(context.Background(), page.Revision, subject, action, "x")
	if err != nil || revoked.Outcome != wire.PolicyEditOutcomeApplied || revoked.Current != nil {
		t.Fatal(revoked, err)
	}
	if d, _ := decisions.DecideContext(context.Background(), action, "x"); d.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatal("revocation stale", d)
	}
	gap, err := op.ListPolicyContext(context.Background(), page.Next, 1)
	if err != nil || gap.Outcome != wire.PolicyPageOutcomeGap {
		t.Fatal(gap, err)
	}
	h.Close()
	reopened, err := rights.LoadDecisionPolicy(path, []string{action})
	if err != nil {
		t.Fatal(err)
	}
	_, _, fresh, _ := liveOperator(t, reopened, authorize)
	restarted, err := fresh.ListPolicyContext(context.Background(), "", 64)
	if err != nil || restarted.Revision != revoked.Revision {
		t.Fatal("durable revision changed", restarted, err)
	}
	gap, err = fresh.ListPolicyContext(context.Background(), page.Next, 1)
	if err != nil || gap.Outcome != wire.PolicyPageOutcomeGap {
		t.Fatal(gap, err)
	}
}
func TestOperatorCallerProcess(t *testing.T) {
	endpoint := os.Getenv("OA_RIGHTS_OPERATOR")
	if endpoint == "" {
		return
	}
	op := client.NewOperatorWithTransport(listen.FrameClient{Endpoint: endpoint})
	if after := os.Getenv("OA_RIGHTS_OBSERVE_AFTER"); after != "" {
		page, err := op.ObservePolicyContext(context.Background(), after, 0)
		if err != nil || page.Outcome.String() != os.Getenv("OA_RIGHTS_WANT") || page.Revision != "" {
			os.Exit(5)
		}
		os.Exit(0)
	}
	page, err := op.ListPolicyContext(context.Background(), os.Getenv("OA_RIGHTS_CURSOR"), 1)
	if err != nil || page.Outcome.String() != os.Getenv("OA_RIGHTS_WANT") {
		os.Exit(3)
	}
	if page.Outcome == wire.PolicyPageOutcomeForbidden {
		r, err := op.SetRuleContext(context.Background(), os.Getenv("OA_RIGHTS_REVISION"), wire.PolicyRule{Subject: nativeSubject(t), Action: action, Resource: "x", Permit: true})
		if err != nil || r.Outcome != wire.PolicyEditOutcomeForbidden {
			os.Exit(4)
		}
	}
	os.Exit(0)
}
func TestOperatorCancelledEditAndWireBounds(t *testing.T) {
	p, path := policy(t)
	subject := nativeSubject(t)
	entered := make(chan context.Context, 1)
	h, _, op, endpoint := liveOperator(t, p, func(ctx context.Context, _ *identity.Peer) error {
		select {
		case entered <- ctx:
		default:
		}
		return nil
	})
	initial, err := op.ListPolicyContext(context.Background(), "", 1)
	if err != nil {
		t.Fatal(err)
	}
	for len(entered) > 0 {
		<-entered
	}
	locked, release := make(chan struct{}), make(chan struct{})
	lockDone := make(chan error, 1)
	go func() {
		lockDone <- cas.ChangeLimit(path, rights.MaxDecisionBytes, func(data []byte) ([]byte, error) { close(locked); <-release; return data, nil })
	}()
	<-locked
	released := false
	defer func() {
		if !released {
			close(release)
			<-lockDone
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := op.SetRuleContext(ctx, initial.Revision, wire.PolicyRule{Subject: subject, Action: action, Resource: "x", Permit: true})
		done <- err
	}()
	var serverCall context.Context
	select {
	case serverCall = <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("edit not admitted")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	case <-time.After(2 * time.Second):
		t.Error("cancel did not stop wait")
	}
	// Client cancellation can return before the server observes the closed
	// connection. Keep the CAS lock held until the admitted call is canceled.
	select {
	case <-serverCall.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe cancellation")
	}
	close(release)
	released = true
	if err := <-lockDone; err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(h.slots) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("cancel retained call")
		}
		runtime.Gosched()
	}
	if d := p.Decide(subject, action, "x"); d.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatal("canceled wait granted", d)
	}
	wireClient := wire.NewAuthorizationOperatorClient(listen.FrameClient{Endpoint: endpoint, Timeout: time.Second, MaxFrame: MaxFrameBytes})
	for _, n := range []int64{0, 65} {
		v, err := wireClient.ListPolicy("", n)
		if err != nil || v.Outcome != wire.PolicyPageOutcomeInvalid {
			t.Fatal(v, err)
		}
	}
	v, err := wireClient.ListPolicy(strings.Repeat("x", 257), 1)
	if err != nil || v.Outcome != wire.PolicyPageOutcomeInvalid {
		t.Fatal(v, err)
	}
	result, err := wireClient.SetRule(strings.Repeat("x", 129), wire.PolicyRule{Subject: subject, Action: action, Resource: "x", Permit: true})
	if err != nil || result.Outcome != wire.PolicyEditOutcomeInvalid {
		t.Fatal(result, err)
	}
}
func TestOperatorUnconfiguredRefuses(t *testing.T) {
	p, _ := policy(t)
	h, _, op, _ := liveOperator(t, p, nil)
	v, err := op.ListPolicyContext(context.Background(), "", 1)
	if err != nil || v.Outcome != wire.PolicyPageOutcomeForbidden || h.OperatorAvailable() {
		t.Fatal(v, err)
	}
}

func TestOperatorLegacyLockBudgetAndLongObservation(t *testing.T) {
	p, path := policy(t)
	entered := make(chan context.Context, 32)
	h, _, _, endpoint := liveOperator(t, p, func(ctx context.Context, _ *identity.Peer) error {
		select {
		case entered <- ctx:
		default:
		}
		return nil
	})
	op := client.NewOperatorWithTransport(listen.FrameClient{Endpoint: endpoint, Timeout: 35 * time.Second})
	initial, err := op.ObservePolicyContext(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for len(entered) > 0 {
		<-entered
	}
	longCtx, cancelLong := context.WithCancel(context.Background())
	defer cancelLong()
	longDone := make(chan error, 1)
	go func() { _, e := op.ObservePolicyContext(longCtx, initial.Next, 30000); longDone <- e }()
	waitPolicyObservers(t, h, 1)
	locked, release := make(chan struct{}), make(chan struct{})
	lockDone := make(chan error, 1)
	go func() {
		lockDone <- cas.ChangeLimit(path, rights.MaxDecisionBytes, func(data []byte) ([]byte, error) { close(locked); <-release; return data, nil })
	}()
	<-locked
	released := false
	defer func() {
		if !released {
			close(release)
			<-lockDone
		}
	}()
	editDone := make(chan error, 1)
	subject := nativeSubject(t)
	go func() {
		_, e := op.SetRuleContext(context.Background(), initial.Revision, wire.PolicyRule{Subject: subject, Action: action, Resource: "late", Permit: true})
		editDone <- e
	}()
	var legacyCall context.Context
	for legacyCall == nil {
		select {
		case call := <-entered:
			deadline, ok := call.Deadline()
			if !ok {
				t.Fatal("missing call deadline")
			}
			if time.Until(deadline) <= 5*time.Second {
				legacyCall = call
			} else if time.Until(deadline) < 30*time.Second {
				t.Fatal("observation lost its long context")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("legacy edit did not enter")
		}
	}
	select {
	case <-legacyCall.Done():
	case <-time.After(6 * time.Second):
		t.Fatal("legacy five-second budget extended")
	}
	select {
	case e := <-longDone:
		t.Fatal("long observation inherited legacy deadline", e)
	case <-time.After(100 * time.Millisecond):
	}
	if h.observationGate.Waiting() != 1 {
		t.Fatal("long observation ended at legacy deadline")
	}
	close(release)
	released = true
	if e := <-lockDone; e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-editDone:
		if e == nil {
			t.Fatal("expired legacy edit returned success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("legacy edit did not settle")
	}
	snapshot, err := p.OperatorSnapshot()
	if err != nil || snapshot.Revision != initial.Revision || len(snapshot.Rules) != 0 {
		t.Fatal("expired edit committed", snapshot, err)
	}
	cancelLong()
	select {
	case e := <-longDone:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("long observation did not cancel")
	}
	waitPolicyObservers(t, h, 0)
}

type measuredPolicyTransport struct {
	listen.FrameClient
	replyBytes int
}

func (m *measuredPolicyTransport) ExchangeFrame(frame []byte) ([]byte, error) {
	reply, err := m.FrameClient.ExchangeFrame(frame)
	m.replyBytes = len(reply)
	return reply, err
}
func TestOperatorPolicyCatalogueAndLargeRulesStayBounded(t *testing.T) {
	catalog := make([]string, 64)
	for i := range catalog {
		catalog[i] = fmt.Sprintf("%03d", i) + strings.Repeat("a", 125)
	}
	p, err := rights.LoadDecisionPolicy(filepath.Join(t.TempDir(), "policy.json"), catalog)
	if err != nil {
		t.Fatal(err)
	}
	subject := nativeSubject(t)
	subject.Program = filepath.Join(filepath.VolumeName(subject.Program)+string(os.PathSeparator), strings.Repeat("p", 3900))
	for i := 0; i < 64; i++ {
		if err = p.Set(subject, catalog[0], fmt.Sprintf("%03d", i)+strings.Repeat("r", 1021), true); err != nil {
			t.Fatal(err)
		}
	}
	_, _, _, endpoint := liveOperator(t, p, func(context.Context, *identity.Peer) error { return nil })
	transport := &measuredPolicyTransport{FrameClient: listen.FrameClient{Endpoint: endpoint, Timeout: 5 * time.Second, MaxFrame: MaxFrameBytes}}
	c := wire.NewAuthorizationOperatorClient(transport)
	cursor := ""
	seen := 0
	for pages := 0; pages < 4; pages++ {
		page, err := c.ListPolicy(cursor, 64)
		if err != nil || page.Outcome != wire.PolicyPageOutcomePage || len(page.Catalog) != 64 || len(page.Rules) == 0 || len(page.Rules) > 64 || transport.replyBytes > 256<<10 {
			t.Fatal("policy budget", page.Outcome, len(page.Rules), transport.replyBytes, err)
		}
		seen += len(page.Rules)
		if page.Complete {
			if seen != 64 {
				t.Fatal("lost rules", seen)
			}
			return
		}
		cursor = page.Next
	}
	t.Fatal("bounded traversal did not finish")
}

func TestOperatorPolicyPageKeepsItsLegacyCatalogueWhenSeedGrows(t *testing.T) {
	const oldSeed = "example/seed"
	const newSeed = "example/new-seed"
	path := filepath.Join(t.TempDir(), "policy.json")
	before, err := rights.LoadDecisionPolicy(path, []string{oldSeed})
	if err != nil {
		t.Fatal(err)
	}
	actions := make([]string, rights.MaxDecisionActions-1)
	for i := range actions {
		actions[i] = fmt.Sprintf("example/app%02d", i)
	}
	if err := before.RegisterActions(actions); err != nil {
		t.Fatal(err)
	}
	subject := nativeSubject(t)
	hidden := actions[len(actions)-1]
	if err := before.Set(subject, hidden, "account", false); err != nil {
		t.Fatal(err)
	}

	upgraded, err := rights.LoadDecisionPolicy(path, []string{oldSeed, newSeed})
	if err != nil {
		t.Fatal(err)
	}
	if err := upgraded.Set(subject, newSeed, "account", true); err != nil {
		t.Fatal(err)
	}
	_, current, operator, _ := liveOperator(t, upgraded, func(context.Context, *identity.Peer) error { return nil })
	page, err := operator.ListPolicyContext(t.Context(), "", 64)
	if err != nil || page.Outcome != wire.PolicyPageOutcomePage || !page.Complete || len(page.Catalog) != 64 ||
		!slices.Contains(page.Catalog, oldSeed) || !slices.Contains(page.Catalog, newSeed) || slices.Contains(page.Catalog, hidden) {
		t.Fatalf("legacy client could not read the bounded catalogue: %+v (%v)", page, err)
	}
	if len(page.Rules) != 1 || page.Rules[0].Action != newSeed || !page.Rules[0].Permit {
		t.Fatalf("legacy rules did not match their page catalogue: %+v", page.Rules)
	}
	got, err := current.DecideContext(t.Context(), hidden, "account")
	if err != nil || got.Outcome != wire.DecisionOutcomeDenied {
		t.Fatalf("the omitted Block no longer decides: %+v (%v)", got, err)
	}
}
