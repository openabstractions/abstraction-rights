package authorization

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/client"
)

// ownConnection is an operator client whose every call dials a connection of
// its own, off the process's shared channel.
func ownConnection(endpoint string) *client.Operator {
	return client.NewOperatorWithTransport(listen.FrameClient{Endpoint: endpoint,
		Dialer: func(context.Context, string) (net.Conn, error) { return listen.Dial(endpoint) }})
}

// observers waits until the host's policy observation gate holds want waits.
func observers(ctx context.Context, t *testing.T, h *Host, want int, ended <-chan error) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for h.observationGate.Waiting() != want {
		select {
		case e := <-ended:
			t.Fatalf("a wait ended before %d waited: %v", want, e)
		case <-ctx.Done():
			t.Fatalf("%d of %d waits: %v", h.observationGate.Waiting(), want, ctx.Err())
		case <-tick.C:
		}
	}
}

// One program holds as many policy observations as the host has places, each
// on a connection of its own. Each runs through generated dispatch as a
// declared wait and gives its place back while it waits. The Panel's policy
// read on a new connection is answered.
func TestThirtyTwoWaitsLeaveThePanelItsPlace(t *testing.T) {
	p, _ := policy(t)
	h, _, op, endpoint := liveOperator(t, p, func(context.Context, *identity.Peer) error { return nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	initial, err := op.ObservePolicyContext(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	const waits = 32
	ended := make(chan error, waits)
	for range waits {
		app := ownConnection(endpoint)
		go func() {
			page, e := app.ObservePolicyContext(ctx, initial.Next, 30000)
			if e == nil {
				e = &observationEnded{page.Outcome}
			}
			ended <- e
		}()
	}
	observers(ctx, t, h, waits, ended)
	page, err := ownConnection(endpoint).ListPolicyContext(ctx, "", 1)
	if err != nil || page.Outcome != wire.PolicyPageOutcomePage {
		t.Fatal("the Panel's call while 32 waits are held:", page, err)
	}
	if got := h.observationGate.Waiting(); got != waits {
		t.Fatalf("waits ended under the other calls: %d", got)
	}
	cancel()
	for range waits {
		<-ended
	}
}

type observationEnded struct{ outcome wire.PolicyObservationOutcome }

func (e *observationEnded) Error() string { return "observation answered " + e.outcome.String() }

// holdObservations starts n policy observations of this program, each on a
// connection of its own, and returns once all n wait.
func holdObservations(ctx context.Context, t *testing.T, h *Host, endpoint, after string, n int) <-chan error {
	t.Helper()
	ended := make(chan error, n)
	for range n {
		app := ownConnection(endpoint)
		go func() {
			page, e := app.ObservePolicyContext(ctx, after, 30000)
			if e == nil {
				e = &observationEnded{page.Outcome}
			}
			ended <- e
		}()
	}
	observers(ctx, t, h, n, ended)
	return ended
}

// A program holding 64 policy observations, each charged to it, leaves the
// gate open: a second program's observation waits and is answered.
func TestSecondProgramObservesPastTheFirstsThirtyTwo(t *testing.T) {
	p, _ := policy(t)
	h, _, op, endpoint := liveOperator(t, p, func(context.Context, *identity.Peer) error { return nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	initial, err := op.ObservePolicyContext(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	const waits = 64
	ended := holdObservations(ctx, t, h, endpoint, initial.Next, waits)
	cmd := exec.CommandContext(ctx, secondProgram(t), "-test.run=^TestOperatorCallerProcess$")
	cmd.Env = append(os.Environ(), "OA_RIGHTS_OPERATOR="+endpoint, "OA_RIGHTS_OBSERVE_AFTER="+initial.Next, "OA_RIGHTS_OBSERVE_WAIT=1", "OA_RIGHTS_WANT=unchanged")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("second program's observation while %d waits are held: %v %s", waits, e, out)
	}
	if got := h.observationGate.Slots(); got != 0 {
		t.Fatalf("charged waits hold %d gate slots", got)
	}
	cancel()
	for range waits {
		<-ended
	}
}

// secondProgram is a copy of this test binary under another name: another
// program to the host.
func secondProgram(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(t.TempDir(), "second-program.exe")
	if err = os.WriteFile(second, data, 0700); err != nil {
		t.Fatal(err)
	}
	return second
}

// One program's silent connections, before their first byte, are charged to
// that program alone: another program's call to the rights host runs while
// they are open.
func TestSilentConnectionsShutOnlyTheirCaller(t *testing.T) {
	const room = 64
	defer listen.LimitCallerRoom(room)()
	p, _ := policy(t)
	_, _, op, endpoint := liveOperator(t, p, func(context.Context, *identity.Peer) error { return nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	initial, err := op.ObservePolicyContext(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// The silent program's connections past its room are closed unread.
	const silent = 200
	var closed atomic.Int32
	for range silent {
		c, err := listen.Dial(endpoint)
		if err != nil {
			closed.Add(1)
			continue
		}
		defer c.Close()
		go func() {
			var b [1]byte
			if _, err := c.Read(b[:]); err != nil {
				closed.Add(1)
			}
		}()
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for closed.Load() < silent-room {
		select {
		case <-ctx.Done():
			t.Fatalf("%d of the silent program's %d connections past its room of %d were closed", closed.Load(), silent-room, room)
		case <-tick.C:
		}
	}
	cmd := exec.CommandContext(ctx, secondProgram(t), "-test.run=^TestOperatorCallerProcess$")
	cmd.Env = append(os.Environ(), "OA_RIGHTS_OPERATOR="+endpoint, "OA_RIGHTS_OBSERVE_AFTER="+initial.Next, "OA_RIGHTS_OBSERVE_WAIT=1", "OA_RIGHTS_WANT=unchanged")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("another program's call while %d silent connections are open: %v %s", silent, e, out)
	}
}

// holdCopyWaits is one copy's part of TestPressureStopsGrowthAndEndsNoWait:
// it holds n observations, starts one more on each line it reads, and exits
// when its input closes.
func holdCopyWaits(endpoint string, op *client.Operator, hold string) int {
	n, err := strconv.Atoi(hold)
	if err != nil {
		return 7
	}
	own, err := op.ObservePolicyContext(context.Background(), "", 0)
	if err != nil {
		return 6
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	observe := func() {
		//unchecked: the copy's waits end with its input
		go ownConnection(endpoint).ObservePolicyContext(ctx, own.Next, 30000)
	}
	for range n {
		observe()
	}
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		observe()
	}
	return 0
}

// Under memory pressure no caller's charges grow past what they were when it
// began, and no wait is ended. Ten copies of one program, each a program of
// its own to the host, and a large honest holder keep every wait; each
// copy's next wait waits for room. The large holder's call on a new
// connection, as a Free memory call would be, and another program's
// observation run at once; its flood of silent connections stops. When the pressure ends the waiting ones enter.
func TestPressureStopsGrowthAndEndsNoWait(t *testing.T) {
	p, _ := policy(t)
	h, _, op, endpoint := liveOperator(t, p, func(context.Context, *identity.Peer) error { return nil })
	ctx, cancel := context.WithCancel(t.Context())
	if deadline, ok := t.Deadline(); ok {
		// Leave the test time to report which wait stalled.
		ctx, cancel = context.WithDeadline(t.Context(), deadline.Add(-time.Until(deadline)/10))
	}
	defer cancel()
	initial, err := op.ObservePolicyContext(ctx, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	const copies = 10
	share := listen.CallerShare()
	// The gateway: a large honest holder whose answered waits observe again.
	held := max(80, share)
	ended := make(chan error, held)
	var answered atomic.Int32
	for range held {
		gateway := ownConnection(endpoint)
		go func() {
			cursor := initial.Next
			for {
				page, e := gateway.ObservePolicyContext(ctx, cursor, 30000)
				if e == nil && page.Outcome == wire.PolicyObservationOutcomeChanged {
					answered.Add(1)
					cursor = page.Next
					continue
				}
				if e == nil {
					e = &observationEnded{page.Outcome}
				}
				ended <- e
				return
			}
		}()
	}
	observers(ctx, t, h, held, ended)
	inputs := make([]io.WriteCloser, 0, copies)
	defer func() {
		for _, in := range inputs {
			//unchecked: closing a copy's input ends it
			in.Close()
		}
	}()
	for range copies {
		cmd := exec.CommandContext(ctx, secondProgram(t), "-test.run=^TestOperatorCallerProcess$")
		cmd.Env = append(os.Environ(), "OA_RIGHTS_OPERATOR="+endpoint, "OA_RIGHTS_HOLD="+strconv.Itoa(share))
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, in)
		//unchecked: a copy ends with its input or the test
		go cmd.Wait()
	}
	charged := func(want int) {
		t.Helper()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for h.observationGate.Waiting() != want {
			select {
			case <-ctx.Done():
				t.Fatalf("%d waits are charged, want %d", h.observationGate.Waiting(), want)
			case <-tick.C:
			}
		}
	}
	before := held + copies*share
	charged(before)
	endPressure := listen.HoldMemoryPressure()
	pressed := true
	defer func() {
		if pressed {
			endPressure()
		}
	}()
	for _, in := range inputs {
		if _, err := io.WriteString(in, "more\n"); err != nil {
			t.Fatal(err)
		}
	}
	next := make(chan error, 1)
	go func() {
		_, e := ownConnection(endpoint).ObservePolicyContext(ctx, initial.Next, 30000)
		next <- e
	}()
	if _, err := ownConnection(endpoint).ListPolicyContext(ctx, "", 1); err != nil {
		t.Fatalf("the large holder's call on a new connection under pressure: %v", err)
	}
	// Its silent connections stop CallerShare past its level at the start.
	var closed atomic.Int32
	for range 3 * share {
		c, err := listen.Dial(endpoint)
		if err != nil {
			closed.Add(1)
			continue
		}
		defer c.Close()
		go func() {
			var b [1]byte
			if _, err := c.Read(b[:]); err != nil {
				closed.Add(1)
			}
		}()
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for closed.Load() < int32(share) {
		select {
		case <-ctx.Done():
			t.Fatalf("under pressure %d of the large holder's %d silent connections were turned away, want at least %d", closed.Load(), 3*share, share)
		case <-tick.C:
		}
	}
	panel := exec.CommandContext(ctx, secondProgram(t), "-test.run=^TestOperatorCallerProcess$")
	panel.Env = append(os.Environ(), "OA_RIGHTS_OPERATOR="+endpoint, "OA_RIGHTS_OBSERVE_AFTER="+initial.Next, "OA_RIGHTS_OBSERVE_WAIT=1", "OA_RIGHTS_WANT=unchanged")
	if out, e := panel.CombinedOutput(); e != nil {
		t.Fatalf("another program's observation under pressure: %v %s", e, out)
	}
	if got := h.observationGate.Waiting(); got != before {
		t.Fatalf("under pressure %d waits are charged, want the %d held before it", got, before)
	}
	select {
	case e := <-ended:
		t.Fatalf("a held wait ended under pressure: %v", e)
	case e := <-next:
		t.Fatalf("a wait past the room at the pressure's start was answered under it: %v", e)
	default:
	}
	// A change answers every wait. The gateway's answered waits come back at
	// once below its frozen level. The copies' waiting ones enter in the room
	// their answered waits leave, and their stale cursor answers them at once.
	page, err := op.ListPolicyContext(ctx, "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := op.SetRuleContext(ctx, page.Revision, wire.PolicyRule{Subject: nativeSubject(t), Action: action, Resource: "x", Permit: true}); err != nil || applied.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("change: %+v %v", applied, err)
	}
	for answered.Load() < int32(held) {
		select {
		case <-ctx.Done():
			t.Fatalf("%d of the gateway's %d waits were answered", answered.Load(), held)
		case <-tick.C:
		}
	}
	// The program's waits stay at its frozen level. The change frees them
	// all at once, so the wait past the room may take one of those places
	// before a gateway wait comes back; then that gateway wait waits.
	charged(held)
	select {
	case e := <-ended:
		t.Fatalf("a gateway wait ended under pressure: %v", e)
	default:
	}
	endPressure()
	pressed = false
	// Every wait enters when the pressure ends, and the change answers the
	// one past the room.
	select {
	case e := <-next:
		if e != nil {
			t.Fatalf("the wait past the room: %v", e)
		}
	case <-ctx.Done():
		t.Fatal("the wait past the room did not enter when the pressure ended")
	}
	charged(held)
}
