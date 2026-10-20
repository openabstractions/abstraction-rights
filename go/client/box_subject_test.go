package client

import "testing"

// TestARuleMayNameABox: the operator sends a rule about one box or every box
// of an app unchanged (RIGHTS-B1), compares a box only with its own spelling,
// and never takes a box as an actor.
func TestARuleMayNameABox(t *testing.T) {
	for _, program := range []string{"box:opencode/0123456789abcdef", "box:opencode"} {
		s := Subject{Account: "S-1-5-21-1-2-3-1001", Program: program}
		if !validPolicyRule(PolicyRule{Subject: s, Action: "abstraction.asks/question.ask", Resource: "account"}) {
			t.Errorf("a rule about %s was refused", program)
		}
		if normalizeOperatorSubject(s) != s {
			t.Errorf("%s was respelled: %+v", program, normalizeOperatorSubject(s))
		}
		if !samePolicyProgram(program, program) || samePolicyProgram(program, program+"x") {
			t.Errorf("%s does not compare by its spelling", program)
		}
		if validSubject(s) {
			t.Errorf("%s was taken as an actor", program)
		}
	}
	for _, bad := range []string{"box:", "box:Open", "box:opencode/0123", "box:opencode/0123456789ABCDEF"} {
		if validTargetSubject(Subject{Account: "S-1-5-21-1-2-3-1001", Program: bad}) {
			t.Errorf("%q was taken as a box", bad)
		}
	}
	if samePolicyProgram("box:opencode", "box:opencode/0123456789abcdef") {
		t.Error("the app's rule matched one box's spelling")
	}
}
