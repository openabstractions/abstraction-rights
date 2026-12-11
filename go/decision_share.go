package rights

import (
	"encoding/json"
	"math"
	"slices"
)

// unboundedState is the read and write limit of the decision file. The file
// belongs to the runtime alone; each list's count and field bounds, checked
// while decoding, and the read budget bound it.
const unboundedState = math.MaxInt64 - 1

// operatorShare is the encoded size of the actions and descriptions that a
// registrant other than the runtime's native subject stored.
func (p *DecisionPolicy) operatorShare(f decisionFile) int {
	size := 0
	for _, a := range f.Actions {
		if a.By != p.native || !p.compiledAction(a.Action) {
			raw, _ := json.Marshal(a)
			size += len(raw) + 1
		}
	}
	for _, d := range f.Descriptions {
		raw, _ := json.Marshal(d)
		size += len(raw) + 1
	}
	return size
}

// shareFits reports whether the operator share stays within MaxDecisionBytes
// after growing by extra bytes.
func (p *DecisionPolicy) shareFits(f decisionFile, extra int) bool {
	return p.operatorShare(f)+extra <= MaxDecisionBytes
}

// compiledAction reports an action of the runtime's seed or installation list.
func (p *DecisionPolicy) compiledAction(action string) bool {
	return slices.Contains(p.seed, action) || slices.Contains(p.installationActions, action)
}
