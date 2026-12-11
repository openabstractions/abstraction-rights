package rights

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// TestABoxNamesNoFileTarget: a target whose preparation reads the file it
// names is refused to a box before the preparation runs, in a batch check's
// selection and in a permission effect; a caller outside a box prepares it
// as before (box admission ruling of 2026-11-23, §3).
func TestABoxNamesNoFileTarget(t *testing.T) {
	base, err := NewDefinitionCatalog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	valid := func(raw []byte) bool {
		var value string
		return json.Unmarshal(raw, &value) == nil && boundedDecisionString(value, 1024)
	}
	prepared := 0
	profile := LegacyExactResourceProfile
	definition := wire.PermissionDefinition{Action: selectorUse, OwnerContract: "example.service/user@2", Operations: []string{"example.service/user@2#Use"}, ResourceProfile: profile, ResourceType: "string", EnforcedBy: []string{"example.service/user@2"}, Disclosure: "Use target", Lifecycle: "Target registration", FirstUse: wire.PermissionFirstUseNone, Served: true}
	catalog, err := base.WithSelectors([]wire.SelectorPermissionDefinition{{Definition: definition, Label: "Use", Collection: "example.targets", RequestType: "string", SupportedSelectors: []wire.ResourceSelectorKind{wire.ResourceSelectorKindOne}}},
		map[string]ResourceProfile{profile: {ReadsLocalFiles: true, Prepare: func(raw []byte) ([]byte, error) {
			prepared++
			if !valid(raw) {
				return nil, errors.New("invalid")
			}
			return bytes.Clone(raw), nil
		}, Validate: valid, Equal: bytes.Equal}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := wire.PermissionKey{Action: selectorUse, ResourceProfile: profile}
	selection := wire.PermissionSelection{Permission: key, Selector: wire.ResourceSelector{Kind: wire.ResourceSelectorKindOne, Target: []byte(`"C:\\Users\\p\\Private\\x.exe"`)}}
	box := wire.Subject{Account: "S-1-5-21-1-2-3-1001", Program: "box:node-app/0123456789abcdef"}
	if _, err := catalog.PrepareSelectionFor(box, selection); !errors.Is(err, ErrBoxedFileTarget) || prepared != 0 {
		t.Fatalf("a box's file target: %v, prepared %d times", err, prepared)
	}
	if _, err := catalog.PreparePermissionEffect(box, []wire.PermissionSelection{selection}, "", nil); !errors.Is(err, ErrBoxedFileTarget) || prepared != 0 {
		t.Fatalf("a box's permission effect: %v, prepared %d times", err, prepared)
	}
	app := wire.Subject{Account: box.Account, Program: `C:\Tools\app.exe`}
	if _, err := catalog.PrepareSelectionFor(app, selection); err != nil || prepared != 1 {
		t.Fatalf("an app outside a box: %v, prepared %d times", err, prepared)
	}
}
