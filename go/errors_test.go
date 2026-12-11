package rights

import (

	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestRefusalWireCompatibility(t *testing.T) {
	raw, err := json.Marshal(Response{Code: CodeBadToken, Error: "unchanged"})
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	if old.Error != "unchanged" {
		t.Fatal("old client lost error")
	}
	if (Response{}).Err() != nil {
		t.Fatal("success became refusal")
	}
}

func TestRefusalKeepsSentinel(t *testing.T) {
	original := fmt.Errorf("context: %w", ErrBadToken)
	raw, err := json.Marshal(failure(original))
	if err != nil {
		t.Fatal(err)
	}
	var received Response
	if err := json.Unmarshal(raw, &received); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(received.Err(), ErrBadToken) {
		t.Fatalf("identity lost: %v", received.Err())
	}
	if received.Error != original.Error() {
		t.Fatal("legacy text changed")
	}
}

func TestEmptyNativeErrorStillRefusesLegacyClient(t *testing.T) {
	out := failure(errors.New(""))
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	if old.Error == "" || out.Code != CodeInternal {
		t.Fatalf("legacy success: %s", raw)
	}
}
