package handlers

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

func TestAnUnroutableModelIsCountedAsARefusal(t *testing.T) {
	const model = "claude-nothing-serves-this"
	before := registry.UnknownModelRefusals.Recent(time.Now()).Count
	if _, _, errMsg := (&BaseAPIHandler{}).getRequestDetails(model); errMsg == nil {
		t.Fatal("an unroutable model was accepted")
	}
	got := registry.UnknownModelRefusals.Recent(time.Now())
	if got.Count != before+1 || got.Model != model {
		t.Fatalf("refusals = %+v, want one more than %d naming %s", got, before, model)
	}
}
