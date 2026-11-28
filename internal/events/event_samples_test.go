package events

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEventSamples builds an event with every constructor in this package. The cross-module contract test in the
// bastion-rag repository sets BASTION_EVENT_SAMPLES and checks that Tracker handles each one.
func TestEventSamples(t *testing.T) {
	tc := TraceContext{TraceID: "contract-vault", SpanID: "span-1", TenantID: "tenant-a", UserID: "user-1", RequestID: "request-1"}
	samples := map[string][]VaultEvent{
		"EventAnonymized":               {EventAnonymized(tc, "PII", 2, []string{"tokenization"})},
		"EventTransformExecuted":        {EventTransformExecuted(tc, "PII", 2)},
		"EventAccessDenied":             {EventAccessDenied(tc, "PII", "role")},
		"EventHoneyTokenCreated":        {EventHoneyTokenCreated(tc, "HT-0001", "email")},
		"EventHoneyTokenInjected":       {EventHoneyTokenInjected(tc, "HT-0001", "PII", 3)},
		"EventHoneyTokenAccessed":       {EventHoneyTokenAccessed(tc, "HT-0001", "email", "query")},
		"EventCrossTenantAttempt":       {EventCrossTenantAttempt(tc, "tenant-b", "anonymize")},
		"EventDeanonymizationPerformed": {EventDeanonymizationPerformed(tc, "PII", 2)},
		"EventKAnonymityEnforced":       {EventKAnonymityEnforced(tc, "PII", 5, 10)},
		"EventCloudLLMCalled":           {EventCloudLLMCalled(tc, "provider", "model", "PII", 2, 100, 2, "hash")},
	}

	// A constructor missing from the table would escape the contract test.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !fn.Name.IsExported() || fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
				continue
			}
			if result, ok := fn.Type.Results.List[0].Type.(*ast.Ident); !ok || result.Name != "VaultEvent" {
				continue
			}
			if len(samples[fn.Name.Name]) == 0 {
				t.Errorf("%s (%s) has no sample here: add one", fn.Name.Name, file)
			}
		}
	}

	path := os.Getenv("BASTION_EVENT_SAMPLES")
	if path == "" {
		return
	}
	out, err := os.Create(path) // #nosec G304 G703 -- path chosen by the test that asked for the samples
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, events := range samples {
		for _, ev := range events {
			if err := json.NewEncoder(out).Encode(ev); err != nil {
				t.Fatal(err)
			}
		}
	}
}
