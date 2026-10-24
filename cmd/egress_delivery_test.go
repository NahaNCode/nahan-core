package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NahaNCode/nahan-core/manager"
	"github.com/NahaNCode/nahan-core/utility/controlplane"
	"github.com/NahaNCode/nahan-core/utility/egress"
)

func TestCredentialDeliveryFailureReportsExactPreparedCandidateWithoutApplying(t *testing.T) {
	testCredentialDeliveryFailure(t, false)
}

func TestCredentialDeliveryTransportFailureRemainsRetryableWithoutRejectingCandidate(t *testing.T) {
	testCredentialDeliveryFailure(t, true)
}

func testCredentialDeliveryFailure(t *testing.T, unavailable bool) {
	t.Helper()
	const source = "11111111-1111-4111-8111-111111111111"
	const target = "22222222-2222-4222-8222-222222222222"
	const route = "33333333-3333-4333-8333-333333333333"
	const transfer = "44444444-4444-4444-8444-444444444444"
	keyFile := filepath.Join(t.TempDir(), "core.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("a", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	plan := `{"snapshot":{"revision":9,"leaseSeconds":30,"bindings":[]},"profiles":[]}`
	hash := sha256.Sum256([]byte(plan))
	document := controlplane.EgressDocument{Revision: 9, Digest: hex.EncodeToString(hash[:]), PlanJSON: plan}
	var receipts []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/egress/identity"):
			if unavailable {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Write([]byte(`{}`))
		case strings.HasSuffix(r.URL.Path, "/egress/credentials"):
			json.NewEncoder(w).Encode([]egress.CredentialImport{{Kind: "ss", ID: transfer, Scope: egress.CredentialScope{SourceCoreID: source, TargetCoreID: target, RouteID: route, Revision: 1, ExpiresAt: time.Now().Add(time.Minute).Unix()}}})
		case strings.HasSuffix(r.URL.Path, "/egress/receipt"):
			var receipt map[string]any
			if err := json.NewDecoder(r.Body).Decode(&receipt); err != nil {
				t.Error(err)
			}
			receipts = append(receipts, receipt)
			w.Write([]byte(`{}`))
		default:
			json.NewEncoder(w).Encode(controlplane.EgressControl{CredentialRuntimeVersion: 1, Prepared: &document})
		}
	}))
	defer server.Close()
	client, err := controlplane.New(&controlplane.Config{CoreID: source, KeyFile: keyFile, APIHost: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseEgressPreflight()
	config := &manager.Config{}
	if err := syncEgress(client, manager.New(config), config); err == nil {
		t.Fatal("Invalid sealed credential was accepted")
	}
	if unavailable {
		if len(receipts) != 0 {
			t.Fatalf("A transport outage rejected the candidate: %v", receipts)
		}
		if config.RestoredEgress != nil {
			t.Fatal("Transport failure changed active routing")
		}
		return
	}
	if len(receipts) != 1 {
		t.Fatalf("Credential failure was not reported: %v", receipts)
	}
	if receipts[0]["phase"] != "prepared" || receipts[0]["revision"] != float64(9) || receipts[0]["digest"] != document.Digest || receipts[0]["code"] != "credential_recipient_mismatch" {
		t.Fatalf("Wrong failure receipt: %v", receipts)
	}
	if config.RestoredEgress != nil {
		t.Fatal("Failed credential delivery changed active routing")
	}
}

func TestEgressDeliveryFailureCodesDoNotExposeRawErrors(t *testing.T) {
	for _, message := range []string{"/private/path/key: permission denied", "SECRET-CREDENTIAL", "request failed with secret body"} {
		if code := egressDeliveryFailureCode(fmt.Errorf("%s", message)); code != "credential_import_failed" {
			t.Fatalf("Unexpected public code: %s", code)
		}
	}
}
