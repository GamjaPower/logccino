package drift

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"logccino/internal/dac/compiler"
	"logccino/internal/splunk"
	"logccino/internal/store"
)

func TestDriftDetectPersistAndRevert(t *testing.T) {
	tmpDir := t.TempDir()
	buildDir := filepath.Join(tmpDir, "build")
	cr := &compiler.CompiledRule{
		ID:   "DET-WEB-0007",
		Name: "DAC - DET-WEB-0007 - Test Probe",
		SavedSearch: splunk.SavedSearchParam{
			Name:        "DAC - DET-WEB-0007 - Test Probe",
			Search:      "index=waf uri_path=\"/.env\" | stats count by src_ip",
			Cron:        "*/5 * * * *",
			Earliest:    "-15m",
			Latest:      "now",
			IsScheduled: true,
		},
	}
	if _, err := compiler.SaveCompiled(buildDir, cr); err != nil {
		t.Fatalf("SaveCompiled failed: %v", err)
	}

	var mu sync.Mutex
	remoteSPL := "index=waf modified_by_console=1"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/saved/searches"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"entry": []map[string]any{
					{
						"name": cr.Name,
						"content": map[string]any{
							"search": remoteSPL,
						},
					},
				},
			})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/saved/searches/"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/saved/searches"):
			_ = r.ParseForm()
			remoteSPL = r.FormValue("search")
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	st, err := store.New(filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	defer st.Close()

	spCli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok"})
	det := New(spCli, "siem_agent")
	det.SetStore(st)

	// 1st detect records console_modified drift
	drifts, err := det.Detect(context.Background(), buildDir)
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(drifts) != 1 || drifts[0].DriftType != "console_modified" {
		t.Fatalf("Expected 1 console_modified drift, got %+v", drifts)
	}

	// 2nd detect is idempotent (still 1 unresolved row)
	if _, err := det.Detect(context.Background(), buildDir); err != nil {
		t.Fatalf("2nd Detect failed: %v", err)
	}
	var unresolved int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM drift_logs WHERE resolved = 0`).Scan(&unresolved)
	if unresolved != 1 {
		t.Fatalf("Expected 1 unresolved drift_logs row, got %d", unresolved)
	}

	// Revert restores SPL and marks drift_logs resolved
	if err := det.Revert(context.Background(), buildDir, cr.Name); err != nil {
		t.Fatalf("Revert failed: %v", err)
	}
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM drift_logs WHERE resolved = 0`).Scan(&unresolved)
	if unresolved != 0 {
		t.Fatalf("Expected 0 unresolved drift_logs after revert, got %d", unresolved)
	}

	driftsAfter, err := det.Detect(context.Background(), buildDir)
	if err != nil {
		t.Fatalf("Detect after revert failed: %v", err)
	}
	if len(driftsAfter) != 0 {
		t.Fatalf("Expected 0 drifts after revert, got %+v", driftsAfter)
	}
}
