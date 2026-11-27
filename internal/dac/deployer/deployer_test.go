package deployer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"logccino/internal/dac/validator"
	"logccino/internal/splunk"
	"logccino/internal/store"
)

func writeTestRuleFile(t *testing.T, dir, filename, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename), []byte(body), 0644); err != nil {
		t.Fatalf("write rule %s: %v", filename, err)
	}
}

func TestDeployerRollbackRestoresExistingAndDeletesNew(t *testing.T) {
	tmpDir := t.TempDir()
	detDir := filepath.Join(tmpDir, "detections")
	buildDir := filepath.Join(tmpDir, "build")

	writeTestRuleFile(t, detDir, "DET-WEB-0001.yaml", `
id: DET-WEB-0001
name: Existing Web Rule
version: 2
status: production
owner: sec
intent: Updated existing web rule search
severity: medium
data_sources:
  - index: waf
    required_fields: [src_ip, uri_path]
search: index=waf uri_path="/.env" | stats count by src_ip
schedule:
  cron: "*/5 * * * *"
  earliest: -15m
  latest: now
entity_fields: [src_ip]
`)
	writeTestRuleFile(t, detDir, "DET-WEB-0002.yaml", `
id: DET-WEB-0002
name: Failing Second Rule
version: 1
status: production
owner: sec
intent: Second rule triggers deploy failure
severity: high
data_sources:
  - index: waf
    required_fields: [src_ip]
search: index=waf status=500 | stats count by src_ip
schedule:
  cron: "*/5 * * * *"
  earliest: -15m
  latest: now
entity_fields: [src_ip]
`)

	var mu sync.Mutex
	saved := map[string]map[string]any{
		"DAC - DET-WEB-0001 - Existing Web Rule": {
			"search":                 "index=waf ORIGINAL_SPL=1",
			"cron_schedule":          "*/10 * * * *",
			"dispatch.earliest_time": "-30m",
			"dispatch.latest_time":   "now",
			"is_scheduled":           "1",
			"description":            "original backup description",
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/saved/searches"):
			var entries []map[string]any
			for name, content := range saved {
				entries = append(entries, map[string]any{"name": name, "content": content})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"entry": entries})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/saved/searches/"):
			name := strings.TrimPrefix(r.URL.Path, "/servicesNS/nobody/siem_agent/saved/searches/")
			delete(saved, name)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/saved/searches"):
			_ = r.ParseForm()
			name := r.FormValue("name")
			if strings.Contains(name, "DET-WEB-0002") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("simulated splunk write failure"))
				return
			}
			saved[name] = map[string]any{
				"search":        r.FormValue("search"),
				"cron_schedule": r.FormValue("cron_schedule"),
			}
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	schemaPath := filepath.Join("..", "..", "..", "rules", "contracts", "rule.schema.json")
	profilesDir := filepath.Join("..", "..", "..", "rules", "source_profiles")
	val, err := validator.New(schemaPath, profilesDir, nil)
	if err != nil {
		t.Fatalf("validator.New failed: %v", err)
	}

	st, err := store.New(filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	defer st.Close()

	dep := New(splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok"}), val, st, "siem_agent")
	res, depErr := dep.Deploy(context.Background(), detDir, buildDir, "tester")
	if depErr == nil || res.Status != "rolled_back" {
		t.Fatalf("expected rolled_back deployment, got status=%s err=%v", res.Status, depErr)
	}

	mu.Lock()
	restored, ok := saved["DAC - DET-WEB-0001 - Existing Web Rule"]
	mu.Unlock()
	if !ok || restored["search"] != "index=waf ORIGINAL_SPL=1" {
		t.Fatalf("expected DET-WEB-0001 to be restored to original SPL, got exists=%v content=%+v", ok, restored)
	}
}

func TestDeployerSkipsAndDeletesExpiredTemporaryRule(t *testing.T) {
	tmpDir := t.TempDir()
	detDir := filepath.Join(tmpDir, "detections")
	buildDir := filepath.Join(tmpDir, "build")

	writeTestRuleFile(t, detDir, "DET-TMP-0001.yaml", `
id: DET-TMP-0001
name: Expired Hotfix Rule
version: 1
status: temporary
owner: redteam-bot
intent: Temporary rule that already expired
severity: medium
data_sources:
  - index: waf
    required_fields: [src_ip]
search: index=waf src_ip="1.2.3.4" | stats count by src_ip
schedule:
  cron: "*/5 * * * *"
  earliest: -15m
  latest: now
entity_fields: [src_ip]
expires_at: "2020-01-01T00:00:00Z"
`)

	deletedCh := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/saved/searches"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"entry": []any{}})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/saved/searches/"):
			deletedCh <- r.URL.Path
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	schemaPath := filepath.Join("..", "..", "..", "rules", "contracts", "rule.schema.json")
	profilesDir := filepath.Join("..", "..", "..", "rules", "source_profiles")
	val, _ := validator.New(schemaPath, profilesDir, nil)
	dep := New(splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok"}), val, nil, "siem_agent")

	res, err := dep.Deploy(context.Background(), detDir, buildDir, "tester")
	if err != nil {
		t.Fatalf("Deploy failed: %v", err)
	}
	if res.RulesCount != 0 {
		t.Fatalf("expected 0 active rules deployed, got %d", res.RulesCount)
	}
	select {
	case delPath := <-deletedCh:
		if !strings.Contains(delPath, "DET-TMP-0001") {
			t.Fatalf("unexpected deleted path: %s", delPath)
		}
	default:
		t.Fatalf("expected DeleteSavedSearch to be called for expired temporary rule")
	}
}
