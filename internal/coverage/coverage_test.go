package coverage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"logccino/internal/splunk"
)

func TestGenerateAllCoverageMatrices(t *testing.T) {
	rulesDir := filepath.Join("..", "..", "rules")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"index":"dlp","count":"15"}}` + "\n" + `{"result":{"index":"waf","count":"42"}}` + "\n"))
	}))
	defer srv.Close()

	spCli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok"})
	eng := New(rulesDir, spCli)
	matrices, err := eng.GenerateAll(context.Background())
	if err != nil {
		t.Fatalf("GenerateAll failed: %v", err)
	}

	insider := matrices["insider"]
	if insider == nil {
		t.Fatal("insider matrix nil")
	}
	coveredInsider := 0
	for _, cell := range insider.Cells {
		if cell.Status == StatusCovered || cell.Status == StatusOverlap {
			coveredInsider++
		}
	}
	if coveredInsider < 2 {
		b, _ := json.Marshal(insider)
		t.Fatalf("expected at least 2 covered insider techniques (DET-DLP-0001/0002), got %d: %s", coveredInsider, string(b))
	}

	logmon := matrices["logmon"]
	if logmon == nil {
		t.Fatal("logmon matrix nil")
	}
	foundLiveDLP := false
	for _, cell := range logmon.Cells {
		if cell.TechniqueID == "dlp" && cell.DataActive && cell.EventCount == 15 {
			foundLiveDLP = true
		}
	}
	if !foundLiveDLP {
		t.Fatalf("expected live dlp telemetry count=15 in logmon matrix, got %+v", logmon.Cells)
	}
}
