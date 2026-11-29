package datagen

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"logccino/internal/splunk"
)

func TestExfilCatalogHas100UniqueDetectableTypes(t *testing.T) {
	specs := ExfilCatalog()
	if len(specs) != 100 {
		t.Fatalf("expected exactly 100 exfiltration types in catalog, got %d", len(specs))
	}

	seenIDs := make(map[string]bool, 100)
	catCounts := make(map[string]int, 10)

	for _, sp := range specs {
		if !strings.HasPrefix(sp.TypeID, "EXF-") {
			t.Fatalf("unexpected TypeID format: %q", sp.TypeID)
		}
		if seenIDs[sp.TypeID] {
			t.Fatalf("duplicate TypeID in catalog: %q", sp.TypeID)
		}
		seenIDs[sp.TypeID] = true

		if sp.Category == "" || sp.CategoryLabel == "" || sp.Name == "" || sp.MITRE == "" {
			t.Fatalf("missing required metadata for %s: %+v", sp.TypeID, sp)
		}
		if sp.DestinationDomain == "" || sp.FileName == "" || sp.BaseBytesOut <= 0 {
			t.Fatalf("missing payload details for %s: %+v", sp.TypeID, sp)
		}
		if sp.Action != "alert" && sp.Action != "blocked" {
			t.Fatalf("unexpected action %q for %s (must be alert or blocked for DET-DLP-0001)", sp.Action, sp.TypeID)
		}
		if sp.Severity != "critical" && sp.Severity != "high" && sp.Severity != "medium" {
			t.Fatalf("unexpected severity %q for %s", sp.Severity, sp.TypeID)
		}
		catCounts[sp.Category]++
	}

	if len(catCounts) != 10 {
		t.Fatalf("expected 10 categories, got %d: %v", len(catCounts), catCounts)
	}
	for cat, cnt := range catCounts {
		if cnt != 10 {
			t.Fatalf("expected 10 types in category %q, got %d", cat, cnt)
		}
	}

	fixedTime := time.Date(2026, 11, 29, 6, 0, 0, 0, time.UTC)
	events, labels, outCats := BuildExfil100Events(fixedTime)
	if len(labels) != 100 {
		t.Fatalf("expected 100 labels, got %d", len(labels))
	}
	if len(outCats) != 10 {
		t.Fatalf("expected 10 category counts, got %d", len(outCats))
	}

	testExfilTypes := make(map[string]bool)
	var dlpCnt, testDLPCnt, proxyCnt, testNetCnt, testSecCnt int

	for _, ev := range events {
		switch ev.Index {
		case "test_exfiltration":
			tid, _ := ev.Payload["exfil_type_id"].(string)
			testExfilTypes[tid] = true
		case "dlp", "test_dlp":
			if ev.Index == "dlp" {
				dlpCnt++
			} else {
				testDLPCnt++
			}
			// Verify DET-DLP-0001 required fields & match filter
			for _, req := range []string{"user", "destination_domain", "file_name", "bytes_out", "action"} {
				if _, ok := ev.Payload[req]; !ok {
					t.Fatalf("index=%s event missing DET-DLP-0001 required field %q: %+v", ev.Index, req, ev.Payload)
				}
			}
			act, _ := ev.Payload["action"].(string)
			bytesOut, _ := ev.Payload["bytes_out"].(int64)
			if act != "alert" && act != "blocked" && bytesOut < 1000000 {
				t.Fatalf("index=%s event would not trigger DET-DLP-0001: action=%q bytes_out=%d", ev.Index, act, bytesOut)
			}
		case "proxy", "test_network":
			if ev.Index == "proxy" {
				proxyCnt++
			} else {
				testNetCnt++
			}
			// Verify DET-DLP-0002 required fields
			for _, req := range []string{"user", "destination_domain", "bytes_out", "src_ip"} {
				if _, ok := ev.Payload[req]; !ok {
					t.Fatalf("index=%s event missing DET-DLP-0002 required field %q: %+v", ev.Index, req, ev.Payload)
				}
			}
		case "test_security":
			testSecCnt++
		}
	}

	if len(testExfilTypes) != 100 {
		t.Fatalf("expected 100 unique exfil_type_id events in test_exfiltration, got %d", len(testExfilTypes))
	}
	if dlpCnt != 100 || testDLPCnt != 100 {
		t.Fatalf("expected 100 dlp and 100 test_dlp events, got dlp=%d test_dlp=%d", dlpCnt, testDLPCnt)
	}
	if proxyCnt == 0 || testNetCnt == 0 || testSecCnt == 0 {
		t.Fatalf("expected proxy/test_network/test_security events > 0, got proxy=%d test_network=%d test_security=%d", proxyCnt, testNetCnt, testSecCnt)
	}
}

func TestIngestGeneratedEventsWithMockSplunk(t *testing.T) {
	var mu sync.Mutex
	indexCounts := make(map[string]int)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/services/receivers/simple") {
			_, _ = io.ReadAll(r.Body)
			idx := r.URL.Query().Get("index")
			mu.Lock()
			indexCounts[idx]++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok", InsecureSkipVerify: true})
	events, _, _ := BuildExfil100Events(time.Now())

	cnt, err := IngestGeneratedEvents(context.Background(), cli, events, "test_exfiltration")
	if err != nil {
		t.Fatalf("IngestGeneratedEvents(test_exfiltration) failed: %v", err)
	}
	if cnt != 100 || indexCounts["test_exfiltration"] != 100 {
		t.Fatalf("expected 100 ingested events for test_exfiltration filter, got cnt=%d map=%v", cnt, indexCounts)
	}

	indexCounts = make(map[string]int)
	allCnt, err := IngestGeneratedEvents(context.Background(), cli, events, "all")
	if err != nil {
		t.Fatalf("IngestGeneratedEvents(all) failed: %v", err)
	}
	if allCnt != len(events) {
		t.Fatalf("expected %d total events ingested, got %d", len(events), allCnt)
	}
	if indexCounts["test_exfiltration"] != 100 || indexCounts["test_dlp"] != 100 || indexCounts["dlp"] != 100 {
		t.Fatalf("unexpected per-index counts: %v", indexCounts)
	}
}
