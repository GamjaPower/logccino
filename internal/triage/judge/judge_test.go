package judge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"logccino/internal/llm"
	"logccino/internal/splunk"
	"logccino/internal/store"
	"logccino/internal/triage/advisor"
	"logccino/internal/triage/collector"
	"logccino/internal/triage/rootcause"
)

func TestRunRCAForExistingTicketPreservesStatusAndAppendsEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/services/search/parser"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commands":[]}`))
		case strings.Contains(r.URL.Path, "/services/search/v2/jobs/export"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":{"src_ip":"203.0.113.55","status":"200","uri":"/api/admin"}}` + "\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	spCli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok", InsecureSkipVerify: true})

	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.New(dbPath)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	defer st.Close()

	res, err := st.DB().Exec(`
		INSERT INTO tickets (alert_id, rule_id, rule_name, severity, entity_type, entity_value, status, verdict, confidence, agent_report, human_notes, approved_by)
		VALUES ('ALERT-OLD-1', 'DET-WEB-0001', 'Web Admin Probe', 'high', 'ip', '203.0.113.55', 'resolved', 'true_positive', 0.92, '# Original Report', 'blocked in fw', 'analyst1')
	`)
	if err != nil {
		t.Fatalf("insert ticket failed: %v", err)
	}
	tid64, _ := res.LastInsertId()
	tid := int(tid64)

	_, err = st.DB().Exec(`
		INSERT INTO evidence (ticket_id, evidence_id, spl_query, time_range, status, row_count, summary_json)
		VALUES (?, 'E1', 'index=waf src_ip=203.0.113.55', '-1h ~ now', 'ok', 1, '[{"src_ip":"203.0.113.55","uri":"/.env"}]')
	`, tid)
	if err != nil {
		t.Fatalf("insert initial evidence failed: %v", err)
	}

	mockLLM := &llm.MockClient{
		CustomReply: func(messages []llm.Message) (llm.Response, llm.Usage, error) {
			if len(messages) == 2 {
				return llm.Response{
					FinishReason: "tool_calls",
					ToolCalls: []llm.ToolCall{{
						ID:   "tc1",
						Type: "function",
						Function: struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						}{
							Name:      "search_splunk",
							Arguments: `{"spl":"index=svc src_ip=203.0.113.55","earliest":"-24h","latest":"now","purpose":"check downstream 200"}`,
						},
					}},
				}, llm.Usage{}, nil
			}
			return llm.Response{
				FinishReason: "stop",
				Content: `{
					"root_cause": {"summary":"203.0.113.55 스캐닝 후 /api/admin 200 도달","category":"initial_access","entry_point":"/api/admin","evidence_ids":["E1","E2"],"confidence":0.9},
					"current_stage_index": 2,
					"current_status_summary": "관리자 API 응답 확인",
					"stages": [
						{"order":1,"phase":"Recon","title":"WAF 스캐닝","description":"203.0.113.55 탐지","status":"confirmed","is_current":false,"evidence_ids":["E1"],"indicators":["203.0.113.55"],"mitigation":"WAF 차단"},
						{"order":2,"phase":"Initial Access","title":"서비스 200 응답","description":"/api/admin 200 확인","status":"confirmed","is_current":true,"evidence_ids":["E2"],"indicators":["203.0.113.55"],"mitigation":"IP 차단"}
					]
				}`,
			}, llm.Usage{}, nil
		},
	}

	col := collector.New(spCli, "", "")
	te := New(mockLLM, spCli, col, st)
	te.SetRootCauseAgent(rootcause.New(mockLLM, spCli, st))

	// First RCA run
	chain, added, err := te.RunRCAForTicket(context.Background(), tid)
	if err != nil {
		t.Fatalf("RunRCAForTicket #1 failed: %v", err)
	}
	if added != 1 {
		t.Fatalf("expected 1 added evidence row (E2), got %d", added)
	}
	if !chain.Verified || len(chain.Stages) != 2 {
		t.Fatalf("unexpected chain: %+v", chain)
	}

	// Second RCA run verifies idempotent section-8 upsert
	_, added2, err := te.RunRCAForTicket(context.Background(), tid)
	if err != nil {
		t.Fatalf("RunRCAForTicket #2 failed: %v", err)
	}
	if added2 != 1 {
		t.Fatalf("expected 1 added evidence row (E3) on rerun, got %d", added2)
	}

	var status, verdict, approvedBy, humanNotes, report, chainJSON string
	var conf float64
	if err := st.DB().QueryRow(`
		SELECT status, verdict, confidence, approved_by, human_notes, agent_report, attack_chain_json
		FROM tickets WHERE id = ?
	`, tid).Scan(&status, &verdict, &conf, &approvedBy, &humanNotes, &report, &chainJSON); err != nil {
		t.Fatalf("query updated ticket failed: %v", err)
	}

	if status != "resolved" || approvedBy != "analyst1" || humanNotes != "blocked in fw" || verdict != "true_positive" || conf != 0.92 {
		t.Fatalf("existing ticket state overwritten! status=%s approvedBy=%s notes=%s verdict=%s conf=%.2f", status, approvedBy, humanNotes, verdict, conf)
	}
	if !strings.Contains(report, "# Original Report") {
		t.Fatalf("expected original report preserved, got %s", report)
	}
	if strings.Count(report, "### 8. 근본 원인 및 공격 경로 추적") != 1 {
		t.Fatalf("expected single section 8 header, got %d in %s", strings.Count(report, "### 8. 근본 원인 및 공격 경로 추적"), report)
	}
	var parsed rootcause.AttackChain
	if err := json.Unmarshal([]byte(chainJSON), &parsed); err != nil || parsed.RootCause.Summary == "" {
		t.Fatalf("expected valid attack_chain_json, got %q (err=%v)", chainJSON, err)
	}

	var evCount int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM evidence WHERE ticket_id = ?`, tid).Scan(&evCount)
	if evCount != 3 {
		t.Fatalf("expected 3 evidence rows (E1 preserved + E2 + E3), got %d", evCount)
	}

	// Now run standalone Action Advisor on existing ticket and verify section 8 + section 9 coexist cleanly
	plan, err := te.RunActionAdvisorForTicket(context.Background(), tid)
	if err != nil {
		t.Fatalf("RunActionAdvisorForTicket failed: %v", err)
	}
	if plan.PrimaryAction == "" || len(plan.Recommendations) == 0 {
		t.Fatalf("expected valid recommended action plan, got %+v", plan)
	}
	var actionJSON string
	_ = st.DB().QueryRow(`SELECT agent_report, action_recommendations_json, status FROM tickets WHERE id = ?`, tid).Scan(&report, &actionJSON, &status)
	if status != "resolved" {
		t.Fatalf("expected status preserved after advisor run, got %s", status)
	}
	if strings.Count(report, rcaSectionHeader) != 1 || strings.Count(report, advisorSectionHeader) != 1 {
		t.Fatalf("expected single section 8 & section 9 headers, got report:\n%s", report)
	}
	var parsedPlan advisor.ActionPlan
	if err := json.Unmarshal([]byte(actionJSON), &parsedPlan); err != nil || parsedPlan.PrimaryAction == "" {
		t.Fatalf("expected persisted action_recommendations_json, got %q (err=%v)", actionJSON, err)
	}
}

func TestRunActionAdvisorForTicketWithProgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/services/search/parser"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commands":[]}`))
		case strings.Contains(r.URL.Path, "/services/search/v2/jobs/export"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":{"src_ip":"203.0.113.55","status":"403","uri":"/.env"}}` + "\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	spCli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok", InsecureSkipVerify: true})
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.New(dbPath)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	defer st.Close()

	res, err := st.DB().Exec(`
		INSERT INTO tickets (alert_id, rule_id, rule_name, severity, entity_type, entity_value, status, verdict, confidence, agent_report, human_notes, approved_by)
		VALUES ('ALERT-PROG-1', 'DET-WEB-0007', 'Web Probe', 'high', 'src_ip', '203.0.113.55', 'pending_review', 'true_positive', 0.90, '# Report', '', '')
	`)
	if err != nil {
		t.Fatalf("insert ticket failed: %v", err)
	}
	tid64, _ := res.LastInsertId()
	tid := int(tid64)

	_, _ = st.DB().Exec(`
		INSERT INTO evidence (ticket_id, evidence_id, spl_query, time_range, status, row_count, summary_json)
		VALUES (?, 'E1', 'index=waf src_ip=203.0.113.55', '-1h ~ now', 'ok', 1, '[{"src_ip":"203.0.113.55"}]')
	`, tid)

	col := collector.New(spCli, "", "")
	te := New(llm.NewMockClient(), spCli, col, st)

	var events []advisor.ProgressEvent
	plan, added, err := te.RunActionAdvisorForTicketWithProgress(context.Background(), tid, func(ev advisor.ProgressEvent) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("RunActionAdvisorForTicketWithProgress failed: %v", err)
	}
	if plan == nil || plan.PrimaryAction != "block_ip" {
		t.Fatalf("expected block_ip primary action, got %+v", plan)
	}
	if len(events) == 0 {
		t.Fatalf("expected progress events emitted")
	}
	if added < 1 {
		t.Fatalf("expected >=1 persisted fusion evidence item, got %d", added)
	}

	var status, verdict string
	_ = st.DB().QueryRow(`SELECT status, verdict FROM tickets WHERE id = ?`, tid).Scan(&status, &verdict)
	if status != "pending_review" || verdict != "true_positive" {
		t.Fatalf("expected status & verdict preserved, got status=%s verdict=%s", status, verdict)
	}
}
