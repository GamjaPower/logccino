package rootcause

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"logccino/internal/llm"
	"logccino/internal/llm/redact"
	"logccino/internal/splunk"
	"logccino/internal/triage/evidence"
	"logccino/internal/triage/verifier"
)

func TestInvestigateWithSplunkToolCalls(t *testing.T) {
	var exportCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/services/search/parser"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commands":[]}`))
		case strings.Contains(r.URL.Path, "/services/search/v2/jobs/export"):
			exportCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":{"src_ip":"203.0.113.55","status":"200","uri":"/admin/export"}}` + "\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	spCli := splunk.NewClient(splunk.Config{
		BaseURL:            srv.URL,
		Token:              "test-token",
		InsecureSkipVerify: true,
	})

	mockLLM := &llm.MockClient{
		Responses: []llm.Response{
			{
				FinishReason: "tool_calls",
				ToolCalls: []llm.ToolCall{
					{
						ID:   "call_splunk_1",
						Type: "function",
						Function: struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						}{
							Name:      "search_splunk",
							Arguments: `{"spl":"index=svc src_ip=203.0.113.55","earliest":"-24h","latest":"now","purpose":"Check downstream 200 OK"}`,
						},
					},
				},
			},
			{
				FinishReason: "stop",
				Content: `{
					"root_cause": {
						"summary": "외부 IP 203.0.113.55의 WAF 스캐닝 후 /admin/export 200 응답 확인",
						"category": "initial_access",
						"entry_point": "WAF /admin/export",
						"evidence_ids": ["E1", "E2"],
						"confidence": 0.9
					},
					"current_stage_index": 2,
					"current_status_summary": "서비스 단 200 응답까지 확인됨. 단말/계정 추가 확산 차단 필요.",
					"stages": [
						{
							"order": 1,
							"phase": "Reconnaissance",
							"title": "WAF 경로 스캐닝",
							"description": "203.0.113.55가 민감 URI를 다수 조회함",
							"status": "confirmed",
							"is_current": false,
							"evidence_ids": ["E1"],
							"indicators": ["203.0.113.55"],
							"mitigation": "WAF IP 차단"
						},
						{
							"order": 2,
							"phase": "Initial Access",
							"title": "애플리케이션 200 응답 도달",
							"description": "203.0.113.55 요청이 /admin/export 에서 200 응답을 받음",
							"status": "confirmed",
							"is_current": true,
							"evidence_ids": ["E2"],
							"indicators": ["203.0.113.55", "/admin/export"],
							"mitigation": "관리자 엔드포인트 접근 통제"
						},
						{
							"order": 3,
							"phase": "Exfiltration",
							"title": "민감 데이터 반출 위험",
							"description": "관리자 내보내기 기능을 통한 데이터 유출 우려",
							"status": "potential_next",
							"is_current": false,
							"evidence_ids": [],
							"indicators": [],
							"mitigation": "즉시 세션 종료 및 IP 차단"
						}
					]
				}`,
			},
		},
	}

	est := evidence.NewStore(42)
	est.Add("index=waf src_ip=203.0.113.55", "-1h ~ now", evidence.StatusOk, []map[string]any{
		{"src_ip": "203.0.113.55", "action": "alert", "uri": "/.env"},
	})

	ag := New(mockLLM, spCli, nil)
	chain, err := ag.Investigate(context.Background(), 42, "ALERT-1", "DET-WEB-0001", "ip", "203.0.113.55", &verifier.VerdictPayload{
		Verdict:    "true_positive",
		Confidence: 0.9,
	}, est)
	if err != nil {
		t.Fatalf("Investigate failed: %v", err)
	}

	if exportCalls.Load() != 1 {
		t.Fatalf("expected 1 Splunk export call, got %d", exportCalls.Load())
	}
	if chain.SearchQueriesRun != 1 {
		t.Fatalf("expected SearchQueriesRun=1, got %d", chain.SearchQueriesRun)
	}
	if !chain.Verified {
		t.Fatalf("expected Verified=true, got warnings: %v", chain.VerificationWarnings)
	}
	if chain.CurrentStageIndex != 2 {
		t.Fatalf("expected CurrentStageIndex=2, got %d", chain.CurrentStageIndex)
	}
	if len(est.List()) != 2 {
		t.Fatalf("expected 2 evidence items (E1 + E2), got %d", len(est.List()))
	}
	e2, ok := est.Get("E2")
	if !ok || e2.Status != evidence.StatusOk || e2.RowCount != 1 {
		t.Fatalf("expected E2 StatusOk row=1, got %+v", e2)
	}
}

func TestSearchSplunkGuardrails(t *testing.T) {
	var exportCalled atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/services/search/parser") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commands":[]}`))
			return
		}
		if strings.Contains(r.URL.Path, "/services/search/v2/jobs/export") {
			exportCalled.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	spCli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok", InsecureSkipVerify: true})
	ag := New(llm.NewMockClient(), spCli, nil)
	est := evidence.NewStore(7)
	red := redact.New()

	badQueries := []string{
		`{"spl":"index=waf | delete","earliest":"-24h","latest":"now","purpose":"forbidden delete"}`,
		`{"spl":"index=* src_ip=1.2.3.4","earliest":"-24h","latest":"now","purpose":"wildcard index"}`,
		`{"spl":"src_ip=1.2.3.4","earliest":"-24h","latest":"now","purpose":"missing index"}`,
		`{"spl":"index=waf src_ip=1.2.3.4","earliest":"-30d","latest":"now","purpose":"exceeds 7d"}`,
	}

	for _, rawArgs := range badQueries {
		resJSON, executed := ag.executeSplunkSearch(context.Background(), 7, rawArgs, "ip", "1.2.3.4", red, est)
		if executed {
			t.Fatalf("expected blocked search not to execute: %s -> %s", rawArgs, resJSON)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(resJSON), &out)
		if out["status"] != "denied" {
			t.Fatalf("expected denied status for %s, got %v", rawArgs, out)
		}
	}

	if exportCalled.Load() != 0 {
		t.Fatalf("expected zero export calls for blocked queries, got %d", exportCalled.Load())
	}
	if len(est.List()) != 4 {
		t.Fatalf("expected 4 denied evidence records logged, got %d", len(est.List()))
	}
	for _, it := range est.List() {
		if it.Status != evidence.StatusDenied {
			t.Fatalf("expected StatusDenied, got %s", it.Status)
		}
	}
}

func TestVerifyChainAntiHallucination(t *testing.T) {
	est := evidence.NewStore(99)
	est.Add("index=waf", "-1h ~ now", evidence.StatusOk, []map[string]any{
		{"src_ip": "10.0.0.1", "uri": "/login"},
	})
	est.Add("index=edr", "-1h ~ now", evidence.StatusError, nil)

	chain := &AttackChain{
		RootCause: RootCause{
			Summary:     "테스트 근본 원인",
			Category:    "initial_access",
			EntryPoint:  "/login",
			EvidenceIDs: []string{"E99"},
			Confidence:  0.95,
		},
		CurrentStageIndex: 1,
		Stages: []ChainStage{
			{
				Order:       1,
				Phase:       "Recon",
				Title:       "존재하지 않는 ID 인용",
				Description: "가짜 증거 인용 단계",
				Status:      "confirmed",
				IsCurrent:   true,
				EvidenceIDs: []string{"E99"},
			},
			{
				Order:       2,
				Phase:       "Execution",
				Title:       "에러 증거 기반 확정 주장",
				Description: "내부 프로세스 로그 없음",
				Status:      "confirmed",
				EvidenceIDs: []string{"E2"},
			},
			{
				Order:       3,
				Phase:       "Lateral",
				Title:       "존재하지 않는 IP 환각",
				Description: "198.51.100.99 로 이동 확인",
				Status:      "confirmed",
				EvidenceIDs: []string{"E1"},
				Indicators:  []string{"198.51.100.99"},
			},
		},
	}

	VerifyChain(chain, est)

	if chain.Verified {
		t.Fatalf("expected chain.Verified=false when hallucinations/errors exist")
	}
	if len(chain.VerificationWarnings) < 4 {
		t.Fatalf("expected at least 4 warnings, got %d: %v", len(chain.VerificationWarnings), chain.VerificationWarnings)
	}
	if chain.RootCause.Confidence != 0.5 {
		t.Fatalf("expected RootCause.Confidence capped at 0.5, got %.2f", chain.RootCause.Confidence)
	}
	for i, st := range chain.Stages {
		if st.Status != "unverified" {
			t.Fatalf("stage %d expected downgraded to unverified, got %s", i+1, st.Status)
		}
	}
	if !strings.HasPrefix(chain.Stages[1].Description, "[확인하지 못함]") {
		t.Fatalf("expected negative claim on error evidence to be prefixed, got %q", chain.Stages[1].Description)
	}
}

func TestRedactionAndRestoreInSearch(t *testing.T) {
	var seenBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/services/search/parser"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commands":[]}`))
		case strings.Contains(r.URL.Path, "/services/search/v2/jobs/export"):
			b, _ := io.ReadAll(r.Body)
			seenBody = string(b)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":{"user":"user-hong","file_name":"secret.xlsx"}}` + "\n"))
		}
	}))
	defer srv.Close()

	spCli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok", InsecureSkipVerify: true})

	var sawRedactedPrompt, sawRedactedToolOutput bool
	mockLLM := &llm.MockClient{
		CustomReply: func(messages []llm.Message) (llm.Response, llm.Usage, error) {
			if len(messages) == 2 {
				if strings.Contains(messages[1].Content, "USER_1") && !strings.Contains(messages[1].Content, "user-hong") {
					sawRedactedPrompt = true
				}
				return llm.Response{
					FinishReason: "tool_calls",
					ToolCalls: []llm.ToolCall{
						{
							ID:   "call_1",
							Type: "function",
							Function: struct {
								Name      string `json:"name"`
								Arguments string `json:"arguments"`
							}{
								Name:      "search_splunk",
								Arguments: `{"spl":"index=dlp user=USER_1","earliest":"-24h","latest":"now","purpose":"Lookup DLP history"}`,
							},
						},
					},
				}, llm.Usage{}, nil
			}
			last := messages[len(messages)-1]
			if last.Role == "tool" && strings.Contains(last.Content, "USER_1") && !strings.Contains(last.Content, "user-hong") {
				sawRedactedToolOutput = true
			}
			return llm.Response{
				FinishReason: "stop",
				Content: `{
					"root_cause": {"summary":"USER_1 대용량 반출","category":"insider_data_exfil","entry_point":"DLP","evidence_ids":["E1","E2"],"confidence":0.9},
					"current_stage_index": 1,
					"current_status_summary": "USER_1 확인",
					"stages": [
						{"order":1,"phase":"Exfiltration","title":"DLP 파일 업로드","description":"USER_1 이 업로드함","status":"confirmed","is_current":true,"evidence_ids":["E2"],"indicators":["USER_1"],"mitigation":"소명 요청"}
					]
				}`,
			}, llm.Usage{}, nil
		},
	}

	est := evidence.NewStore(5)
	est.Add("index=dlp", "-1h ~ now", evidence.StatusOk, []map[string]any{
		{"user": "user-hong", "action": "alert"},
	})

	ag := New(mockLLM, spCli, nil)
	chain, err := ag.Investigate(context.Background(), 5, "A-5", "DET-DLP-0001", "user", "user-hong", &verifier.VerdictPayload{
		Verdict: "true_positive",
	}, est)
	if err != nil {
		t.Fatalf("Investigate failed: %v", err)
	}
	if !sawRedactedPrompt {
		t.Fatalf("expected user-hong redacted to USER_1 in initial prompt")
	}
	if !strings.Contains(seenBody, "user-hong") {
		t.Fatalf("expected Splunk export SPL to receive restored real username 'user-hong', got %q", seenBody)
	}
	if !sawRedactedToolOutput {
		t.Fatalf("expected tool output sent back to LLM to redact 'user-hong' back to 'USER_1'")
	}
	if !strings.Contains(chain.RootCause.Summary, "user-hong") {
		t.Fatalf("expected final AttackChain to restore real username 'user-hong', got %q", chain.RootCause.Summary)
	}
}
