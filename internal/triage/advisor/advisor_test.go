package advisor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"logccino/internal/llm"
	"logccino/internal/splunk"
	"logccino/internal/store"
	"logccino/internal/triage/evidence"
	"logccino/internal/triage/rootcause"
	"logccino/internal/triage/verifier"
)

func TestRecommendAndVerifyValidPlan(t *testing.T) {
	var sawRedactedPrompt bool
	mockLLM := &llm.MockClient{
		CustomReply: func(messages []llm.Message) (llm.Response, llm.Usage, error) {
			if len(messages) >= 2 {
				if strings.Contains(messages[1].Content, "USER_1") && !strings.Contains(messages[1].Content, "user-hong") {
					sawRedactedPrompt = true
				}
			}
			return llm.Response{
				FinishReason: "stop",
				Content: `{
					"overall_strategy": "USER_1 의 비인가 외부 클라우드 반출 정황에 대해 소명 확인과 도메인 차단을 병행합니다.",
					"recommendations": [
						{
							"rank": 1,
							"action": "request_user_justification",
							"priority": "high",
							"confidence": 0.91,
							"target": "USER_1",
							"rationale": "E1에서 USER_1이 개인 클라우드로 문서를 업로드한 사실이 확인되었으므로 업무상 필요 여부 소명을 먼저 받아야 합니다.",
							"evidence_ids": ["E1"],
							"expected_impact": "사규 위반 여부 및 업무 정당성 신속 확인",
							"risk_note": "고의 유출 의심 시 즉시 에스컬레이션 전환"
						},
						{
							"rank": 2,
							"action": "block_domain",
							"priority": "medium",
							"confidence": 0.85,
							"target": "dropbox.com",
							"rationale": "E1 로그에 기록된 비인가 클라우드 도메인(dropbox.com)으로의 추가 업로드를 예방합니다.",
							"evidence_ids": ["E1"],
							"expected_impact": "동일 도메인 추가 반출 차단",
							"risk_note": "정상 협업 부서 사용 여부 확인 필요"
						}
					]
				}`,
			}, llm.Usage{PromptTokens: 120, CompletionTokens: 80}, nil
		},
	}

	est := evidence.NewStore(11)
	est.Add("index=dlp user=user-hong", "-1h ~ now", evidence.StatusOk, []map[string]any{
		{"user": "user-hong", "dest_domain": "dropbox.com", "file_name": "design.pdf"},
	})

	adv := New(mockLLM, nil)
	plan, err := adv.Recommend(
		context.Background(),
		11, "A-11", "DET-DLP-0001", "Unapproved Cloud Upload", "high", "user", "user-hong",
		&verifier.VerdictPayload{Verdict: "true_positive", Confidence: 0.9},
		&rootcause.AttackChain{CurrentStatusSummary: "외부 업로드 탐지 단계"},
		est,
	)
	if err != nil {
		t.Fatalf("Recommend failed: %v", err)
	}
	if !sawRedactedPrompt {
		t.Fatalf("expected user-hong redacted to USER_1 before sending prompt")
	}
	if !plan.Verified {
		t.Fatalf("expected Verified=true, warnings=%v", plan.VerificationWarnings)
	}
	if plan.PrimaryAction != "request_justification" {
		t.Fatalf("expected alias normalized to request_justification, got %q", plan.PrimaryAction)
	}
	if !strings.Contains(plan.Recommendations[0].Rationale, "user-hong") {
		t.Fatalf("expected rationale to restore user-hong, got %q", plan.Recommendations[0].Rationale)
	}
}

func TestVerifyPlanAntiHallucinationAndDismissFPGuard(t *testing.T) {
	est := evidence.NewStore(22)
	est.Add("index=waf", "-1h ~ now", evidence.StatusOk, []map[string]any{
		{"src_ip": "10.1.1.5", "uri": "/index.html"},
	})
	est.Add("index=edr", "-1h ~ now", evidence.StatusError, nil)

	plan := &ActionPlan{
		OverallStrategy: "테스트",
		Recommendations: []Recommendation{
			{
				Rank:        1,
				Action:      "dismiss_fp",
				Priority:    "low",
				Confidence:  0.9,
				Target:      "10.1.1.5",
				Rationale:   "E2 조회 오류로 특이사항 없어 오탐 종결하며 198.51.100.77 도 관련 없음",
				EvidenceIDs: []string{"E2", "E99", "E1"},
			},
			{
				Rank:        2,
				Action:      "invalid_magic_action",
				Priority:    "medium",
				Confidence:  0.8,
				Target:      "host1",
				Rationale:   "허용되지 않은 조치",
				EvidenceIDs: []string{"E1"},
			},
		},
	}

	VerifyPlan(plan, est)

	if plan.Verified {
		t.Fatalf("expected Verified=false on hallucinated ID/IP, invalid action, and dismiss_fp on error")
	}
	if len(plan.Recommendations) != 1 {
		t.Fatalf("expected invalid action dropped leaving 1 rec, got %d", len(plan.Recommendations))
	}
	rec := plan.Recommendations[0]
	if rec.Confidence > 0.4 {
		t.Fatalf("expected dismiss_fp confidence capped <= 0.4, got %.2f", rec.Confidence)
	}
	if len(rec.EvidenceIDs) != 2 {
		t.Fatalf("expected nonexistent E99 removed leaving E2,E1; got %v", rec.EvidenceIDs)
	}
	if len(plan.VerificationWarnings) < 3 {
		t.Fatalf("expected >= 3 verification warnings, got %v", plan.VerificationWarnings)
	}
}

func TestDeterministicFallback(t *testing.T) {
	// Default MockClient returns generic triage verdict JSON lacking recommendations -> triggers deterministic fallback
	est := evidence.NewStore(33)
	est.Add("index=waf src_ip=203.0.113.55", "-1h ~ now", evidence.StatusOk, []map[string]any{
		{"src_ip": "203.0.113.55", "action": "alert"},
	})

	adv := New(llm.NewMockClient(), nil)
	plan, err := adv.Recommend(
		context.Background(),
		33, "A-33", "DET-WEB-0001", "WAF Admin Probe", "high", "ip", "203.0.113.55",
		&verifier.VerdictPayload{Verdict: "true_positive", Confidence: 0.92},
		nil,
		est,
	)
	if err != nil {
		t.Fatalf("Recommend fallback failed: %v", err)
	}
	if plan.PrimaryAction != "block_ip" {
		t.Fatalf("expected fallback primary action block_ip for ip entity, got %q", plan.PrimaryAction)
	}
	if !plan.Verified {
		t.Fatalf("expected fallback plan to pass verification cleanly, warnings=%v", plan.VerificationWarnings)
	}
	if len(plan.Recommendations[0].EvidenceIDs) == 0 || plan.Recommendations[0].Rationale == "" {
		t.Fatalf("expected non-empty rationale and E1 citation: %+v", plan.Recommendations[0])
	}
}

func TestRecommendDeepFullFSDPipeline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/services/search/parser"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"commands":[]}`))
		case strings.Contains(r.URL.Path, "/services/search/v2/jobs/export"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"result":{"user":"user-hong","destination_domain":"convert-pdf-online-free.biz","file_name":"q4_financial.pdf","bytes_out":"1048576"}}` + "\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	spCli := splunk.NewClient(splunk.Config{BaseURL: srv.URL, Token: "tok", InsecureSkipVerify: true})

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	st, err := store.New(dbPath)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	defer st.Close()

	// Seed historical ticket for user-hong
	_, err = st.DB().Exec(`
		INSERT INTO tickets (alert_id, rule_id, rule_name, severity, entity_type, entity_value, status, verdict, confidence, human_notes, approved_by)
		VALUES ('OLD-1', 'DET-DLP-0001', 'Cloud Upload', 'medium', 'user', 'user-hong', 'resolved', 'true_positive', 0.85, 'past warning issued', 'analyst1')
	`)
	if err != nil {
		t.Fatalf("seed historical ticket failed: %v", err)
	}

	rulesDir := filepath.Join(tmpDir, "rules")
	lookupsDir := filepath.Join(tmpDir, "lookups")
	_ = os.MkdirAll(filepath.Join(rulesDir, "exceptions"), 0755)
	_ = os.MkdirAll(lookupsDir, 0755)

	_ = os.WriteFile(filepath.Join(lookupsDir, "asset_inventory.csv"), []byte("host,ip,service,product,version,owner,env\ncorp-pc-0042,10.0.20.42,endpoint,windows-11,23H2,user-hong,corp\n"), 0644)
	_ = os.WriteFile(filepath.Join(lookupsDir, "domain_policy.csv"), []byte("domain,category,policy,corporate_terms,notes\nconvert-pdf-online-free.biz,file_conversion,prohibited,no,공용 변환 사이트 금지\n"), 0644)
	_ = os.WriteFile(filepath.Join(lookupsDir, "ti_ioc.csv"), []byte("ioc_type,ioc_value,threat_type,confidence,description\ndomain,convert-pdf-online-free.biz,untrusted_upload,high,Untrusted file conversion\n"), 0644)
	_ = os.WriteFile(filepath.Join(rulesDir, "exceptions", "dlp_policy.yaml"), []byte("version: 1\nrules:\n  - category: file_conversion\n    domains: [convert-pdf-online-free.biz]\n    action_default: request_justification\n    condition: financial file requires justification\n"), 0644)
	_ = os.WriteFile(filepath.Join(rulesDir, "exceptions", "web_scanners.yaml"), []byte("name: web_scanners\nwhitelist_ips:\n  - 192.0.2.1\n"), 0644)
	blocklistPath := filepath.Join(tmpDir, "blocklist.csv")
	_ = os.WriteFile(blocklistPath, []byte("ticket_id,action,target\n"), 0644)

	var sawRedacted bool
	var callIdx int
	mockLLM := &llm.MockClient{
		CustomReply: func(messages []llm.Message) (llm.Response, llm.Usage, error) {
			callIdx++
			fullText := ""
			for _, m := range messages {
				fullText += m.Content + "\n"
			}
			if strings.Contains(fullText, "USER_1") && !strings.Contains(fullText, "user-hong") {
				sawRedacted = true
			}
			switch callIdx {
			case 1:
				// Stage 2: Lead Planner calls search_splunk + lookup_context
				return llm.Response{
					FinishReason: "tool_calls",
					ToolCalls: []llm.ToolCall{
						{
							ID:   "tc-spl",
							Type: "function",
							Function: struct {
								Name      string `json:"name"`
								Arguments string `json:"arguments"`
							}{
								Name:      "search_splunk",
								Arguments: `{"spl":"index=dlp user=USER_1","earliest":"-7d","latest":"now","purpose":"7일 DLP 업로드 이력 확인"}`,
							},
						},
						{
							ID:   "tc-lkp",
							Type: "function",
							Function: struct {
								Name      string `json:"name"`
								Arguments string `json:"arguments"`
							}{
								Name:      "lookup_context",
								Arguments: `{"kind":"domain_policy","value":"convert-pdf-online-free.biz","purpose":"도메인 정책 재확인"}`,
							},
						},
					},
				}, llm.Usage{PromptTokens: 100, CompletionTokens: 40}, nil
			case 2:
				// Stage 3: Lead Planner returns Draft ActionPlan
				return llm.Response{
					FinishReason: "stop",
					Content: `{
						"situation": {
							"threat_level": "high",
							"incident_summary": "USER_1이 금지 도메인 convert-pdf-online-free.biz로 문서 업로드",
							"attack_progression": "외부 반출 탐지 완료",
							"asset_impact_profile": "corp-pc-0042 (corp 자산)",
							"historical_precedent": "과거 동일 사용자 티켓 이력 존재"
						},
						"overall_strategy": "비인가 도메인 차단 후 CERT 에스컬레이션",
						"decision_readiness": "ready_high_confidence",
						"action_matrix": [
							{"action":"block_domain","verdict":"recommended","score":92,"target":"convert-pdf-online-free.biz","blast_radius":"low","reason":"금지 도메인 차단 필요","evidence_ids":["E1","E8"]},
							{"action":"escalate","verdict":"conditional","score":84,"target":"USER_1","blast_radius":"low","reason":"재범 여부 확인","evidence_ids":["E1"]},
							{"action":"request_justification","verdict":"conditional","score":75,"target":"USER_1","blast_radius":"low","reason":"소명 확인","evidence_ids":["E1"]},
							{"action":"block_ip","verdict":"rejected","score":15,"target":"","blast_radius":"medium","reason":"IP 엔티티 아님","evidence_ids":["E1"]},
							{"action":"isolate_endpoint","verdict":"rejected","score":30,"target":"HOST_1","blast_radius":"medium","reason":"단말 악성코드 징후 없음","evidence_ids":["E1"]},
							{"action":"tune_rule","verdict":"rejected","score":10,"target":"DET-DLP-0001","blast_radius":"low","reason":"정탐임","evidence_ids":["E1"]},
							{"action":"dismiss_fp","verdict":"rejected","score":5,"target":"USER_1","blast_radius":"low","reason":"오탐 아님","evidence_ids":["E1"]}
						],
						"recommendations": [
							{
								"rank": 1,
								"action": "block_domain",
								"priority": "high",
								"confidence": 0.90,
								"target": "convert-pdf-online-free.biz",
								"blast_radius": "low",
								"blast_radius_detail": "공용 온라인 PDF 변환 사이트로 사내 업무 영향 없음",
								"rationale": "E1 및 E8에서 USER_1의 prohibited 도메인(convert-pdf-online-free.biz) 업로드가 확인됨",
								"evidence_ids": ["E1", "E8"],
								"expected_impact": "추가 반출 차단",
								"risk_note": "예외 필요 시 소명 후 허용",
								"counterfactual_if_ignored": "추가 기밀 문서 유출 지속",
								"pre_execution_checks": ["동일 도메인 타 사용자 사용 이력 확인"],
								"rollback_plan": "data/blocklist.csv에서 도메인 삭제"
							}
						]
					}`,
				}, llm.Usage{PromptTokens: 200, CompletionTokens: 150}, nil
			case 3:
				// Stage 4: Adversarial Critic challenges under_reaction + proposes follow-up Splunk search
				return llm.Response{
					FinishReason: "stop",
					Content: `{
						"agreement_score": 0.72,
						"should_revise": true,
						"summary": "과거 이력이 있는 재범 사용자이므로 escalate를 1순위로 상향하고 EDR 스테이징 여부를 추가 확인해야 합니다.",
						"challenges": [
							{
								"axis": "under_reaction",
								"severity": "high",
								"challenge": "USER_1은 과거 동일 규칙 이력이 있는 재범자이며 prohibited + high-confidence TI 도메인으로 재무 문서를 반출했으므로 CERT 에스컬레이션이 최우선입니다."
							}
						],
						"followup_queries": [
							{
								"spl": "index=edr user=USER_1 | head 10",
								"earliest": "-24h",
								"latest": "now",
								"purpose": "단말 내 추가 압축/스테이징 행위 점검"
							}
						]
					}`,
				}, llm.Usage{PromptTokens: 180, CompletionTokens: 90}, nil
			default:
				// Stage 5: Final Consensus Arbiter resolves Critic challenge and outputs final calibrated plan
				return llm.Response{
					FinishReason: "stop",
					Content: `{
						"situation": {
							"threat_level": "critical",
							"incident_summary": "USER_1이 과거 위반 이력에도 불구하고 prohibited 도메인(convert-pdf-online-free.biz)으로 기밀 문서를 재차 반출함",
							"attack_progression": "외부 반출 확인 및 재범 정황",
							"asset_impact_profile": "corp-pc-0042 (corp 워크스테이션)",
							"historical_precedent": "과거 동일 사용자 True Positive 이력 및 금지 도메인 정책 일치"
						},
						"overall_strategy": "레드팀 지적을 수용하여 CERT 에스컬레이션을 1순위로 상향하고 금지 도메인 차단을 병행합니다.",
						"decision_readiness": "ready_high_confidence",
						"critic_resolutions": [
							{
								"axis": "under_reaction",
								"severity": "high",
								"challenge": "재범 사용자이므로 CERT 에스컬레이션이 최우선이어야 함",
								"resolution": "과거 이력 및 TI IoC 적중 근거를 반영하여 escalate를 1순위로 상향 조정함",
								"adopted": true
							}
						],
						"action_matrix": [
							{"action":"escalate","verdict":"recommended","score":96,"target":"USER_1","blast_radius":"low","reason":"재범 및 금지 도메인 유출 확정","evidence_ids":["E1","E8"]},
							{"action":"block_domain","verdict":"recommended","score":92,"target":"convert-pdf-online-free.biz","blast_radius":"low","reason":"prohibited 도메인 차단","evidence_ids":["E1","E8"]},
							{"action":"request_justification","verdict":"conditional","score":72,"target":"USER_1","blast_radius":"low","reason":"공식 소명 징구","evidence_ids":["E1"]},
							{"action":"isolate_endpoint","verdict":"rejected","score":35,"target":"HOST_1","blast_radius":"medium","reason":"악성코드 실행 미확인","evidence_ids":["E1"]},
							{"action":"block_ip","verdict":"rejected","score":15,"target":"","blast_radius":"medium","reason":"대상 IP 없음","evidence_ids":["E1"]},
							{"action":"tune_rule","verdict":"rejected","score":10,"target":"DET-DLP-0001","blast_radius":"low","reason":"정탐임","evidence_ids":["E1"]},
							{"action":"dismiss_fp","verdict":"rejected","score":5,"target":"USER_1","blast_radius":"low","reason":"금지 도메인 유출 확인","evidence_ids":["E1"]}
						],
						"recommendations": [
							{
								"rank": 1,
								"action": "escalate",
								"priority": "critical",
								"confidence": 0.95,
								"target": "USER_1",
								"blast_radius": "low",
								"blast_radius_detail": "CERT 침해 조사 개시로 서비스 중단 없음",
								"rationale": "E1 및 E8 로그상 USER_1이 과거 티켓 이력에도 금지 도메인 convert-pdf-online-free.biz로 재무 문서를 반출했습니다.",
								"evidence_ids": ["E1", "E8"],
								"expected_impact": "즉각적인 포렌식 및 유출 범위 조사",
								"risk_note": "2순위 도메인 차단과 병행 실행 권고",
								"counterfactual_if_ignored": "추가 기밀 유출이 방치됩니다.",
								"pre_execution_checks": ["업로드 파일 원본 보존"],
								"rollback_plan": "조사 결과 정상 확인 시 종결"
							},
							{
								"rank": 2,
								"action": "block_domain",
								"priority": "high",
								"confidence": 0.91,
								"target": "convert-pdf-online-free.biz",
								"blast_radius": "low",
								"blast_radius_detail": "비인가 공용 변환 사이트 차단",
								"rationale": "E1/E8에서 확인된 금지 도메인 convert-pdf-online-free.biz로의 후속 업로드를 차단합니다.",
								"evidence_ids": ["E1", "E8"],
								"expected_impact": "외부 도메인 즉시 차단",
								"risk_note": "업무 영향 없음",
								"counterfactual_if_ignored": "동일 사이트 재업로드 가능",
								"pre_execution_checks": ["domain_policy.csv prohibited 재확인"],
								"rollback_plan": "blocklist.csv에서 도메인 제거"
							}
						]
					}`,
				}, llm.Usage{PromptTokens: 220, CompletionTokens: 180}, nil
			}
		},
	}

	est := evidence.NewStore(42)
	est.Add("original_alert", "now", evidence.StatusOk, []map[string]any{
		{"user": "user-hong", "destination_domain": "convert-pdf-online-free.biz", "file_name": "q4_financial.pdf"},
	})

	adv := New(mockLLM, st)
	adv.SetSplunkClient(spCli)
	adv.SetPaths(rulesDir, lookupsDir, blocklistPath)

	var stagesSeen []int
	plan, err := adv.RecommendDeep(
		context.Background(),
		42, "A-42", "DET-DLP-0001", "Unapproved Cloud Upload", "high", "user", "user-hong",
		&verifier.VerdictPayload{Verdict: "true_positive", Confidence: 0.92},
		&rootcause.AttackChain{CurrentStatusSummary: "외부 반출 탐지"},
		est,
		func(ev ProgressEvent) {
			stagesSeen = append(stagesSeen, ev.Stage)
		},
	)
	if err != nil {
		t.Fatalf("RecommendDeep failed: %v", err)
	}
	if !sawRedacted {
		t.Fatalf("expected user-hong redacted to USER_1 across LLM calls")
	}
	if !plan.Verified {
		t.Fatalf("expected Verified=true, warnings=%v", plan.VerificationWarnings)
	}
	if plan.PrimaryAction != "escalate" {
		t.Fatalf("expected Arbiter to adopt Critic challenge and elevate escalate to PrimaryAction, got %q", plan.PrimaryAction)
	}
	if !strings.Contains(plan.Recommendations[0].Rationale, "user-hong") || plan.Recommendations[0].Target != "user-hong" {
		t.Fatalf("expected USER_1 restored to user-hong in final plan, got target=%q rationale=%q", plan.Recommendations[0].Target, plan.Recommendations[0].Rationale)
	}
	if len(plan.ActionMatrix) != 7 {
		t.Fatalf("expected 7 action evaluations in ActionMatrix, got %d", len(plan.ActionMatrix))
	}
	if plan.Deliberation == nil || !plan.Deliberation.CriticReviewed || !plan.Deliberation.ArbiterSynthesized {
		t.Fatalf("expected CriticReviewed and ArbiterSynthesized true, got %+v", plan.Deliberation)
	}
	if plan.Deliberation.SearchesRun < 2 {
		t.Fatalf("expected >=2 Splunk searches (Lead + Critic followup), got %d", plan.Deliberation.SearchesRun)
	}
	if len(plan.Deliberation.CriticChallenges) == 0 || !plan.Deliberation.CriticChallenges[0].Adopted {
		t.Fatalf("expected adopted CriticChallenge, got %+v", plan.Deliberation.CriticChallenges)
	}
	if len(stagesSeen) < 6 {
		t.Fatalf("expected progress events across stages, got %v", stagesSeen)
	}

	var llmAuditCnt, agentAuditCnt int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM llm_calls WHERE ticket_id = 42 AND role_name IN ('action_advisor','action_critic','action_arbiter')`).Scan(&llmAuditCnt)
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM agent_runs WHERE ticket_id = 42 AND parent_role = 'action_advisor'`).Scan(&agentAuditCnt)
	if llmAuditCnt != 3 {
		t.Fatalf("expected 3 llm_calls audit rows (advisor, critic, arbiter), got %d", llmAuditCnt)
	}
	if agentAuditCnt < 4 {
		t.Fatalf("expected >=4 agent_runs audit rows, got %d", agentAuditCnt)
	}
}

func TestVerifyPlanFSDGuardrails(t *testing.T) {
	est := evidence.NewStore(55)
	est.Add("asset_blast_radius_lookup", "static", evidence.StatusOk, []map[string]any{
		{"host": "web-prod-01", "ip": "10.0.10.11", "env": "prod", "service": "web-gateway"},
	})
	est.Add("domain_policy_fusion(convert-pdf-online-free.biz)", "static", evidence.StatusOk, []map[string]any{
		{"domain": "convert-pdf-online-free.biz", "policy": "prohibited", "corporate_terms": "no"},
	})
	est.Add("index=edr host=web-prod-01", "-24h ~ now", evidence.StatusTimeout, nil)

	plan := &ActionPlan{
		OverallStrategy:   "테스트",
		DecisionReadiness: "ready_high_confidence",
		Situation: &SituationAssessment{
			ThreatLevel:     "high",
			IncidentSummary: "테스트 요약",
		},
		Recommendations: []Recommendation{
			{
				Rank:        1,
				Action:      "isolate_endpoint",
				Priority:    "critical",
				Confidence:  0.95,
				Target:      "web-prod-01",
				BlastRadius: "low",
				Rationale:   "E1에서 운영 서버 web-prod-01 격리 테스트",
				EvidenceIDs: []string{"E1"},
			},
			{
				Rank:        2,
				Action:      "block_domain",
				Priority:    "high",
				Confidence:  0.9,
				Target:      "not-in-evidence.evil.com",
				Rationale:   "E2 기반 도메인 차단",
				EvidenceIDs: []string{"E2"},
			},
			{
				Rank:        3,
				Action:      "dismiss_fp",
				Priority:    "low",
				Confidence:  0.85,
				Target:      "web-prod-01",
				Rationale:   "E2 기반 오탐 처리",
				EvidenceIDs: []string{"E2"},
			},
		},
	}

	VerifyPlan(plan, est)

	if plan.Verified {
		t.Fatalf("expected Verified=false due to prod blast radius, hallucinated domain, and prohibited dismiss_fp")
	}
	if plan.Recommendations[0].BlastRadius != "high" || !strings.HasPrefix(plan.Recommendations[0].RiskNote, "[운영 자산 격리 주의]") {
		t.Fatalf("expected prod asset blast radius escalated to high with warning, got %+v", plan.Recommendations[0])
	}
	if plan.Recommendations[1].Confidence > 0.50 {
		t.Fatalf("expected hallucinated block_domain confidence capped <= 0.50, got %.2f", plan.Recommendations[1].Confidence)
	}
	if plan.Recommendations[2].Confidence > 0.40 {
		t.Fatalf("expected dismiss_fp against prohibited domain capped <= 0.40, got %.2f", plan.Recommendations[2].Confidence)
	}
	if plan.DecisionReadiness != "analyst_verify_required" {
		t.Fatalf("expected DecisionReadiness downgraded from ready_high_confidence to analyst_verify_required, got %q", plan.DecisionReadiness)
	}
	if len(plan.Situation.UncertaintyGaps) == 0 {
		t.Fatalf("expected timeout evidence E3 populated in Situation.UncertaintyGaps")
	}
}
