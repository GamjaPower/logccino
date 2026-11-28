package advisor

import (
	"context"
	"strings"
	"testing"

	"logccino/internal/llm"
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
