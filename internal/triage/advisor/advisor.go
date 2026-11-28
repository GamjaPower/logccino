package advisor

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"logccino/internal/llm"
	"logccino/internal/llm/redact"
	"logccino/internal/prompts"
	"logccino/internal/store"
	"logccino/internal/triage/evidence"
	"logccino/internal/triage/rootcause"
	"logccino/internal/triage/verifier"
)

// AllowedActions lists the exact 7 Human-in-the-Loop executable actions in Logccino.
var AllowedActions = map[string]bool{
	"request_justification": true,
	"block_ip":              true,
	"block_domain":          true,
	"isolate_endpoint":      true,
	"tune_rule":             true,
	"escalate":              true,
	"dismiss_fp":            true,
}

// ActionLabel returns the Korean display label matching the ticket approval dropdown.
func ActionLabel(code string) string {
	switch NormalizeActionCode(code) {
	case "request_justification":
		return "사용자 소명 요청 발송 (DLP Justification)"
	case "block_ip":
		return "차단 목록 등록 및 엔티티 격리 (Blocklist)"
	case "block_domain":
		return "비인가 외부 도메인 차단 요청"
	case "isolate_endpoint":
		return "단말 호스트 네트워크 격리 승인"
	case "tune_rule":
		return "탐지 규칙 예외/튜닝 변경 요청 (CR)"
	case "escalate":
		return "상위 침해대응(CERT) 에스컬레이션"
	case "dismiss_fp":
		return "오탐(False Positive) 종결 처리"
	default:
		if code == "" {
			return "-"
		}
		return code
	}
}

// NormalizeActionCode maps known model aliases onto the 7 allowed HITL action codes.
func NormalizeActionCode(raw string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "request_justification", "request_user_justification", "justification":
		return "request_justification"
	case "block_ip", "blocklist":
		return "block_ip"
	case "block_domain", "block_url":
		return "block_domain"
	case "isolate_endpoint", "isolate_host", "contain_host":
		return "isolate_endpoint"
	case "tune_rule", "exception_rule":
		return "tune_rule"
	case "escalate", "cert_escalate":
		return "escalate"
	case "dismiss_fp", "false_positive", "no_issue":
		return "dismiss_fp"
	default:
		if AllowedActions[norm] {
			return norm
		}
		return ""
	}
}

type Recommendation struct {
	Rank           int      `json:"rank"`
	Action         string   `json:"action"`
	Priority       string   `json:"priority"`
	Confidence     float64  `json:"confidence"`
	Target         string   `json:"target"`
	Rationale      string   `json:"rationale"`
	EvidenceIDs    []string `json:"evidence_ids"`
	ExpectedImpact string   `json:"expected_impact"`
	RiskNote       string   `json:"risk_note"`
}

type ActionPlan struct {
	OverallStrategy      string           `json:"overall_strategy"`
	PrimaryAction        string           `json:"primary_action"`
	Recommendations      []Recommendation `json:"recommendations"`
	VerificationWarnings []string         `json:"verification_warnings,omitempty"`
	Verified             bool             `json:"verified"`
}

type Advisor struct {
	llmCli       llm.Client
	store        *store.Store
	redactFields []string
}

func New(cli llm.Client, st *store.Store) *Advisor {
	return &Advisor{
		llmCli:       cli,
		store:        st,
		redactFields: []string{"user", "src_user", "email", "dest_host", "src_host", "host"},
	}
}

func (a *Advisor) SetRedactFields(fields []string) {
	if len(fields) > 0 {
		a.redactFields = fields
	}
}

const defaultActionAdvisorFallback = `You are a SOC Incident Response Action Advisor.
Recommend 1 to 3 ranked HITL actions strictly from: request_justification, block_ip, block_domain, isolate_endpoint, tune_rule, escalate, dismiss_fp.
Explain the exact rationale grounded in the provided evidence IDs, root cause, and attack chain. Output strict JSON.`

func (a *Advisor) Recommend(
	ctx context.Context,
	ticketID int,
	alertID, ruleID, ruleName, severity, entityType, entityValue string,
	verdict *verifier.VerdictPayload,
	chain *rootcause.AttackChain,
	est *evidence.Store,
) (*ActionPlan, error) {
	if a == nil || a.llmCli == nil {
		return nil, fmt.Errorf("action advisor not initialized")
	}

	var evSummary strings.Builder
	if est != nil {
		for _, it := range est.List() {
			evSummary.WriteString(fmt.Sprintf("[%s] Status: %s, Count: %d, TimeRange: %s, Query: %s\nData: %s\n\n",
				it.ID, it.Status, it.RowCount, it.TimeRange, it.Query, it.SummaryJSON))
		}
	}

	verdictJSON := "{}"
	if verdict != nil {
		if b, err := json.Marshal(verdict); err == nil {
			verdictJSON = string(b)
		}
	}

	chainJSON := "{}"
	if chain != nil {
		if b, err := json.Marshal(chain); err == nil {
			chainJSON = string(b)
		}
	}

	red := redact.New()
	rawUserMsg := fmt.Sprintf(`Ticket #%d
Alert ID: %s
Rule: %s (%s)
Severity: %s
Target Entity: %s (%s)

Judge Verdict & Claims:
<DATA>
%s
</DATA>

Root Cause & Attack Chain:
<DATA>
%s
</DATA>

Evidence Ledger:
<DATA>
%s
</DATA>

Recommend 1 to 3 ranked response actions from the 7 allowed HITL codes and explain precisely why each action is recommended based strictly on verified evidence and current incident stage.`,
		ticketID, alertID, ruleID, ruleName, severity, entityValue, entityType, verdictJSON, chainJSON, evSummary.String())

	redactedUserMsg, appliedFields := red.RedactText(rawUserMsg, a.redactFields)
	if entityType == "user" && entityValue != "" {
		tok := red.Tokenize("USER", entityValue)
		if strings.Contains(redactedUserMsg, entityValue) {
			redactedUserMsg = strings.ReplaceAll(redactedUserMsg, entityValue, tok)
			appliedFields = appendUnique(appliedFields, "user")
		}
	}

	systemPrompt, promptVer := prompts.Load("action_advisor_v1.md", defaultActionAdvisorFallback)
	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: redactedUserMsg},
	}

	schema := &llm.JSONSchema{
		Name:   "action_recommendations",
		Strict: false,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"overall_strategy": map[string]any{"type": "string"},
				"recommendations": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"rank":            map[string]any{"type": "integer"},
							"action":          map[string]any{"type": "string"},
							"priority":        map[string]any{"type": "string"},
							"confidence":      map[string]any{"type": "number"},
							"target":          map[string]any{"type": "string"},
							"rationale":       map[string]any{"type": "string"},
							"evidence_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"expected_impact": map[string]any{"type": "string"},
							"risk_note":       map[string]any{"type": "string"},
						},
						"required": []string{"rank", "action", "priority", "confidence", "target", "rationale", "evidence_ids"},
					},
				},
			},
			"required": []string{"overall_strategy", "recommendations"},
		},
	}

	start := time.Now()
	resp, usage, err := a.llmCli.Chat(ctx, messages, nil, schema)
	latencyMs := int(time.Since(start).Milliseconds())
	if a.store != nil {
		status := "ok"
		if err != nil {
			status = "error"
		}
		_ = a.store.RecordLLMCall(
			ticketID, "action_advisor", a.llmCli.GetModel(), "chat_completions", promptVer,
			redact.InputHash(redactedUserMsg), strings.Join(appliedFields, ","),
			usage.PromptTokens, usage.CompletionTokens, latencyMs, 0, status,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("action advisor LLM error: %w", err)
	}

	restored := red.Restore(resp.Content)
	cleanJSON := stripCodeFences(restored)

	var plan ActionPlan
	if uErr := json.Unmarshal([]byte(cleanJSON), &plan); uErr != nil || len(plan.Recommendations) == 0 {
		plan = buildDeterministicFallback(ruleID, severity, entityType, entityValue, verdict, chain, est)
	} else {
		// Verify normalized actions weren't all empty
		VerifyPlan(&plan, est)
		if len(plan.Recommendations) == 0 {
			plan = buildDeterministicFallback(ruleID, severity, entityType, entityValue, verdict, chain, est)
		}
	}

	VerifyPlan(&plan, est)
	return &plan, nil
}

// buildDeterministicFallback synthesizes a grounded ActionPlan when structured LLM output is unavailable.
func buildDeterministicFallback(
	ruleID, severity, entityType, entityValue string,
	verdict *verifier.VerdictPayload,
	chain *rootcause.AttackChain,
	est *evidence.Store,
) ActionPlan {
	var okIDs []string
	var errIDs []string
	if est != nil {
		for _, it := range est.List() {
			if it.Status == evidence.StatusOk && it.RowCount > 0 {
				okIDs = append(okIDs, it.ID)
			} else if it.Status == evidence.StatusError || it.Status == evidence.StatusTimeout || it.Status == evidence.StatusDenied {
				errIDs = append(errIDs, it.ID)
			}
		}
	}
	if len(okIDs) > 3 {
		okIDs = okIDs[:3]
	}

	verdictStr := "needs_more_info"
	if verdict != nil && verdict.Verdict != "" {
		verdictStr = verdict.Verdict
	}

	stageNote := ""
	if chain != nil && chain.CurrentStatusSummary != "" {
		stageNote = fmt.Sprintf(" 현재 공격 진행 상태: %s.", chain.CurrentStatusSummary)
	}

	target := entityValue
	if target == "" {
		target = ruleID
	}

	var recs []Recommendation
	switch verdictStr {
	case "false_positive", "benign_true_positive":
		if len(errIDs) == 0 || len(okIDs) > 0 {
			recs = append(recs, Recommendation{
				Rank:           1,
				Action:         "dismiss_fp",
				Priority:       "low",
				Confidence:     0.8,
				Target:         target,
				Rationale:      fmt.Sprintf("규칙 %s 판정 결과(%s) 및 확보된 근거에 비추어 정상 행위/오탐으로 식별되었습니다.%s", ruleID, verdictStr, stageNote),
				EvidenceIDs:    okIDs,
				ExpectedImpact: "불필요한 경보 대기열 정리 및 오탐 종결 처리",
				RiskNote:       "동일 패턴 오탐이 반복되면 2순위인 탐지 규칙 튜닝을 함께 검토하세요.",
			})
			recs = append(recs, Recommendation{
				Rank:           2,
				Action:         "tune_rule",
				Priority:       "medium",
				Confidence:     0.7,
				Target:         ruleID,
				Rationale:      fmt.Sprintf("동일 엔티티(%s)로 인한 %s 규칙의 반복 오탐을 줄이기 위해 예외 조건 또는 임계치 조정이 필요합니다.", target, ruleID),
				EvidenceIDs:    okIDs,
				ExpectedImpact: "향후 유사 오탐 경보 감소",
				RiskNote:       "예외 조건이 과도하게 넓지 않도록 CR 검토 후 배포해야 합니다.",
			})
		} else {
			recs = append(recs, Recommendation{
				Rank:           1,
				Action:         "request_justification",
				Priority:       "medium",
				Confidence:     0.55,
				Target:         target,
				Rationale:      fmt.Sprintf("일부 증거 조회 오류(%s)로 완전 검증이 완료되지 않았으므로 오탐 종결 전 추가 확인이 필요합니다.", strings.Join(errIDs, ", ")),
				EvidenceIDs:    okIDs,
				ExpectedImpact: "조회 오류 해소 및 정상 행위 검증",
				RiskNote:       "미확인 상태에서의 성급한 종결 방지",
			})
		}
	default:
		// Proposed actions or entity/rule driven containment
		isDLP := strings.HasPrefix(strings.ToUpper(ruleID), "DET-DLP")
		if isDLP {
			if strings.EqualFold(severity, "critical") || strings.EqualFold(severity, "high") || verdictStr == "true_positive" {
				recs = append(recs, Recommendation{
					Rank:           1,
					Action:         "escalate",
					Priority:       "critical",
					Confidence:     0.88,
					Target:         target,
					Rationale:      fmt.Sprintf("%s 규칙(%s 심각도)에서 %s 대상의 정보유출 정황(%s)이 확인되었습니다.%s 즉각적인 침해대응(CERT) 조사 및 사후 통제가 필요합니다.", ruleID, severity, target, verdictStr, stageNote),
					EvidenceIDs:    okIDs,
					ExpectedImpact: "상위 침해대응팀 에스컬레이션 및 기밀 유출 피해 범위 파악",
					RiskNote:       "추가 전송 도메인 차단 및 계정 접근 이력 병행 점검 필요",
				})
				recs = append(recs, Recommendation{
					Rank:           2,
					Action:         "block_domain",
					Priority:       "high",
					Confidence:     0.82,
					Target:         target,
					Rationale:      fmt.Sprintf("유출 경로로 식별된 비인가 외부 도메인으로의 추가 데이터 반출을 차단해야 합니다.%s", stageNote),
					EvidenceIDs:    okIDs,
					ExpectedImpact: "프록시/방화벽 레벨에서 동일 외부 도메인 업로드 즉시 차단",
					RiskNote:       "업무상 일시 사용 도메인일 경우 사용자 소명 확인 필요",
				})
				recs = append(recs, Recommendation{
					Rank:           3,
					Action:         "request_justification",
					Priority:       "medium",
					Confidence:     0.75,
					Target:         target,
					Rationale:      fmt.Sprintf("행위 주체(%s)에게 파일 업로드 사유 및 업무 승인 여부를 공식 소명으로 확인해야 합니다.", target),
					EvidenceIDs:    okIDs,
					ExpectedImpact: "고의 유출 vs 업무상 미숙 구분 및 증적 확보",
					RiskNote:       "고의 유출 의심 시 소명 요청과 별개로 선제 차단 유지",
				})
			} else {
				recs = append(recs, Recommendation{
					Rank:           1,
					Action:         "request_justification",
					Priority:       "high",
					Confidence:     0.8,
					Target:         target,
					Rationale:      fmt.Sprintf("DLP 규칙 %s 탐지 대상(%s)의 업무 목적 확인을 위해 소명 요청이 우선 필요합니다.%s", ruleID, target, stageNote),
					EvidenceIDs:    okIDs,
					ExpectedImpact: "비인가 업로드 경위 파악 및 DLP 정책 준수 안내",
					RiskNote:       "미소명 또는 추가 대량 반출 시 상위 에스컬레이션 전환",
				})
			}
		} else if entityType == "ip" || entityType == "src_ip" {
			recs = append(recs, Recommendation{
				Rank:           1,
				Action:         "block_ip",
				Priority:       "high",
				Confidence:     0.85,
				Target:         target,
				Rationale:      fmt.Sprintf("규칙 %s에서 출발지 IP %s 관련 위협 행위(%s)가 확인되었습니다.%s 추가 공격 시도를 막기 위해 차단 목록 등록이 필요합니다.", ruleID, target, verdictStr, stageNote),
				EvidenceIDs:    okIDs,
				ExpectedImpact: "해당 공격 IP로부터의 후속 스캐닝 및 침투 요청 차단",
				RiskNote:       "사내 NAT/프록시 공용 IP 여부를 먼저 확인하세요.",
			})
			recs = append(recs, Recommendation{
				Rank:           2,
				Action:         "escalate",
				Priority:       "high",
				Confidence:     0.78,
				Target:         target,
				Rationale:      fmt.Sprintf("공격 IP %s 요청의 내부 서비스 도달(2xx) 및 추가 침해 여부를 CERT 관점에서 추적해야 합니다.", target),
				EvidenceIDs:    okIDs,
				ExpectedImpact: "후속 침해 단계 조기 차단 및 서비스 영향 분석",
				RiskNote:       "특이 영향 없을 시 방화벽/WAF 차단으로 종결 가능",
			})
		} else if entityType == "host" || entityType == "dest_host" || entityType == "src_host" {
			recs = append(recs, Recommendation{
				Rank:           1,
				Action:         "isolate_endpoint",
				Priority:       "critical",
				Confidence:     0.85,
				Target:         target,
				Rationale:      fmt.Sprintf("단말 %s에서 %s 규칙 위협 행위(%s)가 탐지되었습니다.%s 측면이동 및 C2 확산을 막기 위해 네트워크 격리가 권고됩니다.", target, ruleID, verdictStr, stageNote),
				EvidenceIDs:    okIDs,
				ExpectedImpact: "감염 의심 단말의 내부망 통신 및 확산 즉시 차단",
				RiskNote:       "서버 또는 핵심 업무 단말인 경우 서비스 중단 영향 사전 확인",
			})
		} else {
			recs = append(recs, Recommendation{
				Rank:           1,
				Action:         "escalate",
				Priority:       "high",
				Confidence:     0.75,
				Target:         target,
				Rationale:      fmt.Sprintf("규칙 %s (%s) 탐지에 대한 정밀 침해 조사 및 추가 근거 확인을 위해 CERT 에스컬레이션이 권고됩니다.%s", ruleID, target, stageNote),
				EvidenceIDs:    okIDs,
				ExpectedImpact: "침해 대응 전담 분석 및 추가 확산 통제",
				RiskNote:       "추가 로그 확인 결과에 따라 격리·차단 조치로 즉시 전환",
			})
		}
	}

	return ActionPlan{
		OverallStrategy: fmt.Sprintf("%s 규칙(심각도: %s, 판정: %s)에 대한 근거 기반 단계별 대응 권고", ruleID, severity, verdictStr),
		PrimaryAction:   recs[0].Action,
		Recommendations: recs,
	}
}

// FormatMarkdown renders recommended actions and rationales for inclusion in agent_report.
func FormatMarkdown(plan *ActionPlan) string {
	if plan == nil || len(plan.Recommendations) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("### 9. AI 권고 실행 조치 및 사유 (Recommended Actions)\n")
	if plan.OverallStrategy != "" {
		sb.WriteString(fmt.Sprintf("- **전체 대응 전략**: %s\n\n", plan.OverallStrategy))
	}
	for _, rec := range plan.Recommendations {
		citeStr := ""
		if len(rec.EvidenceIDs) > 0 {
			citeStr = fmt.Sprintf(" `[근거: %s]`", strings.Join(rec.EvidenceIDs, ", "))
		}
		sb.WriteString(fmt.Sprintf("%d. **%s** (`%s` · 우선순위 `%s` · 대상 `%s` · 신뢰도 `%.0f%%`)%s\n",
			rec.Rank, ActionLabel(rec.Action), rec.Action, rec.Priority, rec.Target, rec.Confidence*100, citeStr))
		sb.WriteString(fmt.Sprintf("   - **추천 사유**: %s\n", rec.Rationale))
		if rec.ExpectedImpact != "" {
			sb.WriteString(fmt.Sprintf("   - **기대 효과**: %s\n", rec.ExpectedImpact))
		}
		if rec.RiskNote != "" {
			sb.WriteString(fmt.Sprintf("   - **주의사항**: %s\n", rec.RiskNote))
		}
	}
	if len(plan.VerificationWarnings) > 0 {
		sb.WriteString("\n> **추천 검증 경고**:\n")
		for _, w := range plan.VerificationWarnings {
			sb.WriteString(fmt.Sprintf("> - %s\n", w))
		}
	}
	return sb.String()
}

func stripCodeFences(s string) string {
	clean := strings.TrimSpace(s)
	if strings.HasPrefix(clean, "```") {
		clean = strings.TrimPrefix(clean, "```json")
		clean = strings.TrimPrefix(clean, "```")
		clean = strings.TrimSuffix(clean, "```")
		clean = strings.TrimSpace(clean)
	}
	return clean
}

func appendUnique(fields []string, target string) []string {
	for _, f := range fields {
		if f == target {
			return fields
		}
	}
	return append(fields, target)
}
