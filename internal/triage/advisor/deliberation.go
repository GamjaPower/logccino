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
	"logccino/internal/triage/evidence"
	"logccino/internal/triage/rootcause"
	"logccino/internal/triage/verifier"
)

type criticReview struct {
	AgreementScore  float64            `json:"agreement_score"`
	ShouldRevise    bool               `json:"should_revise"`
	Summary         string             `json:"summary"`
	Challenges      []CriticChallenge  `json:"challenges"`
	FollowupQueries []splunkSearchArgs `json:"followup_queries"`
}

type arbiterEnvelope struct {
	Situation         *SituationAssessment `json:"situation,omitempty"`
	OverallStrategy   string               `json:"overall_strategy"`
	DecisionReadiness string               `json:"decision_readiness,omitempty"`
	CriticResolutions []CriticChallenge    `json:"critic_resolutions,omitempty"`
	ActionMatrix      []ActionEvaluation   `json:"action_matrix,omitempty"`
	Recommendations   []Recommendation     `json:"recommendations"`
}

const defaultPrecisionAdvisorFallback = `You are a Principal SOC Incident Response Action Investigator & Planner.
Use search_splunk and lookup_context if critical uncertainties remain, evaluate all 7 HITL actions in action_matrix, and return strict JSON.`

const defaultCriticFallback = `You are an Adversarial SOC Red-Team Critic.
Challenge any under_reaction, over_reaction, blast_radius, target_accuracy, evidence_gap, or policy_conflict in the draft plan. Output strict JSON.`

const defaultArbiterFallback = `You are the Chief SOC Action Arbiter.
Adjudicate every Red-Team Critic challenge against verified evidence and output the final calibrated ActionPlan JSON.`

func emitProgress(fn ProgressFunc, ev ProgressEvent) {
	if fn != nil {
		fn(ev)
	}
}

func (a *Advisor) recommendDeep(
	ctx context.Context,
	ticketID int,
	alertID, ruleID, ruleName, severity, entityType, entityValue string,
	verdict *verifier.VerdictPayload,
	chain *rootcause.AttackChain,
	est *evidence.Store,
	progressFn ProgressFunc,
) (*ActionPlan, error) {
	totalStart := time.Now()
	const totalStages = 6

	ctx = llm.WithHighReasoning(ctx)

	// Stage 1: Deterministic Context & Historical Memory Fusion
	emitProgress(progressFn, ProgressEvent{
		Stage:       1,
		TotalStages: totalStages,
		Phase:       "perception_fusion",
		Title:       "1단계: 다차원 컨텍스트 및 과거 이력 융합",
		Detail:      "자산 인벤토리(prod/corp), 도메인/DLP 정책, TI IoC, 스캐너 예외, 기존 차단 목록, SQLite 과거 티켓 이력을 융합 중입니다.",
		Status:      "running",
	})
	fusion := a.fuseContext(ticketID, ruleID, entityType, entityValue, chain, est)
	emitProgress(progressFn, ProgressEvent{
		Stage:       1,
		TotalStages: totalStages,
		Phase:       "perception_fusion",
		Title:       "1단계 완료: 로컬 컨텍스트·이력 융합",
		Detail:      fmt.Sprintf("로컬 정책/자산/TI/과거 이력 %d건 융합 완료", fusion.lookupsRun),
		Status:      "ok",
	})

	// Shared redactor across Stages 2..5 so USER_1/HOST_1 tokens stay consistent across tool calls & agents
	red := redact.New()
	if (entityType == "user" || entityType == "src_user") && entityValue != "" {
		red.Tokenize("USER", entityValue)
	}
	if (entityType == "host" || entityType == "src_host" || entityType == "dest_host") && entityValue != "" {
		red.Tokenize("HOST", entityValue)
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

	buildContextBlock := func() (string, []string) {
		raw := fmt.Sprintf(`Ticket #%d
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
</DATA>`,
			ticketID, alertID, ruleID, ruleName, severity, entityValue, entityType,
			verdictJSON, chainJSON, formatEvidenceForLLM(est))

		redacted, applied := red.RedactText(raw, a.redactFields)
		if (entityType == "user" || entityType == "src_user") && entityValue != "" {
			tok := red.Tokenize("USER", entityValue)
			if strings.Contains(redacted, entityValue) {
				redacted = strings.ReplaceAll(redacted, entityValue, tok)
				applied = appendUnique(applied, "user")
			}
		}
		if (entityType == "host" || entityType == "src_host" || entityType == "dest_host") && entityValue != "" {
			tok := red.Tokenize("HOST", entityValue)
			if strings.Contains(redacted, entityValue) {
				redacted = strings.ReplaceAll(redacted, entityValue, tok)
				applied = appendUnique(applied, "host")
			}
		}
		return redacted, applied
	}

	// Stage 2 & 3: Lead Tactical Investigator (Active Sensing) + 7-Action Trajectory Planner
	emitProgress(progressFn, ProgressEvent{
		Stage:       2,
		TotalStages: totalStages,
		Phase:       "active_sensing",
		Title:       "2단계: 능동 Splunk 추적 및 7일 행위 베이스라인 조사",
		Detail:      "미확인 쟁점을 해소하기 위해 Splunk 교차 검색 및 컨텍스트 조회를 수행합니다.",
		Status:      "running",
	})

	leadPrompt, leadPromptVer := prompts.Load("action_advisor_v2.md", defaultPrecisionAdvisorFallback)
	if leadPrompt == defaultPrecisionAdvisorFallback {
		leadPrompt, leadPromptVer = prompts.Load("action_advisor_v1.md", defaultActionAdvisorFallback)
	}

	redactedContext, appliedFields := buildContextBlock()
	leadUserMsg := redactedContext + "\n\nConduct active sensing if any critical operational question remains unresolved, then output the complete ActionPlan JSON including situation, action_matrix (all 7 actions), and 1-3 ranked recommendations."

	messages := []llm.Message{
		{Role: "system", Content: leadPrompt},
		{Role: "user", Content: leadUserMsg},
	}

	tools := buildAdvisorTools(a.splunkCli != nil)
	planSchema := actionPlanSchema("action_recommendations")

	leadStart := time.Now()
	var totalPromptTok, totalCompTok int
	var finalResp llm.Response
	var lastErr error
	searchesRun := 0
	lookupsRun := fusion.lookupsRun
	steps := append([]InvestigationStep{}, fusion.steps...)
	stepSeq := len(steps)

	maxIters := 1
	if len(tools) > 0 {
		maxIters = a.maxSearches + 1
	}

	for iter := 0; iter < maxIters; iter++ {
		var resp llm.Response
		var usage llm.Usage
		var err error
		if len(tools) > 0 && iter < a.maxSearches {
			// Omit response_format JSONSchema during tool loop for broad cross-model tool-call reliability
			resp, usage, err = a.llmCli.Chat(ctx, messages, tools, nil)
		} else {
			resp, usage, err = a.llmCli.Chat(ctx, messages, nil, planSchema)
		}
		totalPromptTok += usage.PromptTokens
		totalCompTok += usage.CompletionTokens
		if err != nil {
			lastErr = err
			break
		}
		finalResp = resp

		if len(resp.ToolCalls) == 0 || iter >= a.maxSearches {
			break
		}

		messages = append(messages, llm.Message{
			Role:      "assistant",
			Content:   resp.Content,
			ToolCalls: resp.ToolCalls,
		})

		for _, tc := range resp.ToolCalls {
			stepSeq++
			var toolContent string
			switch tc.Function.Name {
			case "search_splunk":
				tcRes, eid, stStr, qStr, purp, rCnt, execOK := a.executeSplunkSearch(ctx, ticketID, tc.Function.Arguments, entityType, entityValue, red, est)
				toolContent = tcRes
				if execOK {
					searchesRun++
				}
				steps = append(steps, InvestigationStep{
					Step:       stepSeq,
					Tool:       "search_splunk",
					Purpose:    purp,
					Query:      qStr,
					Status:     stStr,
					EvidenceID: eid,
					RowCount:   rCnt,
				})
				emitProgress(progressFn, ProgressEvent{
					Stage:       2,
					TotalStages: totalStages,
					Phase:       "active_sensing",
					Title:       fmt.Sprintf("Splunk 교차 조회 [%s]", eid),
					Detail:      fmt.Sprintf("%s (%s · %d건)", purp, stStr, rCnt),
					Status:      stStr,
					EvidenceID:  eid,
					RowCount:    rCnt,
				})
			case "lookup_context":
				tcRes, eid, stStr, qStr, purp, rCnt := a.executeLookupContext(ticketID, tc.Function.Arguments, ruleID, entityType, entityValue, red, est)
				toolContent = tcRes
				lookupsRun++
				steps = append(steps, InvestigationStep{
					Step:       stepSeq,
					Tool:       "lookup_context",
					Purpose:    purp,
					Query:      qStr,
					Status:     stStr,
					EvidenceID: eid,
					RowCount:   rCnt,
				})
				emitProgress(progressFn, ProgressEvent{
					Stage:       2,
					TotalStages: totalStages,
					Phase:       "active_sensing",
					Title:       fmt.Sprintf("로컬 컨텍스트 조회 [%s]", eid),
					Detail:      fmt.Sprintf("%s (%s · %d건)", purp, stStr, rCnt),
					Status:      stStr,
					EvidenceID:  eid,
					RowCount:    rCnt,
				})
			default:
				toolContent = fmt.Sprintf(`{"status":"error","error":"unsupported tool %q"}`, tc.Function.Name)
			}

			messages = append(messages, llm.Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Content:    toolContent,
			})
		}
	}

	emitProgress(progressFn, ProgressEvent{
		Stage:       3,
		TotalStages: totalStages,
		Phase:       "trajectory_simulation",
		Title:       "3단계: 7대 실행 조치 궤적 및 폭발 반경 시뮬레이션",
		Detail:      "수집된 근거를 바탕으로 7가지 HITL 조치의 효과·부작용·폭발 반경을 채점 중입니다.",
		Status:      "running",
	})

	// If tool loop ended without valid ActionPlan JSON, synthesize cleanly with JSONSchema
	var draftPlan ActionPlan
	parsedDraft := false
	if lastErr == nil {
		if p, ok := tryParseActionPlan(red.Restore(finalResp.Content)); ok {
			draftPlan = p
			parsedDraft = true
		} else if len(finalResp.ToolCalls) > 0 || strings.TrimSpace(finalResp.Content) == "" {
			messages = append(messages, llm.Message{
				Role:    "user",
				Content: "Now synthesize all collected evidence and output ONLY the final ActionPlan JSON.",
			})
			resp, usage, err := a.llmCli.Chat(ctx, messages, nil, planSchema)
			totalPromptTok += usage.PromptTokens
			totalCompTok += usage.CompletionTokens
			if err != nil {
				lastErr = err
			} else if p, ok := tryParseActionPlan(red.Restore(resp.Content)); ok {
				draftPlan = p
				parsedDraft = true
			}
		}
	}

	leadLatencyMs := int(time.Since(leadStart).Milliseconds())
	if a.store != nil {
		status := "ok"
		if lastErr != nil {
			status = "error"
		}
		_ = a.store.RecordLLMCall(
			ticketID, "action_advisor", a.llmCli.GetModel(), "chat_completions", leadPromptVer,
			redact.InputHash(redactedContext), strings.Join(appliedFields, ","),
			totalPromptTok, totalCompTok, leadLatencyMs, 0, status,
		)
	}
	if lastErr != nil {
		return nil, fmt.Errorf("action advisor LLM error: %w", lastErr)
	}

	// Deterministic fallback when model returns unparseable/non-plan JSON (e.g., generic test MockClient)
	if !parsedDraft {
		plan := buildDeterministicFallback(ruleID, severity, entityType, entityValue, verdict, chain, est)
		plan.Deliberation = &DeliberationSummary{
			Mode:        "deterministic_fallback",
			SearchesRun: searchesRun,
			LookupsRun:  lookupsRun,
			DurationMs:  int(time.Since(totalStart).Milliseconds()),
			Steps:       steps,
		}
		VerifyPlan(&plan, est)
		emitProgress(progressFn, ProgressEvent{
			Stage:       6,
			TotalStages: totalStages,
			Phase:       "verifier",
			Title:       "6단계 완료: 결정적 가드레일 검증 완료",
			Detail:      fmt.Sprintf("최우선 조치: %s (결정적 폴백 적용)", ActionLabel(plan.PrimaryAction)),
			Status:      "done",
		})
		return &plan, nil
	}

	emitProgress(progressFn, ProgressEvent{
		Stage:       3,
		TotalStages: totalStages,
		Phase:       "trajectory_simulation",
		Title:       "3단계 완료: 1차 초안 및 7대 조치 시뮬레이션",
		Detail:      fmt.Sprintf("초안 1순위: %s (%d개 권고)", ActionLabel(firstActionCode(draftPlan.Recommendations)), len(draftPlan.Recommendations)),
		Status:      "ok",
	})

	// Stage 4: Adversarial Red-Team Safety Critic & Follow-up Sensing
	emitProgress(progressFn, ProgressEvent{
		Stage:       4,
		TotalStages: totalStages,
		Phase:       "adversarial_critic",
		Title:       "4단계: 적대적 레드팀 검증관 (Safety Critic) 심의",
		Detail:      "과소/과잉 대응, 운영(prod) 폭발 반경, 정책 모순, 조치 대상 오류를 비판적으로 검증 중입니다.",
		Status:      "running",
	})

	criticCli := a.criticCli
	if criticCli == nil {
		criticCli = a.llmCli
	}
	criticPrompt, criticVer := prompts.Load("action_critic_v1.md", defaultCriticFallback)
	updatedCtx, _ := buildContextBlock()
	draftJSONBytes, _ := json.MarshalIndent(draftPlan, "", "  ")
	redactedDraft, _ := red.RedactText(string(draftJSONBytes), a.redactFields)
	if (entityType == "user" || entityType == "src_user") && entityValue != "" {
		redactedDraft = strings.ReplaceAll(redactedDraft, entityValue, red.Tokenize("USER", entityValue))
	}
	if (entityType == "host" || entityType == "src_host" || entityType == "dest_host") && entityValue != "" {
		redactedDraft = strings.ReplaceAll(redactedDraft, entityValue, red.Tokenize("HOST", entityValue))
	}

	criticUserMsg := fmt.Sprintf("%s\n\nLead Planner Draft ActionPlan:\n<DATA>\n%s\n</DATA>\n\nChallenge any flaw across the 6 safety axes and optionally propose up to 2 targeted Splunk followup_queries.", updatedCtx, redactedDraft)
	criticMsgs := []llm.Message{
		{Role: "system", Content: criticPrompt},
		{Role: "user", Content: criticUserMsg},
	}

	criticStart := time.Now()
	cResp, cUsage, cErr := criticCli.Chat(ctx, criticMsgs, nil, criticJSONSchema())
	cLatMs := int(time.Since(criticStart).Milliseconds())
	if a.store != nil {
		st := "ok"
		if cErr != nil {
			st = "error"
		}
		_ = a.store.RecordLLMCall(
			ticketID, "action_critic", criticCli.GetModel(), "chat_completions", criticVer,
			redact.InputHash(criticUserMsg), strings.Join(appliedFields, ","),
			cUsage.PromptTokens, cUsage.CompletionTokens, cLatMs, 0, st,
		)
	}

	var cReview criticReview
	criticReviewed := false
	if cErr == nil {
		restoredCritic := red.Restore(cResp.Content)
		if uErr := json.Unmarshal([]byte(stripCodeFences(restoredCritic)), &cReview); uErr == nil {
			criticReviewed = true
		}
		a.recordAgentAudit(ticketID, "action_advisor", "action-critic", "redteam_review", criticCli.GetModel(), fmt.Sprintf("draft=%s", firstActionCode(draftPlan.Recommendations)), fmt.Sprintf("agreement=%.2f challenges=%d followups=%d", cReview.AgreementScore, len(cReview.Challenges), len(cReview.FollowupQueries)), "ok", cLatMs)
	} else {
		a.recordAgentAudit(ticketID, "action_advisor", "action-critic", "redteam_review", criticCli.GetModel(), "draft review", cErr.Error(), "error", cLatMs)
	}

	// Execute Critic follow-up Splunk queries (up to maxCriticFollowups)
	if criticReviewed && a.splunkCli != nil && len(cReview.FollowupQueries) > 0 {
		limit := len(cReview.FollowupQueries)
		if limit > a.maxCriticFollowups {
			limit = a.maxCriticFollowups
		}
		for i := 0; i < limit; i++ {
			fq := cReview.FollowupQueries[i]
			rawFQ, _ := json.Marshal(fq)
			stepSeq++
			_, eid, stStr, qStr, purp, rCnt, execOK := a.executeSplunkSearch(ctx, ticketID, string(rawFQ), entityType, entityValue, red, est)
			if execOK {
				searchesRun++
			}
			steps = append(steps, InvestigationStep{
				Step:       stepSeq,
				Tool:       "critic_followup_splunk",
				Purpose:    purp,
				Query:      qStr,
				Status:     stStr,
				EvidenceID: eid,
				RowCount:   rCnt,
			})
			emitProgress(progressFn, ProgressEvent{
				Stage:       4,
				TotalStages: totalStages,
				Phase:       "adversarial_critic",
				Title:       fmt.Sprintf("레드팀 추가 검증 검색 [%s]", eid),
				Detail:      fmt.Sprintf("%s (%s · %d건)", purp, stStr, rCnt),
				Status:      stStr,
				EvidenceID:  eid,
				RowCount:    rCnt,
			})
		}
	}

	emitProgress(progressFn, ProgressEvent{
		Stage:       4,
		TotalStages: totalStages,
		Phase:       "adversarial_critic",
		Title:       "4단계 완료: 적대적 레드팀 검증 완료",
		Detail:      fmt.Sprintf("반론 %d건 · 합의도 %.0f%%", len(cReview.Challenges), cReview.AgreementScore*100),
		Status:      "ok",
	})

	// Stage 5: Final Consensus Arbiter
	emitProgress(progressFn, ProgressEvent{
		Stage:       5,
		TotalStages: totalStages,
		Phase:       "consensus_arbiter",
		Title:       "5단계: 최종 합의 판정관 (Consensus Arbiter) 조율",
		Detail:      "레드팀 반론과 최신 증거를 종합하여 최종 조치 우선순위·대상·체크리스트·롤백 계획을 확정합니다.",
		Status:      "running",
	})

	arbiterPrompt, arbiterVer := prompts.Load("action_arbiter_v1.md", defaultArbiterFallback)
	finalCtx, _ := buildContextBlock()
	criticJSONBytes, _ := json.MarshalIndent(cReview, "", "  ")
	redactedCritic, _ := red.RedactText(string(criticJSONBytes), a.redactFields)
	if (entityType == "user" || entityType == "src_user") && entityValue != "" {
		redactedCritic = strings.ReplaceAll(redactedCritic, entityValue, red.Tokenize("USER", entityValue))
	}

	arbiterUserMsg := fmt.Sprintf("%s\n\nLead Planner Draft ActionPlan:\n<DATA>\n%s\n</DATA>\n\nAdversarial Critic Review:\n<DATA>\n%s\n</DATA>\n\nResolve every critic challenge explicitly in critic_resolutions and output the final calibrated ActionPlan JSON.", finalCtx, redactedDraft, redactedCritic)
	arbiterMsgs := []llm.Message{
		{Role: "system", Content: arbiterPrompt},
		{Role: "user", Content: arbiterUserMsg},
	}

	arbStart := time.Now()
	aResp, aUsage, aErr := a.llmCli.Chat(ctx, arbiterMsgs, nil, actionPlanSchema("final_action_plan"))
	aLatMs := int(time.Since(arbStart).Milliseconds())
	if a.store != nil {
		st := "ok"
		if aErr != nil {
			st = "error"
		}
		_ = a.store.RecordLLMCall(
			ticketID, "action_arbiter", a.llmCli.GetModel(), "chat_completions", arbiterVer,
			redact.InputHash(arbiterUserMsg), strings.Join(appliedFields, ","),
			aUsage.PromptTokens, aUsage.CompletionTokens, aLatMs, 0, st,
		)
	}

	finalPlan := draftPlan
	arbiterSynthesized := false
	resolvedChallenges := cReview.Challenges

	if aErr == nil {
		restoredArbiter := red.Restore(aResp.Content)
		var env arbiterEnvelope
		if uErr := json.Unmarshal([]byte(stripCodeFences(restoredArbiter)), &env); uErr == nil && len(env.Recommendations) > 0 {
			arbiterSynthesized = true
			finalPlan.OverallStrategy = env.OverallStrategy
			if env.DecisionReadiness != "" {
				finalPlan.DecisionReadiness = env.DecisionReadiness
			}
			if env.Situation != nil {
				finalPlan.Situation = env.Situation
			}
			if len(env.ActionMatrix) > 0 {
				finalPlan.ActionMatrix = env.ActionMatrix
			}
			finalPlan.Recommendations = env.Recommendations
			if len(env.CriticResolutions) > 0 {
				resolvedChallenges = env.CriticResolutions
			}
		}
		a.recordAgentAudit(ticketID, "action_advisor", "action-arbiter", "consensus_arbitration", a.llmCli.GetModel(), fmt.Sprintf("challenges=%d", len(cReview.Challenges)), fmt.Sprintf("primary=%s synthesized=%v", firstActionCode(finalPlan.Recommendations), arbiterSynthesized), "ok", aLatMs)
	} else {
		a.recordAgentAudit(ticketID, "action_advisor", "action-arbiter", "consensus_arbitration", a.llmCli.GetModel(), "arbiter", aErr.Error(), "error", aLatMs)
	}

	finalPlan.Deliberation = &DeliberationSummary{
		Mode:                 "deep_precision",
		SearchesRun:          searchesRun,
		LookupsRun:           lookupsRun,
		CriticReviewed:       criticReviewed,
		ArbiterSynthesized:   arbiterSynthesized,
		CriticAgreementScore: cReview.AgreementScore,
		DurationMs:           int(time.Since(totalStart).Milliseconds()),
		Steps:                steps,
		CriticChallenges:     resolvedChallenges,
	}

	emitProgress(progressFn, ProgressEvent{
		Stage:       5,
		TotalStages: totalStages,
		Phase:       "consensus_arbiter",
		Title:       "5단계 완료: 최종 합의 조치 도출",
		Detail:      fmt.Sprintf("합의 주 조치: %s (%d건)", ActionLabel(firstActionCode(finalPlan.Recommendations)), len(finalPlan.Recommendations)),
		Status:      "ok",
	})

	// Stage 6: Deterministic Hardened Verifier
	emitProgress(progressFn, ProgressEvent{
		Stage:       6,
		TotalStages: totalStages,
		Phase:       "verifier",
		Title:       "6단계: 결정적 가드레일·대상·정책 모순 검증",
		Detail:      "환각 지표, 조치 대상 타입, 운영(prod) 자산 폭발 반경, 정책 모순을 결정적 Go 코드로 최종 검증합니다.",
		Status:      "running",
	})

	VerifyPlan(&finalPlan, est)

	emitProgress(progressFn, ProgressEvent{
		Stage:       6,
		TotalStages: totalStages,
		Phase:       "verifier",
		Title:       "6단계 완료: FSD 정밀 판단 완료",
		Detail:      fmt.Sprintf("최우선 조치: %s · 준비도: %s · 검증 경고 %d건", ActionLabel(finalPlan.PrimaryAction), finalPlan.DecisionReadiness, len(finalPlan.VerificationWarnings)),
		Status:      "done",
	})

	return &finalPlan, nil
}

func formatEvidenceForLLM(est *evidence.Store) string {
	if est == nil {
		return ""
	}
	var sb strings.Builder
	for _, it := range est.List() {
		dataStr := it.SummaryJSON
		if len(it.RawRows) > 0 {
			limit := len(it.RawRows)
			if limit > 10 {
				limit = 10
			}
			if b, err := json.Marshal(it.RawRows[:limit]); err == nil {
				dataStr = string(b)
			}
		}
		if len(dataStr) > 2500 {
			dataStr = dataStr[:2500] + "...(truncated)"
		}
		sb.WriteString(fmt.Sprintf("[%s] Status: %s, Count: %d, TimeRange: %s, Query: %s\nData: %s\n\n",
			it.ID, it.Status, it.RowCount, it.TimeRange, it.Query, dataStr))
	}
	return sb.String()
}

func tryParseActionPlan(raw string) (ActionPlan, bool) {
	var plan ActionPlan
	clean := stripCodeFences(raw)
	if clean == "" {
		return plan, false
	}
	if err := json.Unmarshal([]byte(clean), &plan); err != nil || len(plan.Recommendations) == 0 {
		return plan, false
	}
	hasAllowed := false
	for _, r := range plan.Recommendations {
		if NormalizeActionCode(r.Action) != "" {
			hasAllowed = true
			break
		}
	}
	if !hasAllowed {
		return plan, false
	}
	return plan, true
}

func firstActionCode(recs []Recommendation) string {
	if len(recs) == 0 {
		return ""
	}
	return NormalizeActionCode(recs[0].Action)
}

func actionPlanSchema(name string) *llm.JSONSchema {
	return &llm.JSONSchema{
		Name:   name,
		Strict: false,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"overall_strategy":   map[string]any{"type": "string"},
				"decision_readiness": map[string]any{"type": "string"},
				"situation": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"threat_level":         map[string]any{"type": "string"},
						"incident_summary":     map[string]any{"type": "string"},
						"attack_progression":   map[string]any{"type": "string"},
						"asset_impact_profile": map[string]any{"type": "string"},
						"historical_precedent": map[string]any{"type": "string"},
						"uncertainty_gaps":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					},
				},
				"critic_resolutions": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"axis":       map[string]any{"type": "string"},
							"severity":   map[string]any{"type": "string"},
							"challenge":  map[string]any{"type": "string"},
							"resolution": map[string]any{"type": "string"},
							"adopted":    map[string]any{"type": "boolean"},
						},
					},
				},
				"action_matrix": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"action":       map[string]any{"type": "string"},
							"verdict":      map[string]any{"type": "string"},
							"score":        map[string]any{"type": "integer"},
							"target":       map[string]any{"type": "string"},
							"blast_radius": map[string]any{"type": "string"},
							"reason":       map[string]any{"type": "string"},
							"evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						},
					},
				},
				"recommendations": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"rank":                      map[string]any{"type": "integer"},
							"action":                    map[string]any{"type": "string"},
							"priority":                  map[string]any{"type": "string"},
							"confidence":                map[string]any{"type": "number"},
							"target":                    map[string]any{"type": "string"},
							"blast_radius":              map[string]any{"type": "string"},
							"blast_radius_detail":       map[string]any{"type": "string"},
							"rationale":                 map[string]any{"type": "string"},
							"evidence_ids":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"expected_impact":           map[string]any{"type": "string"},
							"risk_note":                 map[string]any{"type": "string"},
							"counterfactual_if_ignored": map[string]any{"type": "string"},
							"pre_execution_checks":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"rollback_plan":             map[string]any{"type": "string"},
						},
						"required": []string{"rank", "action", "priority", "confidence", "target", "rationale", "evidence_ids"},
					},
				},
			},
			"required": []string{"overall_strategy", "recommendations"},
		},
	}
}

func criticJSONSchema() *llm.JSONSchema {
	return &llm.JSONSchema{
		Name:   "action_critic_review",
		Strict: false,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"agreement_score": map[string]any{"type": "number"},
				"should_revise":   map[string]any{"type": "boolean"},
				"summary":         map[string]any{"type": "string"},
				"challenges": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"axis":      map[string]any{"type": "string"},
							"severity":  map[string]any{"type": "string"},
							"challenge": map[string]any{"type": "string"},
						},
						"required": []string{"axis", "severity", "challenge"},
					},
				},
				"followup_queries": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"spl":      map[string]any{"type": "string"},
							"earliest": map[string]any{"type": "string"},
							"latest":   map[string]any{"type": "string"},
							"purpose":  map[string]any{"type": "string"},
						},
						"required": []string{"spl", "purpose"},
					},
				},
			},
			"required": []string{"agreement_score", "should_revise", "challenges"},
		},
	}
}
