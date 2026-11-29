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
	"logccino/internal/splguard"
	"logccino/internal/splunk"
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

// AllActionCodes defines the canonical order for 7-action trajectory evaluation.
var AllActionCodes = []string{
	"escalate",
	"isolate_endpoint",
	"block_ip",
	"block_domain",
	"request_justification",
	"tune_rule",
	"dismiss_fp",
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
	Rank                    int      `json:"rank"`
	Action                  string   `json:"action"`
	Priority                string   `json:"priority"`
	Confidence              float64  `json:"confidence"`
	Target                  string   `json:"target"`
	BlastRadius             string   `json:"blast_radius,omitempty"`
	BlastRadiusDetail       string   `json:"blast_radius_detail,omitempty"`
	Rationale               string   `json:"rationale"`
	EvidenceIDs             []string `json:"evidence_ids"`
	ExpectedImpact          string   `json:"expected_impact"`
	RiskNote                string   `json:"risk_note"`
	CounterfactualIfIgnored string   `json:"counterfactual_if_ignored,omitempty"`
	PreExecutionChecks      []string `json:"pre_execution_checks,omitempty"`
	RollbackPlan            string   `json:"rollback_plan,omitempty"`
}

type SituationAssessment struct {
	ThreatLevel         string   `json:"threat_level"`
	IncidentSummary     string   `json:"incident_summary"`
	AttackProgression   string   `json:"attack_progression"`
	AssetImpactProfile  string   `json:"asset_impact_profile"`
	HistoricalPrecedent string   `json:"historical_precedent"`
	UncertaintyGaps     []string `json:"uncertainty_gaps,omitempty"`
}

type ActionEvaluation struct {
	Action      string   `json:"action"`
	Verdict     string   `json:"verdict"` // recommended, conditional, rejected
	Score       int      `json:"score"`   // 0..100
	Target      string   `json:"target"`
	BlastRadius string   `json:"blast_radius"` // low, medium, high
	Reason      string   `json:"reason"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
}

type CriticChallenge struct {
	Axis       string `json:"axis"`
	Severity   string `json:"severity"`
	Challenge  string `json:"challenge"`
	Resolution string `json:"resolution,omitempty"`
	Adopted    bool   `json:"adopted"`
}

type InvestigationStep struct {
	Step       int    `json:"step"`
	Tool       string `json:"tool"`
	Purpose    string `json:"purpose"`
	Query      string `json:"query"`
	Status     string `json:"status"`
	EvidenceID string `json:"evidence_id,omitempty"`
	RowCount   int    `json:"row_count"`
	Finding    string `json:"finding,omitempty"`
}

type DeliberationSummary struct {
	Mode                 string              `json:"mode"`
	SearchesRun          int                 `json:"searches_run"`
	LookupsRun           int                 `json:"lookups_run"`
	CriticReviewed       bool                `json:"critic_reviewed"`
	ArbiterSynthesized   bool                `json:"arbiter_synthesized"`
	CriticAgreementScore float64             `json:"critic_agreement_score,omitempty"`
	DurationMs           int                 `json:"duration_ms"`
	Steps                []InvestigationStep `json:"steps,omitempty"`
	CriticChallenges     []CriticChallenge   `json:"critic_challenges,omitempty"`
}

type ProgressEvent struct {
	Stage       int    `json:"stage"`
	TotalStages int    `json:"total_stages"`
	Phase       string `json:"phase"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Status      string `json:"status"` // running, ok, empty, error, warning, done
	EvidenceID  string `json:"evidence_id,omitempty"`
	RowCount    int    `json:"row_count,omitempty"`
}

type ProgressFunc func(ProgressEvent)

type ActionPlan struct {
	OverallStrategy      string               `json:"overall_strategy"`
	PrimaryAction        string               `json:"primary_action"`
	DecisionReadiness    string               `json:"decision_readiness,omitempty"`
	Situation            *SituationAssessment `json:"situation,omitempty"`
	ActionMatrix         []ActionEvaluation   `json:"action_matrix,omitempty"`
	Recommendations      []Recommendation     `json:"recommendations"`
	Deliberation         *DeliberationSummary `json:"deliberation,omitempty"`
	VerificationWarnings []string             `json:"verification_warnings,omitempty"`
	Verified             bool                 `json:"verified"`
}

type Advisor struct {
	llmCli             llm.Client
	criticCli          llm.Client
	splunkCli          *splunk.Client
	guard              *splguard.Guard
	store              *store.Store
	rulesDir           string
	lookupsDir         string
	blocklistPath      string
	redactFields       []string
	maxSearches        int
	maxCriticFollowups int
}

func New(cli llm.Client, st *store.Store) *Advisor {
	return &Advisor{
		llmCli:             cli,
		store:              st,
		redactFields:       []string{"user", "src_user", "email", "dest_host", "src_host", "host"},
		maxSearches:        8,
		maxCriticFollowups: 2,
	}
}

func (a *Advisor) SetSplunkClient(splCli *splunk.Client) {
	a.splunkCli = splCli
	if splCli != nil {
		a.guard = splguard.New(splCli)
	} else {
		a.guard = nil
	}
}

func (a *Advisor) SetPaths(rulesDir, lookupsDir, blocklistPath string) {
	a.rulesDir = strings.TrimSpace(rulesDir)
	a.lookupsDir = strings.TrimSpace(lookupsDir)
	a.blocklistPath = strings.TrimSpace(blocklistPath)
}

func (a *Advisor) SetCriticClient(cli llm.Client) {
	a.criticCli = cli
}

func (a *Advisor) SetRedactFields(fields []string) {
	if len(fields) > 0 {
		a.redactFields = fields
	}
}

func (a *Advisor) SetMaxSearches(n int) {
	if n > 0 {
		a.maxSearches = n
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

	schema := actionPlanSchema("action_recommendations")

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
		VerifyPlan(&plan, est)
		if len(plan.Recommendations) == 0 {
			plan = buildDeterministicFallback(ruleID, severity, entityType, entityValue, verdict, chain, est)
		}
	}

	VerifyPlan(&plan, est)
	return &plan, nil
}

func (a *Advisor) RecommendDeep(
	ctx context.Context,
	ticketID int,
	alertID, ruleID, ruleName, severity, entityType, entityValue string,
	verdict *verifier.VerdictPayload,
	chain *rootcause.AttackChain,
	est *evidence.Store,
	progressFn ProgressFunc,
) (*ActionPlan, error) {
	if a == nil || a.llmCli == nil {
		return nil, fmt.Errorf("action advisor not initialized")
	}
	return a.recommendDeep(ctx, ticketID, alertID, ruleID, ruleName, severity, entityType, entityValue, verdict, chain, est, progressFn)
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
	progression := "초기 탐지 단계"
	if chain != nil && chain.CurrentStatusSummary != "" {
		stageNote = fmt.Sprintf(" 현재 공격 진행 상태: %s.", chain.CurrentStatusSummary)
		progression = chain.CurrentStatusSummary
	}

	target := entityValue
	if target == "" {
		target = ruleID
	}

	inds := collectIndicatorsFromEvidence(entityType, entityValue, chain, est)
	domainTarget := ""
	if len(inds.domains) > 0 {
		domainTarget = inds.domains[0]
	}
	ipTarget := ""
	if entityType == "ip" || entityType == "src_ip" {
		ipTarget = entityValue
	} else if len(inds.ips) > 0 {
		ipTarget = inds.ips[0]
	}
	hostTarget := ""
	if entityType == "host" || entityType == "dest_host" || entityType == "src_host" {
		hostTarget = entityValue
	} else if len(inds.hosts) > 0 {
		hostTarget = inds.hosts[0]
	}

	isProdAsset := false
	assetProfile := "자산 인벤토리 정보 미확인"
	if est != nil {
		for _, it := range est.List() {
			if strings.Contains(it.Query, "asset_inventory") || strings.Contains(it.Query, "asset_blast_radius") {
				if it.Status == evidence.StatusOk && it.RowCount > 0 {
					assetProfile = "자산 인벤토리 대조 완료"
					if strings.Contains(strings.ToLower(it.SummaryJSON), `"env":"prod"`) || strings.Contains(strings.ToLower(it.SummaryJSON), `"env": "prod"`) {
						isProdAsset = true
						assetProfile = "운영 환경(prod) 자산 포함 — 격리/차단 시 서비스 영향 확인 필요"
					}
				}
			}
		}
	}

	var recs []Recommendation
	threatLevel := strings.ToLower(strings.TrimSpace(severity))
	if threatLevel == "" {
		threatLevel = "medium"
	}

	switch verdictStr {
	case "false_positive", "benign_true_positive":
		threatLevel = "benign"
		if len(errIDs) == 0 || len(okIDs) > 0 {
			recs = append(recs, Recommendation{
				Rank:                    1,
				Action:                  "dismiss_fp",
				Priority:                "low",
				Confidence:              0.8,
				Target:                  target,
				BlastRadius:             "low",
				BlastRadiusDetail:       "정상 행위 종결 처리로 운영 서비스 영향 없음",
				Rationale:               fmt.Sprintf("규칙 %s 판정 결과(%s) 및 확보된 근거에 비추어 정상 행위/오탐으로 식별되었습니다.%s", ruleID, verdictStr, stageNote),
				EvidenceIDs:             okIDs,
				ExpectedImpact:          "불필요한 경보 대기열 정리 및 오탐 종결 처리",
				RiskNote:                "동일 패턴 오탐이 반복되면 2순위인 탐지 규칙 튜닝을 함께 검토하세요.",
				CounterfactualIfIgnored: "유사 정상 경보가 미처리 티켓으로 누적되어 관제 피로도를 높입니다.",
				PreExecutionChecks:      []string{"인용된 근거 ID의 원본 로그에서 승인된 업무 행위 여부 재확인"},
				RollbackPlan:            "오탐 종결 후 재발 또는 추가 징후 발견 시 티켓 AI 재분석(Re-triage) 실행",
			})
			recs = append(recs, Recommendation{
				Rank:                    2,
				Action:                  "tune_rule",
				Priority:                "medium",
				Confidence:              0.7,
				Target:                  ruleID,
				BlastRadius:             "low",
				BlastRadiusDetail:       fmt.Sprintf("규칙 %s의 예외 조건 CR 생성 (즉시 운영 배포 전 검토 거침)", ruleID),
				Rationale:               fmt.Sprintf("동일 엔티티(%s)로 인한 %s 규칙의 반복 오탐을 줄이기 위해 예외 조건 또는 임계치 조정이 필요합니다.", target, ruleID),
				EvidenceIDs:             okIDs,
				ExpectedImpact:          "향후 유사 오탐 경보 감소",
				RiskNote:                "예외 조건이 과도하게 넓지 않도록 CR 검토 후 배포해야 합니다.",
				CounterfactualIfIgnored: "동일 규칙에서 동일 정상 패턴의 중복 경보가 계속 발생합니다.",
				PreExecutionChecks:      []string{"rules/exceptions 예외 목록과 중복 여부 확인", "positive/negative 픽스처 회귀 테스트 확인"},
				RollbackPlan:            "배포 후 미탐 우려 시 Deployments 화면에서 이전 버전으로 즉시 롤백",
			})
		} else {
			recs = append(recs, Recommendation{
				Rank:                    1,
				Action:                  "request_justification",
				Priority:                "medium",
				Confidence:              0.55,
				Target:                  target,
				BlastRadius:             "low",
				BlastRadiusDetail:       "대상 사용자에게 소명 요청만 발송하며 업무 차단 없음",
				Rationale:               fmt.Sprintf("일부 증거 조회 오류(%s)로 완전 검증이 완료되지 않았으므로 오탐 종결 전 추가 확인이 필요합니다.", strings.Join(errIDs, ", ")),
				EvidenceIDs:             okIDs,
				ExpectedImpact:          "조회 오류 해소 및 정상 행위 검증",
				RiskNote:                "미확인 상태에서의 성급한 종결 방지",
				CounterfactualIfIgnored: "검증 오류로 놓친 실제 위협을 오탐으로 조기 종결할 위험이 있습니다.",
				PreExecutionChecks:      []string{"조회 오류 원인(Splunk 권한/타임아웃) 점검 후 재조회"},
				RollbackPlan:            "소명 확인 완료 시 오탐 종결 처리로 전환",
			})
		}
	default:
		isDLP := strings.HasPrefix(strings.ToUpper(ruleID), "DET-DLP")
		if isDLP {
			if strings.EqualFold(severity, "critical") || strings.EqualFold(severity, "high") || verdictStr == "true_positive" {
				recs = append(recs, Recommendation{
					Rank:                    1,
					Action:                  "escalate",
					Priority:                "critical",
					Confidence:              0.88,
					Target:                  target,
					BlastRadius:             "low",
					BlastRadiusDetail:       "CERT 침해대응팀 에스컬레이션으로 서비스 중단 영향 없음",
					Rationale:               fmt.Sprintf("%s 규칙(%s 심각도)에서 %s 대상의 정보유출 정황(%s)이 확인되었습니다.%s 즉각적인 침해대응(CERT) 조사 및 사후 통제가 필요합니다.", ruleID, severity, target, verdictStr, stageNote),
					EvidenceIDs:             okIDs,
					ExpectedImpact:          "상위 침해대응팀 에스컬레이션 및 기밀 유출 피해 범위 파악",
					RiskNote:                "추가 전송 도메인 차단 및 계정 접근 이력 병행 점검 필요",
					CounterfactualIfIgnored: "기밀 문서·소스코드가 추가 외부 채널로 연속 반출되어 복구 불가능한 유출 피해로 확대될 수 있습니다.",
					PreExecutionChecks:      []string{"유출 의심 파일 목록 및 전송 크기 확인", "동일 사용자의 최근 7일 추가 DLP/프록시 이력 확인"},
					RollbackPlan:            "CERT 조사 결과 업무 승인 확인 시 정상 종결 및 예외 처리",
				})
				if domainTarget != "" {
					recs = append(recs, Recommendation{
						Rank:                    2,
						Action:                  "block_domain",
						Priority:                "high",
						Confidence:              0.82,
						Target:                  domainTarget,
						BlastRadius:             "medium",
						BlastRadiusDetail:       fmt.Sprintf("프록시/방화벽에서 %s 도메인 접속을 차단하므로 해당 외부 서비스 사용 부서 영향 점검 필요", domainTarget),
						Rationale:               fmt.Sprintf("유출 경로로 식별된 비인가 외부 도메인(%s)으로의 추가 데이터 반출을 차단해야 합니다.%s", domainTarget, stageNote),
						EvidenceIDs:             okIDs,
						ExpectedImpact:          "프록시/방화벽 레벨에서 동일 외부 도메인 업로드 즉시 차단",
						RiskNote:                "업무상 일시 사용 도메인일 경우 사용자 소명 확인 필요",
						CounterfactualIfIgnored: "동일 비인가 도메인을 통한 추가 파일 업로드가 계속 허용됩니다.",
						PreExecutionChecks:      []string{"domain_policy.csv 및 dlp_policy.yaml 정책 대조", "타 부서 정상 업무 사용 여부 확인"},
						RollbackPlan:            "정상 업무 도메인 확인 시 data/blocklist.csv 및 프록시 차단 목록에서 해당 도메인 제거",
					})
				}
				recs = append(recs, Recommendation{
					Rank:                    len(recs) + 1,
					Action:                  "request_justification",
					Priority:                "medium",
					Confidence:              0.75,
					Target:                  target,
					BlastRadius:             "low",
					BlastRadiusDetail:       "소명 요청 발송만 수행하며 네트워크/계정 차단 없음",
					Rationale:               fmt.Sprintf("행위 주체(%s)에게 파일 업로드 사유 및 업무 승인 여부를 공식 소명으로 확인해야 합니다.", target),
					EvidenceIDs:             okIDs,
					ExpectedImpact:          "고의 유출 vs 업무상 미숙 구분 및 증적 확보",
					RiskNote:                "고의 유출 의심 시 소명 요청과 별개로 선제 차단 유지",
					CounterfactualIfIgnored: "업무 정당성 및 고의성 여부에 대한 감사 증적이 누락됩니다.",
					PreExecutionChecks:      []string{"대상 사용자 소속 부서 및 직무 확인"},
					RollbackPlan:            "소명 접수 완료 후 후속 조치 전환",
				})
			} else {
				recs = append(recs, Recommendation{
					Rank:                    1,
					Action:                  "request_justification",
					Priority:                "high",
					Confidence:              0.8,
					Target:                  target,
					BlastRadius:             "low",
					BlastRadiusDetail:       "소명 확인 절차로 업무 중단 영향 없음",
					Rationale:               fmt.Sprintf("DLP 규칙 %s 탐지 대상(%s)의 업무 목적 확인을 위해 소명 요청이 우선 필요합니다.%s", ruleID, target, stageNote),
					EvidenceIDs:             okIDs,
					ExpectedImpact:          "비인가 업로드 경위 파악 및 DLP 정책 준수 안내",
					RiskNote:                "미소명 또는 추가 대량 반출 시 상위 에스컬레이션 전환",
					CounterfactualIfIgnored: "경계성 외부 업로드 관행이 반복되어 기밀 유출 위험이 상존합니다.",
					PreExecutionChecks:      []string{"대상 파일명 및 도메인 정책 등급 확인"},
					RollbackPlan:            "정당 업무 소명 확인 시 티켓 종결 및 필요 시 예외 튜닝",
				})
			}
		} else if entityType == "ip" || entityType == "src_ip" || ipTarget != "" {
			useIP := target
			if ipTarget != "" {
				useIP = ipTarget
			}
			recs = append(recs, Recommendation{
				Rank:                    1,
				Action:                  "block_ip",
				Priority:                "high",
				Confidence:              0.85,
				Target:                  useIP,
				BlastRadius:             "medium",
				BlastRadiusDetail:       fmt.Sprintf("IP %s 인바운드/아웃바운드 차단 — 공용 NAT·정상 스캐너 여부 사전 확인 필요", useIP),
				Rationale:               fmt.Sprintf("규칙 %s에서 출발지 IP %s 관련 위협 행위(%s)가 확인되었습니다.%s 추가 공격 시도를 막기 위해 차단 목록 등록이 필요합니다.", ruleID, useIP, verdictStr, stageNote),
				EvidenceIDs:             okIDs,
				ExpectedImpact:          "해당 공격 IP로부터의 후속 스캐닝 및 침투 요청 차단",
				RiskNote:                "사내 NAT/프록시 공용 IP 여부를 먼저 확인하세요.",
				CounterfactualIfIgnored: "동일 공격 IP의 취약점 탐색 및 침투 시도가 지속됩니다.",
				PreExecutionChecks:      []string{"web_scanners.yaml 승인 스캐너 대역 여부 확인", "svc 인덱스 2xx 성공 응답 유무 확인"},
				RollbackPlan:            "정상 파트너/모니터링 IP 확인 시 data/blocklist.csv 및 방화벽 차단 해제",
			})
			recs = append(recs, Recommendation{
				Rank:                    2,
				Action:                  "escalate",
				Priority:                "high",
				Confidence:              0.78,
				Target:                  useIP,
				BlastRadius:             "low",
				BlastRadiusDetail:       "CERT 정밀 추적 착수로 서비스 중단 영향 없음",
				Rationale:               fmt.Sprintf("공격 IP %s 요청의 내부 서비스 도달(2xx) 및 추가 침해 여부를 CERT 관점에서 추적해야 합니다.", useIP),
				EvidenceIDs:             okIDs,
				ExpectedImpact:          "후속 침해 단계 조기 차단 및 서비스 영향 분석",
				RiskNote:                "특이 영향 없을 시 방화벽/WAF 차단으로 종결 가능",
				CounterfactualIfIgnored: "공격이 이미 내부 서비스(2xx)에 성공했을 경우 후속 침해를 놓칠 수 있습니다.",
				PreExecutionChecks:      []string{"대상 웹 서버/API 엔드포인트 접근 로그 대조"},
				RollbackPlan:            "침해 미발견 확인 시 차단 유지 후 일반 티켓 종결",
			})
		} else if entityType == "host" || entityType == "dest_host" || entityType == "src_host" || hostTarget != "" {
			useHost := target
			if hostTarget != "" {
				useHost = hostTarget
			}
			br := "medium"
			brDetail := fmt.Sprintf("단말 %s의 네트워크 통신이 차단되어 사용자 업무가 일시 중단됩니다.", useHost)
			riskNote := "서버 또는 핵심 업무 단말인 경우 서비스 중단 영향 사전 확인"
			if isProdAsset {
				br = "high"
				brDetail = fmt.Sprintf("운영 환경(prod) 자산 %s 격리 시 대고객/내부 핵심 서비스 장애가 발생할 수 있습니다.", useHost)
				riskNote = "[운영 자산 격리 주의] 운영(prod) 자산으로 확인되므로 서비스 담당자 협의 및 트래픽 우회 확인 후 격리하세요. " + riskNote
			}
			recs = append(recs, Recommendation{
				Rank:                    1,
				Action:                  "isolate_endpoint",
				Priority:                "critical",
				Confidence:              0.85,
				Target:                  useHost,
				BlastRadius:             br,
				BlastRadiusDetail:       brDetail,
				Rationale:               fmt.Sprintf("단말 %s에서 %s 규칙 위협 행위(%s)가 탐지되었습니다.%s 측면이동 및 C2 확산을 막기 위해 네트워크 격리가 권고됩니다.", useHost, ruleID, verdictStr, stageNote),
				EvidenceIDs:             okIDs,
				ExpectedImpact:          "감염 의심 단말의 내부망 통신 및 확산 즉시 차단",
				RiskNote:                riskNote,
				CounterfactualIfIgnored: "감염 단말을 거점으로 측면이동(Lateral Movement) 또는 외부 C2 유출이 확산될 수 있습니다.",
				PreExecutionChecks:      []string{"asset_inventory에서 env(prod/corp) 및 소유자 확인", "EDR 악성 프로세스/해시 및 지속성 여부 확인"},
				RollbackPlan:            "포렌식 완료 및 클린 확인 후 EDR 콘솔에서 호스트 네트워크 격리 해제",
			})
		} else {
			recs = append(recs, Recommendation{
				Rank:                    1,
				Action:                  "escalate",
				Priority:                "high",
				Confidence:              0.75,
				Target:                  target,
				BlastRadius:             "low",
				BlastRadiusDetail:       "CERT 침해 조사 에스컬레이션으로 운영 영향 없음",
				Rationale:               fmt.Sprintf("규칙 %s (%s) 탐지에 대한 정밀 침해 조사 및 추가 근거 확인을 위해 CERT 에스컬레이션이 권고됩니다.%s", ruleID, target, stageNote),
				EvidenceIDs:             okIDs,
				ExpectedImpact:          "침해 대응 전담 분석 및 추가 확산 통제",
				RiskNote:                "추가 로그 확인 결과에 따라 격리·차단 조치로 즉시 전환",
				CounterfactualIfIgnored: "원인 미상의 위협 징후가 방치되어 후속 침해로 이어질 수 있습니다.",
				PreExecutionChecks:      []string{"관련 인덱스(edr/proxy/fw/dlp) 추가 상관 검색"},
				RollbackPlan:            "조사 결과 정상 확인 시 오탐 종결 처리",
			})
		}
	}

	readiness := "analyst_verify_required"
	if len(errIDs) > 0 && len(okIDs) == 0 {
		readiness = "hold_insufficient_evidence"
	} else if len(okIDs) > 0 && len(errIDs) == 0 && recs[0].Confidence >= 0.85 {
		readiness = "ready_high_confidence"
	}

	matrix := buildFallbackActionMatrix(recs, target, ipTarget, domainTarget, hostTarget, ruleID, okIDs, isProdAsset)

	return ActionPlan{
		OverallStrategy:   fmt.Sprintf("%s 규칙(심각도: %s, 판정: %s)에 대한 근거 기반 단계별 대응 권고", ruleID, severity, verdictStr),
		PrimaryAction:     recs[0].Action,
		DecisionReadiness: readiness,
		Situation: &SituationAssessment{
			ThreatLevel:         threatLevel,
			IncidentSummary:     fmt.Sprintf("규칙 %s에서 대상 %s(%s) 관련 경보(판정: %s)가 탐지되었습니다.", ruleID, target, entityType, verdictStr),
			AttackProgression:   progression,
			AssetImpactProfile:  assetProfile,
			HistoricalPrecedent: "결정적 폴백 경로(세부 이력·Splunk 능동 조사 생략됨)",
			UncertaintyGaps:     errIDs,
		},
		ActionMatrix:    matrix,
		Recommendations: recs,
	}
}

func buildFallbackActionMatrix(recs []Recommendation, entityTarget, ipTarget, domainTarget, hostTarget, ruleID string, okIDs []string, isProd bool) []ActionEvaluation {
	recMap := make(map[string]Recommendation)
	for _, r := range recs {
		recMap[r.Action] = r
	}
	matrix := make([]ActionEvaluation, 0, len(AllActionCodes))
	for _, code := range AllActionCodes {
		if r, ok := recMap[code]; ok {
			score := int(r.Confidence*100 + 0.5)
			if score < 70 {
				score = 70
			}
			verdict := "conditional"
			if r.Rank == 1 {
				verdict = "recommended"
			}
			matrix = append(matrix, ActionEvaluation{
				Action:      code,
				Verdict:     verdict,
				Score:       score,
				Target:      r.Target,
				BlastRadius: r.BlastRadius,
				Reason:      r.Rationale,
				EvidenceIDs: r.EvidenceIDs,
			})
			continue
		}

		t := entityTarget
		br := "low"
		reason := "현재 확보된 근거 기준 우선순위 권고 대상이 아닙니다."
		switch code {
		case "block_ip":
			if ipTarget != "" {
				t = ipTarget
			}
			br = "medium"
			if ipTarget == "" {
				reason = "조치 대상 IP가 특정되지 않아 제외되었습니다."
			}
		case "block_domain":
			if domainTarget != "" {
				t = domainTarget
			}
			br = "medium"
			if domainTarget == "" {
				reason = "차단 대상 외부 도메인이 확인되지 않아 제외되었습니다."
			}
		case "isolate_endpoint":
			if hostTarget != "" {
				t = hostTarget
			}
			if isProd {
				br = "high"
			} else {
				br = "medium"
			}
			if hostTarget == "" {
				reason = "격리 대상 호스트명이 특정되지 않아 제외되었습니다."
			}
		case "tune_rule":
			t = ruleID
		}
		matrix = append(matrix, ActionEvaluation{
			Action:      code,
			Verdict:     "rejected",
			Score:       25,
			Target:      t,
			BlastRadius: br,
			Reason:      reason,
			EvidenceIDs: okIDs,
		})
	}
	return matrix
}

// FormatMarkdown renders recommended actions, situation assessment, deliberation, and rationales for agent_report.
func FormatMarkdown(plan *ActionPlan) string {
	if plan == nil || len(plan.Recommendations) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("### 9. AI 권고 실행 조치 및 사유 (Recommended Actions)\n")
	if plan.DecisionReadiness != "" {
		sb.WriteString(fmt.Sprintf("- **의사결정 준비도**: `%s`", plan.DecisionReadiness))
		if plan.Situation != nil && plan.Situation.ThreatLevel != "" {
			sb.WriteString(fmt.Sprintf(" · **위협 수준**: `%s`", plan.Situation.ThreatLevel))
		}
		sb.WriteString("\n")
	}
	if plan.OverallStrategy != "" {
		sb.WriteString(fmt.Sprintf("- **전체 대응 전략**: %s\n", plan.OverallStrategy))
	}
	if plan.Situation != nil {
		if plan.Situation.IncidentSummary != "" {
			sb.WriteString(fmt.Sprintf("- **상황 요약**: %s\n", plan.Situation.IncidentSummary))
		}
		if plan.Situation.AssetImpactProfile != "" {
			sb.WriteString(fmt.Sprintf("- **자산/영향도 프로파일**: %s\n", plan.Situation.AssetImpactProfile))
		}
		if len(plan.Situation.UncertaintyGaps) > 0 {
			sb.WriteString(fmt.Sprintf("- **미확인/불확실성 항목**: %s\n", strings.Join(plan.Situation.UncertaintyGaps, "; ")))
		}
	}
	sb.WriteString("\n")

	for _, rec := range plan.Recommendations {
		citeStr := ""
		if len(rec.EvidenceIDs) > 0 {
			citeStr = fmt.Sprintf(" `[근거: %s]`", strings.Join(rec.EvidenceIDs, ", "))
		}
		brStr := ""
		if rec.BlastRadius != "" {
			brStr = fmt.Sprintf(" · 폭발반경 `%s`", rec.BlastRadius)
		}
		sb.WriteString(fmt.Sprintf("%d. **%s** (`%s` · 우선순위 `%s` · 대상 `%s` · 신뢰도 `%.0f%%`%s)%s\n",
			rec.Rank, ActionLabel(rec.Action), rec.Action, rec.Priority, rec.Target, rec.Confidence*100, brStr, citeStr))
		sb.WriteString(fmt.Sprintf("   - **추천 사유**: %s\n", rec.Rationale))
		if rec.ExpectedImpact != "" {
			sb.WriteString(fmt.Sprintf("   - **기대 효과**: %s\n", rec.ExpectedImpact))
		}
		if rec.BlastRadiusDetail != "" {
			sb.WriteString(fmt.Sprintf("   - **폭발 반경 상세**: %s\n", rec.BlastRadiusDetail))
		}
		if rec.CounterfactualIfIgnored != "" {
			sb.WriteString(fmt.Sprintf("   - **미조치 시 예상 결과**: %s\n", rec.CounterfactualIfIgnored))
		}
		if len(rec.PreExecutionChecks) > 0 {
			sb.WriteString(fmt.Sprintf("   - **실행 전 체크리스트**: %s\n", strings.Join(rec.PreExecutionChecks, " / ")))
		}
		if rec.RollbackPlan != "" {
			sb.WriteString(fmt.Sprintf("   - **롤백 계획**: %s\n", rec.RollbackPlan))
		}
		if rec.RiskNote != "" {
			sb.WriteString(fmt.Sprintf("   - **주의사항**: %s\n", rec.RiskNote))
		}
	}

	if len(plan.ActionMatrix) > 0 {
		sb.WriteString("\n#### 7대 실행 조치 궤적 비교\n")
		for _, m := range plan.ActionMatrix {
			sb.WriteString(fmt.Sprintf("- **%s** (`%s`, 점수 `%d/100`, 폭발반경 `%s`, 대상 `%s`): %s\n",
				ActionLabel(m.Action), m.Verdict, m.Score, m.BlastRadius, m.Target, m.Reason))
		}
	}

	if plan.Deliberation != nil {
		sb.WriteString(fmt.Sprintf("\n#### 정밀 심의 요약 (`%s`)\n", plan.Deliberation.Mode))
		sb.WriteString(fmt.Sprintf("- Splunk 능동 검색 `%d`회 · 로컬 컨텍스트 조회 `%d`회 · 레드팀 검증 `%v` (합의도 `%.0f%%`) · 소요시간 `%dms`\n",
			plan.Deliberation.SearchesRun, plan.Deliberation.LookupsRun, plan.Deliberation.CriticReviewed, plan.Deliberation.CriticAgreementScore*100, plan.Deliberation.DurationMs))
		for _, ch := range plan.Deliberation.CriticChallenges {
			statusTxt := "기각/참고"
			if ch.Adopted {
				statusTxt = "반영됨"
			}
			sb.WriteString(fmt.Sprintf("  - `[%s/%s]` %s → **%s**: %s\n", ch.Axis, ch.Severity, ch.Challenge, statusTxt, ch.Resolution))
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
