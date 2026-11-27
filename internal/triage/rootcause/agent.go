package rootcause

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"logccino/internal/llm"
	"logccino/internal/llm/redact"
	"logccino/internal/prompts"
	"logccino/internal/splguard"
	"logccino/internal/splunk"
	"logccino/internal/store"
	"logccino/internal/triage/evidence"
	"logccino/internal/triage/verifier"
)

type RootCause struct {
	Summary     string   `json:"summary"`
	Category    string   `json:"category"`
	EntryPoint  string   `json:"entry_point"`
	EvidenceIDs []string `json:"evidence_ids"`
	Confidence  float64  `json:"confidence"`
}

type ChainStage struct {
	Order       int      `json:"order"`
	Phase       string   `json:"phase"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Status      string   `json:"status"` // confirmed, blocked, inferred, potential_next, unverified
	IsCurrent   bool     `json:"is_current"`
	EvidenceIDs []string `json:"evidence_ids"`
	Indicators  []string `json:"indicators"`
	Mitigation  string   `json:"mitigation"`
}

type AttackChain struct {
	RootCause            RootCause    `json:"root_cause"`
	CurrentStageIndex    int          `json:"current_stage_index"`
	CurrentStatusSummary string       `json:"current_status_summary"`
	Stages               []ChainStage `json:"stages"`
	SearchQueriesRun     int          `json:"search_queries_run"`
	VerificationWarnings []string     `json:"verification_warnings,omitempty"`
	Verified             bool         `json:"verified"`
}

type Agent struct {
	llmCli       llm.Client
	splunkCli    *splunk.Client
	guard        *splguard.Guard
	store        *store.Store
	redactFields []string
	maxSearches  int
}

func New(cli llm.Client, splCli *splunk.Client, st *store.Store) *Agent {
	return &Agent{
		llmCli:       cli,
		splunkCli:    splCli,
		guard:        splguard.New(splCli),
		store:        st,
		redactFields: []string{"user", "src_user", "email", "dest_host", "src_host", "host"},
		maxSearches:  4,
	}
}

func (a *Agent) SetRedactFields(fields []string) {
	if len(fields) > 0 {
		a.redactFields = fields
	}
}

func (a *Agent) SetMaxSearches(n int) {
	if n > 0 {
		a.maxSearches = n
	}
}

const defaultRootCauseFallback = `You are an elite SOC Root Cause & Attack-Chain Investigator.
Inspect the <DATA> block and call search_splunk to verify upstream root cause and downstream lateral/exfiltration activity.
Never invent evidence IDs or indicators. Output strict JSON with root_cause, current_stage_index, current_status_summary, and ordered stages.`

type splunkSearchArgs struct {
	SPL      string `json:"spl"`
	Earliest string `json:"earliest"`
	Latest   string `json:"latest"`
	Purpose  string `json:"purpose"`
}

var indexExprRegex = regexp.MustCompile(`(?i)\bindex\s*=\s*"?([a-zA-Z0-9_*]+)"?`)

func (a *Agent) Investigate(ctx context.Context, ticketID int, alertID, ruleID, entityType, entityValue string, verdict *verifier.VerdictPayload, est *evidence.Store) (*AttackChain, error) {
	if a == nil || a.llmCli == nil {
		return nil, fmt.Errorf("rootcause agent not initialized")
	}

	var evSummary strings.Builder
	if est != nil {
		for _, it := range est.List() {
			evSummary.WriteString(fmt.Sprintf("[%s] Status: %s, Count: %d, TimeRange: %s, Query: %s\nData: %s\n\n",
				it.ID, it.Status, it.RowCount, it.TimeRange, it.Query, it.SummaryJSON))
		}
	}

	verdictSummary := "{}"
	if verdict != nil {
		if b, err := json.Marshal(verdict); err == nil {
			verdictSummary = string(b)
		}
	}

	red := redact.New()
	rawUserMsg := fmt.Sprintf(`Alert ID: %s
Rule ID: %s
Target Entity: %s (%s)

Initial Triage Verdict Summary:
<DATA>
%s
</DATA>

Pre-collected Evidence Ledger:
<DATA>
%s
</DATA>

Investigate the incident like pulling a thread ("실타래처럼"):
1. Use search_splunk to check upstream root cause and downstream progression if additional context is needed.
2. Identify root_cause, build ordered stages from initial cause through current stage to potential final breach/impact, and pinpoint current_stage_index.
3. Return strict JSON conforming to the attack_chain schema.`,
		alertID, ruleID, entityValue, entityType, verdictSummary, evSummary.String())

	redactedUserMsg, appliedFields := red.RedactText(rawUserMsg, a.redactFields)
	if entityType == "user" && entityValue != "" {
		tok := red.Tokenize("USER", entityValue)
		if strings.Contains(redactedUserMsg, entityValue) {
			redactedUserMsg = strings.ReplaceAll(redactedUserMsg, entityValue, tok)
			appliedFields = appendUnique(appliedFields, "user")
		}
	}

	systemPrompt, promptVer := prompts.Load("rootcause_v1.md", defaultRootCauseFallback)
	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: redactedUserMsg},
	}

	searchTool := llm.Tool{
		Type: "function",
		Function: llm.FunctionSpec{
			Name:        "search_splunk",
			Description: "Execute a read-only, SPL-guarded Splunk search against an explicit allowed index (waf, edr, fw, svc, dlp, proxy, ids, soc_alerts) within <=7 days to trace upstream root cause or downstream progression. Appends a new Evidence ID (E9, E10, ...) to the ticket ledger.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"spl":      map[string]any{"type": "string", "description": "Valid Splunk SPL starting with an explicit allowed index=<name>, no modifying commands."},
					"earliest": map[string]any{"type": "string", "description": "Start time relative to now, within 7 days (e.g. -24h, -48h, -7d). Defaults to -24h."},
					"latest":   map[string]any{"type": "string", "description": "End time (e.g. now). Defaults to now."},
					"purpose":  map[string]any{"type": "string", "description": "Brief investigative reason for this query."},
				},
				"required": []string{"spl", "purpose"},
			},
		},
	}

	chainSchema := &llm.JSONSchema{
		Name:   "attack_chain",
		Strict: false,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"root_cause": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"summary":      map[string]any{"type": "string"},
						"category":     map[string]any{"type": "string"},
						"entry_point":  map[string]any{"type": "string"},
						"evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"confidence":   map[string]any{"type": "number"},
					},
					"required": []string{"summary", "category", "entry_point", "evidence_ids", "confidence"},
				},
				"current_stage_index":    map[string]any{"type": "integer"},
				"current_status_summary": map[string]any{"type": "string"},
				"stages": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"order":        map[string]any{"type": "integer"},
							"phase":        map[string]any{"type": "string"},
							"title":        map[string]any{"type": "string"},
							"description":  map[string]any{"type": "string"},
							"status":       map[string]any{"type": "string"},
							"is_current":   map[string]any{"type": "boolean"},
							"evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"indicators":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"mitigation":   map[string]any{"type": "string"},
						},
						"required": []string{"order", "phase", "title", "description", "status", "is_current", "evidence_ids"},
					},
				},
			},
			"required": []string{"root_cause", "current_stage_index", "current_status_summary", "stages"},
		},
	}

	var tools []llm.Tool
	maxIters := 1
	if a.splunkCli != nil {
		tools = []llm.Tool{searchTool}
		maxIters = a.maxSearches + 1
	}

	start := time.Now()
	var totalPromptTok, totalCompTok int
	var finalResp llm.Response
	var lastErr error
	searchesRun := 0

	for step := 0; step < maxIters; step++ {
		var resp llm.Response
		var usage llm.Usage
		var err error
		if len(tools) > 0 && step < a.maxSearches {
			// Request tool calls or JSON; omit strict JSONSchema during tool loop unless no tools left
			resp, usage, err = a.llmCli.Chat(ctx, messages, tools, chainSchema)
		} else {
			resp, usage, err = a.llmCli.Chat(ctx, messages, nil, chainSchema)
		}
		totalPromptTok += usage.PromptTokens
		totalCompTok += usage.CompletionTokens
		if err != nil {
			lastErr = err
			break
		}
		finalResp = resp

		if len(resp.ToolCalls) == 0 || step >= a.maxSearches {
			break
		}

		messages = append(messages, llm.Message{
			Role:      "assistant",
			Content:   resp.Content,
			ToolCalls: resp.ToolCalls,
		})

		for _, tc := range resp.ToolCalls {
			var toolContent string
			if tc.Function.Name != "search_splunk" {
				toolContent = fmt.Sprintf(`{"status":"error","error":"unsupported tool %q"}`, tc.Function.Name)
			} else {
				var executedOK bool
				toolContent, executedOK = a.executeSplunkSearch(ctx, ticketID, tc.Function.Arguments, entityType, entityValue, red, est)
				if executedOK {
					searchesRun++
				}
			}
			messages = append(messages, llm.Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Content:    toolContent,
			})
		}
	}

	// If the final loop turn still had tool calls without final JSON content, request synthesis cleanly
	if lastErr == nil && strings.TrimSpace(finalResp.Content) == "" && len(finalResp.ToolCalls) > 0 {
		messages = append(messages, llm.Message{
			Role:    "user",
			Content: "검색 결과를 바탕으로 이제 최종 attack_chain JSON만 출력하세요.",
		})
		resp, usage, err := a.llmCli.Chat(ctx, messages, nil, chainSchema)
		totalPromptTok += usage.PromptTokens
		totalCompTok += usage.CompletionTokens
		if err != nil {
			lastErr = err
		} else {
			finalResp = resp
		}
	}

	latencyMs := int(time.Since(start).Milliseconds())
	if a.store != nil {
		status := "ok"
		if lastErr != nil {
			status = "error"
		}
		_ = a.store.RecordLLMCall(
			ticketID, "rootcause", a.llmCli.GetModel(), "chat_completions", promptVer,
			redact.InputHash(redactedUserMsg), strings.Join(appliedFields, ","),
			totalPromptTok, totalCompTok, latencyMs, 0, status,
		)
	}
	if lastErr != nil {
		return nil, fmt.Errorf("rootcause LLM error: %w", lastErr)
	}

	restored := red.Restore(finalResp.Content)
	cleanJSON := stripCodeFences(restored)

	var chain AttackChain
	if err := json.Unmarshal([]byte(cleanJSON), &chain); err != nil || len(chain.Stages) == 0 {
		chain = buildFallbackChain(ruleID, entityType, entityValue, verdict, est, err)
	}
	chain.SearchQueriesRun = searchesRun

	VerifyChain(&chain, est)
	return &chain, nil
}

func (a *Agent) executeSplunkSearch(ctx context.Context, ticketID int, rawArgs, entityType, entityValue string, red *redact.Redactor, est *evidence.Store) (string, bool) {
	stepStart := time.Now()
	var args splunkSearchArgs
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		return fmt.Sprintf(`{"status":"error","error":"invalid JSON arguments: %s"}`, escapeJSONStr(err.Error())), false
	}

	spl := strings.TrimSpace(red.Restore(args.SPL))
	earliest := strings.TrimSpace(args.Earliest)
	if earliest == "" {
		earliest = "-24h"
	}
	latest := strings.TrimSpace(args.Latest)
	if latest == "" {
		latest = "now"
	}
	timeRange := earliest + " ~ " + latest

	// Strict pre-check: require explicit allowed index and reject unbounded time range before calling guard.Validate
	if err := validateExplicitSearchScope(spl, earliest); err != nil {
		item := addEvidenceIfStore(est, spl, timeRange, evidence.StatusDenied, nil)
		a.recordSearchAudit(ticketID, spl, fmt.Sprintf("denied: %v", err), "denied", int(time.Since(stepStart).Milliseconds()))
		return marshalSearchToolResult(itemID(item), "denied", 0, "", err.Error()), false
	}

	// Normalize quoted index syntax like index="waf" -> index=waf for splguard compatibility
	normalizedSPL := indexExprRegex.ReplaceAllString(spl, "index=$1")
	safeSPL, gErr := a.guard.Validate(ctx, normalizedSPL, earliest, latest)
	if gErr != nil {
		item := addEvidenceIfStore(est, spl, timeRange, evidence.StatusDenied, nil)
		a.recordSearchAudit(ticketID, spl, fmt.Sprintf("denied: %v", gErr), "denied", int(time.Since(stepStart).Milliseconds()))
		return marshalSearchToolResult(itemID(item), "denied", 0, "", gErr.Error()), false
	}

	sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rows, sErr := a.splunkCli.Export(sCtx, safeSPL, earliest, latest, 25)
	elapsed := int(time.Since(stepStart).Milliseconds())

	if sErr != nil {
		status := evidence.StatusError
		if errors.Is(sErr, context.DeadlineExceeded) || errors.Is(sCtx.Err(), context.DeadlineExceeded) {
			status = evidence.StatusTimeout
		}
		item := addEvidenceIfStore(est, safeSPL, timeRange, status, nil)
		a.recordSearchAudit(ticketID, safeSPL, sErr.Error(), string(status), elapsed)
		return marshalSearchToolResult(itemID(item), string(status), 0, "", sErr.Error()), true
	}

	if len(rows) == 0 {
		item := addEvidenceIfStore(est, safeSPL, timeRange, evidence.StatusEmpty, nil)
		a.recordSearchAudit(ticketID, safeSPL, "0 rows returned", "empty", elapsed)
		return marshalSearchToolResult(itemID(item), "empty", 0, "[]", "No matching events found in specified time range."), true
	}

	item := addEvidenceIfStore(est, safeSPL, timeRange, evidence.StatusOk, rows)
	summary := ""
	if item != nil {
		summary, _ = red.RedactText(item.SummaryJSON, a.redactFields)
		if entityType == "user" && entityValue != "" {
			tok := red.Tokenize("USER", entityValue)
			summary = strings.ReplaceAll(summary, entityValue, tok)
		}
	}
	a.recordSearchAudit(ticketID, safeSPL, fmt.Sprintf("%d rows returned (%s)", len(rows), itemID(item)), "ok", elapsed)
	return marshalSearchToolResult(itemID(item), "ok", len(rows), summary, ""), true
}

func validateExplicitSearchScope(spl, earliest string) error {
	if strings.TrimSpace(spl) == "" {
		return fmt.Errorf("empty SPL query")
	}
	matches := indexExprRegex.FindAllStringSubmatch(spl, -1)
	if len(matches) == 0 {
		return fmt.Errorf("explicit allowed index=<name> clause is required in rootcause search")
	}
	for _, m := range matches {
		idx := strings.ToLower(strings.TrimSpace(m[1]))
		if idx == "*" {
			return fmt.Errorf("wildcard index '*' is not allowed")
		}
		if !splguard.AllowedIndexes[idx] {
			return fmt.Errorf("index '%s' is not in allowed index whitelist", idx)
		}
	}

	lowerEarliest := strings.ToLower(strings.TrimSpace(earliest))
	if lowerEarliest == "0" || lowerEarliest == "all" {
		return fmt.Errorf("unbounded earliest time '%s' is not allowed (max 7 days)", earliest)
	}
	if strings.HasPrefix(lowerEarliest, "-") {
		numPart := strings.TrimPrefix(lowerEarliest, "-")
		for _, suffix := range []string{"d@d", "d"} {
			if strings.HasSuffix(numPart, suffix) {
				daysStr := strings.TrimSuffix(numPart, suffix)
				if d, err := strconv.Atoi(daysStr); err == nil && d > 7 {
					return fmt.Errorf("earliest time '%s' exceeds maximum 7 days", earliest)
				}
			}
		}
	}
	return nil
}

func (a *Agent) recordSearchAudit(ticketID int, spl, outSum, status string, latencyMs int) {
	if a.store == nil || a.store.DB() == nil {
		return
	}
	if len(spl) > 500 {
		spl = spl[:500] + "..."
	}
	if len(outSum) > 800 {
		outSum = outSum[:800] + "..."
	}
	_, _ = a.store.DB().Exec(`
		INSERT INTO agent_runs (parent_role, ticket_id, agent_name, action_type, target_name, input_summary, output_summary, status, latency_ms, created_at)
		VALUES ('rootcause', ?, 'rootcause-investigator', 'splunk_search', 'search_splunk', ?, ?, ?, ?, CURRENT_TIMESTAMP)
	`, ticketID, spl, outSum, status, latencyMs)
}

func addEvidenceIfStore(est *evidence.Store, query, timeRange string, status evidence.Status, rows []map[string]any) *evidence.Item {
	if est == nil {
		return nil
	}
	return est.Add(query, timeRange, status, rows)
}

func itemID(it *evidence.Item) string {
	if it == nil {
		return ""
	}
	return it.ID
}

func marshalSearchToolResult(eid, status string, rowCount int, sampleRows, errMsg string) string {
	res := map[string]any{
		"evidence_id": eid,
		"status":      status,
		"row_count":   rowCount,
	}
	if sampleRows != "" {
		res["sample_rows"] = sampleRows
	}
	if errMsg != "" {
		res["message"] = errMsg
	}
	b, _ := json.Marshal(res)
	return string(b)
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

func escapeJSONStr(s string) string {
	b, _ := json.Marshal(s)
	if len(b) >= 2 {
		return string(b[1 : len(b)-1])
	}
	return s
}

func buildFallbackChain(ruleID, entityType, entityValue string, verdict *verifier.VerdictPayload, est *evidence.Store, parseErr error) AttackChain {
	var okIDs []string
	if est != nil {
		for _, it := range est.List() {
			if it.Status == evidence.StatusOk && it.RowCount > 0 {
				okIDs = append(okIDs, it.ID)
			}
		}
	}

	verdictStr := "needs_more_info"
	if verdict != nil && verdict.Verdict != "" {
		verdictStr = verdict.Verdict
	}

	firstStatus := "inferred"
	var stage1IDs []string
	if len(okIDs) > 0 {
		firstStatus = "confirmed"
		stage1IDs = []string{okIDs[0]}
	}

	note := "구조화된 공격 경로 응답을 생성하지 못해 결정적 근거 요약으로 대체함"
	if parseErr != nil {
		note = fmt.Sprintf("응답 파싱 실패로 결정적 대체 경로 생성 (%v)", parseErr)
	}

	return AttackChain{
		RootCause: RootCause{
			Summary:     fmt.Sprintf("%s 규칙 탐지 이벤트 (%s: %s)", ruleID, entityType, entityValue),
			Category:    "unknown",
			EntryPoint:  fmt.Sprintf("%s (%s)", entityValue, entityType),
			EvidenceIDs: stage1IDs,
			Confidence:  0.5,
		},
		CurrentStageIndex:    1,
		CurrentStatusSummary: fmt.Sprintf("초기 탐지(%s) 판정 기준 현재 단계 확인 필요 (%s)", verdictStr, note),
		Stages: []ChainStage{
			{
				Order:       1,
				Phase:       "Detection",
				Title:       fmt.Sprintf("%s 탐지 이벤트 발생", ruleID),
				Description: fmt.Sprintf("대상 %s (%s) 관련 탐지 로그가 수집됨.", entityValue, entityType),
				Status:      firstStatus,
				IsCurrent:   true,
				EvidenceIDs: stage1IDs,
				Indicators:  []string{entityValue},
				Mitigation:  "추가 Splunk 상관 검색 및 분석가 재분석 실행 권고",
			},
			{
				Order:       2,
				Phase:       "Potential Impact",
				Title:       "후속 침해 확산 가능성 점검",
				Description: "원인 행위 이후 내부 확산 또는 데이터 유출 여부를 추가 확인해야 함.",
				Status:      "potential_next",
				IsCurrent:   false,
				EvidenceIDs: nil,
				Mitigation:  "연관 호스트/계정 행위 격리 검토",
			},
		},
	}
}

// FormatMarkdown renders a structured summary section for inclusion in agent_report.
func FormatMarkdown(chain *AttackChain) string {
	if chain == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("### 8. 근본 원인 및 공격 경로 추적 (실타래 분석)\n")
	rcCites := ""
	if len(chain.RootCause.EvidenceIDs) > 0 {
		rcCites = fmt.Sprintf(" `[근거: %s]`", strings.Join(chain.RootCause.EvidenceIDs, ", "))
	}
	sb.WriteString(fmt.Sprintf("- **근본 원인**: %s (분류: `%s`, 진입점: `%s`, 신뢰도: `%.0f%%`)%s\n",
		chain.RootCause.Summary, chain.RootCause.Category, chain.RootCause.EntryPoint, chain.RootCause.Confidence*100, rcCites))
	sb.WriteString(fmt.Sprintf("- **현재 진행 상태 (Step %d/%d)**: %s\n",
		chain.CurrentStageIndex, len(chain.Stages), chain.CurrentStatusSummary))
	sb.WriteString(fmt.Sprintf("- **Splunk 교차 검증 검색**: `%d`회 실행\n\n", chain.SearchQueriesRun))

	for _, st := range chain.Stages {
		curMark := ""
		if st.IsCurrent {
			curMark = " **[CURRENT · 현재 단계]**"
		}
		citeStr := ""
		if len(st.EvidenceIDs) > 0 {
			citeStr = fmt.Sprintf(" `[근거: %s]`", strings.Join(st.EvidenceIDs, ", "))
		}
		sb.WriteString(fmt.Sprintf("%d. **[%s] %s** (`%s`)%s — %s%s\n",
			st.Order, st.Phase, st.Title, st.Status, curMark, st.Description, citeStr))
	}

	if len(chain.VerificationWarnings) > 0 {
		sb.WriteString("\n> **근거 검증 경고**:\n")
		for _, w := range chain.VerificationWarnings {
			sb.WriteString(fmt.Sprintf("> - %s\n", w))
		}
	}
	return sb.String()
}

func appendUnique(fields []string, target string) []string {
	for _, f := range fields {
		if f == target {
			return fields
		}
	}
	return append(fields, target)
}
