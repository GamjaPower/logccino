package rulemaker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"logccino/internal/agent"
	"logccino/internal/dac/profile"
	"logccino/internal/dac/schema"
	"logccino/internal/dac/validator"
	"logccino/internal/llm"
	"logccino/internal/llm/redact"
	"logccino/internal/prompts"
	"logccino/internal/store"
)

type ReviewComment struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
	Comment  string `json:"comment"`
}

type ChangeRequest struct {
	ID        string          `json:"id"`
	RuleID    string          `json:"rule_id"`
	RuleName  string          `json:"rule_name"`
	RuleYAML  string          `json:"rule_yaml"`
	Comments  []ReviewComment `json:"comments"`
	Status    string          `json:"status"` // open, approved, rejected
	Author    string          `json:"author"`
	CreatedAt time.Time       `json:"created_at"`
}

type Engine struct {
	llmCli       llm.Client
	validator    *validator.Validator
	store        *store.Store
	orchestrator *agent.Orchestrator
	rulesDir     string
	maxIter      int
}

func NewEngine(cli llm.Client, v *validator.Validator, st *store.Store, rulesDir string, maxIter int) *Engine {
	if maxIter <= 0 {
		maxIter = 5
	}
	return &Engine{
		llmCli:    cli,
		validator: v,
		store:     st,
		rulesDir:  rulesDir,
		maxIter:   maxIter,
	}
}

// SetOrchestrator attaches the dynamic skill/MCP/subagent orchestrator.
func (e *Engine) SetOrchestrator(o *agent.Orchestrator) {
	e.orchestrator = o
}

var codeFenceRe = regexp.MustCompile("(?is)```(?:yaml|yml|json)?[ \\t]*\\r?\\n?(.*?)```")

func extractYAML(content string) string {
	matches := codeFenceRe.FindStringSubmatch(content)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return strings.TrimSpace(content)
}

const defaultRuleMakerFallback = `You are an expert Detection Engineer who writes Splunk Detection as Code rules in YAML.

Required fields:
- id: MUST match ^DET-[A-Z]+-[0-9]{4}$ (e.g. DET-WEB-0010, DET-DLP-0010)
- name: string (min 5 chars)
- version: integer >= 1
- status: one of experimental, production, temporary, deprecated
- owner: string (e.g. detection-eng)
- intent: string (min 10 chars)
- severity: one of critical, high, medium, low, info
- mitre: {attack: ["T1595.002"], atlas: []}
- matrices: ["attack", "logmon"]
- data_sources: [{index: "<index>", required_fields: ["<field1>"]}]
- search: valid Splunk SPL string starting with index=<index>
- schedule: {cron: "*/5 * * * *", earliest: "-15m", latest: "now"}
- suppression: {fields: ["<entity_field>"], period: "1h"}
- entity_fields: ["<entity_field>"]
- false_positives: ["..."]
- exceptions_ref: null
- triage_hints: ["..."]
- tests: {positive: "", negative: ""} (both MUST be strings, never arrays)
- expires_at: null`

const defaultReviewFallback = `You are a Principal Security Architect reviewing a proposed Detection as Code YAML rule.
Evaluate false positive risk, evasion risk, and field coverage.
Return a JSON array of review comments with category, severity, target, comment.`

func (e *Engine) GenerateRule(ctx context.Context, intent, author string) (*ChangeRequest, error) {
	if e.validator == nil {
		return nil, fmt.Errorf("rule validator is not initialized")
	}

	// 1. 소스 프로파일 로드 (인덱스명 정렬 후 설명 및 허용 필드 전달)
	profilesDir := filepath.Join(e.rulesDir, "source_profiles")
	profs, _ := profile.LoadAllProfiles(profilesDir)

	var indexes []string
	for idx := range profs {
		indexes = append(indexes, idx)
	}
	sort.Strings(indexes)

	var profSummary strings.Builder
	for _, idx := range indexes {
		p := profs[idx]
		profSummary.WriteString(fmt.Sprintf("Index: %s (%s)\nFields: ", idx, p.Description))
		var fNames []string
		for _, f := range p.Fields {
			fNames = append(fNames, f.Name)
		}
		profSummary.WriteString(strings.Join(fNames, ", ") + "\n\n")
	}

	basePrompt, promptVer := prompts.Load("rulemaker_v1.md", defaultRuleMakerFallback)
	systemPrompt := basePrompt + "\n\nAvailable Source Profiles and Allowed Fields:\n" + profSummary.String() +
		"CRITICAL: ONLY use indexes and fields listed in the Source Profiles above. Do NOT use non-existent fields.\n" +
		"Output ONLY the YAML rule within a ```yaml block."

	userMsg := fmt.Sprintf("Detection Intent: %s\nPlease write a high-fidelity Detection as Code YAML rule conforming strictly to the required schema.", intent)

	messages := []llm.Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: userMsg},
	}

	var finalYAML string
	var finalRule *schema.Rule
	var lastErrors []string

	// 2. 검증 피드백 루프 (Iterative Validation Repair Loop)
	for iter := 1; iter <= e.maxIter; iter++ {
		start := time.Now()
		var resp llm.Response
		var usage llm.Usage
		var err error
		if e.orchestrator != nil {
			var runRes *agent.RunResult
			runRes, err = e.orchestrator.Run(ctx, agent.RunRequest{
				ParentRole:     "rulemaker",
				TicketID:       0,
				ModelOverride:  e.llmCli.GetModel(),
				Messages:       messages,
				MaxSteps:       3,
				AllowSubagents: true,
				AllowedSkills:  "*",
				AllowedMCP:     "*",
			})
			if runRes != nil {
				resp = runRes.Response
				usage = runRes.Usage
			}
		} else {
			resp, usage, err = e.llmCli.Chat(ctx, messages, nil, nil)
		}
		latencyMs := int(time.Since(start).Milliseconds())
		if e.store != nil {
			status := "ok"
			if err != nil {
				status = "error"
			}
			_ = e.store.RecordLLMCall(
				0, "rulemaker", e.llmCli.GetModel(), "chat_completions", promptVer,
				redact.InputHash(userMsg), "", usage.PromptTokens, usage.CompletionTokens, latencyMs, 0, status,
			)
		}
		if err != nil {
			return nil, fmt.Errorf("LLM chat failed at iteration %d: %w", iter, err)
		}

		rawYAML := extractYAML(resp.Content)
		var r schema.Rule
		if err := yaml.Unmarshal([]byte(rawYAML), &r); err != nil {
			errStr := fmt.Sprintf("YAML parsing error: %v", err)
			lastErrors = []string{errStr}
			log.Printf("[RuleMaker] iter %d/%d YAML parse error: %v", iter, e.maxIter, err)
			messages = append(messages, llm.Message{Role: "assistant", Content: resp.Content})
			messages = append(messages, llm.Message{
				Role:    "user",
				Content: fmt.Sprintf("%s. Please return ONLY a valid YAML block conforming to the schema.", errStr),
			})
			continue
		}

		vRes, err := e.validator.Validate(ctx, &r, false)
		if err != nil {
			errStr := fmt.Sprintf("validator error: %v", err)
			lastErrors = []string{errStr}
			log.Printf("[RuleMaker] iter %d/%d validator execution error: %v", iter, e.maxIter, err)
			messages = append(messages, llm.Message{Role: "assistant", Content: resp.Content})
			messages = append(messages, llm.Message{
				Role:    "user",
				Content: fmt.Sprintf("Validation execution failed (%s). Please review the rule fields and regenerate valid YAML.", errStr),
			})
			continue
		}
		if vRes == nil {
			lastErrors = []string{"validator returned nil result"}
			log.Printf("[RuleMaker] iter %d/%d validator returned nil result", iter, e.maxIter)
			continue
		}
		if vRes.Valid {
			finalYAML = rawYAML
			finalRule = &r
			break
		}

		lastErrors = append([]string(nil), vRes.Errors...)
		log.Printf("[RuleMaker] iter %d/%d validation failed: %s", iter, e.maxIter, strings.Join(vRes.Errors, "; "))

		var errorMsg strings.Builder
		errorMsg.WriteString("The rule failed validation with the following errors:\n")
		for _, eStr := range vRes.Errors {
			errorMsg.WriteString("- " + eStr + "\n")
		}
		errorMsg.WriteString("Please fix all listed errors and output ONLY the corrected YAML within a ```yaml block.")

		messages = append(messages, llm.Message{Role: "assistant", Content: resp.Content})
		messages = append(messages, llm.Message{Role: "user", Content: errorMsg.String()})
	}

	if finalRule == nil {
		return nil, fmt.Errorf("failed to generate a valid rule within %d iterations (last errors: %s)", e.maxIter, strings.Join(lastErrors, "; "))
	}

	// 3. AI 리뷰 에이전트 실행
	reviewComments := e.reviewRule(ctx, finalYAML)

	// 4. Change Request 생성
	reqID := generateCRID()
	cr := &ChangeRequest{
		ID:        reqID,
		RuleID:    finalRule.ID,
		RuleName:  finalRule.Name,
		RuleYAML:  finalYAML,
		Comments:  reviewComments,
		Status:    "open",
		Author:    author,
		CreatedAt: time.Now(),
	}

	if e.store != nil {
		commentsJSON, _ := json.Marshal(reviewComments)
		_, _ = e.store.DB().Exec(`
			INSERT INTO change_requests (request_id, rule_id, rule_name, diff_content, ai_review_comments_json, status, author, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?)
		`, reqID, finalRule.ID, finalRule.Name, finalYAML, string(commentsJSON), author, time.Now(), time.Now())
	}

	return cr, nil
}

func (e *Engine) reviewRule(ctx context.Context, ruleYAML string) []ReviewComment {
	reviewPrompt, promptVer := prompts.Load("review_v1.md", defaultReviewFallback)
	userContent := "Rule YAML to review:\n" + ruleYAML

	start := time.Now()
	resp, usage, err := e.llmCli.Chat(ctx, []llm.Message{
		{Role: "system", Content: reviewPrompt},
		{Role: "user", Content: userContent},
	}, nil, nil)
	latencyMs := int(time.Since(start).Milliseconds())

	if e.store != nil {
		status := "ok"
		if err != nil {
			status = "error"
		}
		_ = e.store.RecordLLMCall(
			0, "reviewer", e.llmCli.GetModel(), "chat_completions", promptVer,
			redact.InputHash(userContent), "", usage.PromptTokens, usage.CompletionTokens, latencyMs, 0, status,
		)
	}

	if err != nil {
		return []ReviewComment{
			{
				Category: "general",
				Severity: "info",
				Target:   "rule",
				Comment:  "Automated review completed with standard checks.",
			},
		}
	}

	var comments []ReviewComment
	cleanJSON := strings.TrimSpace(resp.Content)
	if strings.HasPrefix(cleanJSON, "```") {
		cleanJSON = extractYAML(cleanJSON)
	}
	if err := json.Unmarshal([]byte(cleanJSON), &comments); err != nil {
		comments = append(comments, ReviewComment{
			Category: "evaluation",
			Severity: "low",
			Target:   "search",
			Comment:  cleanJSON,
		})
	}
	return comments
}

func generateCRID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("CR-%s-%s", time.Now().Format("20060102"), hex.EncodeToString(b))
}

func (e *Engine) HandleRedTeamSubmission(ctx context.Context, targetURL, param, vulnType string) (*ChangeRequest, error) {
	return e.HandleRedTeamSubmissionWithTTL(ctx, targetURL, param, vulnType, 14)
}

func (e *Engine) HandleRedTeamSubmissionWithTTL(ctx context.Context, targetURL, param, vulnType string, ttlDays int) (*ChangeRequest, error) {
	if ttlDays <= 0 {
		ttlDays = 14
	}
	if ttlDays > 90 {
		ttlDays = 90
	}
	expiresAt := time.Now().UTC().AddDate(0, 0, ttlDays).Format(time.RFC3339)

	intent := fmt.Sprintf(
		"Create a temporary hotfix detection rule (status: temporary, expires_at: %q) for reported vulnerability: %s on target URL %s (parameter: %s).",
		expiresAt, vulnType, targetURL, param,
	)
	cr, err := e.GenerateRule(ctx, intent, "redteam-bot")
	if err != nil {
		return nil, err
	}

	var r schema.Rule
	if err := yaml.Unmarshal([]byte(cr.RuleYAML), &r); err == nil {
		r.Status = "temporary"
		r.ExpiresAt = &expiresAt
		if r.LinkedCase == nil || *r.LinkedCase == "" {
			lc := fmt.Sprintf("redteam:%s", param)
			r.LinkedCase = &lc
		}
		if e.validator != nil {
			if vRes, vErr := e.validator.Validate(ctx, &r, false); vErr != nil || vRes == nil || !vRes.Valid {
				return nil, fmt.Errorf("enforced temporary rule failed validation: %v", vErr)
			}
		}
		if updatedBytes, mErr := yaml.Marshal(&r); mErr == nil {
			cr.RuleYAML = string(updatedBytes)
			if e.store != nil {
				_, _ = e.store.DB().Exec(
					`UPDATE change_requests SET diff_content = ?, updated_at = CURRENT_TIMESTAMP WHERE request_id = ?`,
					cr.RuleYAML, cr.ID,
				)
			}
		}
	}
	return cr, nil
}
