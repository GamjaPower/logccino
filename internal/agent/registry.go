package agent

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"logccino/internal/store"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,48}$`)

type Subagent struct {
	ID                int       `json:"id"`
	Name              string    `json:"name"`
	Role              string    `json:"role"`
	Description       string    `json:"description"`
	SystemPrompt      string    `json:"system_prompt"`
	Model             string    `json:"model"`
	AllowedSkills     string    `json:"allowed_skills"`
	AllowedMCPServers string    `json:"allowed_mcp_servers"`
	MaxSteps          int       `json:"max_steps"`
	Enabled           bool      `json:"enabled"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type RunLog struct {
	ID            int       `json:"id"`
	ParentRole    string    `json:"parent_role"`
	TicketID      int       `json:"ticket_id"`
	AgentName     string    `json:"agent_name"`
	ActionType    string    `json:"action_type"` // subagent, skill, mcp_tool
	TargetName    string    `json:"target_name"`
	InputSummary  string    `json:"input_summary"`
	OutputSummary string    `json:"output_summary"`
	Status        string    `json:"status"`
	LatencyMs     int       `json:"latency_ms"`
	CreatedAt     time.Time `json:"created_at"`
}

type Registry struct {
	store *store.Store
}

func NewRegistry(st *store.Store) *Registry {
	return &Registry{store: st}
}

func ValidateSlug(name string) error {
	if !slugRegex.MatchString(name) {
		return fmt.Errorf("invalid subagent slug %q: must match ^[a-z0-9][a-z0-9_-]{1,48}$", name)
	}
	return nil
}

// SeedDefaults registers built-in specialized subagents idempotently.
func (r *Registry) SeedDefaults() error {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil
	}
	defaults := []Subagent{
		{
			Name:              "ioc-investigator",
			Role:              "Threat Intel & Network Investigator",
			Description:       "IP, 도메인, 파일 해시 및 스캐닝 패턴을 외부 TI/MCP 도구나 플레이북 스킬과 대조해 악성 여부를 정밀 분석",
			Model:             "",
			AllowedSkills:     "waf-scanner-playbook,dlp-exfil-playbook",
			AllowedMCPServers: "*",
			MaxSteps:          4,
			Enabled:           true,
			SystemPrompt: `You are a Threat Intelligence & Network Investigator subagent inside Logccino SOC.
Focus strictly on indicators (IP, domains, hashes, URI paths, asset ownership) present in the provided context or returned by MCP tools.
Never fabricate indicators or claim absence when evidence status is error/timeout. Respond concisely with confirmed facts and risk assessment.`,
		},
		{
			Name:              "dlp-context-analyst",
			Role:              "DLP & Insider Risk Specialist",
			Description:       "사용자 부서·직무, 업로드 도메인 정책, 파일명 및 EDR 스테이징 징후를 종합해 업무상 정상 여부와 정보유출 위험을 판별",
			Model:             "",
			AllowedSkills:     "dlp-exfil-playbook",
			AllowedMCPServers: "*",
			MaxSteps:          4,
			Enabled:           true,
			SystemPrompt: `You are a DLP & Insider Threat Specialist subagent.
Evaluate user department context, destination domain classification, transferred volume, and endpoint staging indicators.
Separate confirmed observations from inferences clearly.`,
		},
		{
			Name:              "spl-engineer",
			Role:              "Splunk SPL & DaC Rule Engineer",
			Description:       "탐지 의도에 맞는 정확한 Splunk SPL 구문 설계, 오탐 억제 임계치 및 entity_fields 계약 검토",
			Model:             "",
			AllowedSkills:     "spl-rule-hardening",
			AllowedMCPServers: "*",
			MaxSteps:          3,
			Enabled:           true,
			SystemPrompt: `You are a Principal Splunk Detection Engineer subagent.
Design resilient, low-false-positive SPL queries strictly constrained to valid Source Profile fields.
Ensure stats/by clauses preserve entity_fields and suggest realistic tuning thresholds.`,
		},
		{
			Name:              "rootcause-investigator",
			Role:              "Root Cause & Attack-Chain Investigator",
			Description:       "탐지된 인시던트의 최초 근본 원인을 Splunk 교차 검색으로 규명하고, 최초 원인부터 최종 침해사고까지의 공격 경로와 현재 진행 단계를 실타래처럼 추적",
			Model:             "",
			AllowedSkills:     "*",
			AllowedMCPServers: "*",
			MaxSteps:          4,
			Enabled:           true,
			SystemPrompt: `You are a Specialist Root Cause & Attack-Chain Investigator inside Logccino SOC.
Trace every incident from its initial root cause through the observed current stage to potential final compromise using grounded Splunk searches (search_splunk) and pre-collected evidence.
Never fabricate indicators, evidence IDs, or negative claims when evidence status is error/denied/timeout.`,
		},
		{
			Name:              "response-action-advisor",
			Role:              "Incident Response Action Advisor",
			Description:       "6단계 FSD 정밀 의사결정 파이프라인(컨텍스트 융합·능동 Splunk 조사·7대 조치 궤적 시뮬레이션·적대적 레드팀 검증·최종 합의·결정적 가드레일)으로 실행 조치와 사유를 추천",
			Model:             "",
			AllowedSkills:     "*",
			AllowedMCPServers: "*",
			MaxSteps:          8,
			Enabled:           true,
			SystemPrompt: `You are an Incident Response Action Advisor inside Logccino SOC.
Recommend concrete HITL containment/remediation actions grounded strictly in verified evidence IDs, root cause, and current attack stage, simulate all 7 action blast radii, and explain accurately why each action is recommended.`,
		},
	}

	for _, sa := range defaults {
		_, err := r.store.DB().Exec(`
			INSERT OR IGNORE INTO subagents (name, role, description, system_prompt, model, allowed_skills, allowed_mcp_servers, max_steps, enabled, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`, sa.Name, sa.Role, sa.Description, sa.SystemPrompt, sa.Model, sa.AllowedSkills, sa.AllowedMCPServers, sa.MaxSteps, sa.Enabled)
		if err != nil {
			return fmt.Errorf("seed subagent %s: %w", sa.Name, err)
		}
	}
	return nil
}

func (r *Registry) List(onlyEnabled bool) ([]Subagent, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, nil
	}
	q := `SELECT id, name, role, description, system_prompt, model, allowed_skills, allowed_mcp_servers, max_steps, enabled, created_at, updated_at FROM subagents`
	if onlyEnabled {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY id ASC`

	rows, err := r.store.DB().Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Subagent, 0)
	for rows.Next() {
		var sa Subagent
		if err := rows.Scan(&sa.ID, &sa.Name, &sa.Role, &sa.Description, &sa.SystemPrompt, &sa.Model, &sa.AllowedSkills, &sa.AllowedMCPServers, &sa.MaxSteps, &sa.Enabled, &sa.CreatedAt, &sa.UpdatedAt); err == nil {
			out = append(out, sa)
		}
	}
	return out, nil
}

func (r *Registry) GetByName(name string) (*Subagent, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, fmt.Errorf("subagent store not initialized")
	}
	var sa Subagent
	err := r.store.DB().QueryRow(`
		SELECT id, name, role, description, system_prompt, model, allowed_skills, allowed_mcp_servers, max_steps, enabled, created_at, updated_at
		FROM subagents WHERE name = ?
	`, strings.TrimSpace(name)).Scan(
		&sa.ID, &sa.Name, &sa.Role, &sa.Description, &sa.SystemPrompt, &sa.Model, &sa.AllowedSkills, &sa.AllowedMCPServers, &sa.MaxSteps, &sa.Enabled, &sa.CreatedAt, &sa.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &sa, nil
}

func (r *Registry) GetByID(id int) (*Subagent, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, fmt.Errorf("subagent store not initialized")
	}
	var sa Subagent
	err := r.store.DB().QueryRow(`
		SELECT id, name, role, description, system_prompt, model, allowed_skills, allowed_mcp_servers, max_steps, enabled, created_at, updated_at
		FROM subagents WHERE id = ?
	`, id).Scan(
		&sa.ID, &sa.Name, &sa.Role, &sa.Description, &sa.SystemPrompt, &sa.Model, &sa.AllowedSkills, &sa.AllowedMCPServers, &sa.MaxSteps, &sa.Enabled, &sa.CreatedAt, &sa.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &sa, nil
}

func (r *Registry) Create(sa Subagent) (*Subagent, error) {
	sa.Name = strings.TrimSpace(strings.ToLower(sa.Name))
	sa.Role = strings.TrimSpace(sa.Role)
	sa.Description = strings.TrimSpace(sa.Description)
	sa.SystemPrompt = strings.TrimSpace(sa.SystemPrompt)
	sa.Model = strings.TrimSpace(sa.Model)
	sa.AllowedSkills = strings.TrimSpace(sa.AllowedSkills)
	sa.AllowedMCPServers = strings.TrimSpace(sa.AllowedMCPServers)

	if err := ValidateSlug(sa.Name); err != nil {
		return nil, err
	}
	if sa.Role == "" || sa.Description == "" || sa.SystemPrompt == "" {
		return nil, fmt.Errorf("role, description, and system_prompt are required")
	}
	if sa.AllowedSkills == "" {
		sa.AllowedSkills = "*"
	}
	if sa.AllowedMCPServers == "" {
		sa.AllowedMCPServers = "*"
	}
	if sa.MaxSteps <= 0 {
		sa.MaxSteps = 4
	}
	if sa.MaxSteps > 8 {
		sa.MaxSteps = 8
	}

	res, err := r.store.DB().Exec(`
		INSERT INTO subagents (name, role, description, system_prompt, model, allowed_skills, allowed_mcp_servers, max_steps, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
	`, sa.Name, sa.Role, sa.Description, sa.SystemPrompt, sa.Model, sa.AllowedSkills, sa.AllowedMCPServers, sa.MaxSteps, sa.Enabled)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return r.GetByID(int(id))
}

func (r *Registry) Toggle(id int, enabled bool) error {
	_, err := r.store.DB().Exec(`UPDATE subagents SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, enabled, id)
	return err
}

func (r *Registry) Delete(id int) error {
	_, err := r.store.DB().Exec(`DELETE FROM subagents WHERE id = ?`, id)
	return err
}

func (r *Registry) CatalogSummary() string {
	list, err := r.List(true)
	if err != nil || len(list) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, sa := range list {
		sb.WriteString(fmt.Sprintf("- `%s` (%s): %s\n", sa.Name, sa.Role, sa.Description))
	}
	return sb.String()
}

func (r *Registry) RecordRun(entry RunLog) error {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil
	}
	inSum := truncateStr(entry.InputSummary, 500)
	outSum := truncateStr(entry.OutputSummary, 800)
	_, err := r.store.DB().Exec(`
		INSERT INTO agent_runs (parent_role, ticket_id, agent_name, action_type, target_name, input_summary, output_summary, status, latency_ms, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
	`, entry.ParentRole, entry.TicketID, entry.AgentName, entry.ActionType, entry.TargetName, inSum, outSum, entry.Status, entry.LatencyMs)
	return err
}

func (r *Registry) ListRuns(limit int) ([]RunLog, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 30
	}
	rows, err := r.store.DB().Query(`
		SELECT id, parent_role, ticket_id, agent_name, action_type, target_name, input_summary, output_summary, status, latency_ms, created_at
		FROM agent_runs ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]RunLog, 0)
	for rows.Next() {
		var rl RunLog
		if err := rows.Scan(&rl.ID, &rl.ParentRole, &rl.TicketID, &rl.AgentName, &rl.ActionType, &rl.TargetName, &rl.InputSummary, &rl.OutputSummary, &rl.Status, &rl.LatencyMs, &rl.CreatedAt); err == nil {
			out = append(out, rl)
		}
	}
	return out, nil
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
