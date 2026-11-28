package web

import (
	"time"

	"logccino/internal/agent"
	"logccino/internal/assist"
	"logccino/internal/coverage"
	"logccino/internal/dac/drift"
	"logccino/internal/dac/gitrepo"
	"logccino/internal/dac/schema"
	"logccino/internal/mcp"
	"logccino/internal/metrics"
	"logccino/internal/skills"
	"logccino/internal/triage/advisor"
	"logccino/internal/triage/rootcause"
)

// Breadcrumb represents a single navigation segment in the sticky header.
type Breadcrumb struct {
	Label string
	Href  string
}

// PageData wraps common enterprise chrome telemetry and page-specific Data.
type PageData struct {
	Title           string
	Section         string
	ActiveNav       string
	Breadcrumbs     []Breadcrumb
	PendingTickets  int
	OpenCRs         int
	LLMModel        string
	LLMStatus       string
	SplunkHealthy   bool
	SplunkURL       string
	ScheduleNextRun string
	CurrentUser     string
	AuthEnabled     bool
	Data            any
}

// LoginView holds standalone login page state.
type LoginView struct {
	Next     string
	Error    string
	Username string
}

// TicketSummary is a lightweight ticket row for tables and dashboards.
type TicketSummary struct {
	ID          int
	AlertID     string
	RuleID      string
	RuleName    string
	Severity    string
	EntityType  string
	EntityValue string
	Status      string
	Verdict     string
	Confidence  float64
	HasRCA      bool
	CreatedAt   time.Time
}

// EvidenceItem represents one pre-collected Splunk or lookup evidence entry.
type EvidenceItem struct {
	ID          string
	SPLQuery    string
	TimeRange   string
	Status      string
	RowCount    int
	SummaryJSON string
}

// ActionLogItem represents an analyst-approved response action.
type ActionLogItem struct {
	ID         int
	ActionType string
	Target     string
	ApprovedBy string
	ExecutedAt time.Time
	Status     string
	Details    string
}

// DistributionBar represents a horizontal proportion row or donut segment.
type DistributionBar struct {
	Key        string
	Label      string
	Count      int
	Percent    int
	Color      string
	PillClass  string
	OffsetPct  float64
	DashArray  string
	DashOffset string
}

// DashboardView holds telemetry for GET /.
type DashboardView struct {
	Metrics           *metrics.Summary
	TotalTickets      int
	PendingCount      int
	ResolvedCount     int
	TruePositiveCount int
	NeedsInfoCount    int
	ActiveRulesCount  int
	ConcordanceRate   float64
	TotalDeployments  int
	TotalDrifts       int

	VerdictBars     []DistributionBar
	RecentTickets   []TicketSummary
	ScheduleEnabled bool
	ScheduleTime    string
	Timezone        string
	LastRun         string
	NextRun         string
	LastEventsCount int

	JudgeModel     string
	RebuttalModel  string
	RulemakerModel string
	AssistModel    string
	SQLitePath     string
	ListenAddr     string
}

// TicketsView holds ticket queue metrics and items for GET /tickets.
type TicketsView struct {
	Tickets          []TicketSummary
	TotalCount       int
	PendingCount     int
	ResolvedCount    int
	TruePositiveCnt  int
	NeedsMoreInfoCnt int
	RCACount         int
	MissingRCACount  int
	MissingRCAIDs    string
}

// TicketDetailView holds full triage, evidence, and HITL audit state.
type TicketDetailView struct {
	Ticket      TicketSummary
	HumanNotes  string
	ApprovedBy  string
	UpdatedAt   time.Time
	ReportRaw   string
	AttackChain *rootcause.AttackChain
	ActionPlan  *advisor.ActionPlan
	Evidence    []EvidenceItem
	ActionLogs  []ActionLogItem
}

// RuleItem represents a parsed Detection-as-Code rule with its category folder.
type RuleItem struct {
	Category string
	FilePath string
	Rule     *schema.Rule
}

// RulesView holds the catalog of Detection-as-Code rules.
type RulesView struct {
	Rules      []RuleItem
	TotalCount int
	DLPCount   int
	WebCount   int
	ProdCount  int
	Categories []string
	GitStatus  *gitrepo.RepoStatus
}

// RuleDetailView holds detailed metadata and raw YAML for a single rule.
type RuleDetailView struct {
	Category string
	FilePath string
	Rule     *schema.Rule
	RawYAML  string
}

// ChangeRequestItem represents a Detection Rule Change Request.
type ChangeRequestItem struct {
	RequestID  string
	RuleID     string
	RuleName   string
	DiffYAML   string
	ReviewJSON string
	Status     string
	Author     string
	ReviewedBy string
	CreatedAt  time.Time
}

// ChangesView holds all CRs.
type ChangesView struct {
	Items []ChangeRequestItem
}

// ChangeDetailView holds a single CR detail.
type ChangeDetailView struct {
	Item ChangeRequestItem
}

// DeploymentItem represents one deployment execution record.
type DeploymentItem struct {
	DeploymentID string
	CommitHash   string
	RulesCount   int
	Status       string
	DeployedBy   string
	Logs         string
	CreatedAt    time.Time
}

// DeploymentsView holds deployment audit logs.
type DeploymentsView struct {
	Items        []DeploymentItem
	TotalCount   int
	SuccessCount int
	RollbackCnt  int
}

// DriftView holds configuration drift items between Git and Splunk.
type DriftView struct {
	Items      []drift.DriftItem
	DriftCount int
}

// AssistView holds analyst command deobfuscation input and result.
type AssistView struct {
	HasResult bool
	Command   string
	Result    *assist.AssistResponse
}

// MatrixTacticColumn groups technique cells under one Tactic column for heatmap matrix display.
type MatrixTacticColumn struct {
	Name       string
	Total      int
	Covered    int
	CoveredPct int
	Cells      []coverage.MatrixCell
}

// MatrixSummary enriches coverage.MatrixResult with calculated stats.
type MatrixSummary struct {
	Key        string
	Title      string
	Result     *coverage.MatrixResult
	Columns    []MatrixTacticColumn
	Total      int
	Covered    int
	Overlap    int
	Candidate  int
	CoveredPct int
}

// RuleMakerView holds optional prefilled detection intent for /rulemaker.
type RuleMakerView struct {
	PrefillIntent string
}

// CoverageWeakArea summarizes a tactic or log source domain with partial or zero coverage.
type CoverageWeakArea struct {
	MatrixKey   string
	MatrixTitle string
	AreaName    string
	Covered     int
	Total       int
	GapCount    int
	CoveredPct  int
}

// CoverageGapItem highlights one specific missing technique or unmonitored log source.
type CoverageGapItem struct {
	MatrixKey     string
	MatrixTitle   string
	Tactic        string
	TechniqueID   string
	TechniqueName string
	Reason        string
	Priority      string // critical, high, medium
	Intent        string
}

// CoverageHexCell represents a single technique or log-source hexagon in the honeycomb posture map.
type CoverageHexCell struct {
	MatrixKey     string
	MatrixShort   string // ATT&CK, INSIDER, LOG
	MatrixTitle   string
	Tactic        string
	TechniqueID   string
	TechniqueName string
	Status        string // covered, overlap, candidate, blindspot
	RuleCount     int
	RuleIDs       []string
	DataActive    bool
	EventCount    int
	IsBlindSpot   bool
	Href          string
}

// CoverageView holds detection coverage matrices.
type CoverageView struct {
	Matrices          []MatrixSummary
	TotalTechs        int
	CoveredTechs      int
	OverlapTechs      int
	TotalCovered      int
	GapTechs          int
	OverallPct        int
	ActiveLogSources  int
	BlindSpotLogCount int
	WeakAreas         []CoverageWeakArea
	PriorityGaps      []CoverageGapItem
	HexCells          []CoverageHexCell
	HexRows           [][]CoverageHexCell
}

// RedTeamView holds the Red Team vulnerability intake view.
type RedTeamView struct {
	RulesRepoPath string
}

// PromptFile represents a versioned markdown prompt under prompts/.
type PromptFile struct {
	Name      string
	Version   string
	SizeBytes int
	Content   string
}

// PromptsView holds all prompt templates.
type PromptsView struct {
	Files []PromptFile
}

// SkillsView holds registered dynamic skills for /settings/skills.
type SkillsView struct {
	Items []skills.Skill
	Error string
}

// MCPServersView holds registered MCP servers for /settings/mcp.
type MCPServersView struct {
	Items []mcp.Server
	Error string
	Info  string
}

// SubagentsView holds registered subagents and execution audit trace for /settings/agents.
type SubagentsView struct {
	Items      []agent.Subagent
	Runs       []agent.RunLog
	TestOutput string
	TestTarget string
	TestTraces []agent.TraceStep
	Error      string
}
