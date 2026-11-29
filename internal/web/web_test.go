package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"logccino/internal/agent"
	"logccino/internal/assist"
	"logccino/internal/coverage"
	"logccino/internal/dac/drift"
	"logccino/internal/dac/gitrepo"
	"logccino/internal/dac/schema"
	"logccino/internal/mcp"
	"logccino/internal/skills"
	"logccino/internal/triage/advisor"
	"logccino/internal/triage/rootcause"
)

func TestRendererAllPages(t *testing.T) {
	r, err := NewRenderer()
	if err != nil {
		t.Fatalf("NewRenderer failed: %v", err)
	}

	now := time.Now()
	sampleRule := &schema.Rule{
		ID:       "DET-DLP-0001",
		Name:     "Unapproved Cloud Exfiltration",
		Version:  1,
		Status:   "production",
		Owner:    "dlp-eng",
		Intent:   "Detect unapproved file uploads.",
		Severity: "high",
		Mitre:    schema.Mitre{Attack: []string{"T1567"}},
		DataSources: []schema.DataSource{
			{Index: "dlp", RequiredFields: []string{"user", "file_name"}},
		},
		Search:       "index=dlp action=alert",
		Schedule:     schema.Schedule{Cron: "0 6 * * *", Earliest: "-24h", Latest: "now"},
		EntityFields: []string{"user"},
	}

	cases := []struct {
		page string
		data PageData
		want string
	}{
		{
			page: "dashboard",
			data: PageData{
				Title: "Dashboard", ActiveNav: "dashboard", LLMModel: "gpt-4o", LLMStatus: "ok", SplunkHealthy: true,
				Data: DashboardView{
					TotalTickets: 5, PendingCount: 3, ResolvedCount: 2, TruePositiveCount: 2,
					ConcordanceRate: 100.0, ActiveRulesCount: 3, TotalDeployments: 1,
					VerdictBars:     []DistributionBar{{Key: "true_positive", Label: "True Positive", Count: 2, Percent: 40, Color: "var(--critical)", PillClass: "pill-critical", DashArray: "40.00 60.00", DashOffset: "100.00"}},
					RecentTickets:   []TicketSummary{{ID: 1, AlertID: "abc", RuleID: "DET-DLP-0001", RuleName: "DLP Exfil", Severity: "high", EntityValue: "user-hong", Status: "pending_review", Verdict: "true_positive", Confidence: 0.95, CreatedAt: now}},
					ScheduleEnabled: true, ScheduleTime: "06:00", Timezone: "Asia/Seoul",
				},
			},
			want: "SOC 통합 보안 관제 대시보드",
		},
		{
			page: "tickets",
			data: PageData{
				Title: "Tickets", ActiveNav: "tickets",
				Data: TicketsView{
					TotalCount: 1, PendingCount: 1, MissingRCACount: 1, MissingRCAIDs: "11",
					Tickets: []TicketSummary{{ID: 11, AlertID: "23f6", RuleID: "DET-DLP-0001", RuleName: "DLP Rule", Severity: "high", EntityType: "user", EntityValue: "user-hong", Status: "pending_review", Verdict: "true_positive", Confidence: 0.95, HasRCA: false, CreatedAt: now}},
				},
			},
			want: "/tickets/11/rca",
		},
		{
			page: "ticket_detail",
			data: PageData{
				Title: "Ticket #11", ActiveNav: "tickets",
				Data: TicketDetailView{
					Ticket:    TicketSummary{ID: 11, AlertID: "23f6", RuleID: "DET-DLP-0001", RuleName: "DLP Rule", Severity: "high", EntityType: "user", EntityValue: "user-hong", Status: "pending_review", Verdict: "true_positive", Confidence: 0.95, CreatedAt: now},
					ReportRaw: "# Report\n- Fact `[근거: E1]`",
					AttackChain: &rootcause.AttackChain{
						RootCause: rootcause.RootCause{
							Summary:     "user-hong 의 비인가 외부 클라우드 업로드",
							Category:    "insider_data_exfil",
							EntryPoint:  "DLP Upload",
							EvidenceIDs: []string{"E1"},
							Confidence:  0.9,
						},
						CurrentStageIndex:    2,
						CurrentStatusSummary: "유출 파일 스테이징 및 업로드 확인",
						SearchQueriesRun:     1,
						Verified:             true,
						Stages: []rootcause.ChainStage{
							{Order: 1, Phase: "Staging", Title: "내부 파일 수집", Description: "사내 문서 압축 확인", Status: "confirmed", EvidenceIDs: []string{"E1"}, Indicators: []string{"user-hong"}},
							{Order: 2, Phase: "Exfiltration", Title: "외부 클라우드 업로드", Description: "비인가 도메인 전송", Status: "confirmed", IsCurrent: true, EvidenceIDs: []string{"E1"}, Mitigation: "소명 요청 및 도메인 차단"},
							{Order: 3, Phase: "Impact", Title: "2차 기밀 유출 확대", Description: "추가 계정 반출 위험", Status: "potential_next", Mitigation: "계정 세션 종료"},
						},
					},
					ActionPlan: &advisor.ActionPlan{
						OverallStrategy:   "비인가 클라우드 반출 차단 및 사용자 소명 확인",
						PrimaryAction:     "request_justification",
						DecisionReadiness: "ready_high_confidence",
						Verified:          true,
						Situation: &advisor.SituationAssessment{
							ThreatLevel:         "high",
							IncidentSummary:     "user-hong 비인가 클라우드 반출",
							AttackProgression:   "외부 업로드 탐지",
							AssetImpactProfile:  "corp-pc-0042 (corp)",
							HistoricalPrecedent: "과거 위반 이력 없음",
						},
						ActionMatrix: []advisor.ActionEvaluation{
							{Action: "request_justification", Verdict: "recommended", Score: 90, Target: "user-hong", BlastRadius: "low", Reason: "업무 목적 확인 필요", EvidenceIDs: []string{"E1"}},
						},
						Deliberation: &advisor.DeliberationSummary{
							Mode:                 "deep_precision",
							SearchesRun:          2,
							LookupsRun:           3,
							CriticReviewed:       true,
							ArbiterSynthesized:   true,
							CriticAgreementScore: 0.88,
							DurationMs:           1250,
							CriticChallenges: []advisor.CriticChallenge{
								{Axis: "under_reaction", Severity: "medium", Challenge: "추가 업로드 여부 점검", Resolution: "Splunk 조회 결과 추가 유출 없음", Adopted: false},
							},
						},
						Recommendations: []advisor.Recommendation{
							{
								Rank:                    1,
								Action:                  "request_justification",
								Priority:                "high",
								Confidence:              0.9,
								Target:                  "user-hong",
								BlastRadius:             "low",
								BlastRadiusDetail:       "소명 요청 발송만 수행",
								Rationale:               "E1에서 user-hong의 비인가 클라우드 업로드가 확인되어 업무 목적 소명이 필요합니다.",
								EvidenceIDs:             []string{"E1"},
								ExpectedImpact:          "업무 정당성 확인 및 재발 방지",
								RiskNote:                "고의 유출 의심 시 즉시 에스컬레이션",
								CounterfactualIfIgnored: "비인가 업로드 반복 위험",
								PreExecutionChecks:      []string{"소속 부서 확인"},
								RollbackPlan:            "소명 확인 후 종결",
							},
						},
					},
					Evidence:   []EvidenceItem{{ID: "E1", SPLQuery: "original_alert", TimeRange: "now", Status: "ok", RowCount: 1, SummaryJSON: `[{"user":"user-hong"}]`}},
					ActionLogs: []ActionLogItem{{ID: 1, ActionType: "request_justification", Target: "user-hong", ApprovedBy: "analyst", ExecutedAt: now, Status: "success"}},
				},
			},
			want: "rec-action-card",
		},
		{
			page: "rules",
			data: PageData{
				Title: "Rules", ActiveNav: "rules",
				Data: RulesView{
					TotalCount: 1, DLPCount: 1, ProdCount: 1, Categories: []string{"dlp"},
					Rules:     []RuleItem{{Category: "dlp", FilePath: "detections/dlp/DET-DLP-0001.yaml", Rule: sampleRule}},
					GitStatus: &gitrepo.RepoStatus{Enabled: true, Configured: true, RepoURL: "https://github.com/org/rules.git", Branch: "main", CommitHash: "abc1234", LocalPath: "./data/rules_repo", SyncIntervalSec: 300},
				},
			},
			want: "DET-DLP-0001",
		},
		{
			page: "rule_detail",
			data: PageData{
				Title: "DET-DLP-0001", ActiveNav: "rules",
				Data: RuleDetailView{Category: "dlp", FilePath: "detections/dlp/DET-DLP-0001.yaml", Rule: sampleRule, RawYAML: "id: DET-DLP-0001"},
			},
			want: "index=dlp action=alert",
		},
		{
			page: "rulemaker",
			data: PageData{Title: "Rule Maker", ActiveNav: "rulemaker", Data: RuleMakerView{PrefillIntent: "T1105 detect"}},
			want: "AI Rule Maker",
		},
		{
			page: "changes",
			data: PageData{
				Title: "CRs", ActiveNav: "changes",
				Data: ChangesView{Items: []ChangeRequestItem{{RequestID: "CR-1", RuleID: "DET-DLP-0009", RuleName: "Draft", Status: "open", Author: "analyst", CreatedAt: now}}},
			},
			want: "CR-1",
		},
		{
			page: "change_detail",
			data: PageData{
				Title: "CR-1", ActiveNav: "changes",
				Data: ChangeDetailView{Item: ChangeRequestItem{RequestID: "CR-1", RuleID: "DET-DLP-0009", RuleName: "Draft", DiffYAML: "id: DET-DLP-0009", ReviewJSON: `{"ok":true}`, Status: "open", Author: "analyst", CreatedAt: now}},
			},
			want: "승인 및 Splunk 운영 배포",
		},
		{
			page: "deployments",
			data: PageData{
				Title: "Deployments", ActiveNav: "deployments",
				Data: DeploymentsView{TotalCount: 1, SuccessCount: 1, Items: []DeploymentItem{{DeploymentID: "dep-1", RulesCount: 3, Status: "success", DeployedBy: "system", Logs: `["ok"]`, CreatedAt: now}}},
			},
			want: "dep-1",
		},
		{
			page: "drift",
			data: PageData{
				Title: "Drift", ActiveNav: "drift",
				Data: DriftView{Items: []drift.DriftItem{{RuleID: "DET-WEB-0007", SearchName: "DAC - DET-WEB-0007", DriftType: "console_modified", ExpectedSPL: "a", ActualSPL: "b"}}, DriftCount: 1},
			},
			want: "console_modified",
		},
		{
			page: "assist",
			data: PageData{
				Title: "Assist", ActiveNav: "assist",
				Data: AssistView{
					HasResult: true,
					Command:   "powershell -enc AAA",
					Result: &assist.AssistResponse{
						Deobfuscated: &assist.DeobfuscateResult{OriginalText: "powershell -enc AAA", DecodedText: "IEX ...", LayersDecoded: 1, Highlights: []string{"IEX"}},
						Analysis:     "[확인] 테스트 분석입니다.",
						Model:        "gpt-4o",
					},
				},
			},
			want: "tag-confirmed",
		},
		{
			page: "coverage",
			data: PageData{
				Title: "Coverage", ActiveNav: "coverage",
				Data: CoverageView{
					TotalTechs: 2, CoveredTechs: 1, TotalCovered: 1, GapTechs: 1, OverallPct: 50, BlindSpotLogCount: 1,
					WeakAreas:    []CoverageWeakArea{{MatrixKey: "attack", MatrixTitle: "MITRE ATT&CK", AreaName: "Command and Control", Covered: 0, Total: 1, GapCount: 1, CoveredPct: 0}},
					PriorityGaps: []CoverageGapItem{{MatrixKey: "attack", MatrixTitle: "MITRE ATT&CK", Tactic: "Command and Control", TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer", Reason: "전술 커버율 0% (전면 공백)", Priority: "high", Intent: "T1105"}},
					HexCells: []CoverageHexCell{
						{MatrixKey: "attack", MatrixShort: "ATT&CK", MatrixTitle: "MITRE ATT&CK", Tactic: "Exfiltration", TechniqueID: "T1567", TechniqueName: "Exfil Over Web", Status: "covered", RuleCount: 1, RuleIDs: []string{"DET-DLP-0001"}, Href: "/rules/DET-DLP-0001"},
						{MatrixKey: "attack", MatrixShort: "ATT&CK", MatrixTitle: "MITRE ATT&CK", Tactic: "Command and Control", TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer", Status: "candidate", RuleCount: 0, Href: "/rulemaker?intent=T1105"},
					},
					HexRows: [][]CoverageHexCell{{
						{MatrixKey: "attack", MatrixShort: "ATT&CK", MatrixTitle: "MITRE ATT&CK", Tactic: "Exfiltration", TechniqueID: "T1567", TechniqueName: "Exfil Over Web", Status: "covered", RuleCount: 1, RuleIDs: []string{"DET-DLP-0001"}, Href: "/rules/DET-DLP-0001"},
						{MatrixKey: "attack", MatrixShort: "ATT&CK", MatrixTitle: "MITRE ATT&CK", Tactic: "Command and Control", TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer", Status: "candidate", RuleCount: 0, Href: "/rulemaker?intent=T1105"},
					}},
					Matrices: []MatrixSummary{{
						Key: "attack", Title: "MITRE ATT&CK", Total: 2, Covered: 1, Candidate: 1, CoveredPct: 50,
						Columns: []MatrixTacticColumn{
							{Name: "Exfiltration", Total: 1, Covered: 1, CoveredPct: 100, Cells: []coverage.MatrixCell{{TechniqueID: "T1567", TechniqueName: "Exfil Over Web", Tactic: "Exfiltration", RuleCount: 1, RuleIDs: []string{"DET-DLP-0001"}, Status: coverage.StatusCovered}}},
							{Name: "Command and Control", Total: 1, Covered: 0, CoveredPct: 0, Cells: []coverage.MatrixCell{{TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer", Tactic: "Command and Control", RuleCount: 0, Status: coverage.StatusCandidate}}},
						},
						Result: &coverage.MatrixResult{Name: "MITRE", Cells: []coverage.MatrixCell{
							{TechniqueID: "T1567", TechniqueName: "Exfil Over Web", Tactic: "Exfiltration", RuleCount: 1, RuleIDs: []string{"DET-DLP-0001"}, Status: coverage.StatusCovered},
							{TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer", Tactic: "Command and Control", RuleCount: 0, Status: coverage.StatusCandidate},
						}},
					}},
				},
			},
			want: "hex-hive",
		},
		{
			page: "redteam",
			data: PageData{Title: "Red Team", ActiveNav: "redteam", Data: RedTeamView{RulesRepoPath: "./rules"}},
			want: "레드팀 취약점 제보 연계",
		},
		{
			page: "prompts",
			data: PageData{Title: "Prompts", ActiveNav: "prompts", Data: PromptsView{Files: []PromptFile{{Name: "judge_v1.md", Version: "v1", SizeBytes: 42, Content: "# Prompt"}}}},
			want: "judge_v1.md",
		},
		{
			page: "skills",
			data: PageData{Title: "Skills", ActiveNav: "skills", Data: SkillsView{Items: []skills.Skill{{ID: 1, Name: "dlp-exfil-playbook", Title: "DLP Playbook", Description: "Desc", Category: "triage", Instructions: "Step 1", Version: "v1", Enabled: true}}}},
			want: "dlp-exfil-playbook",
		},
		{
			page: "mcp",
			data: PageData{Title: "MCP", ActiveNav: "mcp", Data: MCPServersView{Items: []mcp.Server{{ID: 1, Name: "ti-mcp", Transport: "http", Endpoint: "http://mcp:8080", LastStatus: "ok", AuthMasked: "****1234", Enabled: true}}}},
			want: "ti-mcp",
		},
		{
			page: "agents",
			data: PageData{Title: "Agents", ActiveNav: "agents", Data: SubagentsView{Items: []agent.Subagent{{ID: 1, Name: "ioc-investigator", Role: "TI Specialist", Description: "Desc", AllowedSkills: "*", AllowedMCPServers: "*", MaxSteps: 4, Enabled: true}}}},
			want: "ioc-investigator",
		},
	}

	for _, tc := range cases {
		t.Run(tc.page, func(t *testing.T) {
			rec := httptest.NewRecorder()
			r.Render(rec, tc.page, tc.data)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if !strings.Contains(body, "Logccino") {
				t.Fatalf("rendered page %s missing layout chrome", tc.page)
			}
			if !strings.Contains(body, tc.want) {
				t.Fatalf("rendered page %s missing expected text %q", tc.page, tc.want)
			}
		})
	}

	t.Run("login_standalone", func(t *testing.T) {
		rec := httptest.NewRecorder()
		r.RenderStandalone(rec, "login", LoginView{Next: "/tickets", Error: "Invalid credentials", Username: "admin"})
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for login standalone, got %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "Logccino Enterprise SOC") || !strings.Contains(body, "Invalid credentials") {
			t.Fatalf("login standalone missing expected text")
		}
	})
}

func TestMarkdownXSSAndFormatting(t *testing.T) {
	input := "# Summary\n- [확인] **Alert** `<script>alert(1)</script>` `[근거: E1, E2]`\n| ID | Query |\n|---|---|\n| E1 | `search index=dlp | head 10` |"
	got := string(RenderMarkdown(input))

	if strings.Contains(got, "<script>") {
		t.Fatalf("XSS vulnerability: raw <script> tag was not escaped: %s", got)
	}
	if !strings.Contains(got, "&lt;script&gt;") {
		t.Fatalf("expected escaped script tag in output: %s", got)
	}
	if !strings.Contains(got, `class="cite-chip"`) || !strings.Contains(got, `class="basis-tag tag-confirmed"`) {
		t.Fatalf("expected SOC citation/basis classes in output: %s", got)
	}
	if !strings.Contains(got, `<table class="data-table md-table">`) {
		t.Fatalf("expected rendered markdown table: %s", got)
	}
	if !strings.Contains(got, `<code class="inline-code">search index=dlp | head 10</code>`) {
		t.Fatalf("expected SPL pipe inside inline code not to split table cell: %s", got)
	}
}

func TestStaticAssetsAndZeroExternalCDN(t *testing.T) {
	h := StaticHandler()
	for _, path := range []string{"/static/app.css", "/static/app.js"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("static asset %s returned %d", path, rec.Code)
		}
		b, _ := io.ReadAll(rec.Body)
		s := string(b)
		if len(s) < 100 {
			t.Fatalf("static asset %s unexpectedly small (%d bytes)", path, len(s))
		}
		for _, forbidden := range []string{"googleapis.com", "jsdelivr", "cdnjs", "unpkg", "bootstrapcdn", "fontawesome"} {
			if strings.Contains(strings.ToLower(s), forbidden) {
				t.Fatalf("static asset %s contains forbidden external CDN reference %q", path, forbidden)
			}
		}
	}
}
