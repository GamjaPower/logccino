package main

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"logccino/internal/agent"
	"logccino/internal/alerts"
	"logccino/internal/assist"
	"logccino/internal/auth"
	"logccino/internal/config"
	"logccino/internal/coverage"
	"logccino/internal/dac/deployer"
	"logccino/internal/dac/drift"
	"logccino/internal/dac/gitrepo"
	"logccino/internal/dac/schema"
	"logccino/internal/dac/validator"
	"logccino/internal/datagen"
	"logccino/internal/dlp"
	"logccino/internal/llm"
	"logccino/internal/mcp"
	"logccino/internal/metrics"
	"logccino/internal/rulemaker"
	"logccino/internal/skills"
	"logccino/internal/splunk"
	"logccino/internal/store"
	"logccino/internal/triage/advisor"
	"logccino/internal/triage/collector"
	"logccino/internal/triage/judge"
	"logccino/internal/triage/rebuttal"
	"logccino/internal/triage/rootcause"
	"logccino/internal/web"
)

type Server struct {
	cfg             *config.Config
	store           *store.Store
	splunkCli       *splunk.Client
	splunkDeployCli *splunk.Client
	llmCli          llm.Client
	authMgr         *auth.Manager
	mux             *http.ServeMux
	renderer        *web.Renderer
	mu              sync.RWMutex
	llmStatus       string
	llmModel        string
	triageEngine    *judge.TriageEngine
	ruleMaker       *rulemaker.Engine
	assistEngine    *assist.AssistEngine
	covEngine       *coverage.Engine
	driftEngine     *drift.DriftDetector
	deployer        *deployer.Deployer
	poller          *alerts.Poller
	datagenSched    *datagen.Scheduler
	exfilDetector   *dlp.ExfilDetector
	gitMgr          *gitrepo.Manager
	skillReg        *skills.Registry
	mcpReg          *mcp.Registry
	agentReg        *agent.Registry
	orchestrator    *agent.Orchestrator
	activeRulesPath string
}

func (s *Server) getLLMStatus() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.llmStatus
}

func (s *Server) setLLMStatus(st string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.llmStatus = st
}

func (s *Server) getActiveRulesPath() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.activeRulesPath == "" {
		return s.cfg.RulesRepoPath
	}
	return s.activeRulesPath
}

func (s *Server) setActiveRulesPath(p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeRulesPath = p
}

func (s *Server) activeBuildDir() string {
	return filepath.Join(s.getActiveRulesPath(), "build")
}

func main() {
	log.Println("[siem-agent] Starting SIEM AI Agent Web Server on TCP 5090...")

	cfg, err := config.Load(".env")
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	cfg.PrintSummary()

	st, err := store.New(cfg.SQLitePath)
	if err != nil {
		log.Fatalf("Failed to initialize SQLite store: %v", err)
	}
	defer st.Close()

	roToken := ""
	if cfg.SplunkROPassword == "" {
		roToken = cfg.SplunkToken
	}
	spClient := splunk.NewClient(splunk.Config{
		BaseURL:            cfg.SplunkMgmtURL,
		HECURL:             cfg.SplunkHECURL,
		Username:           cfg.SplunkROUser,
		Password:           cfg.SplunkROPassword,
		Token:              roToken,
		HECToken:           cfg.SplunkHECToken,
		InsecureSkipVerify: cfg.SplunkInsecureSkipVerify,
		Timeout:            15 * time.Second,
	})

	deployToken := ""
	if cfg.SplunkDeployPassword == "" {
		deployToken = cfg.SplunkToken
	}
	spDeployClient := splunk.NewClient(splunk.Config{
		BaseURL:            cfg.SplunkMgmtURL,
		HECURL:             cfg.SplunkHECURL,
		Username:           cfg.SplunkDeployUser,
		Password:           cfg.SplunkDeployPassword,
		Token:              deployToken,
		HECToken:           cfg.SplunkHECToken,
		InsecureSkipVerify: cfg.SplunkInsecureSkipVerify,
		Timeout:            15 * time.Second,
	})
	log.Printf("[Config] Splunk Clients separated: ROUser=%s, DeployUser=%s, AuthEnabled=%v", cfg.SplunkROUser, cfg.SplunkDeployUser, cfg.AppAuthEnabled)

	var llmCli llm.Client
	if cfg.LLMProvider == "mock" {
		llmCli = llm.NewMockClient()
	} else {
		cli, err := llm.NewOpenAIClient(cfg.OpenAIAPIKey, cfg.OpenAIBaseURL, cfg.DefaultModel, cfg.HTTPSProxy)
		if err != nil {
			log.Printf("[WARN] Failed to initialize OpenAI client: %v", err)
			llmCli = llm.NewMockClient()
		} else {
			llmCli = cli
		}
	}

	gitMgr := gitrepo.New(gitrepo.Config{
		Enabled:         cfg.DACGitEnabled,
		RepoURL:         cfg.DACGitRepoURL,
		Branch:          cfg.DACGitBranch,
		Token:           cfg.DACGitToken,
		LocalPath:       cfg.DACGitLocalPath,
		SeedPath:        cfg.RulesRepoPath,
		AuthorName:      cfg.DACGitAuthorName,
		AuthorEmail:     cfg.DACGitAuthorEmail,
		AutoPush:        cfg.DACGitAutoPush,
		SyncIntervalSec: cfg.DACGitSyncIntervalSec,
	})

	activeRulesPath := cfg.RulesRepoPath
	if gitMgr.IsConfigured() {
		gCtx, gCancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := gitMgr.EnsureRepo(gCtx); err != nil {
			log.Printf("[DaC Git] Initial repo sync warning (falling back to %s): %v", cfg.RulesRepoPath, err)
		} else {
			activeRulesPath = gitMgr.EffectivePath()
			log.Printf("[DaC Git] Dedicated rules repo ready at %s (branch: %s, commit: %s)", activeRulesPath, cfg.DACGitBranch, gitMgr.CurrentCommit(gCtx))
		}
		gCancel()
	}

	// Role-specific LLM client configuration
	judgeCli := llmCli
	if cfg.LLMJudgeModel != "" {
		judgeCli = llmCli.WithModel(cfg.LLMJudgeModel)
	}
	col := collector.New(spClient, activeRulesPath, filepath.Join("splunk", "apps", "siem_agent", "lookups"))
	tEngine := judge.New(judgeCli, spClient, col, st)
	tEngine.SetRedactFields(cfg.LLMRedactFields)
	rebModel := cfg.LLMRebuttalModel
	if rebModel == "" {
		rebModel = cfg.DefaultModel
	}
	rebAgent := rebuttal.New(llmCli, rebModel)
	rebAgent.SetStore(st)
	rebAgent.SetRedactFields(cfg.LLMRedactFields)
	tEngine.SetRebuttalAgent(rebAgent)

	rcAgent := rootcause.New(judgeCli, spClient, st)
	rcAgent.SetRedactFields(cfg.LLMRedactFields)
	tEngine.SetRootCauseAgent(rcAgent)

	advAgent := advisor.New(judgeCli, st)
	advAgent.SetSplunkClient(spClient)
	advAgent.SetPaths(activeRulesPath, filepath.Join("splunk", "apps", "siem_agent", "lookups"), filepath.Join("data", "blocklist.csv"))
	advAgent.SetCriticClient(llmCli.WithModel(rebModel))
	advAgent.SetRedactFields(cfg.LLMRedactFields)
	tEngine.SetActionAdvisor(advAgent)

	schemaPath := filepath.Join(activeRulesPath, "contracts", "rule.schema.json")
	profilesDir := filepath.Join(activeRulesPath, "source_profiles")
	val, err := validator.New(schemaPath, profilesDir, spClient)
	if err != nil {
		log.Printf("[WARN] Validator init failed for %s (%v); falling back to %s", activeRulesPath, err, cfg.RulesRepoPath)
		val, err = validator.New(
			filepath.Join(cfg.RulesRepoPath, "contracts", "rule.schema.json"),
			filepath.Join(cfg.RulesRepoPath, "source_profiles"),
			spClient,
		)
		if err != nil {
			log.Printf("[WARN] Fallback validator init also failed: %v", err)
		}
	}

	rmCli := llmCli
	if cfg.LLMRulemakerModel != "" {
		rmCli = llmCli.WithModel(cfg.LLMRulemakerModel)
	}
	rmEngine := rulemaker.NewEngine(rmCli, val, st, activeRulesPath, cfg.RulemakerMaxIterations)

	asModel := cfg.LLMAssistModel
	if asModel == "" {
		asModel = cfg.DefaultModel
	}
	asEngine := assist.NewEngine(llmCli.WithModel(asModel), asModel)
	asEngine.SetStore(st)
	asEngine.SetRedactFields(cfg.LLMRedactFields)
	covEngine := coverage.New(activeRulesPath, spClient)
	drEngine := drift.New(spDeployClient, "siem_agent")
	drEngine.SetStore(st)
	dep := deployer.New(spDeployClient, val, st, "siem_agent")
	poller := alerts.NewPoller(spClient, st, tEngine)
	exfilDetector := dlp.NewDetector(cfg, spClient, activeRulesPath)
	authMgr := auth.New(cfg.AppAuthEnabled, cfg.AppAdminUser, cfg.AppAdminPassword, cfg.AppSessionKey)

	skillReg := skills.NewRegistry(st)
	if err := skillReg.SeedDefaults(); err != nil {
		log.Printf("[WARN] Skill seed warning: %v", err)
	}
	mcpReg := mcp.NewRegistry(st)
	agentReg := agent.NewRegistry(st)
	if err := agentReg.SeedDefaults(); err != nil {
		log.Printf("[WARN] Subagent seed warning: %v", err)
	}
	orch := agent.NewOrchestrator(llmCli, st, skillReg, mcpReg, agentReg, cfg.LLMRedactFields)
	tEngine.SetOrchestrator(orch)
	rmEngine.SetOrchestrator(orch)
	asEngine.SetOrchestrator(orch)

	sched := datagen.NewScheduler(cfg)
	// PostRunHook: 일일 데이터 생성 직후 정보유출 탐지 스캔 자동 실행 및 즉시 트리아지 연계
	sched.SetPostRunHook(func(ctx context.Context) {
		log.Println("[DailyPipeline] Data generation completed. Executing exfiltration detection scan...")
		sCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if sRes, err := exfilDetector.RunScan(sCtx); err != nil {
			log.Printf("[DailyPipeline] Exfiltration detection scan warning: %v", err)
		} else {
			log.Printf("[DailyPipeline] Exfiltration scan finished: %d rules evaluated, %d alerts emitted to soc_alerts", sRes.RulesEvaluated, sRes.AlertsEmitted)
		}
		pCtx, pCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer pCancel()
		if n, err := poller.PollOnce(pCtx); err == nil && n > 0 {
			log.Printf("[DailyPipeline] Immediate poll processed %d new tickets", n)
		}
	})

	sched.Start()
	defer sched.Stop()

	// 백그라운드에서 탐지 규칙을 Splunk Saved Search로 자동 배포
	go func() {
		dCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		rulesDir := filepath.Join(activeRulesPath, "detections")
		if dRes, err := dep.Deploy(dCtx, rulesDir, filepath.Join(activeRulesPath, "build"), "system"); err != nil {
			log.Printf("[Deployer] Initial auto-deploy warning: %v", err)
		} else {
			log.Printf("[Deployer] Auto-deployed %d detection rules to Splunk (%v)", dRes.RulesCount, dRes.Deployed)
		}
	}()

	renderer, err := web.NewRenderer()
	if err != nil {
		log.Fatalf("Failed to initialize web renderer: %v", err)
	}

	srv := &Server{
		cfg:             cfg,
		store:           st,
		splunkCli:       spClient,
		splunkDeployCli: spDeployClient,
		llmCli:          llmCli,
		authMgr:         authMgr,
		mux:             http.NewServeMux(),
		renderer:        renderer,
		llmStatus:       "checking",
		llmModel:        cfg.DefaultModel,
		triageEngine:    tEngine,
		ruleMaker:       rmEngine,
		assistEngine:    asEngine,
		covEngine:       covEngine,
		driftEngine:     drEngine,
		deployer:        dep,
		poller:          poller,
		datagenSched:    sched,
		exfilDetector:   exfilDetector,
		gitMgr:          gitMgr,
		skillReg:        skillReg,
		mcpReg:          mcpReg,
		agentReg:        agentReg,
		orchestrator:    orch,
		activeRulesPath: activeRulesPath,
	}

	srv.setupRoutes()
	go srv.checkLLMStatus()
	go srv.startAlertPollerLoop()
	go srv.startDACGitSyncLoop()

	httpServer := &http.Server{
		Addr:              cfg.AppListenAddr,
		Handler:           authMgr.Middleware(srv.mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Printf("[siem-agent] Web Service listening on %s (0.0.0.0:%s)\n", cfg.AppListenAddr, cfg.AppListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server listen failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("[siem-agent] Shutting down server gracefully...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	log.Println("[siem-agent] Server exited cleanly.")
}

func (s *Server) checkLLMStatus() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cap, err := s.llmCli.CheckCapability(ctx, s.llmModel)
	if err != nil {
		log.Printf("[WARN] LLM capability check error: %v (Status: %s)", err, cap.Status)
	}
	s.setLLMStatus(cap.Status)
}

func (s *Server) startAlertPollerLoop() {
	// 즉시 1회 실행
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if n, err := s.poller.PollOnce(ctx); err != nil {
		log.Printf("[Poller] Initial poll error: %v\n", err)
	} else if n > 0 {
		log.Printf("[Poller] Initial poll created %d tickets\n", n)
	}
	cancel()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if n, err := s.poller.PollOnce(ctx); err != nil {
			log.Printf("[Poller] Poll error: %v\n", err)
		} else if n > 0 {
			log.Printf("[Poller] Polled and created %d tickets\n", n)
		}
		cancel()
	}
}

func (s *Server) setupRoutes() {
	// Health & Ready
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)

	// Static Embedded Assets
	s.mux.Handle("GET /static/", web.StaticHandler())

	// Auth
	s.mux.HandleFunc("GET /login", s.handleLoginView)
	s.mux.HandleFunc("POST /login", s.handleLoginSubmit)
	s.mux.HandleFunc("POST /logout", s.handleLogout)

	// Web UI
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /tickets", s.handleTicketsView)
	s.mux.HandleFunc("GET /tickets/{id}", s.handleTicketDetailView)
	s.mux.HandleFunc("POST /tickets/{id}/approve", s.handleApproveAction)
	s.mux.HandleFunc("POST /tickets/{id}/retriage", s.handleTicketRetriage)
	s.mux.HandleFunc("POST /tickets/{id}/rca", s.handleTicketRCA)
	s.mux.HandleFunc("POST /tickets/{id}/recommend-actions", s.handleTicketRecommendActions)
	s.mux.HandleFunc("GET /rules", s.handleRulesView)
	s.mux.HandleFunc("GET /rules/{id}", s.handleRuleDetailView)
	s.mux.HandleFunc("GET /rulemaker", s.handleRuleMakerView)
	s.mux.HandleFunc("POST /rulemaker/generate", s.handleRuleMakerGenerate)
	s.mux.HandleFunc("GET /changes", s.handleChangesView)
	s.mux.HandleFunc("GET /changes/{id}", s.handleChangeDetailView)
	s.mux.HandleFunc("POST /changes/{id}/deploy", s.handleChangeDeploy)
	s.mux.HandleFunc("POST /changes/{id}/reject", s.handleChangeReject)
	s.mux.HandleFunc("GET /deployments", s.handleDeploymentsView)
	s.mux.HandleFunc("GET /drift", s.handleDriftView)
	s.mux.HandleFunc("POST /drift/revert", s.handleDriftRevert)
	s.mux.HandleFunc("GET /assist", s.handleAssistView)
	s.mux.HandleFunc("POST /assist/analyze", s.handleAssistAnalyze)
	s.mux.HandleFunc("GET /coverage", s.handleCoverageView)
	s.mux.HandleFunc("GET /redteam", s.handleRedTeamView)
	s.mux.HandleFunc("POST /redteam/submit", s.handleRedTeamSubmit)
	s.mux.HandleFunc("GET /settings/prompts", s.handlePromptsView)
	s.mux.HandleFunc("GET /settings/skills", s.handleSkillsView)
	s.mux.HandleFunc("POST /settings/skills/create", s.handleSkillCreate)
	s.mux.HandleFunc("POST /settings/skills/{id}/toggle", s.handleSkillToggle)
	s.mux.HandleFunc("POST /settings/skills/{id}/delete", s.handleSkillDelete)
	s.mux.HandleFunc("GET /settings/mcp", s.handleMCPView)
	s.mux.HandleFunc("POST /settings/mcp/create", s.handleMCPCreate)
	s.mux.HandleFunc("POST /settings/mcp/{id}/test", s.handleMCPTest)
	s.mux.HandleFunc("POST /settings/mcp/{id}/toggle", s.handleMCPToggle)
	s.mux.HandleFunc("POST /settings/mcp/{id}/delete", s.handleMCPDelete)
	s.mux.HandleFunc("GET /settings/agents", s.handleAgentsView)
	s.mux.HandleFunc("POST /settings/agents/create", s.handleAgentCreate)
	s.mux.HandleFunc("POST /settings/agents/{id}/toggle", s.handleAgentToggle)
	s.mux.HandleFunc("POST /settings/agents/{id}/delete", s.handleAgentDelete)
	s.mux.HandleFunc("POST /settings/agents/{id}/test", s.handleAgentTest)

	// API
	s.mux.HandleFunc("GET /api/status", s.handleReadyz)
	s.mux.HandleFunc("GET /api/tickets", s.handleTicketsAPI)
	s.mux.HandleFunc("POST /api/tickets/{id}/rca", s.handleTicketRCAAPI)
	s.mux.HandleFunc("POST /api/tickets/{id}/recommend-actions", s.handleTicketRecommendActionsAPI)
	s.mux.HandleFunc("POST /api/tickets/{id}/recommend-actions/stream", s.handleTicketRecommendActionsStream)
	s.mux.HandleFunc("POST /api/tickets/rca/backfill", s.handleTicketsRCABackfillAPI)
	s.mux.HandleFunc("GET /api/metrics", s.handleMetricsAPI)
	s.mux.HandleFunc("GET /api/llm/calls", s.handleLLMCallsAPI)
	s.mux.HandleFunc("GET /api/testdata/status", s.handleTestDataStatus)
	s.mux.HandleFunc("POST /api/testdata/generate", s.handleTestDataGenerate)
	s.mux.HandleFunc("POST /api/dlp/scan", s.handleDLPScan)
	s.mux.HandleFunc("GET /api/dac/git/status", s.handleDACGitStatus)
	s.mux.HandleFunc("POST /api/dac/git/sync", s.handleDACGitSync)
	s.mux.HandleFunc("GET /api/skills", s.handleSkillsAPIList)
	s.mux.HandleFunc("POST /api/skills", s.handleSkillsAPICreate)
	s.mux.HandleFunc("DELETE /api/skills/{id}", s.handleSkillsAPIDelete)
	s.mux.HandleFunc("GET /api/mcp/servers", s.handleMCPAPIList)
	s.mux.HandleFunc("POST /api/mcp/servers", s.handleMCPAPICreate)
	s.mux.HandleFunc("POST /api/mcp/servers/{id}/test", s.handleMCPAPITest)
	s.mux.HandleFunc("DELETE /api/mcp/servers/{id}", s.handleMCPAPIDelete)
	s.mux.HandleFunc("GET /api/agents", s.handleAgentsAPIList)
	s.mux.HandleFunc("POST /api/agents", s.handleAgentsAPICreate)
	s.mux.HandleFunc("DELETE /api/agents/{id}", s.handleAgentsAPIDelete)
	s.mux.HandleFunc("GET /api/agents/runs", s.handleAgentRunsAPI)
}

func (s *Server) startDACGitSyncLoop() {
	if s.gitMgr == nil || !s.gitMgr.IsConfigured() || s.cfg.DACGitSyncIntervalSec <= 0 {
		return
	}
	interval := time.Duration(s.cfg.DACGitSyncIntervalSec) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	log.Printf("[DaC Git] Periodic sync started (every %v)", interval)

	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		res, err := s.gitMgr.Sync(ctx)
		if err != nil {
			log.Printf("[DaC Git] Periodic sync warning: %v", err)
			cancel()
			continue
		}
		if res.Changed {
			log.Printf("[DaC Git] Rules updated (%s -> %s). Deploying to Splunk...", res.CommitBefore, res.CommitAfter)
			baseDir := s.getActiveRulesPath()
			rulesDir := filepath.Join(baseDir, "detections")
			if _, depErr := s.deployer.Deploy(ctx, rulesDir, filepath.Join(baseDir, "build"), "git-sync"); depErr != nil {
				log.Printf("[DaC Git] Auto-deploy after sync error: %v", depErr)
			}
		}
		cancel()
	}
}

func (s *Server) handleDACGitStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.gitMgr == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "git manager not initialized"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_ = json.NewEncoder(w).Encode(s.gitMgr.Status(ctx))
}

func (s *Server) handleDACGitSync(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.gitMgr == nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "git manager not initialized"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	syncRes, err := s.gitMgr.Sync(ctx)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	if s.gitMgr.IsConfigured() {
		s.setActiveRulesPath(s.gitMgr.EffectivePath())
	}

	rulesDir := filepath.Join(s.getActiveRulesPath(), "detections")
	depRes, depErr := s.deployer.Deploy(ctx, rulesDir, s.activeBuildDir(), "git-sync")
	if depErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": depErr.Error(), "sync": syncRes})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sync":   syncRes,
		"deploy": depRes,
	})
}

func (s *Server) handleDLPScan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.exfilDetector == nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "exfiltration detector not initialized"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()

	summary, err := s.exfilDetector.RunScan(ctx)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	// 신규 알림을 즉시 티켓으로 인제스트
	if s.poller != nil {
		pCtx, pCancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, _ = s.poller.PollOnce(pCtx)
		pCancel()
	}

	_ = json.NewEncoder(w).Encode(summary)
}

func (s *Server) handleTestDataStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.datagenSched == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "scheduler not initialized"})
		return
	}
	_ = json.NewEncoder(w).Encode(s.datagenSched.GetStatus())
}

func (s *Server) handleTestDataGenerate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.datagenSched == nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "scheduler not initialized"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()

	res, err := s.datagenSched.Execute(ctx)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	status := map[string]any{
		"status": "ok",
		"components": map[string]any{
			"sqlite": "ok",
			"splunk": "unreachable",
			"llm": map[string]string{
				"status": s.getLLMStatus(),
				"model":  s.llmModel,
			},
		},
	}

	if err := s.store.Ping(); err != nil {
		status["components"].(map[string]any)["sqlite"] = fmt.Sprintf("error: %v", err)
		status["status"] = "degraded"
	}

	if _, err := s.splunkCli.CheckHealth(ctx); err == nil {
		status["components"].(map[string]any)["splunk"] = "ok"
	} else {
		status["components"].(map[string]any)["splunk"] = fmt.Sprintf("error: %v", err)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

func (s *Server) basePageData(ctx context.Context, title, section, activeNav string, crumbs []web.Breadcrumb) web.PageData {
	var pendingTickets, openCRs int
	if s.store != nil && s.store.DB() != nil {
		_ = s.store.DB().QueryRow(`SELECT COUNT(*) FROM tickets WHERE status IN ('pending_review', 'collecting', 'new')`).Scan(&pendingTickets)
		_ = s.store.DB().QueryRow(`SELECT COUNT(*) FROM change_requests WHERE status = 'open'`).Scan(&openCRs)
	}

	splunkOK := false
	if s.splunkCli != nil {
		hCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		if _, err := s.splunkCli.CheckHealth(hCtx); err == nil {
			splunkOK = true
		}
		cancel()
	}

	nextRun := ""
	if s.datagenSched != nil {
		nextRun = s.datagenSched.GetStatus().NextRun
	}

	return web.PageData{
		Title:           title,
		Section:         section,
		ActiveNav:       activeNav,
		Breadcrumbs:     crumbs,
		PendingTickets:  pendingTickets,
		OpenCRs:         openCRs,
		LLMModel:        s.llmModel,
		LLMStatus:       s.getLLMStatus(),
		SplunkHealthy:   splunkOK,
		SplunkURL:       s.cfg.SplunkMgmtURL,
		ScheduleNextRun: nextRun,
		CurrentUser:     auth.UsernameFromContext(ctx),
		AuthEnabled:     s.authMgr != nil && s.authMgr.Enabled(),
	}
}

func safeNextRedirect(next string) string {
	next = strings.TrimSpace(next)
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func (s *Server) handleLoginView(w http.ResponseWriter, r *http.Request) {
	next := safeNextRedirect(r.URL.Query().Get("next"))
	if s.authMgr == nil || !s.authMgr.Enabled() {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	if _, ok := s.authMgr.AuthenticateRequest(r); ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.renderer.RenderStandalone(w, "login", web.LoginView{Next: next})
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	next := safeNextRedirect(r.FormValue("next"))

	if s.authMgr != nil && s.authMgr.VerifyCredentials(username, password) {
		s.authMgr.SetSessionCookie(w, username)
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}

	w.WriteHeader(http.StatusUnauthorized)
	s.renderer.RenderStandalone(w, "login", web.LoginView{
		Next:     next,
		Username: username,
		Error:    "아이디 또는 비밀번호가 올바르지 않습니다.",
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.authMgr != nil {
		s.authMgr.ClearSessionCookie(w)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) loadRulesCatalog() []web.RuleItem {
	var items []web.RuleItem
	baseDir := s.getActiveRulesPath()
	detDir := filepath.Join(baseDir, "detections")
	_ = filepath.Walk(detDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(info.Name(), ".yaml") && !strings.HasSuffix(info.Name(), ".yml") {
			return nil
		}
		r, err := schema.LoadRule(path)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(baseDir, path)
		cat := filepath.Base(filepath.Dir(path))
		if cat == "detections" || cat == "." {
			cat = "general"
		}
		items = append(items, web.RuleItem{
			Category: cat,
			FilePath: rel,
			Rule:     r,
		})
		return nil
	})
	return items
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	sum, _ := metrics.Collect(s.store.DB())
	rules := s.loadRulesCatalog()

	var pendingCount, resolvedCount, tpCount, needsInfoCount, btpCount, fpCount, unassignedCount int
	rows, err := s.store.DB().Query(`SELECT status, COALESCE(verdict, '') FROM tickets`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var st, v string
			_ = rows.Scan(&st, &v)
			if st == "resolved" {
				resolvedCount++
			} else {
				pendingCount++
			}
			switch v {
			case "true_positive", "escalate":
				tpCount++
			case "needs_more_info", "request_justification":
				needsInfoCount++
			case "benign_true_positive":
				btpCount++
			case "false_positive", "no_issue":
				fpCount++
			default:
				unassignedCount++
			}
		}
	}

	var recent []web.TicketSummary
	rRows, err := s.store.DB().Query(`
		SELECT id, alert_id, rule_id, rule_name, severity, entity_type, entity_value, status, COALESCE(verdict, ''), confidence, created_at
		FROM tickets ORDER BY id DESC LIMIT 8
	`)
	if err == nil {
		defer rRows.Close()
		for rRows.Next() {
			var t web.TicketSummary
			_ = rRows.Scan(&t.ID, &t.AlertID, &t.RuleID, &t.RuleName, &t.Severity, &t.EntityType, &t.EntityValue, &t.Status, &t.Verdict, &t.Confidence, &t.CreatedAt)
			recent = append(recent, t)
		}
	}

	totalT := sum.TotalTickets
	rawBars := []struct {
		key   string
		label string
		count int
		color string
		pill  string
	}{
		{"true_positive", "True Positive", tpCount, "var(--critical)", "pill-critical"},
		{"needs_more_info", "Needs Review", needsInfoCount, "var(--warning)", "pill-warning"},
		{"benign_true_positive", "Benign TP", btpCount, "var(--info)", "pill-info"},
		{"false_positive", "False Positive", fpCount, "var(--success)", "pill-success"},
		{"unassigned", "Pending / Analyzing", unassignedCount, "var(--text-muted)", "pill-neutral"},
	}

	var bars []web.DistributionBar
	var cumPct float64
	for _, b := range rawBars {
		if b.count == 0 {
			continue
		}
		pctFloat := float64(b.count) / float64(maxInt(totalT, 1)) * 100.0
		pctInt := int(pctFloat + 0.5)
		rem := 100.0 - pctFloat
		if rem < 0 {
			rem = 0
		}
		bars = append(bars, web.DistributionBar{
			Key:        b.key,
			Label:      b.label,
			Count:      b.count,
			Percent:    pctInt,
			Color:      b.color,
			PillClass:  b.pill,
			OffsetPct:  cumPct,
			DashArray:  fmt.Sprintf("%.2f %.2f", pctFloat, rem),
			DashOffset: fmt.Sprintf("%.2f", 100.0-cumPct),
		})
		cumPct += pctFloat
	}

	schedSt := s.datagenSched.GetStatus()
	lastEvents := 0
	if schedSt.LastResult != nil {
		lastEvents = schedSt.LastResult.TotalEvents
	}

	judgeModel := s.cfg.LLMJudgeModel
	if judgeModel == "" {
		judgeModel = s.cfg.DefaultModel
	}
	rebModel := s.cfg.LLMRebuttalModel
	if rebModel == "" {
		rebModel = s.cfg.DefaultModel
	}
	rmModel := s.cfg.LLMRulemakerModel
	if rmModel == "" {
		rmModel = s.cfg.DefaultModel
	}
	asModel := s.cfg.LLMAssistModel
	if asModel == "" {
		asModel = s.cfg.DefaultModel
	}

	pd := s.basePageData(r.Context(), "관제 대시보드", "Operations", "dashboard", []web.Breadcrumb{
		{Label: "Operations"},
		{Label: "관제 대시보드"},
	})
	pd.Data = web.DashboardView{
		Metrics:           sum,
		TotalTickets:      totalT,
		PendingCount:      pendingCount,
		ResolvedCount:     resolvedCount,
		TruePositiveCount: tpCount,
		NeedsInfoCount:    needsInfoCount,
		ActiveRulesCount:  len(rules),
		ConcordanceRate:   sum.ConcordanceRate,
		TotalDeployments:  sum.TotalDeployments,
		TotalDrifts:       sum.TotalDrifts,
		VerdictBars:       bars,
		RecentTickets:     recent,
		ScheduleEnabled:   schedSt.Enabled,
		ScheduleTime:      fmt.Sprintf("%02d:%02d", schedSt.Hour, schedSt.Minute),
		Timezone:          schedSt.Location,
		LastRun:           schedSt.LastRun,
		NextRun:           schedSt.NextRun,
		LastEventsCount:   lastEvents,
		JudgeModel:        judgeModel,
		RebuttalModel:     rebModel,
		RulemakerModel:    rmModel,
		AssistModel:       asModel,
		SQLitePath:        s.cfg.SQLitePath,
		ListenAddr:        s.cfg.AppListenAddr,
	}
	s.renderer.Render(w, "dashboard", pd)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (s *Server) handleTicketsView(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB().Query(`
		SELECT id, alert_id, rule_id, rule_name, severity, entity_type, entity_value, status, COALESCE(verdict, ''), confidence,
		       CASE WHEN COALESCE(attack_chain_json, '') != '' THEN 1 ELSE 0 END AS has_rca, created_at 
		FROM tickets ORDER BY id DESC LIMIT 100
	`)
	var view web.TicketsView
	var missingIDStrs []string
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var t web.TicketSummary
			var hasRCAInt int
			_ = rows.Scan(&t.ID, &t.AlertID, &t.RuleID, &t.RuleName, &t.Severity, &t.EntityType, &t.EntityValue, &t.Status, &t.Verdict, &t.Confidence, &hasRCAInt, &t.CreatedAt)
			t.HasRCA = hasRCAInt == 1
			view.Tickets = append(view.Tickets, t)
			view.TotalCount++
			if t.Status == "resolved" {
				view.ResolvedCount++
			} else if t.Status == "pending_review" {
				view.PendingCount++
			}
			if t.Verdict == "true_positive" {
				view.TruePositiveCnt++
			} else if t.Verdict == "needs_more_info" {
				view.NeedsMoreInfoCnt++
			}
			if t.HasRCA {
				view.RCACount++
			} else {
				view.MissingRCACount++
				missingIDStrs = append(missingIDStrs, strconv.Itoa(t.ID))
			}
		}
	}
	view.MissingRCAIDs = strings.Join(missingIDStrs, ",")

	pd := s.basePageData(r.Context(), "인시던트 티켓", "Operations", "tickets", []web.Breadcrumb{
		{Label: "Operations"},
		{Label: "인시던트 티켓"},
	})
	pd.Data = view
	s.renderer.Render(w, "tickets", pd)
}

func (s *Server) handleTicketDetailView(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, _ := strconv.Atoi(idStr)

	var view web.TicketDetailView
	view.Ticket.ID = id
	var attackChainJSON, actionRecJSON string
	err := s.store.DB().QueryRow(`
		SELECT alert_id, rule_id, rule_name, severity, entity_type, entity_value, status, COALESCE(verdict, ''), confidence, COALESCE(agent_report, ''), COALESCE(attack_chain_json, ''), COALESCE(action_recommendations_json, ''), COALESCE(human_notes, ''), COALESCE(approved_by, ''), created_at, updated_at
		FROM tickets WHERE id = ?
	`, id).Scan(
		&view.Ticket.AlertID,
		&view.Ticket.RuleID,
		&view.Ticket.RuleName,
		&view.Ticket.Severity,
		&view.Ticket.EntityType,
		&view.Ticket.EntityValue,
		&view.Ticket.Status,
		&view.Ticket.Verdict,
		&view.Ticket.Confidence,
		&view.ReportRaw,
		&attackChainJSON,
		&actionRecJSON,
		&view.HumanNotes,
		&view.ApprovedBy,
		&view.Ticket.CreatedAt,
		&view.UpdatedAt,
	)

	if err != nil {
		http.NotFound(w, r)
		return
	}
	if strings.TrimSpace(attackChainJSON) != "" {
		var chain rootcause.AttackChain
		if uErr := json.Unmarshal([]byte(attackChainJSON), &chain); uErr == nil && (len(chain.Stages) > 0 || chain.RootCause.Summary != "") {
			view.AttackChain = &chain
		}
	}
	if strings.TrimSpace(actionRecJSON) != "" {
		var plan advisor.ActionPlan
		if uErr := json.Unmarshal([]byte(actionRecJSON), &plan); uErr == nil && len(plan.Recommendations) > 0 {
			view.ActionPlan = &plan
		}
	}

	evRows, err := s.store.DB().Query(`
		SELECT evidence_id, spl_query, time_range, status, row_count, COALESCE(summary_json, '')
		FROM evidence WHERE ticket_id = ? ORDER BY id ASC
	`, id)
	if err == nil {
		defer evRows.Close()
		for evRows.Next() {
			var ev web.EvidenceItem
			_ = evRows.Scan(&ev.ID, &ev.SPLQuery, &ev.TimeRange, &ev.Status, &ev.RowCount, &ev.SummaryJSON)
			view.Evidence = append(view.Evidence, ev)
		}
	}

	actRows, err := s.store.DB().Query(`
		SELECT id, action_type, target, approved_by, executed_at, status, COALESCE(details, '')
		FROM action_logs WHERE ticket_id = ? ORDER BY id DESC
	`, id)
	if err == nil {
		defer actRows.Close()
		for actRows.Next() {
			var a web.ActionLogItem
			_ = actRows.Scan(&a.ID, &a.ActionType, &a.Target, &a.ApprovedBy, &a.ExecutedAt, &a.Status, &a.Details)
			view.ActionLogs = append(view.ActionLogs, a)
		}
	}

	pd := s.basePageData(r.Context(), fmt.Sprintf("티켓 #%d", id), "Operations", "tickets", []web.Breadcrumb{
		{Label: "Operations"},
		{Label: "인시던트 티켓", Href: "/tickets"},
		{Label: fmt.Sprintf("#%d", id)},
	})
	pd.Data = view
	s.renderer.Render(w, "ticket_detail", pd)
}

func (s *Server) handleApproveAction(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		http.Error(w, "invalid ticket id", http.StatusBadRequest)
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	notes := strings.TrimSpace(r.FormValue("notes"))

	allowedActions := map[string]bool{
		"request_justification": true,
		"block_ip":              true,
		"block_domain":          true,
		"isolate_endpoint":      true,
		"tune_rule":             true,
		"escalate":              true,
		"dismiss_fp":            true,
	}
	if !allowedActions[action] {
		http.Error(w, fmt.Sprintf("invalid action type: %s", action), http.StatusBadRequest)
		return
	}

	var ruleID, ruleName, entityType, entityValue string
	err = s.store.DB().QueryRow(`SELECT rule_id, rule_name, entity_type, entity_value FROM tickets WHERE id = ?`, id).
		Scan(&ruleID, &ruleName, &entityType, &entityValue)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	target := strings.TrimSpace(r.FormValue("target"))
	if target == "" {
		if entityValue != "" {
			target = entityValue
		} else {
			target = "approved_entity"
		}
	}

	actor := auth.UsernameFromContext(r.Context())
	if actor == "" {
		actor = "analyst"
	}

	details := notes
	switch action {
	case "tune_rule":
		reqID := createTuningChangeRequest(s.store, s.getActiveRulesPath(), ruleID, ruleName, actor, notes)
		if reqID != "" {
			if details != "" {
				details += " "
			}
			details += fmt.Sprintf("(Created CR: %s)", reqID)
		}
	case "block_ip", "block_domain":
		if err := appendBlocklistEntry("./data/blocklist.csv", id, action, target, actor, notes); err == nil {
			if details != "" {
				details += " "
			}
			details += "(Recorded in data/blocklist.csv)"
		}
	}

	_, _ = s.store.DB().Exec(`
		INSERT INTO action_logs (ticket_id, action_type, target, approved_by, executed_at, status, details)
		VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, 'success', ?)
	`, id, action, target, actor, details)

	_, _ = s.store.DB().Exec(`
		UPDATE tickets SET status = 'resolved', approved_by = ?, human_notes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, actor, notes, id)

	http.Redirect(w, r, fmt.Sprintf("/tickets/%d", id), http.StatusSeeOther)
}

func (s *Server) handleTicketRetriage(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		http.Error(w, "invalid ticket id", http.StatusBadRequest)
		return
	}
	var alertID, ruleID, ruleName, severity, entityType, entityValue string
	err = s.store.DB().QueryRow(`
		SELECT alert_id, rule_id, rule_name, severity, entity_type, entity_value
		FROM tickets WHERE id = ?
	`, id).Scan(&alertID, &ruleID, &ruleName, &severity, &entityType, &entityValue)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	_, _ = s.store.DB().Exec(`UPDATE tickets SET status = 'collecting', updated_at = CURRENT_TIMESTAMP WHERE id = ?`, id)

	alertData := map[string]any{
		"alert_id":     alertID,
		"rule_id":      ruleID,
		"rule_name":    ruleName,
		"severity":     severity,
		"entity_type":  entityType,
		"entity_value": entityValue,
	}

	tCtx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if _, _, err := s.triageEngine.AnalyzeTicket(tCtx, id, alertID, ruleID, entityType, entityValue, alertData); err != nil {
		http.Error(w, fmt.Sprintf("Re-triage error: %v", err), http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/tickets/%d", id), http.StatusSeeOther)
}

func (s *Server) handleTicketRCA(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		http.Error(w, "invalid ticket id", http.StatusBadRequest)
		return
	}

	tCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if _, _, err := s.triageEngine.RunRCAForTicket(tCtx, id); err != nil {
		http.Error(w, fmt.Sprintf("RCA error: %v", err), http.StatusInternalServerError)
		return
	}

	if next := strings.TrimSpace(r.FormValue("next")); next != "" {
		http.Redirect(w, r, safeNextRedirect(next), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/tickets/%d", id), http.StatusSeeOther)
}

func (s *Server) handleTicketRCAAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid ticket id"})
		return
	}

	tCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	chain, added, err := s.triageEngine.RunRCAForTicket(tCtx, id)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ticket_id":      id,
		"evidence_added": added,
		"attack_chain":   chain,
	})
}

func (s *Server) handleTicketsRCABackfillAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}

	rows, err := s.store.DB().Query(`
		SELECT id FROM tickets
		WHERE COALESCE(attack_chain_json, '') = ''
		ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	var ids []int
	for rows.Next() {
		var id int
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()

	type itemRes struct {
		TicketID      int    `json:"ticket_id"`
		Status        string `json:"status"`
		EvidenceAdded int    `json:"evidence_added,omitempty"`
		Error         string `json:"error,omitempty"`
	}
	results := make([]itemRes, 0, len(ids))
	succeeded, failed := 0, 0
	for _, id := range ids {
		tCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		_, added, rErr := s.triageEngine.RunRCAForTicket(tCtx, id)
		cancel()
		if rErr != nil {
			failed++
			results = append(results, itemRes{TicketID: id, Status: "error", Error: rErr.Error()})
		} else {
			succeeded++
			results = append(results, itemRes{TicketID: id, Status: "ok", EvidenceAdded: added})
		}
	}

	var remaining int
	_ = s.store.DB().QueryRow(`SELECT COUNT(*) FROM tickets WHERE COALESCE(attack_chain_json, '') = ''`).Scan(&remaining)

	_ = json.NewEncoder(w).Encode(map[string]any{
		"processed": len(ids),
		"succeeded": succeeded,
		"failed":    failed,
		"remaining": remaining,
		"results":   results,
	})
}

func (s *Server) handleTicketRecommendActions(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		http.Error(w, "invalid ticket id", http.StatusBadRequest)
		return
	}

	tCtx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()
	if _, err := s.triageEngine.RunActionAdvisorForTicket(tCtx, id); err != nil {
		http.Error(w, fmt.Sprintf("Action advisor error: %v", err), http.StatusInternalServerError)
		return
	}

	if next := strings.TrimSpace(r.FormValue("next")); next != "" {
		http.Redirect(w, r, safeNextRedirect(next), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/tickets/%d", id), http.StatusSeeOther)
}

func (s *Server) handleTicketRecommendActionsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid ticket id"})
		return
	}

	tCtx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()
	plan, err := s.triageEngine.RunActionAdvisorForTicket(tCtx, id)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ticket_id":   id,
		"action_plan": plan,
	})
}

func (s *Server) handleTicketRecommendActionsStream(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid ticket id"})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	var sseMu sync.Mutex
	writeSSE := func(eventName string, payload any) {
		b, mErr := json.Marshal(payload)
		if mErr != nil {
			return
		}
		sseMu.Lock()
		defer sseMu.Unlock()
		if r.Context().Err() != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, string(b))
		flusher.Flush()
	}

	tCtx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()

	plan, added, runErr := s.triageEngine.RunActionAdvisorForTicketWithProgress(tCtx, id, func(ev advisor.ProgressEvent) {
		writeSSE("progress", ev)
	})
	if runErr != nil {
		writeSSE("error", map[string]any{"error": runErr.Error()})
		return
	}
	writeSSE("done", map[string]any{
		"ticket_id":      id,
		"evidence_added": added,
		"action_plan":    plan,
	})
}

func createTuningChangeRequest(st *store.Store, rulesBaseDir, ruleID, ruleName, actor, notes string) string {
	if st == nil || st.DB() == nil || ruleID == "" {
		return ""
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	reqID := fmt.Sprintf("CR-%s-%s", time.Now().Format("20060102"), hex.EncodeToString(b))

	var yamlContent string
	_ = filepath.Walk(filepath.Join(rulesBaseDir, "detections"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && (info.Name() == ruleID+".yaml" || info.Name() == ruleID+".yml") {
			if raw, rErr := os.ReadFile(p); rErr == nil {
				yamlContent = string(raw)
			}
			return filepath.SkipAll
		}
		return nil
	})
	if strings.TrimSpace(yamlContent) == "" {
		yamlContent = fmt.Sprintf("# Tuning requested for %s\n# Analyst notes: %s\n", ruleID, notes)
	} else if notes != "" {
		yamlContent = fmt.Sprintf("# Analyst Tuning Note: %s\n%s", notes, yamlContent)
	}

	comments, _ := json.Marshal([]map[string]string{{
		"category": "tuning_request",
		"severity": "info",
		"target":   "exceptions",
		"comment":  notes,
	}})

	_, err := st.DB().Exec(`
		INSERT INTO change_requests (request_id, rule_id, rule_name, diff_content, ai_review_comments_json, status, author, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'open', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
	`, reqID, ruleID, ruleName+" (Tuning)", yamlContent, string(comments), actor)
	if err != nil {
		return ""
	}
	return reqID
}

func appendBlocklistEntry(csvPath string, ticketID int, action, target, actor, notes string) error {
	if err := os.MkdirAll(filepath.Dir(csvPath), 0755); err != nil {
		return err
	}
	_, statErr := os.Stat(csvPath)
	isNew := os.IsNotExist(statErr)

	f, err := os.OpenFile(csvPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if isNew {
		_ = w.Write([]string{"timestamp", "ticket_id", "action", "target", "approved_by", "notes"})
	}
	_ = w.Write([]string{
		time.Now().UTC().Format(time.RFC3339),
		strconv.Itoa(ticketID),
		action,
		target,
		actor,
		notes,
	})
	w.Flush()
	return w.Error()
}

func (s *Server) handleRulesView(w http.ResponseWriter, r *http.Request) {
	items := s.loadRulesCatalog()
	catMap := make(map[string]bool)
	var view web.RulesView
	view.Rules = items
	view.TotalCount = len(items)
	for _, it := range items {
		catMap[it.Category] = true
		if it.Category == "dlp" {
			view.DLPCount++
		} else if it.Category == "web" {
			view.WebCount++
		}
		if it.Rule.Status == "production" {
			view.ProdCount++
		}
	}
	for c := range catMap {
		view.Categories = append(view.Categories, c)
	}
	if s.gitMgr != nil {
		st := s.gitMgr.Status(r.Context())
		view.GitStatus = &st
	}

	pd := s.basePageData(r.Context(), "탐지 규칙 (DaC)", "Detection Engineering", "rules", []web.Breadcrumb{
		{Label: "Detection Engineering"},
		{Label: "탐지 규칙 (DaC)"},
	})
	pd.Data = view
	s.renderer.Render(w, "rules", pd)
}

func (s *Server) handleRuleDetailView(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	var found *web.RuleItem
	for _, it := range s.loadRulesCatalog() {
		if it.Rule.ID == ruleID {
			copyItem := it
			found = &copyItem
			break
		}
	}
	if found == nil {
		http.NotFound(w, r)
		return
	}

	rawBytes, _ := os.ReadFile(filepath.Join(s.getActiveRulesPath(), found.FilePath))
	pd := s.basePageData(r.Context(), found.Rule.ID, "Detection Engineering", "rules", []web.Breadcrumb{
		{Label: "Detection Engineering"},
		{Label: "탐지 규칙", Href: "/rules"},
		{Label: found.Rule.ID},
	})
	pd.Data = web.RuleDetailView{
		Category: found.Category,
		FilePath: found.FilePath,
		Rule:     found.Rule,
		RawYAML:  string(rawBytes),
	}
	s.renderer.Render(w, "rule_detail", pd)
}

func (s *Server) handleRuleMakerView(w http.ResponseWriter, r *http.Request) {
	pd := s.basePageData(r.Context(), "AI Rule Maker", "Detection Engineering", "rulemaker", []web.Breadcrumb{
		{Label: "Detection Engineering"},
		{Label: "AI Rule Maker"},
	})
	pd.Data = web.RuleMakerView{
		PrefillIntent: strings.TrimSpace(r.URL.Query().Get("intent")),
	}
	s.renderer.Render(w, "rulemaker", pd)
}

func (s *Server) handleRuleMakerGenerate(w http.ResponseWriter, r *http.Request) {
	intent := r.FormValue("intent")
	cr, err := s.ruleMaker.GenerateRule(r.Context(), intent, "web-analyst")
	if err != nil {
		http.Error(w, fmt.Sprintf("RuleMaker error: %v", err), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/changes/%s", cr.ID), http.StatusSeeOther)
}

func (s *Server) handleChangesView(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB().Query(`SELECT request_id, rule_id, rule_name, status, author, created_at FROM change_requests ORDER BY id DESC`)
	var view web.ChangesView
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var it web.ChangeRequestItem
			_ = rows.Scan(&it.RequestID, &it.RuleID, &it.RuleName, &it.Status, &it.Author, &it.CreatedAt)
			view.Items = append(view.Items, it)
		}
	}

	pd := s.basePageData(r.Context(), "변경 요청 (CR)", "Detection Engineering", "changes", []web.Breadcrumb{
		{Label: "Detection Engineering"},
		{Label: "변경 요청 (CR)"},
	})
	pd.Data = view
	s.renderer.Render(w, "changes", pd)
}

func (s *Server) handleChangeDetailView(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var it web.ChangeRequestItem
	it.RequestID = id
	err := s.store.DB().QueryRow(`
		SELECT rule_id, rule_name, diff_content, ai_review_comments_json, status, author, COALESCE(reviewed_by, ''), created_at
		FROM change_requests WHERE request_id = ?
	`, id).Scan(&it.RuleID, &it.RuleName, &it.DiffYAML, &it.ReviewJSON, &it.Status, &it.Author, &it.ReviewedBy, &it.CreatedAt)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	pd := s.basePageData(r.Context(), id, "Detection Engineering", "changes", []web.Breadcrumb{
		{Label: "Detection Engineering"},
		{Label: "변경 요청 (CR)", Href: "/changes"},
		{Label: id},
	})
	pd.Data = web.ChangeDetailView{Item: it}
	s.renderer.Render(w, "change_detail", pd)
}

func (s *Server) handleChangeDeploy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var ruleID, ruleName, diffContent, author, status string
	err := s.store.DB().QueryRow(`SELECT rule_id, rule_name, diff_content, author, status FROM change_requests WHERE request_id = ?`, id).
		Scan(&ruleID, &ruleName, &diffContent, &author, &status)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if status != "open" {
		http.Error(w, fmt.Sprintf("Change request %s is already %s", id, status), http.StatusConflict)
		return
	}

	actor := auth.UsernameFromContext(r.Context())
	if actor == "" {
		actor = "approver"
	}

	if s.gitMgr != nil && ruleID != "" && strings.TrimSpace(diffContent) != "" {
		cat := ruleCategoryFromID(ruleID)
		msg := fmt.Sprintf("feat(dac): deploy %s (%s)", ruleID, ruleName)
		if _, err := s.gitMgr.SaveAndCommitRule(r.Context(), cat, ruleID, diffContent, author, msg); err != nil {
			http.Error(w, fmt.Sprintf("DaC Git save/commit error for %s: %v", ruleID, err), http.StatusInternalServerError)
			return
		}
	}

	_, err = s.deployer.Deploy(r.Context(), filepath.Join(s.getActiveRulesPath(), "detections"), s.activeBuildDir(), actor)
	if err != nil {
		http.Error(w, fmt.Sprintf("Deploy error: %v", err), http.StatusInternalServerError)
		return
	}
	_, _ = s.store.DB().Exec(`UPDATE change_requests SET status = 'deployed', reviewed_by = ?, updated_at = CURRENT_TIMESTAMP WHERE request_id = ?`, actor, id)
	http.Redirect(w, r, "/deployments", http.StatusSeeOther)
}

func (s *Server) handleChangeReject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var status string
	if err := s.store.DB().QueryRow(`SELECT status FROM change_requests WHERE request_id = ?`, id).Scan(&status); err != nil {
		http.NotFound(w, r)
		return
	}
	if status != "open" {
		http.Error(w, fmt.Sprintf("Change request %s is already %s", id, status), http.StatusConflict)
		return
	}
	actor := auth.UsernameFromContext(r.Context())
	if actor == "" {
		actor = "reviewer"
	}
	_, _ = s.store.DB().Exec(`UPDATE change_requests SET status = 'rejected', reviewed_by = ?, updated_at = CURRENT_TIMESTAMP WHERE request_id = ?`, actor, id)
	http.Redirect(w, r, fmt.Sprintf("/changes/%s", id), http.StatusSeeOther)
}

func ruleCategoryFromID(ruleID string) string {
	upper := strings.ToUpper(ruleID)
	switch {
	case strings.Contains(upper, "-DLP-"):
		return "dlp"
	case strings.Contains(upper, "-WEB-"):
		return "web"
	case strings.Contains(upper, "-EDR-"):
		return "edr"
	case strings.Contains(upper, "-NET-"):
		return "network"
	default:
		return "custom"
	}
}

func (s *Server) handleDeploymentsView(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB().Query(`SELECT deployment_id, commit_hash, rules_count, status, deployed_by, COALESCE(logs, ''), created_at FROM deployments ORDER BY id DESC`)
	var view web.DeploymentsView
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var it web.DeploymentItem
			_ = rows.Scan(&it.DeploymentID, &it.CommitHash, &it.RulesCount, &it.Status, &it.DeployedBy, &it.Logs, &it.CreatedAt)
			view.Items = append(view.Items, it)
			view.TotalCount++
			if it.Status == "success" {
				view.SuccessCount++
			} else if it.Status == "rolled_back" {
				view.RollbackCnt++
			}
		}
	}

	pd := s.basePageData(r.Context(), "배포 이력", "Detection Engineering", "deployments", []web.Breadcrumb{
		{Label: "Detection Engineering"},
		{Label: "배포 이력"},
	})
	pd.Data = view
	s.renderer.Render(w, "deployments", pd)
}

func (s *Server) handleDriftView(w http.ResponseWriter, r *http.Request) {
	drifts, _ := s.driftEngine.Detect(r.Context(), s.activeBuildDir())
	pd := s.basePageData(r.Context(), "형상 드리프트", "Detection Engineering", "drift", []web.Breadcrumb{
		{Label: "Detection Engineering"},
		{Label: "형상 드리프트"},
	})
	pd.Data = web.DriftView{
		Items:      drifts,
		DriftCount: len(drifts),
	}
	s.renderer.Render(w, "drift", pd)
}

func (s *Server) handleDriftRevert(w http.ResponseWriter, r *http.Request) {
	searchName := r.FormValue("search")
	if err := s.driftEngine.Revert(r.Context(), s.activeBuildDir(), searchName); err != nil {
		http.Error(w, fmt.Sprintf("Drift revert error: %v", err), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/drift", http.StatusSeeOther)
}

func (s *Server) handleAssistView(w http.ResponseWriter, r *http.Request) {
	pd := s.basePageData(r.Context(), "분석가 보조 (Assist)", "Operations", "assist", []web.Breadcrumb{
		{Label: "Operations"},
		{Label: "분석가 보조 (Assist)"},
	})
	pd.Data = web.AssistView{HasResult: false}
	s.renderer.Render(w, "assist", pd)
}

func (s *Server) handleAssistAnalyze(w http.ResponseWriter, r *http.Request) {
	cmd := r.FormValue("command")
	res, err := s.assistEngine.Analyze(r.Context(), cmd, false)
	if err != nil {
		http.Error(w, fmt.Sprintf("Assist error: %v", err), http.StatusInternalServerError)
		return
	}

	pd := s.basePageData(r.Context(), "분석가 보조 결과", "Operations", "assist", []web.Breadcrumb{
		{Label: "Operations"},
		{Label: "분석가 보조", Href: "/assist"},
		{Label: "분석 결과"},
	})
	pd.Data = web.AssistView{
		HasResult: true,
		Command:   cmd,
		Result:    res,
	}
	s.renderer.Render(w, "assist", pd)
}

func (s *Server) handleCoverageView(w http.ResponseWriter, r *http.Request) {
	matrices, _ := s.covEngine.GenerateAll(r.Context())
	var view web.CoverageView
	order := []struct {
		key   string
		title string
	}{
		{"attack", "MITRE ATT&CK"},
		{"insider", "Insider Threat & DLP"},
		{"logmon", "Log Monitoring"},
	}

	for _, o := range order {
		m, ok := matrices[o.key]
		if !ok || m == nil {
			continue
		}
		ms := web.MatrixSummary{
			Key:    o.key,
			Title:  o.title,
			Result: m,
			Total:  len(m.Cells),
		}
		for _, c := range m.Cells {
			switch c.Status {
			case coverage.StatusCovered:
				ms.Covered++
			case coverage.StatusOverlap:
				ms.Overlap++
			default:
				ms.Candidate++
			}
		}
		if ms.Total > 0 {
			ms.CoveredPct = int(float64(ms.Covered+ms.Overlap)/float64(ms.Total)*100 + 0.5)
		}
		ms.Columns = buildMatrixColumns(o.key, m.Cells)
		view.TotalTechs += ms.Total
		view.CoveredTechs += ms.Covered
		view.OverlapTechs += ms.Overlap
		view.GapTechs += ms.Candidate
		view.Matrices = append(view.Matrices, ms)

		tacticPct := make(map[string]int, len(ms.Columns))
		for _, col := range ms.Columns {
			tacticPct[col.Name] = col.CoveredPct
			if o.key != "logmon" && col.Covered < col.Total {
				view.WeakAreas = append(view.WeakAreas, web.CoverageWeakArea{
					MatrixKey:   o.key,
					MatrixTitle: o.title,
					AreaName:    col.Name,
					Covered:     col.Covered,
					Total:       col.Total,
					GapCount:    col.Total - col.Covered,
					CoveredPct:  col.CoveredPct,
				})
			}
		}

		for _, c := range m.Cells {
			matrixShort := map[string]string{
				"attack":  "ATT&CK",
				"insider": "INSIDER",
				"logmon":  "LOG",
			}[o.key]
			if matrixShort == "" {
				matrixShort = strings.ToUpper(o.key)
			}
			hexStatus := string(c.Status)
			isBlindSpot := o.key == "logmon" && c.DataActive && c.RuleCount == 0
			if isBlindSpot {
				hexStatus = "blindspot"
			}
			var hexHref string
			if len(c.RuleIDs) > 0 {
				hexHref = fmt.Sprintf("/rules/%s", c.RuleIDs[0])
			} else if o.key == "logmon" {
				hexHref = fmt.Sprintf("/rulemaker?intent=%s", url.QueryEscape(fmt.Sprintf("Splunk index=%s 로그 소스 기반 보안 탐지 규칙을 생성해 줘.", c.TechniqueID)))
			} else {
				hexHref = fmt.Sprintf("/rulemaker?intent=%s", url.QueryEscape(fmt.Sprintf("%s (%s, 전술: %s) 위협 행위를 탐지하는 규칙을 생성해 줘.", c.TechniqueID, c.TechniqueName, c.Tactic)))
			}
			view.HexCells = append(view.HexCells, web.CoverageHexCell{
				MatrixKey:     o.key,
				MatrixShort:   matrixShort,
				MatrixTitle:   o.title,
				Tactic:        c.Tactic,
				TechniqueID:   c.TechniqueID,
				TechniqueName: c.TechniqueName,
				Status:        hexStatus,
				RuleCount:     c.RuleCount,
				RuleIDs:       c.RuleIDs,
				DataActive:    c.DataActive,
				EventCount:    c.EventCount,
				IsBlindSpot:   isBlindSpot,
				Href:          hexHref,
			})
		}
		if o.key == "logmon" {
			if ms.Candidate > 0 {
				view.WeakAreas = append(view.WeakAreas, web.CoverageWeakArea{
					MatrixKey:   o.key,
					MatrixTitle: o.title,
					AreaName:    "미탐지 로그 소스",
					Covered:     ms.Covered + ms.Overlap,
					Total:       ms.Total,
					GapCount:    ms.Candidate,
					CoveredPct:  ms.CoveredPct,
				})
			}
			for _, c := range m.Cells {
				if c.DataActive {
					view.ActiveLogSources++
				}
				if c.RuleCount == 0 {
					if c.DataActive {
						view.BlindSpotLogCount++
						view.PriorityGaps = append(view.PriorityGaps, web.CoverageGapItem{
							MatrixKey:     o.key,
							MatrixTitle:   o.title,
							Tactic:        "Log Source Blind Spot",
							TechniqueID:   "index=" + c.TechniqueID,
							TechniqueName: c.TechniqueName,
							Reason:        fmt.Sprintf("24h %d건 유입 중 · 규칙 없음 (사각지대)", c.EventCount),
							Priority:      "critical",
							Intent:        fmt.Sprintf("Splunk index=%s에서 최근 24시간 %d건의 이벤트가 유입되고 있으나 탐지 규칙이 없습니다. 핵심 보안 위협 탐지 규칙을 생성해 줘.", c.TechniqueID, c.EventCount),
						})
					} else {
						view.PriorityGaps = append(view.PriorityGaps, web.CoverageGapItem{
							MatrixKey:     o.key,
							MatrixTitle:   o.title,
							Tactic:        c.Tactic,
							TechniqueID:   "index=" + c.TechniqueID,
							TechniqueName: c.TechniqueName,
							Reason:        "로그 미수집 및 규칙 없음",
							Priority:      "medium",
							Intent:        fmt.Sprintf("Splunk index=%s 로그 소스 기반 보안 탐지 규칙을 생성해 줘.", c.TechniqueID),
						})
					}
				}
			}
		} else {
			for _, c := range m.Cells {
				if c.Status != coverage.StatusCandidate {
					continue
				}
				prio := "medium"
				reason := "부분 공백 (추가 탐지 필요)"
				if tacticPct[c.Tactic] == 0 {
					prio = "high"
					reason = "전술 커버율 0% (전면 공백)"
				}
				view.PriorityGaps = append(view.PriorityGaps, web.CoverageGapItem{
					MatrixKey:     o.key,
					MatrixTitle:   o.title,
					Tactic:        c.Tactic,
					TechniqueID:   c.TechniqueID,
					TechniqueName: c.TechniqueName,
					Reason:        reason,
					Priority:      prio,
					Intent:        fmt.Sprintf("%s (%s, 전술: %s) 위협 행위를 탐지하는 규칙을 생성해 줘.", c.TechniqueID, c.TechniqueName, c.Tactic),
				})
			}
		}
	}
	view.TotalCovered = view.CoveredTechs + view.OverlapTechs
	if view.TotalTechs > 0 {
		view.OverallPct = int(float64(view.TotalCovered)/float64(view.TotalTechs)*100 + 0.5)
	}

	sort.Slice(view.WeakAreas, func(i, j int) bool {
		if view.WeakAreas[i].CoveredPct != view.WeakAreas[j].CoveredPct {
			return view.WeakAreas[i].CoveredPct < view.WeakAreas[j].CoveredPct
		}
		if view.WeakAreas[i].GapCount != view.WeakAreas[j].GapCount {
			return view.WeakAreas[i].GapCount > view.WeakAreas[j].GapCount
		}
		return view.WeakAreas[i].AreaName < view.WeakAreas[j].AreaName
	})

	prioRank := map[string]int{"critical": 0, "high": 1, "medium": 2}
	sort.Slice(view.PriorityGaps, func(i, j int) bool {
		ri, rj := prioRank[view.PriorityGaps[i].Priority], prioRank[view.PriorityGaps[j].Priority]
		if ri != rj {
			return ri < rj
		}
		if view.PriorityGaps[i].MatrixKey != view.PriorityGaps[j].MatrixKey {
			return view.PriorityGaps[i].MatrixKey < view.PriorityGaps[j].MatrixKey
		}
		return view.PriorityGaps[i].TechniqueID < view.PriorityGaps[j].TechniqueID
	})

	view.HexRows = packHoneycombRows(view.HexCells, 7, 6)

	pd := s.basePageData(r.Context(), "커버리지 매트릭스", "Security Posture", "coverage", []web.Breadcrumb{
		{Label: "Security Posture"},
		{Label: "커버리지 매트릭스"},
	})
	pd.Data = view
	s.renderer.Render(w, "coverage", pd)
}

var mitreTacticOrder = []string{
	"Reconnaissance",
	"Resource Development",
	"Initial Access",
	"Execution",
	"Persistence",
	"Privilege Escalation",
	"Defense Evasion",
	"Credential Access",
	"Discovery",
	"Lateral Movement",
	"Collection",
	"Command and Control",
	"Exfiltration",
	"Impact",
}

func buildMatrixColumns(matrixKey string, cells []coverage.MatrixCell) []web.MatrixTacticColumn {
	byTactic := make(map[string][]coverage.MatrixCell)
	var firstSeen []string
	for _, c := range cells {
		tactic := strings.TrimSpace(c.Tactic)
		if tactic == "" {
			tactic = "General"
		}
		if _, exists := byTactic[tactic]; !exists {
			firstSeen = append(firstSeen, tactic)
		}
		byTactic[tactic] = append(byTactic[tactic], c)
	}

	var orderedNames []string
	added := make(map[string]bool)
	if matrixKey == "attack" {
		for _, t := range mitreTacticOrder {
			if _, ok := byTactic[t]; ok {
				orderedNames = append(orderedNames, t)
				added[t] = true
			}
		}
	}
	for _, t := range firstSeen {
		if !added[t] {
			orderedNames = append(orderedNames, t)
			added[t] = true
		}
	}

	cols := make([]web.MatrixTacticColumn, 0, len(orderedNames))
	for _, name := range orderedNames {
		tCells := byTactic[name]
		cov := 0
		for _, c := range tCells {
			if c.Status == coverage.StatusCovered || c.Status == coverage.StatusOverlap {
				cov++
			}
		}
		pct := 0
		if len(tCells) > 0 {
			pct = int(float64(cov)/float64(len(tCells))*100 + 0.5)
		}
		cols = append(cols, web.MatrixTacticColumn{
			Name:       name,
			Total:      len(tCells),
			Covered:    cov,
			CoveredPct: pct,
			Cells:      tCells,
		})
	}
	return cols
}

func packHoneycombRows(cells []web.CoverageHexCell, oddSize, evenSize int) [][]web.CoverageHexCell {
	if len(cells) == 0 {
		return nil
	}
	if oddSize <= 0 {
		oddSize = 7
	}
	if evenSize <= 0 {
		evenSize = 6
	}
	var rows [][]web.CoverageHexCell
	for idx, rowNum := 0, 0; idx < len(cells); rowNum++ {
		sz := oddSize
		if rowNum%2 == 1 {
			sz = evenSize
		}
		end := idx + sz
		if end > len(cells) {
			end = len(cells)
		}
		rows = append(rows, cells[idx:end])
		idx = end
	}
	return rows
}

func (s *Server) handleRedTeamView(w http.ResponseWriter, r *http.Request) {
	pd := s.basePageData(r.Context(), "레드팀 제보 연계", "Security Posture", "redteam", []web.Breadcrumb{
		{Label: "Security Posture"},
		{Label: "레드팀 제보 연계"},
	})
	pd.Data = web.RedTeamView{RulesRepoPath: s.getActiveRulesPath()}
	s.renderer.Render(w, "redteam", pd)
}

func (s *Server) handleRedTeamSubmit(w http.ResponseWriter, r *http.Request) {
	targetURL := r.FormValue("url")
	param := r.FormValue("param")
	vuln := r.FormValue("vuln")
	ttlDays, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("ttl_days")))
	if ttlDays <= 0 {
		ttlDays = 14
	}
	cr, err := s.ruleMaker.HandleRedTeamSubmissionWithTTL(r.Context(), targetURL, param, vuln, ttlDays)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/changes/%s", cr.ID), http.StatusSeeOther)
}

func (s *Server) handlePromptsView(w http.ResponseWriter, r *http.Request) {
	promptsDir := "prompts"
	entries, _ := os.ReadDir(promptsDir)
	var view web.PromptsView
	for _, f := range entries {
		if !f.IsDir() && strings.HasSuffix(f.Name(), ".md") {
			content, _ := os.ReadFile(filepath.Join(promptsDir, f.Name()))
			ver := "v1"
			if idx := strings.LastIndex(f.Name(), "_v"); idx != -1 {
				ver = strings.TrimSuffix(f.Name()[idx+1:], ".md")
			}
			view.Files = append(view.Files, web.PromptFile{
				Name:      f.Name(),
				Version:   ver,
				SizeBytes: len(content),
				Content:   string(content),
			})
		}
	}

	pd := s.basePageData(r.Context(), "프롬프트 레지스트리", "Administration", "prompts", []web.Breadcrumb{
		{Label: "Administration"},
		{Label: "프롬프트 레지스트리"},
	})
	pd.Data = view
	s.renderer.Render(w, "prompts", pd)
}

// ----------------------------------------------------------------------------
// Dynamic Skills, MCP Servers, and Subagents Management Handlers
// ----------------------------------------------------------------------------

func (s *Server) renderSkillsPage(w http.ResponseWriter, r *http.Request, errMsg string) {
	items, _ := s.skillReg.List(false)
	pd := s.basePageData(r.Context(), "스킬 관리", "Administration", "skills", []web.Breadcrumb{
		{Label: "Administration"},
		{Label: "스킬 관리 (Skills)"},
	})
	pd.Data = web.SkillsView{Items: items, Error: errMsg}
	s.renderer.Render(w, "skills", pd)
}

func (s *Server) handleSkillsView(w http.ResponseWriter, r *http.Request) {
	s.renderSkillsPage(w, r, "")
}

func (s *Server) handleSkillCreate(w http.ResponseWriter, r *http.Request) {
	_, err := s.skillReg.Create(skills.Skill{
		Name:         r.FormValue("name"),
		Title:        r.FormValue("title"),
		Description:  r.FormValue("description"),
		Category:     r.FormValue("category"),
		Instructions: r.FormValue("instructions"),
		Version:      "v1",
		Enabled:      true,
	})
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.renderSkillsPage(w, r, fmt.Sprintf("스킬 등록 오류: %v", err))
		return
	}
	http.Redirect(w, r, "/settings/skills", http.StatusSeeOther)
}

func (s *Server) handleSkillToggle(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	enabled := r.FormValue("enabled") == "true"
	_ = s.skillReg.Toggle(id, enabled)
	http.Redirect(w, r, "/settings/skills", http.StatusSeeOther)
}

func (s *Server) handleSkillDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	_ = s.skillReg.Delete(id)
	http.Redirect(w, r, "/settings/skills", http.StatusSeeOther)
}

func (s *Server) renderMCPPage(w http.ResponseWriter, r *http.Request, infoMsg, errMsg string) {
	items, _ := s.mcpReg.List(false)
	pd := s.basePageData(r.Context(), "MCP 서버 관리", "Administration", "mcp", []web.Breadcrumb{
		{Label: "Administration"},
		{Label: "MCP 서버 관리"},
	})
	pd.Data = web.MCPServersView{Items: items, Info: infoMsg, Error: errMsg}
	s.renderer.Render(w, "mcp", pd)
}

func (s *Server) handleMCPView(w http.ResponseWriter, r *http.Request) {
	s.renderMCPPage(w, r, "", "")
}

func (s *Server) handleMCPCreate(w http.ResponseWriter, r *http.Request) {
	var args []string
	if rawArgs := strings.TrimSpace(r.FormValue("args")); rawArgs != "" {
		args = strings.Fields(rawArgs)
	}
	_, err := s.mcpReg.Create(mcp.Server{
		Name:        r.FormValue("name"),
		Description: r.FormValue("description"),
		Transport:   r.FormValue("transport"),
		Endpoint:    r.FormValue("endpoint"),
		Args:        args,
		AuthHeader:  r.FormValue("auth_header"),
		TimeoutSec:  15,
		Enabled:     true,
	})
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.renderMCPPage(w, r, "", fmt.Sprintf("MCP 서버 등록 오류: %v", err))
		return
	}
	http.Redirect(w, r, "/settings/mcp", http.StatusSeeOther)
}

func (s *Server) handleMCPTest(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	tCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tools, err := s.mcpReg.TestAndDiscover(tCtx, id)
	if err != nil {
		s.renderMCPPage(w, r, "", fmt.Sprintf("MCP 연결·탐색 실패: %v", err))
		return
	}
	s.renderMCPPage(w, r, fmt.Sprintf("MCP 서버 연결 성공 — %d개 도구 탐색 완료", len(tools)), "")
}

func (s *Server) handleMCPToggle(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	enabled := r.FormValue("enabled") == "true"
	_ = s.mcpReg.Toggle(id, enabled)
	http.Redirect(w, r, "/settings/mcp", http.StatusSeeOther)
}

func (s *Server) handleMCPDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	_ = s.mcpReg.Delete(id)
	http.Redirect(w, r, "/settings/mcp", http.StatusSeeOther)
}

func (s *Server) renderAgentsPage(w http.ResponseWriter, r *http.Request, view web.SubagentsView) {
	view.Items, _ = s.agentReg.List(false)
	view.Runs, _ = s.agentReg.ListRuns(25)
	pd := s.basePageData(r.Context(), "서브에이전트 관리", "Administration", "agents", []web.Breadcrumb{
		{Label: "Administration"},
		{Label: "서브에이전트 관리"},
	})
	pd.Data = view
	s.renderer.Render(w, "agents", pd)
}

func (s *Server) handleAgentsView(w http.ResponseWriter, r *http.Request) {
	s.renderAgentsPage(w, r, web.SubagentsView{})
}

func (s *Server) handleAgentCreate(w http.ResponseWriter, r *http.Request) {
	maxSteps, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("max_steps")))
	_, err := s.agentReg.Create(agent.Subagent{
		Name:              r.FormValue("name"),
		Role:              r.FormValue("role"),
		Description:       r.FormValue("description"),
		SystemPrompt:      r.FormValue("system_prompt"),
		Model:             r.FormValue("model"),
		AllowedSkills:     r.FormValue("allowed_skills"),
		AllowedMCPServers: r.FormValue("allowed_mcp_servers"),
		MaxSteps:          maxSteps,
		Enabled:           true,
	})
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.renderAgentsPage(w, r, web.SubagentsView{Error: fmt.Sprintf("서브에이전트 등록 오류: %v", err)})
		return
	}
	http.Redirect(w, r, "/settings/agents", http.StatusSeeOther)
}

func (s *Server) handleAgentToggle(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	enabled := r.FormValue("enabled") == "true"
	_ = s.agentReg.Toggle(id, enabled)
	http.Redirect(w, r, "/settings/agents", http.StatusSeeOther)
}

func (s *Server) handleAgentDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	_ = s.agentReg.Delete(id)
	http.Redirect(w, r, "/settings/agents", http.StatusSeeOther)
}

func (s *Server) handleAgentTest(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	task := strings.TrimSpace(r.FormValue("task"))
	sa, err := s.agentReg.GetByID(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	out, traces, err := s.orchestrator.TestSubagent(tCtx, id, task)
	if err != nil {
		s.renderAgentsPage(w, r, web.SubagentsView{Error: fmt.Sprintf("서브에이전트 테스트 실패 (%s): %v", sa.Name, err)})
		return
	}
	s.renderAgentsPage(w, r, web.SubagentsView{
		TestTarget: sa.Name,
		TestOutput: out,
		TestTraces: traces,
	})
}

func (s *Server) handleSkillsAPIList(w http.ResponseWriter, r *http.Request) {
	items, err := s.skillReg.List(false)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(items)
}

func (s *Server) handleSkillsAPICreate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req skills.Skill
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	req.Enabled = true
	created, err := s.skillReg.Create(req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(created)
}

func (s *Server) handleSkillsAPIDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		http.Error(w, "invalid skill id", http.StatusBadRequest)
		return
	}
	_ = s.skillReg.Delete(id)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"deleted": id})
}

func (s *Server) handleMCPAPIList(w http.ResponseWriter, r *http.Request) {
	items, err := s.mcpReg.List(false)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(items)
}

func (s *Server) handleMCPAPICreate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var body struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Transport   string   `json:"transport"`
		Endpoint    string   `json:"endpoint"`
		Args        []string `json:"args"`
		AuthHeader  string   `json:"auth_header"`
		TimeoutSec  int      `json:"timeout_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	created, err := s.mcpReg.Create(mcp.Server{
		Name:        body.Name,
		Description: body.Description,
		Transport:   body.Transport,
		Endpoint:    body.Endpoint,
		Args:        body.Args,
		AuthHeader:  body.AuthHeader,
		TimeoutSec:  body.TimeoutSec,
		Enabled:     true,
	})
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(created)
}

func (s *Server) handleMCPAPITest(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		http.Error(w, "invalid server id", http.StatusBadRequest)
		return
	}
	tCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tools, err := s.mcpReg.TestAndDiscover(tCtx, id)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "tools": tools})
}

func (s *Server) handleMCPAPIDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		http.Error(w, "invalid server id", http.StatusBadRequest)
		return
	}
	_ = s.mcpReg.Delete(id)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"deleted": id})
}

func (s *Server) handleAgentsAPIList(w http.ResponseWriter, r *http.Request) {
	items, err := s.agentReg.List(false)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(items)
}

func (s *Server) handleAgentsAPICreate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req agent.Subagent
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	req.Enabled = true
	created, err := s.agentReg.Create(req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(created)
}

func (s *Server) handleAgentsAPIDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		http.Error(w, "invalid subagent id", http.StatusBadRequest)
		return
	}
	_ = s.agentReg.Delete(id)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"deleted": id})
}

func (s *Server) handleAgentRunsAPI(w http.ResponseWriter, r *http.Request) {
	runs, err := s.agentReg.ListRuns(50)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(runs)
}

func (s *Server) handleTicketsAPI(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.store.DB().Query(`SELECT id, alert_id, rule_id, rule_name, severity, entity_value, verdict, status FROM tickets ORDER BY id DESC`)
	var tickets []map[string]any
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int
			var aID, rID, rName, sev, eVal, v, st string
			_ = rows.Scan(&id, &aID, &rID, &rName, &sev, &eVal, &v, &st)
			tickets = append(tickets, map[string]any{
				"id":           id,
				"alert_id":     aID,
				"rule_id":      rID,
				"rule_name":    rName,
				"severity":     sev,
				"entity_value": eVal,
				"verdict":      v,
				"status":       st,
			})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tickets)
}

func (s *Server) handleMetricsAPI(w http.ResponseWriter, r *http.Request) {
	sum, _ := metrics.Collect(s.store.DB())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(sum)
}

func (s *Server) handleLLMCallsAPI(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB().Query(`
		SELECT id, ticket_id, role_name, model_name, prompt_version, input_hash, input_redacted_fields,
		       tokens_prompt, tokens_completion, latency_ms, status, created_at
		FROM llm_calls ORDER BY id DESC LIMIT 50
	`)
	calls := make([]map[string]any, 0)
	if err == nil && rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, tID, pTok, cTok, lat int
			var role, model, pVer, hash, fields, st string
			var created time.Time
			_ = rows.Scan(&id, &tID, &role, &model, &pVer, &hash, &fields, &pTok, &cTok, &lat, &st, &created)
			calls = append(calls, map[string]any{
				"id":                    id,
				"ticket_id":             tID,
				"role_name":             role,
				"model_name":            model,
				"prompt_version":        pVer,
				"input_hash":            hash,
				"input_redacted_fields": fields,
				"tokens_prompt":         pTok,
				"tokens_completion":     cTok,
				"latency_ms":            lat,
				"status":                st,
				"created_at":            created.Format(time.RFC3339),
			})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(calls)
}
