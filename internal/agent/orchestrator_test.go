package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"logccino/internal/llm"
	"logccino/internal/mcp"
	"logccino/internal/skills"
	"logccino/internal/store"
)

func TestOrchestratorSkillSubagentAndMCP(t *testing.T) {
	// Mock HTTP MCP server
	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		method, _ := req["method"].(string)
		if method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{"protocolVersion": "2024-11-05"},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{{"name": "ti_lookup", "description": "Check IP"}}},
			})
		case "tools/call":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": `{"score":95,"tag":"c2-scanner"}`}},
				},
			})
		}
	}))
	defer mockMCP.Close()

	st, err := store.New(filepath.Join(t.TempDir(), "orch.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	skReg := skills.NewRegistry(st)
	if err := skReg.SeedDefaults(); err != nil {
		t.Fatalf("SeedDefaults skills: %v", err)
	}

	mcpReg := mcp.NewRegistry(st)
	srv, err := mcpReg.Create(mcp.Server{
		Name: "ti-mcp", Description: "TI Lookup", Transport: "http", Endpoint: mockMCP.URL, TimeoutSec: 5, Enabled: true,
	})
	if err != nil {
		t.Fatalf("mcp Create: %v", err)
	}
	if _, err := mcpReg.TestAndDiscover(context.Background(), srv.ID); err != nil {
		t.Fatalf("mcp TestAndDiscover: %v", err)
	}

	agReg := NewRegistry(st)
	if err := agReg.SeedDefaults(); err != nil {
		t.Fatalf("SeedDefaults subagents: %v", err)
	}

	// Deterministic multi-step LLM simulation:
	// Turn 1 (parent judge): calls use_skill("waf-scanner-playbook")
	// Turn 2 (parent judge): delegates invoke_subagent("ioc-investigator")
	//   Turn 2a (child subagent): calls call_mcp_tool("ti-mcp", "ti_lookup")
	//   Turn 2b (child subagent): returns subagent conclusion
	// Turn 3 (parent judge): returns final verdict JSON
	mockCli := llm.NewMockClient()
	mockCli.Responses = []llm.Response{
		{
			FinishReason: "tool_calls",
			ToolCalls: []llm.ToolCall{{
				ID: "call-1", Type: "function",
				Function: struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				}{Name: "use_skill", Arguments: `{"skill_name":"waf-scanner-playbook"}`},
			}},
		},
		{
			FinishReason: "tool_calls",
			ToolCalls: []llm.ToolCall{{
				ID: "call-2", Type: "function",
				Function: struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				}{Name: "invoke_subagent", Arguments: `{"subagent_name":"ioc-investigator","task":"Check 203.0.113.5 reputation","context":"src_ip=203.0.113.5"}`},
			}},
		},
		{
			FinishReason: "tool_calls",
			ToolCalls: []llm.ToolCall{{
				ID: "call-2a", Type: "function",
				Function: struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				}{Name: "call_mcp_tool", Arguments: `{"server_name":"ti-mcp","tool_name":"ti_lookup","arguments_json":"{\"ip\":\"203.0.113.5\"}"}`},
			}},
		},
		{
			FinishReason: "stop",
			Content:      "TI MCP confirms 203.0.113.5 has score 95 (c2-scanner).",
		},
		{
			FinishReason: "stop",
			Content:      `{"verdict":"true_positive","confidence":0.98}`,
		},
	}

	orch := NewOrchestrator(mockCli, st, skReg, mcpReg, agReg, []string{"user"})
	res, err := orch.Run(context.Background(), RunRequest{
		ParentRole:     "judge",
		TicketID:       42,
		MaxSteps:       5,
		AllowSubagents: true,
		AllowedSkills:  "*",
		AllowedMCP:     "*",
		Messages: []llm.Message{
			{Role: "system", Content: "You are a SOC judge."},
			{Role: "user", Content: "Analyze alert on 203.0.113.5"},
		},
	})
	if err != nil {
		t.Fatalf("Orchestrator.Run failed: %v", err)
	}
	if !strings.Contains(res.Response.Content, "true_positive") {
		t.Fatalf("expected final true_positive response, got %s", res.Response.Content)
	}
	if len(res.Traces) != 2 {
		t.Fatalf("expected 2 parent traces (skill + subagent), got %d: %+v", len(res.Traces), res.Traces)
	}

	runs, err := agReg.ListRuns(10)
	if err != nil || len(runs) != 3 {
		t.Fatalf("expected 3 recorded agent_runs (mcp_tool, subagent, skill), got %d (err=%v)", len(runs), err)
	}

	var llmSubCalls int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM llm_calls WHERE role_name = 'subagent:ioc-investigator'`).Scan(&llmSubCalls)
	if llmSubCalls != 1 {
		t.Fatalf("expected 1 llm_calls row for subagent:ioc-investigator, got %d", llmSubCalls)
	}
}
