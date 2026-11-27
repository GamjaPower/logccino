package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"logccino/internal/store"
)

func TestMCPRegistryDiscoverAndInvokeHTTP(t *testing.T) {
	const wantSecret = "super-secret-mcp-token-9988"

	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("missing auth"))
			return
		}
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Mcp-Session-Id", "sess-123")

		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": protocolVersion},
			})
		case "tools/list":
			// Exercise SSE text/event-stream response parsing too
			w.Header().Set("Content-Type", "text/event-stream")
			payload, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "lookup_ip", "description": "Look up IP reputation"},
					},
				},
			})
			_, _ = w.Write([]byte("event: message\ndata: " + string(payload) + "\n\n"))
		case "tools/call":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": `{"ip":"203.0.113.5","reputation":"malicious","asn":"AS64500"}`},
					},
					"isError": false,
				},
			})
		}
	}))
	defer mockMCP.Close()

	st, err := store.New(filepath.Join(t.TempDir(), "mcp.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	reg := NewRegistry(st)
	srv, err := reg.Create(Server{
		Name:        "ti-intel",
		Description: "Threat Intel MCP",
		Transport:   "http",
		Endpoint:    mockMCP.URL,
		AuthHeader:  wantSecret,
		TimeoutSec:  10,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Ensure secret is never exposed in JSON output
	jsonBytes, _ := json.Marshal(srv)
	if strings.Contains(string(jsonBytes), wantSecret) {
		t.Fatalf("raw AuthHeader leaked in JSON serialization: %s", string(jsonBytes))
	}
	if !strings.HasSuffix(srv.AuthMasked, "9988") {
		t.Fatalf("expected masked auth suffix 9988, got %q", srv.AuthMasked)
	}

	tools, err := reg.TestAndDiscover(context.Background(), srv.ID)
	if err != nil {
		t.Fatalf("TestAndDiscover failed: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "lookup_ip" {
		t.Fatalf("expected lookup_ip tool, got %+v", tools)
	}

	if !strings.Contains(reg.CatalogSummary(), "lookup_ip") {
		t.Fatalf("CatalogSummary missing discovered tool")
	}

	out, err := reg.InvokeTool(context.Background(), "ti-intel", "lookup_ip", `{"ip":"203.0.113.5"}`)
	if err != nil {
		t.Fatalf("InvokeTool failed: %v", err)
	}
	if !strings.Contains(out, "malicious") {
		t.Fatalf("unexpected tool output: %s", out)
	}

	// Disabled server rejects tool calls
	if err := reg.Toggle(srv.ID, false); err != nil {
		t.Fatalf("Toggle failed: %v", err)
	}
	if _, err := reg.InvokeTool(context.Background(), "ti-intel", "lookup_ip", `{}`); err == nil {
		t.Fatalf("expected disabled MCP server invocation to fail")
	}
}
