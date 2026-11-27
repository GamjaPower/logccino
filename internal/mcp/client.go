package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

const (
	protocolVersion = "2024-11-05"
	maxReadBytes    = 32 * 1024
)

var reqSeq atomic.Int64

type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

type CallResult struct {
	Content string `json:"content"`
	IsError bool   `json:"is_error"`
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type Client struct {
	httpCli *http.Client
}

func NewClient() *Client {
	return &Client{
		httpCli: &http.Client{Timeout: 30 * time.Second},
	}
}

func serverContext(ctx context.Context, srv Server) (context.Context, context.CancelFunc) {
	sec := srv.TimeoutSec
	if sec <= 0 {
		sec = 15
	}
	return context.WithTimeout(ctx, time.Duration(sec)*time.Second)
}

// DiscoverTools initializes an MCP session and lists available tools.
func (c *Client) DiscoverTools(ctx context.Context, srv Server) ([]ToolDef, error) {
	cCtx, cancel := serverContext(ctx, srv)
	defer cancel()

	switch strings.ToLower(strings.TrimSpace(srv.Transport)) {
	case "http", "":
		return c.discoverHTTP(cCtx, srv)
	case "stdio":
		return c.discoverStdio(cCtx, srv)
	default:
		return nil, fmt.Errorf("unsupported MCP transport %q", srv.Transport)
	}
}

// CallTool invokes a named tool on an MCP server and returns text output.
func (c *Client) CallTool(ctx context.Context, srv Server, toolName string, args map[string]any) (*CallResult, error) {
	cCtx, cancel := serverContext(ctx, srv)
	defer cancel()

	if args == nil {
		args = map[string]any{}
	}

	switch strings.ToLower(strings.TrimSpace(srv.Transport)) {
	case "http", "":
		return c.callHTTP(cCtx, srv, toolName, args)
	case "stdio":
		return c.callStdio(cCtx, srv, toolName, args)
	default:
		return nil, fmt.Errorf("unsupported MCP transport %q", srv.Transport)
	}
}

func (c *Client) discoverHTTP(ctx context.Context, srv Server) ([]ToolDef, error) {
	sessionID, err := c.httpInitialize(ctx, srv)
	if err != nil {
		return nil, err
	}
	_ = c.httpNotifyInitialized(ctx, srv, sessionID)

	raw, _, err := c.doHTTPJSONRPC(ctx, srv, sessionID, rpcRequest{
		JSONRPC: "2.0",
		ID:      reqSeq.Add(1),
		Method:  "tools/list",
		Params:  map[string]any{},
	})
	if err != nil {
		return nil, err
	}
	return parseToolsListResult(raw)
}

func (c *Client) callHTTP(ctx context.Context, srv Server, toolName string, args map[string]any) (*CallResult, error) {
	sessionID, err := c.httpInitialize(ctx, srv)
	if err != nil {
		return nil, err
	}
	_ = c.httpNotifyInitialized(ctx, srv, sessionID)

	raw, _, err := c.doHTTPJSONRPC(ctx, srv, sessionID, rpcRequest{
		JSONRPC: "2.0",
		ID:      reqSeq.Add(1),
		Method:  "tools/call",
		Params: map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	if err != nil {
		return nil, err
	}
	return parseToolCallResult(raw)
}

func (c *Client) httpInitialize(ctx context.Context, srv Server) (string, error) {
	_, sessionID, err := c.doHTTPJSONRPC(ctx, srv, "", rpcRequest{
		JSONRPC: "2.0",
		ID:      reqSeq.Add(1),
		Method:  "initialize",
		Params: map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]string{
				"name":    "logccino-siem-agent",
				"version": "1.0.0",
			},
		},
	})
	return sessionID, err
}

func (c *Client) httpNotifyInitialized(ctx context.Context, srv Server, sessionID string) error {
	payload, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	applyHTTPHeaders(req, srv, sessionID)
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func applyHTTPHeaders(req *http.Request, srv Server, sessionID string) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth := strings.TrimSpace(srv.AuthHeader); auth != "" {
		if !strings.Contains(auth, " ") {
			auth = "Bearer " + auth
		}
		req.Header.Set("Authorization", auth)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
}

func (c *Client) doHTTPJSONRPC(ctx context.Context, srv Server, sessionID string, rpcReq rpcRequest) (json.RawMessage, string, error) {
	bodyBytes, err := json.Marshal(rpcReq)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.Endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, "", err
	}
	applyHTTPHeaders(req, srv, sessionID)

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("MCP HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	newSessionID := resp.Header.Get("Mcp-Session-Id")
	if newSessionID == "" {
		newSessionID = sessionID
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxReadBytes))
	if err != nil {
		return nil, newSessionID, err
	}
	if resp.StatusCode >= 400 {
		return nil, newSessionID, fmt.Errorf("MCP HTTP status %d: %s", resp.StatusCode, strings.TrimSpace(string(rawBody)))
	}

	ctype := strings.ToLower(resp.Header.Get("Content-Type"))
	var rpcResp rpcResponse
	if strings.Contains(ctype, "text/event-stream") {
		parsed, pErr := parseSSERPCResponse(rawBody, rpcReq.ID)
		if pErr != nil {
			return nil, newSessionID, pErr
		}
		rpcResp = parsed
	} else {
		if err := json.Unmarshal(rawBody, &rpcResp); err != nil {
			return nil, newSessionID, fmt.Errorf("invalid MCP JSON-RPC response: %w", err)
		}
	}

	if rpcResp.Error != nil {
		return nil, newSessionID, fmt.Errorf("MCP error (%d): %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	return rpcResp.Result, newSessionID, nil
}

func parseSSERPCResponse(data []byte, wantID int64) (rpcResponse, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	var fallback rpcResponse
	var hasFallback bool

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		jsonStr := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if jsonStr == "" || jsonStr == "[DONE]" {
			continue
		}
		var r rpcResponse
		if err := json.Unmarshal([]byte(jsonStr), &r); err == nil {
			if r.ID == wantID {
				return r, nil
			}
			fallback = r
			hasFallback = true
		}
	}
	if hasFallback {
		return fallback, nil
	}
	return rpcResponse{}, fmt.Errorf("no JSON-RPC payload found in SSE stream")
}

func (c *Client) discoverStdio(ctx context.Context, srv Server) ([]ToolDef, error) {
	listID := reqSeq.Add(1)
	resMap, err := c.runStdioSession(ctx, srv, []rpcRequest{
		{
			JSONRPC: "2.0",
			ID:      reqSeq.Add(1),
			Method:  "initialize",
			Params: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]string{"name": "logccino-siem-agent", "version": "1.0.0"},
			},
		},
		{JSONRPC: "2.0", Method: "notifications/initialized"},
		{JSONRPC: "2.0", ID: listID, Method: "tools/list", Params: map[string]any{}},
	})
	if err != nil {
		return nil, err
	}
	r, ok := resMap[listID]
	if !ok {
		return nil, fmt.Errorf("missing tools/list response from stdio MCP server")
	}
	if r.Error != nil {
		return nil, fmt.Errorf("MCP error (%d): %s", r.Error.Code, r.Error.Message)
	}
	return parseToolsListResult(r.Result)
}

func (c *Client) callStdio(ctx context.Context, srv Server, toolName string, args map[string]any) (*CallResult, error) {
	callID := reqSeq.Add(1)
	resMap, err := c.runStdioSession(ctx, srv, []rpcRequest{
		{
			JSONRPC: "2.0",
			ID:      reqSeq.Add(1),
			Method:  "initialize",
			Params: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]string{"name": "logccino-siem-agent", "version": "1.0.0"},
			},
		},
		{JSONRPC: "2.0", Method: "notifications/initialized"},
		{
			JSONRPC: "2.0",
			ID:      callID,
			Method:  "tools/call",
			Params: map[string]any{
				"name":      toolName,
				"arguments": args,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	r, ok := resMap[callID]
	if !ok {
		return nil, fmt.Errorf("missing tools/call response from stdio MCP server")
	}
	if r.Error != nil {
		return nil, fmt.Errorf("MCP error (%d): %s", r.Error.Code, r.Error.Message)
	}
	return parseToolCallResult(r.Result)
}

func (c *Client) runStdioSession(ctx context.Context, srv Server, reqs []rpcRequest) (map[int64]rpcResponse, error) {
	cmd := exec.CommandContext(ctx, srv.Endpoint, srv.Args...)
	var stdinBuf bytes.Buffer
	for _, r := range reqs {
		b, _ := json.Marshal(r)
		stdinBuf.Write(b)
		stdinBuf.WriteByte('\n')
	}
	cmd.Stdin = &stdinBuf

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil && stdout.Len() == 0 {
		return nil, fmt.Errorf("stdio MCP execution failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	out := make(map[int64]rpcResponse)
	scanner := bufio.NewScanner(io.LimitReader(&stdout, maxReadBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var r rpcResponse
		if err := json.Unmarshal([]byte(line), &r); err == nil && r.ID != 0 {
			out[r.ID] = r
		}
	}
	return out, nil
}

func parseToolsListResult(raw json.RawMessage) ([]ToolDef, error) {
	var parsed struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse tools/list result: %w", err)
	}
	return parsed.Tools, nil
}

func parseToolCallResult(raw json.RawMessage) (*CallResult, error) {
	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return &CallResult{Content: string(raw)}, nil
	}
	var parts []string
	for _, item := range parsed.Content {
		if item.Text != "" {
			parts = append(parts, item.Text)
		}
	}
	text := strings.Join(parts, "\n")
	if text == "" {
		text = string(raw)
	}
	return &CallResult{
		Content: text,
		IsError: parsed.IsError,
	}, nil
}
