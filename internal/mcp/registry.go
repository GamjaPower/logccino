package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"logccino/internal/config"
	"logccino/internal/store"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,48}$`)

const maxToolOutputBytes = 8192

type Server struct {
	ID            int        `json:"id"`
	Name          string     `json:"name"`
	Description   string     `json:"description"`
	Transport     string     `json:"transport"` // http, stdio
	Endpoint      string     `json:"endpoint"`
	Args          []string   `json:"args"`
	AuthHeader    string     `json:"-"` // never serialized in API/JSON snapshots
	AuthMasked    string     `json:"auth_masked"`
	TimeoutSec    int        `json:"timeout_sec"`
	Enabled       bool       `json:"enabled"`
	Tools         []ToolDef  `json:"tools"`
	LastStatus    string     `json:"last_status"`
	LastError     string     `json:"last_error,omitempty"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type Registry struct {
	store  *store.Store
	client *Client
}

func NewRegistry(st *store.Store) *Registry {
	return &Registry{
		store:  st,
		client: NewClient(),
	}
}

func ValidateSlug(name string) error {
	if !slugRegex.MatchString(name) {
		return fmt.Errorf("invalid MCP server name %q: must match ^[a-z0-9][a-z0-9_-]{1,48}$", name)
	}
	return nil
}

func scanServer(scanner interface{ Scan(...any) error }) (*Server, error) {
	var s Server
	var argsJSON, toolsJSON string
	var checkedAt sql.NullTime
	if err := scanner.Scan(
		&s.ID, &s.Name, &s.Description, &s.Transport, &s.Endpoint,
		&argsJSON, &s.AuthHeader, &s.TimeoutSec, &s.Enabled,
		&toolsJSON, &s.LastStatus, &s.LastError, &checkedAt,
		&s.CreatedAt, &s.UpdatedAt,
	); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(argsJSON), &s.Args)
	_ = json.Unmarshal([]byte(toolsJSON), &s.Tools)
	if checkedAt.Valid {
		t := checkedAt.Time
		s.LastCheckedAt = &t
	}
	s.AuthMasked = config.MaskSecret(s.AuthHeader)
	return &s, nil
}

func (r *Registry) List(onlyEnabled bool) ([]Server, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, nil
	}
	q := `
		SELECT id, name, description, transport, endpoint, args_json, auth_header, timeout_sec, enabled,
		       tools_cache_json, last_status, last_error, last_checked_at, created_at, updated_at
		FROM mcp_servers`
	if onlyEnabled {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY id ASC`

	rows, err := r.store.DB().Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Server, 0)
	for rows.Next() {
		if srv, err := scanServer(rows); err == nil {
			out = append(out, *srv)
		}
	}
	return out, nil
}

func (r *Registry) GetByName(name string) (*Server, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, fmt.Errorf("mcp store not initialized")
	}
	row := r.store.DB().QueryRow(`
		SELECT id, name, description, transport, endpoint, args_json, auth_header, timeout_sec, enabled,
		       tools_cache_json, last_status, last_error, last_checked_at, created_at, updated_at
		FROM mcp_servers WHERE name = ?
	`, strings.TrimSpace(name))
	return scanServer(row)
}

func (r *Registry) GetByID(id int) (*Server, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, fmt.Errorf("mcp store not initialized")
	}
	row := r.store.DB().QueryRow(`
		SELECT id, name, description, transport, endpoint, args_json, auth_header, timeout_sec, enabled,
		       tools_cache_json, last_status, last_error, last_checked_at, created_at, updated_at
		FROM mcp_servers WHERE id = ?
	`, id)
	return scanServer(row)
}

func (r *Registry) Create(srv Server) (*Server, error) {
	srv.Name = strings.TrimSpace(strings.ToLower(srv.Name))
	srv.Description = strings.TrimSpace(srv.Description)
	srv.Transport = strings.TrimSpace(strings.ToLower(srv.Transport))
	srv.Endpoint = strings.TrimSpace(srv.Endpoint)
	srv.AuthHeader = strings.TrimSpace(srv.AuthHeader)

	if err := ValidateSlug(srv.Name); err != nil {
		return nil, err
	}
	if srv.Transport == "" {
		srv.Transport = "http"
	}
	if srv.Transport != "http" && srv.Transport != "stdio" {
		return nil, fmt.Errorf("transport must be http or stdio")
	}
	if srv.Endpoint == "" {
		return nil, fmt.Errorf("endpoint (URL or command) is required")
	}
	if srv.Transport == "http" && !strings.HasPrefix(srv.Endpoint, "http://") && !strings.HasPrefix(srv.Endpoint, "https://") {
		return nil, fmt.Errorf("http transport requires http:// or https:// endpoint")
	}
	if srv.TimeoutSec <= 0 {
		srv.TimeoutSec = 15
	}
	argsBytes, _ := json.Marshal(srv.Args)
	if srv.Args == nil {
		argsBytes = []byte("[]")
	}

	res, err := r.store.DB().Exec(`
		INSERT INTO mcp_servers (name, description, transport, endpoint, args_json, auth_header, timeout_sec, enabled, tools_cache_json, last_status, last_error, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', 'untested', '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
	`, srv.Name, srv.Description, srv.Transport, srv.Endpoint, string(argsBytes), srv.AuthHeader, srv.TimeoutSec, srv.Enabled)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return r.GetByID(int(id))
}

func (r *Registry) Toggle(id int, enabled bool) error {
	_, err := r.store.DB().Exec(`UPDATE mcp_servers SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, enabled, id)
	return err
}

func (r *Registry) Delete(id int) error {
	_, err := r.store.DB().Exec(`DELETE FROM mcp_servers WHERE id = ?`, id)
	return err
}

func (r *Registry) TestAndDiscover(ctx context.Context, id int) ([]ToolDef, error) {
	srv, err := r.GetByID(id)
	if err != nil {
		return nil, err
	}
	tools, discErr := r.client.DiscoverTools(ctx, *srv)
	if discErr != nil {
		_, _ = r.store.DB().Exec(`
			UPDATE mcp_servers SET last_status = 'error', last_error = ?, last_checked_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, discErr.Error(), id)
		return nil, discErr
	}
	toolsBytes, _ := json.Marshal(tools)
	if tools == nil {
		toolsBytes = []byte("[]")
	}
	_, _ = r.store.DB().Exec(`
		UPDATE mcp_servers SET tools_cache_json = ?, last_status = 'ok', last_error = '', last_checked_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, string(toolsBytes), id)
	return tools, nil
}

func (r *Registry) InvokeTool(ctx context.Context, serverName, toolName, argumentsJSON string) (string, error) {
	srv, err := r.GetByName(serverName)
	if err != nil {
		return "", fmt.Errorf("MCP server %q not found: %w", serverName, err)
	}
	if !srv.Enabled {
		return "", fmt.Errorf("MCP server %q is disabled", serverName)
	}

	args := map[string]any{}
	if trimmed := strings.TrimSpace(argumentsJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &args); err != nil {
			return "", fmt.Errorf("invalid arguments_json for %s::%s: %w", serverName, toolName, err)
		}
	}

	res, err := r.client.CallTool(ctx, *srv, toolName, args)
	if err != nil {
		return "", err
	}
	out := res.Content
	if len(out) > maxToolOutputBytes {
		out = out[:maxToolOutputBytes] + "\n...[truncated]"
	}
	if res.IsError {
		return "", fmt.Errorf("MCP tool %s::%s returned error: %s", serverName, toolName, out)
	}
	return out, nil
}

func (r *Registry) CatalogSummary() string {
	list, err := r.List(true)
	if err != nil || len(list) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, srv := range list {
		sb.WriteString(fmt.Sprintf("- Server `%s` (%s, status=%s): %s\n", srv.Name, srv.Transport, srv.LastStatus, srv.Description))
		if len(srv.Tools) > 0 {
			for _, t := range srv.Tools {
				sb.WriteString(fmt.Sprintf("  - Tool `%s`: %s\n", t.Name, t.Description))
			}
		}
	}
	return sb.String()
}
