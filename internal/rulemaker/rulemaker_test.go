package rulemaker

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"logccino/internal/dac/validator"
	"logccino/internal/llm"
)

func TestRuleMakerRepairLoop(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "rules", "contracts", "rule.schema.json")
	profilesDir := filepath.Join("..", "..", "rules", "source_profiles")
	v, err := validator.New(schemaPath, profilesDir, nil)
	if err != nil {
		t.Fatalf("Failed to initialize validator: %v", err)
	}

	invalidRuleYAML := `
id: DET-WEB-0099
name: Scanner Probes
version: 1
status: production
owner: sec-team
intent: Detect scanner with invalid field
severity: medium
mitre:
  attack: [T1595.002]
  atlas: []
matrices: [attack]
data_sources:
  - index: waf
    required_fields: [src_ip, totally_bogus_field_xyz]
search: index=waf totally_bogus_field_xyz=1 | stats count by src_ip
schedule:
  cron: "*/5 * * * *"
  earliest: -15m
  latest: now
suppression:
  fields: [src_ip]
  period: 1h
entity_fields: [src_ip]
false_positives: []
tests:
  positive: ""
  negative: ""
expires_at: null
`

	validRuleYAML := `
id: DET-WEB-0099
name: Scanner Probes
version: 1
status: production
owner: sec-team
intent: Detect scanner with valid fields
severity: medium
mitre:
  attack: [T1595.002]
  atlas: []
matrices: [attack]
data_sources:
  - index: waf
    required_fields: [src_ip, uri_path]
search: index=waf (uri_path="/.env" OR uri_path="/.git/config") | stats count by src_ip
schedule:
  cron: "*/5 * * * *"
  earliest: -15m
  latest: now
suppression:
  fields: [src_ip]
  period: 1h
entity_fields: [src_ip]
false_positives: []
tests:
  positive: ""
  negative: ""
expires_at: null
`

	mockCli := llm.NewMockClient()
	mockCli.Responses = []llm.Response{
		{Content: "```yaml\n" + invalidRuleYAML + "\n```"},
		{Content: "```yaml\n" + validRuleYAML + "\n```"},
		{Content: `[{"category": "false_positive_risk", "severity": "low", "target": "search", "comment": "Looks good."}]`},
	}

	engine := NewEngine(mockCli, v, nil, filepath.Join("..", "..", "rules"), 3)

	cr, err := engine.GenerateRule(context.Background(), "AI agent vuln scanner detection", "test-user")
	if err != nil {
		t.Fatalf("Expected repair loop to succeed, got error: %v", err)
	}

	if cr.RuleID != "DET-WEB-0099" {
		t.Errorf("Expected RuleID DET-WEB-0099, got %s", cr.RuleID)
	}

	if !strings.Contains(cr.RuleYAML, "uri_path") {
		t.Errorf("Expected repaired YAML to contain uri_path, got %s", cr.RuleYAML)
	}

	if len(cr.Comments) == 0 {
		t.Errorf("Expected review comments, got 0")
	}
}

func TestExtractYAMLHandlesYmlAndJSONFences(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"yml fence", "```yml\nid: DET-WEB-0010\n```", "id: DET-WEB-0010"},
		{"YAML uppercase", "```YAML\nid: DET-WEB-0011\n```", "id: DET-WEB-0011"},
		{"json fence", "```json\n[{\"category\":\"ok\"}]\n```", `[{"category":"ok"}]`},
		{"plain", "id: DET-WEB-0012", "id: DET-WEB-0012"},
	}
	for _, tc := range cases {
		if got := extractYAML(tc.in); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRuleMakerOmittedMitreAtlasAndErrorReporting(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "rules", "contracts", "rule.schema.json")
	profilesDir := filepath.Join("..", "..", "rules", "source_profiles")
	v, err := validator.New(schemaPath, profilesDir, nil)
	if err != nil {
		t.Fatalf("Failed to initialize validator: %v", err)
	}

	omittedAtlasYAML := `
id: DET-WEB-0100
name: Omitted Atlas Field Rule
version: 1
status: production
owner: sec-team
intent: Detect sensitive probes without specifying mitre.atlas
severity: medium
mitre:
  attack: [T1595.002]
data_sources:
  - index: waf
    required_fields: [src_ip, uri_path]
search: index=waf uri_path="/.env" | stats count by src_ip
schedule:
  cron: "*/5 * * * *"
  earliest: -15m
  latest: now
entity_fields: [src_ip]
`
	mockCli := llm.NewMockClient()
	mockCli.Responses = []llm.Response{
		{Content: "```yml\n" + omittedAtlasYAML + "\n```"},
		{Content: `[{"category": "field_coverage", "severity": "info", "target": "search", "comment": "Valid."}]`},
	}

	engine := NewEngine(mockCli, v, nil, filepath.Join("..", "..", "rules"), 3)
	cr, err := engine.GenerateRule(context.Background(), "Sensitive probe detection", "test-user")
	if err != nil {
		t.Fatalf("Expected rule with omitted mitre.atlas to succeed, got: %v", err)
	}
	if cr.RuleID != "DET-WEB-0100" {
		t.Errorf("Expected DET-WEB-0100, got %s", cr.RuleID)
	}

	// Verify surfaced diagnostics on repeated failures
	failCli := llm.NewMockClient()
	failCli.Responses = []llm.Response{
		{Content: "```yaml\nid: BAD-ID\n```"},
		{Content: "```yaml\nid: BAD-ID\n```"},
	}
	failEngine := NewEngine(failCli, v, nil, filepath.Join("..", "..", "rules"), 2)
	_, err = failEngine.GenerateRule(context.Background(), "Fail intentionally", "test-user")
	if err == nil {
		t.Fatalf("Expected error on repeated invalid rules")
	}
	if !strings.Contains(err.Error(), "last errors:") {
		t.Errorf("Expected error message to contain last errors details, got: %v", err)
	}
}

func TestRedTeamEnforcesTemporaryTTL(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "rules", "contracts", "rule.schema.json")
	profilesDir := filepath.Join("..", "..", "rules", "source_profiles")
	v, err := validator.New(schemaPath, profilesDir, nil)
	if err != nil {
		t.Fatalf("Failed to initialize validator: %v", err)
	}

	prodRuleYAML := `
id: DET-WEB-0123
name: RedTeam Auth Probe
version: 1
status: production
owner: redteam
intent: Detect exploitation attempts against auth endpoint
severity: high
data_sources:
  - index: waf
    required_fields: [src_ip, uri_path]
search: index=waf uri_path="/v1/auth/login" | stats count by src_ip
schedule:
  cron: "*/5 * * * *"
  earliest: -15m
  latest: now
entity_fields: [src_ip]
expires_at: null
`
	mockCli := llm.NewMockClient()
	mockCli.Responses = []llm.Response{
		{Content: "```yaml\n" + prodRuleYAML + "\n```"},
		{Content: `[{"category": "field_coverage", "severity": "info", "target": "search", "comment": "Valid."}]`},
	}

	engine := NewEngine(mockCli, v, nil, filepath.Join("..", "..", "rules"), 3)
	cr, err := engine.HandleRedTeamSubmissionWithTTL(context.Background(), "https://api.corp/v1/auth/login", "user_token", "SQLi", 7)
	if err != nil {
		t.Fatalf("HandleRedTeamSubmissionWithTTL failed: %v", err)
	}
	if !strings.Contains(cr.RuleYAML, "status: temporary") {
		t.Errorf("Expected forced status: temporary in YAML, got:\n%s", cr.RuleYAML)
	}
	if strings.Contains(cr.RuleYAML, "expires_at: null") || !strings.Contains(cr.RuleYAML, "expires_at:") {
		t.Errorf("Expected non-null expires_at TTL in YAML, got:\n%s", cr.RuleYAML)
	}
}
