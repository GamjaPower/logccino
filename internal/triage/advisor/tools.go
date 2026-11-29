package advisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"logccino/internal/llm"
	"logccino/internal/llm/redact"
	"logccino/internal/splguard"
	"logccino/internal/triage/evidence"
)

type splunkSearchArgs struct {
	SPL      string `json:"spl"`
	Earliest string `json:"earliest"`
	Latest   string `json:"latest"`
	Purpose  string `json:"purpose"`
}

type lookupContextArgs struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Purpose string `json:"purpose"`
}

var indexExprRegex = regexp.MustCompile(`(?i)\bindex\s*=\s*"?([a-zA-Z0-9_*]+)"?`)

func buildAdvisorTools(hasSplunk bool) []llm.Tool {
	var tools []llm.Tool
	if hasSplunk {
		tools = append(tools, llm.Tool{
			Type: "function",
			Function: llm.FunctionSpec{
				Name:        "search_splunk",
				Description: "Execute a read-only, SPL-guarded Splunk search against an explicit allowed index (waf, edr, fw, svc, dlp, proxy, ids, soc_alerts) within <=7 days to verify baselines, blast radius, or attack progression. Appends a new Evidence ID to the ticket ledger.",
				Parameters: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"spl":      map[string]any{"type": "string", "description": "Valid Splunk SPL starting with an explicit allowed index=<name>, no modifying commands."},
						"earliest": map[string]any{"type": "string", "description": "Start time relative to now, within 7 days (e.g. -24h, -48h, -7d). Defaults to -24h."},
						"latest":   map[string]any{"type": "string", "description": "End time (e.g. now). Defaults to now."},
						"purpose":  map[string]any{"type": "string", "description": "Concise investigative reason for this query."},
					},
					"required": []string{"spl", "purpose"},
				},
			},
		})
	}
	tools = append(tools, llm.Tool{
		Type: "function",
		Function: llm.FunctionSpec{
			Name:        "lookup_context",
			Description: "Query deterministic SOC local knowledge tables (asset_inventory, domain_policy, dlp_policy, web_scanners, ti_ioc, blocklist, ticket_history) for an exact IP, domain, host, user, hash, or rule_id.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind": map[string]any{
						"type": "string",
						"enum": []string{"asset_inventory", "domain_policy", "dlp_policy", "web_scanners", "ti_ioc", "blocklist", "ticket_history"},
					},
					"value":   map[string]any{"type": "string", "description": "Target value to look up (IP, domain, host, username, hash, or rule_id)."},
					"purpose": map[string]any{"type": "string", "description": "Concise investigative reason for this lookup."},
				},
				"required": []string{"kind", "value", "purpose"},
			},
		},
	})
	return tools
}

func (a *Advisor) executeSplunkSearch(
	ctx context.Context,
	ticketID int,
	rawArgs, entityType, entityValue string,
	red *redact.Redactor,
	est *evidence.Store,
) (toolJSON, eid, statusStr, queryStr, purpose string, rowCount int, executedOK bool) {
	stepStart := time.Now()
	if a.splunkCli == nil || a.guard == nil {
		return `{"status":"error","error":"splunk client not configured"}`, "", "error", "", "", 0, false
	}

	var args splunkSearchArgs
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		return fmt.Sprintf(`{"status":"error","error":"invalid JSON arguments: %s"}`, escapeJSONStr(err.Error())), "", "error", "", "", 0, false
	}

	spl := strings.TrimSpace(red.Restore(args.SPL))
	purpose = strings.TrimSpace(args.Purpose)
	earliest := strings.TrimSpace(args.Earliest)
	if earliest == "" {
		earliest = "-24h"
	}
	latest := strings.TrimSpace(args.Latest)
	if latest == "" {
		latest = "now"
	}
	timeRange := earliest + " ~ " + latest

	if err := validateExplicitSearchScope(spl, earliest); err != nil {
		item := addEvidenceIfStore(est, spl, timeRange, evidence.StatusDenied, nil)
		a.recordAgentAudit(ticketID, "action_advisor", "response-action-advisor", "splunk_search", "search_splunk", spl, fmt.Sprintf("denied: %v", err), "denied", int(time.Since(stepStart).Milliseconds()))
		return marshalToolResult(itemID(item), "denied", 0, "", err.Error()), itemID(item), "denied", spl, purpose, 0, false
	}

	normalizedSPL := indexExprRegex.ReplaceAllString(spl, "index=$1")
	safeSPL, gErr := a.guard.Validate(ctx, normalizedSPL, earliest, latest)
	if gErr != nil {
		item := addEvidenceIfStore(est, spl, timeRange, evidence.StatusDenied, nil)
		a.recordAgentAudit(ticketID, "action_advisor", "response-action-advisor", "splunk_search", "search_splunk", spl, fmt.Sprintf("denied: %v", gErr), "denied", int(time.Since(stepStart).Milliseconds()))
		return marshalToolResult(itemID(item), "denied", 0, "", gErr.Error()), itemID(item), "denied", spl, purpose, 0, false
	}

	sCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rows, sErr := a.splunkCli.Export(sCtx, safeSPL, earliest, latest, 40)
	elapsed := int(time.Since(stepStart).Milliseconds())

	if sErr != nil {
		st := evidence.StatusError
		if errors.Is(sErr, context.DeadlineExceeded) || errors.Is(sCtx.Err(), context.DeadlineExceeded) {
			st = evidence.StatusTimeout
		}
		item := addEvidenceIfStore(est, safeSPL, timeRange, st, nil)
		a.recordAgentAudit(ticketID, "action_advisor", "response-action-advisor", "splunk_search", "search_splunk", safeSPL, sErr.Error(), string(st), elapsed)
		return marshalToolResult(itemID(item), string(st), 0, "", sErr.Error()), itemID(item), string(st), safeSPL, purpose, 0, true
	}

	if len(rows) == 0 {
		item := addEvidenceIfStore(est, safeSPL, timeRange, evidence.StatusEmpty, nil)
		a.recordAgentAudit(ticketID, "action_advisor", "response-action-advisor", "splunk_search", "search_splunk", safeSPL, "0 rows returned", "empty", elapsed)
		return marshalToolResult(itemID(item), "empty", 0, "[]", "No matching events found in specified time range."), itemID(item), "empty", safeSPL, purpose, 0, true
	}

	item := addEvidenceIfStore(est, safeSPL, timeRange, evidence.StatusOk, rows)
	summary := redactEvidenceSummary(item, entityType, entityValue, red, a.redactFields)
	a.recordAgentAudit(ticketID, "action_advisor", "response-action-advisor", "splunk_search", "search_splunk", safeSPL, fmt.Sprintf("%d rows returned (%s)", len(rows), itemID(item)), "ok", elapsed)
	return marshalToolResult(itemID(item), "ok", len(rows), summary, ""), itemID(item), "ok", safeSPL, purpose, len(rows), true
}

func (a *Advisor) executeLookupContext(
	ticketID int,
	rawArgs, ruleID, entityType, entityValue string,
	red *redact.Redactor,
	est *evidence.Store,
) (toolJSON, eid, statusStr, queryStr, purpose string, rowCount int) {
	stepStart := time.Now()
	var args lookupContextArgs
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		return fmt.Sprintf(`{"status":"error","error":"invalid JSON arguments: %s"}`, escapeJSONStr(err.Error())), "", "error", "", "", 0
	}

	kind := strings.ToLower(strings.TrimSpace(args.Kind))
	val := strings.TrimSpace(red.Restore(args.Value))
	purpose = strings.TrimSpace(args.Purpose)
	queryStr = fmt.Sprintf("lookup_%s(%s)", kind, val)

	if val == "" {
		return `{"status":"error","error":"lookup value is required"}`, "", "error", queryStr, purpose, 0
	}

	var rows []map[string]any
	switch kind {
	case "asset_inventory":
		if a.lookupsDir != "" {
			rows = lookupCSVMulti(filepath.Join(a.lookupsDir, "asset_inventory.csv"), []string{val})
		}
	case "domain_policy":
		if a.lookupsDir != "" {
			rows = lookupCSVMulti(filepath.Join(a.lookupsDir, "domain_policy.csv"), []string{val})
		}
	case "dlp_policy":
		if a.rulesDir != "" {
			rows = lookupDLPCentralPolicy(filepath.Join(a.rulesDir, "exceptions", "dlp_policy.yaml"), []string{val})
		}
	case "web_scanners":
		if a.rulesDir != "" {
			rows = lookupWebScanners(filepath.Join(a.rulesDir, "exceptions", "web_scanners.yaml"), []string{val})
		}
	case "ti_ioc":
		if a.lookupsDir != "" {
			rows = lookupCSVMulti(filepath.Join(a.lookupsDir, "ti_ioc.csv"), []string{val})
		}
	case "blocklist":
		if a.blocklistPath != "" {
			rows = lookupCSVMulti(a.blocklistPath, []string{val})
		}
	case "ticket_history":
		useRule := ruleID
		if strings.HasPrefix(strings.ToUpper(val), "DET-") {
			useRule = val
		}
		rows = a.queryHistoricalSOCMemory(ticketID, useRule, val)
	default:
		return fmt.Sprintf(`{"status":"error","error":"unsupported lookup kind %q"}`, kind), "", "error", queryStr, purpose, 0
	}

	st := evidence.StatusEmpty
	if len(rows) > 0 {
		st = evidence.StatusOk
	}

	var item *evidence.Item
	if est != nil {
		if existing := findExistingEvidence(est, queryStr); existing != nil && existing.Status == st && existing.RowCount == len(rows) {
			item = existing
		} else {
			item = est.Add(queryStr, "static", st, rows)
		}
	}

	elapsed := int(time.Since(stepStart).Milliseconds())
	summary := "[]"
	if item != nil && len(rows) > 0 {
		summary = redactEvidenceSummary(item, entityType, entityValue, red, a.redactFields)
	}
	a.recordAgentAudit(ticketID, "action_advisor", "response-action-advisor", "local_lookup", kind, queryStr, fmt.Sprintf("%d rows (%s)", len(rows), itemID(item)), string(st), elapsed)
	return marshalToolResult(itemID(item), string(st), len(rows), summary, ""), itemID(item), string(st), queryStr, purpose, len(rows)
}

func validateExplicitSearchScope(spl, earliest string) error {
	if strings.TrimSpace(spl) == "" {
		return fmt.Errorf("empty SPL query")
	}
	matches := indexExprRegex.FindAllStringSubmatch(spl, -1)
	if len(matches) == 0 {
		return fmt.Errorf("explicit allowed index=<name> clause is required in action advisor search")
	}
	for _, m := range matches {
		idx := strings.ToLower(strings.TrimSpace(m[1]))
		if idx == "*" {
			return fmt.Errorf("wildcard index '*' is not allowed")
		}
		if !splguard.AllowedIndexes[idx] {
			return fmt.Errorf("index '%s' is not in allowed index whitelist", idx)
		}
	}

	lowerEarliest := strings.ToLower(strings.TrimSpace(earliest))
	if lowerEarliest == "0" || lowerEarliest == "all" {
		return fmt.Errorf("unbounded earliest time '%s' is not allowed (max 7 days)", earliest)
	}
	if strings.HasPrefix(lowerEarliest, "-") {
		numPart := strings.TrimPrefix(lowerEarliest, "-")
		for _, suffix := range []string{"d@d", "d"} {
			if strings.HasSuffix(numPart, suffix) {
				daysStr := strings.TrimSuffix(numPart, suffix)
				if d, err := strconv.Atoi(daysStr); err == nil && d > 7 {
					return fmt.Errorf("earliest time '%s' exceeds maximum 7 days", earliest)
				}
			}
		}
	}
	return nil
}

func redactEvidenceSummary(item *evidence.Item, entityType, entityValue string, red *redact.Redactor, redactFields []string) string {
	if item == nil {
		return ""
	}
	raw := item.SummaryJSON
	if len(item.RawRows) > 0 {
		limit := len(item.RawRows)
		if limit > 10 {
			limit = 10
		}
		if b, err := json.Marshal(item.RawRows[:limit]); err == nil {
			raw = string(b)
		}
	}
	summary, _ := red.RedactText(raw, redactFields)
	if (entityType == "user" || entityType == "src_user") && entityValue != "" {
		tok := red.Tokenize("USER", entityValue)
		summary = strings.ReplaceAll(summary, entityValue, tok)
	}
	if (entityType == "host" || entityType == "src_host" || entityType == "dest_host") && entityValue != "" {
		tok := red.Tokenize("HOST", entityValue)
		summary = strings.ReplaceAll(summary, entityValue, tok)
	}
	return summary
}

func (a *Advisor) recordAgentAudit(ticketID int, parentRole, agentName, actionType, targetName, inputSum, outSum, status string, latencyMs int) {
	if a.store == nil || a.store.DB() == nil {
		return
	}
	if len(inputSum) > 500 {
		inputSum = inputSum[:500] + "..."
	}
	if len(outSum) > 800 {
		outSum = outSum[:800] + "..."
	}
	_, _ = a.store.DB().Exec(`
		INSERT INTO agent_runs (parent_role, ticket_id, agent_name, action_type, target_name, input_summary, output_summary, status, latency_ms, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
	`, parentRole, ticketID, agentName, actionType, targetName, inputSum, outSum, status, latencyMs)
}

func addEvidenceIfStore(est *evidence.Store, query, timeRange string, status evidence.Status, rows []map[string]any) *evidence.Item {
	if est == nil {
		return nil
	}
	return est.Add(query, timeRange, status, rows)
}

func itemID(it *evidence.Item) string {
	if it == nil {
		return ""
	}
	return it.ID
}

func marshalToolResult(eid, status string, rowCount int, sampleRows, errMsg string) string {
	res := map[string]any{
		"evidence_id": eid,
		"status":      status,
		"row_count":   rowCount,
	}
	if sampleRows != "" {
		res["sample_rows"] = sampleRows
	}
	if errMsg != "" {
		res["message"] = errMsg
	}
	b, _ := json.Marshal(res)
	return string(b)
}

func escapeJSONStr(s string) string {
	b, _ := json.Marshal(s)
	if len(b) >= 2 {
		return string(b[1 : len(b)-1])
	}
	return s
}
