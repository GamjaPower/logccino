package advisor

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"logccino/internal/triage/evidence"
	"logccino/internal/triage/rootcause"
)

var (
	domainExtractRegex = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b`)
	hostExtractRegex   = regexp.MustCompile(`\b(?:corp-pc-\d+|web-prod-\d+|api-prod-\d+|auth-prod-\d+|[a-zA-Z0-9_-]+-(?:prod|dev|stg|corp)-\d+)\b`)
)

type extractedIndicators struct {
	ips     []string
	domains []string
	hosts   []string
	users   []string
	hashes  []string
}

type fusionResult struct {
	lookupsRun int
	steps      []InvestigationStep
}

type dlpCentralPolicy struct {
	Version    int    `yaml:"version"`
	PolicyName string `yaml:"policy_name"`
	Rules      []struct {
		Category      string   `yaml:"category"`
		Domains       []string `yaml:"domains"`
		ActionDefault string   `yaml:"action_default"`
		Condition     string   `yaml:"condition"`
	} `yaml:"rules"`
}

type webScannerPolicy struct {
	Name         string   `yaml:"name"`
	Description  string   `yaml:"description"`
	WhitelistIPs []string `yaml:"whitelist_ips"`
}

// fuseContext performs Stage 1 (Deterministic Perception & Memory Fusion) with zero LLM cost.
func (a *Advisor) fuseContext(
	ticketID int,
	ruleID, entityType, entityValue string,
	chain *rootcause.AttackChain,
	est *evidence.Store,
) fusionResult {
	res := fusionResult{}
	if est == nil {
		return res
	}

	inds := collectIndicatorsFromEvidence(entityType, entityValue, chain, est)
	stepNum := 0

	addFused := func(tool, query, purpose string, status evidence.Status, rows []map[string]any, finding string) {
		stepNum++
		eid := ""
		rowCount := len(rows)
		if !hasEquivalentEvidence(est, query, rows) {
			item := est.Add(query, "static", status, rows)
			if item != nil {
				eid = item.ID
				rowCount = item.RowCount
			}
		} else if existing := findExistingEvidence(est, query); existing != nil {
			eid = existing.ID
			rowCount = existing.RowCount
		}
		res.lookupsRun++
		res.steps = append(res.steps, InvestigationStep{
			Step:       stepNum,
			Tool:       tool,
			Purpose:    purpose,
			Query:      query,
			Status:     string(status),
			EvidenceID: eid,
			RowCount:   rowCount,
			Finding:    finding,
		})
	}

	// 1. Historical SOC Memory from SQLite
	if a.store != nil && a.store.DB() != nil {
		histRows := a.queryHistoricalSOCMemory(ticketID, ruleID, entityValue)
		st := evidence.StatusEmpty
		finding := "동일 엔티티/규칙의 과거 이력 없음"
		if len(histRows) > 0 {
			st = evidence.StatusOk
			finding = fmt.Sprintf("과거 이력 및 규칙 통계 %d건 융합 완료", len(histRows))
		}
		addFused("historical_memory", fmt.Sprintf("historical_soc_memory(%s, %s)", ruleID, entityValue), "과거 동일 엔티티·규칙 판정 및 승인 이력 조회", st, histRows, finding)
	}

	// 2. Asset Inventory Blast Radius across all extracted hosts/users/IPs
	if a.lookupsDir != "" {
		assetTargets := uniqueStrings(append(append([]string{}, inds.hosts...), append(inds.users, inds.ips...)...))
		assetRows := lookupCSVMulti(filepath.Join(a.lookupsDir, "asset_inventory.csv"), assetTargets)
		st := evidence.StatusEmpty
		finding := "자산 인벤토리 일치 항목 없음"
		if len(assetRows) > 0 {
			st = evidence.StatusOk
			finding = fmt.Sprintf("자산 %d건 환경(prod/corp)·소유자 확인", len(assetRows))
		}
		addFused("asset_inventory", "asset_blast_radius_lookup", "대상 사용자·호스트·IP의 자산 환경(prod/corp) 및 업무 중요도 확인", st, assetRows, finding)
	}

	// 3. Domain Policy & DLP Central Policy across ALL extracted domains
	if len(inds.domains) > 0 {
		if a.lookupsDir != "" {
			domRows := lookupCSVMulti(filepath.Join(a.lookupsDir, "domain_policy.csv"), inds.domains)
			st := evidence.StatusEmpty
			finding := "도메인 정책 테이블 일치 항목 없음"
			if len(domRows) > 0 {
				st = evidence.StatusOk
				finding = fmt.Sprintf("외부 도메인 정책 %d건 확인", len(domRows))
			}
			addFused("domain_policy", fmt.Sprintf("domain_policy_fusion(%s)", strings.Join(inds.domains, ",")), "식별된 모든 외부 도메인 정책 등급 대조", st, domRows, finding)
		}
		if a.rulesDir != "" {
			dlpRows := lookupDLPCentralPolicy(filepath.Join(a.rulesDir, "exceptions", "dlp_policy.yaml"), inds.domains)
			st := evidence.StatusEmpty
			finding := "중앙 DLP 정책 예외/규정 일치 항목 없음"
			if len(dlpRows) > 0 {
				st = evidence.StatusOk
				finding = fmt.Sprintf("중앙 DLP 정책 %d건 매칭", len(dlpRows))
			}
			addFused("dlp_policy", fmt.Sprintf("dlp_policy_fusion(%s)", strings.Join(inds.domains, ",")), "중앙 DLP 정책 예외 및 기본 조치 규정 대조", st, dlpRows, finding)
		}
	}

	// 4. Web Scanners Whitelist across ALL extracted IPs
	if len(inds.ips) > 0 && a.rulesDir != "" {
		scanRows := lookupWebScanners(filepath.Join(a.rulesDir, "exceptions", "web_scanners.yaml"), inds.ips)
		st := evidence.StatusEmpty
		finding := "승인된 보안 스캐너 IP 아님"
		if len(scanRows) > 0 {
			st = evidence.StatusOk
			finding = fmt.Sprintf("승인된 보안 스캐너 IP %d건 매칭 — 오차단 주의", len(scanRows))
		}
		addFused("web_scanners", fmt.Sprintf("web_scanners_whitelist(%s)", strings.Join(inds.ips, ",")), "승인된 취약점 스캐너 화이트리스트 대조", st, scanRows, finding)
	}

	// 5. Threat Intel IoC Lookup across all IPs, domains, hashes
	if a.lookupsDir != "" {
		iocTargets := uniqueStrings(append(append([]string{}, inds.ips...), append(inds.domains, inds.hashes...)...))
		tiRows := lookupCSVMulti(filepath.Join(a.lookupsDir, "ti_ioc.csv"), iocTargets)
		st := evidence.StatusEmpty
		finding := "Threat Intel IoC 매칭 없음"
		if len(tiRows) > 0 {
			st = evidence.StatusOk
			finding = fmt.Sprintf("위협 인텔리전스(TI) IoC %d건 적중", len(tiRows))
		}
		addFused("ti_ioc", "ti_ioc_fusion", "모든 IP·도메인·해시에 대한 Threat Intel IoC 일괄 대조", st, tiRows, finding)
	}

	// 6. Active Blocklist check
	if a.blocklistPath != "" {
		blkTargets := uniqueStrings(append(append([]string{}, inds.ips...), inds.domains...))
		blkRows := lookupCSVMulti(a.blocklistPath, blkTargets)
		st := evidence.StatusEmpty
		finding := "현재 blocklist.csv 등록 이력 없음"
		if len(blkRows) > 0 {
			st = evidence.StatusOk
			finding = fmt.Sprintf("이미 blocklist.csv에 %d건 등록되어 있음", len(blkRows))
		}
		addFused("blocklist", "blocklist_lookup", "기존 차단 목록(data/blocklist.csv) 중복 차단 여부 확인", st, blkRows, finding)
	}

	return res
}

func (a *Advisor) queryHistoricalSOCMemory(ticketID int, ruleID, entityValue string) []map[string]any {
	if a.store == nil || a.store.DB() == nil {
		return nil
	}
	var out []map[string]any

	// Aggregate stats for rule_id
	if ruleID != "" {
		var total, tp, fp, btp, nmi int
		err := a.store.DB().QueryRow(`
			SELECT
				COUNT(*),
				COALESCE(SUM(CASE WHEN verdict = 'true_positive' THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN verdict = 'false_positive' THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN verdict = 'benign_true_positive' THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN verdict = 'needs_more_info' THEN 1 ELSE 0 END), 0)
			FROM tickets WHERE rule_id = ? AND id != ?
		`, ruleID, ticketID).Scan(&total, &tp, &fp, &btp, &nmi)
		if err == nil && total > 0 {
			out = append(out, map[string]any{
				"record_type":          "rule_historical_stats",
				"rule_id":              ruleID,
				"past_tickets_total":   total,
				"true_positive":        tp,
				"false_positive":       fp,
				"benign_true_positive": btp,
				"needs_more_info":      nmi,
			})
		}
	}

	// Past tickets & approved actions for the same entity_value
	if entityValue != "" {
		rows, err := a.store.DB().Query(`
			SELECT t.id, t.rule_id, t.severity, t.status, COALESCE(t.verdict, ''), t.confidence,
			       COALESCE(t.human_notes, ''), COALESCE(t.approved_by, ''),
			       COALESCE(al.action_type, ''), COALESCE(al.target, '')
			FROM tickets t
			LEFT JOIN action_logs al ON al.id = (
				SELECT id FROM action_logs WHERE ticket_id = t.id ORDER BY id DESC LIMIT 1
			)
			WHERE t.entity_value = ? AND t.id != ?
			ORDER BY t.id DESC
			LIMIT 5
		`, entityValue, ticketID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var pid int
				var rID, sev, st, vd, notes, appBy, actType, actTarget string
				var conf float64
				if rows.Scan(&pid, &rID, &sev, &st, &vd, &conf, &notes, &appBy, &actType, &actTarget) == nil {
					if len(notes) > 160 {
						notes = notes[:160] + "..."
					}
					out = append(out, map[string]any{
						"record_type":     "entity_past_ticket",
						"past_ticket_id":  pid,
						"rule_id":         rID,
						"severity":        sev,
						"status":          st,
						"verdict":         vd,
						"confidence":      conf,
						"approved_action": actType,
						"approved_target": actTarget,
						"approved_by":     appBy,
						"human_notes":     notes,
					})
				}
			}
		}
	}

	return out
}

func collectIndicatorsFromEvidence(entityType, entityValue string, chain *rootcause.AttackChain, est *evidence.Store) extractedIndicators {
	var ips, domains, hosts, users, hashes []string

	addCandidate := func(val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		if net.ParseIP(val) != nil {
			ips = append(ips, val)
			return
		}
		if isLikelyDomain(val) {
			domains = append(domains, strings.ToLower(val))
		}
	}

	switch strings.ToLower(strings.TrimSpace(entityType)) {
	case "ip", "src_ip", "dest_ip":
		if entityValue != "" {
			ips = append(ips, entityValue)
		}
	case "user", "src_user":
		if entityValue != "" {
			users = append(users, entityValue)
		}
	case "host", "src_host", "dest_host":
		if entityValue != "" {
			hosts = append(hosts, entityValue)
		}
	case "domain", "dest_domain":
		if entityValue != "" {
			domains = append(domains, strings.ToLower(entityValue))
		}
	default:
		addCandidate(entityValue)
	}

	var corpus strings.Builder
	corpus.WriteString(entityValue + " ")
	if chain != nil {
		corpus.WriteString(chain.RootCause.Summary + " " + chain.RootCause.EntryPoint + " ")
		for _, st := range chain.Stages {
			corpus.WriteString(st.Description + " " + strings.Join(st.Indicators, " ") + " ")
			for _, ind := range st.Indicators {
				addCandidate(ind)
			}
		}
	}

	if est != nil {
		for _, it := range est.List() {
			corpus.WriteString(it.SummaryJSON + " ")
			for _, row := range it.RawRows {
				for _, k := range []string{"src_ip", "dest_ip", "ip"} {
					if v, ok := row[k].(string); ok && net.ParseIP(strings.TrimSpace(v)) != nil {
						ips = append(ips, strings.TrimSpace(v))
					}
				}
				for _, k := range []string{"destination_domain", "dest_domain", "domain"} {
					if v, ok := row[k].(string); ok && isLikelyDomain(v) {
						domains = append(domains, strings.ToLower(strings.TrimSpace(v)))
					}
				}
				for _, k := range []string{"host", "src_host", "dest_host"} {
					if v, ok := row[k].(string); ok && strings.TrimSpace(v) != "" {
						hosts = append(hosts, strings.TrimSpace(v))
					}
				}
				for _, k := range []string{"user", "src_user", "owner"} {
					if v, ok := row[k].(string); ok && strings.TrimSpace(v) != "" {
						users = append(users, strings.TrimSpace(v))
					}
				}
				for _, k := range []string{"sha256", "md5", "hash", "file_hash"} {
					if v, ok := row[k].(string); ok && len(strings.TrimSpace(v)) >= 32 {
						hashes = append(hashes, strings.TrimSpace(v))
					}
				}
			}
		}
	}

	text := corpus.String()
	for _, m := range ipRegex.FindAllString(text, -1) {
		if net.ParseIP(m) != nil {
			ips = append(ips, m)
		}
	}
	for _, m := range hashRegex.FindAllString(text, -1) {
		hashes = append(hashes, m)
	}
	for _, m := range hostExtractRegex.FindAllString(text, -1) {
		hosts = append(hosts, m)
	}
	for _, m := range domainExtractRegex.FindAllString(text, -1) {
		if isLikelyDomain(m) {
			domains = append(domains, strings.ToLower(m))
		}
	}

	return extractedIndicators{
		ips:     uniqueStrings(ips),
		domains: uniqueStrings(domains),
		hosts:   uniqueStrings(hosts),
		users:   uniqueStrings(users),
		hashes:  uniqueStrings(hashes),
	}
}

func isLikelyDomain(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " /\\:@") {
		return false
	}
	if net.ParseIP(s) != nil || !strings.Contains(s, ".") {
		return false
	}
	parts := strings.Split(s, ".")
	tld := parts[len(parts)-1]
	if len(tld) < 2 {
		return false
	}
	// Exclude common non-domain file extensions / system versions
	switch tld {
	case "pdf", "docx", "xlsx", "pptx", "csv", "txt", "json", "yaml", "yml", "xml", "log", "zip", "tar", "gz", "rar", "7z", "exe", "dll", "ps1", "sh", "py", "go", "js", "html", "php", "png", "jpg", "sql", "db", "env", "bak", "tmp", "local":
		return false
	}
	return true
}

func lookupCSVMulti(path string, targets []string) []map[string]any {
	if path == "" || len(targets) == 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	reader := csv.NewReader(f)
	records, err := reader.ReadAll()
	if err != nil || len(records) < 2 {
		return nil
	}

	headers := records[0]
	var matched []map[string]any
	seenRows := make(map[int]bool)

	for rowIdx, row := range records[1:] {
		rowStr := strings.ToLower(strings.Join(row, " "))
		for _, t := range targets {
			tl := strings.ToLower(strings.TrimSpace(t))
			if tl == "" {
				continue
			}
			if strings.Contains(rowStr, tl) && !seenRows[rowIdx] {
				seenRows[rowIdx] = true
				item := make(map[string]any, len(headers))
				for i, h := range headers {
					if i < len(row) {
						item[h] = row[i]
					}
				}
				matched = append(matched, item)
				break
			}
		}
	}
	return matched
}

func lookupDLPCentralPolicy(path string, domains []string) []map[string]any {
	if path == "" || len(domains) == 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var cp dlpCentralPolicy
	if err := yaml.Unmarshal(data, &cp); err != nil {
		return nil
	}
	var matched []map[string]any
	for _, r := range cp.Rules {
		for _, ruleDom := range r.Domains {
			for _, targetDom := range domains {
				if strings.EqualFold(strings.TrimSpace(ruleDom), strings.TrimSpace(targetDom)) {
					matched = append(matched, map[string]any{
						"domain":         targetDom,
						"category":       r.Category,
						"action_default": r.ActionDefault,
						"condition":      r.Condition,
					})
				}
			}
		}
	}
	return matched
}

func lookupWebScanners(path string, ips []string) []map[string]any {
	if path == "" || len(ips) == 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var wp webScannerPolicy
	if err := yaml.Unmarshal(data, &wp); err != nil {
		return nil
	}
	var matched []map[string]any
	for _, wip := range wp.WhitelistIPs {
		for _, ip := range ips {
			if strings.TrimSpace(wip) == strings.TrimSpace(ip) {
				matched = append(matched, map[string]any{
					"ip":          ip,
					"policy":      wp.Name,
					"description": wp.Description,
					"whitelisted": true,
				})
			}
		}
	}
	return matched
}

func hasEquivalentEvidence(est *evidence.Store, query string, rows []map[string]any) bool {
	if est == nil {
		return false
	}
	sumBytes, _ := json.Marshal(rows)
	if len(rows) > 5 {
		sumBytes, _ = json.Marshal(rows[:5])
	}
	sumStr := string(sumBytes)
	for _, it := range est.List() {
		if it.Query == query && it.SummaryJSON == sumStr {
			return true
		}
	}
	return false
}

func findExistingEvidence(est *evidence.Store, query string) *evidence.Item {
	if est == nil {
		return nil
	}
	for _, it := range est.List() {
		if it.Query == query {
			return it
		}
	}
	return nil
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		key := strings.ToLower(s)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
