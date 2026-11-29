package advisor

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"

	"logccino/internal/triage/evidence"
)

var (
	ipRegex   = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	hashRegex = regexp.MustCompile(`\b[a-fA-F0-9]{32,64}\b`)
)

type evidenceSignals struct {
	fullCorpusLower      string
	prodHostsAndIPs      map[string]bool
	prohibitedDomains    map[string]bool
	allowedCorpDomains   map[string]bool
	whitelistedScannerIP map[string]bool
	highConfTIValues     map[string]bool
	unresolvedErrorIDs   []string
}

// VerifyPlan deterministically validates action codes, evidence ID citations, IP/hash/domain literals,
// target-type sanity, production asset blast-radius hazards, policy contradictions, and DecisionReadiness.
func VerifyPlan(plan *ActionPlan, est *evidence.Store) {
	if plan == nil {
		return
	}

	sigs := extractEvidenceSignals(est)
	var warnings []string
	seenActions := make(map[string]bool)
	var cleaned []Recommendation

	for _, rec := range plan.Recommendations {
		norm := NormalizeActionCode(rec.Action)
		if norm == "" {
			warnings = append(warnings, fmt.Sprintf("허용되지 않은 실행 조치 코드 '%s'를 제거함", rec.Action))
			continue
		}
		if seenActions[norm] {
			continue
		}
		seenActions[norm] = true
		rec.Action = norm
		rec.Priority = normalizePriority(rec.Priority)
		if rec.BlastRadius != "" {
			rec.BlastRadius = normalizeBlastRadius(rec.BlastRadius)
		}
		if rec.Confidence < 0 {
			rec.Confidence = 0
		}
		if rec.Confidence > 1 {
			rec.Confidence = 1
		}

		validIDs, combinedRows, hasOK, hasError, hasEmpty, refWarns := inspectEvidenceRefs(rec.EvidenceIDs, est, ActionLabel(rec.Action))
		rec.EvidenceIDs = validIDs
		warnings = append(warnings, refWarns...)

		if hasOK {
			if hallucinated := findHallucinatedLiterals(rec.Rationale+" "+rec.Target, combinedRows); len(hallucinated) > 0 {
				warnings = append(warnings, fmt.Sprintf("추천 조치 '%s' 사유/대상에 근거 원문에서 확인되지 않은 지표(%s)가 포함됨", ActionLabel(rec.Action), strings.Join(hallucinated, ", ")))
				if rec.Confidence > 0.6 {
					rec.Confidence = 0.6
				}
			}
		}

		// Target-Type Sanity & Hallucinated Domain Checks
		tLower := strings.ToLower(strings.TrimSpace(rec.Target))
		switch rec.Action {
		case "block_ip":
			if !isValidIPOrCIDR(rec.Target) {
				warnings = append(warnings, fmt.Sprintf("추천 조치 '%s'의 대상 '%s'가 유효한 IP/CIDR 형식이 아님", ActionLabel(rec.Action), rec.Target))
				if rec.Confidence > 0.70 {
					rec.Confidence = 0.70
				}
			}
			if sigs.whitelistedScannerIP[tLower] {
				warnings = append(warnings, fmt.Sprintf("차단 권고 IP '%s'가 승인된 보안 스캐너(web_scanners) 목록에 포함되어 있어 오차단 위험이 있음", rec.Target))
				rec.BlastRadius = "high"
			}
		case "block_domain":
			if !isValidDomainTarget(rec.Target) {
				warnings = append(warnings, fmt.Sprintf("추천 조치 '%s'의 대상 '%s'가 유효한 도메인(FQDN) 형식이 아님", ActionLabel(rec.Action), rec.Target))
				if rec.Confidence > 0.70 {
					rec.Confidence = 0.70
				}
			} else if sigs.fullCorpusLower != "" && !strings.Contains(sigs.fullCorpusLower, tLower) {
				warnings = append(warnings, fmt.Sprintf("차단 권고 도메인 '%s'가 수집된 증거 원문에서 확인되지 않음(환각 의심)", rec.Target))
				if rec.Confidence > 0.50 {
					rec.Confidence = 0.50
				}
			}
			if sigs.allowedCorpDomains[tLower] {
				warnings = append(warnings, fmt.Sprintf("차단 권고 도메인 '%s'가 기업 승인 도메인(corporate_terms=yes / allowed)으로 등록되어 있음", rec.Target))
				rec.BlastRadius = "high"
			}
		case "tune_rule":
			if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rec.Target)), "DET-") {
				warnings = append(warnings, fmt.Sprintf("규칙 튜닝(tune_rule) 대상 '%s'가 규칙 ID(DET-...) 형식이 아님", rec.Target))
			}
		case "isolate_endpoint":
			if sigs.prodHostsAndIPs[tLower] {
				rec.BlastRadius = "high"
				if !strings.HasPrefix(rec.RiskNote, "[운영 자산 격리 주의]") {
					rec.RiskNote = strings.TrimSpace("[운영 자산 격리 주의] 운영(prod) 환경 자산으로 확인되므로 서비스 중단 영향 확인 후 격리하십시오. " + rec.RiskNote)
				}
				warnings = append(warnings, fmt.Sprintf("단말 격리(isolate_endpoint) 대상 '%s'가 운영(prod) 자산으로 식별되어 서비스 영향 확인 필요", rec.Target))
			}
		case "dismiss_fp":
			if (hasError && !hasEmpty) || (!hasOK && !hasEmpty) {
				warnings = append(warnings, "조회 오류/미확인 상태이거나 유효한 정상 근거가 없어 오탐 종결(dismiss_fp) 신뢰도를 하향 조정함")
				if rec.Confidence > 0.4 {
					rec.Confidence = 0.4
				}
				if !strings.HasPrefix(rec.RiskNote, "[검증 주의]") {
					rec.RiskNote = strings.TrimSpace("[검증 주의] 미확인·오류 증거 상태이므로 추가 확인 없이 오탐 종결을 실행하지 마십시오. " + rec.RiskNote)
				}
			}
			if len(sigs.prohibitedDomains) > 0 || len(sigs.highConfTIValues) > 0 {
				warnings = append(warnings, "정책상 금지(prohibited/escalate) 도메인 또는 고신뢰도 TI IoC가 확인되었으므로 오탐 종결(dismiss_fp) 신뢰도를 하향 조정함")
				if rec.Confidence > 0.4 {
					rec.Confidence = 0.4
				}
			}
		}

		if rec.Confidence > 0.6 && !hasOK {
			warnings = append(warnings, fmt.Sprintf("추천 조치 '%s' 신뢰도가 60%%를 초과했으나 확인된(ok, row_count>0) 근거가 없어 60%%로 제한함", ActionLabel(rec.Action)))
			rec.Confidence = 0.6
		}

		cleaned = append(cleaned, rec)
	}

	for i := range cleaned {
		cleaned[i].Rank = i + 1
	}
	plan.Recommendations = cleaned
	if len(cleaned) > 0 {
		plan.PrimaryAction = cleaned[0].Action
	} else {
		plan.PrimaryAction = ""
	}

	// Validate ActionMatrix
	if len(plan.ActionMatrix) > 0 {
		validMatrix := make([]ActionEvaluation, 0, len(plan.ActionMatrix))
		for _, m := range plan.ActionMatrix {
			norm := NormalizeActionCode(m.Action)
			if norm == "" {
				continue
			}
			m.Action = norm
			m.Verdict = normalizeMatrixVerdict(m.Verdict)
			m.BlastRadius = normalizeBlastRadius(m.BlastRadius)
			if m.Score < 0 {
				m.Score = 0
			}
			if m.Score > 100 {
				m.Score = 100
			}
			if est != nil {
				filteredIDs, _, _, _, _, _ := inspectEvidenceRefs(m.EvidenceIDs, est, "조치매트릭스:"+norm)
				m.EvidenceIDs = filteredIDs
			}
			validMatrix = append(validMatrix, m)
		}
		plan.ActionMatrix = validMatrix
	}

	// Populate unresolved evidence gaps in Situation
	if plan.Situation != nil {
		if len(sigs.unresolvedErrorIDs) > 0 && len(plan.Situation.UncertaintyGaps) == 0 {
			plan.Situation.UncertaintyGaps = append(plan.Situation.UncertaintyGaps,
				fmt.Sprintf("미해결 조회 오류/타임아웃/거부 증거: %s", strings.Join(sigs.unresolvedErrorIDs, ", ")))
		}
	}

	plan.VerificationWarnings = warnings
	plan.Verified = len(warnings) == 0

	// Calibrate DecisionReadiness
	plan.DecisionReadiness = calibrateReadiness(plan.DecisionReadiness, plan.PrimaryAction, plan.Verified, cleaned, sigs.unresolvedErrorIDs)
}

func extractEvidenceSignals(est *evidence.Store) evidenceSignals {
	sigs := evidenceSignals{
		prodHostsAndIPs:      make(map[string]bool),
		prohibitedDomains:    make(map[string]bool),
		allowedCorpDomains:   make(map[string]bool),
		whitelistedScannerIP: make(map[string]bool),
		highConfTIValues:     make(map[string]bool),
	}
	if est == nil {
		return sigs
	}

	var corpus []string
	for _, it := range est.List() {
		if it.Status == evidence.StatusError || it.Status == evidence.StatusTimeout || it.Status == evidence.StatusDenied {
			sigs.unresolvedErrorIDs = append(sigs.unresolvedErrorIDs, it.ID)
		}
		if len(it.RawRows) > 0 {
			if b, err := json.Marshal(it.RawRows); err == nil {
				corpus = append(corpus, strings.ToLower(string(b)))
			}
		} else if it.SummaryJSON != "" {
			corpus = append(corpus, strings.ToLower(it.SummaryJSON))
		}

		qLower := strings.ToLower(it.Query)
		for _, row := range it.RawRows {
			if strings.Contains(qLower, "asset_inventory") || strings.Contains(qLower, "asset_blast_radius") {
				env, _ := row["env"].(string)
				if strings.EqualFold(strings.TrimSpace(env), "prod") {
					if h, ok := row["host"].(string); ok && strings.TrimSpace(h) != "" {
						sigs.prodHostsAndIPs[strings.ToLower(strings.TrimSpace(h))] = true
					}
					if ip, ok := row["ip"].(string); ok && strings.TrimSpace(ip) != "" {
						sigs.prodHostsAndIPs[strings.ToLower(strings.TrimSpace(ip))] = true
					}
				}
			}
			if strings.Contains(qLower, "domain_policy") || strings.Contains(qLower, "dlp_central_policy") || strings.Contains(qLower, "dlp_policy") {
				dom, _ := row["domain"].(string)
				pol, _ := row["policy"].(string)
				actDef, _ := row["action_default"].(string)
				corpTerms, _ := row["corporate_terms"].(string)
				dl := strings.ToLower(strings.TrimSpace(dom))
				if dl != "" {
					if strings.EqualFold(pol, "prohibited") || strings.EqualFold(actDef, "escalate") {
						sigs.prohibitedDomains[dl] = true
					}
					if strings.EqualFold(pol, "allowed") || strings.EqualFold(corpTerms, "yes") || strings.EqualFold(actDef, "no_issue") {
						sigs.allowedCorpDomains[dl] = true
					}
				}
			}
			if strings.Contains(qLower, "web_scanners") {
				if ip, ok := row["ip"].(string); ok && strings.TrimSpace(ip) != "" {
					sigs.whitelistedScannerIP[strings.ToLower(strings.TrimSpace(ip))] = true
				}
			}
			if strings.Contains(qLower, "ti_ioc") {
				val, _ := row["ioc_value"].(string)
				conf, _ := row["confidence"].(string)
				if strings.TrimSpace(val) != "" && strings.EqualFold(strings.TrimSpace(conf), "high") {
					sigs.highConfTIValues[strings.ToLower(strings.TrimSpace(val))] = true
				}
			}
		}
	}
	sigs.fullCorpusLower = strings.Join(corpus, " ")
	return sigs
}

func isValidIPOrCIDR(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	if net.ParseIP(t) != nil {
		return true
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		return true
	}
	return false
}

func isValidDomainTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" || strings.ContainsAny(t, " \t\n/\\") {
		return false
	}
	if net.ParseIP(t) != nil {
		return false
	}
	return strings.Contains(t, ".")
}

func calibrateReadiness(raw, primaryAction string, verified bool, recs []Recommendation, unresolvedErrIDs []string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "ready_high_confidence", "analyst_verify_required", "hold_insufficient_evidence":
	default:
		if verified && len(recs) > 0 && recs[0].Confidence >= 0.80 {
			norm = "ready_high_confidence"
		} else {
			norm = "analyst_verify_required"
		}
	}

	if primaryAction == "dismiss_fp" && len(unresolvedErrIDs) > 0 {
		return "hold_insufficient_evidence"
	}
	if !verified && norm == "ready_high_confidence" {
		return "analyst_verify_required"
	}
	return norm
}

func inspectEvidenceRefs(ids []string, est *evidence.Store, scopeLabel string) (validIDs []string, combinedRows string, hasOK bool, hasError bool, hasEmpty bool, warnings []string) {
	if est == nil {
		return nil, "", false, false, false, nil
	}
	seen := make(map[string]bool)
	var chunks []string
	for _, rawID := range ids {
		eid := strings.TrimSpace(rawID)
		if eid == "" || seen[eid] {
			continue
		}
		seen[eid] = true
		item, exists := est.Get(eid)
		if !exists {
			warnings = append(warnings, fmt.Sprintf("%s: 존재하지 않는 증거 ID '%s'를 인용하여 제거함", scopeLabel, eid))
			continue
		}
		validIDs = append(validIDs, eid)
		switch item.Status {
		case evidence.StatusOk:
			if item.RowCount > 0 {
				hasOK = true
			} else {
				hasEmpty = true
			}
		case evidence.StatusEmpty:
			hasEmpty = true
		case evidence.StatusError, evidence.StatusTimeout, evidence.StatusDenied:
			hasError = true
		}
		if len(item.RawRows) > 0 {
			if b, err := json.Marshal(item.RawRows); err == nil {
				chunks = append(chunks, string(b))
			}
		} else if item.SummaryJSON != "" {
			chunks = append(chunks, item.SummaryJSON)
		}
	}
	return validIDs, strings.Join(chunks, " "), hasOK, hasError, hasEmpty, warnings
}

func findHallucinatedLiterals(text, combinedEvidence string) []string {
	var missing []string
	seen := make(map[string]bool)
	for _, ip := range ipRegex.FindAllString(text, -1) {
		if !seen[ip] && !strings.Contains(combinedEvidence, ip) {
			seen[ip] = true
			missing = append(missing, ip)
		}
	}
	lowerEvidence := strings.ToLower(combinedEvidence)
	for _, h := range hashRegex.FindAllString(text, -1) {
		lh := strings.ToLower(h)
		if !seen[lh] && !strings.Contains(lowerEvidence, lh) {
			seen[lh] = true
			missing = append(missing, h)
		}
	}
	return missing
}

func normalizePriority(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "medium"
	}
}

func normalizeBlastRadius(b string) string {
	switch strings.ToLower(strings.TrimSpace(b)) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "medium"
	}
}

func normalizeMatrixVerdict(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "recommended":
		return "recommended"
	case "conditional":
		return "conditional"
	case "rejected":
		return "rejected"
	default:
		return "conditional"
	}
}
