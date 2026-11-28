package advisor

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"logccino/internal/triage/evidence"
)

var (
	ipRegex   = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	hashRegex = regexp.MustCompile(`\b[a-fA-F0-9]{32,64}\b`)
)

// VerifyPlan deterministically validates action codes, evidence ID citations, IP/hash literals,
// and guards against recommending dismiss_fp when evidence only shows errors/timeouts/denials.
func VerifyPlan(plan *ActionPlan, est *evidence.Store) {
	if plan == nil {
		return
	}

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

		if rec.Action == "dismiss_fp" {
			if (hasError && !hasEmpty) || (!hasOK && !hasEmpty) {
				warnings = append(warnings, "조회 오류/미확인 상태이거나 유효한 정상 근거가 없어 오탐 종결(dismiss_fp) 신뢰도를 하향 조정함")
				if rec.Confidence > 0.4 {
					rec.Confidence = 0.4
				}
				if !strings.HasPrefix(rec.RiskNote, "[검증 주의]") {
					rec.RiskNote = strings.TrimSpace("[검증 주의] 미확인·오류 증거 상태이므로 추가 확인 없이 오탐 종결을 실행하지 마십시오. " + rec.RiskNote)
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
	plan.VerificationWarnings = warnings
	plan.Verified = len(warnings) == 0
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
