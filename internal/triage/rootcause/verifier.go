package rootcause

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

// VerifyChain deterministically verifies RootCause and each ChainStage against the evidence Store.
// Any "confirmed" or "blocked" stage lacking valid StatusOk (RowCount > 0) evidence, or containing
// hallucinated IPs/hashes absent from cited evidence, is downgraded to "unverified" with warnings.
func VerifyChain(chain *AttackChain, est *evidence.Store) {
	if chain == nil {
		return
	}

	var warnings []string

	// Verify RootCause cited evidence
	rcValidIDs, rcCombinedRows, rcHasConfirmedOK, _, _, rcWarns := inspectEvidenceRefs(chain.RootCause.EvidenceIDs, est, "근본 원인")
	chain.RootCause.EvidenceIDs = rcValidIDs
	warnings = append(warnings, rcWarns...)
	if chain.RootCause.Confidence > 0.5 && !rcHasConfirmedOK {
		warnings = append(warnings, "근본 원인 신뢰도가 50%를 초과했으나 직접 확인된(ok, row_count>0) 근거가 없어 신뢰도를 50%로 제한함")
		chain.RootCause.Confidence = 0.5
	}
	if rcHasConfirmedOK {
		if hallucinated := findHallucinatedLiterals(chain.RootCause.Summary+" "+chain.RootCause.EntryPoint, rcCombinedRows); len(hallucinated) > 0 {
			warnings = append(warnings, fmt.Sprintf("근본 원인 요약에 근거 원문에서 확인되지 않은 지표(%s)가 포함됨", strings.Join(hallucinated, ", ")))
		}
	}

	// Verify each attack stage
	currentFound := 0
	for i := range chain.Stages {
		st := &chain.Stages[i]
		st.Order = i + 1
		st.Status = normalizeStageStatus(st.Status)

		validIDs, combinedRows, hasOK, hasError, hasEmpty, stWarns := inspectEvidenceRefs(st.EvidenceIDs, est, fmt.Sprintf("단계 %d(%s)", st.Order, st.Title))
		st.EvidenceIDs = validIDs
		warnings = append(warnings, stWarns...)

		// Confirmed / blocked stages MUST cite at least one StatusOk (RowCount > 0) evidence
		if st.Status == "confirmed" || st.Status == "blocked" {
			if !hasOK {
				orig := st.Status
				st.Status = "unverified"
				warnings = append(warnings, fmt.Sprintf("단계 %d(%s): 실제 확인된(ok, row_count>0) 증거 없이 '%s'로 표기되어 'unverified'로 강등됨", st.Order, st.Title, orig))
			} else {
				targetText := st.Description + " " + strings.Join(st.Indicators, " ")
				if hallucinated := findHallucinatedLiterals(targetText, combinedRows); len(hallucinated) > 0 {
					st.Status = "unverified"
					warnings = append(warnings, fmt.Sprintf("단계 %d(%s): 인용된 증거 원문에 존재하지 않는 지표(%s)가 포함되어 'unverified'로 강등됨", st.Order, st.Title, strings.Join(hallucinated, ", ")))
				}
			}
		}

		// Prevent conflating error/denied/timeout with "no logs / no impact"
		lowerDesc := strings.ToLower(st.Description)
		isNegativeClaim := strings.Contains(lowerDesc, "로그 없음") ||
			strings.Contains(lowerDesc, "도달 안 함") ||
			strings.Contains(lowerDesc, "영향 없음") ||
			strings.Contains(lowerDesc, "no log") ||
			strings.Contains(lowerDesc, "not reached") ||
			strings.Contains(lowerDesc, "no impact")
		if isNegativeClaim && hasError && !hasEmpty {
			warnings = append(warnings, fmt.Sprintf("단계 %d(%s): 조회 오류/차단/타임아웃 증거를 기반으로 '영향/로그 없음'을 단정할 수 없음", st.Order, st.Title))
			if !strings.HasPrefix(st.Description, "[확인하지 못함]") {
				st.Description = "[확인하지 못함] " + st.Description
			}
			if st.Status == "confirmed" || st.Status == "inferred" {
				st.Status = "unverified"
			}
		}

		if st.IsCurrent {
			if currentFound == 0 {
				currentFound = st.Order
			} else {
				// Enforce a single current stage
				st.IsCurrent = false
			}
		}
	}

	// Ensure consistent current stage index
	if len(chain.Stages) > 0 {
		if currentFound > 0 {
			chain.CurrentStageIndex = currentFound
		} else if chain.CurrentStageIndex >= 1 && chain.CurrentStageIndex <= len(chain.Stages) {
			chain.Stages[chain.CurrentStageIndex-1].IsCurrent = true
		} else {
			picked := 1
			for i := len(chain.Stages) - 1; i >= 0; i-- {
				if chain.Stages[i].Status != "potential_next" {
					picked = i + 1
					break
				}
			}
			chain.CurrentStageIndex = picked
			chain.Stages[picked-1].IsCurrent = true
		}
	} else {
		chain.CurrentStageIndex = 0
	}

	chain.VerificationWarnings = warnings
	chain.Verified = len(warnings) == 0
}

func inspectEvidenceRefs(ids []string, est *evidence.Store, scopeLabel string) (validIDs []string, combinedRows string, hasOK bool, hasError bool, hasEmpty bool, warnings []string) {
	if est == nil {
		if len(ids) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s: 증거 저장소가 없어 인용 ID(%s)를 검증할 수 없음", scopeLabel, strings.Join(ids, ", ")))
		}
		return nil, "", false, false, false, warnings
	}

	seen := make(map[string]bool)
	var rawChunks []string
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
				rawChunks = append(rawChunks, string(b))
			}
		} else if item.SummaryJSON != "" {
			rawChunks = append(rawChunks, item.SummaryJSON)
		}
	}
	return validIDs, strings.Join(rawChunks, " "), hasOK, hasError, hasEmpty, warnings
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

func normalizeStageStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "confirmed":
		return "confirmed"
	case "blocked":
		return "blocked"
	case "inferred":
		return "inferred"
	case "potential_next":
		return "potential_next"
	case "unverified":
		return "unverified"
	default:
		return "unverified"
	}
}
