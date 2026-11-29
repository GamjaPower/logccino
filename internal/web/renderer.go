package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"logccino/internal/triage/advisor"
)

// Renderer compiles embedded Go html/templates with isolated per-page template
// sets so {{define "content"}} blocks never collide across routes.
type Renderer struct {
	templates  map[string]*template.Template
	standalone map[string]*template.Template
}

var pageNames = []string{
	"dashboard",
	"tickets",
	"ticket_detail",
	"rules",
	"rule_detail",
	"rulemaker",
	"changes",
	"change_detail",
	"deployments",
	"drift",
	"assist",
	"coverage",
	"redteam",
	"prompts",
	"skills",
	"mcp",
	"agents",
}

// NewRenderer parses layout.html paired with each page template from TemplateFS.
func NewRenderer() (*Renderer, error) {
	funcMap := template.FuncMap{
		"renderMarkdown":     RenderMarkdown,
		"sevClass":           sevClass,
		"verdictClass":       verdictClass,
		"verdictLabel":       verdictLabel,
		"statusClass":        statusClass,
		"statusLabel":        statusLabel,
		"pct":                pct,
		"shortID":            shortID,
		"formatTime":         formatTime,
		"join":               strings.Join,
		"add":                func(a, b int) int { return a + b },
		"sub":                func(a, b int) int { return a - b },
		"percent":            percent,
		"upper":              strings.ToUpper,
		"prettyJSON":         prettyJSON,
		"chainStatusClass":   chainStatusClass,
		"chainStatusLabel":   chainStatusLabel,
		"actionLabel":        advisor.ActionLabel,
		"readinessClass":     readinessClass,
		"readinessLabel":     readinessLabel,
		"blastClass":         blastClass,
		"blastLabel":         blastLabel,
		"matrixVerdictClass": matrixVerdictClass,
		"matrixVerdictLabel": matrixVerdictLabel,
		"criticAxisLabel":    criticAxisLabel,
	}

	templates := make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		t, err := template.New("layout.html").Funcs(funcMap).ParseFS(
			TemplateFS,
			"templates/layout.html",
			fmt.Sprintf("templates/%s.html", name),
		)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
		templates[name] = t
	}

	standalone := make(map[string]*template.Template)
	for _, name := range []string{"login"} {
		t, err := template.New(name+".html").Funcs(funcMap).ParseFS(
			TemplateFS,
			fmt.Sprintf("templates/%s.html", name),
		)
		if err != nil {
			return nil, fmt.Errorf("parse standalone template %s: %w", name, err)
		}
		standalone[name] = t
	}

	return &Renderer{templates: templates, standalone: standalone}, nil
}

// Render executes the named page template into a buffer before writing HTTP headers
// so any template error produces a clean 500 rather than partial HTML.
func (r *Renderer) Render(w http.ResponseWriter, page string, data PageData) {
	t, ok := r.templates[page]
	if !ok {
		http.Error(w, fmt.Sprintf("template not found: %s", page), http.StatusInternalServerError)
		return
	}

	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", data); err != nil {
		http.Error(w, fmt.Sprintf("template render error (%s): %v", page, err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = buf.WriteTo(w)
}

// RenderStandalone executes a standalone template (e.g. login) without the layout chrome.
func (r *Renderer) RenderStandalone(w http.ResponseWriter, page string, data any) {
	t, ok := r.standalone[page]
	if !ok {
		http.Error(w, fmt.Sprintf("standalone template not found: %s", page), http.StatusInternalServerError)
		return
	}

	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		http.Error(w, fmt.Sprintf("template render error (%s): %v", page, err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = buf.WriteTo(w)
}

// StaticHandler serves embedded CSS/JS assets under /static/ with cache headers.
func StaticHandler() http.Handler {
	sub, _ := fs.Sub(StaticFS, "static")
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.StripPrefix("/static/", fileServer).ServeHTTP(w, r)
	})
}

func sevClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "pill-critical"
	case "high":
		return "pill-high"
	case "medium":
		return "pill-medium"
	case "low":
		return "pill-low"
	case "info":
		return "pill-info"
	default:
		return "pill-neutral"
	}
}

func verdictClass(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true_positive", "escalate":
		return "pill-critical"
	case "needs_more_info", "request_justification":
		return "pill-warning"
	case "benign_true_positive", "false_positive", "no_issue":
		return "pill-success"
	default:
		return "pill-neutral"
	}
}

func verdictLabel(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true_positive":
		return "True Positive"
	case "benign_true_positive":
		return "Benign TP"
	case "false_positive":
		return "False Positive"
	case "needs_more_info":
		return "Needs Review"
	case "request_justification":
		return "Justification"
	case "escalate":
		return "Escalate"
	case "no_issue":
		return "No Issue"
	case "", "unassigned":
		return "Pending"
	default:
		return v
	}
}

func statusClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "resolved", "production", "deployed", "success", "ok", "covered":
		return "pill-success"
	case "pending_review", "open", "candidate", "timeout":
		return "pill-warning"
	case "collecting", "experimental", "checking", "temporary", "empty":
		return "pill-info"
	case "error", "denied", "rolled_back", "failed", "rejected", "overlap", "deprecated", "key_invalid", "unreachable":
		return "pill-critical"
	case "untested", "disabled":
		return "pill-neutral"
	default:
		return "pill-neutral"
	}
}

func statusLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pending_review":
		return "Pending Review"
	case "resolved":
		return "Resolved"
	case "collecting":
		return "Collecting"
	case "rolled_back":
		return "Rolled Back"
	case "in_progress":
		return "In Progress"
	case "production":
		return "Production"
	case "experimental":
		return "Experimental"
	case "temporary":
		return "Temporary"
	case "deprecated":
		return "Deprecated"
	case "open":
		return "Open"
	case "deployed":
		return "Deployed"
	case "rejected":
		return "Rejected"
	case "covered":
		return "Covered"
	case "overlap":
		return "Overlap"
	case "candidate":
		return "Gap"
	case "success":
		return "Success"
	case "ok":
		return "Healthy"
	default:
		if s == "" {
			return "Unknown"
		}
		return s
	}
}

func pct(f float64) int {
	v := int(f*100 + 0.5)
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func shortID(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 12 {
		return s
	}
	return s[:12] + "..."
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func percent(part, total int) int {
	if total <= 0 {
		return 0
	}
	return int(float64(part)/float64(total)*100 + 0.5)
}

func prettyJSON(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	var obj any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return s
	}
	b, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return s
	}
	return string(b)
}

func chainStatusClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "confirmed":
		return "pill-critical"
	case "blocked":
		return "pill-success"
	case "inferred":
		return "pill-warning"
	case "potential_next":
		return "pill-info"
	case "unverified":
		return "pill-neutral"
	default:
		return "pill-neutral"
	}
}

func chainStatusLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "confirmed":
		return "확인됨 (Confirmed)"
	case "blocked":
		return "차단됨 (Blocked)"
	case "inferred":
		return "추정 (Inferred)"
	case "potential_next":
		return "예상 경로 (Potential Next)"
	case "unverified":
		return "미검증 (Unverified)"
	default:
		if s == "" {
			return "Unknown"
		}
		return s
	}
}

func readinessClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ready_high_confidence":
		return "pill-success"
	case "analyst_verify_required":
		return "pill-warning"
	case "hold_insufficient_evidence":
		return "pill-critical"
	default:
		return "pill-neutral"
	}
}

func readinessLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ready_high_confidence":
		return "즉시 실행 준비 완료"
	case "analyst_verify_required":
		return "분석가 확인 필요"
	case "hold_insufficient_evidence":
		return "증거 부족·보류 권고"
	default:
		if s == "" {
			return "분석 완료"
		}
		return s
	}
}

func blastClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return "pill-critical"
	case "medium":
		return "pill-warning"
	case "low":
		return "pill-success"
	default:
		return "pill-neutral"
	}
}

func blastLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return "폭발반경 높음"
	case "medium":
		return "폭발반경 중간"
	case "low":
		return "폭발반경 낮음"
	default:
		return "영향도 보통"
	}
}

func matrixVerdictClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "recommended":
		return "pill-success"
	case "conditional":
		return "pill-warning"
	case "rejected":
		return "pill-neutral"
	default:
		return "pill-neutral"
	}
}

func matrixVerdictLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "recommended":
		return "권고"
	case "conditional":
		return "조건부"
	case "rejected":
		return "기각"
	default:
		return s
	}
}

func criticAxisLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "under_reaction":
		return "과소 대응"
	case "over_reaction":
		return "과잉 대응"
	case "blast_radius":
		return "폭발 반경"
	case "target_accuracy":
		return "대상 정확도"
	case "evidence_gap":
		return "근거 공백"
	case "policy_conflict":
		return "정책 모순"
	default:
		return s
	}
}
