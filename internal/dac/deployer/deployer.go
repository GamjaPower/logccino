package deployer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"logccino/internal/dac/compiler"
	"logccino/internal/dac/schema"
	"logccino/internal/dac/validator"
	"logccino/internal/splunk"
	"logccino/internal/store"
)

type DeployResult struct {
	DeploymentID string   `json:"deployment_id"`
	Status       string   `json:"status"` // success, rolled_back, failed
	RulesCount   int      `json:"rules_count"`
	Deployed     []string `json:"deployed"`
	Logs         []string `json:"logs"`
	Error        string   `json:"error,omitempty"`
}

type Deployer struct {
	splunkCli *splunk.Client
	validator *validator.Validator
	store     *store.Store
	app       string
}

func New(cli *splunk.Client, v *validator.Validator, st *store.Store, app string) *Deployer {
	if app == "" {
		app = "siem_agent"
	}
	return &Deployer{
		splunkCli: cli,
		validator: v,
		store:     st,
		app:       app,
	}
}

func generateID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("dep-%s-%s", time.Now().Format("20060102150405"), hex.EncodeToString(b))
}

func isRuleInactiveOrExpired(r *schema.Rule, now time.Time) (bool, string) {
	if strings.EqualFold(strings.TrimSpace(r.Status), "deprecated") {
		return true, "deprecated"
	}
	if r.ExpiresAt != nil {
		raw := strings.TrimSpace(*r.ExpiresAt)
		if raw != "" && !strings.EqualFold(raw, "null") {
			for _, layout := range []string{time.RFC3339, "2006-01-02"} {
				if exp, err := time.Parse(layout, raw); err == nil {
					if layout == "2006-01-02" {
						exp = exp.Add(24 * time.Hour)
					}
					if now.After(exp) {
						return true, fmt.Sprintf("expired at %s", raw)
					}
					break
				}
			}
		}
	}
	return false, ""
}

func (d *Deployer) Deploy(ctx context.Context, rulesDir, buildDir, user string) (*DeployResult, error) {
	depID := generateID()
	res := &DeployResult{
		DeploymentID: depID,
		Status:       "in_progress",
	}

	// 1. 규칙 파일 수집
	var rules []*schema.Rule
	var expiredOrDeprecated []*schema.Rule
	var compiledList []*compiler.CompiledRule

	err := filepath.Walk(rulesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !filepath.HasPrefix(filepath.Ext(path), ".yaml") && !filepath.HasPrefix(filepath.Ext(path), ".yml") {
			return nil
		}
		if !strings.HasPrefix(filepath.Base(path), "DET-") {
			return nil
		}
		r, err := schema.LoadRule(path)
		if err != nil {
			return err
		}
		if inactive, reason := isRuleInactiveOrExpired(r, time.Now().UTC()); inactive {
			res.Logs = append(res.Logs, fmt.Sprintf("Skipping %s (%s); will ensure saved search is removed.", r.ID, reason))
			expiredOrDeprecated = append(expiredOrDeprecated, r)
			return nil
		}
		rules = append(rules, r)
		return nil
	})
	if err != nil {
		res.Status = "failed"
		res.Error = fmt.Sprintf("failed to scan rules: %v", err)
		return res, err
	}

	res.Logs = append(res.Logs, fmt.Sprintf("Found %d active detection rules to deploy.", len(rules)))

	// 2. 검증 및 컴파일 (Validation & Compile)
	for _, r := range rules {
		vRes, err := d.validator.Validate(ctx, r, false)
		if err != nil {
			res.Status = "failed"
			res.Error = fmt.Sprintf("validator execution error for %s: %v", r.ID, err)
			return res, err
		}
		if !vRes.Valid {
			res.Status = "failed"
			res.Error = fmt.Sprintf("rule %s failed validation: %v", r.ID, vRes.Errors)
			return res, fmt.Errorf("%s", res.Error)
		}
		cr, err := compiler.Compile(r)
		if err != nil {
			res.Status = "failed"
			res.Error = fmt.Sprintf("compilation failed for %s: %v", r.ID, err)
			return res, err
		}
		compiledList = append(compiledList, cr)
		_, _ = compiler.SaveCompiled(buildDir, cr)
	}

	// 만료·비활성 규칙의 이전 컴파일 산출물 및 Splunk Saved Search 정리
	for _, r := range expiredOrDeprecated {
		staleCompiled := filepath.Join(buildDir, r.ID+".json")
		_ = os.Remove(staleCompiled)
		staleName := fmt.Sprintf("DAC - %s - %s", r.ID, r.Name)
		_ = d.splunkCli.DeleteSavedSearch(ctx, d.app, staleName)
	}

	// 3. 현재 배포 형상 백업 (Backup Current State)
	res.Logs = append(res.Logs, "Backing up existing Splunk saved search configurations...")
	existingSearches, err := d.splunkCli.ListSavedSearches(ctx, d.app)
	if err != nil {
		res.Logs = append(res.Logs, fmt.Sprintf("Warning: could not list existing searches: %v", err))
	}
	backupBytes, _ := json.Marshal(existingSearches)

	existingMap := make(map[string]map[string]any)
	for _, entry := range existingSearches {
		if name, ok := entry["name"].(string); ok && name != "" {
			if content, ok := entry["content"].(map[string]any); ok {
				existingMap[name] = content
			}
		}
	}

	// 4. 적용 (Apply via Splunk REST)
	var deployedNames []string
	var touchedNames []string
	var rollbackNeeded bool
	var applyError error

	for _, cr := range compiledList {
		res.Logs = append(res.Logs, fmt.Sprintf("Applying saved search: %s", cr.Name))
		touchedNames = append(touchedNames, cr.Name)
		// 기존 것이 있으면 덮어쓰기 위해 먼저 삭제 시도 (멱등성 확보)
		_ = d.splunkCli.DeleteSavedSearch(ctx, d.app, cr.Name)
		if err := d.splunkCli.CreateSavedSearch(ctx, d.app, cr.SavedSearch); err != nil {
			rollbackNeeded = true
			applyError = fmt.Errorf("failed to apply %s: %w", cr.Name, err)
			res.Logs = append(res.Logs, fmt.Sprintf("ERROR applying %s: %v", cr.Name, err))
			break
		}
		deployedNames = append(deployedNames, cr.Name)
	}

	// 5. 사후 검증 (Post-verification)
	if !rollbackNeeded {
		searches, err := d.splunkCli.ListSavedSearches(ctx, d.app)
		if err != nil {
			rollbackNeeded = true
			applyError = fmt.Errorf("post-verification search list failed: %w", err)
		} else {
			remoteNames := make(map[string]bool, len(searches))
			for _, entry := range searches {
				if entryName, ok := entry["name"].(string); ok {
					remoteNames[entryName] = true
				}
			}
			for _, name := range deployedNames {
				if !remoteNames[name] {
					rollbackNeeded = true
					applyError = fmt.Errorf("post-verification failed: saved search '%s' not found after deployment", name)
					break
				}
			}
		}
	}

	// 6. 실패 시 자동 롤백 (Automatic Rollback + 이전 백업 복원)
	commitHash := resolveGitCommit(rulesDir)
	if rollbackNeeded {
		res.Logs = append(res.Logs, fmt.Sprintf("Deployment failed (%v). Initiating automatic rollback...", applyError))
		for _, name := range touchedNames {
			_ = d.splunkCli.DeleteSavedSearch(ctx, d.app, name)
			if prevContent, existed := existingMap[name]; existed {
				restored := savedSearchFromRemote(name, prevContent)
				if restoreErr := d.splunkCli.CreateSavedSearch(ctx, d.app, restored); restoreErr != nil {
					res.Logs = append(res.Logs, fmt.Sprintf("Rollback restore warning for %s: %v", name, restoreErr))
				} else {
					res.Logs = append(res.Logs, fmt.Sprintf("Restored previous saved search: %s", name))
				}
			}
		}
		res.Status = "rolled_back"
		res.Error = applyError.Error()
		d.recordDeployment(depID, commitHash, len(rules), "rolled_back", string(backupBytes), user, res.Logs)
		return res, applyError
	}

	res.Status = "success"
	res.RulesCount = len(rules)
	res.Deployed = deployedNames
	res.Logs = append(res.Logs, fmt.Sprintf("Successfully deployed %d rules (commit: %s).", len(rules), commitHash))

	d.recordDeployment(depID, commitHash, len(rules), "success", string(backupBytes), user, res.Logs)
	return res, nil
}

func savedSearchFromRemote(name string, content map[string]any) splunk.SavedSearchParam {
	getStr := func(k string) string {
		if v, ok := content[k]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	isSched := true
	if rawSched, ok := content["is_scheduled"]; ok {
		switch v := rawSched.(type) {
		case bool:
			isSched = v
		case string:
			isSched = v == "1" || strings.EqualFold(v, "true")
		case float64:
			isSched = v != 0
		}
	}
	actions := make(map[string]string)
	for _, key := range []string{
		"action.summary_index",
		"action.summary_index._name",
		"alert_type",
		"alert_comparator",
		"alert_threshold",
		"alert.suppress",
		"alert.suppress.period",
		"alert.suppress.fields",
	} {
		if v := getStr(key); v != "" {
			actions[key] = v
		}
	}
	return splunk.SavedSearchParam{
		Name:        name,
		Search:      getStr("search"),
		Cron:        getStr("cron_schedule"),
		Earliest:    getStr("dispatch.earliest_time"),
		Latest:      getStr("dispatch.latest_time"),
		IsScheduled: isSched,
		Description: getStr("description"),
		Actions:     actions,
	}
}

func resolveGitCommit(rulesDir string) string {
	for _, dir := range []string{rulesDir, filepath.Dir(rulesDir)} {
		if dir == "" {
			continue
		}
		out, err := exec.Command("git", "-C", dir, "rev-parse", "--short", "HEAD").Output()
		if err == nil {
			if sha := strings.TrimSpace(string(out)); sha != "" {
				return sha
			}
		}
	}
	return "local-git"
}

func (d *Deployer) recordDeployment(id, commitHash string, count int, status, backup, user string, logs []string) {
	if d.store == nil {
		return
	}
	if commitHash == "" {
		commitHash = "local-git"
	}
	logsJSON, _ := json.Marshal(logs)
	_, _ = d.store.DB().Exec(`
		INSERT INTO deployments (deployment_id, commit_hash, rules_count, status, backup_json, logs, deployed_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, id, commitHash, count, status, backup, string(logsJSON), user, time.Now())
}
