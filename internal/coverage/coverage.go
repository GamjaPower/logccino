package coverage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"logccino/internal/dac/schema"
	"logccino/internal/splunk"
)

type CellStatus string

const (
	StatusCandidate CellStatus = "candidate" // 0 rules
	StatusCovered   CellStatus = "covered"   // 1 rule
	StatusOverlap   CellStatus = "overlap"   // 2+ rules
)

type MatrixCell struct {
	TechniqueID   string     `json:"technique_id"`
	TechniqueName string     `json:"technique_name"`
	Tactic        string     `json:"tactic"`
	RuleCount     int        `json:"rule_count"`
	RuleIDs       []string   `json:"rule_ids"`
	Status        CellStatus `json:"status"`
	EventCount    int        `json:"event_count,omitempty"`
	DataActive    bool       `json:"data_active,omitempty"`
}

type MatrixResult struct {
	Name  string       `json:"name"`
	Cells []MatrixCell `json:"cells"`
}

type Engine struct {
	rulesDir  string
	splunkCli *splunk.Client
}

func New(rulesDir string, cli *splunk.Client) *Engine {
	return &Engine{
		rulesDir:  rulesDir,
		splunkCli: cli,
	}
}

func (e *Engine) GenerateAll(ctx context.Context) (map[string]*MatrixResult, error) {
	// 1. 규칙 파일 로드
	rules, err := e.loadRules()
	if err != nil {
		return nil, err
	}

	attackRes := e.generateAttackMatrix(rules)
	insiderRes := e.generateInsiderMatrix(rules)
	logmonRes := e.generateLogMonMatrix(ctx, rules)

	return map[string]*MatrixResult{
		"attack":  attackRes,
		"insider": insiderRes,
		"logmon":  logmonRes,
	}, nil
}

func (e *Engine) loadRules() ([]*schema.Rule, error) {
	var rules []*schema.Rule
	dir := filepath.Join(e.rulesDir, "detections")
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || (!strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml")) {
			return nil
		}
		r, err := schema.LoadRule(path)
		if err == nil {
			rules = append(rules, r)
		}
		return nil
	})
	return rules, nil
}

func (e *Engine) generateAttackMatrix(rules []*schema.Rule) *MatrixResult {
	path := filepath.Join(e.rulesDir, "matrices", "attack_techniques.json")
	data, _ := os.ReadFile(path)
	var techList []struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Tactic string `json:"tactic"`
	}
	_ = json.Unmarshal(data, &techList)

	ruleTechMap := make(map[string][]string)
	for _, r := range rules {
		for _, t := range r.Mitre.Attack {
			ruleTechMap[t] = appendUnique(ruleTechMap[t], r.ID)
		}
	}

	var cells []MatrixCell
	for _, t := range techList {
		rIDs := ruleTechMap[t.ID]
		status := StatusCandidate
		if len(rIDs) == 1 {
			status = StatusCovered
		} else if len(rIDs) > 1 {
			status = StatusOverlap
		}
		cells = append(cells, MatrixCell{
			TechniqueID:   t.ID,
			TechniqueName: t.Name,
			Tactic:        t.Tactic,
			RuleCount:     len(rIDs),
			RuleIDs:       rIDs,
			Status:        status,
		})
	}

	return &MatrixResult{Name: "MITRE ATT&CK Matrix", Cells: cells}
}

func (e *Engine) generateInsiderMatrix(rules []*schema.Rule) *MatrixResult {
	path := filepath.Join(e.rulesDir, "matrices", "insider.yaml")
	data, _ := os.ReadFile(path)
	var insiderDoc struct {
		Name    string `yaml:"name"`
		Tactics []struct {
			ID         string `yaml:"id"`
			Name       string `yaml:"name"`
			Techniques []struct {
				ID   string `yaml:"id"`
				Name string `yaml:"name"`
			} `yaml:"techniques"`
		} `yaml:"tactics"`
	}
	_ = yaml.Unmarshal(data, &insiderDoc)

	ruleMap := make(map[string][]string)
	for _, r := range rules {
		hasExplicit := false
		inInsiderMatrix := strings.HasPrefix(strings.ToUpper(r.ID), "DET-DLP-")
		for _, m := range r.Matrices {
			if strings.HasPrefix(m, "IT-") {
				ruleMap[m] = appendUnique(ruleMap[m], r.ID)
				hasExplicit = true
			} else if strings.EqualFold(m, "insider") {
				inInsiderMatrix = true
			}
		}

		// 명시적 IT-* 코드가 없더라도 insider/DLP 규칙이면 ATT&CK 기법·데이터소스 기준으로 매핑
		if !hasExplicit && inInsiderMatrix {
			for _, itID := range inferInsiderTechniques(r) {
				ruleMap[itID] = appendUnique(ruleMap[itID], r.ID)
			}
		}
	}

	var cells []MatrixCell
	for _, tac := range insiderDoc.Tactics {
		for _, tech := range tac.Techniques {
			rIDs := ruleMap[tech.ID]
			status := StatusCandidate
			if len(rIDs) == 1 {
				status = StatusCovered
			} else if len(rIDs) > 1 {
				status = StatusOverlap
			}
			cells = append(cells, MatrixCell{
				TechniqueID:   tech.ID,
				TechniqueName: tech.Name,
				Tactic:        tac.Name,
				RuleCount:     len(rIDs),
				RuleIDs:       rIDs,
				Status:        status,
			})
		}
	}

	return &MatrixResult{Name: "Insider Threat Exfiltration Matrix", Cells: cells}
}

func inferInsiderTechniques(r *schema.Rule) []string {
	var matched []string
	for _, att := range r.Mitre.Attack {
		switch {
		case strings.HasPrefix(att, "T1567"):
			matched = appendUnique(matched, "IT-EXF-01")
		case strings.HasPrefix(att, "T1048"):
			matched = appendUnique(matched, "IT-EXF-03")
		case strings.HasPrefix(att, "T1052"):
			matched = appendUnique(matched, "IT-EXF-02")
		case strings.HasPrefix(att, "T1560"):
			matched = appendUnique(matched, "IT-STG-01")
		case strings.HasPrefix(att, "T1074"):
			matched = appendUnique(matched, "IT-STG-02")
		case strings.HasPrefix(att, "T1005"), strings.HasPrefix(att, "T1119"):
			matched = appendUnique(matched, "IT-COL-01")
		case strings.HasPrefix(att, "T1213"):
			matched = appendUnique(matched, "IT-COL-02")
		}
	}
	for _, ds := range r.DataSources {
		switch strings.ToLower(ds.Index) {
		case "dlp":
			matched = appendUnique(matched, "IT-EXF-01")
		case "proxy":
			matched = appendUnique(matched, "IT-EXF-03")
		}
	}
	return matched
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

func (e *Engine) generateLogMonMatrix(ctx context.Context, rules []*schema.Rule) *MatrixResult {
	indexes := []string{"waf", "edr", "fw", "svc", "dlp", "proxy", "ids"}
	indexRuleCount := make(map[string][]string)
	for _, r := range rules {
		for _, ds := range r.DataSources {
			indexRuleCount[ds.Index] = appendUnique(indexRuleCount[ds.Index], r.ID)
		}
	}

	// Splunk 실데이터 최근 24시간 유입 건수 조회 (타임아웃 시 렌더링 영향 없도록 무시)
	liveCounts := make(map[string]int)
	if e.splunkCli != nil {
		qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		spl := "| tstats count where index IN (waf,edr,fw,svc,dlp,proxy,ids) by index"
		if rows, err := e.splunkCli.Export(qCtx, spl, "-24h", "now", 20); err == nil {
			for _, row := range rows {
				idxName, _ := row["index"].(string)
				cnt := parseIntValue(row["count"])
				if idxName != "" && cnt > 0 {
					liveCounts[idxName] = cnt
				}
			}
		}
		cancel()
	}

	var cells []MatrixCell
	for _, idx := range indexes {
		rIDs := indexRuleCount[idx]
		status := StatusCandidate
		if len(rIDs) == 1 {
			status = StatusCovered
		} else if len(rIDs) > 1 {
			status = StatusOverlap
		}
		cnt := liveCounts[idx]
		cells = append(cells, MatrixCell{
			TechniqueID:   idx,
			TechniqueName: fmt.Sprintf("Index: %s", idx),
			Tactic:        "Log Source Coverage",
			RuleCount:     len(rIDs),
			RuleIDs:       rIDs,
			Status:        status,
			EventCount:    cnt,
			DataActive:    cnt > 0,
		})
	}
	return &MatrixResult{Name: "Log Monitoring Coverage", Cells: cells}
}

func parseIntValue(v any) int {
	switch val := v.(type) {
	case int:
		return val
	case int64:
		return int(val)
	case float64:
		return int(val)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(val))
		return n
	}
	return 0
}
