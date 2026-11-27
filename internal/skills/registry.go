package skills

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"logccino/internal/store"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,48}$`)

type Skill struct {
	ID           int       `json:"id"`
	Name         string    `json:"name"`
	Title        string    `json:"title"`
	Description  string    `json:"description"`
	Category     string    `json:"category"`
	Instructions string    `json:"instructions"`
	Tags         string    `json:"tags"`
	Version      string    `json:"version"`
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Registry struct {
	store *store.Store
}

func NewRegistry(st *store.Store) *Registry {
	return &Registry{store: st}
}

func ValidateSlug(name string) error {
	if !slugRegex.MatchString(name) {
		return fmt.Errorf("invalid skill slug %q: must match ^[a-z0-9][a-z0-9_-]{1,48}$", name)
	}
	return nil
}

// SeedDefaults inserts built-in SOC analysis skills idempotently.
func (r *Registry) SeedDefaults() error {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil
	}
	defaults := []Skill{
		{
			Name:        "dlp-exfil-playbook",
			Title:       "DLP 정보유출 정/오탐 판별 플레이북",
			Description: "DLP·프록시·EDR 로그와 도메인/자산 정책을 교차 검증하여 정보유출 여부를 판별하는 절차",
			Category:    "triage",
			Tags:        "dlp,exfiltration,proxy,edr",
			Version:     "v1",
			Enabled:     true,
			Instructions: `1. 목적지 도메인(destination_domain)을 domain_policy 및 중앙 dlp_policy와 대조하여 prohibited / request_justification / approved 여부를 구분하라.
2. 전송 용량(bytes_out)이 1MB 이상이면서 zip/7z/rar 압축 또는 PowerShell 실행 이력이 EDR에 동시 존재하면 True Positive 가중치를 높여라.
3. 사용자가 홍보/마케팅/디자인 직군이고 승인된 SaaS 또는 허용 도메인으로 업로드한 경우 benign_true_positive 가능성을 검토하되, 증적 ID(E1~En)로 확인된 사실만 인용하라.
4. 조회 오류가 있는 증거는 절대 "로그 없음"으로 단정하지 말고 needs_more_info로 유지하라.`,
		},
		{
			Name:        "waf-scanner-playbook",
			Title:       "WAF 민감 경로 스캐닝 분석 플레이북",
			Description: "외부 IP의 민감 경로(.env, .git, aws credentials 등) 탐색과 실제 서비스(svc) 도달 여부를 교차 확인",
			Category:    "triage",
			Tags:        "waf,scanner,svc,triage",
			Version:     "v1",
			Enabled:     true,
			Instructions: `1. 단일 User-Agent만으로 악성으로 단정하지 말고 dc(uri_path) >= 2 이상의 민감 경로 탐색 여부를 확인하라.
2. index=svc에서 동일 src_ip의 HTTP 2xx(200~299) 응답 도달 기록이 있으면 즉시 True Positive 및 block_ip / escalate를 제안하라.
3. asset_inventory 또는 예외 스캐너 대역에 등록된 사내 점검 IP인지 반드시 대조하라.`,
		},
		{
			Name:        "spl-rule-hardening",
			Title:       "Splunk DaC 탐지 규칙 고도화 가이드",
			Description: "AI Rule Maker 및 리뷰 단계에서 오탐 감소와 탐지 우회 방지를 위한 SPL 작성 지침",
			Category:    "rulemaker",
			Tags:        "splunk,dac,rulemaker,spl",
			Version:     "v1",
			Enabled:     true,
			Instructions: `1. 반드시 Source Profile에 존재하는 인덱스 및 필드명만 사용하라.
2. stats/by 절에 entity_fields(src_ip, user 등)를 보존하여 alert_contract가 entity_value를 추출할 수 있게 하라.
3. 문자열 비교 시 대소문자 우회나 와일드카드 남용을 피하고, 임계치(where count>=N 또는 dc(...)>=N)를 명시해 오탐을 억제하라.
4. schedule.cron은 정확히 5필드 cron 문자열, tests.positive/negative는 문자열("") 형식을 준수하라.`,
		},
		{
			Name:        "cmd-deobfuscation-analysis",
			Title:       "난독화 명령줄 행위 분석 가이드",
			Description: "디코딩된 PowerShell/Shell 명령줄에서 C2 다운로드·권한 우회·지속성 행위를 [확인]/[추정]/[미확인] 규격으로 해석",
			Category:    "assist",
			Tags:        "powershell,edr,deobfuscation,assist",
			Version:     "v1",
			Enabled:     true,
			Instructions: `1. 디코딩된 페이로드에 IEX, DownloadString, Invoke-WebRequest, Hidden, Bypass, certutil 등 실행 토큰이 명시된 경우 [확인]으로 기술하라.
2. 외부 URL/도메인 목적과 공격 의도는 추가 네트워크/DNS 로그가 없다면 [추정] 또는 [미확인]으로 구분하라.
3. 마스킹된 토큰(USER_1, HOST_1 등)은 임의로 추측하거나 변경하지 말고 그대로 유지하라.`,
		},
	}

	for _, sk := range defaults {
		_, err := r.store.DB().Exec(`
			INSERT OR IGNORE INTO skills (name, title, description, category, instructions, tags, version, enabled, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`, sk.Name, sk.Title, sk.Description, sk.Category, sk.Instructions, sk.Tags, sk.Version, sk.Enabled)
		if err != nil {
			return fmt.Errorf("seed skill %s: %w", sk.Name, err)
		}
	}
	return nil
}

func (r *Registry) List(onlyEnabled bool) ([]Skill, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, nil
	}
	q := `SELECT id, name, title, description, category, instructions, tags, version, enabled, created_at, updated_at FROM skills`
	if onlyEnabled {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY id ASC`

	rows, err := r.store.DB().Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Skill, 0)
	for rows.Next() {
		var sk Skill
		if err := rows.Scan(&sk.ID, &sk.Name, &sk.Title, &sk.Description, &sk.Category, &sk.Instructions, &sk.Tags, &sk.Version, &sk.Enabled, &sk.CreatedAt, &sk.UpdatedAt); err == nil {
			out = append(out, sk)
		}
	}
	return out, nil
}

func (r *Registry) GetByName(name string) (*Skill, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, fmt.Errorf("skill store not initialized")
	}
	var sk Skill
	err := r.store.DB().QueryRow(`
		SELECT id, name, title, description, category, instructions, tags, version, enabled, created_at, updated_at
		FROM skills WHERE name = ?
	`, strings.TrimSpace(name)).Scan(
		&sk.ID, &sk.Name, &sk.Title, &sk.Description, &sk.Category, &sk.Instructions, &sk.Tags, &sk.Version, &sk.Enabled, &sk.CreatedAt, &sk.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &sk, nil
}

func (r *Registry) GetByID(id int) (*Skill, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, fmt.Errorf("skill store not initialized")
	}
	var sk Skill
	err := r.store.DB().QueryRow(`
		SELECT id, name, title, description, category, instructions, tags, version, enabled, created_at, updated_at
		FROM skills WHERE id = ?
	`, id).Scan(
		&sk.ID, &sk.Name, &sk.Title, &sk.Description, &sk.Category, &sk.Instructions, &sk.Tags, &sk.Version, &sk.Enabled, &sk.CreatedAt, &sk.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &sk, nil
}

func (r *Registry) Create(sk Skill) (*Skill, error) {
	sk.Name = strings.TrimSpace(strings.ToLower(sk.Name))
	sk.Title = strings.TrimSpace(sk.Title)
	sk.Description = strings.TrimSpace(sk.Description)
	sk.Instructions = strings.TrimSpace(sk.Instructions)
	sk.Category = strings.TrimSpace(sk.Category)
	sk.Tags = strings.TrimSpace(sk.Tags)
	sk.Version = strings.TrimSpace(sk.Version)

	if err := ValidateSlug(sk.Name); err != nil {
		return nil, err
	}
	if sk.Title == "" || sk.Description == "" || sk.Instructions == "" {
		return nil, fmt.Errorf("title, description, and instructions are required")
	}
	if sk.Category == "" {
		sk.Category = "general"
	}
	if sk.Version == "" {
		sk.Version = "v1"
	}

	res, err := r.store.DB().Exec(`
		INSERT INTO skills (name, title, description, category, instructions, tags, version, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
	`, sk.Name, sk.Title, sk.Description, sk.Category, sk.Instructions, sk.Tags, sk.Version, sk.Enabled)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return r.GetByID(int(id))
}

func (r *Registry) Update(sk Skill) error {
	if sk.ID <= 0 {
		return fmt.Errorf("invalid skill id")
	}
	if strings.TrimSpace(sk.Title) == "" || strings.TrimSpace(sk.Instructions) == "" {
		return fmt.Errorf("title and instructions are required")
	}
	_, err := r.store.DB().Exec(`
		UPDATE skills SET title = ?, description = ?, category = ?, instructions = ?, tags = ?, version = ?, enabled = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, strings.TrimSpace(sk.Title), strings.TrimSpace(sk.Description), strings.TrimSpace(sk.Category), strings.TrimSpace(sk.Instructions), strings.TrimSpace(sk.Tags), strings.TrimSpace(sk.Version), sk.Enabled, sk.ID)
	return err
}

func (r *Registry) Toggle(id int, enabled bool) error {
	_, err := r.store.DB().Exec(`UPDATE skills SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, enabled, id)
	return err
}

func (r *Registry) Delete(id int) error {
	_, err := r.store.DB().Exec(`DELETE FROM skills WHERE id = ?`, id)
	return err
}

func (r *Registry) CatalogSummary() string {
	list, err := r.List(true)
	if err != nil || len(list) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, sk := range list {
		sb.WriteString(fmt.Sprintf("- `%s` (%s): %s\n", sk.Name, sk.Category, sk.Description))
	}
	return sb.String()
}
