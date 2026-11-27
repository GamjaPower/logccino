.PHONY: all preflight up down restart verify test build release release-publish clean

SHELL := /bin/bash
GO ?= go
VERSION ?= $(shell tr -d ' \t\r\n' < VERSION 2>/dev/null || echo v1.0.0)
RELEASE_TARGETS ?= linux/amd64 linux/arm64 darwin/arm64 windows/amd64
RELEASE_CMDS := server dacctl loggen loaddata eval

all: build

preflight:
	@echo "==> [Preflight] 1. 포트 점유 여부 점검 (5090, 8000, 8088, 8089, 9997)..."
	@OCCUPIED=0; \
	for port in 5090 8000 8088 8089 9997; do \
		if ss -ltn | grep -E "[:.]$$port\b" >/dev/null 2>&1; then \
			echo "ERROR: 포트 $$port 가 이미 호스트에서 점유 중입니다."; \
			ss -lptn "sport = :$$port" 2>/dev/null || true; \
			OCCUPIED=1; \
		fi \
	done; \
	if [ $$OCCUPIED -ne 0 ]; then \
		echo "ERROR: 포트 충돌로 인해 기동을 중단합니다. 점유 중인 프로세스를 확인하세요."; \
		exit 1; \
	fi; \
	echo "==> [Preflight] 포트 점유 없음 확인 완료."
	@echo "==> [Preflight] 2. SPLUNK_PASSWORD 강도 점검..."
	@if [ -f .env ]; then \
		PASS=$$(grep -E '^SPLUNK_PASSWORD=' .env | cut -d= -f2- | sed 's/^[ \t"'\''"]*//;s/[ \t"'\''"]*$$//'); \
		if [ -z "$$PASS" ] || [ $${#PASS} -lt 8 ]; then \
			echo "ERROR: SPLUNK_PASSWORD 가 비어 있거나 8자 미만입니다. 최소 8자 이상이어야 합니다."; \
			exit 1; \
		elif [ $${#PASS} -lt 12 ]; then \
			echo "WARN: SPLUNK_PASSWORD 가 12자 미만($${#PASS}자)입니다. 외부 공개 환경에서는 12자 이상을 권장합니다."; \
		else \
			echo "==> [Preflight] SPLUNK_PASSWORD 검증 완료 (길이: $${#PASS}자)."; \
		fi; \
	else \
		echo "WARN: .env 파일이 없습니다. 기본 템플릿 검사만 통과합니다."; \
	fi

up: preflight
	@echo "==> Docker Compose 서비스 기동..."
	docker compose up -d

down:
	@echo "==> Docker Compose 서비스 종료..."
	docker compose down

restart: down up

build:
	@echo "==> 바이너리 빌드..."
	@mkdir -p bin
	$(GO) build -v -o bin/server ./cmd/server
	$(GO) build -v -o bin/dacctl ./cmd/dacctl
	$(GO) build -v -o bin/loggen ./cmd/loggen
	$(GO) build -v -o bin/loaddata ./cmd/loaddata
	$(GO) build -v -o bin/eval ./cmd/eval

verify:
	@echo "==> 코드 포맷팅 검사 (gofmt)..."
	@UNFORMATTED=$$($(GO)fmt -l cmd internal); \
	if [ -n "$$UNFORMATTED" ]; then \
		echo "ERROR: 포맷팅이 맞지 않는 파일이 있습니다:"; \
		echo "$$UNFORMATTED"; \
		exit 1; \
	fi
	@echo "==> 정적 분석 (go vet)..."
	$(GO) vet ./cmd/... ./internal/...
	@echo "==> 단위 테스트 (go test)..."
	$(GO) test -v ./cmd/... ./internal/...
	@echo "==> Docker Compose 헬스체크..."
	@if docker compose ps 2>/dev/null | grep -q "splunk"; then \
		docker compose ps; \
	fi

test:
	$(GO) test -v ./cmd/... ./internal/...

release:
	@echo "==> [Release] $(VERSION) 아티팩트 빌드 시작..."
	@rm -rf dist && mkdir -p dist
	@for target in $(RELEASE_TARGETS); do \
		os=$${target%/*}; \
		arch=$${target#*/}; \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		pkg="logccino_$(VERSION)_$${os}_$${arch}"; \
		stage="dist/$${pkg}"; \
		echo "--> 빌드: $${os}/$${arch} ($${pkg})"; \
		mkdir -p "$${stage}/bin"; \
		for c in $(RELEASE_CMDS); do \
			CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build -trimpath -ldflags="-s -w" -o "$${stage}/bin/$${c}$${ext}" "./cmd/$${c}" || exit 1; \
		done; \
		cp -r prompts "$${stage}/prompts"; \
		tar --exclude='rules/build' --exclude='splunk/apps/*/local' --exclude='splunk/apps/*/metadata/local.meta' --exclude='*.tmp' -cf - rules splunk | tar -xf - -C "$${stage}"; \
		cp VERSION docker-compose.yml Dockerfile .env.example Makefile README.md CHANGELOG.md "$${stage}/"; \
		if [ "$$os" = "windows" ]; then \
			(cd dist && zip -rq "$${pkg}.zip" "$${pkg}") || exit 1; \
		else \
			tar -czf "dist/$${pkg}.tar.gz" -C dist "$${pkg}" || exit 1; \
		fi; \
		rm -rf "$${stage}"; \
	done
	@(cd dist && sha256sum logccino_$(VERSION)_*.tar.gz logccino_$(VERSION)_*.zip > checksums.txt)
	@echo "==> [Release] 체크섬 생성 완료:"
	@cat dist/checksums.txt

release-publish:
	@set -euo pipefail; \
	ver="$(VERSION)"; \
	for tool in git curl jq sha256sum; do \
		command -v "$$tool" >/dev/null 2>&1 || { echo "ERROR: $$tool 명령을 찾을 수 없습니다." >&2; exit 1; }; \
	done; \
	if ! [[ "$$ver" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$ ]]; then \
		echo "ERROR: 유효하지 않은 VERSION ('$$ver') 입니다. 예: v1.0.0" >&2; \
		exit 1; \
	fi; \
	if [ -n "$$(git status --porcelain)" ]; then \
		echo "ERROR: 커밋되지 않은 변경 사항이 있습니다. 먼저 변경 사항을 정리하세요." >&2; \
		exit 1; \
	fi; \
	if git rev-parse -q --verify "refs/tags/$${ver}" >/dev/null 2>&1 || \
	   [ -n "$$(git ls-remote --tags origin "refs/tags/$${ver}" 2>/dev/null)" ]; then \
		echo "==> [Release] 태그 $${ver} 이(가) 이미 존재합니다. VERSION 파일을 새 버전으로 변경 후 다시 실행하세요."; \
		exit 0; \
	fi; \
	remote_url=$$(git remote get-url origin); \
	repo=$$(printf '%s' "$$remote_url" | sed -E 's#^https?://([^@]+@)?github\.com/##; s#^git@github\.com:##; s#\.git$$##'); \
	token="$${GITHUB_TOKEN:-$${GH_TOKEN:-}}"; \
	if [ -z "$$token" ]; then \
		token=$$(printf "protocol=https\nhost=github.com\npath=%s.git\n\n" "$$repo" | git credential fill | awk -F= '/^password=/{print $$2}'); \
	fi; \
	if [ -z "$$token" ]; then \
		echo "ERROR: GitHub 토큰(GITHUB_TOKEN/GH_TOKEN 또는 git credential)을 찾을 수 없습니다." >&2; \
		exit 1; \
	fi; \
	rel_check=$$(printf 'header = "Authorization: Bearer %s"\n' "$$token" | \
		curl -sS -K - -o /dev/null -w "%{http_code}" \
		-H "Accept: application/vnd.github+json" \
		"https://api.github.com/repos/$${repo}/releases/tags/$${ver}"); \
	if [ "$$rel_check" = "200" ]; then \
		echo "==> [Release] GitHub 릴리즈 $${ver} 이(가) 이미 존재합니다. VERSION 파일을 새 버전으로 변경 후 다시 실행하세요."; \
		exit 0; \
	fi; \
	$(MAKE) verify; \
	$(MAKE) release VERSION="$${ver}"; \
	(cd dist && sha256sum -c checksums.txt); \
	for f in dist/*.tar.gz; do \
		[ -e "$$f" ] || continue; \
		if tar -tzf "$$f" | grep -qE '(^|/)\.env$$|(^|/)data/|\.db$$|rules/build/|\.git/|/local/|local\.meta'; then \
			echo "ERROR: 금지된 파일이 아카이브에 포함되었습니다: $$f" >&2; exit 1; \
		fi; \
	done; \
	for f in dist/*.zip; do \
		[ -e "$$f" ] || continue; \
		if unzip -l "$$f" | grep -qE '(^|/)\.env($$| )|(^|/)data/|\.db$$|rules/build/|\.git/|/local/|local\.meta'; then \
			echo "ERROR: 금지된 파일이 아카이브에 포함되었습니다: $$f" >&2; exit 1; \
		fi; \
	done; \
	git tag -a "$${ver}" -m "Release $${ver}"; \
	git push origin "$${ver}"; \
	notes=$$(awk -v ver="$${ver}" 'index($$0, "## [" ver "]") == 1 { in_sec=1; print; next } in_sec && /^## \[/ { exit } in_sec { print }' CHANGELOG.md 2>/dev/null || true); \
	if [ -z "$$notes" ]; then notes="Logccino $${ver} 정식 릴리즈"; fi; \
	branch=$$(git rev-parse --abbrev-ref HEAD); \
	payload=$$(jq -n --arg tag "$${ver}" --arg target "$${branch}" --arg name "Logccino $${ver}" --arg body "$$notes" \
		'{tag_name: $$tag, target_commitish: $$target, name: $$name, body: $$body, draft: false, prerelease: false}'); \
	resp=$$(printf 'header = "Authorization: Bearer %s"\n' "$$token" | \
		curl -sS -K - -w "\n%{http_code}" -X POST \
		-H "Accept: application/vnd.github+json" -H "Content-Type: application/json" \
		-d "$$payload" "https://api.github.com/repos/$${repo}/releases"); \
	code=$$(printf '%s' "$$resp" | tail -n1); \
	json_body=$$(printf '%s' "$$resp" | sed '$$d'); \
	if [ "$$code" != "201" ]; then \
		echo "ERROR: GitHub 릴리즈 생성 실패 (HTTP $$code)" >&2; \
		printf '%s\n' "$$json_body" >&2; exit 1; \
	fi; \
	rel_id=$$(printf '%s' "$$json_body" | jq -r '.id'); \
	html_url=$$(printf '%s' "$$json_body" | jq -r '.html_url'); \
	for asset in dist/logccino_$${ver}_*.tar.gz dist/logccino_$${ver}_*.zip dist/checksums.txt; do \
		[ -e "$$asset" ] || continue; \
		fname=$$(basename "$$asset"); \
		case "$$fname" in *.tar.gz) ctype="application/gzip" ;; *.zip) ctype="application/zip" ;; *.txt) ctype="text/plain" ;; *) ctype="application/octet-stream" ;; esac; \
		up_code=$$(printf 'header = "Authorization: Bearer %s"\n' "$$token" | \
			curl -sS -K - -o /dev/null -w "%{http_code}" -X POST \
			-H "Accept: application/vnd.github+json" -H "Content-Type: $${ctype}" \
			--data-binary "@$${asset}" \
			"https://uploads.github.com/repos/$${repo}/releases/$${rel_id}/assets?name=$${fname}"); \
		if [ "$$up_code" != "201" ]; then \
			echo "ERROR: 에셋 업로드 실패: $$fname (HTTP $$up_code)" >&2; exit 1; \
		fi; \
		echo "--> 업로드 완료: $$fname (HTTP $$up_code)"; \
	done; \
	echo "==> [Release] 게시 완료: $$html_url"

clean:
	rm -rf bin/ build/ dist/ data/*.db
