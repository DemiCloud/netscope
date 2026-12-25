# Project metadata
NAME    := netscope
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
OUI_URL := https://maclookup.app/downloads/json-database/get-db?version=latest

# Linker flags
DEV_LDFLAGS     := -X main.version=$(VERSION)
RELEASE_LDFLAGS := -s -w -X main.version=$(VERSION) $(if $(UPDATE_PUBKEY),-X github.com/demicloud/netscope/internal/update.TrustedKeyHex=$(UPDATE_PUBKEY))

# Writes a CycloneDX SBOM beside each release binary (same tool as DemiBase's release.mk)
CYCLONEDX := github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0

# Output naming convention: netscope_<os>_<arch>[.exe]
cli_out  = build/$(NAME)_$(1)_$(2)$(if $(filter windows,$(1)),.exe,)

.PHONY: help linux darwin windows bsd all test test-priv vet lint screenshots release clean

## ── Dev shortcuts ────────────────────────────────────────────────────────────

help: ## Show this help
	@echo "netscope $(VERSION)"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

## ── Platform targets (dev builds, unstripped) ────────────────────────────────

linux: fetch-oui ## Build unified binary for linux/amd64 (static; CLI+TUI+GUI) → build/
	mkdir -p build
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
		-tags "with_oui tui" -ldflags "$(DEV_LDFLAGS)" -o $(call cli_out,linux,amd64) ./cmd/netscope

darwin: fetch-oui ## Cross-compile unified binary for macOS arm64 + amd64 (CLI+TUI+GUI) → build/
	mkdir -p build
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build \
		-tags "with_oui tui" -ldflags "$(DEV_LDFLAGS)" -o $(call cli_out,darwin,arm64) ./cmd/netscope
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build \
		-tags "with_oui tui" -ldflags "$(DEV_LDFLAGS)" -o $(call cli_out,darwin,amd64) ./cmd/netscope

windows: gen-resources fetch-oui ## Cross-compile unified binary for windows/amd64 → build/
	mkdir -p build
	GOOS=windows GOARCH=amd64 go build \
		-tags "with_oui tui" -ldflags "$(DEV_LDFLAGS)" -o $(call cli_out,windows,amd64) ./cmd/netscope

fetch-oui: ## Download OUI JSON database and convert to compact binary for embedding
	@if [ ! -f internal/scan/oui.json ] || [ $$(wc -c < internal/scan/oui.json) -lt 1000 ]; then \
		echo "Fetching OUI database…"; \
		curl -fsSL --max-time 60 '$(OUI_URL)' -o internal/scan/oui.json \
			&& echo "OUI: $$(wc -c < internal/scan/oui.json) bytes" \
			|| (echo "OUI download failed — build will use stub (no vendor lookup)"; exit 1); \
	else \
		echo "OUI: using cached internal/scan/oui.json ($$(wc -c < internal/scan/oui.json) bytes)"; \
	fi
	@if [ ! -f internal/scan/oui.bin ] || [ internal/scan/oui.json -nt internal/scan/oui.bin ]; then \
		echo "OUI: converting JSON → compact binary…"; \
		python3 scripts/gen-oui-bin.py internal/scan/oui.json internal/scan/oui.bin; \
		gzip -kf internal/scan/oui.bin; \
		echo "OUI: embedded size $$(wc -c < internal/scan/oui.bin.gz) bytes (was $$(wc -c < internal/scan/oui.json) bytes JSON)"; \
	fi

gen-resources: ## Generate icon.ico + resource_windows_amd64.syso for GUI
	go run ./cmd/gen-ico/ -o cmd/netscope/icon.ico -png cmd/gui-dg/icon.png
	go run ./cmd/gen-rsrc/ -dir cmd/netscope

bsd: fetch-oui ## Cross-compile unified binary for freebsd/amd64 (OPNsense; CLI+TUI) → build/
	mkdir -p build
	GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build \
		-tags "with_oui tui" -ldflags "$(DEV_LDFLAGS)" -o $(call cli_out,freebsd,amd64) ./cmd/netscope

all: linux darwin windows bsd ## Build all platforms (static) → build/

## ── Tests ────────────────────────────────────────────────────────────────────

test: ## Run all tests
	go test ./...

test-priv: ## Run the privileged Linux tests in a throwaway network namespace (needs sudo)
	go test -c -o build/nsnetinfo ./internal/netinfo
	sudo env NETSCOPE_PRIV_TEST=1 unshare -n build/nsnetinfo -test.run Privileged -test.v

vet: ## Run go vet
	go vet ./...

lint: vet ## Run go vet and fail on unformatted files
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

screenshots: ## Regenerate the README screenshots in docs/img/ (made-up demo data)
	mkdir -p docs/img
	SHOTS_DIR=$(CURDIR)/docs/img go test ./cmd/gui-dg/ -run TestShots -count=1

## ── Release (stripped, trimpath, sha256 manifest) ───────────────────────────

release: clean fetch-oui ## Build all platforms stripped → dist/ + checksums.txt
	mkdir -p dist
	go mod tidy
	@set -e; \
	build_cli() { \
		os=$$1 arch=$$2; \
		ext=$$([ "$$os" = "windows" ] && echo ".exe" || echo ""); \
		out=dist/$(NAME)_$${os}_$${arch}$${ext}; \
		echo "  cli  $$os/$$arch → $$out"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath \
			-tags "with_oui tui" -ldflags "$(RELEASE_LDFLAGS)" -o $$out ./cmd/netscope; \
		go run $(CYCLONEDX) bin -json -licenses -noserial -version "$(VERSION)" \
			-output dist/$(NAME)_$${os}_$${arch}.cdx.json $$out; \
	}; \
	echo "==> Linux"; \
	build_cli linux amd64; \
	build_cli linux arm64; \
	echo "==> macOS"; \
	build_cli darwin arm64; \
	build_cli darwin amd64; \
	echo "==> Windows"; \
	build_cli windows amd64; \
	echo "==> FreeBSD (OPNsense)"; \
	build_cli freebsd amd64;
	@echo "==> Checksums"
	cd dist && sha256sum * > checksums.txt && cat checksums.txt
	@if [ -n "$(SIGN_KEY)" ]; then \
		echo "==> Signing checksums.txt (ed25519)"; \
		openssl pkeyutl -sign -rawin -inkey "$(SIGN_KEY)" $(if $(SIGN_PASSIN),-passin "$(SIGN_PASSIN)") -in dist/checksums.txt -out dist/checksums.txt.sig; \
	fi

clean: ## Remove build/ and dist/
	rm -rf build dist

refresh-oui: ## Force re-download of OUI database (ignores cached file)
	rm -f internal/scan/oui.json internal/scan/oui.bin internal/scan/oui.bin.gz
	$(MAKE) fetch-oui
