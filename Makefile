# Jalon — build et cross-compilation (CGO désactivé : binaires statiques).
# Même socle qu'Arpent et Aplomb.

BINARY   := jalon
PKG      := ./cmd/jalon
DIST     := dist
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
GOFLAGS  := -trimpath
PLATFORMS := windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
# Fenêtre native Wails (WebView2) : Windows uniquement, sans CGO ; Wails exige
# ces balises, sans elles l'exe se replie sur l'interface web.
WINTAGS  := desktop,production

export CGO_ENABLED := 0

.PHONY: all build test vet fmt fmt-check build-all windows clean frontend winres mock $(PLATFORMS)

all: fmt-check vet test build-all

## build : binaire pour la machine courante dans dist/
build:
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY) $(PKG)

test:
	CGO_ENABLED=1 go test -race ./...

vet:
	go vet ./...
	GOOS=windows go vet -tags $(WINTAGS) ./...
	GOOS=darwin go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "Fichiers non formatés :"; echo "$$out"; exit 1; fi

## windows : cible prioritaire (windows/amd64)
windows: windows/amd64

build-all: $(PLATFORMS)

$(PLATFORMS): frontend winres
	$(eval OS := $(word 1,$(subst /, ,$@)))
	$(eval ARCH := $(word 2,$(subst /, ,$@)))
	GOOS=$(OS) GOARCH=$(ARCH) go build $(GOFLAGS) $(if $(filter windows,$(OS)),-tags $(WINTAGS),) -ldflags "$(LDFLAGS)" \
		-o $(DIST)/$(BINARY)-$(OS)-$(ARCH)$(if $(filter windows,$(OS)),.exe,) $(PKG)

## frontend : interface graphique (Svelte) compilée dans frontend/dist, embarquée dans l'exe Windows
FRONT_SRC := $(shell find frontend/src -type f -not -path '*/mock/catalog.*') frontend/index.html frontend/package.json

frontend/node_modules/.package-lock.json: frontend/package-lock.json
	cd frontend && npm ci --no-audit --no-fund

frontend/dist/index.html: frontend/node_modules/.package-lock.json $(FRONT_SRC) assets/i18n/fr.json assets/i18n/en.json
	go run ./tools/guimock
	cd frontend && npm run check && npm run build

frontend: frontend/dist/index.html

## winres : icône, manifeste et version de l'exe (cmd/jalon/rsrc_windows_*.syso)
winres:
	go run ./tools/winres -version $(VERSION)

## mock : catalogues du mode démonstration (« cd frontend && npm run dev »)
mock:
	go run ./tools/guimock

clean:
	rm -rf $(DIST) frontend/dist/assets frontend/dist/index.html cmd/jalon/rsrc_windows_*.syso
