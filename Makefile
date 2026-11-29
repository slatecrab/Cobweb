VERSION := 1.1.0
BUILD_DIR := bin
LDFLAGS := -s -w -X nettrap/internal/version.Version=$(VERSION)

.PHONY: all test build-frontend build-local build-linux-amd64 build-linux-arm64 build-windows-amd64 build-all-platforms clean

all: build-frontend build-all-platforms

build-frontend:
	cd web && npm install && npm run build

build-local:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-server ./cmd/nettrap-server
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-probe ./cmd/nettrap-probe

build-linux-amd64:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-server-linux-amd64 ./cmd/nettrap-server
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-probe-linux-amd64 ./cmd/nettrap-probe

build-linux-arm64:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-server-linux-arm64 ./cmd/nettrap-server
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-probe-linux-arm64 ./cmd/nettrap-probe

# Windows x64: patches PE OptionalHeader OS/Subsystem version to NT 6.2 for Windows Server 2012 ~ 2025 & Win10/Win11 compatibility
build-windows-amd64:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-server-windows-amd64.exe ./cmd/nettrap-server
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/nettrap-probe-windows-amd64.exe ./cmd/nettrap-probe
	go run ./cmd/pepatch $(BUILD_DIR)/nettrap-server-windows-amd64.exe $(BUILD_DIR)/nettrap-probe-windows-amd64.exe
	cp -f $(BUILD_DIR)/nettrap-server-windows-amd64.exe $(BUILD_DIR)/nettrap-server.exe
	cp -f $(BUILD_DIR)/nettrap-probe-windows-amd64.exe $(BUILD_DIR)/nettrap-probe.exe

build-all-platforms: build-linux-amd64 build-linux-arm64 build-windows-amd64

test:
	go test -v -count=1 ./...

clean:
	rm -rf $(BUILD_DIR)
