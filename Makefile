TOFU_DIR := infra/tofu

.PHONY: lint test build tofu-fmt tofu-validate tofu-test ansible-lint check sandbox-images test-sandbox fleet-up fleet-down

lint:
	golangci-lint run ./...

test:
	go test -race -v ./...

build:
	go build ./...

fleet-up:
	go run ./cmd/fleet up $(FLEET_FLAGS)

fleet-down:
	go run ./cmd/fleet down $(if $(filter 1,$(CONFIRM)),--yes) $(FLEET_FLAGS)

# Tags must match DefaultSandboxConfig; bump the suffix when sandbox/ changes.
SANDBOX_BUILD := docker build --platform linux/amd64
SANDBOX_FIXTURES := $(CURDIR)/bin/sandbox-fixtures

sandbox-images:
	$(SANDBOX_BUILD) --target ghidra -t crawler/sandbox-ghidra:12.2-4 sandbox
	$(SANDBOX_BUILD) --target rizin -t crawler/sandbox-rizin:0.9.1-1 sandbox
	$(SANDBOX_BUILD) --target jadx -t crawler/sandbox-jadx:1.5.7-1 sandbox
	$(SANDBOX_BUILD) --target yara -t crawler/sandbox-yara:4.2.3-1 sandbox
	$(SANDBOX_BUILD) --target fixtures --output type=local,dest=$(SANDBOX_FIXTURES) sandbox
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o $(SANDBOX_FIXTURES)/hello-go.elf ./sandbox/fixtures/go/hello.go

test-sandbox: sandbox-images
	CRAWLER_SANDBOX_FIXTURES=$(SANDBOX_FIXTURES) go test -count=1 -v -run 'RealSandbox' ./internal/pipeline ./cmd/worker

tofu-fmt:
	tofu fmt -check -recursive $(TOFU_DIR)

tofu-validate:
	tofu -chdir=$(TOFU_DIR) init -backend=false -input=false
	tofu -chdir=$(TOFU_DIR) validate

tofu-test:
	tofu -chdir=$(TOFU_DIR) test

ansible-lint:
	cd infra/ansible && ansible-lint

check: lint test build tofu-fmt tofu-validate tofu-test ansible-lint
