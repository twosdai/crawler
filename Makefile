TOFU_DIR := infra/tofu

.PHONY: lint test build tofu-fmt tofu-validate tofu-test ansible-lint check

lint:
	golangci-lint run ./...

test:
	go test -race -v ./...

build:
	go build ./...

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
