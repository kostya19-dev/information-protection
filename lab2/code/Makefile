GO ?= go

.PHONY: build test demo

build:
	mkdir -p out
	$(GO) build -o out/enigma ./src

test:
	$(GO) test ./... -v
	$(GO) vet ./...

demo: build
	python3 tests/demo.py
