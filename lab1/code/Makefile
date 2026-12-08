GO ?= go
KEY ?= SECRET
POS ?= AAA
IN_FILE_ENC ?= in/file.txt
OUT_FILE_ENC ?= out/file_enc.bin
IN_FILE_DEC ?= out/file_enc.bin
OUT_FILE_DEC ?= out/file_dec.txt

.PHONY: build encrypt decrypt test demo

build:
	$(GO) build -o out/enigma ./src

encrypt:
	$(GO) run ./src -mode enc -key "$(KEY)" -pos "$(POS)" -in "$(IN_FILE_ENC)" -out "$(OUT_FILE_ENC)"

decrypt:
	$(GO) run ./src -mode dec -key "$(KEY)" -pos "$(POS)" -in "$(IN_FILE_DEC)" -out "$(OUT_FILE_DEC)"

test:
	$(GO) test ./... -v

demo:
	$(GO) run ./tests
