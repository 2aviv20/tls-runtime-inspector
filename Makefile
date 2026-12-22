CLANG ?= clang
GO    ?= go
CC     = gcc

BPF_CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_x86 \
              -I/usr/include/x86_64-linux-gnu
CFLAGS     ?= -O0 -g -Wall -Wextra

BPF_OBJECT := bpf/tls.bpf.o
INSPECTOR  := build/tls-inspector

GO_SOURCES := $(filter-out %_test.go,$(wildcard cmd/inspector/*.go))

.PHONY: all bpf inspector client multi-client server test integration clean

all: bpf inspector

bpf: $(BPF_OBJECT)

inspector: $(INSPECTOR)

client: build/client

multi-client: build/multi_client

server: build/server

$(BPF_OBJECT): bpf/tls.bpf.c bpf/tls.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(INSPECTOR): $(GO_SOURCES) go.mod go.sum | build
	$(GO) build -o $@ ./cmd/inspector

build/%: tests/tls/%.c | build
	$(CC) $(CFLAGS) $< -o $@ -lssl -lcrypto -pthread

build:
	mkdir -p $@

test:
	$(GO) test -v ./cmd/inspector

# Requires root, a certificate in tests/tls/certs and a free port 8443.
integration:
	bash tests/integration/test_tls.sh single
	bash tests/integration/test_tls.sh multi

clean:
	rm -rf build
	rm -f $(BPF_OBJECT)
