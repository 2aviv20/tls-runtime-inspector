openssl s_server     -accept 127.0.0.1:8443     -cert tests/tls/certs/server.crt     -key tests/tls/certs/server.key     -www

./tests/tls/client

/tmp/tls-inspector -pid <PID>

go build -o /tmp/tls-inspector ./cmd/inspector

clang -O2 -g -target bpf     -D__TARGET_ARCH_x86     -I/usr/include/x86_64-linux-gnu     -c bpf/tls.bpf.c     -o bpf/tls.bpf.o