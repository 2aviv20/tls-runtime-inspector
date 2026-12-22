/*
 * Local TLS server for the demonstration and the integration tests. It reads
 * one message per connection and answers with a fixed synthetic message.
 *
 * Usage: server [connections]    (default: 1)
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#define PORT 8443
#define BACKLOG 16
#define BUFFER_SIZE 4096

static int serve_client(SSL_CTX *ctx, int client_fd)
{
    int status = -1;
    SSL *ssl = SSL_new(ctx);

    if (!ssl)
        goto cleanup;

    if (SSL_set_fd(ssl, client_fd) != 1)
        goto cleanup;

    if (SSL_accept(ssl) != 1)
        goto cleanup;

    printf("Client connected\n");
    printf("TLS: %s\n", SSL_get_version(ssl));
    printf("Cipher: %s\n", SSL_get_cipher(ssl));

    char buffer[BUFFER_SIZE];

    int received = SSL_read(ssl, buffer, sizeof(buffer));

    if (received <= 0)
        goto cleanup;

    printf("Received: %.*s\n", received, buffer);

    const char response[] = "Hello from TLS server\n";
    int length = sizeof(response) - 1;

    if (SSL_write(ssl, response, length) != length)
        goto cleanup;

    printf("Sent: %s", response);

    /* The first call sends close_notify and returns 0. The second waits for
     * the client's close_notify and returns 1. */
    int closed = SSL_shutdown(ssl);

    if (closed == 0)
        closed = SSL_shutdown(ssl);

    if (closed == 1)
        status = 0;

cleanup:
    if (status != 0)
        ERR_print_errors_fp(stderr);

    SSL_free(ssl);

    return status;
}

int main(int argc, char **argv)
{
    int server_fd = -1;
    int status = EXIT_FAILURE;
    int connections = argc > 1 ? atoi(argv[1]) : 1;

    if (connections < 1) {
        fprintf(stderr, "Usage: %s [connections]\n", argv[0]);
        return EXIT_FAILURE;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());

    if (!ctx)
        goto cleanup;

    if (SSL_CTX_use_certificate_file(
            ctx,
            "tests/tls/certs/server.crt",
            SSL_FILETYPE_PEM) != 1)
        goto cleanup;

    if (SSL_CTX_use_PrivateKey_file(
            ctx,
            "tests/tls/certs/server.key",
            SSL_FILETYPE_PEM) != 1)
        goto cleanup;

    if (SSL_CTX_check_private_key(ctx) != 1)
        goto cleanup;

    server_fd = socket(AF_INET, SOCK_STREAM, 0);

    if (server_fd < 0) {
        perror("socket");
        goto cleanup;
    }

    int opt = 1;

    if (setsockopt(
            server_fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &opt,
            sizeof(opt)) < 0) {
        perror("setsockopt");
        goto cleanup;
    }

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(PORT),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };

    if (bind(server_fd,
             (struct sockaddr *)&addr,
             sizeof(addr)) < 0) {
        perror("bind");
        goto cleanup;
    }

    if (listen(server_fd, BACKLOG) < 0) {
        perror("listen");
        goto cleanup;
    }

    printf("TLS server listening on 127.0.0.1:%d\n", PORT);
    fflush(stdout);

    for (int i = 0; i < connections; i++) {
        int client_fd = accept(server_fd, NULL, NULL);

        if (client_fd < 0) {
            perror("accept");
            goto cleanup;
        }

        /* Otherwise Nagle's algorithm holds the reply until the client
         * acknowledges the session tickets, which adds about 40 ms. */
        if (setsockopt(
                client_fd,
                IPPROTO_TCP,
                TCP_NODELAY,
                &opt,
                sizeof(opt)) < 0) {
            perror("setsockopt");
            close(client_fd);
            goto cleanup;
        }

        int result = serve_client(ctx, client_fd);

        close(client_fd);

        if (result != 0)
            goto cleanup;
    }

    status = EXIT_SUCCESS;

cleanup:
    if (status != EXIT_SUCCESS)
        ERR_print_errors_fp(stderr);

    if (server_fd >= 0)
        close(server_fd);

    SSL_CTX_free(ctx);

    return status;
}
