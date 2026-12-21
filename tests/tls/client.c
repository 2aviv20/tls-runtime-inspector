#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

int main(void)
{
    int status = EXIT_FAILURE;
    int fd = -1;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;

    ctx = SSL_CTX_new(TLS_client_method());

    if (!ctx)
        goto cleanup;

    SSL_CTX_set_verify(
        ctx,
        SSL_VERIFY_PEER,
        NULL
    );

    if (SSL_CTX_load_verify_locations(
            ctx,
            "tests/tls/certs/server.crt",
            NULL) != 1)
        goto cleanup;

    printf("PID: %d\n", getpid());
    printf("Press ENTER to start TLS connection...\n");
    fflush(stdout);
    getchar();
    
    fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0)
        goto cleanup;

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(8443)
    };

    if (inet_pton(
            AF_INET,
            "127.0.0.1",
            &addr.sin_addr) != 1)
        goto cleanup;

    if (connect(
            fd,
            (struct sockaddr *)&addr,
            sizeof(addr)) < 0)
        goto cleanup;

    ssl = SSL_new(ctx);

    if (!ssl)
        goto cleanup;

    if (SSL_set_fd(ssl, fd) != 1)
        goto cleanup;

    if (SSL_set_tlsext_host_name(
            ssl, "localhost") != 1)
        goto cleanup;

    if (SSL_set1_host(ssl, "localhost") != 1)
        goto cleanup;

    if (SSL_connect(ssl) != 1)
        goto cleanup;

    printf("PID: %d\n", getpid());
    printf("TLS: %s\n", SSL_get_version(ssl));
    printf("Cipher: %s\n", SSL_get_cipher(ssl));

    const char request[] =
        "GET / HTTP/1.0\r\n"
        "Host: localhost\r\n"
        "\r\n";

    int requested = sizeof(request) - 1;

    int written = SSL_write(
        ssl,
        request,
        requested
    );

    printf(
        "SSL_write: requested=%d result=%d\n",
        requested,
        written
    );

    if (written <= 0) {
        fprintf(stderr, "SSL error: %d\n",
                SSL_get_error(ssl, written));
        goto cleanup;
    }

    if (written != requested)
        goto cleanup;

    char buffer[4096];
    int total = 0;

    while (1) {
        int received = SSL_read(
            ssl,
            buffer,
            sizeof(buffer)
        );

        printf(
            "SSL_read: requested=%zu result=%d\n",
            sizeof(buffer),
            received
        );

        if (received <= 0) {
            int error = SSL_get_error(
                ssl, received
            );

            printf("SSL error: %d\n", error);

            if (error == SSL_ERROR_ZERO_RETURN)
                break;

            goto cleanup;
        }

        total += received;
    }

    printf("Total received: %d bytes\n", total);

    SSL_shutdown(ssl);
    status = EXIT_SUCCESS;

cleanup:

    if (status != EXIT_SUCCESS)
        ERR_print_errors_fp(stderr);

    if (ssl)
        SSL_free(ssl);

    if (fd >= 0)
        close(fd);

    if (ctx)
        SSL_CTX_free(ctx);

    return status;
}