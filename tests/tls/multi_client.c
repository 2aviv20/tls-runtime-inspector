#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#define THREAD_COUNT 4

static pthread_barrier_t barrier;

struct worker_args {
    int id;
    SSL_CTX *ctx;
    int status;
};

static void *worker(void *arg)
{
    struct worker_args *args = arg;

    int fd = -1;
    SSL *ssl = NULL;

    long tid = syscall(SYS_gettid);

    args->status = EXIT_FAILURE;

    pthread_barrier_wait(&barrier);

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

    ssl = SSL_new(args->ctx);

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

    /* A different message per worker makes any mix-up between threads visible. */
    char message[64];

    int requested = snprintf(
        message,
        sizeof(message),
        "Hello from TLS worker %d\n",
        args->id
    );

    int written = SSL_write(
        ssl,
        message,
        requested
    );

    printf(
        "Worker=%d TID=%ld OP=WRITE "
        "Requested=%d Result=%d\n",
        args->id,
        tid,
        requested,
        written
    );

    if (written != requested)
        goto cleanup;

    char buffer[4096];

    int read_size = 1024 * (args->id + 1);
    int total = 0;

    while (1) {
        int received = SSL_read(
            ssl,
            buffer,
            read_size
        );

        printf(
            "Worker=%d TID=%ld OP=READ "
            "Requested=%d Result=%d\n",
            args->id,
            tid,
            read_size,
            received
        );

        if (received <= 0) {
            int error = SSL_get_error(
                ssl,
                received
            );

            if (error == SSL_ERROR_ZERO_RETURN)
                break;

            goto cleanup;
        }

        total += received;
    }

    printf(
        "Worker=%d TID=%ld Total=%d\n",
        args->id,
        tid,
        total
    );

    SSL_shutdown(ssl);

    args->status = EXIT_SUCCESS;

cleanup:

    if (args->status != EXIT_SUCCESS)
        ERR_print_errors_fp(stderr);

    if (ssl)
        SSL_free(ssl);

    if (fd >= 0)
        close(fd);

    return NULL;
}

int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(
        TLS_client_method()
    );

    if (!ctx)
        return EXIT_FAILURE;

    SSL_CTX_set_verify(
        ctx,
        SSL_VERIFY_PEER,
        NULL
    );

    if (SSL_CTX_load_verify_locations(
            ctx,
            "tests/tls/certs/server.crt",
            NULL) != 1) {

        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }

    printf("PID: %d\n", getpid());
    printf("Press ENTER to start TLS connection...\n");
    fflush(stdout);

    getchar();

    pthread_t threads[THREAD_COUNT];
    struct worker_args args[THREAD_COUNT];

    if (pthread_barrier_init(
            &barrier,
            NULL,
            THREAD_COUNT) != 0) {

        SSL_CTX_free(ctx);
        return EXIT_FAILURE;
    }

    for (int i = 0; i < THREAD_COUNT; i++) {
        args[i].id = i;
        args[i].ctx = ctx;
        args[i].status = EXIT_FAILURE;

        int rc = pthread_create(
            &threads[i],
            NULL,
            worker,
            &args[i]
        );

        if (rc != 0)
            abort();
    }

    int status = EXIT_SUCCESS;

    for (int i = 0; i < THREAD_COUNT; i++) {
        pthread_join(threads[i], NULL);

        if (args[i].status != EXIT_SUCCESS)
            status = EXIT_FAILURE;
    }

    pthread_barrier_destroy(&barrier);

    SSL_CTX_free(ctx);

    return status;
}