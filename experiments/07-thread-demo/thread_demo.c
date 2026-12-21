#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/syscall.h>

#define THREAD_COUNT 4

static void *worker(void *arg)
{
    int id = *(int *)arg;

    printf(
        "Worker=%d PID=%d TID=%ld\n",
        id,
        getpid(),
        syscall(SYS_gettid)
    );

    sleep(2);

    return NULL;
}

int main(void)
{
    pthread_t threads[THREAD_COUNT];
    int ids[THREAD_COUNT];

    printf(
        "Main PID=%d TID=%ld\n",
        getpid(),
        syscall(SYS_gettid)
    );

    for (int i = 0; i < THREAD_COUNT; i++) {
        ids[i] = i;

        int rc = pthread_create(
            &threads[i],
            NULL,
            worker,
            &ids[i]
        );

        if (rc != 0)
            abort();
    }

    for (int i = 0; i < THREAD_COUNT; i++) {
        pthread_join(threads[i], NULL);
    }

    return 0;
}