#include <stdio.h>
#include <unistd.h>

__attribute__((noinline))
int calculate(int a, int b)
{
    return a + b;
}

int main(void)
{
    printf("PID: %d\n", getpid());

    int i = 0;

    while (1)
    {
        int result = calculate(i, 10);

        printf("Result: %d\n", result);

        i++;
        sleep(1);
    }

    return 0;
}