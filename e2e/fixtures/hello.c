#include <stdio.h>

static const char banner[] = "BYTRA-MARK-0001";

#if defined(__aarch64__)
__attribute__((naked, noinline)) int answer(void) {
    __asm__("mov w0, #42\n\tret");
}
#elif defined(__x86_64__)
__attribute__((naked, noinline)) int answer(void) {
    __asm__("movl $42, %eax\n\tret");
}
#endif

int main(void) {
    printf("%s %d\n", banner, answer());
    return 0;
}
