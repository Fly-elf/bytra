#include <stdio.h>

static const char greeting[] = "Hello from the demo app";

#if defined(__aarch64__)
__attribute__((naked, noinline)) int max_retries(void) {
    __asm__("mov w0, #3\n\tret");
}
__attribute__((naked, noinline)) int update_check(void) {
    __asm__("mov w0, #1\n\tret");
}
__attribute__((naked, noinline)) int trial_days(void) {
    __asm__("mov w0, #7\n\tret");
}
#elif defined(__x86_64__)
__attribute__((naked, noinline)) int max_retries(void) {
    __asm__("movl $3, %eax\n\tret");
}
__attribute__((naked, noinline)) int update_check(void) {
    __asm__("movl $1, %eax\n\tret");
}
__attribute__((naked, noinline)) int trial_days(void) {
    __asm__("movl $7, %eax\n\tret");
}
#endif

int main(void) {
    printf("%s\n", greeting);
    printf("retries: %d\n", max_retries());
    printf("update check: %s\n", update_check() ? "on" : "off");
    printf("trial days: %d\n", trial_days());
    return 0;
}
