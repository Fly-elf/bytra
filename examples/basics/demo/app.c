#include <stdint.h>
#include <stdio.h>

static const char greeting[] = "Hello from the demo app";
static const char update_server[] = "updates.demo.example";
static const char banner[] = "demo-app 1.0 (release)";
static const char cdn_eu[] = "eu.cdn.demo.example";
static const char cdn_us[] = "us.cdn.demo.example";
// volatile: the value stays in the binary instead of being folded into the code.
static const volatile uint32_t protocol_magic = 0xac3e0002;
// A section of its own, which build.rs links at a fixed address so a patch can name it with `address`.
__attribute__((section("__BYTRA,__limits"), used)) const volatile uint32_t max_clients = 63;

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
    printf("update server: %s\n", update_server);
    printf("banner: %s\n", banner);
    printf("protocol magic: 0x%08x\n", protocol_magic);
    printf("max_clients=%u\n", max_clients);
    printf("cdn eu: %s\n", cdn_eu);
    printf("cdn us: %s\n", cdn_us);
    return 0;
}
