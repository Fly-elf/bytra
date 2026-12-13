#include <stdio.h>

static const char banner[] = "Welcome to demo-app 1.0";

#if defined(__aarch64__)
#define VALUE(name, n) \
    __attribute__((naked, noinline)) int name(void) { __asm__("mov w0, #" #n "\n\tret"); }
#elif defined(__x86_64__)
#define VALUE(name, n) \
    __attribute__((naked, noinline)) int name(void) { __asm__("movl $" #n ", %eax\n\tret"); }
#endif

// Two timeouts with the same code shape: the patch files of both name their patch `timeout`.
VALUE(connect_timeout, 30)
VALUE(legacy_timeout, 20)
VALUE(keepalive, 15)
VALUE(log_level, 1)
VALUE(pool_limit, 8)
// No patch of the example reaches it: `experimental.toml` is never included.
VALUE(debug_menu, 0)

int main(void) {
    printf("%s\n", banner);
    printf("connect timeout: %d\n", connect_timeout());
    printf("legacy timeout: %d\n", legacy_timeout());
    printf("keepalive: %d\n", keepalive());
    printf("log level: %d\n", log_level());
    printf("pool limit: %d\n", pool_limit());
    printf("debug menu: %d\n", debug_menu());
    return 0;
}
