/* Harmless sandbox test program: prints a marker and exits. */
#include <stdio.h>

static void crawler_fixture_banner(void) {
    puts("CRAWLER-HARMLESS-FIXTURE");
}

int main(void) {
    crawler_fixture_banner();
    return 0;
}
