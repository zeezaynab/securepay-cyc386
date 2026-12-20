/*
 * SecurePay receipt-renderer
 * ==========================
 * A small C helper the transfer-service calls to format a printable receipt.
 * The "memo" text is passed as argv[1] (the API invokes it with an argument
 * vector and NO shell, so there is no command injection -- the ONLY attack
 * surface is this program's own memory handling).
 *
 * This single source compiles TWO ways (see Makefile):
 *   receipt-renderer-vuln : VULN defined   -> deliberately insecure (Red Team target)
 *   receipt-renderer-safe : VULN undefined -> hardened (Blue Team mitigation)
 *
 * Deliberate bugs in the VULN build (web-reachable via the /receipts endpoint):
 *   1. CWE-134 Format String: the memo is passed straight to printf() as the
 *      format. Input like "%x %x %x" leaks stack memory; "%p" leaks pointers.
 *   2. CWE-121 Stack Buffer Overflow: the memo is strcpy()'d into a 64-byte
 *      stack buffer with no bounds check. A long memo overwrites the saved
 *      return address (SIGSEGV; with a crafted payload, control-flow hijack).
 *
 * The SAFE build fixes both and is compiled with full exploit mitigations
 * (stack canary, PIE/ASLR, NX, FORTIFY, full RELRO) -- see Makefile.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RECEIPT_BUF 64

static void banner(void) {
    puts("===== SecurePay Receipt =====");
}

int main(int argc, char **argv) {
    char receipt[RECEIPT_BUF];

    if (argc < 2) {
        fprintf(stderr, "usage: %s <memo>\n", argv[0]);
        return 2;
    }
    const char *memo = argv[1];

    banner();

#ifdef VULN
    /* ---- INSECURE: do NOT do this in real code ---- */
    strcpy(receipt, memo);        /* BUG 2: no bounds check (CWE-121 overflow) */
    printf("Memo: ");
    printf(receipt);              /* BUG 1: format string (CWE-134) */
    printf("\n");
#else
    /* ---- HARDENED ---- */
    /* Reject input that would not fit the buffer (defense in depth; API limits it too). */
    if (strlen(memo) >= sizeof(receipt)) {
        fprintf(stderr, "renderer_input_rejected: memo too long\n");
        return 3;
    }
    /* Bounded copy, always NUL-terminated -> no overflow. */
    snprintf(receipt, sizeof(receipt), "%s", memo);
    /* Fixed format string; user data is an argument, never the format. */
    printf("Memo: %s\n", receipt);
#endif

    puts("Thank you for banking with SecurePay.");
    puts("=============================");
    return 0;
}
