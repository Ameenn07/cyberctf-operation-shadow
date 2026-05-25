#include <stdio.h>
#include <string.h>
#include <stdlib.h>
/* gets() removed from glibc headers in 2.28; declare manually so GCC 14 compiles */
extern char *gets(char *s);

void win(void) {
    puts("CTF{buff3r_0v3rfl0w_rip_r3t}");
    fflush(stdout);
    exit(0);
}

void vuln(void) {
    char buf[64];
    printf("Enter input: ");
    fflush(stdout);
    gets(buf);          /* <-- buffer-overflow vulnerability */
    printf("You entered: %s\n", buf);
    fflush(stdout);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin,  NULL, _IONBF, 0);

    printf("=== Buffer Overflow Challenge ===\n");
    printf("win()  is at: %p\n", (void *)win);
    printf("buf[]  is 64 bytes — overflow it to redirect execution to win()!\n\n");
    vuln();
    printf("Nice try, but you didn't reach win().\n");
    return 0;
}
