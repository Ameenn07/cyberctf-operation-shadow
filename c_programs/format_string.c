#include <stdio.h>
#include <string.h>

/* Flag stored in .data — leak it with a format-string exploit */
char secret_flag[] = "CTF{f0rm4t_str1ng_g0t_l34k3d}";

void vuln(void) {
    char buf[256];
    volatile char *flag_ptr = secret_flag;
    volatile char **flag_ptr_addr = &flag_ptr;
    (void)flag_ptr_addr;

    printf("Enter your name: ");
    fflush(stdout);
    if (!fgets(buf, sizeof(buf), stdin)) return;
    buf[strcspn(buf, "\n")] = '\0';

    printf("Hello, ");
    printf(buf);          /* <-- format-string vulnerability */
    printf("\n");
    fflush(stdout);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin,  NULL, _IONBF, 0);

    printf("=== Format String Challenge ===\n");
    printf("secret_flag is at: %p\n", (void *)secret_flag);
    printf("Try reading it with a format-string payload!\n\n");
    vuln();
    return 0;
}
