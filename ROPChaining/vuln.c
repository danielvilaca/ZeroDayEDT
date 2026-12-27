/* gcc -fno-stack-protector -no-pie -o vuln vuln.c
 * ASLR ON
 */

#include <stdio.h>
#include <unistd.h>

__asm__(
    ".text\n"
    ".globl pop_rdi_ret\n"
    "pop_rdi_ret:\n"
    "    pop %rdi\n"
    "    ret\n"
);

void vuln(void) {
    char buf[64];
    puts("Send your data:");
    read(0, buf, 512); //512 bytes into a 64-byte buffer
}


int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0); //unbuffered so leaks flush
    vuln();
    return 0;
}
