/*
 * prog-test-run <prog-id> <frame-hex>: runs a loaded TC or XDP program once
 * on the frame with BPF_PROG_TEST_RUN and prints "ret=<n>" and the frame
 * after it, in hex. Used by tests/test-values.sh, which checks what
 * programs compute: the values they store in maps and the bytes they write.
 */
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int sys_bpf(int cmd, union bpf_attr *a) { return (int)syscall(__NR_bpf, cmd, a, sizeof(*a)); }

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <prog-id> <frame-hex>\n", argv[0]); return 2; }
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.prog_id = (unsigned)strtoul(argv[1], NULL, 0);
    int fd = sys_bpf(BPF_PROG_GET_FD_BY_ID, &a);
    if (fd < 0) { perror("BPF_PROG_GET_FD_BY_ID"); return 1; }

    static unsigned char in[4096], out[8192];
    size_t n = strlen(argv[2]) / 2;
    if (n == 0 || n > sizeof(in)) { fprintf(stderr, "frame: 1-%zu bytes of hex\n", sizeof(in)); return 2; }
    for (size_t i = 0; i < n; i++) {
        unsigned x;
        if (sscanf(argv[2] + 2 * i, "%2x", &x) != 1) { fprintf(stderr, "frame: not hex\n"); return 2; }
        in[i] = (unsigned char)x;
    }
    memset(&a, 0, sizeof(a));
    a.test.prog_fd = (unsigned)fd;
    a.test.data_in = (unsigned long)in;
    a.test.data_size_in = (unsigned)n;
    a.test.data_out = (unsigned long)out;
    a.test.data_size_out = sizeof(out);
    a.test.repeat = 1;
    if (sys_bpf(BPF_PROG_TEST_RUN, &a) < 0) { perror("BPF_PROG_TEST_RUN"); return 1; }
    printf("ret=%d\n", (int)a.test.retval);
    for (unsigned i = 0; i < a.test.data_size_out && i < sizeof(out); i++) printf("%02x", out[i]);
    printf("\n");
    return 0;
}
