/*
 * prog-test-run <prog-id> <frame-hex> [<ctx>]: runs a loaded TC or XDP
 * program once on the frame with BPF_PROG_TEST_RUN and prints "ret=<n>" and
 * the frame after it, in hex. Used by tests/test-values.sh and
 * tests/test-fields.sh, which check what programs compute: the values they
 * store in maps and the bytes they write.
 *
 * <ctx> (TC programs) gives the skb fields the program starts with, as
 * mark=N,priority=N,tstamp=N,cb0=N..cb4=N (any of them). A third line then
 * shows them after the run, in the same form.
 */
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int sys_bpf(int cmd, union bpf_attr *a) { return (int)syscall(__NR_bpf, cmd, a, sizeof(*a)); }

static int parse_ctx(char *s, struct __sk_buff *c) {
    for (char *tok = strtok(s, ","); tok; tok = strtok(NULL, ",")) {
        char *eq = strchr(tok, '=');
        if (!eq) return -1;
        *eq = 0;
        unsigned long long v = strtoull(eq + 1, NULL, 0);
        if (!strcmp(tok, "mark")) c->mark = (__u32)v;
        else if (!strcmp(tok, "priority")) c->priority = (__u32)v;
        else if (!strcmp(tok, "tstamp")) c->tstamp = v;
        else if (!strncmp(tok, "cb", 2) && tok[2] >= '0' && tok[2] <= '4' && !tok[3]) c->cb[tok[2] - '0'] = (__u32)v;
        else return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) { fprintf(stderr, "usage: %s <prog-id> <frame-hex> [mark=N,priority=N,tstamp=N,cb0=N..]\n", argv[0]); return 2; }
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
    struct __sk_buff ctx_in, ctx_out;
    memset(&ctx_in, 0, sizeof(ctx_in));
    memset(&ctx_out, 0, sizeof(ctx_out));
    if (argc == 4 && parse_ctx(argv[3], &ctx_in) < 0) { fprintf(stderr, "ctx: mark=N,priority=N,tstamp=N,cb0=N..cb4=N\n"); return 2; }

    memset(&a, 0, sizeof(a));
    a.test.prog_fd = (unsigned)fd;
    a.test.data_in = (unsigned long)in;
    a.test.data_size_in = (unsigned)n;
    a.test.data_out = (unsigned long)out;
    a.test.data_size_out = sizeof(out);
    a.test.repeat = 1;
    if (argc == 4) {
        a.test.ctx_in = (unsigned long)&ctx_in;
        a.test.ctx_size_in = sizeof(ctx_in);
        a.test.ctx_out = (unsigned long)&ctx_out;
        a.test.ctx_size_out = sizeof(ctx_out);
    }
    if (sys_bpf(BPF_PROG_TEST_RUN, &a) < 0) { perror("BPF_PROG_TEST_RUN"); return 1; }
    printf("ret=%d\n", (int)a.test.retval);
    for (unsigned i = 0; i < a.test.data_size_out && i < sizeof(out); i++) printf("%02x", out[i]);
    printf("\n");
    if (argc == 4)
        printf("mark=%#x,priority=%#x,tstamp=%#llx,cb0=%#x,cb1=%#x,cb2=%#x,cb3=%#x,cb4=%#x\n",
               ctx_out.mark, ctx_out.priority, (unsigned long long)ctx_out.tstamp,
               ctx_out.cb[0], ctx_out.cb[1], ctx_out.cb[2], ctx_out.cb[3], ctx_out.cb[4]);
    return 0;
}
