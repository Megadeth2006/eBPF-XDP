#define _GNU_SOURCE
#include <stdint.h>
#include <errno.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile sig_atomic_t stop = 0;
static void handle_sig(int sig) {
  (void)sig;
  stop = 1;
}

static int bpf_sys(enum bpf_cmd cmd, union bpf_attr *attr) {
  return (int)syscall(SYS_bpf, cmd, attr, sizeof(*attr));
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "how to use %s <prog.bin> [ifname]\n", argv[0]);
    return 1;
  }

  FILE *f = fopen(argv[1], "rb");
  if (!f) {
    perror("fopen");
    return 1;
  }
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz <= 0 || sz % sizeof(struct bpf_insn) != 0) {
    fprintf(stderr, "invalid bytecode size: %ld\n", sz);
    fclose(f);
    return 1;
  }

  void *insns = malloc((size_t)sz);
  if (!insns || fread(insns, 1, (size_t)sz, f) != (size_t)sz) {
    perror("fread");
    fclose(f);
    free(insns);
    return 1;
  }
  fclose(f);

  const char license[] = "GPL";
  char log_buf[65536] = {0};

  union bpf_attr attr = {};
  attr.prog_type = BPF_PROG_TYPE_XDP;
  attr.insn_cnt = (__u32)(sz / sizeof(struct bpf_insn));
  attr.insns = (__u64)(uintptr_t)insns;
  attr.license = (__u64)(uintptr_t)license;
  attr.log_buf = (__u64)(uintptr_t)log_buf;
  attr.log_size = sizeof(log_buf);
  attr.log_level = 1;

  int prog_fd = bpf_sys(BPF_PROG_LOAD, &attr);
  if (prog_fd < 0) {
    perror("BPF_PROG_LOAD");
    fprintf(stderr, "log verifier:\n%s\n", log_buf);
    free(insns);
    return 1;
  }
  printf("loaded bpf program, fd=%d\n", prog_fd);

  unsigned char pkt_in[64] = {0};
  unsigned char pkt_out[128] = {0};
  union bpf_attr test_attr = {};
  test_attr.test.prog_fd = prog_fd;
  test_attr.test.data_in = (__u64)(uintptr_t)pkt_in;
  test_attr.test.data_size_in = sizeof(pkt_in);
  test_attr.test.data_out = (__u64)(uintptr_t)pkt_out;
  test_attr.test.data_size_out = sizeof(pkt_out);
  test_attr.test.repeat = 1;

  if (bpf_sys(BPF_PROG_TEST_RUN, &test_attr) < 0) {
    perror("BPF_PROG_TEST_RUN");
  } else {
    printf("BPF_PROG_TEST_RUN: retval=%u (2=XDP_PASS, 1=XDP_DROP), duration=%uns\n",
           test_attr.test.retval, test_attr.test.duration);
  }

  if (argc >= 3) {
    unsigned int ifindex = if_nametoindex(argv[2]);
    if (ifindex == 0) {
      perror("if_nametoindex");
      close(prog_fd);
      free(insns);
      return 1;
    }

    union bpf_attr link_attr = {};
    link_attr.link_create.prog_fd = prog_fd;
    link_attr.link_create.target_ifindex = ifindex;
    link_attr.link_create.attach_type = BPF_XDP;

    int link_fd = bpf_sys(BPF_LINK_CREATE, &link_attr);
    if (link_fd < 0) {
      perror("BPF_LINK_CREATE");
      close(prog_fd);
      free(insns);
      return 1;
    }
    printf("attached xdp to %s (ifindex=%u), link_fd=%d\n",
           argv[2], ifindex, link_fd);

    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);
    while (!stop) {
      pause();
    }
    close(link_fd);
  }

  close(prog_fd);
  free(insns);
  return 0;
}
