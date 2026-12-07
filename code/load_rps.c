#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

struct rate_info {
  __u64 window_start;
  __u64 count;
};

struct ip_stats {
  __u64 passed;
  __u64 dropped;
};

static volatile sig_atomic_t stop = 0;
static void handle_sig(int sig) {
  (void)sig;
  stop = 1;
}

static int bpf_sys(enum bpf_cmd cmd, union bpf_attr *attr) {
  return (int)syscall(SYS_bpf, cmd, attr, sizeof(*attr));
}

static int create_hash_map(const char *name, __u32 key_sz, __u32 val_sz, __u32 max_ent) {
  union bpf_attr attr = {};
  attr.map_type = BPF_MAP_TYPE_HASH;
  attr.key_size = key_sz;
  attr.value_size = val_sz;
  attr.max_entries = max_ent;
  snprintf(attr.map_name, sizeof(attr.map_name), "%s", name);
  return bpf_sys(BPF_MAP_CREATE, &attr);
}

static void print_stats(int stats_fd) {
  __u32 key = 0, next_key = 0;
  void *cur_key = NULL;

  printf("=== Stats ===\n");
  while (1) {
    union bpf_attr next_attr = {};
    next_attr.map_fd = stats_fd;
    next_attr.key = (__u64)(uintptr_t)cur_key;
    next_attr.next_key = (__u64)(uintptr_t)&next_key;
    if (bpf_sys(BPF_MAP_GET_NEXT_KEY, &next_attr) < 0) {
      break;
    }

    struct ip_stats st = {};
    union bpf_attr lookup_attr = {};
    lookup_attr.map_fd = stats_fd;
    lookup_attr.key = (__u64)(uintptr_t)&next_key;
    lookup_attr.value = (__u64)(uintptr_t)&st;
    if (bpf_sys(BPF_MAP_LOOKUP_ELEM, &lookup_attr) == 0) {
      char ip_str[INET_ADDRSTRLEN] = {0};
      inet_ntop(AF_INET, &next_key, ip_str, sizeof(ip_str));
      printf("  %-15s | passed: %-6llu | dropped: %llu\n",
             ip_str, (unsigned long long)st.passed, (unsigned long long)st.dropped);
    }
    key = next_key;
    cur_key = &key;
  }
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "Usage: %s <rps.bpf.o> <ifname>\n", argv[0]);
    return 1;
  }

  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror("fopen"); return 1; }
  fseek(f, 0, SEEK_END);
  long fsz = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *elf = malloc((size_t)fsz);
  if (!elf || fread(elf, 1, (size_t)fsz, f) != (size_t)fsz) {
    perror("fread"); fclose(f); free(elf); return 1;
  }
  fclose(f);

  Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf;
  Elf64_Shdr *shdrs = (Elf64_Shdr *)(elf + ehdr->e_shoff);
  const char *shstrtab = (const char *)(elf + shdrs[ehdr->e_shstrndx].sh_offset);

  Elf64_Shdr *xdp_sh = NULL, *rel_sh = NULL;
  for (int i = 0; i < ehdr->e_shnum; i++) {
    const char *name = shstrtab + shdrs[i].sh_name;
    if (strcmp(name, "xdp") == 0) xdp_sh = &shdrs[i];
    if (strcmp(name, ".relxdp") == 0) rel_sh = &shdrs[i];
  }
  if (!xdp_sh || !rel_sh) {
    fprintf(stderr, "Missing 'xdp' or '.relxdp' section\n");
    free(elf);
    return 1;
  }

  int rates_fd = create_hash_map("rates", sizeof(__u32), sizeof(struct rate_info), 1024);
  int stats_fd = create_hash_map("stats", sizeof(__u32), sizeof(struct ip_stats), 1024);
  if (rates_fd < 0 || stats_fd < 0) {
    perror("BPF_MAP_CREATE");
    free(elf);
    return 1;
  }
  printf("Created maps: rates_fd=%d, stats_fd=%d\n", rates_fd, stats_fd);

  size_t insn_cnt = xdp_sh->sh_size / sizeof(struct bpf_insn);
  struct bpf_insn *insns = malloc(xdp_sh->sh_size);
  memcpy(insns, elf + xdp_sh->sh_offset, xdp_sh->sh_size);

  Elf64_Shdr *sym_sh = &shdrs[rel_sh->sh_link];
  Elf64_Shdr *str_sh = &shdrs[sym_sh->sh_link];
  Elf64_Sym *syms = (Elf64_Sym *)(elf + sym_sh->sh_offset);
  const char *strtab = (const char *)(elf + str_sh->sh_offset);
  Elf64_Rel *rels = (Elf64_Rel *)(elf + rel_sh->sh_offset);
  size_t rel_cnt = rel_sh->sh_size / sizeof(Elf64_Rel);

  for (size_t i = 0; i < rel_cnt; i++) {
    uint32_t sym_idx = ELF64_R_SYM(rels[i].r_info);
    const char *sym_name = strtab + syms[sym_idx].st_name;
    size_t insn_idx = rels[i].r_offset / sizeof(struct bpf_insn);

    int target_fd = -1;
    if (strcmp(sym_name, "rates") == 0) target_fd = rates_fd;
    else if (strcmp(sym_name, "stats") == 0) target_fd = stats_fd;
    else {
      fprintf(stderr, "Unknown relocation symbol: %s\n", sym_name);
      free(insns); free(elf); return 1;
    }

    insns[insn_idx].src_reg = BPF_PSEUDO_MAP_FD;
    insns[insn_idx].imm = target_fd;
    printf("Patched insn %zu (%s -> fd=%d)\n", insn_idx, sym_name, target_fd);
  }
  free(elf);

  const char license[] = "GPL";
  char log_buf[65536] = {0};
  union bpf_attr prog_attr = {};
  prog_attr.prog_type = BPF_PROG_TYPE_XDP;
  prog_attr.insn_cnt = (__u32)insn_cnt;
  prog_attr.insns = (__u64)(uintptr_t)insns;
  prog_attr.license = (__u64)(uintptr_t)license;
  prog_attr.log_buf = (__u64)(uintptr_t)log_buf;
  prog_attr.log_size = sizeof(log_buf);
  prog_attr.log_level = 1;

  int prog_fd = bpf_sys(BPF_PROG_LOAD, &prog_attr);
  free(insns);
  if (prog_fd < 0) {
    perror("BPF_PROG_LOAD");
    fprintf(stderr, "Verifier log:\n%s\n", log_buf);
    return 1;
  }

  unsigned int ifindex = if_nametoindex(argv[2]);
  if (ifindex == 0) { perror("if_nametoindex"); close(prog_fd); return 1; }

  union bpf_attr link_attr = {};
  link_attr.link_create.prog_fd = prog_fd;
  link_attr.link_create.target_ifindex = ifindex;
  link_attr.link_create.attach_type = BPF_XDP;
  int link_fd = bpf_sys(BPF_LINK_CREATE, &link_attr);
  if (link_fd < 0) { perror("BPF_LINK_CREATE"); close(prog_fd); return 1; }

  printf("RPS limiter attached to %s (ifindex=%u). Press Ctrl+C to stop.\n", argv[2], ifindex);
  signal(SIGINT, handle_sig);
  signal(SIGTERM, handle_sig);

  while (!stop) {
    sleep(1);
    print_stats(stats_fd);
  }

  print_stats(stats_fd);
  close(link_fd);
  close(prog_fd);
  close(rates_fd);
  close(stats_fd);
  return 0;
}

