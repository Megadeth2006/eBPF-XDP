#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

struct quic_stats {
  __u64 passed_other;
  __u64 dropped_quic;
};

static volatile sig_atomic_t stop = 0;
static void handle_sig(int sig) { (void)sig; stop = 1; }

static void print_stats(int stats_fd) {
  __u32 key = 0, next_key = 0;
  void *cur_key = NULL;

  printf("=== XDP QUIC Blocker Stats ===\n");
  while (bpf_map_get_next_key(stats_fd, cur_key, &next_key) == 0) {
    struct quic_stats st = {};
    if (bpf_map_lookup_elem(stats_fd, &next_key, &st) == 0) {
      char ip_str[INET_ADDRSTRLEN] = {0};
      inet_ntop(AF_INET, &next_key, ip_str, sizeof(ip_str));
      printf("  %-15s | passed: %-6llu | quic_dropped: %llu\n",
             ip_str, (unsigned long long)st.passed_other,
             (unsigned long long)st.dropped_quic);
    }
    key = next_key;
    cur_key = &key;
  }
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "Usage: %s <ifname>\n", argv[0]);
    return 1;
  }

  unsigned int ifindex = if_nametoindex(argv[1]);
  if (ifindex == 0) { perror("if_nametoindex"); return 1; }

  struct bpf_object *obj = bpf_object__open_file("quic_blocker.bpf.o", NULL);
  if (!obj) { fprintf(stderr, "Failed to open quic_blocker.bpf.o\n"); return 1; }

  if (bpf_object__load(obj) != 0) {
    fprintf(stderr, "Failed to load BPF object\n");
    bpf_object__close(obj);
    return 1;
  }

  struct bpf_program *prog = bpf_object__find_program_by_name(obj, "quic_blocker");
  struct bpf_link *link = bpf_program__attach_xdp(prog, (int)ifindex);
  if (!link) {
    fprintf(stderr, "Failed to attach XDP\n");
    bpf_object__close(obj);
    return 1;
  }

  int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
  printf("QUIC blocker attached to %s. Ctrl+C to stop.\n", argv[1]);

  signal(SIGINT, handle_sig);
  signal(SIGTERM, handle_sig);
  while (!stop) {
    sleep(1);
    print_stats(stats_fd);
  }

  print_stats(stats_fd);
  bpf_link__destroy(link);
  bpf_object__close(obj);
  return 0;
}
