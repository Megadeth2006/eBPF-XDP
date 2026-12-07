#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

struct eth {
  __u8 dst[6];
  __u8 src[6];
  __u16 type;
} __attribute__((packed));

struct ipv4 {
  __u8 version_ihl;
  __u8 tos;
  __u16 length;
  __u16 id;
  __u16 fragment;
  __u8 ttl;
  __u8 protocol;
  __u16 checksum;
  __u32 src;
  __u32 dst;
} __attribute__((packed));

struct rate_info {
  __u64 window_start;
  __u64 count;
};

struct ip_stats {
  __u64 passed;
  __u64 dropped;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, struct rate_info);
} rates SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, struct ip_stats);
} stats SEC(".maps");

SEC("xdp")
int rps_filter(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  struct eth *eth = data;
  if ((void *)(eth + 1) > data_end)
    return XDP_PASS;
  if (eth->type != bpf_htons(0x0800))
    return XDP_PASS;

  struct ipv4 *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end)
    return XDP_PASS;

  __u32 src_ip = ip->src;
  __u64 now = bpf_ktime_get_ns();
  int drop = 0;

  struct rate_info *rate = bpf_map_lookup_elem(&rates, &src_ip);
  if (!rate) {
    struct rate_info init_rate = { .window_start = now, .count = 1 };
    bpf_map_update_elem(&rates, &src_ip, &init_rate, BPF_ANY);
  } else {
    if (now - rate->window_start >= 1000000000ULL) {
      rate->window_start = now;
      rate->count = 1;
    } else if (rate->count < 5) {
      rate->count += 1;
    } else {
      drop = 1;
    }
  }

  struct ip_stats *st = bpf_map_lookup_elem(&stats, &src_ip);
  if (!st) {
    struct ip_stats init_st = {
      .passed = drop ? 0 : 1,
      .dropped = drop ? 1 : 0,
    };
    bpf_map_update_elem(&stats, &src_ip, &init_st, BPF_ANY);
  } else {
    if (drop)
      __sync_fetch_and_add(&st->dropped, 1);
    else
      __sync_fetch_and_add(&st->passed, 1);
  }

  return drop ? XDP_DROP : XDP_PASS;
}
