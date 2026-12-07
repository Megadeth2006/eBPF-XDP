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

struct udphdr_mini {
  __u16 source;
  __u16 dest;
  __u16 len;
  __u16 check;
} __attribute__((packed));

struct quic_stats {
  __u64 passed_other;
  __u64 dropped_quic;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, struct quic_stats);
} stats SEC(".maps");

SEC("xdp")
int quic_blocker(struct xdp_md *ctx) {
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

  int is_quic = 0;

  // udp
  if (ip->protocol == 17) {
    __u8 ihl = ip->version_ihl & 0x0f;
    if (ihl >= 5) {
      struct udphdr_mini *udp = (void *)((__u8 *)ip + ((__u32)ihl * 4));
      if ((void *)(udp + 1) <= data_end) {
        if (udp->dest == bpf_htons(443) || udp->source == bpf_htons(443)) {
          __u8 *payload = (__u8 *)(udp + 1);
          if ((void *)(payload + 5) <= data_end) {
            // QUIC заголовок: bit 7 (Long Header) = 1, bit 6 (Fixed Bit) = 1 => (b[0] & 0xC0) == 0xC0
            // версия: QUIC v1 (0x00000001) or QUIC v2 (0x6b3343cf)
            int is_long_hdr = (payload[0] & 0xC0) == 0xC0;
            int is_v1 = (payload[1] == 0x00 && payload[2] == 0x00 &&
                         payload[3] == 0x00 && payload[4] == 0x01);
            int is_v2 = (payload[1] == 0x6b && payload[2] == 0x33 &&
                         payload[3] == 0x43 && payload[4] == 0xcf);
            if (is_long_hdr && (is_v1 || is_v2)) {
              is_quic = 1;
            }
          }
        }
      }
    }
  }

  __u32 src_ip = ip->src;
  struct quic_stats *st = bpf_map_lookup_elem(&stats, &src_ip);
  if (!st) {
    struct quic_stats init_st = {
      .passed_other = is_quic ? 0 : 1,
      .dropped_quic = is_quic ? 1 : 0,
    };
    bpf_map_update_elem(&stats, &src_ip, &init_st, BPF_ANY);
  } else {
    if (is_quic)
      __sync_fetch_and_add(&st->dropped_quic, 1);
    else
      __sync_fetch_and_add(&st->passed_other, 1);
  }

  return is_quic ? XDP_DROP : XDP_PASS;
}
