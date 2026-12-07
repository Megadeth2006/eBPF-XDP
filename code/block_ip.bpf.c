#include <linux/bpf.h>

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

__attribute__((section("xdp"), used))
enum xdp_action block_ip(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;

  struct eth *eth = data;
  if ((void *)(eth + 1) > data_end) {
    return XDP_PASS;
  }

  if (eth->type != __builtin_bswap16(0x0800)) {
    return XDP_PASS;
  }

  struct ipv4 *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) {
    return XDP_PASS;
  }

  // 10.200.1.2 -> 0x0a.0xc8.0x01.0x02
  if (ip->src == __builtin_bswap32(0x0ac80102)) {
    return XDP_DROP;
  }

  return XDP_PASS;
}
