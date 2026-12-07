#include <linux/bpf.h>

__attribute__((section("xdp"), used))
enum xdp_action loop_prog(struct xdp_md *ctx) {
  (void)ctx;
  volatile int x = 1;
  while (x) {
  }
  return XDP_PASS;
}
