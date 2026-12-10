/* ============================================================================
 * ZeroLabz Kernel-Inline eBPF / XDP Filter (Phase 2 — Line-Rate Zero-Trust)
 *
 * Compiles to eBPF bytecode (requires kernel headers + libbpf):
 *   clang -O2 -g -target bpf -c xdp_filter.bpf.c -o xdp_filter.bpf.o
 *
 * Behavior on NIC RX queue:
 *   1. Non-UDP or non-Lattice port traffic -> XDP_PASS (normal Linux stack).
 *   2. UDP port 44330 with invalid/missing "ZLW2" magic -> XDP_DROP at driver
 *      level before sk_buff allocation.
 *   3. Valid "ZLW2" frames -> bpf_redirect_map() directly into the user-space
 *      AF_XDP zero-copy UMEM socket bound to this RX queue.
 * ============================================================================ */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef LATTICE_UDP_PORT
#define LATTICE_UDP_PORT 44330
#endif

#define LATTICE_WIRE_MAGIC 0x5A4C5732u /* "ZLW2" */
#define LATTICE_WIRE_HDR_LEN 32

struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} xsks_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2); /* 0 = redirected, 1 = dropped_bad_magic */
    __type(key, __u32);
    __type(value, __u64);
} xdp_stats SEC(".maps");

static __always_inline void bump_stat(__u32 key) {
    __u64* val = bpf_map_lookup_elem(&xdp_stats, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

SEC("xdp")
int zerolabz_xdp_wire_filter(struct xdp_md* ctx) {
    void* data     = (void*)(long)ctx->data;
    void* data_end = (void*)(long)ctx->data_end;

    struct ethhdr* eth = data;
    if ((void*)(eth + 1) > data_end) {
        return XDP_PASS;
    }
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr* ip = (void*)(eth + 1);
    if ((void*)(ip + 1) > data_end) {
        return XDP_PASS;
    }
    if (ip->protocol != IPPROTO_UDP) {
        return XDP_PASS;
    }

    __u32 ip_hdr_len = (__u32)ip->ihl * 4u;
    if (ip_hdr_len < sizeof(struct iphdr)) {
        return XDP_DROP;
    }

    struct udphdr* udp = (void*)ip + ip_hdr_len;
    if ((void*)(udp + 1) > data_end) {
        return XDP_PASS;
    }
    if (udp->dest != bpf_htons(LATTICE_UDP_PORT)) {
        return XDP_PASS;
    }

    /* Verify minimum 32-byte SPEC-LATTICE-WIRE-02 header + leading "ZLW2" magic */
    void* payload = (void*)(udp + 1);
    if (payload + LATTICE_WIRE_HDR_LEN > data_end) {
        bump_stat(1);
        return XDP_DROP;
    }

    __u32 magic = *(__u32*)payload;
    if (magic != LATTICE_WIRE_MAGIC) {
        bump_stat(1);
        return XDP_DROP;
    }

    bump_stat(0);
    __u32 qid = ctx->rx_queue_index;
    return bpf_redirect_map(&xsks_map, qid, XDP_PASS);
}

char _license[] SEC("license") = "Dual BSD/GPL";
