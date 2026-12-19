/*
 * xdp_filter: drop or pass packets by source IP address.
 *
 * Rules live in one LPM trie keyed by a 128-bit address. IPv4 addresses are
 * stored in their IPv4-mapped IPv6 form (::ffff:a.b.c.d), so one lookup finds
 * the longest matching prefix for both families. The trie also holds the
 * default rule for each family (::ffff:0:0/96 for IPv4, ::/0 for IPv6), which
 * the loader writes from the configured mode.
 *
 * The trie is reached through a one-slot array of maps. The loader builds a
 * complete new trie and then replaces the slot, so a reload switches every
 * rule at once and a packet never sees a half-written rule set.
 */
#include "tamagaki_bpf.h"

#define RULES_MAX_ENTRIES 16384

/* Rule value bits. Keep in sync with internal/xdpfilter. */
#define RULE_DROP (1U << 0)
#define RULE_DEFAULT (1U << 1)

/* Counter indexes. Keep in sync with internal/xdpfilter. */
enum counter {
	COUNTER_PASS_NON_IP = 0,
	COUNTER_PASS_MALFORMED = 1,
	COUNTER_PASS_NO_RULE = 2,
	COUNTER_PASS_ALLOW_RULE = 3,
	COUNTER_PASS_DEFAULT = 4,
	COUNTER_DROP_DENY_RULE = 5,
	COUNTER_DROP_DEFAULT = 6,
	COUNTER_MAX = 7,
};

struct lpm_key {
	__u32 prefixlen; /* bits of addr that count, 0..128 */
	__u8 addr[16];
};

struct rules_trie {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, RULES_MAX_ENTRIES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(key_size, sizeof(struct lpm_key));
	__uint(value_size, sizeof(__u32));
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct rules_trie);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNTER_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __always_inline int count(__u32 idx, int action)
{
	__u64 *value = bpf_map_lookup_elem(&counters, &idx);

	if (value)
		*value += 1; /* per-CPU slot, no atomic needed */
	return action;
}

static __always_inline int verdict(struct lpm_key *key)
{
	__u32 slot = 0;
	void *trie = bpf_map_lookup_elem(&rules, &slot);
	__u32 *rule;

	if (!trie)
		return count(COUNTER_PASS_NO_RULE, XDP_PASS);

	rule = bpf_map_lookup_elem(trie, key);
	if (!rule)
		return count(COUNTER_PASS_NO_RULE, XDP_PASS);

	if (*rule & RULE_DROP)
		return count((*rule & RULE_DEFAULT) ? COUNTER_DROP_DEFAULT : COUNTER_DROP_DENY_RULE,
			     XDP_DROP);
	return count((*rule & RULE_DEFAULT) ? COUNTER_PASS_DEFAULT : COUNTER_PASS_ALLOW_RULE,
		     XDP_PASS);
}

SEC("xdp")
int xdp_filter(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct lpm_key key = {};
	void *cursor;
	__be16 proto;

	if ((void *)(eth + 1) > data_end)
		return count(COUNTER_PASS_MALFORMED, XDP_PASS);

	proto = eth->h_proto;
	cursor = eth + 1;

	/* Up to two VLAN tags (802.1Q, and 802.1ad outer tag for QinQ). */
#pragma unroll
	for (int i = 0; i < 2; i++) {
		struct vlan_hdr *vlan = cursor;

		if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD))
			break;
		if ((void *)(vlan + 1) > data_end)
			return count(COUNTER_PASS_MALFORMED, XDP_PASS);
		proto = vlan->h_vlan_encapsulated_proto;
		cursor = vlan + 1;
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = cursor;

		if ((void *)(ip + 1) > data_end || (ip->ver_ihl >> 4) != 4)
			return count(COUNTER_PASS_MALFORMED, XDP_PASS);
		key.prefixlen = 128;
		key.addr[10] = 0xff;
		key.addr[11] = 0xff;
		__builtin_memcpy(&key.addr[12], &ip->saddr, 4);
		return verdict(&key);
	}

	if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = cursor;

		if ((void *)(ip6 + 1) > data_end || (((__u8 *)ip6)[0] >> 4) != 6)
			return count(COUNTER_PASS_MALFORMED, XDP_PASS);
		key.prefixlen = 128;
		__builtin_memcpy(key.addr, ip6->saddr, 16);
		return verdict(&key);
	}

	return count(COUNTER_PASS_NON_IP, XDP_PASS);
}

char LICENSE[] SEC("license") = "GPL";
