// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* How much got lost on the way to an address lately, so that a new connection can
 * send copies from its first packet on. Wrong numbers, from two addresses that
 * share a place in the table or from a race, do no harm.
 */
#include <linux/jhash.h>
#include <net/net_namespace.h>
#include <net/tcp.h>

#include "tide.h"

#define TIDE_PLACES	4096
#define TIDE_KEEP	(600 * HZ)

static struct {
	u32	key;
	u32	loss;
	u32	stamp;
} tide_memory[TIDE_PLACES];

static u32 tide_key(const struct sock *sk)
{
	u32 key = net_hash_mix(sock_net(sk));

#if IS_ENABLED(CONFIG_IPV6)
	if (sk->sk_family == AF_INET6 && !ipv6_addr_v4mapped(&sk->sk_v6_daddr))
		return jhash2(sk->sk_v6_daddr.s6_addr32, 2, key) | 1;	/* the /64 */
#endif
	return jhash_1word((__force u32)sk->sk_daddr, key) | 1;
}

u32 tide_recall(const struct sock *sk)
{
	u32 key = tide_key(sk), i = key / 2 % TIDE_PLACES;

	if (READ_ONCE(tide_memory[i].key) != key ||
	    tcp_jiffies32 - READ_ONCE(tide_memory[i].stamp) > TIDE_KEEP)
		return 0;
	return READ_ONCE(tide_memory[i].loss);
}

void tide_remember(const struct sock *sk, u32 loss)
{
	u32 key = tide_key(sk), i = key / 2 % TIDE_PLACES;

	WRITE_ONCE(tide_memory[i].loss, loss);
	WRITE_ONCE(tide_memory[i].stamp, tcp_jiffies32);
	WRITE_ONCE(tide_memory[i].key, key);
}
