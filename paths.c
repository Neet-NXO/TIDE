// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* What all TIDE connections to the same address get together. When a connection
 * gets less than before, this tells whether another one of ours has it now, or
 * somebody else.
 */
#include <linux/hash.h>
#include <linux/jhash.h>
#include <linux/math64.h>
#include <net/tcp.h>

#include "tide.h"

#define PATH_BITS	10
/* Connections report once per round trip. Long enough that one more or less in
 * the window does not matter.
 */
#define PATH_WINDOW_US	(500 * USEC_PER_MSEC)
#define PATH_FORGET	(30 * HZ)

struct tide_path {
	spinlock_t	lock;
	u32		key;
	unsigned long	used;		/* jiffies */
	u64		start_us;
	u64		packets;
	u32		rate;		/* of the last window, packets/us << 24 */
	u32		usual;		/* follows, slowly up and very slowly down */
} ____cacheline_aligned_in_smp;

static struct tide_path tide_paths[1 << PATH_BITS];
static u32 tide_path_seed __read_mostly;

static u32 tide_path_key(const struct sock *sk)
{
	u32 key;

#if IS_ENABLED(CONFIG_IPV6)
	if (sk->sk_family == AF_INET6 && !ipv6_addr_v4mapped(&sk->sk_v6_daddr))
		/* a customer usually has a /64 */
		key = jhash2((const u32 *)&sk->sk_v6_daddr, 2, tide_path_seed);
	else
#endif
		key = jhash_1word((__force u32)sk->sk_daddr, tide_path_seed);
	return key ^ net_hash_mix(sock_net(sk));
}

static struct tide_path *tide_path_of(u32 key)
{
	return &tide_paths[hash_32(key, PATH_BITS)];
}

void tide_path_get(const struct sock *sk, u32 *rate, u32 *usual)
{
	u32 key = tide_path_key(sk);
	const struct tide_path *path = tide_path_of(key);

	/* These need not be exactly from the same moment. */
	if (READ_ONCE(path->key) == key) {
		*rate = READ_ONCE(path->rate);
		*usual = READ_ONCE(path->usual);
	} else {
		*rate = 0;
		*usual = 0;
	}
}

void tide_path_add(const struct sock *sk, u32 packets)
{
	u32 key = tide_path_key(sk), rate, usual;
	struct tide_path *path = tide_path_of(key);
	u64 now = tcp_sk(sk)->tcp_mstamp, took;

	spin_lock_bh(&path->lock);
	if (path->key != key || time_after(jiffies, path->used + PATH_FORGET)) {
		/* Two addresses in one place: the first one keeps it. */
		if (path->key != key && path->used &&
		    !time_after(jiffies, path->used + PATH_FORGET))
			goto out;
		WRITE_ONCE(path->key, key);
		WRITE_ONCE(path->rate, 0);
		WRITE_ONCE(path->usual, 0);
		path->start_us = now;
		path->packets = 0;
	}
	path->used = jiffies;
	path->packets += packets;
	took = now - path->start_us;
	if ((s64)took < PATH_WINDOW_US)
		goto out;
	rate = min_t(u64, div64_u64(path->packets << 24, took), U32_MAX);
	usual = path->usual;
	if (rate > usual)
		usual += (rate - usual) / 4;
	else
		usual -= usual / 128;
	WRITE_ONCE(path->rate, rate);
	WRITE_ONCE(path->usual, usual);
	path->start_us = now;
	path->packets = 0;
out:
	spin_unlock_bh(&path->lock);
}

void __init tide_paths_init(void)
{
	int i;

	get_random_bytes(&tide_path_seed, sizeof(tide_path_seed));
	for (i = 0; i < ARRAY_SIZE(tide_paths); i++)
		spin_lock_init(&tide_paths[i].lock);
}
