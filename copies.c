// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Sends packets a second time without waiting for a sign of loss. How many times,
 * and how long after the first, is decided in tide.rs.
 *
 * The stack does not know about these copies. They are made from its queue of
 * packets that are not confirmed yet, with a TCP header of their own, and touch
 * nothing else. The peer drops what it has already, and says so (DSACK), which
 * the stack must not take for its own retransmissions.
 */
#include <linux/module.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/ratelimit.h>
#include <linux/version.h>
#include <net/ip6_checksum.h>
#include <net/mptcp.h>
#include <net/tcp.h>

#include "tide.h"

uint tide_extra = 3;
module_param_named(extra, tide_extra, uint, 0644);
MODULE_PARM_DESC(extra, "send unconfirmed packets up to this many times more, 0 to 4 (default: 3)");

#define TIDE_BATCH	64	/* packets at a time */
#define TIDE_MARGIN	(1 << 20)

static atomic_t tide_flows = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(tide_no_flows);

/* ---- one copy ---- */

static void tide_header(const struct sock *sk, struct sk_buff *skb,
			const struct sk_buff *from)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	const struct inet_sock *inet = inet_sk(sk);
	u32 size = sizeof(struct tcphdr);
	struct tcphdr *th;

	if (tp->rx_opt.tstamp_ok)
		size += TCPOLEN_TSTAMP_ALIGNED;
	th = skb_push(skb, size);
	skb_reset_transport_header(skb);
	memset(th, 0, size);
	th->source = inet->inet_sport;
	th->dest = inet->inet_dport;
	th->seq = htonl(TCP_SKB_CB(from)->seq);
	th->ack_seq = htonl(tp->rcv_nxt);
	th->doff = size / 4;
	th->ack = 1;
	th->psh = 1;
	th->window = htons(min_t(u32, tcp_receive_window(tp) >> tp->rx_opt.rcv_wscale, U16_MAX));
	if (tp->rx_opt.tstamp_ok) {
		__be32 *option = (__be32 *)(th + 1);
		/* That of the original: with a newer one, the peer would discard
		 * older packets that arrive later (PAWS).
		 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
		u32 stamp = tcp_skb_timestamp_ts(tp->tcp_usec_ts, from);
#else
		u32 stamp = tcp_skb_timestamp(from);
#endif

		option[0] = htonl(TCPOPT_NOP << 24 | TCPOPT_NOP << 16 |
				  TCPOPT_TIMESTAMP << 8 | TCPOLEN_TIMESTAMP);
		option[1] = htonl(stamp + tp->tsoffset);
		option[2] = htonl(tp->rx_opt.ts_recent);
	}

#if IS_ENABLED(CONFIG_IPV6)
	if (inet_csk(sk)->icsk_af_ops->net_header_len == sizeof(struct ipv6hdr))
		th->check = ~csum_ipv6_magic(&inet6_sk(sk)->saddr, &sk->sk_v6_daddr,
					     skb->len, IPPROTO_TCP, 0);
	else
#endif
		th->check = ~csum_tcpudp_magic(inet->inet_saddr, inet->inet_daddr,
					       skb->len, IPPROTO_TCP, 0);
	skb->ip_summed = CHECKSUM_PARTIAL;
	skb->csum_start = skb_transport_header(skb) - skb->head;
	skb->csum_offset = offsetof(struct tcphdr, check);
}

/* Can we write the header ourselves? Not if it takes a signature or the mapping of
 * MPTCP, and not if the network card is going to encrypt the data.
 */
static bool tide_plain(const struct sock *sk)
{
#ifdef CONFIG_TCP_MD5SIG
	if (rcu_access_pointer(tcp_sk(sk)->md5sig_info))
		return false;
#endif
#ifdef CONFIG_TCP_AO
	if (rcu_access_pointer(tcp_sk(sk)->ao_info))
		return false;
#endif
#ifdef CONFIG_SOCK_VALIDATE_XMIT
	if (sk->sk_validate_xmit_skb)
		return false;
#endif
	return !sk_is_mptcp(sk);
}

static u32 tide_send_copy(struct sock *sk, struct sk_buff *from)
{
	u32 segments = tcp_skb_pcount(from);
	struct sk_buff *skb;

	tcp_skb_tsorted_save(from) {
		skb = __pskb_copy_fclone(from, MAX_TCP_HEADER, GFP_ATOMIC, false);
	} tcp_skb_tsorted_restore(from);
	if (!skb)
		return 0;
	skb->dev = NULL;	/* shares its place with the queue of the stack */
	skb->tstamp = 0;	/* now */
	tide_header(sk, skb, from);
	skb_shinfo(skb)->gso_segs = segments;
	skb_shinfo(skb)->gso_size = segments > 1 ? tcp_skb_mss(from) : 0;
	skb_shinfo(skb)->gso_type = segments > 1 ? sk->sk_gso_type : 0;
	skb_set_hash_from_sk(skb, sk);
	memset(skb->cb, 0, sizeof(skb->cb));
	inet_csk(sk)->icsk_af_ops->queue_xmit(sk, skb, &inet_sk(sk)->cork.fl);
	return segments;
}

/* ---- when ---- */

/* Is this a packet that we can handle, and is its copy number `nr` wanted? */
static bool tide_wanted(const struct tide_flow *f, struct sk_buff *skb, u32 nr)
{
	const struct tcp_skb_cb *cb = TCP_SKB_CB(skb);
	u32 copies = cb->sacked & TCPCB_RETRANS ? max(f->copies, f->copies_again) : f->copies;

	if (cb->tcp_flags & (TCPHDR_SYN | TCPHDR_FIN) || !skb->len || skb_zcopy(skb))
		return false;
	/* "2.5 copies" means the third one for every other packet */
	return copies > nr * 256 && (copies >= (nr + 1) * 256 ||
				     (cb->seq * GOLDEN_RATIO_32 >> 24) < copies % 256);
}

/* Send what is due. Copy number i is due (2^(i+1) - 1) * gap after the packet: soon,
 * since all wait for it, but the last ones late enough to outlive a burst of losses.
 */
static void tide_copies_due(struct sock *sk, struct tide_flow *f)
{
	u32 most = DIV_ROUND_UP(max(f->copies, f->copies_again), 256);
	u64 now = tcp_clock_us(), due[TIDE_MAX_COPIES], last;
	struct tcp_sock *tp = tcp_sk(sk);
	struct sk_buff *skb, *batch[TIDE_BATCH];
	u32 i, n = 0;

	most = min_t(u32, most, TIDE_MAX_COPIES);
	for (i = 0; i < TIDE_MAX_COPIES; i++) {
		due[i] = now - (u64)f->gap_us * ((2 << i) - 1);
		/* after a break do not start with old ones */
		if (i >= most || f->done_us[i] + 4 * f->gap_us < due[i])
			f->done_us[i] = i < most ? due[i] - 4 * f->gap_us : due[i];
	}
	f->behind = false;
	if (!most || !tide_plain(sk))
		return;
	/* the queue is sorted by the time when a packet was sent last */
	list_for_each_entry_reverse(skb, &tp->tsorted_sent_queue, tcp_tsorted_anchor) {
		u64 sent = tcp_skb_timestamp_us(skb);

		if (sent <= f->done_us[most - 1])
			break;
		for (i = 0; i < most; i++) {
			if (sent > due[i] || sent <= f->done_us[i])
				continue;
			if (tide_wanted(f, skb, i))
				batch[n++ % TIDE_BATCH] = skb;
			break;
		}
	}
	last = now;
	f->behind = n > TIDE_BATCH;
	if (f->behind) {	/* too many: the oldest ones now, the others next time */
		skb = batch[(n - TIDE_BATCH) % TIDE_BATCH];
		last = tcp_skb_timestamp_us(skb);
	}
	for (i = 0; i < most; i++)
		f->done_us[i] = max(f->done_us[i], min(due[i], last));
	for (i = 0; i < min_t(u32, n, TIDE_BATCH); i++)
		f->copied += tide_send_copy(sk, batch[(n - 1 - i) % TIDE_BATCH]);
}

static void tide_flow_free(struct tide_flow *f)
{
	kfree(f);
	if (atomic_dec_and_test(&tide_flows))
		wake_up(&tide_no_flows);
}

static ktime_t tide_tick(const struct tide_flow *f)
{
	return ns_to_ktime((f->behind ? 250U : max(f->gap_us / 4, 1000U)) * NSEC_PER_USEC);
}

static enum hrtimer_restart tide_timer(struct hrtimer *timer)
{
	struct tide_flow *f = container_of(timer, struct tide_flow, timer);
	struct sock *sk = f->sk;
	bool again = true;

	bh_lock_sock(sk);
	if (f->dead || sk->sk_state == TCP_CLOSE) {
		again = false;
	} else if (!sock_owned_by_user(sk)) {
		tide_copies_due(sk, f);
		again = (f->copies || f->copies_again) &&
			!list_empty(&tcp_sk(sk)->tsorted_sent_queue);
	}
	if (again)
		hrtimer_forward_now(timer, tide_tick(f));
	else
		f->armed = false;
	if (!again && f->dead)
		tide_flow_free(f);
	bh_unlock_sock(sk);
	if (again)
		return HRTIMER_RESTART;
	sock_put(sk);
	return HRTIMER_NORESTART;
}

/* On every ACK, with new orders from tide.rs. */
void tide_copies_run(struct sock *sk, struct tide_flow *f)
{
	tide_copies_due(sk, f);
	if (f->armed || !(f->copies || f->copies_again) ||
	    list_empty(&tcp_sk(sk)->tsorted_sent_queue))
		return;
	f->armed = true;
	sock_hold(sk);
	hrtimer_start(&f->timer, tide_tick(f),
		      HRTIMER_MODE_REL_PINNED_SOFT);
}

/* The peer reports what it got twice. The stack would conclude that it was too
 * quick with its retransmissions, and in the end wait for a whole round trip
 * longer before it takes a packet for lost. It ignores the report if there were
 * more of them than it sent retransmissions, so see to that.
 */
void tide_copies_count(struct sock *sk, struct tide_flow *f)
{
	struct tcp_sock *tp = tcp_sk(sk);

	f->dups += tp->dsack_dups - f->dups_shown;
	/* with a margin for the retransmissions until the next ACK */
	if (f->copied && tp->dsack_dups < tp->total_retrans + TIDE_MARGIN / 2)
		tp->dsack_dups = tp->total_retrans + TIDE_MARGIN;
	f->dups_shown = tp->dsack_dups;
}

struct tide_flow *tide_flow_new(struct sock *sk)
{
	struct tide_flow *f = kzalloc(sizeof(*f), GFP_ATOMIC);

	if (!f)
		return NULL;
	atomic_inc(&tide_flows);
	f->sk = sk;
	f->dups_shown = tcp_sk(sk)->dsack_dups;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	hrtimer_setup(&f->timer, tide_timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL_PINNED_SOFT);
#else
	hrtimer_init(&f->timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL_PINNED_SOFT);
	f->timer.function = tide_timer;
#endif
	return f;
}

/* The socket is locked. The timer may be running and wait for that lock, so it has
 * to clean up itself.
 */
void tide_flow_release(struct tide_flow *f)
{
	if (f->armed)
		f->dead = true;
	else
		tide_flow_free(f);
}

/* ---- handshake ---- */

#ifdef CONFIG_NETFILTER

/* These are sent before there is a tide_flow, and losing one costs a second. So
 * that nobody can make us flood others with SYN-ACKs, do not double too many.
 */
static DEFINE_RATELIMIT_STATE(tide_syn_limit, HZ, 1000);

static unsigned int tide_syn_out(void *priv, struct sk_buff *skb,
				 const struct nf_hook_state *state)
{
	const struct sock *sk = skb->sk;
	struct sk_buff *copy;

	if (!sk)	/* also our copy */
		return NF_ACCEPT;
	/* A tunnel passes its own packet through here with the same owner. */
	if (state->pf == NFPROTO_IPV4 ? ip_hdr(skb)->protocol != IPPROTO_TCP :
	    ipv6_hdr(skb)->nexthdr != IPPROTO_TCP)
		return NF_ACCEPT;
	if (!tcp_hdr(skb)->syn || !READ_ONCE(tide_extra))
		return NF_ACCEPT;
	/* SYN-ACK: there is no connection yet, only a request. That is a much
	 * smaller object, which has nothing beyond struct sock_common.
	 */
	if (sk->sk_state == TCP_NEW_SYN_RECV)
		sk = inet_reqsk(sk)->rsk_listener;
	if (!sk || !sk_fullsock(sk) || sk->sk_protocol != IPPROTO_TCP ||
	    READ_ONCE(inet_csk(sk)->icsk_ca_ops) != &tcp_tide_ops ||
	    !__ratelimit(&tide_syn_limit))
		return NF_ACCEPT;
	copy = pskb_copy(skb, GFP_ATOMIC);
	if (copy)
		state->okfn(state->net, state->sk, copy);
	return NF_ACCEPT;
}

static const struct nf_hook_ops tide_hooks[] = {
	{
		.hook		= tide_syn_out,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP_PRI_LAST,
	},
#if IS_ENABLED(CONFIG_IPV6)
	{
		.hook		= tide_syn_out,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP6_PRI_LAST,
	},
#endif
};

static int __net_init tide_net_init(struct net *net)
{
	return nf_register_net_hooks(net, tide_hooks, ARRAY_SIZE(tide_hooks));
}

static void __net_exit tide_net_exit(struct net *net)
{
	nf_unregister_net_hooks(net, tide_hooks, ARRAY_SIZE(tide_hooks));
}

static struct pernet_operations tide_net_ops = {
	.init	= tide_net_init,
	.exit	= tide_net_exit,
};

int __init tide_copies_init(void)
{
	ratelimit_set_flags(&tide_syn_limit, RATELIMIT_MSG_ON_RELEASE);
	return register_pernet_subsys(&tide_net_ops);
}

static void tide_hooks_exit(void)
{
	unregister_pernet_subsys(&tide_net_ops);
}

#else

int __init tide_copies_init(void) { return 0; }
static void tide_hooks_exit(void) { }

#endif

/* No connection uses us any more, but timers may still be running. */
void tide_copies_exit(void)
{
	tide_hooks_exit();
	wait_event(tide_no_flows, !atomic_read(&tide_flows));
	synchronize_rcu();
}
