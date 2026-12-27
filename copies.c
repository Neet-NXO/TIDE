// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Second copies of the few packets whose loss costs the most time. Which ones
 * is decided in tide.rs; this file finds out what kind of packet it is and sends
 * the copy, right behind the original.
 */
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/ratelimit.h>
#include <net/request_sock.h>
#include <net/tcp.h>

#include "tide.h"

static unsigned int copies = 7;
module_param(copies, uint, 0644);
MODULE_PARM_DESC(copies, "send twice: 1 handshake, 2 retransmissions, 4 end of data; sum, 0 = nothing (default: 7)");

/* A peer that only pretends to connect must not get us to flood somebody. */
static DEFINE_RATELIMIT_STATE(tide_syn_limit, HZ, 1000);

static bool tide_wants_copy(const struct sock *sk, const struct sk_buff *skb)
{
	const struct tcphdr *th = tcp_hdr(skb);
	struct tide_packet p = { .allowed = READ_ONCE(copies) };
	const struct tcp_sock *tp;

	if (!p.allowed)
		return false;
	/* SYN-ACK: there is no connection yet, only a request. That is a much
	 * smaller object, which has nothing beyond struct sock_common.
	 */
	if (sk->sk_state == TCP_NEW_SYN_RECV)
		sk = inet_reqsk(sk)->rsk_listener;
	if (!sk || !sk_fullsock(sk) || sk->sk_protocol != IPPROTO_TCP ||
	    READ_ONCE(inet_csk(sk)->icsk_ca_ops) != &tcp_tide_ops)
		return false;

	p.syn = th->syn;
	if (p.syn)
		return tide_rs_wants_copy(&p) && __ratelimit(&tide_syn_limit);
	if (sk->sk_state == TCP_LISTEN)
		return false;

	tp = tcp_sk(sk);
	p.len = skb->len - skb_transport_offset(skb) - th->doff * 4;
	p.segments = skb_is_gso(skb) ? skb_shinfo(skb)->gso_segs : 1;
	p.again = before(ntohl(th->seq), tp->snd_nxt);
	p.unsent = tp->write_seq - (p.again ? tp->snd_nxt :
				    ntohl(th->seq) + p.len);
	p.stuck = inet_csk(sk)->icsk_retransmits > 0;
	p.lost = tp->lost;
	p.room = sk_stream_memory_free(sk);
	return tide_rs_wants_copy(&p);
}

static unsigned int tide_copy_out(void *priv, struct sk_buff *skb,
				  const struct nf_hook_state *state)
{
	const struct sock *sk = skb->sk;
	struct sk_buff *copy;

	if (!sk)
		return NF_ACCEPT;
	/* A tunnel passes its own packet through here with the same owner. */
	if (state->pf == NFPROTO_IPV4 ? ip_hdr(skb)->protocol != IPPROTO_TCP :
	    ipv6_hdr(skb)->nexthdr != IPPROTO_TCP)
		return NF_ACCEPT;
	if (!tide_wants_copy(sk, skb))
		return NF_ACCEPT;
	/* The copy belongs to no socket, so it does not come here again. */
	copy = pskb_copy(skb, GFP_ATOMIC);
	if (copy)
		state->okfn(state->net, state->sk, copy);
	return NF_ACCEPT;
}

static const struct nf_hook_ops tide_hooks[] = {
	{
		.hook		= tide_copy_out,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP_PRI_LAST,
	},
#if IS_ENABLED(CONFIG_IPV6)
	{
		.hook		= tide_copy_out,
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

void tide_copies_exit(void)
{
	unregister_pernet_subsys(&tide_net_ops);
}
