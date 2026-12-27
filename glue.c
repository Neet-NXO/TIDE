// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* The kernel side of the TIDE congestion control. The algorithm is in tide.rs;
 * this file only copies what it needs out of the socket and its decision back.
 * It is C because the layout of struct sock and the inline functions of the TCP
 * stack are only available there, unless the kernel itself was built with Rust.
 */
#define pr_fmt(fmt) "tcp_tide: " fmt

#include <linux/module.h>
#include <linux/version.h>
#include <linux/inet_diag.h>
#include <linux/random.h>
#include <net/tcp.h>

#include "tide.h"

#define TIDE_BW_SCALE	24	/* bandwidth: packets/us << 24 */
#define TIDE_LOSS_SCALE	16	/* loss rate: 1.0 == 65536 */

static bool greedy = true;
module_param(greedy, bool, 0644);
MODULE_PARM_DESC(greedy, "push BBR aside instead of sharing with it (default: Y)");

static const char * const tide_state_name[] = {
	"startup", "drain", "up", "down", "cruise", "probe_rtt", "compete",
	"compete_drain",
};

static void tide_fill(struct sock *sk, struct tide_in *in)
{
	const struct tcp_sock *tp = tcp_sk(sk);

	in->mstamp = tp->tcp_mstamp;
	in->pacing_rate = READ_ONCE(sk->sk_pacing_rate);
	in->max_pacing_rate = READ_ONCE(sk->sk_max_pacing_rate);
	in->srtt_us = tp->srtt_us;
	in->mdev_us = tp->mdev_us;
	in->delivered = tp->delivered;
	in->lost = tp->lost;
	in->in_flight = tcp_packets_in_flight(tp);
	in->cwnd = tp->snd_cwnd;
	in->cwnd_clamp = tp->snd_cwnd_clamp;
	in->mtu = tcp_mss_to_mtu(sk, tp->mss_cache);
	in->jiffies = tcp_jiffies32;
	in->hz = HZ;
	in->random = get_random_u32();
	in->blocked = tp->chrono_type > TCP_CHRONO_BUSY;
	in->in_loss = inet_csk(sk)->icsk_ca_state == TCP_CA_Loss;
	in->greedy = READ_ONCE(greedy);
}

static void tide_apply(struct sock *sk, const struct tide_out *out)
{
	if (out->pacing_rate != READ_ONCE(sk->sk_pacing_rate))
		WRITE_ONCE(sk->sk_pacing_rate, out->pacing_rate);
	WRITE_ONCE(tcp_sk(sk)->snd_cwnd, out->cwnd);
}

static void tide_trace(const struct sock *sk, const struct tide_trace *t)
{
	pr_debug("%u %s<-%s bw=%u B=%u p=%u p0=%u/%u k=%u rtt=%u min=%u q=%d empty=%d ex=%d al=%d rto=%d rival=%d w=%u\n",
		 ntohs(inet_sk(sk)->inet_dport), tide_state_name[t->state & 7],
		 tide_state_name[t->sent_state & 7], t->sample, t->bw, t->loss,
		 t->p0, t->p0_pkts, t->kappa, t->rtt_us, t->min_rtt_us,
		 t->queued, t->empty, t->excess, t->app_limited, t->rto,
		 t->rival, t->w_cur);
}

static void tide_main(struct sock *sk, const struct rate_sample *rs)
{
	struct tide_in in = {
		.rtt_us			= rs->rtt_us,
		.interval_us		= rs->interval_us,
		.prior_delivered	= rs->prior_delivered,
		.sample_delivered	= rs->delivered,
		.losses			= rs->losses,
		.acked			= rs->acked_sacked,
		.app_limited		= rs->is_app_limited,
	};
	struct tide_out out;

	tide_fill(sk, &in);
	tide_path_get(sk, &in.path_rate, &in.path_usual);
	tide_rs_ack(inet_csk_ca(sk), &in, &out);
	tide_apply(sk, &out);
	if (out.traced) {
		tide_path_add(sk, out.trace.delivered);
		tide_trace(sk, &out.trace);
	}
}

static void tide_init(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct tide_in in = {};
	struct tide_out out;

	WRITE_ONCE(sk->sk_pacing_rate, 0);
	tide_fill(sk, &in);
	tide_rs_init(inet_csk_ca(sk), tcp_min_rtt(tp), &in, &out);
	tide_apply(sk, &out);
	tp->snd_ssthresh = TCP_INFINITE_SSTHRESH;
	cmpxchg(&sk->sk_pacing_status, SK_PACING_NONE, SK_PACING_NEEDED);
}

static u32 tide_ssthresh(struct sock *sk)
{
	return tcp_sk(sk)->snd_ssthresh;	/* unused: we own cwnd */
}

static u32 tide_undo_cwnd(struct sock *sk)
{
	return tide_rs_undo_cwnd(inet_csk_ca(sk), tcp_sk(sk)->snd_cwnd);
}

static u32 tide_sndbuf_expand(struct sock *sk)
{
	return 3;	/* STARTUP keeps up to 2.5 BDP in flight */
}

static void tide_set_state(struct sock *sk, u8 new_state)
{
	const struct tcp_sock *tp = tcp_sk(sk);

	if (new_state == TCP_CA_Loss)
		tide_rs_rto(inet_csk_ca(sk), tp->delivered, tp->lost);
	else if (new_state == TCP_CA_CWR)
		/* ECN echo, or the local qdisc dropped */
		tide_rs_ecn(inet_csk_ca(sk));
}

static size_t tide_get_info(struct sock *sk, u32 ext, int *attr,
			    union tcp_cc_info *info)
{
	if (ext & (1 << (INET_DIAG_BBRINFO - 1)) ||
	    ext & (1 << (INET_DIAG_VEGASINFO - 1))) {
		struct tide_info t;
		u64 bw;

		tide_rs_info(inet_csk_ca(sk), &t);
		bw = (u64)t.bw * tcp_sk(sk)->mss_cache * USEC_PER_SEC >>
		     TIDE_BW_SCALE;
		memset(&info->bbr, 0, sizeof(info->bbr));
		info->bbr.bbr_bw_lo = (u32)bw;
		info->bbr.bbr_bw_hi = (u32)(bw >> 32);
		info->bbr.bbr_min_rtt = t.min_rtt_us;
		info->bbr.bbr_pacing_gain = t.gain;
		/* ss prints this as cwnd_gain: it is the loss floor p0 */
		info->bbr.bbr_cwnd_gain = t.p0 >> (TIDE_LOSS_SCALE - 8);
		*attr = INET_DIAG_BBRINFO;
		return sizeof(info->bbr);
	}
	return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
static void tide_cong_control(struct sock *sk, u32 ack, int flag,
			      const struct rate_sample *rs)
{
	tide_main(sk, rs);
}
#else
#define tide_cong_control tide_main
#endif

struct tcp_congestion_ops tcp_tide_ops __read_mostly = {
	.flags		= TCP_CONG_NON_RESTRICTED,
	.name		= "tide",
	.owner		= THIS_MODULE,
	.init		= tide_init,
	.cong_control	= tide_cong_control,
	.ssthresh	= tide_ssthresh,
	.undo_cwnd	= tide_undo_cwnd,
	.sndbuf_expand	= tide_sndbuf_expand,
	.set_state	= tide_set_state,
	.get_info	= tide_get_info,
};

static int __init tide_register(void)
{
	int err;

	BUILD_BUG_ON(TIDE_STATE_SIZE > ICSK_CA_PRIV_SIZE);
	BUILD_BUG_ON(sizeof(struct tide_in) != 112);
	BUILD_BUG_ON(sizeof(struct tide_out) != 72);
	tide_paths_init();
	err = tcp_register_congestion_control(&tcp_tide_ops);
	if (err)
		return err;
	err = tide_copies_init();
	if (err)
		tcp_unregister_congestion_control(&tcp_tide_ops);
	return err;
}

static void __exit tide_unregister(void)
{
	tide_copies_exit();
	tcp_unregister_congestion_control(&tcp_tide_ops);
}

module_init(tide_register);
module_exit(tide_unregister);

MODULE_AUTHOR("NXO");
MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION("TIDE: TCP congestion control for paths with random loss");
MODULE_VERSION("0.3");
