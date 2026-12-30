/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* What the C files share, and the interface to tide.rs. Keep tide_in, tide_out,
 * tide_trace and tide_info in step with the ones there; both sides check the sizes.
 */
#ifndef TIDE_H
#define TIDE_H

#include <linux/hrtimer.h>
#include <net/inet_connection_sock.h>

#define TIDE_STATE_SIZE	320
#define TIDE_MAX_COPIES	4

struct tide_in {
	u64	mstamp;
	u64	pacing_rate;
	u64	max_pacing_rate;
	s64	rtt_us;
	s64	interval_us;
	u32	srtt_us;
	u32	mdev_us;
	u32	delivered;
	u32	lost;
	u32	sent;
	u32	copies;
	u32	dups;
	u32	in_flight;
	u32	cwnd;
	u32	cwnd_clamp;
	u32	window;
	u32	mtu;
	u32	random;
	u32	prior_delivered;
	s32	sample_delivered;
	s32	losses;
	u32	acked;
	u32	extra;
	u32	recalled;
	u32	late;
	bool	app_limited;
	bool	blocked;		/* by the window or our send buffer */
	bool	window_full;		/* by the window */
	bool	idle;
	bool	in_loss;
};

struct tide_trace {
	u32	sent_state;
	u32	sample;
	u32	bw;
	u32	loss;
	u32	p0;
	u32	rtt_us;
	u32	min_rtt_us;
	u32	want;
	u32	room;
	u32	waiting;
	u32	app_limited;
};

struct tide_out {
	u64	pacing_rate;
	u32	cwnd;
	u32	copies;
	u32	copies_again;
	u32	gap_us;
	/* retransmit at the first sign of loss */
	u32	eager;
	/* to remember for the next connection, 0 = nothing new */
	u32	loss;
	u32	traced;
	struct tide_trace trace;
};

struct tide_info {
	u32	bw;
	u32	min_rtt_us;
	u32	gain;
	u32	loss;
};

void tide_rs_init(void *state, u32 min_rtt_us, const struct tide_in *in,
		  struct tide_out *out);
void tide_rs_ack(void *state, const struct tide_in *in, struct tide_out *out);
void tide_rs_rto(void *state, u32 delivered, u32 lost);
void tide_rs_ecn(void *state);
u32 tide_rs_undo_cwnd(const void *state, u32 cwnd);
void tide_rs_info(const void *state, struct tide_info *info);

/* Per connection. The room that the kernel gives us only holds a pointer to it. */
struct tide_flow {
	u64	state[TIDE_STATE_SIZE / 8];	/* of tide.rs */

	/* copies.c: what to do, << 8, and until when it is done */
	u32	copies;
	u32	copies_again;
	u32	gap_us;
	u64	done_us[TIDE_MAX_COPIES];
	/* packets */
	u32	copied;
	u32	dups;
	u32	dups_shown;
	u32	late;
	u32	late_shown;

	struct sock	*sk;
	struct hrtimer	timer;
	bool	behind;		/* more is due than what we send at a time */
	bool	armed;
	bool	dead;
};

extern struct tcp_congestion_ops tcp_tide_ops;
extern uint tide_extra;

struct tide_flow *tide_flow_new(struct sock *sk);
void tide_flow_release(struct tide_flow *f);
void tide_copies_count(struct sock *sk, struct tide_flow *f);
void tide_copies_run(struct sock *sk, struct tide_flow *f);
int tide_copies_init(void);
void tide_copies_exit(void);

u32 tide_recall(const struct sock *sk);
void tide_remember(const struct sock *sk, u32 loss);

static inline struct tide_flow *tide_flow(const struct sock *sk)
{
	return *(struct tide_flow **)inet_csk_ca(sk);
}

#endif
