/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Interface between glue.c and tide.rs. Keep the structures in step with the
 * ones there; both sides check the sizes.
 */
#ifndef TIDE_H
#define TIDE_H

#define TIDE_STATE_SIZE	104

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
	u32	in_flight;
	u32	cwnd;
	u32	cwnd_clamp;
	u32	mtu;
	u32	jiffies;
	u32	hz;
	u32	random;
	u32	prior_delivered;
	s32	sample_delivered;
	s32	losses;
	u32	acked;
	u32	path_rate;
	u32	path_usual;
	bool	app_limited;
	bool	blocked;
	bool	in_loss;
	bool	greedy;
};

struct tide_trace {
	u32	delivered;
	u32	state;
	u32	sent_state;
	u32	sample;
	u32	bw;
	u32	loss;
	u32	p0;
	u32	p0_pkts;
	u32	kappa;
	u32	rtt_us;
	u32	min_rtt_us;
	u32	w_cur;
	bool	queued;
	bool	empty;
	bool	excess;
	bool	app_limited;
	bool	rto;
	bool	rival;
};

struct tide_out {
	u64	pacing_rate;
	u32	cwnd;
	u32	traced;
	struct tide_trace trace;
};

struct tide_info {
	u32	bw;
	u32	min_rtt_us;
	u32	gain;
	u32	p0;
};

/* A packet on its way out, for copies.c */
struct tide_packet {
	u32	allowed;
	u32	len;
	u32	unsent;
	u32	segments;
	u32	lost;
	bool	syn;
	bool	again;
	bool	stuck;
	bool	room;
};

void tide_rs_init(void *state, u32 min_rtt_us, const struct tide_in *in,
		  struct tide_out *out);
void tide_rs_ack(void *state, const struct tide_in *in, struct tide_out *out);
void tide_rs_rto(void *state, u32 delivered, u32 lost);
void tide_rs_ecn(void *state);
u32 tide_rs_undo_cwnd(const void *state, u32 cwnd);
void tide_rs_info(const void *state, struct tide_info *info);
bool tide_rs_wants_copy(const struct tide_packet *packet);

extern struct tcp_congestion_ops tcp_tide_ops;

void tide_path_get(const struct sock *sk, u32 *rate, u32 *usual);
void tide_path_add(const struct sock *sk, u32 packets);
void tide_paths_init(void);

#ifdef CONFIG_NETFILTER
int tide_copies_init(void);
void tide_copies_exit(void);
#else
static inline int tide_copies_init(void) { return 0; }
static inline void tide_copies_exit(void) { }
#endif

#endif
