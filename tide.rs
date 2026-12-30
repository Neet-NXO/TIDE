// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! TIDE: sender-only TCP congestion control for bad paths. It goes for a high and
//! steady rate, not for few retransmissions, and it does not make room for others.
//!
//! Two things keep TCP slow on a long path that loses packets, and neither is the
//! capacity.
//!
//! 1. The sender takes loss and delay for its own fault and slows down. So here
//!    nothing but the delivery rate decides:
//!
//!    ```text
//!      p0   = loss that is still there in Down, when we send 25% less
//!      B    = max over 10 rounds of delivery_rate / (1 - p0)
//!      rate = gain * B, whatever gets lost and however long the queue is
//!    ```
//!
//!    ```text
//!      Startup -> Drain -> Cruise -> Up -> Down -> Cruise -> ...
//!    ```
//!
//! 2. The receive window of the peer, a few MB for most clients, cannot move past
//!    a hole, and TCP needs a round trip to notice one and another one if the
//!    retransmission gets lost as well. Most of the time everybody waits and the
//!    path is idle. So here, when the window is what we wait for, that idle time
//!    is used to send everything that is not confirmed again, some milliseconds
//!    apart and without waiting for a sign of loss, see [`Flow::plan_repeats`].
//!
//! Statistics are kept per round, that is one round trip but at least 5 ms. The
//! packets ACKed during a round were sent during the round before it, so every
//! verdict is about the state `sent`. That is the current state only for RTTs
//! below 5 ms, where a round covers several round trips.
//!
//! # Kernel code
//!
//! Everything the algorithm needs to know comes in through [`Input`], and what it
//! decides goes out through [`Output`]; the C files do the rest. So there is no
//! unsafe code here and no call to the kernel. The object must not refer to any
//! outside symbol. That includes the panic machinery: if the compiler cannot
//! prove that an index or a division is fine, linking the module fails. Hence
//! [`div`], and `wrapping_*` wherever a counter may wrap.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]

/// Bandwidth is in packets/us << 24, as in BBR.
const BW_SCALE: u32 = 24;
const BW_UNIT: u64 = 1 << BW_SCALE;
const GAIN_UNIT: u32 = 256;
/// Loss rate: 1.0 == 65536.
const LOSS_SCALE: u32 = 16;
const LOSS_UNIT: u32 = 1 << LOSS_SCALE;
/// `p0_lost` keeps 4 fractional bits.
const P0_FRAC: u32 = 4;
/// Copies per packet: 1.0 == 256.
const COPY_UNIT: u32 = 256;

const MS: u32 = 1000;
/// Window of the bandwidth filter, rounds.
const BW_ROUNDS: u32 = 10;
const ROUND_MIN_US: u32 = 5 * MS;
/// min_rtt is the minimum of the last 10 to 20 s.
const MIN_RTT_WIN_SECS: u32 = 10;
const CWND_MIN: u32 = 4;
/// First window.
const CWND_FIRST: u32 = 45;
/// Memory of the loss floor in packets, or 5 rounds if that is more.
const P0_MIN_PKTS: u32 = 2000;
/// Prior of the loss floor: this many packets without loss.
const P0_PRIOR: u32 = 50;
const P0_MAX: u32 = LOSS_UNIT / 2;
const LOSS_THRESH: u32 = LOSS_UNIT * 2 / 100;
/// Loss in a smaller round than this does not end Startup by itself, packets.
const STARTUP_LOSS_PKTS: u32 = 128;

/// So many packets without a late one show that the path keeps the order.
const ORDERLY_PKTS: u32 = 1500;

const NO_RTT: u32 = u32::MAX;

/* ---- interface to the C files, keep in step with tide.h ---- */

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Input {
    /// Clock of the TCP stack, us.
    pub mstamp: u64,
    pub pacing_rate: u64,
    pub max_pacing_rate: u64,
    /// From the rate sample. Negative: no valid RTT.
    pub rtt_us: i64,
    pub interval_us: i64,
    /// Smoothed RTT << 3 and mean deviation << 2.
    pub srtt_us: u32,
    pub mdev_us: u32,
    /// Lifetime counters, packets.
    pub delivered: u32,
    pub lost: u32,
    /// All that was sent, with retransmissions and copies.
    pub sent: u32,
    pub copies: u32,
    /// What the peer reports to have got twice.
    pub dups: u32,
    pub in_flight: u32,
    pub cwnd: u32,
    pub cwnd_clamp: u32,
    /// Receive window of the peer, packets.
    pub window: u32,
    /// Bytes on the wire per full packet.
    pub mtu: u32,
    pub random: u32,
    /// From the rate sample.
    pub prior_delivered: u32,
    pub sample_delivered: i32,
    pub losses: i32,
    pub acked: u32,
    /// Module parameter: at most so many copies of a packet.
    pub extra: u32,
    /// Loss rate of earlier connections to this address, only for init().
    pub recalled: u32,
    /// Packets that came late although they were not sent again.
    pub late: u32,
    pub app_limited: bool,
    /// Waiting for the peer's receive window or for our send buffer.
    pub blocked: bool,
    /// Waiting for the peer's receive window.
    pub window_full: bool,
    /// The application has nothing more to send right now.
    pub idle: bool,
    /// The stack is recovering from an RTO.
    pub in_loss: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Output {
    pub pacing_rate: u64,
    pub cwnd: u32,
    /// Copies per packet << 8: of what was sent once, and of retransmissions.
    pub copies: u32,
    pub copies_again: u32,
    /// Time to the first copy, us. The next ones wait for twice as long each.
    pub gap_us: u32,
    /// Retransmit at the first sign of loss, do not wait for late packets.
    pub eager: u32,
    /// Loss rate to remember for the next connection to this address, 0 = no news.
    pub loss: u32,
    /// A round ended, `trace` is valid.
    pub traced: u32,
    pub trace: Trace,
}

/// For the kernel log, see tide_trace() in glue.c.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Trace {
    pub sent_state: u32,
    pub sample: u32,
    pub bw: u32,
    pub loss: u32,
    pub p0: u32,
    pub rtt_us: u32,
    pub min_rtt_us: u32,
    pub want: u32,
    pub room: u32,
    pub waiting: u32,
    pub app_limited: u32,
}

/// For `ss -i`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Info {
    pub bw: u32,
    pub min_rtt_us: u32,
    pub gain: u32,
    pub loss: u32,
}

const _: () = assert!(core::mem::size_of::<Tide>() <= 320);
const _: () = assert!(core::mem::size_of::<Input>() == 128);
const _: () = assert!(core::mem::size_of::<Output>() == 80);

/// The entry points. `extern "C"` and `no_mangle` are all that is unsafe about
/// them: glue.c passes valid pointers to memory that nobody else uses, since the
/// stack holds the socket lock.
#[allow(unsafe_code)]
mod ffi {
    use super::*;

    #[no_mangle]
    pub extern "C" fn tide_rs_init(t: &mut Tide, min_rtt_us: u32, i: &Input, o: &mut Output) {
        *o = Flow { t, i }.init(min_rtt_us);
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_ack(t: &mut Tide, i: &Input, o: &mut Output) {
        Flow { t, i }.ack(o);
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_rto(t: &mut Tide, delivered: u32, lost: u32) {
        t.rto(delivered, lost);
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_ecn(t: &mut Tide) {
        t.ece = true;
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_undo_cwnd(t: &Tide, cwnd: u32) -> u32 {
        cwnd.max(t.prior_cwnd)
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_info(t: &Tide, info: &mut Info) {
        *info = Info {
            bw: t.bw.get(),
            min_rtt_us: t.min_rtt(),
            gain: t.state.pacing_gain(),
            loss: t.loss,
        };
    }
}

/* ---- arithmetic ---- */

/// Integer division that cannot panic. The callers never pass a zero.
#[inline]
fn div(a: u64, b: u32) -> u64 {
    if b == 0 {
        0
    } else {
        a / b as u64
    }
}

#[inline]
fn sat32(v: u64) -> u32 {
    v.min(u32::MAX as u64) as u32
}

/// Unlike `Ord::clamp` this cannot panic.
#[inline]
fn clamp<T: Ord>(v: T, lo: T, hi: T) -> T {
    v.max(lo).min(hi)
}

/// Is counter `a` ahead of `b`, both modulo 2^32?
#[inline]
fn after(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) < 0
}

fn isqrt(mut x: u64) -> u32 {
    let mut root = 0u64;
    let mut bit = 1u64 << 62;

    while bit > x {
        bit >>= 2;
    }
    while bit != 0 {
        if x >= root + bit {
            x -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root as u32
}

/// Packets that bandwidth `bw` delivers in `us` microseconds, rounded up.
#[inline]
fn pkts(bw: u32, us: u32) -> u32 {
    sat32((bw as u64 * us as u64 + BW_UNIT - 1) >> BW_SCALE)
}

/// Bandwidth of `n` packets in `us` microseconds.
#[inline]
fn bandwidth(n: u32, us: u32) -> u32 {
    sat32(div(n as u64 * BW_UNIT, us))
}

/// `rate` of `n`, for a loss rate.
#[inline]
fn part(rate: u32, n: u32) -> u32 {
    ((rate as u64 * n as u64) >> LOSS_SCALE) as u32
}

/// Burst factor kappa << 4. With lambda corrected for the run length that
/// independent loss produces by itself, (1 + lambda) / (1 - lambda) reduces to
/// 2 * L * (1 - p0) - 1, where L is the mean run length.
fn kappa_of(run_pkts: u32, run_cnt: u32, p0: u32) -> u32 {
    let k = (run_pkts * 32) / run_cnt.max(1); // 2L << 4

    clamp(part(k, LOSS_UNIT - p0.min(LOSS_UNIT)), 32, 33 << 4) - (1 << 4)
}

/// Standard deviation, in packets << 4, of the number of losses among `n` packets
/// when the true rate is `p` and `p` itself was estimated from `known` packets.
fn sigma(p: u32, n: u32, known: u32, kappa: u32) -> u32 {
    let mut var = ((p as u64 * LOSS_UNIT.wrapping_sub(p) as u64) >> LOSS_SCALE) * n as u64; // << 16

    if known != 0 {
        var = var.wrapping_add(div(var.wrapping_mul(n as u64), known));
    }
    isqrt(var.wrapping_mul(kappa as u64)) >> 6 // sqrt(x << 20) is << 10
}

/// Windowed maximum, the algorithm of lib/win_minmax.c in the kernel: the best
/// value and the runners-up that take over when it expires.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Max {
    s: [Sample; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Sample {
    t: u32,
    v: u32,
}

impl Max {
    #[inline]
    fn get(&self) -> u32 {
        self.s[0].v
    }

    fn reset(&mut self, t: u32, v: u32) {
        self.s = [Sample { t, v }; 3];
    }

    fn update(&mut self, window: u32, t: u32, v: u32) {
        let new = Sample { t, v };
        let [s0, s1, s2] = &mut self.s;

        if v >= s0.v || t.wrapping_sub(s2.t) > window {
            return self.reset(t, v);
        }
        if v >= s1.v {
            *s1 = new;
            *s2 = new;
        } else if v >= s2.v {
            *s2 = new;
        }

        let age = t.wrapping_sub(s0.t);

        if age > window {
            // The best one expired. The second may have as well.
            *s0 = *s1;
            *s1 = *s2;
            *s2 = new;
            if t.wrapping_sub(s0.t) > window {
                *s0 = *s1;
                *s1 = *s2;
                *s2 = new;
            }
        } else if s1.t == s0.t && age > window / 4 {
            *s1 = new;
            *s2 = new;
        } else if s2.t == s1.t && age > window / 2 {
            *s2 = new;
        }
    }
}

/* ---- state ---- */

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
enum State {
    #[default]
    Startup,
    Drain,
    Up,
    Down,
    Cruise,
}

impl State {
    #[inline]
    fn pacing_gain(self) -> u32 {
        match self {
            Self::Startup => GAIN_UNIT * 3,
            Self::Drain => GAIN_UNIT / 2,
            Self::Up => GAIN_UNIT * 5 / 4,
            Self::Down => GAIN_UNIT * 3 / 4,
            Self::Cruise => GAIN_UNIT,
        }
    }
}

/// Per connection.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Tide {
    /// B, max over `BW_ROUNDS`.
    bw: Max,
    /// Minimum RTT since `min_rtt_ms`, and in the 10 s before that.
    min_rtt_us: [u32; 2],
    min_rtt_ms: u32,

    // current round
    round_cnt: u32,
    /// Start time.
    round_us: u32,
    round_delivered: u32,
    /// Counters where loss counting starts.
    loss_delivered: u32,
    loss_lost: u32,
    /// Minimum RTT seen in this round.
    round_rtt_us: u32,
    /// How far the typical RTT is above the minimum of a round, smoothed.
    spread_us: u32,

    // loss floor
    p0_pkts: u32,
    /// << `P0_FRAC`
    p0_lost: u32,
    /// Mean loss run = run_pkts / run_cnt.
    run_pkts: u32,
    run_cnt: u32,
    /// The same, collected in this round.
    round_run_pkts: u32,
    round_run_cnt: u32,

    /// Startup: bandwidth to beat by 25%, and rounds that did not.
    full_bw: u32,
    full_bw_cnt: u32,
    /// Startup: when a queue showed up, 0 = there is none, and the delivery count
    /// at that time.
    queue_us: u32,
    queue_delivered: u32,
    /// Rounds until the next probe.
    rounds_left: u32,
    /// How often we may still check whether Startup has ended too early.
    checks: u32,
    /// Successful probes in a row.
    up_streak: u32,
    /// Window to restore after an RTO.
    prior_cwnd: u32,

    // copies
    /// Copies per packet that it takes to leave no holes, << 8.
    want: u32,
    /// Copies per packet that the path has room for, << 8.
    room: u32,
    /// New data that arrives per time, smoothed.
    rate: u32,
    /// Loss rate without copies of everything, smoothed.
    loss: u32,
    /// Something got lost on this connection.
    lossy: bool,
    /// Send copies of everything, not only of retransmissions.
    full: bool,
    /// Rounds since that started, and what arrived in them.
    trial_rounds: u32,
    trial_pkts: u32,
    trial_us: u32,
    trial_window: u32,
    /// Rounds to wait before the next try, and for how long after a failure.
    pause: u32,
    next_pause: u32,
    /// Counter at the start of the round, and copies per time, smoothed.
    round_copies: u32,
    copies_bw: u32,
    /// Retransmit at the first sign of loss, and rounds until we may do that.
    eager: bool,
    eager_pause: u32,
    next_eager_pause: u32,
    /// Copies of new data make packets look late. Rounds since the last ones.
    copied_rounds: u32,
    copies_seen: bool,
    /// Packets that came in order since one did not.
    orderly: u32,
    late: u32,
    /// Packets do come late.
    disorder: bool,
    /// Loss rates with and without, smoothed.
    eager_loss: u32,
    lazy_loss: u32,
    /// How much faster than B we send to fill the window, of what `peak_bw` allows.
    boost: u32,
    /// Rounds in a row with a queue.
    queued: u32,
    /// How many times in a row there still was a queue after we slowed down.
    stuck: u32,
    /// When we last had to wait for the window, ms, 0 = never.
    waiting_ms: u32,
    /// Fastest that anything arrived for a few ms, in this round and usually.
    burst_us: u32,
    burst_arrived: u32,
    burst_bw: u32,
    peak_bw: u32,
    /// Did we send faster than that, in this round and in the one before?
    tried: [bool; 2],
    /// Rounds left to look for more capacity, what we knew before, and rounds until
    /// the next time.
    search: u32,
    search_bw: u32,
    search_pause: u32,

    state: State,
    /// State in which the packets ACKed in this round were sent.
    sent: State,
    /// Some sample of the round was app limited.
    app_limited: bool,
    /// In this round we had to wait for the window of the peer or for our buffer.
    blocked: bool,
    /// In the last round, more got lost than usual.
    excess: bool,
    /// Loss rate of the last round.
    last_loss: u32,
    /// In this round the path was full at some time.
    filled: bool,
    /// In the last round it was, and there were copies as well.
    own_loss: bool,
    /// Loss counting of this round was restarted.
    loss_shifted: bool,
    /// An RTO polluted the loss count.
    rto_seen: bool,
    /// ECN echo or local drop in this round.
    ece: bool,
    in_loss: bool,
    /// The round measures the current state, see `ack()`.
    settled: bool,
    /// Left Startup on little evidence, may be wrong.
    early: bool,
}

impl Tide {
    #[inline]
    fn min_rtt(&self) -> u32 {
        self.min_rtt_us[0].min(self.min_rtt_us[1])
    }

    /// The loss floor. The prior keeps one unlucky first round, 10 of 21 packets
    /// say, from passing for a path that loses half of everything.
    fn p0(&self) -> u32 {
        div(
            (self.p0_lost as u64) << (LOSS_SCALE - P0_FRAC),
            self.p0_pkts.wrapping_add(P0_PRIOR),
        )
        .min(P0_MAX as u64) as u32
    }

    fn kappa(&self, p0: u32) -> u32 {
        if self.run_cnt < 4 {
            1 << 4
        } else {
            kappa_of(self.run_pkts, self.run_cnt, p0)
        }
    }

    /// Did `lost` out of `n` packets exceed the loss floor? Two-sample test,
    /// because the floor is an estimate as well. `min_rate` is the smallest excess
    /// that matters.
    fn loss_exceeds(&self, lost: u32, n: u32, kappa: u32, min_rate: u32, min_pkts: u32) -> bool {
        let known = self.p0_pkts.wrapping_add(P0_PRIOR);

        // As long as Startup lasts, an unknown floor gets the benefit of the doubt.
        // Afterwards it is zero until we know better: who joins when the queue is
        // full may never get to see it empty.
        let starting = self.state == State::Startup || self.sent == State::Startup;
        if n == 0 || self.p0_pkts == 0 && starting {
            return false;
        }
        let pooled = div(
            ((lost as u64) << LOSS_SCALE) + ((self.p0_lost as u64) << (LOSS_SCALE - P0_FRAC)),
            n.wrapping_add(known),
        ) as u32;
        // A floor known from a handful of packets must not make the test blind,
        // so count it as no less certain than the round itself.
        let noise = sigma(pooled, n, known.max(n), kappa).wrapping_mul(3) >> 4;

        lost > part(self.p0(), n).wrapping_add(noise.max(part(min_rate, n)).max(min_pkts))
    }

    /// Feed one round without self-inflicted loss into the loss floor.
    fn update_p0(&mut self, lost: u32, n: u32, changed: bool) {
        let cap = P0_MIN_PKTS.max(n.wrapping_mul(5));

        // The floor itself moved: do not let the old one outvote the new one.
        if changed && self.p0_pkts > n {
            self.p0_lost = div(self.p0_lost as u64 * n as u64, self.p0_pkts) as u32;
            self.p0_pkts = n;
        }
        while self.p0_pkts > cap {
            self.p0_pkts >>= 1;
            self.p0_lost >>= 1;
        }
        self.p0_pkts = self.p0_pkts.wrapping_add(n);
        self.p0_lost = self.p0_lost.wrapping_add(lost << P0_FRAC);

        if self.run_pkts > 0x7fff || self.run_cnt > 1000 {
            self.run_pkts >>= 1;
            self.run_cnt >>= 1;
        }
        self.run_pkts = self.run_pkts.wrapping_add(self.round_run_pkts.min(0x7fff));
        self.run_cnt = self.run_cnt.wrapping_add(self.round_run_cnt.min(0x7fff));
    }

    fn reset_bw(&mut self, bw: u32) {
        self.bw.reset(self.round_cnt, bw.max(1));
    }

    fn enter_startup(&mut self) {
        self.full_bw = 0;
        self.full_bw_cnt = 0;
        self.queue_us = 0;
        self.up_streak = 0;
    }

    /// The stack waits a quarter of a round trip before it takes a gap for a loss,
    /// if the path ever changed the order of packets. That is a long time if the
    /// window waits as well. So do without, but only on a path that keeps the order.
    fn watch_order(&mut self, p: u32, n: u32, late: u32) {
        let moved = late != self.late;
        let mut wrong = false;

        self.late = late;
        self.copied_rounds = if self.copies_seen {
            0
        } else {
            self.copied_rounds + 1
        };
        self.copies_seen = false;
        if self.rto_seen {
            return;
        }
        if self.eager {
            self.eager_loss = self.eager_loss - self.eager_loss / 4 + p / 4;
            wrong = self.eager_loss > self.lazy_loss * 2 + LOSS_UNIT * 5 / 100;
        } else {
            self.lazy_loss = self.lazy_loss - self.lazy_loss / 4 + p / 4;
        }
        if self.copied_rounds >= 3 {
            wrong |= moved;
            self.orderly = self.orderly.saturating_add(n);
        }
        if wrong {
            self.eager = false;
            self.disorder = true;
            self.orderly = 0;
            self.eager_pause = self.next_eager_pause;
            self.next_eager_pause = (self.next_eager_pause * 2).min(1024);
        } else if self.eager_pause != 0 {
            self.eager_pause -= 1;
        } else if !self.eager && self.orderly >= ORDERLY_PKTS {
            self.eager = true;
            self.disorder = false;
            self.eager_loss = self.lazy_loss;
        }
    }

    /// An RTO marks everything in flight as lost. That says nothing about the
    /// loss rate, so leave it out.
    fn rto(&mut self, delivered: u32, lost: u32) {
        self.rto_seen = true;
        self.loss_lost = lost;
        self.loss_delivered = delivered;
    }

    /// The round ends when this delivery count is ACKed: what was sent after it
    /// began, or, after an RTO, one round trip after that.
    fn round_end(&self) -> u32 {
        if self.rto_seen {
            self.loss_delivered.wrapping_add(1)
        } else {
            self.round_delivered
        }
    }
}

/// What the finished round showed.
struct Round {
    /// Packets whose fate became known.
    n: u32,
    /// Loss rate of the round.
    p: u32,
    /// Queueing delay, us.
    queue: u32,
    empty: bool,
    /// More loss than the floor explains, or ECN.
    congested: bool,
    /// Bandwidth sample, and B before it.
    bw: u32,
    old_bw: u32,
}

impl Round {
    /// Is there no queue, as far as we can tell? With jitter, few packets may all
    /// miss the minimum by a little.
    fn calm(&self, min_rtt_us: u32) -> bool {
        self.empty || self.n < STARTUP_LOSS_PKTS && self.queue <= min_rtt_us / 32
    }
}

/// A connection while the kernel is asking about it.
struct Flow<'a> {
    t: &'a mut Tide,
    i: &'a Input,
}

impl Flow<'_> {
    #[inline]
    fn now_us(&self) -> u32 {
        self.i.mstamp as u32
    }

    #[inline]
    fn now_ms(&self) -> u32 {
        (self.i.mstamp / MS as u64) as u32
    }

    #[inline]
    fn srtt(&self) -> u32 {
        self.i.srtt_us >> 3
    }

    /// Uniform integer in [lo, hi]. No call to `ack()` needs more than one.
    fn random(&self, lo: u32, hi: u32) -> u32 {
        lo + ((self.i.random as u64 * (hi - lo + 1) as u64) >> 32) as u32
    }

    /// RTT noise that is not a queue. On a jittery path min_rtt is an outlier and
    /// not even the minimum of a round gets back to it.
    ///
    /// The measure is how far the typical RTT is above the minimum of the same
    /// round. A queue raises both and hardly shows in it. A little is not jitter:
    /// when many flows share a shallow buffer, the queue goes up and down faster
    /// than any of them can tell. If that passed for an empty queue, the overflow
    /// would be learned as random loss.
    fn jitter_us(&self) -> u32 {
        (self.t.spread_us / 4 * 3).saturating_sub(self.t.min_rtt() / 16)
    }

    /// Highest queueing delay at which the queue still counts as empty.
    fn empty_us(&self) -> u32 {
        clamp(self.t.min_rtt() / 8, 100, MS).wrapping_add(self.jitter_us())
    }

    /// Did we have to wait for the window of the peer, or for our send buffer, in
    /// the last `rounds` round trips?
    fn waited(&self, rounds: u32) -> bool {
        self.t.waiting_ms != 0
            && self.now_ms().wrapping_sub(self.t.waiting_ms) <= self.srtt() / MS * rounds + 2
    }

    fn waiting(&self) -> bool {
        self.waited(1)
    }

    /* ---- rate and window ---- */

    /// Startup may take a path that has just become longer for a queue, or a burst
    /// of random loss for an overflow. So see at once whether twice as much gets
    /// through. If the pipe was full after all, that costs one round trip.
    fn checking(&self) -> bool {
        self.t.state == State::Up && self.t.checks != 0
    }

    fn gain(&self) -> u32 {
        if self.checking() {
            GAIN_UNIT * 2
        } else {
            self.t.state.pacing_gain()
        }
    }

    /// Pacing rate in bytes/s for `gain` * `bw`.
    fn pacing_rate(&self, bw: u32, gain: u32) -> u64 {
        let mut current = self.i.pacing_rate;
        let mut rate = bw as u64;

        if bw == 0 && self.i.srtt_us != 0 {
            // No sample yet, but an RTT: replace the guess made in init.
            rate = div(self.i.cwnd as u64 * BW_UNIT, self.srtt().max(1));
            current = 0;
        }
        if rate == 0 {
            return current;
        }
        rate = rate.wrapping_mul(gain as u64) >> 8;
        rate = rate.wrapping_mul(self.i.mtu as u64);
        // rate is bytes/us << 24; split the shift to stay inside 64 bits
        rate = (rate >> 12).wrapping_mul(1_000_000) >> 12;
        rate = rate.min(self.i.max_pacing_rate);
        if self.t.state != State::Startup || rate > current {
            rate
        } else {
            current
        }
    }

    fn target_cwnd(&self) -> u32 {
        let t = &*self.t;
        let (bw, min_rtt) = (t.bw.get(), t.min_rtt());

        if bw == 0 || min_rtt == NO_RTT {
            return CWND_FIRST;
        }
        // Half a BDP more than what travels, for ACKs that come late or in bunches and
        // for an RTT that goes up. More only makes a queue that nobody needs, unless
        // it is not ours alone: the share of the path is the share of the queue.
        let bdp = pkts(bw, min_rtt);
        let window = if t.state == State::Startup || self.checking() || t.stuck >= 2 {
            (bdp / 2).wrapping_mul(5)
        } else {
            (bdp / 2).wrapping_mul(3)
        };
        // 10 ms for delayed, stretched and aggregated ACKs, plus headroom. Less on
        // a short path, where 10 ms would be many BDP and let a TSO burst through
        // that the buffer cannot take. With jitter the typical RTT is well above
        // min_rtt.
        let slack = pkts(bw, min_rtt.wrapping_mul(2).min(10 * MS));

        window
            .wrapping_add(slack)
            .wrapping_add(clamp(slack, 4, 64))
            .wrapping_add(pkts(bw, self.jitter_us().wrapping_mul(2)))
    }

    fn next_cwnd(&mut self) -> u32 {
        let target = self.target_cwnd();
        let i = self.i;
        let t = &mut *self.t;
        let mut cwnd = i.cwnd;

        // An RTO on a lossy path is mostly a lost retransmission. The RTO marks
        // all of the flight as lost, so take the slow start below for a round
        // trip, until SACKs have told what really is missing. Then continue where
        // we stopped.
        if t.in_loss && !i.in_loss || i.in_loss && !t.rto_seen {
            cwnd = cwnd.max(t.prior_cwnd.min(target));
        }
        t.in_loss = i.in_loss;

        // Grow by what was delivered: after an RTO this is slow start. In Startup
        // never go below the initial window.
        let grown = cwnd.wrapping_add(i.acked);
        if t.state == State::Startup && i.delivered < CWND_FIRST {
            cwnd = grown;
        } else if t.state == State::Startup && !i.in_loss {
            cwnd = cwnd.max(grown.min(target));
        } else {
            cwnd = grown.min(target);
        }
        cwnd = clamp(cwnd, CWND_MIN, i.cwnd_clamp);
        if !i.in_loss {
            t.prior_cwnd = cwnd;
        }
        cwnd
    }

    /* ---- rounds ---- */

    fn start_round(&mut self, next: State) {
        let (now, i) = (self.now_us(), self.i);
        let t = &mut *self.t;

        t.sent = t.state;
        t.state = next;
        t.round_cnt = t.round_cnt.wrapping_add(1);
        t.round_us = now;
        t.round_delivered = i.delivered;
        t.loss_delivered = i.delivered;
        t.loss_lost = i.lost;
        t.round_rtt_us = NO_RTT;
        t.round_run_pkts = 0;
        t.round_run_cnt = 0;
        t.app_limited = false;
        t.blocked = false;
        t.filled = false;
        t.loss_shifted = false;
        t.rto_seen = false;
        t.ece = false;
        t.settled = false;
    }

    fn end_round(&mut self, o: &mut Output) {
        let i = self.i;
        let (state, sent) = (self.t.state, self.t.sent);
        let min_rtt = self.t.min_rtt();
        let elapsed = self.now_us().wrapping_sub(self.t.round_us).max(1);
        let lost = i.lost.wrapping_sub(self.t.loss_lost);
        let n = lost
            .wrapping_add(i.delivered)
            .wrapping_sub(self.t.loss_delivered)
            .max(1);
        let p0 = self.t.p0();
        let kappa = self.t.kappa(p0);
        let old_bw = self.t.bw.get();
        let has_rtt = self.t.round_rtt_us != NO_RTT;
        let queue = if has_rtt {
            self.t.round_rtt_us.saturating_sub(min_rtt)
        } else {
            0
        };
        if has_rtt {
            let spread = self.srtt().saturating_sub(self.t.round_rtt_us);
            let old = self.t.spread_us;
            self.t.spread_us = if old == 0 {
                spread
            } else {
                old - old / 8 + spread / 8
            };
        }
        let empty = has_rtt && queue <= self.empty_us();
        let t = &mut *self.t;

        // While Startup lasts, rounds are small and nobody knows yet how bursty the
        // path is. Without any sign of a queue, take a run of losses for the one
        // event that it is.
        let mut test_kappa = kappa;
        if empty && t.round_run_cnt != 0 && (state == State::Startup || t.early) {
            test_kappa = kappa.max(kappa_of(t.round_run_pkts, t.round_run_cnt, p0));
        }

        let p = div((lost as u64) << LOSS_SCALE, n) as u32;
        let sent_bw = bandwidth(n, elapsed);
        // the first rounds of Startup are small, demand more there
        let least = if state == State::Startup { 8 } else { 2 };
        let excess = !t.rto_seen && t.loss_exceeds(lost, n, test_kappa, LOSS_THRESH, least);
        // The benefit of the doubt is for going on, not for the floor.
        let doubtful =
            excess || test_kappa != kappa && t.loss_exceeds(lost, n, kappa, LOSS_THRESH, 8);
        let below = part(p0, n)
            > lost
                .wrapping_add(2)
                .wrapping_add(sigma(p0, n, t.p0_pkts, kappa).wrapping_mul(3) >> 4);

        // Learn the floor only where our own rate cannot be the cause, and only
        // with the queue really empty, not just short: a shallow buffer that several
        // flows keep full never gets long, and its overflow would pass for random
        // loss. Then all of them compensate for it, send more, lose more, and so
        // on. Drain is slow, but what it sees lost was sent by Startup. A round
        // that did not fill the pipe counts if it really was slow; otherwise every
        // one of them could push the floor up by just under LOSS_THRESH.
        let copied = i.copies.wrapping_sub(t.round_copies);
        t.round_copies = i.copies;
        t.copies_bw = if t.copies_seen {
            0 // those of new data come when there is nothing else to do
        } else {
            t.copies_bw - t.copies_bw / 4 + bandwidth(copied, elapsed) / 4
        };
        // Only believe good news if copies on a full path have added to the loss, or if
        // we lost much more in the round before: what was retransmitted then may have
        // got lost as well. What counts are copies that were sent in the same round as
        // what is ACKed now.
        let own = (t.own_loss || t.excess && t.last_loss / 2 > p) && lost > part(p0, n);
        t.last_loss = p;
        // In Down there are only copies while the path has room for them, see ack().
        t.own_loss = t.filled && copied > n / 16 && state != State::Down;
        if empty && !t.rto_seen && !t.ece && !own {
            if sent == State::Down {
                t.update_p0(lost, n, excess || below);
            } else if !doubtful
                && (sent == State::Startup
                    || (t.app_limited || t.blocked)
                        && sent != State::Up
                        && sent_bw < old_bw / 4 * 3)
            {
                t.update_p0(lost, n, false);
            }
        } else if sent == State::Down {
            // Could not check. A floor that is never confirmed fades, so that a
            // wrong one cannot keep the queue full for good.
            t.p0_pkts -= t.p0_pkts / 8;
            t.p0_lost -= t.p0_lost.div_ceil(8);
        }

        // Bandwidth sample. Compensate confirmed random loss only: the floor minus
        // its standard error, and at most 7/8 of it. With full compensation every
        // sending rate above the capacity sustains itself, because the overflow it
        // causes, once taken for random, is made up for.
        let mut margin = p0 / 8;
        if t.p0_pkts != 0 {
            let error = (sigma(p0, t.p0_pkts, 0, kappa) as u64) << (LOSS_SCALE - 4);
            margin = margin.max(div(error, t.p0_pkts) as u32);
        }
        let mut comp = p.min(p0.saturating_sub(margin));
        // Below 1 ms a single TSO burst overflows a small buffer at any rate, so
        // what is left after slowing down is not random.
        if min_rtt < MS {
            comp = 0;
        }
        let raw = bandwidth(i.delivered.wrapping_sub(t.round_delivered), elapsed);
        let bw = sat32(div(
            (raw as u64) << LOSS_SCALE,
            LOSS_UNIT.wrapping_sub(comp),
        ));
        if !t.app_limited || bw >= old_bw {
            t.bw.update(BW_ROUNDS, t.round_cnt, bw.max(1));
        }

        // A policer lets a burst through and then nothing more; ACKs that come in
        // bunches look like a fast path. The loss tells.
        t.excess = excess;
        t.watch_order(p, n, i.late);
        if sent != State::Down {
            t.boost = if excess {
                (t.boost / 4 * 3).max(32)
            } else {
                (t.boost + 16).min(256)
            };
        }

        let r = Round {
            n,
            p,
            queue,
            empty,
            congested: excess || t.ece,
            bw,
            old_bw,
        };
        if !self.t.rto_seen {
            self.plan_repeats(
                i.delivered.wrapping_sub(self.t.round_delivered),
                elapsed,
                lost,
                p,
                queue,
            );
        }
        let next = match state {
            State::Startup => self.after_startup(&r),
            State::Drain => state, // left from ack()
            State::Up | State::Down | State::Cruise => self.after_cruise(&r),
        };

        let waiting = self.waiting();
        let t = &*self.t;
        // An exact 0 would say that there is no news.
        if !t.full && !t.rto_seen {
            o.loss = t.loss.max(1);
        }
        o.traced = 1;
        o.trace = Trace {
            sent_state: sent as u32,
            sample: bw,
            bw: t.bw.get(),
            loss: p,
            p0: t.p0(),
            rtt_us: t.round_rtt_us,
            min_rtt_us: t.min_rtt(),
            want: t.want,
            room: t.room,
            waiting: waiting as u32,
            app_limited: (t.app_limited || t.blocked) as u32,
        };
        self.start_round(next);
    }

    fn after_startup(&mut self, r: &Round) -> State {
        let min_rtt = self.t.min_rtt();
        let t = &mut *self.t;

        if !r.congested && (t.app_limited || t.blocked || t.rto_seen) {
            return State::Startup; // did not send enough to learn anything
        }
        let grew = r.bw >= (t.full_bw / 4).wrapping_mul(5);
        if grew {
            t.full_bw = r.bw.max(1);
            t.full_bw_cnt = 0;
        } else {
            t.full_bw_cnt += 1;
        }
        // Leave when the rate has stopped growing for three rounds, like BBR, or
        // sooner if there is a queue or the loss that three times the capacity
        // would cause. But at a full pipe the rate does not break down. If it
        // does, something else stalled us; and if it still grows in spite of the
        // loss, the pipe is not full. Loss and rate of a small round are mostly
        // chance, and leaving at a hundredth of the capacity is hard to make up for.
        let held = r.bw >= t.full_bw / 4 * 3 && r.n >= STARTUP_LOSS_PKTS;
        let full = t.ece
            || r.congested
                && !grew
                && (!r.empty || t.full_bw_cnt == 2 || held && r.p > LOSS_UNIT / 4);
        if !full && t.full_bw_cnt < 3 {
            return State::Startup;
        }
        t.reset_bw(r.bw.max(t.full_bw));
        let few = r.n < STARTUP_LOSS_PKTS && r.calm(min_rtt);
        t.early = t.full_bw_cnt < 3 && r.empty || few;
        if t.full_bw_cnt == 3 && !few {
            t.checks = 0;
        }
        t.full_bw_cnt = 0;
        State::Drain
    }

    /// Up, Down and Cruise. The default walk is Up, Down, some rounds of Cruise.
    fn after_cruise(&mut self, r: &Round) -> State {
        let state = self.t.state;
        let bdp = pkts(self.t.bw.get(), self.t.min_rtt());
        let rounds = self.random(3, 7);
        let long = clamp(self.t.min_rtt() / 4, 8 * MS, 60 * MS).wrapping_add(self.jitter_us());
        let t = &mut *self.t;

        // stop doubting once a queue or enough data was seen
        if t.sent != State::Startup
            && t.sent != State::Drain
            && (!r.calm(t.min_rtt()) && t.round_rtt_us != NO_RTT || t.p0_pkts > 200)
        {
            t.early = false;
        }
        if t.sent == State::Down && state != State::Down && t.round_rtt_us != NO_RTT {
            t.stuck = if r.queue > long { t.stuck + 1 } else { 0 };
        }
        if t.sent == State::Up {
            // What did probing 25% faster show?
            if r.bw > (r.old_bw / 10).wrapping_mul(11) {
                // It paid off, go again. After three times in a row the path has
                // clearly changed.
                t.up_streak += 1;
                if t.up_streak == 3 || t.early || t.checks != 0 {
                    t.checks = t.checks.saturating_sub(1);
                    t.enter_startup();
                    return State::Startup;
                }
                return State::Up;
            }
            t.up_streak = 0;
            t.checks = 0;
        }
        match state {
            State::Up => State::Down,
            State::Down => {
                // Down also is for min_rtt: go on until our own queue is gone.
                if self.i.in_flight > bdp.wrapping_add(bdp / 8) && t.rounds_left != 0 {
                    t.rounds_left -= 1;
                    return State::Down;
                }
                t.rounds_left = rounds;
                State::Cruise
            }
            _ if t.rounds_left <= 1 => {
                t.rounds_left = 2;
                State::Up
            }
            _ => {
                t.rounds_left -= 1;
                State::Cruise
            }
        }
    }

    /// Startup, on every ACK: leave as soon as the queue is clearly standing. By
    /// the end of the round a long path would already have overflowed its buffer.
    fn check_startup_queue(&mut self) {
        let now = self.now_us() | 1;
        let min_rtt = self.t.min_rtt();
        let i = self.i;
        let t = &mut *self.t;

        if i.rtt_us < 0 {
            return;
        }
        let noise = (i.mdev_us >> 1).min(i.srtt_us >> 6);
        // With jitter hardly any packet gets near the minimum of the path.
        let target = clamp(min_rtt / 8, 4 * MS, 16 * MS)
            .wrapping_add(noise)
            .wrapping_add(t.spread_us);
        if i.rtt_us - min_rtt as i64 <= target as i64 {
            t.queue_us = 0;
            return;
        }
        if t.queue_us == 0 {
            t.queue_us = now;
            t.queue_delivered = i.delivered;
            return;
        }
        let us = now.wrapping_sub(t.queue_us);
        let n = i.delivered.wrapping_sub(t.queue_delivered);
        if us < (min_rtt / 8).max(10 * MS) || n < 64 {
            return;
        }
        let bw = sat32(div(
            div(n as u64 * BW_UNIT, us).wrapping_mul(LOSS_UNIT as u64),
            LOSS_UNIT - t.p0().min(P0_MAX),
        ));
        // B is the mean of a round trip. If packets arrive faster than that now, the
        // rate is still growing, so the pipe is not full and this is jitter. And if
        // they arrive much slower, we are stalled, by the receive window say.
        if bw / 6 * 5 > t.bw.get() || bw < t.bw.get() / 4 * 3 {
            t.queue_us = now;
            t.queue_delivered = i.delivered;
            return;
        }
        t.reset_bw(bw);
        t.full_bw_cnt = 0;
        self.start_round(State::Drain);
    }

    /* ---- copies ---- */

    /// How many copies does a retransmission need? With a window of several round
    /// trips there is time to try again and again before anybody has to wait. How
    /// often, on average, would a packet get lost too many times in a window?
    fn again_needed(&self) -> u32 {
        let t = &*self.t;
        let most = self.i.extra;
        let trips = self.i.window / pkts(t.peak_bw, self.srtt()).max(1);

        if trips < 2 {
            return most;
        }
        // lost at first, and then every time with all of its copies
        let mut copies = 0;
        while copies < most {
            let mut left = (self.i.window.min(1 << 20) as u64) << 8;
            for _ in 0..(1 + (trips.min(8) - 1) * (1 + copies)).min(24) {
                left = (left * t.loss as u64) >> LOSS_SCALE;
            }
            if left < 256 / 10 {
                break;
            }
            copies += 1;
        }
        copies
    }

    /// How fast do packets arrive while they do? If we send faster than the path can
    /// carry, that is its capacity, and otherwise it is at least that much.
    fn watch_bursts(&mut self) {
        let now = self.now_us();
        let span = clamp(self.srtt() / 16, 8 * MS, 20 * MS);
        let arrived = self.i.delivered.wrapping_add(self.i.dups);
        let t = &mut *self.t;
        let us = now.wrapping_sub(t.burst_us);

        if us < span {
            return;
        }
        if us < span * 2 {
            let bw = bandwidth(arrived.wrapping_sub(t.burst_arrived), us);
            t.burst_bw = t.burst_bw.max(bw);
        }
        t.burst_us = now;
        t.burst_arrived = arrived;
    }

    /// How many copies does it take, and does the path have room for them?
    ///
    /// Copies hide how much gets lost, but we do not need to know. Holes that are
    /// left tell that there were not enough. If there are none for a long time, there
    /// may have been too many.
    fn plan_repeats(&mut self, n: u32, us: u32, holes: u32, p: u32, queue: u32) {
        let rate = bandwidth(n, us);
        let long = clamp(self.t.min_rtt() / 5, 15 * MS, 60 * MS).wrapping_add(self.jitter_us());
        let (waiting, most) = (self.waiting(), self.i.extra * COPY_UNIT);
        let window = self.i.window.min(1 << 20);
        let ideal = bandwidth(window, self.srtt().max(1));
        let t = &mut *self.t;

        // in packets sent, not arrived
        t.burst_bw = sat32(div(
            (t.burst_bw as u64) << LOSS_SCALE,
            LOSS_UNIT - t.p0().min(P0_MAX),
        ));
        let old = t.peak_bw;
        t.peak_bw = if t.burst_bw > old {
            old / 2 + t.burst_bw / 2
        } else if t.tried[1] {
            old - old / 8 + t.burst_bw / 8
        } else {
            // we did not send any faster, so that says nothing
            old - old / 64
        };
        t.tried = [false, t.tried[0]];
        t.burst_bw = 0;
        if !t.full {
            t.rate = if t.rate == 0 {
                rate
            } else {
                t.rate - t.rate / 8 + rate / 8
            };
        }
        t.lossy |= holes != 0;
        if !t.full {
            t.loss = t.loss - t.loss / 8 + p / 8;
            // what leaves a hole in one of four windows
            let mut left = (window as u64 * t.loss as u64) >> LOSS_SCALE << 8;
            t.want = 0;
            while left > 64 && t.want < most {
                left = (left * t.loss as u64) >> LOSS_SCALE;
                t.want += COPY_UNIT;
            }
        } else if holes > 1 {
            t.want += COPY_UNIT / 2;
        } else if holes != 0 {
            t.want += COPY_UNIT / 4;
        } else {
            t.want -= t.want.min(4);
        }
        t.want = t.want.min(most);

        // With copies of everything, the window is on its way all the time, as far as
        // the path can carry that many times as much. Without, there is a hole to
        // wait for in about every window, which takes another round trip.
        let full = div(
            t.peak_bw as u64 / 10 * 9 * COPY_UNIT as u64,
            COPY_UNIT + t.want,
        )
        .min(ideal as u64);
        let holes = part(t.loss, window);
        let model = sat32(ideal as u64 - div(ideal as u64 / 20 * 11 * holes as u64, holes + 1));
        t.room = sat32(div(full * 256, t.rate.max(model).max(1)));

        t.queued = if queue > long { t.queued + 1 } else { 0 };

        // The path may have less room than it seems, others may want it as well. So
        // see whether it really makes us faster.
        if t.full {
            t.trial_rounds += 1;
            if t.trial_rounds > 2 {
                t.trial_pkts = t.trial_pkts.wrapping_add(n);
                t.trial_us = t.trial_us.wrapping_add(us);
            }
            let mut good = t.queued < 3;
            if window / 10 * 9 > t.trial_window {
                // still growing: too early to tell
                t.trial_window = window;
                t.trial_rounds = 0;
                t.trial_pkts = 0;
                t.trial_us = 0;
            } else if t.trial_rounds == 12 {
                let got = bandwidth(t.trial_pkts, t.trial_us);
                good = got / 11 * 10 > t.rate && got > model;
                t.trial_rounds = 2;
                t.trial_pkts = 0;
                t.trial_us = 0;
                if good {
                    t.next_pause = 48;
                }
            }
            if !waiting || t.want < COPY_UNIT / 2 {
                t.full = false;
            } else if !good {
                t.full = false;
                t.pause = t.next_pause;
                t.next_pause = (t.next_pause * 2).min(1024);
            }
        } else if t.pause != 0 {
            t.pause -= 1;
        } else if !waiting || t.want < COPY_UNIT / 2 || t.queued != 0 {
            t.search = 0;
        } else if t.room <= 330 {
            // Not enough, as far as we know. But we may never have sent any faster:
            // so do that for a few rounds, and longer if it helps.
            if t.search_pause != 0 {
                t.search_pause -= 1;
            } else if t.search != 0 && t.excess {
                // that was all, a policer maybe
                t.search = 0;
                t.search_pause = 512;
            } else if t.search == 0 || t.peak_bw / 5 * 4 > t.search_bw {
                t.search = 6;
                t.search_bw = t.peak_bw;
            } else {
                t.search -= 1;
                if t.search == 0 {
                    t.search_pause = 64;
                }
            }
        } else {
            t.search = 0;
            t.full = true;
            t.trial_window = window;
            t.trial_rounds = 0;
            t.trial_pkts = 0;
            t.trial_us = 0;
        }
    }

    /* ---- entry points ---- */

    fn update_min_rtt(&mut self) {
        let now = self.now_ms();
        let i = self.i;
        let t = &mut *self.t;

        if i.rtt_us < 0 {
            return;
        }
        let rtt = (i.rtt_us as u32).max(1);
        t.round_rtt_us = t.round_rtt_us.min(rtt);
        if now.wrapping_sub(t.min_rtt_ms) >= MIN_RTT_WIN_SECS * 1000 {
            t.min_rtt_us = [rtt, t.min_rtt_us[0]];
            t.min_rtt_ms = now;
        }
        t.min_rtt_us[0] = t.min_rtt_us[0].min(rtt);
    }

    fn ack(&mut self, o: &mut Output) {
        let i = self.i;

        o.traced = 0;
        o.loss = 0;
        self.update_min_rtt();
        self.watch_bursts();
        if i.window_full {
            self.t.waiting_ms = self.now_ms().max(1);
        }

        let now = self.now_us();
        let min_rtt = self.t.min_rtt();
        let t = &mut *self.t;
        t.app_limited |= i.app_limited;
        t.blocked |= i.blocked;
        if i.losses > 0 && t.round_run_pkts < 0x7000 {
            t.round_run_pkts += i.losses.min(0x0fff) as u32;
            t.round_run_cnt += 1;
        }

        let elapsed = now.wrapping_sub(t.round_us);
        // RACK may wait min_rtt / 4 before it declares a loss, so losses of the Up
        // round still come in now, maybe all of them at once when its timer expires.
        // Keep them out of the floor.
        if t.sent == State::Down && !t.loss_shifted && !t.rto_seen && elapsed > min_rtt / 2 {
            t.loss_shifted = true;
            t.loss_delivered = i.delivered;
            t.loss_lost = i.lost;
            t.round_run_pkts = 0;
            t.round_run_cnt = 0;
        }

        if i.sample_delivered > 0 && i.interval_us > 0 {
            self.sample(elapsed, o);
        }

        if self.t.state == State::Drain && i.in_flight <= pkts(self.t.bw.get(), min_rtt) {
            self.t.rounds_left = if self.t.early || self.t.checks != 0 {
                1
            } else {
                self.random(3, 7)
            };
            self.start_round(State::Cruise);
        }

        // When the window is the limit it also keeps us from sending too much, and
        // what matters is to fill it as soon as it opens.
        let waiting = self.waiting();
        let mut gain = self.gain();
        let mut bw = self.t.bw.get();
        // Is there less on its way than what the path holds?
        let gap = i.in_flight < pkts(self.t.peak_bw, min_rtt) / 4 * 3;
        self.t.filled |= !gap;
        let probe = self.t.state == State::Up || self.t.search != 0;
        if self.waited(3) && (gap || probe) && self.t.state != State::Down {
            // 25% more than what ever got through: if that is not the capacity yet,
            // it will be more next time. But if we never sent any faster, all that
            // ever got through is what we sent. So take a bigger step when probing.
            let t = &*self.t;
            let step = if probe {
                GAIN_UNIT * 2
            } else {
                GAIN_UNIT / 4 * 5
            };
            let burst = ((t.peak_bw as u64 * t.boost as u64) >> 8) as u32;
            if burst as u64 * step as u64 > bw as u64 * gain as u64 {
                bw = burst;
                gain = step;
                self.t.tried[0] |= burst > self.t.peak_bw / 8 * 7;
            }
        }
        // Copies of retransmissions take their share of the path, too.
        if self.t.state != State::Startup {
            bw = bw.saturating_sub(self.t.copies_bw).max(bw / 2);
        }
        o.pacing_rate = self.pacing_rate(bw, gain);
        o.cwnd = self.next_cwnd();

        // Copies of new data only while the path would be idle otherwise. Those of
        // retransmissions are few, and always worth it if somebody waits for them.
        let t = &*self.t;
        let most = i.extra * COPY_UNIT;
        o.copies = if t.full && waiting {
            // decided in plan_repeats()
            t.want.min(most)
        } else if (i.idle || t.round_cnt < 12 && i.in_flight < 400) && t.lossy {
            most.min(2 * COPY_UNIT)
        } else {
            0
        };
        o.copies_again = if self.waited(10) || (i.idle || i.in_loss) && gap {
            // If we have just caused the loss ourselves, more of the same would only
            // go on like that. Where packets change their order, most of it was no
            // loss. And Down is for finding out what gets lost without our doing.
            if self.t.state == State::Down && (!gap || self.t.excess) {
                0
            } else if i.in_loss {
                most
            } else {
                let needed = self.again_needed() * COPY_UNIT;
                if self.t.excess || self.t.disorder {
                    needed.min(COPY_UNIT)
                } else {
                    needed
                }
            }
        } else {
            0
        };
        // While copies of everything are on their way, a gap mostly fills by itself.
        self.t.copies_seen |= o.copies != 0;
        o.eager = (self.t.eager && o.copies == 0) as u32;
        o.gap_us = clamp(self.srtt() / 16, 2 * MS, 10 * MS);
    }

    /// A valid delivery rate sample came with this ACK.
    fn sample(&mut self, elapsed: u32, o: &mut Output) {
        let i = self.i;
        let min_rtt = self.t.min_rtt();
        let t = &mut *self.t;

        // Startup doubles per round trip only if B follows every ACK
        if t.state == State::Startup {
            let interval = (i.interval_us as u64).max(1);
            let mut bw = i.sample_delivered as u64 * BW_UNIT / interval;

            if min_rtt >= MS {
                bw = div(
                    bw.wrapping_mul(LOSS_UNIT as u64),
                    LOSS_UNIT - t.p0().min(P0_MAX),
                );
            }
            if !i.app_limited || bw >= t.bw.get() as u64 {
                t.bw.update(BW_ROUNDS, t.round_cnt, sat32(bw).max(1));
            }
            self.check_startup_queue();
        }

        // No round trip is shorter than min_rtt; with reordering an early packet
        // can make it look like one.
        if after(self.t.round_end(), i.prior_delivered) || elapsed < self.t.min_rtt() {
            return;
        }
        if elapsed >= ROUND_MIN_US {
            self.end_round(o);
        } else if !self.t.settled {
            // Short RTT. What was sent in the previous state is ACKed by now;
            // measure the current one for the rest of the round.
            self.start_round(self.t.state);
            self.t.settled = true;
        }
    }

    fn init(&mut self, min_rtt_us: u32) -> Output {
        let rtt = if self.i.srtt_us != 0 {
            self.srtt().max(1)
        } else {
            MS
        };

        // The usual 10 packets take several round trips to get anywhere. Most peers
        // have room for 64 KB from the start.
        let cwnd = self.i.cwnd.max(CWND_FIRST);
        *self.t = Tide {
            min_rtt_us: [min_rtt_us, NO_RTT],
            min_rtt_ms: self.now_ms(),
            prior_cwnd: cwnd,
            loss: self.i.recalled,
            next_pause: 48,
            boost: 256,
            checks: 4,
            next_eager_pause: 32,
            lossy: self.i.recalled > LOSS_UNIT / 500,
            ..Tide::default()
        };
        self.start_round(State::Startup);
        self.t.enter_startup();
        Output {
            pacing_rate: self.pacing_rate(bandwidth(cwnd, rtt), State::Startup.pacing_gain()),
            cwnd,
            ..Output::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small generator, so that the tests need no crate and always repeat.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn roots_are_exact() {
        let mut rng = Rng(1);

        for shift in 0..64 {
            for _ in 0..200 {
                let x = rng.next() >> shift;
                let r = isqrt(x) as u128;
                assert!(r * r <= x as u128 && (r + 1) * (r + 1) > x as u128, "{x}");
            }
        }
    }

    #[test]
    fn max_filter_never_forgets_a_recent_maximum() {
        let mut rng = Rng(2);
        let mut max = Max::default();
        let mut all = Vec::new();

        for t in 0..5000u32 {
            let v = (rng.next() % 1000) as u32;

            all.push(v);
            max.update(BW_ROUNDS, t, v);
            let recent = &all[all.len().saturating_sub(BW_ROUNDS as usize / 2)..];
            let window = &all[all.len().saturating_sub(BW_ROUNDS as usize + 1)..];
            assert!(max.get() >= *recent.iter().max().unwrap());
            assert!(window.contains(&max.get()));
        }
    }

    #[test]
    fn counters_may_wrap() {
        assert!(after(5, u32::MAX - 5));
        assert!(!after(u32::MAX - 5, 5));
        assert!(!after(7, 7));
    }

    #[test]
    fn loss_test_knows_the_floor() {
        let mut t = Tide::default();

        // no floor known yet: nothing exceeds it
        assert!(!t.loss_exceeds(50, 100, 16, LOSS_THRESH, 2));
        for _ in 0..20 {
            t.update_p0(100, 1000, false);
        }
        let percent = t.p0() * 100 / LOSS_UNIT;
        assert!((9..=10).contains(&percent), "{percent}");
        assert!(!t.loss_exceeds(100, 1000, 16, LOSS_THRESH, 2));
        assert!(!t.loss_exceeds(120, 1000, 16, LOSS_THRESH, 2));
        assert!(t.loss_exceeds(200, 1000, 16, LOSS_THRESH, 2));
        // bursts make the same number less surprising
        assert!(!t.loss_exceeds(150, 1000, 33 << 4, LOSS_THRESH, 2));
    }

    #[test]
    fn one_bad_round_is_not_a_floor() {
        let mut t = Tide::default();

        t.update_p0(10, 21, false);
        assert!(t.p0() < LOSS_UNIT * 16 / 100);
    }

    const BW: u32 = 1_000_000;

    /// 1 Gbit/s or so at 100 ms, in Cruise.
    fn cruising() -> Tide {
        let mut t = Tide {
            min_rtt_us: [100 * MS, NO_RTT],
            round_rtt_us: 100 * MS,
            peak_bw: BW,
            rounds_left: 5,
            boost: 256,
            state: State::Cruise,
            sent: State::Cruise,
            ..Tide::default()
        };
        t.reset_bw(BW);
        t
    }

    /// 100 ms later, `delivered` and `lost` in that time.
    fn input(delivered: u32, lost: u32) -> Input {
        Input {
            mstamp: 100_000,
            max_pacing_rate: u64::MAX,
            rtt_us: 100_000,
            srtt_us: 800_000,
            delivered,
            lost,
            cwnd: 10_000,
            cwnd_clamp: u32::MAX,
            window: 4000,
            mtu: 1500,
            extra: 3,
            ..Input::default()
        }
    }

    #[test]
    fn neither_loss_nor_queue_slows_us_down() {
        let mut t = cruising();
        let i = input(1000, 5000);

        t.round_rtt_us = 400 * MS;
        for _ in 0..5 {
            Flow { t: &mut t, i: &i }.end_round(&mut Output::default());
            t.round_rtt_us = 400 * MS;
            t.round_delivered = 0;
            t.loss_delivered = 0;
            t.loss_lost = 0;
            t.round_us = 0;
        }
        assert_eq!(t.bw.get(), BW);
    }

    #[test]
    fn our_own_copies_are_not_the_floor() {
        let floor = |own_loss, lost| {
            let mut t = cruising();
            t.sent = State::Down;
            t.own_loss = own_loss;
            for _ in 0..20 {
                t.update_p0(20, 1000, false);
            }
            let old = t.p0();
            Flow {
                t: &mut t,
                i: &input(6000, lost),
            }
            .end_round(&mut Output::default());
            (t.p0(), old)
        };

        let (new, old) = floor(false, 2000);
        assert!(new > old * 2);
        let (new, old) = floor(true, 2000);
        assert!(new <= old);
        // but good news are always welcome
        let (new, old) = floor(true, 0);
        assert!(new < old / 2, "{new} {old}");
    }

    /// One round of Startup with `n` packets at `percent` of the rate before, with
    /// `loss` percent.
    fn startup_goes_on(n: u32, percent: u32, loss: u32, queue: bool) -> bool {
        let i = Input::default();
        let mut t = Tide::default();

        t.full_bw = BW;
        Flow { t: &mut t, i: &i }.after_startup(&Round {
            n,
            p: LOSS_UNIT / 100 * loss,
            queue: 0,
            empty: !queue,
            congested: loss > 0,
            bw: BW / 100 * percent,
            old_bw: BW,
        }) == State::Startup
    }

    #[test]
    fn startup_ends_at_a_full_pipe_only() {
        // three times the capacity, no buffer: the rate stays, two thirds are lost
        assert!(!startup_goes_on(1000, 100, 60, false));
        // but from a few packets we cannot tell that from random loss
        assert!(startup_goes_on(50, 100, 60, false));
        // a buffer that overflows
        assert!(!startup_goes_on(1000, 110, 10, true));
        // still growing in spite of random loss
        assert!(startup_goes_on(1000, 180, 10, false));
        // a stall and the burst of losses that ends it
        assert!(startup_goes_on(1000, 7, 60, false));
    }

    #[test]
    fn a_startup_that_ended_too_early_goes_on() {
        let next = |bw| {
            let i = input(0, 0);
            let mut t = cruising();
            t.checks = 4;
            t.state = State::Up;
            assert_eq!(Flow { t: &mut t, i: &i }.gain(), GAIN_UNIT * 2);
            t.state = State::Down;
            t.sent = State::Up;
            let next = Flow { t: &mut t, i: &i }.after_cruise(&Round {
                n: 1000,
                p: 0,
                queue: 0,
                empty: true,
                congested: false,
                bw,
                old_bw: BW,
            });
            (next, t.checks)
        };

        assert_eq!(next(BW / 2 * 3), (State::Startup, 3));
        assert_eq!(next(BW), (State::Cruise, 0));
    }

    #[test]
    fn everything_is_copied_only_while_the_window_is_the_limit() {
        let copies = |full, waiting_ms, idle, lossy| {
            let mut t = cruising();
            t.round_cnt = 100;
            t.full = full;
            t.waiting_ms = waiting_ms;
            t.want = 2 * COPY_UNIT;
            t.lossy = lossy;
            t.loss = LOSS_UNIT / 20;
            let mut o = Output::default();
            let i = Input {
                mstamp: 10_000_000,
                idle,
                ..input(0, 0)
            };
            Flow { t: &mut t, i: &i }.ack(&mut o);
            (o.copies / COPY_UNIT, o.copies_again / COPY_UNIT)
        };

        assert_eq!(copies(true, 9_950, false, true), (2, 3));
        assert_eq!(copies(false, 9_950, false, true), (0, 3));
        // waited long ago
        assert_eq!(copies(true, 1_000, false, true), (0, 0));
        // the last packets of an answer: nothing else to send anyway
        assert_eq!(copies(false, 0, true, true), (2, 3));
        // a path that loses nothing gets no copies
        assert_eq!(copies(false, 0, true, false).0, 0);
    }

    #[test]
    fn retransmissions_get_as_many_copies_as_it_takes() {
        let needed = |window, loss| {
            let mut t = cruising();
            t.peak_bw = BW / 100; // 60 packets per round trip
            t.loss = LOSS_UNIT / 100 * loss;
            let i = Input {
                window,
                ..input(0, 0)
            };
            Flow { t: &mut t, i: &i }.again_needed()
        };

        // hardly more than a round trip: no second chance
        assert_eq!(needed(70, 1), 3);
        // time for many
        assert_eq!(needed(1000, 1), 0);
        assert!(needed(200, 30) > needed(200, 5));
    }

    #[test]
    fn retransmits_at_once_where_packets_keep_their_order() {
        let mut t = Tide {
            next_eager_pause: 32,
            ..Tide::default()
        };

        for _ in 0..3 {
            t.watch_order(0, ORDERLY_PKTS / 2, 0);
        }
        assert!(!t.eager);
        for _ in 0..3 {
            t.watch_order(0, ORDERLY_PKTS / 2, 0);
        }
        assert!(t.eager);
        // one late packet is enough
        t.watch_order(0, 1000, 1);
        assert!(!t.eager && t.disorder);
        for _ in 0..30 {
            t.watch_order(0, 1000, 1);
        }
        assert!(!t.eager);
        for _ in 0..5 {
            t.watch_order(0, 1000, 1);
        }
        assert!(t.eager);
        // and so is a sudden loss that was not there before
        for _ in 0..10 {
            t.watch_order(LOSS_UNIT / 5, 1000, 1);
        }
        assert!(!t.eager);
    }

    /// Any input, however absurd, must leave a window and a rate behind. Overflow
    /// checks are on in this build, so this also finds missing `wrapping_*`.
    #[test]
    fn survives_nonsense() {
        let mut rng = Rng(3);

        for _ in 0..200_000 {
            let mut r = || (rng.next() >> 20) as u32 >> (rng.next() % 28);
            let mut i = Input {
                mstamp: r() as u64,
                max_pacing_rate: u64::MAX,
                srtt_us: r(),
                mdev_us: r(),
                delivered: r(),
                lost: r(),
                cwnd: 10,
                cwnd_clamp: u32::MAX,
                window: r(),
                mtu: 1500,
                recalled: r() & 0xffff,
                ..Input::default()
            };
            let mut o = Output::default();
            let mut t = Tide::default();

            Flow { t: &mut t, i: &i }.init(r());
            for _ in 0..14 {
                i.mstamp += r() as u64;
                i.rtt_us = r() as i64 - 2;
                i.interval_us = r() as i64 - 2;
                i.sample_delivered = r() as i32 & 0xffff;
                i.delivered = i.delivered.wrapping_add(r());
                i.prior_delivered = i.delivered.wrapping_sub(r() & 0xff);
                i.losses = (r() & 0xfff) as i32;
                i.lost = i.lost.wrapping_add(i.losses as u32);
                i.copies = i.copies.wrapping_add(r());
                i.dups = i.dups.wrapping_add(r());
                i.late = i.late.wrapping_add(r() & 1);
                i.window = r();
                i.extra = r() & 3;
                i.acked = r();
                i.in_flight = r();
                i.random = r();
                i.in_loss = r() & 7 == 0;
                i.app_limited = r() & 7 == 0;
                i.window_full = r() & 3 == 0;
                i.blocked = i.window_full;
                i.idle = r() & 3 == 0;
                if r() & 15 == 0 {
                    t.rto(i.delivered, i.lost);
                }
                Flow { t: &mut t, i: &i }.ack(&mut o);
                assert!(o.cwnd >= CWND_MIN);
                assert!(o.copies.max(o.copies_again) <= i.extra * COPY_UNIT);
                i.cwnd = o.cwnd;
                i.pacing_rate = o.pacing_rate;
            }
        }
    }
}
