// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! TIDE: sender-only TCP congestion control that tells random loss from
//! congestion loss.
//!
//! This is the one-sided (TCP) form of the TIDE controller of WWG, a tunnel, see
//! https://github.com/Neet-NXO/WWG. The receiver runs a stock TCP stack.
//!
//! ```text
//!   p0   = loss rate that is still there after we slowed down and the queue
//!          drained. It cannot be caused by our own rate, so it is random.
//!   B    = max over 10 rounds of delivery_rate / (1 - min(p, p0 - margin))
//!   rate = gain * B
//! ```
//!
//! Only loss in excess of p0, or a standing queue, counts as congestion.
//!
//! ```text
//!   Startup -> Drain -> Cruise -> Up -> Down -> Cruise -> ...
//!                         |  ^
//!                         v  |      (we yield, but the queue does not drain)
//!                       Compete <-> CompeteDrain
//! ```
//!
//! In Compete the window follows CUBIC, or matches BBRv1 while there is evidence
//! of a competitor that never backs off, see [`Flow::watch_rival`].
//!
//! Statistics are kept per round, that is one round trip but at least 5 ms. The
//! packets ACKed during a round were sent during the round before it, so every
//! verdict is about `sent_state`. That is the current state only for RTTs below
//! 5 ms, where a round covers several round trips.
//!
//! What a sender alone cannot do, and what is used instead:
//!
//! * one-way delay: minimum RTT of the round minus the path minimum
//! * loss runs seen by the receiver: packets marked lost per ACK that marks any
//! * FEC: not possible, it needs a decoder at the peer
//!
//! # Kernel code
//!
//! Everything the algorithm needs to know comes in through [`Input`], and what it
//! decides goes out through [`Output`]; glue.c does the rest. So there is no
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

const MS: u32 = 1000;
/// Window of the max filter for B.
const BW_ROUNDS: u32 = 10;
const ROUND_MIN_US: u32 = 5 * MS;
const MIN_RTT_WIN_SECS: u32 = 10;
/// The same while competing for the queue.
const MIN_RTT_WIN_MAX_SECS: u32 = 60;
const PROBE_RTT_US: u32 = 200 * MS;
const CWND_INIT: u32 = 10;
const CWND_MIN: u32 = 4;
/// p0 covers at least this many packets.
const P0_MIN_PKTS: u32 = 2000;
/// Assumed loss-free packets, on top.
const P0_PRIOR: u32 = 50;
const P0_MAX: u32 = LOSS_UNIT / 2;
const LOSS_THRESH: u32 = LOSS_UNIT * 2 / 100;
/// After so many rounds stop yielding to a queue filler.
const QUEUED_ROUNDS: u32 = 8;
/// BBR gives itself away every 10 s. Greedy, we may miss one of its pauses.
const RIVAL_MS: u16 = 13000;
const RIVAL_GREEDY_MS: u16 = 24000;
/// No RTT sample.
const NO_RTT: u32 = u32::MAX;

/* ---- interface to glue.c, keep in step with tide.h ---- */

/// What the kernel knows about the connection when an ACK arrives.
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
    pub in_flight: u32,
    pub cwnd: u32,
    pub cwnd_clamp: u32,
    /// Bytes on the wire per full packet.
    pub mtu: u32,
    pub jiffies: u32,
    pub hz: u32,
    pub random: u32,
    /// From the rate sample.
    pub prior_delivered: u32,
    pub sample_delivered: i32,
    pub losses: i32,
    pub acked: u32,
    /// All TIDE connections to this address together, see paths.c: what they got
    /// last, and what they usually get. 0 = unknown.
    pub path_rate: u32,
    pub path_usual: u32,
    pub app_limited: bool,
    /// Waiting for the peer's receive window or for our send buffer.
    pub blocked: bool,
    /// The stack is recovering from an RTO.
    pub in_loss: bool,
    /// Module parameter: push a rival aside instead of sharing with it.
    pub greedy: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Output {
    pub pacing_rate: u64,
    pub cwnd: u32,
    /// A round ended, `trace` is valid.
    pub traced: u32,
    pub trace: Trace,
}

/// One finished round, for the debug log.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Trace {
    pub delivered: u32,
    pub state: u32,
    pub sent_state: u32,
    pub sample: u32,
    pub bw: u32,
    pub loss: u32,
    pub p0: u32,
    pub p0_pkts: u32,
    pub kappa: u32,
    pub rtt_us: u32,
    pub min_rtt_us: u32,
    pub w_cur: u32,
    pub queued: bool,
    pub empty: bool,
    pub excess: bool,
    pub app_limited: bool,
    pub rto: bool,
    pub rival: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Info {
    pub bw: u32,
    pub min_rtt_us: u32,
    pub gain: u32,
    pub p0: u32,
}

/// A packet on its way out, see copies.c.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Packet {
    /// Module parameter `copies`.
    pub allowed: u32,
    /// Payload, bytes.
    pub len: u32,
    /// Bytes that wait to be sent for the first time, not counting this packet.
    pub unsent: u32,
    pub segments: u32,
    /// Lifetime counter of the connection.
    pub lost: u32,
    pub syn: bool,
    /// It was sent before.
    pub again: bool,
    /// By a timer that expired several times in a row.
    pub stuck: bool,
    /// The application could have queued more.
    pub room: bool,
}

const _: () = assert!(core::mem::size_of::<Packet>() == 24);
const _: () = assert!(core::mem::size_of::<Tide>() == 104);
const _: () = assert!(core::mem::size_of::<Input>() == 112);
const _: () = assert!(core::mem::size_of::<Output>() == 72);

/// Functions called by glue.c. The references are valid and unique there: the
/// stack holds the socket lock, and the state lives in the socket.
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
        t.set_ece(1);
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_undo_cwnd(t: &Tide, cwnd: u32) -> u32 {
        cwnd.max(t.prior_cwnd)
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_wants_copy(p: &Packet) -> bool {
        p.wants_copy()
    }

    #[no_mangle]
    pub extern "C" fn tide_rs_info(t: &Tide, info: &mut Info) {
        *info = Info {
            bw: t.bw.get(),
            min_rtt_us: t.min_rtt_us,
            gain: t.state().pacing_gain(),
            p0: t.p0(),
        };
    }
}

/* ---- copies ---- */

const COPY_SYN: u32 = 1;
const COPY_AGAIN: u32 = 2;
const COPY_END: u32 = 4;
impl Packet {
    /// Nobody can tell which packet gets lost, but we do know whose loss hurts. A
    /// lost SYN costs a second. A lost retransmission costs another round trip or
    /// a timeout. Behind the last packet there is no other that would make the
    /// peer report the gap, so a timer has to run out. So send these twice.
    ///
    /// But only when the application has nothing more to send. Before that the wait
    /// does not matter, the window has room for it, and copies do harm: the stack
    /// counts what arrives twice as delivered twice, so B grows, more gets lost, and
    /// more is copied.
    fn wants_copy(&self) -> bool {
        let allowed = |what| self.allowed & what != 0;

        if self.syn {
            return allowed(COPY_SYN);
        }
        // The next timeout takes twice as long, and until then this packet is all
        // that is sent.
        if self.stuck && self.again {
            return allowed(COPY_AGAIN);
        }
        // Nothing got lost so far: do not expect it now. Large packets are bulk.
        let ending = self.unsent == 0 && self.room;
        if self.len == 0 || self.lost == 0 || self.segments > 8 || !ending {
            return false;
        }
        allowed(if self.again { COPY_AGAIN } else { COPY_END })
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

fn cbrt(a: u64) -> u32 {
    let mut x = 0u64;

    for bit in (0..=20).rev() {
        let y = x | 1 << bit;

        if y * y * y <= a {
            x = y;
        }
    }
    x as u32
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
fn kappa_of(run_pkts: u16, run_cnt: u16, p0: u32) -> u32 {
    let k = run_pkts as u32 * 32 / (run_cnt as u32).max(1); // 2L << 4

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

/// Milliseconds from a cut to 0.7 * w_max until CUBIC is back at w_max.
fn cubic_k(w_max: u32) -> u32 {
    cbrt(w_max as u64 * 750_000_000)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum State {
    Startup,
    Drain,
    Up,
    Down,
    Cruise,
    ProbeRtt,
    Compete,
    CompeteDrain,
}

impl State {
    #[inline]
    fn from_bits(v: u32) -> Self {
        match v & 7 {
            0 => Self::Startup,
            1 => Self::Drain,
            2 => Self::Up,
            3 => Self::Down,
            4 => Self::Cruise,
            5 => Self::ProbeRtt,
            6 => Self::Compete,
            _ => Self::CompeteDrain,
        }
    }

    #[inline]
    fn pacing_gain(self) -> u32 {
        match self {
            Self::Startup => GAIN_UNIT * 3,
            Self::Drain => GAIN_UNIT / 2,
            Self::Up | Self::Compete => GAIN_UNIT * 5 / 4,
            Self::Down | Self::CompeteDrain => GAIN_UNIT * 3 / 4,
            Self::Cruise | Self::ProbeRtt => GAIN_UNIT,
        }
    }
}

/// Cruise lost packets without a queue. Is it our rate?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Trial {
    None,
    /// We are slowing down; what is ACKed now was sent before.
    Started,
    /// Waiting for what Down shows.
    Slow,
    /// The loss went away. If it comes back soon, it was our rate.
    Suspect,
}

/// Per connection. The kernel reserves 104 bytes for this and every one is in
/// use. Fields that no two states need at the same time share a place, and small
/// ones are packed into `bits`; both have accessors below.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Tide {
    /// B, max over `BW_ROUNDS`.
    bw: Max,
    min_rtt_us: u32,
    /// Jiffies when `min_rtt_us` was last seen.
    min_rtt_stamp: u32,

    // current round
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
    slot_a: u32,
    slot_b: u32,
    /// Mean loss run = run_pkts / run_cnt.
    run_pkts: u16,
    run_cnt: u16,
    /// The same, collected in this round.
    round_run_pkts: u16,
    round_run_cnt: u16,

    slot_c: u32,
    slot_d: u32,
    slot_e: u32,
    /// Window to restore after an RTO.
    prior_cwnd: u32,
    round_cnt: u32,
    bits: u32,
}

macro_rules! shared {
    ($($(#[$doc:meta])* $get:ident, $set:ident: $slot:ident;)*) => {
        impl Tide {
            $($(#[$doc])* #[inline] fn $get(&self) -> u32 { self.$slot }
              #[inline] fn $set(&mut self, v: u32) { self.$slot = v; })*
        }
    };
}

shared! {
    /// Cruise: loss summed over rounds, to compare with the floor.
    acc_pkts, set_acc_pkts: slot_a;
    /// Compete: highest queue lately, us.
    q_high, set_q_high: slot_a;
    /// Cruise, with `acc_pkts`. Compete keeps `dip_ms` and `rival_ms` here.
    acc_lost, set_acc_lost: slot_b;
    /// Startup: bandwidth to beat by 25%.
    full_bw, set_full_bw: slot_c;
    /// Cruise, Down: B before we slowed down.
    undo_bw, set_undo_bw: slot_c;
    /// Compete: W_max of CUBIC, packets.
    w_max, set_w_max: slot_c;
    /// Compete, greedy, with a rival: the bandwidth we claim.
    claim, set_claim: slot_c;
    /// Startup: queue seen since, 0 = none. ProbeRtt: start time.
    queue_us, set_queue_us: slot_d;
    /// Compete: start of the CUBIC epoch.
    epoch_ms, set_epoch_ms: slot_d;
    /// Startup: delivery count at `queue_us`.
    queue_delivered, set_queue_delivered: slot_e;
    /// Compete: window, packets.
    w_cur, set_w_cur: slot_e;
}

macro_rules! bits {
    ($($(#[$doc:meta])* $get:ident, $set:ident: $shift:literal, $width:literal;)*) => {
        impl Tide {
            $($(#[$doc])* #[inline] fn $get(&self) -> u32 {
                self.bits >> $shift & ((1 << $width) - 1)
            }
            #[inline] fn $set(&mut self, v: u32) {
                let mask = ((1 << $width) - 1) << $shift;
                self.bits = self.bits & !mask | v << $shift & mask;
            })*
        }
    };
}

bits! {
    state_bits, set_state_bits: 0, 3;
    sent_bits, set_sent_bits: 3, 3;
    /// Startup: rounds without 25% growth. Later: Down rounds in a row that left
    /// a queue. Compete: rounds in a row with too much loss.
    full_bw_cnt, set_full_bw_cnt: 6, 2;
    /// Consecutive rounds with a standing queue.
    queued_cnt, set_queued_cnt: 8, 4;
    /// Rounds until the next probe.
    rounds_left, set_rounds_left: 12, 7;
    /// log2 multiplier of the time between probes.
    up_backoff, set_up_backoff: 19, 2;
    /// Some sample of the round was app limited.
    app_limited, set_app_limited: 21, 1;
    /// Loss counting of this round was restarted.
    loss_shifted, set_loss_shifted: 22, 1;
    /// An RTO polluted the loss count.
    rto_seen, set_rto_seen: 23, 1;
    /// ECN echo or local drop in this round.
    ece, set_ece: 24, 1;
    /// Loss without a queue, see [`Trial`].
    trial_bits, set_trial_bits: 25, 2;
    in_loss, set_in_loss: 27, 1;
    /// Successful probes in a row. Compete: rounds not to feed B with.
    up_streak, set_up_streak: 28, 2;
    /// The round measures the current state, see `ack()`.
    settled, set_settled: 30, 1;
    /// Left Startup on loss alone, may be wrong.
    early, set_early: 31, 1;
}

impl Tide {
    #[inline]
    fn state(&self) -> State {
        State::from_bits(self.state_bits())
    }

    /// State in which the packets ACKed in this round were sent.
    #[inline]
    fn sent_state(&self) -> State {
        State::from_bits(self.sent_bits())
    }

    #[inline]
    fn trial(&self) -> Trial {
        match self.trial_bits() {
            0 => Trial::None,
            1 => Trial::Started,
            2 => Trial::Slow,
            _ => Trial::Suspect,
        }
    }

    #[inline]
    fn set_trial(&mut self, v: Trial) {
        self.set_trial_bits(v as u32);
    }

    #[inline]
    fn testing(&self) -> bool {
        matches!(self.trial(), Trial::Started | Trial::Slow)
    }

    /// Compete: ms for which the queue has been gone, 0 = it is there.
    #[inline]
    fn dip_ms(&self) -> u32 {
        self.slot_b & 0xffff
    }

    #[inline]
    fn set_dip_ms(&mut self, v: u32) {
        self.slot_b = self.slot_b & 0xffff_0000 | v & 0xffff;
    }

    /// Compete: ms for which we still believe in a rival, 0 = there is none.
    #[inline]
    fn rival_ms(&self) -> u32 {
        self.slot_b >> 16
    }

    #[inline]
    fn set_rival_ms(&mut self, v: u16) {
        self.slot_b = self.slot_b & 0xffff | (v as u32) << 16;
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
        let starting = self.state() == State::Startup || self.sent_state() == State::Startup;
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
        self.set_full_bw(0);
        self.set_full_bw_cnt(0);
        self.set_queue_us(0);
        self.set_up_backoff(0);
        self.set_up_streak(0);
        self.set_acc_pkts(0);
        self.set_acc_lost(0);
    }

    /// An RTO marks everything in flight as lost. That says nothing about the
    /// loss rate, so leave it out.
    fn rto(&mut self, delivered: u32, lost: u32) {
        self.set_rto_seen(1);
        self.loss_lost = lost;
        self.loss_delivered = delivered;
    }

    /// The round ends when this delivery count is ACKed: what was sent after it
    /// began, or, after an RTO, one round trip after that.
    fn round_end(&self) -> u32 {
        if self.rto_seen() != 0 {
            self.loss_delivered.wrapping_add(1)
        } else {
            self.round_delivered
        }
    }

    /// Is the queue that was there a moment ago gone, and not just because
    /// everybody went down to 0.7?
    fn queue_gone(&self, queue: u32) -> bool {
        self.q_high() >= (self.min_rtt_us / 4).max(5 * MS)
            && queue < self.q_high() / 16
            && self.min_rtt_us.wrapping_add(queue)
                < self.min_rtt_us.wrapping_add(self.q_high()) / 20 * 13
    }
}

/// What the finished round showed.
struct Round {
    /// Packets whose fate became known, and those of them that were lost.
    n: u32,
    lost: u32,
    p0: u32,
    /// Loss rate of the round.
    p: u32,
    /// Queueing delay, us.
    queue: u32,
    queue_target: u32,
    queued: bool,
    empty: bool,
    /// More loss than the floor explains.
    excess: bool,
    congested: bool,
    /// Bandwidth sample, and B before it.
    bw: u32,
    old_bw: u32,
    elapsed: u32,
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

/// Loss in a smaller round than this does not end Startup by itself, packets.
const STARTUP_LOSS_PKTS: u32 = 128;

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

    /* ---- queue ---- */

    /// RTT noise that is not a queue. On a jittery path min_rtt is an outlier and
    /// not even the minimum of a round gets back to it. Without this allowance
    /// that looks like a standing queue, we slow down, see fewer samples, get even
    /// further away from min_rtt, and so on down to zero.
    ///
    /// The measure is how far the typical RTT is above the minimum of the same
    /// round. A queue raises both and hardly shows in it. The deviation that the
    /// stack keeps is no good for this, it changes by a factor of four between
    /// one round and the next.
    ///
    /// A little is not jitter: when many flows share a shallow buffer, the queue
    /// goes up and down faster than any of them can tell. If that passed for an
    /// empty queue, the overflow would be learned as random loss.
    fn jitter_us(&self) -> u32 {
        (self.t.spread_us / 4 * 3).saturating_sub(self.t.min_rtt_us / 16)
    }

    fn queue_target_us(&self) -> u32 {
        let bw = self.t.bw.get();
        let mut target = (5 * MS).max(self.t.min_rtt_us / 100 * 15);
        let inflight = pkts(bw, self.t.min_rtt_us).max(1);

        // clamp(sqrt(200 / inflight), 0.35, 1): of several flows in one queue the
        // larger one yields first, which is what makes them converge.
        if inflight > 200 {
            let scale = isqrt((200 * 65536 / inflight) as u64).max(90);
            target = ((target as u64 * scale as u64) >> 8) as u32;
        }
        if bw != 0 {
            target = target.wrapping_add(div(2 << BW_SCALE, bw).min(50 * MS as u64) as u32);
        }
        target.wrapping_add(self.jitter_us())
    }

    /// Highest queueing delay at which the queue still counts as empty.
    fn empty_us(&self) -> u32 {
        clamp(self.t.min_rtt_us / 8, 100, MS).wrapping_add(self.jitter_us())
    }

    /* ---- rate and window ---- */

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
        if self.t.state() != State::Startup || rate > current {
            rate
        } else {
            current
        }
    }

    fn target_cwnd(&self) -> u32 {
        let t = &*self.t;
        let bw = t.bw.get();

        if bw == 0 || t.min_rtt_us == NO_RTT {
            return CWND_INIT;
        }
        let bdp = pkts(bw, t.min_rtt_us);
        let window = match t.state() {
            State::ProbeRtt => return (bdp / 2).max(CWND_MIN),
            State::CompeteDrain => return bdp.max(CWND_MIN),
            State::Compete => return t.w_cur().max(CWND_MIN),
            State::Startup => (bdp / 2).wrapping_mul(5),
            _ => bdp.wrapping_add((bdp as u64 * 3 / 10) as u32),
        };
        // 10 ms for delayed, stretched and aggregated ACKs, plus headroom. Less on
        // a short path, where 10 ms would be many BDP and let a TSO burst through
        // that the buffer cannot take. With jitter the typical RTT is well above
        // min_rtt.
        let slack = pkts(bw, t.min_rtt_us.wrapping_mul(2).min(10 * MS));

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
        // trip, until SACKs have told what really is missing. Then, unless a queue
        // was standing, continue where we stopped.
        if t.in_loss() != 0 && !i.in_loss
            || i.in_loss && t.rto_seen() == 0 && t.queued_cnt() == 0 && t.ece() == 0
        {
            cwnd = cwnd.max(t.prior_cwnd.min(target));
        }
        t.set_in_loss(i.in_loss as u32);

        // Grow by what was delivered: after an RTO this is slow start. In Startup
        // never go below the initial window.
        let grown = cwnd.wrapping_add(i.acked);
        if t.state() == State::Startup && i.delivered < CWND_INIT {
            cwnd = grown;
        } else if t.state() == State::Startup && !i.in_loss {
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

    /* ---- state machine ---- */

    fn start_round(&mut self, next: State) {
        let (now, i) = (self.now_us(), self.i);
        let t = &mut *self.t;

        t.set_sent_bits(t.state_bits());
        t.set_state_bits(next as u32);
        t.round_cnt = t.round_cnt.wrapping_add(1);
        t.round_us = now;
        t.round_delivered = i.delivered;
        t.loss_delivered = i.delivered;
        t.loss_lost = i.lost;
        t.round_rtt_us = NO_RTT;
        t.round_run_pkts = 0;
        t.round_run_cnt = 0;
        t.set_app_limited(0);
        t.set_loss_shifted(0);
        t.set_rto_seen(0);
        t.set_ece(0);
        t.set_settled(0);
    }

    fn plan_cruise(&mut self) {
        self.t
            .set_rounds_left(self.random(3, 7) << self.t.up_backoff());
    }

    fn plan_compete(&mut self) {
        self.t
            .set_rounds_left(self.random(12, 19) << self.t.up_backoff().min(2));
    }

    /// We slowed down for `QUEUED_ROUNDS` rounds and somebody else kept the queue.
    /// Take back the rate we had before, at the RTT that includes the queue.
    fn enter_compete(&mut self) {
        // Go back to the rate from before we yielded. But if the pipe itself became
        // slower, that rate is gone, and the smoothed RTT still tells of the queue
        // that this caused: several times what fits would be sent.
        let bw = self.t.undo_bw().min(self.t.bw.get().saturating_mul(2));
        let w = pkts(bw, self.srtt().min(self.t.round_rtt_us))
            .max(self.i.in_flight)
            .max(CWND_MIN);

        self.t.set_w_cur(w);
        self.t.set_w_max(w);
        // start at the plateau of the cubic, not below it
        self.t.set_epoch_ms(self.now_ms().wrapping_sub(cubic_k(w)));
        self.t.set_up_backoff(0);
        self.t.set_up_streak(0);
        self.t.set_q_high(0);
        self.t.set_dip_ms(0);
        self.t.set_rival_ms(0);
        self.plan_compete();
    }

    /// Is the competitor one that does not back off, like BBRv1? It ignores
    /// losses, but every 10 s it stops for 200 ms to measure the RTT and then
    /// resumes at full rate. When that happens, the queue is not just shorter but
    /// gone, and stays so for several rounds. Others do not look like that: CUBIC
    /// goes down to 0.7 after a loss, and so does the RTT if everybody in the queue
    /// does it. Another TIDE that looks whether the queue is still there gives up
    /// its part of the queue only, and for two rounds.
    ///
    /// An idle pipe is there to be used, whoever left it, so start filling it at
    /// once. Not to yield any more needs the proof.
    fn watch_rival(&mut self, queue: u32, bw: u32, round_ms: u32, old_bw: u32) {
        let believe = if self.i.greedy {
            RIVAL_GREEDY_MS
        } else {
            RIVAL_MS
        };
        let t = &mut *self.t;
        let rtt_ms = t.min_rtt_us / MS;

        t.set_rival_ms((t.rival_ms() - t.rival_ms().min(round_ms)) as u16);
        if t.dip_ms() != 0 {
            t.set_dip_ms(t.dip_ms().wrapping_add(round_ms).min(u16::MAX as u32));
        }

        if queue >= t.q_high() {
            t.set_q_high(queue);
        } else if t.dip_ms() == 0 {
            t.set_q_high(t.q_high() - t.q_high() / 128);
        }
        if t.q_high() < (t.min_rtt_us / 4).max(5 * MS) {
            t.set_dip_ms(0);
            return;
        }

        // Once we know whom we deal with, we hold a good part of the queue and it
        // does not get empty. Go by the RTT then.
        let paused = if t.rival_ms() != 0 {
            // our rate jumps to all of the pipe
            self.i.greedy && bw / 9 * 8 > old_bw && bw >= t.claim() / 16 * 15
                || queue < t.q_high() / 4
                || t.min_rtt_us.wrapping_add(queue) < t.min_rtt_us.wrapping_add(t.q_high()) / 3 * 2
        } else {
            t.queue_gone(queue)
        };
        if paused && t.dip_ms() == 0 {
            t.set_dip_ms(1);
        }
        // If we fill much of the buffer ourselves, the queue does not go away when
        // the rival pauses. But then we get its part of the pipe at once. If others
        // go down to 0.7, or have a look at the queue, our rate grows as well, but
        // hardly by more than a half. With few packets per round it varies anyway.
        if self.i.greedy
            && t.rival_ms() == 0
            && bw / 9 * 5 > old_bw
            && pkts(old_bw, t.min_rtt_us) >= 100
        {
            t.set_dip_ms(1);
            t.set_rival_ms(believe);
            t.set_claim(bw);
        }
        if t.dip_ms() == 0 {
            return;
        }

        if t.rival_ms() == 0 {
            if !paused {
                t.set_dip_ms(0);
                if t.rounds_left() <= 1 {
                    t.set_q_high(0); // see CompeteDrain
                }
            }
            if t.dip_ms() >= (rtt_ms / 4 * 7).max(80) {
                t.set_rival_ms(believe);
                t.set_claim(t.bw.get());
            }
        } else if !paused && queue >= t.q_high() / 3 && bw < t.bw.get() / 8 * 7 {
            // It is back, with the window it had before. We have used the pause and
            // measured the whole pipe. Half of that is our share: a window of one
            // BDP is what BBRv1 holds at half the rate. Whoever had more loses,
            // whoever had less gains.
            if self.i.greedy {
                t.set_claim(t.claim().max(t.bw.get()));
            } else {
                t.reset_bw(t.bw.get() / 2);
            }
            t.set_up_streak(3); // rounds that still show the pause
            t.set_rival_ms(believe);
            t.set_dip_ms(0);
        }
        if t.dip_ms() > rtt_ms.wrapping_mul(6).wrapping_add(400).min(30000) {
            t.set_rival_ms(0); // nobody came back
            t.set_dip_ms(0);
            t.set_q_high(0);
        }
    }

    /// CUBIC window (RFC 9438: C = 0.4, beta = 0.7) with its Reno-friendly bound.
    fn compete_round(&mut self, congested: bool) {
        let rtt = self.srtt().max(1);
        let now = self.now_ms();
        let greedy = self.i.greedy;
        let t = &mut *self.t;
        let ms = now.wrapping_sub(t.epoch_ms());

        if t.rival_ms() != 0 && t.dip_ms() == 0 && greedy {
            // With the buffer full, the 2 BDP that BBRv1 allows itself are just
            // enough for the rate it measured last. If we keep sending a little
            // more than the whole pipe carries, it measures less every time. The
            // window only has to be large enough not to get in the way.
            t.set_claim(t.claim().max(t.bw.get()));
            t.set_w_cur(pkts(t.claim(), rtt / 2 * 3).max(CWND_MIN));
            t.set_epoch_ms(now);
            return;
        }

        if t.rival_ms() != 0 && greedy {
            // It has paused to measure the RTT of an empty pipe, and allows itself
            // twice that much in flight. Let it see one: keep the pipe full, but no
            // queue. With ours in its measurement it would hold out for longer.
            let w = pkts(t.claim().max(t.bw.get()), t.min_rtt_us + t.min_rtt_us / 16);

            t.set_w_cur(w.max(CWND_MIN));
            t.set_epoch_ms(now);
            return;
        }
        if t.rival_ms() != 0 || t.dip_ms() != 0 {
            // Hold as much in flight as BBRv1 does. Less, and it takes our share as
            // well; its share only shrinks if we do not yield. While the pipe is
            // idle this doubles the rate every other round.
            let w = pkts(t.bw.get(), t.min_rtt_us.wrapping_mul(2)).max(CWND_MIN);

            t.set_w_cur(w);
            t.set_w_max(w);
            t.set_epoch_ms(now.wrapping_sub(cubic_k(w)));
            return;
        }
        if congested {
            t.set_w_max(t.w_cur());
            t.set_w_cur(((t.w_cur() as u64 * 7 / 10) as u32).max(CWND_MIN));
            t.set_epoch_ms(now);
            return;
        }
        let d = clamp(
            ms as i64 + (rtt / MS) as i64 - cubic_k(t.w_max()) as i64,
            -1_000_000,
            1_000_000,
        );
        let w = t.w_max() as i64 + d * d * d / 2_500_000_000;
        // 0.7 * w_max plus 0.53 packets per round trip
        let reno = t.w_max() as u64 * 7 / 10 + div(ms as u64 * 530, rtt);
        let most = t.w_cur().wrapping_add(t.w_cur() / 2);

        t.set_w_cur(clamp(w.max(reno as i64), t.w_cur() as i64, most as i64) as u32);
    }

    fn end_round(&mut self, o: &mut Output) {
        let i = self.i;
        let (state, sent) = (self.t.state(), self.t.sent_state());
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
            self.t.round_rtt_us.saturating_sub(self.t.min_rtt_us)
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
        let queue_target = self.queue_target_us();
        let queued = queue > queue_target;
        let empty = has_rtt && queue <= self.empty_us();
        let t = &mut *self.t;

        // While Startup lasts, rounds are small and nobody knows yet how bursty the
        // path is. Without any sign of a queue, take a run of losses for the one
        // event that it is.
        let mut test_kappa = kappa;
        if empty && t.round_run_cnt != 0 && (state == State::Startup || t.early() != 0) {
            test_kappa = kappa.max(kappa_of(t.round_run_pkts, t.round_run_cnt, p0));
        }

        let p = div((lost as u64) << LOSS_SCALE, n) as u32;
        let sent_bw = bandwidth(n, elapsed);
        let mut excess = if t.rto_seen() != 0 {
            false
        } else if state == State::Compete || sent == State::Up {
            // we do fill the queue, so any extra loss is ours
            t.loss_exceeds(lost, n, test_kappa, 0, 1)
        } else {
            // the first rounds of Startup are small, demand more there
            let least = if state == State::Startup { 8 } else { 2 };
            t.loss_exceeds(lost, n, test_kappa, LOSS_THRESH, least)
        };
        // The benefit of the doubt is for going on, not for the floor.
        let doubtful =
            excess || test_kappa != kappa && t.loss_exceeds(lost, n, kappa, LOSS_THRESH, 8);
        let below = t.rto_seen() == 0
            && part(p0, n)
                > lost
                    .wrapping_add(2)
                    .wrapping_add(sigma(p0, n, t.p0_pkts, kappa).wrapping_mul(3) >> 4);

        // One round of a slow path has too few packets to tell 5% from 15%. Many
        // rounds do. Compete, which this round may belong to already, has its own data
        // in the same place.
        if sent == State::Cruise
            && state != State::Compete
            && t.rto_seen() == 0
            && t.app_limited() == 0
        {
            if t.acc_pkts() > P0_MIN_PKTS.max(n.wrapping_mul(4)) {
                t.set_acc_pkts(t.acc_pkts() >> 1);
                t.set_acc_lost(t.acc_lost() >> 1);
            }
            t.set_acc_pkts(t.acc_pkts().wrapping_add(n));
            t.set_acc_lost(t.acc_lost().wrapping_add(lost));
            if !excess && t.loss_exceeds(t.acc_lost(), t.acc_pkts(), test_kappa, LOSS_THRESH, 2) {
                let quarter = t.acc_pkts() / 4;

                excess = true;
                // let the next slow rounds have a say in the floor
                if t.p0_pkts > quarter {
                    t.p0_lost = div(t.p0_lost as u64 * quarter as u64, t.p0_pkts) as u32;
                    t.p0_pkts = quarter.max(1);
                }
            }
            if excess {
                t.set_acc_pkts(0);
                t.set_acc_lost(0);
            }
        }

        // The queue left over from Startup is our own, not a competitor's.
        if queued && sent != State::Startup && sent != State::Drain {
            t.set_queued_cnt((t.queued_cnt() + 1).min(15));
        } else {
            t.set_queued_cnt(0);
        }

        // Learn the floor only where our own rate cannot be the cause, and only
        // with the queue really empty, not just below the target: a shallow buffer
        // that several flows keep full never gets near the target, and its overflow
        // would pass for random loss. Then all of them compensate for it, send
        // more, lose more, and so on. Drain is slow, but what it sees lost was sent
        // by Startup. A round that did not fill the pipe counts if it really was
        // slow; otherwise every one of them could push the floor up by just under
        // LOSS_THRESH.
        let slowed = sent == State::Down || sent == State::CompeteDrain;
        if empty && t.rto_seen() == 0 && t.ece() == 0 {
            if slowed {
                t.update_p0(lost, n, excess || below);
            } else if !doubtful
                && (sent == State::Startup
                    || t.app_limited() != 0 && sent != State::Up && sent_bw < old_bw / 4 * 3)
            {
                t.update_p0(lost, n, false);
            }
        } else if slowed {
            // Could not check. A floor that is never confirmed fades, so that a
            // wrong one cannot keep the queue full for good.
            t.p0_pkts -= t.p0_pkts / 8;
            t.p0_lost -= t.p0_lost.div_ceil(8);
        }

        // Bandwidth sample. Compensate confirmed random loss only: the floor minus
        // its standard error, and at most 7/8 of it. With full compensation every
        // sending rate above the capacity sustains itself, because the overflow it
        // causes, once taken for random, is made up for. Several flows in a shallow
        // buffer do take it for random, since the loss hardly drops when just one
        // of them slows down.
        let mut margin = p0 / 8;
        if t.p0_pkts != 0 {
            let error = (sigma(p0, t.p0_pkts, 0, kappa) as u64) << (LOSS_SCALE - 4);
            margin = margin.max(div(error, t.p0_pkts) as u32);
        }
        let mut comp = p.min(p0.saturating_sub(margin));
        // Below 1 ms a single TSO burst overflows a small buffer at any rate, so
        // what is left after slowing down is not random.
        if t.min_rtt_us < MS {
            comp = 0;
        }
        let raw = bandwidth(i.delivered.wrapping_sub(t.round_delivered), elapsed);
        let bw = sat32(div(
            (raw as u64) << LOSS_SCALE,
            LOSS_UNIT.wrapping_sub(comp),
        ));
        if state == State::Compete && t.up_streak() != 0 {
            t.set_up_streak(t.up_streak() - 1); // see watch_rival()
        } else if t.app_limited() == 0 || bw >= old_bw {
            t.bw.update(BW_ROUNDS, t.round_cnt, bw.max(1));
        }

        let r = Round {
            n,
            lost,
            p0,
            p,
            queue,
            queue_target,
            queued,
            empty,
            excess,
            congested: excess || t.ece() != 0,
            bw,
            old_bw,
            elapsed,
        };
        let next = match state {
            State::Startup => self.after_startup(&r),
            State::Drain | State::ProbeRtt => state, // left from ack()
            State::Up | State::Down | State::Cruise => self.after_cruise(&r),
            State::Compete => self.after_compete(&r),
            State::CompeteDrain => self.after_compete_drain(&r),
        };

        let t = &*self.t;
        o.traced = 1;
        o.trace = Trace {
            delivered: i.delivered.wrapping_sub(t.round_delivered),
            state: state as u32,
            sent_state: sent as u32,
            sample: bw,
            bw: t.bw.get(),
            loss: p,
            p0: t.p0(),
            p0_pkts: t.p0_pkts,
            kappa,
            rtt_us: t.round_rtt_us,
            min_rtt_us: t.min_rtt_us,
            w_cur: t.w_cur(),
            queued,
            empty,
            excess,
            app_limited: t.app_limited() != 0,
            rto: t.rto_seen() != 0,
            rival: state == State::Compete && t.rival_ms() != 0,
        };
        self.start_round(next);
    }

    fn after_startup(&mut self, r: &Round) -> State {
        let t = &mut *self.t;

        if !r.congested && (t.app_limited() != 0 || t.rto_seen() != 0) {
            return State::Startup; // did not send enough to learn anything
        }
        let grew = r.bw >= (t.full_bw() / 4).wrapping_mul(5);
        if grew {
            t.set_full_bw(r.bw.max(1));
            t.set_full_bw_cnt(0);
        } else {
            t.set_full_bw_cnt(t.full_bw_cnt() + 1);
        }
        // Leave when the rate has stopped growing for three rounds, like BBR, or
        // sooner if there is a queue or the loss that three times the capacity
        // would cause. But at a full pipe the rate does not break down. If it
        // does, something else stalled us; and if it still grows in spite of the
        // loss, the pipe is not full. Loss and rate of a small round are mostly
        // chance, and leaving at a hundredth of the capacity is hard to make up for.
        let held = r.bw >= t.full_bw() / 4 * 3 && r.n >= STARTUP_LOSS_PKTS;
        let full = t.ece() != 0
            || r.congested
                && !grew
                && (!r.empty || t.full_bw_cnt() == 2 || held && r.p > LOSS_UNIT / 4);
        if !full && t.full_bw_cnt() < 3 {
            return State::Startup;
        }
        t.reset_bw(r.bw.max(t.full_bw()));
        t.set_acc_pkts(0);
        let few = r.n < STARTUP_LOSS_PKTS && r.calm(t.min_rtt_us);
        t.set_early((t.full_bw_cnt() < 3 && r.empty || few) as u32);
        t.set_full_bw_cnt(0);
        State::Drain
    }

    /// Up, Down and Cruise. The default walk is Up, Down, some rounds of Cruise.
    fn after_cruise(&mut self, r: &Round) -> State {
        let (state, sent) = (self.t.state(), self.t.sent_state());
        let has_rtt = self.t.round_rtt_us != NO_RTT;
        let jitter = self.jitter_us() != 0;
        let t = &mut *self.t;

        // stop doubting once a queue or enough data was seen
        if sent != State::Startup
            && sent != State::Drain
            && (!r.calm(t.min_rtt_us) && has_rtt || t.p0_pkts > 200)
        {
            t.set_early(0);
        }
        if sent == State::Down && has_rtt {
            // A queue that we cannot empty matters if packets get lost and we
            // cannot tell whether it is the reason.
            if r.empty || r.lost == 0 && t.acc_lost() == 0 {
                t.set_full_bw_cnt(0);
            } else {
                if t.full_bw_cnt() == 0 && !t.testing() && t.queued_cnt() <= 1 {
                    t.set_undo_bw(r.old_bw);
                }
                t.set_full_bw_cnt(t.full_bw_cnt() + 1);
            }
        }
        // Yielding has a limit. If we are down to half and the queue still stands,
        // it is not ours; going further down only makes a present of our share.
        if t.queued_cnt() >= QUEUED_ROUNDS
            || t.full_bw_cnt() == 3
            || t.queued_cnt() >= 3 && t.app_limited() == 0 && r.bw < t.undo_bw() / 2
        {
            t.set_full_bw_cnt(0);
            self.enter_compete();
            return State::Compete;
        }
        // A policer has no queue. When its tokens run out, is it that we send too
        // much, or does somebody else take them? If it is only us, all of our
        // connections together still get as much as before.
        let (rate, usual) = (self.i.path_rate, self.i.path_usual);
        if self.i.greedy
            && sent == State::Cruise
            && r.excess
            && r.empty
            && t.ece() == 0
            && t.app_limited() == 0
            && rate != 0
            && rate < usual / 4 * 3
        {
            let claim = sat32(div(t.bw.get() as u64 * usual as u64, rate));

            self.enter_compete();
            self.t.set_claim(claim);
            self.t.set_rival_ms(RIVAL_GREEDY_MS);
            return State::Compete;
        }
        if t.queued_cnt() == 1 && !t.testing() {
            t.set_undo_bw(r.old_bw);
        }

        let mut next = state;
        if state == State::Up {
            next = State::Down;
        } else if state == State::Down {
            next = State::Cruise;
            self.plan_cruise();
        } else if t.rounds_left() <= 1 {
            next = State::Up;
        } else {
            t.set_rounds_left(t.rounds_left() - 1);
            // Not filling the pipe: probe with the data there is
            if t.app_limited() != 0 && !r.queued {
                next = State::Up;
            }
        }
        let t = &mut *self.t;

        if sent == State::Up {
            // What did probing 25% faster show?
            if r.congested {
                if t.early() == 0 {
                    t.set_up_backoff((t.up_backoff() + 1).min(3));
                }
                t.set_up_streak(0);
            } else if !r.queued && r.bw > (r.old_bw / 10).wrapping_mul(11) {
                // It paid off, go again. After three times in a row the path has
                // clearly changed; once may just mean that a competitor stepped
                // back.
                t.set_up_backoff(0);
                t.set_up_streak(t.up_streak() + 1);
                if t.up_streak() == 3 || t.early() != 0 {
                    t.enter_startup();
                    next = State::Startup;
                } else {
                    next = State::Up;
                }
            } else {
                t.set_up_backoff(0);
                t.set_up_streak(0);
            }
            t.set_trial(Trial::None);
            return next;
        }
        if sent == State::Down && t.testing() {
            // We slowed down, the queue is empty and the loss is still there: it
            // was never ours. Take the cut back, if there was one.
            if r.excess && r.empty && t.undo_bw() != 0 {
                t.reset_bw(t.undo_bw());
                t.set_trial(Trial::None);
            } else {
                t.set_trial(Trial::Suspect);
            }
            return next;
        }
        if t.trial() == Trial::Started {
            t.set_trial(Trial::Slow);
            if !r.queued {
                return next;
            }
        }

        // an app limited sample says nothing about the path
        let measured = if t.app_limited() != 0 {
            r.bw.max(r.old_bw)
        } else {
            r.bw
        };
        // One noisy sample must not take away half of B, unless the queue shows
        // that it is true.
        let least = if r.queue < r.queue_target.wrapping_mul(2) {
            r.old_bw / 16 * 13
        } else {
            0
        };
        if r.queued {
            t.reset_bw((measured.max(least) / 10).wrapping_mul(9));
        } else if sent == State::Down && t.full_bw_cnt() != 0 {
            // Below the target, but it should be empty now: a shallow buffer that
            // is kept full.
            t.reset_bw((r.old_bw / 10).wrapping_mul(9));
        } else if r.congested && sent == State::Cruise {
            // Loss without a queue: a shallow buffer, a policer or a new random loss
            // level. Slow down and see.
            //
            // With jitter it may be just a burst: every retransmission makes the
            // peer drop what was sent before and arrives later, because its time
            // stamp is older. A burst is over by the time we have slowed down, so
            // that the loss went away proves nothing. Then B is too high only if
            // the loss is back soon after we return to it.
            t.set_undo_bw(r.old_bw);
            if !jitter || t.trial() == Trial::Suspect || t.ece() != 0 {
                // Whoever goes down further than it has to at a token bucket leaves
                // the tokens to others.
                let twentieths = if self.i.greedy && t.ece() == 0 {
                    19
                } else {
                    18
                };

                t.reset_bw((measured.max(least) / 20).wrapping_mul(twentieths));
            }
            t.set_trial(Trial::Started);
            next = State::Down;
        }
        next
    }

    fn after_compete(&mut self, r: &Round) -> State {
        if self.t.sent_state() == State::Compete {
            let had_rival = self.t.rival_ms() != 0;
            let mut congested = r.congested;
            // Fighting for the tokens of a policer, but a policer has no queue. So
            // it was no policer: the random loss went up, or the pipe got slower.
            let mistaken = had_rival && r.queued && self.t.q_high() < r.queue_target;

            if mistaken {
                self.t.set_rival_ms(0);
                self.t.set_dip_ms(0);
            } else if self.t.round_rtt_us != NO_RTT {
                self.watch_rival(r.queue, r.bw, r.elapsed / MS, r.old_bw);
            }
            if had_rival && self.t.rival_ms() == 0 {
                // back to CUBIC, which keeps W_max where the claim was
                let w = self.t.w_cur();

                self.t.set_w_max(w);
                self.t.set_epoch_ms(self.now_ms().wrapping_sub(cubic_k(w)));
            }
            // We made room only just now, and with this much buffer CUBIC would
            // need far longer to fill it again. So somebody else causes this loss;
            // do not pay twice.
            if self.t.ece() == 0
                && r.queue >= self.t.min_rtt_us / 4
                && self.now_ms().wrapping_sub(self.t.epoch_ms()) < self.srtt().wrapping_mul(8) / MS
            {
                congested = false;
            }
            // Without a queue nothing overflows, so this loss is not ours either.
            if self.t.ece() == 0 && r.empty {
                congested = false;
            }
            // Standing one's ground must not cost everybody too much. The overflow
            // when the rival returns is short, but if it goes on, it was no rival
            // or not worth it.
            let t = &mut *self.t;
            let greedy = self.i.greedy && t.rival_ms() != 0;
            let limit = LOSS_UNIT / if greedy { 2 } else { 5 };
            if greedy && t.dip_ms() == 0 && t.up_streak() == 0 {
                let claim = t.claim();

                if r.p > r.p0 + LOSS_UNIT / 6 {
                    // Too expensive. Without a queue, it is likely that there are
                    // fewer tokens now, so be quick.
                    let less = if r.empty {
                        part(r.p - r.p0 - LOSS_UNIT / 6, claim) / 2
                    } else {
                        0
                    };

                    t.set_claim(claim - less.max(claim / 64));
                } else if r.bw >= claim / 16 * 15 {
                    t.set_claim(claim.saturating_add(claim / 32)); // we get it: more
                }
            }
            if !r.excess || t.up_streak() != 0 || r.p <= r.p0 + limit {
                t.set_full_bw_cnt(0);
            } else {
                t.set_full_bw_cnt(t.full_bw_cnt() + 1);
                if t.full_bw_cnt() == 3 {
                    if self.i.greedy && t.rival_ms() != 0 {
                        // The pipe got smaller, or there are several of us.
                        let less = (t.claim() / 4 * 3).max(r.bw);

                        t.set_claim(less);
                        t.reset_bw(r.bw);
                    } else {
                        t.set_rival_ms(0);
                    }
                    t.set_full_bw_cnt(0);
                }
            }
            self.compete_round(congested);

            let t = &mut *self.t;
            if t.rival_ms() != 0 {
                // Looking whether the queue is still there would only give our
                // share away.
                t.set_rounds_left(2);
                return State::Compete;
            }
            if had_rival || r.empty && t.dip_ms() == 0 {
                if had_rival && !mistaken && self.i.greedy {
                    t.set_up_backoff(3); // see after_compete_drain()
                }
                t.set_rounds_left(1); // gone? look now
            } else if t.dip_ms() != 0 && t.rounds_left() <= 1 {
                t.set_rounds_left(2); // first see it through
            }
        }
        let t = &mut *self.t;
        if t.rounds_left() <= 1 {
            t.set_rounds_left(2);
            State::CompeteDrain
        } else {
            t.set_rounds_left(t.rounds_left() - 1);
            State::Compete
        }
    }

    fn after_compete_drain(&mut self, r: &Round) -> State {
        let t = &mut *self.t;

        if t.sent_state() != State::CompeteDrain {
            return State::CompeteDrain;
        }
        t.set_rounds_left(t.rounds_left().wrapping_sub(1));
        if t.rounds_left() != 0 {
            return State::CompeteDrain;
        }
        if t.round_rtt_us != NO_RTT && t.queue_gone(r.queue) {
            // Gone altogether. Did they leave, or do we just meet the pause of a
            // rival? Go back and watch as long as it stays empty. If it was our own
            // queue, it returns at once; then come here again and believe it.
            t.set_dip_ms(1);
            t.set_rounds_left(2); // one was sent by the drain
            return State::Compete;
        }
        t.set_dip_ms(0);
        if !r.queued {
            t.set_acc_pkts(0);
            t.set_acc_lost(0);
            t.set_undo_bw(0);
            t.set_up_backoff(0);
            t.set_up_streak(0);
            t.set_full_bw_cnt(0);
            self.plan_cruise();
            State::Cruise
        } else {
            // Still there. Each look costs throughput, so look less often. A rival
            // that we pushed aside is too small for its pauses to show, so the
            // queue has to do as evidence.
            if t.up_backoff() == 3 {
                t.set_rival_ms(RIVAL_MS);
                t.set_claim(t.bw.get());
                t.set_q_high(r.queue); // it has a queue, so it is no policer
            }
            t.set_up_backoff(2);
            self.plan_compete();
            State::Compete
        }
    }

    /// Startup, on every ACK: leave as soon as the queue is clearly standing. By
    /// the end of the round a long path would already have overflowed its buffer.
    fn check_startup_queue(&mut self) {
        let now = self.now_us() | 1;
        let i = self.i;
        let t = &mut *self.t;

        if i.rtt_us < 0 {
            return;
        }
        let noise = (i.mdev_us >> 1).min(i.srtt_us >> 6);
        // With jitter hardly any packet gets near the minimum of the path.
        let target = clamp(t.min_rtt_us / 8, 4 * MS, 16 * MS)
            .wrapping_add(noise)
            .wrapping_add(t.spread_us);
        if i.rtt_us - t.min_rtt_us as i64 <= target as i64 {
            t.set_queue_us(0);
            return;
        }
        if t.queue_us() == 0 {
            t.set_queue_us(now);
            t.set_queue_delivered(i.delivered);
            return;
        }
        let us = now.wrapping_sub(t.queue_us());
        let n = i.delivered.wrapping_sub(t.queue_delivered());
        if us < (t.min_rtt_us / 8).max(10 * MS) || n < 64 {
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
            t.set_queue_us(now);
            t.set_queue_delivered(i.delivered);
            return;
        }
        t.reset_bw(bw);
        t.set_full_bw_cnt(0);
        t.set_acc_pkts(0);
        self.start_round(State::Drain);
    }

    fn update_min_rtt(&mut self) {
        let i = self.i;
        let t = &mut *self.t;
        let competing = matches!(t.state(), State::Compete | State::CompeteDrain);

        if i.rtt_us < 0 {
            return;
        }
        let rtt = (i.rtt_us as u32).max(1);
        t.round_rtt_us = t.round_rtt_us.min(rtt);
        if rtt <= t.min_rtt_us {
            t.min_rtt_us = rtt;
            t.min_rtt_stamp = i.jiffies;
        } else if rtt - t.min_rtt_us <= t.min_rtt_us / 32 {
            t.min_rtt_stamp = i.jiffies; // still valid
        } else if competing
            && after(
                i.jiffies,
                t.min_rtt_stamp
                    .wrapping_add(i.hz.wrapping_mul(MIN_RTT_WIN_MAX_SECS)),
            )
        {
            t.min_rtt_us = t.round_rtt_us;
            t.min_rtt_stamp = i.jiffies;
        }
    }

    fn ack(&mut self, o: &mut Output) {
        let i = self.i;

        o.traced = 0;
        self.update_min_rtt();

        let now = self.now_us();
        let t = &mut *self.t;
        // Blocked on the peer's receive window or on our send buffer is as good as
        // app limited: the round does not show what the path can carry.
        if i.app_limited || i.blocked {
            t.set_app_limited(1);
        }
        if i.losses > 0 && t.round_run_pkts < 0x7000 {
            t.round_run_pkts += i.losses.min(0x0fff) as u16;
            t.round_run_cnt = t.round_run_cnt.wrapping_add(1);
        }

        let elapsed = now.wrapping_sub(t.round_us);
        // RACK may wait min_rtt / 4 before it declares a loss, so losses of the Up
        // round still trickle in now. Keep them out of the floor.
        if t.sent_state() == State::Down
            && t.loss_shifted() == 0
            && t.rto_seen() == 0
            && elapsed > t.min_rtt_us / 4
        {
            t.set_loss_shifted(1);
            t.loss_delivered = i.delivered;
            t.loss_lost = i.lost;
            t.round_run_pkts = 0;
            t.round_run_cnt = 0;
        }

        if i.sample_delivered > 0 && i.interval_us > 0 {
            self.sample(elapsed, o);
        }

        let t = &mut *self.t;
        match t.state() {
            State::Drain => {
                if i.in_flight <= pkts(t.bw.get(), t.min_rtt_us) {
                    t.set_undo_bw(0);
                    let early = t.early() != 0;
                    self.plan_cruise();
                    if early {
                        self.t.set_rounds_left(1); // find out soon
                    }
                    self.start_round(State::Cruise);
                }
            }
            State::ProbeRtt => {
                if t.sent_state() == State::ProbeRtt
                    && now.wrapping_sub(t.queue_us()) > PROBE_RTT_US
                {
                    if t.round_rtt_us != NO_RTT {
                        t.min_rtt_us = t.round_rtt_us;
                    }
                    t.min_rtt_stamp = i.jiffies;
                    t.set_undo_bw(0);
                    self.plan_cruise();
                    self.start_round(State::Cruise);
                }
            }
            State::Cruise => {
                // Down normally refreshes min_rtt. If it did not for 10 s, others
                // keep the queue up: drain harder, as BBR does.
                let window = i.hz.wrapping_mul(MIN_RTT_WIN_SECS);
                if after(i.jiffies, t.min_rtt_stamp.wrapping_add(window)) {
                    t.set_queue_us(now);
                    self.start_round(State::ProbeRtt);
                }
            }
            _ => (),
        }

        let state = self.t.state();
        let mut gain = state.pacing_gain();
        let bw = if state != State::Compete {
            self.t.bw.get()
        } else if i.greedy && self.t.rival_ms() != 0 && self.t.dip_ms() == 0 {
            // The further the rival keeps us from what we claim, the harder.
            let (claim, got) = (self.t.claim(), self.t.bw.get());
            if got < claim / 8 * 7 {
                gain = GAIN_UNIT / 4 * 5;
            } else if got < claim {
                gain = GAIN_UNIT / 10 * 11;
            } else {
                gain = GAIN_UNIT;
            }
            claim
        } else {
            bandwidth(self.t.w_cur(), self.srtt().max(1))
        };
        o.pacing_rate = self.pacing_rate(bw, gain);
        o.cwnd = self.next_cwnd();
    }

    /// A valid delivery rate sample came with this ACK.
    fn sample(&mut self, elapsed: u32, o: &mut Output) {
        let i = self.i;
        let t = &mut *self.t;

        // Startup doubles per round trip only if B follows every ACK
        if t.state() == State::Startup {
            let interval = (i.interval_us as u64).max(1);
            let mut bw = i.sample_delivered as u64 * BW_UNIT / interval;

            if t.min_rtt_us >= MS {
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
        if after(self.t.round_end(), i.prior_delivered) || elapsed < self.t.min_rtt_us {
            return;
        }
        if elapsed >= ROUND_MIN_US {
            self.end_round(o);
        } else if self.t.settled() == 0 {
            // Short RTT. What was sent in the previous state is ACKed by now;
            // measure the current one for the rest of the round.
            self.start_round(self.t.state());
            self.t.set_settled(1);
        }
    }

    fn init(&mut self, min_rtt_us: u32) -> Output {
        let rtt = if self.i.srtt_us != 0 {
            self.srtt().max(1)
        } else {
            MS
        };

        *self.t = Tide {
            min_rtt_us,
            min_rtt_stamp: self.i.jiffies,
            prior_cwnd: self.i.cwnd,
            ..Tide::default()
        };
        self.start_round(State::Startup);
        self.t.enter_startup();
        Output {
            pacing_rate: self
                .pacing_rate(bandwidth(self.i.cwnd, rtt), State::Startup.pacing_gain()),
            cwnd: self.i.cwnd,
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

                let x = x >> 1;
                let r = cbrt(x) as u128;
                assert!(r.pow(3) <= x as u128, "{x}");
                assert!(r == (1 << 21) - 1 || (r + 1).pow(3) > x as u128, "{x}");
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
    fn every_packed_field_keeps_to_itself() {
        let mut t = Tide::default();

        t.set_rounds_left(127);
        t.set_queued_cnt(9);
        t.set_up_backoff(2);
        t.set_early(1);
        t.set_rounds_left(3);
        assert_eq!((t.rounds_left(), t.queued_cnt()), (3, 9));
        assert_eq!((t.up_backoff(), t.early(), t.trial_bits()), (2, 1, 0));
        t.set_dip_ms(65535);
        t.set_rival_ms(RIVAL_MS);
        t.set_dip_ms(1);
        assert_eq!((t.dip_ms(), t.rival_ms()), (1, RIVAL_MS as u32));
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

    /// Queue in ms, one value per round of 50 ms, as a competing flow sees it.
    /// Returns whether it took the competitor for one that never yields.
    fn rival_seen(queue_ms: &[u32]) -> bool {
        let i = Input::default();
        let mut t = Tide {
            min_rtt_us: 50 * MS,
            ..Tide::default()
        };
        let mut seen = false;

        t.set_state_bits(State::Compete as u32);
        t.set_rounds_left(100);
        for q in queue_ms {
            Flow { t: &mut t, i: &i }.watch_rival(q * MS, 1000, 50, 1000);
            seen |= t.rival_ms() != 0;
        }
        seen
    }

    #[test]
    fn the_last_round_of_cruise_leaves_compete_alone() {
        // the packets ACKed in the first round of Compete were sent in Cruise
        for lost in [0, 5, 500] {
            let i = Input {
                mstamp: 50_000,
                delivered: 1000,
                lost,
                ..Input::default()
            };
            let mut t = Tide {
                min_rtt_us: 50 * MS,
                round_rtt_us: 50 * MS,
                ..Tide::default()
            };
            t.set_state_bits(State::Compete as u32);
            t.set_sent_bits(State::Cruise as u32);
            t.set_rounds_left(100);
            t.set_rival_ms(RIVAL_GREEDY_MS);
            t.set_dip_ms(7);
            t.set_q_high(9 * MS);
            t.set_claim(123_456);
            Flow { t: &mut t, i: &i }.end_round(&mut Output::default());
            assert_eq!(t.rival_ms(), RIVAL_GREEDY_MS as u32);
            assert_eq!((t.dip_ms(), t.q_high(), t.claim()), (7, 9 * MS, 123_456));
        }
    }

    #[test]
    fn a_pause_of_bbr_is_recognised() {
        assert!(rival_seen(&[45, 45, 45, 0, 0, 0, 0, 0, 45]));
    }

    #[test]
    fn others_are_not_taken_for_bbr() {
        // CUBIC: everybody goes down to 0.7, then the queue builds up again
        assert!(!rival_seen(&[45, 48, 50, 20, 21, 23, 26, 30, 36, 45]));
        // the same in a buffer so small that 0.7 empties it
        assert!(!rival_seen(&[18, 19, 20, 0, 0, 0, 0, 0, 0, 3, 8, 14]));
        // another TIDE looks whether the queue is still there
        assert!(!rival_seen(&[45, 45, 45, 4, 0, 0, 45, 45]));
    }

    /// One round of Startup at `percent` of the rate before, with `loss` percent.
    fn startup_goes_on(percent: u32, loss: u32, queue: bool) -> bool {
        startup_goes_on_after(1000, percent, loss, queue)
    }

    /// The same with `n` packets in the round.
    fn startup_goes_on_after(n: u32, percent: u32, loss: u32, queue: bool) -> bool {
        let i = Input::default();
        let mut t = Tide::default();
        let bw = 1_000_000;

        t.set_full_bw(bw);
        Flow { t: &mut t, i: &i }.after_startup(&Round {
            n,
            lost: n / 100 * loss,
            p0: 0,
            p: LOSS_UNIT / 100 * loss,
            queue: 0,
            queue_target: 5 * MS,
            queued: queue,
            empty: !queue,
            excess: loss > 0,
            congested: loss > 0,
            bw: bw / 100 * percent,
            old_bw: bw,
            elapsed: 50 * MS,
        }) == State::Startup
    }

    #[test]
    fn startup_ends_at_a_full_pipe_only() {
        // three times the capacity, no buffer: the rate stays, two thirds are lost
        assert!(!startup_goes_on(100, 60, false));
        // but from a few packets we cannot tell that from random loss
        assert!(startup_goes_on_after(50, 100, 60, false));
        // a buffer that overflows
        assert!(!startup_goes_on(110, 10, true));
        // still growing in spite of random loss
        assert!(startup_goes_on(180, 10, false));
        // a stall and the burst of losses that ends it
        assert!(startup_goes_on(7, 60, false));
    }

    #[test]
    fn copies_go_to_the_packets_that_matter() {
        let bulk = Packet {
            allowed: 7,
            len: 1448,
            unsent: 1_000_000,
            segments: 1,
            lost: 500,
            room: true,
            ..Packet::default()
        };
        let last = Packet { unsent: 0, ..bulk };

        assert!(!bulk.wants_copy());
        assert!(!Packet {
            again: true,
            ..bulk
        }
        .wants_copy());
        assert!(last.wants_copy());
        assert!(Packet {
            again: true,
            ..last
        }
        .wants_copy());
        // the timer expired again and again
        let stuck = Packet {
            again: true,
            stuck: true,
            ..bulk
        };
        assert!(stuck.wants_copy());
        assert!(!Packet {
            allowed: 5,
            ..stuck
        }
        .wants_copy());
        // all is sent only because the send buffer is full
        assert!(!Packet {
            room: false,
            ..last
        }
        .wants_copy());
        // a path that loses nothing gets no copies, except of the handshake
        assert!(!Packet { lost: 0, ..last }.wants_copy());
        assert!(Packet {
            syn: true,
            lost: 0,
            len: 0,
            ..bulk
        }
        .wants_copy());
        assert!(!Packet {
            allowed: 0,
            syn: true,
            ..bulk
        }
        .wants_copy());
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
                mtu: 1500,
                hz: 250,
                ..Input::default()
            };
            let mut o = Output::default();
            let mut t = Tide::default();

            Flow { t: &mut t, i: &i }.init(r());
            for _ in 0..12 {
                i.mstamp += r() as u64;
                i.rtt_us = r() as i64 - 2;
                i.interval_us = r() as i64 - 2;
                i.sample_delivered = r() as i32 & 0xffff;
                i.delivered = i.delivered.wrapping_add(r());
                i.prior_delivered = i.delivered.wrapping_sub(r() & 0xff);
                i.losses = (r() & 0xfff) as i32;
                i.lost = i.lost.wrapping_add(i.losses as u32);
                i.acked = r();
                i.in_flight = r();
                i.jiffies = i.jiffies.wrapping_add(r());
                i.random = r();
                i.in_loss = r() & 7 == 0;
                i.app_limited = r() & 7 == 0;
                Flow { t: &mut t, i: &i }.ack(&mut o);
                assert!(o.cwnd >= CWND_MIN);
                i.cwnd = o.cwnd;
                i.pacing_rate = o.pacing_rate;
            }
        }
    }
}
