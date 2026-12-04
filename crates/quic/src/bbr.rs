#![allow(
    clippy::indexing_slicing,
    reason = "fixed-size sample and gain tables indexed by values kept in range"
)]

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory, SendState};
use quinn_proto::RttEstimator;
use quinn_proto::congestion::{
    AckedSendTime, AppLimitedUpdate, BbrRtt, ControllerMetrics, ProbeRttModel, Quiescence,
};
use rand::RngExt;

const PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const STARTUP_GROWTH_TARGET: f32 = 1.25;

/// The knobs mihomo's `bbr-profile` turns, with the values it gives each name.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Profile {
    high_gain: f32,
    high_cwnd_gain: f32,
    probe_cwnd_gain: f32,
    startup_rounds: u64,
    drain_to_target: bool,
}

const CONSERVATIVE: Profile = Profile {
    high_gain: 2.25,
    high_cwnd_gain: 1.75,
    probe_cwnd_gain: 1.75,
    startup_rounds: 2,
    drain_to_target: true,
};

const AGGRESSIVE: Profile = Profile {
    high_gain: 3.0,
    high_cwnd_gain: 2.25,
    probe_cwnd_gain: 2.5,
    startup_rounds: 4,
    drain_to_target: false,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbrProfile {
    Standard,
    Conservative,
    Aggressive,
}

impl BbrProfile {
    /// Build a Hysteria2 BBR controller using sing-quic's quiescence rule.
    pub fn hysteria2_factory(
        self,
        initial_window: u64,
    ) -> Arc<dyn ControllerFactory + Send + Sync> {
        factory_with(self, initial_window, Quiescence::AppLimited)
    }

    /// Any name mihomo does not know is `standard`.
    pub fn parse(name: &str) -> Self {
        match name {
            "conservative" => BbrProfile::Conservative,
            "aggressive" => BbrProfile::Aggressive,
            _ => BbrProfile::Standard,
        }
    }
}

/// The controller for a profile. `standard` is the stock controller; the other
/// two keep quinn's loss handling and take only the gains, startup length and
/// drain rule of the profile: overshoot detection and overestimate avoidance
/// are not modelled.
pub fn factory(
    profile: BbrProfile,
    initial_window: u64,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    factory_with(profile, initial_window, Quiescence::ZeroInFlight)
}

fn factory_with(
    profile: BbrProfile,
    initial_window: u64,
    quiescence: Quiescence,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    let chosen = match profile {
        BbrProfile::Conservative => CONSERVATIVE,
        BbrProfile::Aggressive => AGGRESSIVE,
        BbrProfile::Standard => {
            let mut config = BbrConfig::default();
            config.initial_window(initial_window).quiescence(quiescence);
            return Arc::new(config);
        }
    };
    Arc::new(Profiled {
        profile: chosen,
        initial_window,
        quiescence,
    })
}

struct Profiled {
    profile: Profile,
    initial_window: u64,
    quiescence: Quiescence,
}

impl ControllerFactory for Profiled {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(
            self.profile,
            self.initial_window,
            current_mtu,
            self.quiescence,
        ))
    }
}

#[derive(Clone, Copy, Default)]
struct Sample {
    time: u64,
    value: u64,
}

#[derive(Clone, Copy)]
struct MaxFilter {
    window: u64,
    samples: [Sample; 3],
}

impl Default for MaxFilter {
    fn default() -> Self {
        MaxFilter {
            window: 10,
            samples: [Sample::default(); 3],
        }
    }
}

impl MaxFilter {
    fn get(&self) -> u64 {
        self.samples[0].value
    }

    fn reset(&mut self) {
        self.samples = [Sample::default(); 3];
    }

    fn update(&mut self, round: u64, value: u64) {
        let sample = Sample { time: round, value };
        if self.samples[0].value == 0
            || value >= self.samples[0].value
            || sample.time - self.samples[2].time > self.window
        {
            self.samples = [sample; 3];
            return;
        }
        if value >= self.samples[1].value {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if value >= self.samples[2].value {
            self.samples[2] = sample;
        }
        let dt = sample.time - self.samples[0].time;
        if dt > self.window {
            self.samples[0] = self.samples[1];
            self.samples[1] = self.samples[2];
            self.samples[2] = sample;
            if sample.time - self.samples[0].time > self.window {
                self.samples[0] = self.samples[1];
                self.samples[1] = self.samples[2];
                self.samples[2] = sample;
            }
        } else if self.samples[1].time == self.samples[0].time && dt > self.window / 4 {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if self.samples[2].time == self.samples[1].time && dt > self.window / 2 {
            self.samples[2] = sample;
        }
    }
}

fn rate(bytes: u64, delta: Duration) -> Option<u64> {
    let nanos = u64::try_from(delta.as_nanos()).ok().filter(|n| *n > 0)?;
    Some(bytes.saturating_mul(1_000_000_000) / nanos)
}

#[derive(Clone, Default)]
struct Bandwidth {
    total_acked: u64,
    prev_total_acked: u64,
    acked_time: Option<Instant>,
    prev_acked_time: Option<Instant>,
    total_sent: u64,
    prev_total_sent: u64,
    sent_time: Option<Instant>,
    prev_sent_time: Option<Instant>,
    filter: MaxFilter,
    acked_at_last_window: u64,
}

impl Bandwidth {
    fn on_sent(&mut self, now: Instant, bytes: u64) {
        self.prev_total_sent = self.total_sent;
        self.total_sent += bytes;
        self.prev_sent_time = self.sent_time;
        self.sent_time = Some(now);
    }

    fn on_ack(&mut self, now: Instant, bytes: u64, round: u64, app_limited: bool) {
        self.prev_total_acked = self.total_acked;
        self.total_acked += bytes;
        self.prev_acked_time = self.acked_time;
        self.acked_time = Some(now);
        let Some(prev_sent) = self.prev_sent_time else {
            return;
        };
        let send_rate = match self.sent_time {
            Some(sent) if sent > prev_sent => {
                rate(self.total_sent - self.prev_total_sent, sent - prev_sent).unwrap_or(0)
            }
            _ => u64::MAX,
        };
        let ack_rate = self
            .prev_acked_time
            .and_then(|prev| rate(self.total_acked - self.prev_total_acked, now - prev))
            .unwrap_or(0);
        let bandwidth = send_rate.min(ack_rate);
        if !app_limited && self.filter.get() < bandwidth {
            self.filter.update(round, bandwidth);
        }
    }

    fn acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    fn end_acks(&mut self) {
        self.acked_at_last_window = self.total_acked;
    }

    fn estimate(&self) -> u64 {
        self.filter.get()
    }
}

#[derive(Clone, Copy, Default)]
struct Aggregation {
    max_height: MaxFilter,
    epoch_start: Option<Instant>,
    epoch_bytes: u64,
}

impl Aggregation {
    fn update(&mut self, acked: u64, now: Instant, round: u64, bandwidth: u64) -> u64 {
        let elapsed = now.saturating_duration_since(self.epoch_start.unwrap_or(now));
        let expected =
            bandwidth.saturating_mul(u64::try_from(elapsed.as_micros()).unwrap_or(0)) / 1_000_000;
        if self.epoch_bytes <= expected {
            self.epoch_bytes = acked;
            self.epoch_start = Some(now);
            return 0;
        }
        self.epoch_bytes += acked;
        let extra = self.epoch_bytes - expected;
        self.max_height.update(round, extra);
        extra
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    None,
    Conservation,
    Growth,
}

impl Recovery {
    fn active(self) -> bool {
        self != Recovery::None
    }
}

#[derive(Clone)]
struct Bbr {
    profile: Profile,
    initial_window: u64,
    mtu: u64,
    bandwidth: Bandwidth,
    acked_bytes: u64,
    mode: Mode,
    lost_bytes: u64,
    recovery: Recovery,
    recovery_window: u64,
    full_bandwidth: bool,
    pacing_gain: f32,
    drain_gain: f32,
    cwnd_gain: f32,
    last_cycle_start: Option<Instant>,
    cycle_offset: usize,
    init_cwnd: u64,
    min_cwnd: u64,
    prev_in_flight: u64,
    rtt: BbrRtt,
    pacing_rate: u64,
    max_acked_packet: u64,
    max_sent_packet: u64,
    end_recovery_at: u64,
    cwnd: u64,
    round_end_packet: u64,
    round_count: u64,
    bw_at_last_round: u64,
    rounds_without_gain: u64,
    aggregation: Aggregation,
}

impl Bbr {
    fn new(profile: Profile, initial_window: u64, mtu: u16, quiescence: Quiescence) -> Self {
        let mtu = u64::from(mtu);
        Bbr {
            profile,
            initial_window,
            mtu,
            bandwidth: Bandwidth::default(),
            acked_bytes: 0,
            mode: Mode::Startup,
            lost_bytes: 0,
            recovery: Recovery::None,
            recovery_window: 0,
            full_bandwidth: false,
            pacing_gain: profile.high_gain,
            drain_gain: 1.0 / profile.high_gain,
            cwnd_gain: profile.high_cwnd_gain,
            last_cycle_start: None,
            cycle_offset: 0,
            init_cwnd: initial_window,
            min_cwnd: 4 * mtu,
            prev_in_flight: 0,
            rtt: BbrRtt::new(quiescence),
            pacing_rate: 0,
            max_acked_packet: 0,
            max_sent_packet: 0,
            end_recovery_at: 0,
            cwnd: initial_window,
            round_end_packet: 0,
            round_count: 0,
            bw_at_last_round: 0,
            rounds_without_gain: 0,
            aggregation: Aggregation::default(),
        }
    }

    fn enter_startup(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.profile.high_gain;
        self.cwnd_gain = self.profile.high_cwnd_gain;
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = self.profile.probe_cwnd_gain;
        self.last_cycle_start = Some(now);
        let mut index = rand::rng().random_range(0..PACING_GAIN.len() - 1);
        if index >= 1 {
            index += 1;
        }
        self.cycle_offset = index;
        self.pacing_gain = PACING_GAIN[index];
    }

    fn update_recovery(&mut self, round_start: bool) {
        let losses = self.lost_bytes != 0;
        if losses {
            self.end_recovery_at = self.max_sent_packet;
        }
        match self.recovery {
            Recovery::None if losses => {
                self.recovery = Recovery::Conservation;
                self.recovery_window = 0;
                self.round_end_packet = self.max_sent_packet;
            }
            Recovery::Growth | Recovery::Conservation => {
                if self.recovery == Recovery::Conservation && round_start {
                    self.recovery = Recovery::Growth;
                }
                if !losses && self.max_acked_packet > self.end_recovery_at {
                    self.recovery = Recovery::None;
                }
            }
            Recovery::None => {}
        }
    }

    fn update_gain_cycle(&mut self, now: Instant, in_flight: u64) {
        let mut advance = self
            .last_cycle_start
            .is_some_and(|start| now.duration_since(start) > self.rtt.duration());
        if self.pacing_gain > 1.0
            && self.lost_bytes == 0
            && self.prev_in_flight < self.target_cwnd(self.pacing_gain)
        {
            advance = false;
        }
        if self.pacing_gain < 1.0 && in_flight <= self.target_cwnd(1.0) {
            advance = true;
        }
        if advance {
            self.cycle_offset = (self.cycle_offset + 1) % PACING_GAIN.len();
            self.last_cycle_start = Some(now);
            if self.profile.drain_to_target
                && self.pacing_gain < 1.0
                && (PACING_GAIN[self.cycle_offset] - 1.0).abs() < f32::EPSILON
                && in_flight > self.target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = PACING_GAIN[self.cycle_offset];
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.profile.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.target_cwnd(1.0) {
            self.enter_probe_bw(now);
        }
    }

    fn target_cwnd(&self, gain: f32) -> u64 {
        let micros = u64::try_from(self.rtt.duration().as_micros()).unwrap_or(u64::MAX);
        let bdp = micros.saturating_mul(self.bandwidth.estimate()) as f64;
        let cwnd = (f64::from(gain) * bdp / 1_000_000.0) as u64;
        if cwnd == 0 {
            return ((f64::from(gain) * self.init_cwnd as f64) as u64).max(self.min_cwnd);
        }
        cwnd.max(self.min_cwnd)
    }

    fn probe_rtt_cwnd(&self) -> u64 {
        self.target_cwnd(0.75)
    }

    fn update_pacing_rate(&mut self) {
        let bandwidth = self.bandwidth.estimate();
        if bandwidth == 0 {
            return;
        }
        let target = (bandwidth as f64 * f64::from(self.pacing_gain)) as u64;
        if self.full_bandwidth {
            self.pacing_rate = target;
            return;
        }
        let min_rtt = self.rtt.duration();
        if self.pacing_rate == 0 && !min_rtt.is_zero() {
            self.pacing_rate = rate(self.init_cwnd, min_rtt).unwrap_or(0);
            return;
        }
        self.pacing_rate = self.pacing_rate.max(target);
    }

    fn update_cwnd(&mut self, acked: u64, excess: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target = self.target_cwnd(self.cwnd_gain);
        if self.full_bandwidth {
            target += self.aggregation.max_height.get();
        } else {
            target += excess;
        }
        if self.full_bandwidth {
            self.cwnd = target.min(self.cwnd + acked);
        } else if self.cwnd < target || self.acked_bytes < self.init_cwnd {
            self.cwnd += acked;
        }
        self.cwnd = self.cwnd.max(self.min_cwnd).min(20_000 * self.mtu);
    }

    fn update_recovery_window(&mut self, acked: u64, lost: u64, in_flight: u64) {
        if !self.recovery.active() {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + acked);
            return;
        }
        self.recovery_window = if self.recovery_window >= lost {
            self.recovery_window - lost
        } else {
            self.mtu
        };
        if self.recovery == Recovery::Growth {
            self.recovery_window += acked;
        }
        self.recovery_window = self
            .recovery_window
            .max(in_flight + acked)
            .max(self.min_cwnd);
    }

    fn check_full_bandwidth(&mut self, app_limited: bool) {
        if app_limited {
            return;
        }
        let target = (self.bw_at_last_round as f64 * f64::from(STARTUP_GROWTH_TARGET)) as u64;
        let bandwidth = self.bandwidth.estimate();
        if bandwidth >= target {
            self.bw_at_last_round = bandwidth;
            self.rounds_without_gain = 0;
            self.aggregation.max_height.reset();
            return;
        }
        self.rounds_without_gain += 1;
        if self.rounds_without_gain >= self.profile.startup_rounds || self.recovery.active() {
            self.full_bandwidth = true;
        }
    }
}

impl ProbeRttModel for Bbr {
    fn bbr_rtt(&mut self) -> &mut BbrRtt {
        &mut self.rtt
    }

    fn in_probe_rtt(&self) -> bool {
        self.mode == Mode::ProbeRtt
    }

    fn probe_rtt_exit_threshold(&self) -> u64 {
        self.probe_rtt_cwnd() + self.mtu
    }

    fn enter_probe_rtt(&mut self) {
        self.mode = Mode::ProbeRtt;
        self.pacing_gain = 1.0;
    }

    fn exit_probe_rtt(&mut self, now: Instant) {
        if self.full_bandwidth {
            self.enter_probe_bw(now);
        } else {
            self.enter_startup();
        }
    }
}

impl Controller for Bbr {
    fn on_transmit(&mut self, now: Instant, state: SendState) {
        self.rtt.on_transmit(state, |bytes, last_packet_number| {
            self.max_sent_packet = last_packet_number;
            self.bandwidth.on_sent(now, bytes);
        });
    }

    fn is_app_limited(&self) -> bool {
        self.rtt.is_app_limited()
    }

    fn update_app_limited(&mut self, update: AppLimitedUpdate) -> bool {
        self.rtt.update_app_limited(update)
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: AckedSendTime,
        bytes: u64,
        app_limited: bool,
        _rtt: &RttEstimator,
    ) {
        if self.rtt.on_ack(now, sent).is_none() {
            return;
        }
        self.bandwidth
            .on_ack(now, bytes, self.round_count, app_limited);
        self.acked_bytes += bytes;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_acked: Option<u64>,
        next_packet_numbers: [u64; 3],
    ) {
        let acked = self.bandwidth.acked_this_window();
        let excess =
            self.aggregation
                .update(acked, now, self.round_count, self.bandwidth.estimate());
        self.bandwidth.end_acks();
        if let Some(largest) = largest_acked {
            self.max_acked_packet = largest;
        }
        let mut round_start = false;
        if acked > 0 {
            round_start = self.max_acked_packet > self.round_end_packet;
            if round_start {
                self.round_end_packet = self.max_sent_packet;
                self.round_count += 1;
            }
        }
        self.update_recovery(round_start);
        let probe_rtt_due = self.rtt.finish_ack_batch(now);
        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle(now, in_flight);
        }
        if round_start && !self.full_bandwidth {
            self.check_full_bandwidth(app_limited);
        }
        self.maybe_exit_startup_or_drain(now, in_flight);
        self.settle_probe_rtt(
            now,
            round_start,
            in_flight,
            probe_rtt_due,
            next_packet_numbers,
        );
        self.update_pacing_rate();
        self.update_cwnd(acked, excess);
        self.update_recovery_window(acked, self.lost_bytes, in_flight);
        self.prev_in_flight = in_flight;
        self.lost_bytes = 0;
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _persistent: bool,
        lost_bytes: u64,
    ) {
        self.lost_bytes += lost_bytes;
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.min_cwnd = 4 * self.mtu;
        self.init_cwnd = self.initial_window.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            self.probe_rtt_cwnd()
        } else if self.recovery.active() && self.mode != Mode::Startup {
            self.cwnd.min(self.recovery_window)
        } else {
            self.cwnd
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.pacing_rate * 8);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AckedSendTime::{Acked, Inferred};

    const PACKET: u64 = 1200;
    const EMPTY_AFTER_SEND: SendState = SendState {
        app_limited_with_empty_flight: false,
        empty_flight_after_send: true,
        accounted: None,
    };

    fn bbr(profile: Profile) -> Bbr {
        Bbr::new(profile, 32 * PACKET, 1252, Quiescence::ZeroInFlight)
    }

    fn sent_packet(number: u64, facts: SendState) -> SendState {
        SendState {
            accounted: Some((PACKET, number)),
            ..facts
        }
    }

    fn exiting_quiescence(rtt: &BbrRtt) -> bool {
        format!("{rtt:?}").contains("exiting_quiescence: true")
    }

    #[test]
    fn profiles_start_with_their_own_gains() {
        let conservative = bbr(CONSERVATIVE);
        assert!((conservative.pacing_gain - 2.25).abs() < f32::EPSILON);
        assert!((conservative.cwnd_gain - 1.75).abs() < f32::EPSILON);
        let aggressive = bbr(AGGRESSIVE);
        assert!((aggressive.pacing_gain - 3.0).abs() < f32::EPSILON);
        assert!((aggressive.drain_gain - 1.0 / 3.0).abs() < 1e-6);
    }

    #[test]
    fn startup_ends_after_the_profile_number_of_flat_rounds() {
        for (profile, rounds) in [(CONSERVATIVE, 2), (AGGRESSIVE, 4)] {
            let mut bbr = bbr(profile);
            bbr.bandwidth.filter.update(1, 1_000_000);
            bbr.check_full_bandwidth(false);
            assert!(!bbr.full_bandwidth);
            for round in 1..=rounds {
                assert!(!bbr.full_bandwidth, "round {round} of {rounds}");
                bbr.check_full_bandwidth(false);
            }
            assert!(bbr.full_bandwidth);
        }
    }

    #[test]
    fn probe_bw_uses_the_profile_window_gain() {
        let mut bbr = bbr(AGGRESSIVE);
        bbr.enter_probe_bw(Instant::now());
        assert!((bbr.cwnd_gain - 2.5).abs() < f32::EPSILON);
    }

    #[test]
    fn the_window_never_drops_below_four_packets() {
        let mut bbr = bbr(CONSERVATIVE);
        bbr.cwnd = 1;
        bbr.update_cwnd(0, 0);
        assert_eq!(bbr.window(), 4 * 1252);
    }

    #[test]
    fn without_a_bandwidth_sample_startup_stops_at_the_gain_times_the_initial_window() {
        let mut bbr = bbr(CONSERVATIVE);
        bbr.acked_bytes = bbr.init_cwnd;
        let target = (1.75 * bbr.init_cwnd as f64) as u64;
        for _ in 0..100_000 {
            bbr.update_cwnd(1252, 0);
        }
        assert!(
            bbr.cwnd >= target && bbr.cwnd < target + 1252,
            "cwnd {} target {target}",
            bbr.cwnd
        );
    }

    #[test]
    fn the_window_never_exceeds_twenty_thousand_packets() {
        for full_bandwidth in [false, true] {
            let mut bbr = bbr(CONSERVATIVE);
            bbr.full_bandwidth = full_bandwidth;
            bbr.cwnd = 30_000 * 1252;
            bbr.update_cwnd(1252, 0);
            assert!(
                bbr.cwnd <= 20_000 * 1252,
                "full_bandwidth {full_bandwidth}: cwnd {}",
                bbr.cwnd
            );
        }
    }

    #[test]
    fn unknown_names_and_standard_build_the_stock_controller() {
        let now = Instant::now();
        for name in ["", "standard", "turbo"] {
            let profile = BbrProfile::parse(name);
            assert_eq!(profile, BbrProfile::Standard);
            let controller = factory(profile, 10 * PACKET).build(now, 1252);
            assert_eq!(controller.initial_window(), 10 * PACKET);
        }
        assert_eq!(BbrProfile::parse("aggressive"), BbrProfile::Aggressive);
        let profiled = factory(BbrProfile::Aggressive, 10 * PACKET).build(now, 1252);
        assert_eq!(profiled.initial_window(), 10 * PACKET);
    }

    fn captured_rtt() -> RttEstimator {
        use std::net::{Ipv4Addr, SocketAddr};
        use std::sync::OnceLock;

        use bytes::BytesMut;
        use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
        use quinn_proto::{
            ClientConfig, DatagramEvent, EcnCodepoint, Endpoint, ServerConfig, TransportConfig,
        };

        struct CaptureFactory(Arc<OnceLock<RttEstimator>>);
        struct CaptureController {
            inner: Box<dyn Controller>,
            slot: Arc<OnceLock<RttEstimator>>,
        }

        impl ControllerFactory for CaptureFactory {
            fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
                Box::new(CaptureController {
                    inner: Arc::new(BbrConfig::default()).build(now, current_mtu),
                    slot: self.0.clone(),
                })
            }
        }

        impl Controller for CaptureController {
            fn on_transmit(&mut self, now: Instant, state: SendState) {
                self.inner.on_transmit(now, state);
            }

            fn on_ack(
                &mut self,
                now: Instant,
                sent: AckedSendTime,
                bytes: u64,
                app_limited: bool,
                rtt: &RttEstimator,
            ) {
                let _ = self.slot.set(*rtt);
                self.inner.on_ack(now, sent, bytes, app_limited, rtt);
            }

            fn on_end_acks(
                &mut self,
                now: Instant,
                in_flight: u64,
                app_limited: bool,
                largest: Option<u64>,
                next_packet_numbers: [u64; 3],
            ) {
                self.inner
                    .on_end_acks(now, in_flight, app_limited, largest, next_packet_numbers)
            }

            fn on_congestion_event(
                &mut self,
                now: Instant,
                sent: Instant,
                is_persistent: bool,
                lost: u64,
            ) {
                self.inner
                    .on_congestion_event(now, sent, is_persistent, lost);
            }

            fn on_mtu_update(&mut self, new_mtu: u16) {
                self.inner.on_mtu_update(new_mtu);
            }

            fn window(&self) -> u64 {
                self.inner.window()
            }

            fn metrics(&self) -> ControllerMetrics {
                self.inner.metrics()
            }

            fn clone_box(&self) -> Box<dyn Controller> {
                Box::new(Self {
                    inner: self.inner.clone_box(),
                    slot: self.slot.clone(),
                })
            }

            fn initial_window(&self) -> u64 {
                self.inner.initial_window()
            }

            fn into_any(self: Box<Self>) -> Box<dyn Any> {
                self
            }
        }

        static RTT: OnceLock<RttEstimator> = OnceLock::new();
        *RTT.get_or_init(|| {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
            let key_der =
                rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der())
                    .unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert_der).unwrap();
            let client_tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();

            let slot = Arc::new(OnceLock::new());
            let mut client_transport = TransportConfig::default();
            client_transport
                .initial_rtt(Duration::from_millis(333))
                .congestion_controller_factory(Arc::new(CaptureFactory(slot.clone())));
            let server_cfg = ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::try_from(server_tls).unwrap(),
            ));
            let mut client_cfg =
                ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
            client_cfg.transport_config(Arc::new(client_transport));

            let mut client_ep = Endpoint::new(Default::default(), None, false, None);
            let mut server_ep =
                Endpoint::new(Default::default(), Some(Arc::new(server_cfg)), false, None);
            let mut now = Instant::now();
            let client_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 42001));
            let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 42002));
            let (_ch, mut client_conn) = client_ep
                .connect(now, client_cfg, server_addr, "localhost")
                .unwrap();
            let mut server_conn = None;
            let mut buf = Vec::new();
            let mut resp = Vec::new();

            for _ in 0..8 {
                if let Some(rtt) = slot.get() {
                    return *rtt;
                }
                while let Some(tx) = client_conn.poll_transmit(now, 1, &mut buf) {
                    let pkt = BytesMut::from(&buf[..tx.size]);
                    buf.clear();
                    now += Duration::from_millis(20);
                    match server_ep.handle(
                        now,
                        client_addr,
                        None,
                        None::<EcnCodepoint>,
                        pkt,
                        &mut resp,
                    ) {
                        Some(DatagramEvent::NewConnection(inc)) => {
                            let (_, c) = server_ep.accept(inc, now, &mut resp, None).unwrap();
                            server_conn = Some(c);
                        }
                        Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                            server_conn.as_mut().unwrap().handle_event(ev);
                        }
                        _ => {}
                    }
                }
                if let Some(sc) = server_conn.as_mut() {
                    while let Some(tx) = sc.poll_transmit(now, 1, &mut buf) {
                        let pkt = BytesMut::from(&buf[..tx.size]);
                        buf.clear();
                        now += Duration::from_millis(20);
                        if let Some(DatagramEvent::ConnectionEvent(_, ev)) = client_ep.handle(
                            now,
                            server_addr,
                            None,
                            None::<EcnCodepoint>,
                            pkt,
                            &mut resp,
                        ) {
                            client_conn.handle_event(ev);
                        }
                    }
                }
            }
            *slot
                .get()
                .expect("captured RttEstimator from handshake ACK")
        })
    }

    #[test]
    fn startup_stays_in_startup_mode_on_initial_acks() {
        let rtt = captured_rtt();
        let t0 = Instant::now();
        for profile in [CONSERVATIVE, AGGRESSIVE] {
            let mut bbr = bbr(profile);
            bbr.on_transmit(t0, sent_packet(1, EMPTY_AFTER_SEND));
            bbr.on_transmit(
                t0 + Duration::from_millis(1),
                sent_packet(2, EMPTY_AFTER_SEND),
            );
            let t_ack = t0 + Duration::from_millis(40);
            bbr.on_ack(t_ack, Acked(t0), PACKET, false, &rtt);
            bbr.on_end_acks(t_ack, PACKET, false, Some(1), [0; 3]);
            assert_eq!(bbr.mode, Mode::Startup);
            assert_eq!(bbr.rtt.duration(), Duration::from_millis(40));
            assert!(!exiting_quiescence(&bbr.rtt));

            let t_ack2 = t0 + Duration::from_millis(80);
            bbr.on_transmit(t_ack, sent_packet(3, EMPTY_AFTER_SEND));
            bbr.on_ack(
                t_ack2,
                Acked(t0 + Duration::from_millis(1)),
                PACKET,
                false,
                &rtt,
            );
            bbr.on_end_acks(t_ack2, PACKET, false, Some(2), [0; 3]);
            assert_eq!(bbr.mode, Mode::Startup);
        }
    }

    #[test]
    fn continuous_non_idle_app_limited_transfer_enters_and_exits_probe_rtt() {
        let rtt = captured_rtt();
        let t0 = Instant::now();
        let mut bbr = bbr(CONSERVATIVE);

        bbr.on_transmit(t0, sent_packet(1, EMPTY_AFTER_SEND));
        bbr.on_transmit(
            t0 + Duration::from_millis(1),
            sent_packet(2, EMPTY_AFTER_SEND),
        );
        let t_init = t0 + Duration::from_millis(40);
        bbr.on_ack(t_init, Acked(t0), PACKET, false, &rtt);
        bbr.on_end_acks(t_init, PACKET, false, Some(1), [0; 3]);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(40));
        assert!(!exiting_quiescence(&bbr.rtt));

        // Keep in_flight > 0 continuously until 10 s has elapsed; intermittent app_limited=true
        // must still expire min_rtt and enter Mode::ProbeRtt.
        let busy = SendState::default();
        let t_send_exp = t_init + Duration::from_secs(11);
        bbr.on_transmit(t_send_exp, sent_packet(3, busy));
        assert!(!exiting_quiescence(&bbr.rtt));
        let t_exp = t_send_exp + Duration::from_millis(60);
        bbr.on_ack(t_exp, Acked(t_send_exp), PACKET, true, &rtt);
        bbr.on_end_acks(t_exp, PACKET, true, Some(3), [0; 3]);
        assert_eq!(bbr.mode, Mode::ProbeRtt);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(60));

        // Advance past the ProbeRTT duration (200 ms) with a larger RTT sample (70 ms > 60 ms) so
        // ACK batch sampling leaves the timestamp at t_exp, proving ProbeRtt exit refreshes it to t_exit.
        let t_send_exit = t_exp + Duration::from_millis(210);
        bbr.on_transmit(t_send_exit, sent_packet(4, busy));
        let t_exit = t_send_exit + Duration::from_millis(70);
        bbr.on_ack(t_exit, Acked(t_send_exit), PACKET, false, &rtt);
        bbr.on_end_acks(t_exit, PACKET, false, Some(4), [0; 3]);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(60));
    }

    #[test]
    fn exiting_quiescence_refreshes_min_rtt_without_entering_probe_rtt() {
        let rtt = captured_rtt();
        let t0 = Instant::now();
        let mut bbr = bbr(CONSERVATIVE);

        bbr.on_transmit(t0, sent_packet(1, EMPTY_AFTER_SEND));
        let t_init = t0 + Duration::from_millis(40);
        bbr.on_ack(t_init, Acked(t0), PACKET, false, &rtt);
        bbr.on_end_acks(t_init, 0, false, Some(1), [0; 3]);
        assert_eq!(bbr.mode, Mode::Startup);
        assert!(!exiting_quiescence(&bbr.rtt));

        // Idle for > 10s, then burst send with zero bytes in flight -> sets exiting_quiescence = true.
        let t_resume = t_init + Duration::from_secs(11);
        bbr.on_transmit(t_resume, sent_packet(2, EMPTY_AFTER_SEND));
        assert!(exiting_quiescence(&bbr.rtt));
        bbr.on_transmit(
            t_resume + Duration::from_millis(1),
            sent_packet(3, EMPTY_AFTER_SEND),
        );
        assert!(exiting_quiescence(&bbr.rtt));

        // First post-quiescence ACK arrives with app_limited = false (bulk transfer):
        // must refresh min_rtt & timestamp WITHOUT entering ProbeRtt, then clear exiting_quiescence.
        let t_ack = t_resume + Duration::from_millis(55);
        bbr.on_ack(t_ack, Acked(t_resume), PACKET, false, &rtt);
        bbr.on_end_acks(t_ack, PACKET, false, Some(2), [0; 3]);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(55));
        assert!(!exiting_quiescence(&bbr.rtt));

        // Subsequent non-app-limited ACK stays in Startup because min_rtt timestamp was refreshed.
        let t_ack2 = t_ack + Duration::from_millis(55);
        bbr.on_ack(
            t_ack2,
            Acked(t_resume + Duration::from_millis(1)),
            PACKET,
            false,
            &rtt,
        );
        bbr.on_end_acks(t_ack2, 0, false, Some(3), [0; 3]);
        assert_eq!(bbr.mode, Mode::Startup);
    }

    #[test]
    fn zero_and_negative_rtt_samples_are_skipped_without_estimator_fallback() {
        let rtt = captured_rtt();
        assert!(!rtt.min().is_zero());
        let t0 = Instant::now();
        let mut bbr = bbr(CONSERVATIVE);

        // Same-timestamp ACK (now == sent) must NOT initialize min_rtt from rtt.min().
        bbr.on_transmit(t0, sent_packet(1, EMPTY_AFTER_SEND));
        bbr.on_ack(t0, Acked(t0), PACKET, false, &rtt);
        bbr.on_end_acks(t0, 0, false, Some(1), [0; 3]);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);
        assert_eq!(bbr.mode, Mode::Startup);

        // Reversed clock (now < sent) must also be skipped.
        let t1 = t0 + Duration::from_millis(10);
        bbr.on_transmit(t1, sent_packet(2, EMPTY_AFTER_SEND));
        bbr.on_ack(
            t0 + Duration::from_millis(5),
            Acked(t1),
            PACKET,
            false,
            &rtt,
        );
        bbr.on_end_acks(t0 + Duration::from_millis(5), 0, false, Some(2), [0; 3]);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);

        // After initializing min_rtt, a zero-delta ACK past 10s must neither refresh nor expire it.
        bbr.on_transmit(t1, sent_packet(3, EMPTY_AFTER_SEND));
        bbr.on_transmit(
            t1 + Duration::from_millis(1),
            sent_packet(4, EMPTY_AFTER_SEND),
        );
        let t_valid = t1 + Duration::from_millis(45);
        bbr.on_ack(t_valid, Acked(t1), PACKET, false, &rtt);
        bbr.on_end_acks(t_valid, PACKET, false, Some(3), [0; 3]);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(45));

        let t_late = t_valid + Duration::from_secs(11);
        bbr.on_ack(t_late, Acked(t_late), PACKET, false, &rtt);
        bbr.on_end_acks(t_late, PACKET, false, Some(4), [0; 3]);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(45));
        assert_eq!(bbr.mode, Mode::Startup);
    }

    #[test]
    fn retry_inferred_ack_does_not_pollute_first_real_ack_batch() {
        let rtt = captured_rtt();
        let t0 = Instant::now();

        // Case 1: Retry inferred ACK (on_ack without on_end_acks), followed by retransmitting Initial
        // and the first real ACK batch with a larger RTT (50 ms > Retry's 10 ms).
        let mut bbr1 = bbr(CONSERVATIVE);
        bbr1.on_transmit(t0, sent_packet(0, EMPTY_AFTER_SEND));
        bbr1.on_ack(
            t0 + Duration::from_millis(10),
            Inferred(t0),
            PACKET,
            false,
            &rtt,
        );
        let t_retry_send = t0 + Duration::from_millis(12);
        bbr1.on_transmit(t_retry_send, sent_packet(1, EMPTY_AFTER_SEND));
        let t_real_ack = t_retry_send + Duration::from_millis(50);
        bbr1.on_ack(t_real_ack, Acked(t_retry_send), PACKET, false, &rtt);
        bbr1.on_end_acks(t_real_ack, 0, false, Some(1), [0; 3]);
        assert_eq!(bbr1.rtt.duration(), Duration::from_millis(50));
        assert_eq!(bbr1.mode, Mode::Startup);

        // Case 2: Retry inferred delivery, followed by a zero-delta
        // real ACK batch, must leave min_rtt uninitialized.
        let mut bbr2 = bbr(AGGRESSIVE);
        bbr2.on_transmit(t0, sent_packet(0, EMPTY_AFTER_SEND));
        bbr2.on_ack(
            t0 + Duration::from_millis(10),
            Inferred(t0),
            PACKET,
            false,
            &rtt,
        );
        let t_retry2 = t0 + Duration::from_millis(12);
        bbr2.on_transmit(t_retry2, sent_packet(1, EMPTY_AFTER_SEND));
        bbr2.on_ack(t_retry2, Acked(t_retry2), PACKET, false, &rtt);
        bbr2.on_end_acks(t_retry2, 0, false, Some(1), [0; 3]);
        assert_eq!(bbr2.rtt.duration(), Duration::ZERO);
    }

    fn stock_field(debug: &str, field: &str) -> String {
        let needle = format!("{field}: ");
        let start = debug
            .find(&needle)
            .unwrap_or_else(|| panic!("missing field {field} in stock Bbr debug: {debug}"))
            + needle.len();
        let rest = &debug[start..];
        let mut depth = 0usize;
        for (idx, ch) in rest.char_indices() {
            match ch {
                '(' | '{' | '[' => depth += 1,
                ')' | '}' | ']' => {
                    if depth == 0 {
                        return rest[..idx].trim_end().to_string();
                    }
                    depth -= 1;
                }
                ',' if depth == 0 => return rest[..idx].to_string(),
                _ => {}
            }
        }
        rest.to_string()
    }

    fn assert_lockstep_state(step: &str, profiled: &Bbr, stock: &quinn_proto::congestion::Bbr) {
        let dbg = format!("{stock:?}");
        assert_eq!(
            stock_field(&dbg, "mode"),
            format!("{:?}", profiled.mode),
            "{step}: mode diverged between stock and profiled BBR"
        );
        assert_eq!(
            stock_field(&dbg, "min_rtt"),
            stock_field(&format!("{:?}", profiled.rtt), "min_rtt"),
            "{step}: min_rtt diverged between stock and profiled BBR"
        );
        assert_eq!(
            stock_field(&dbg, "exiting_quiescence"),
            format!("{}", exiting_quiescence(&profiled.rtt)),
            "{step}: exiting_quiescence diverged between stock and profiled BBR"
        );
    }

    fn assert_full_lockstep_state(
        step: &str,
        profiled: &Bbr,
        stock: &quinn_proto::congestion::Bbr,
    ) {
        assert_lockstep_state(step, profiled, stock);
        let dbg = format!("{stock:?}");
        assert_eq!(
            stock_field(&dbg, "current_cycle_offset"),
            format!("{}", profiled.cycle_offset),
            "{step}: cycle_offset diverged between stock and profiled BBR"
        );
        assert_eq!(
            stock.window(),
            profiled.window(),
            "{step}: window() diverged between stock and profiled BBR"
        );
        assert_eq!(
            stock.metrics().pacing_rate,
            profiled.metrics().pacing_rate,
            "{step}: pacing_rate diverged between stock and profiled BBR"
        );
    }

    fn sync_random_probe_bw_entry(
        profiled: &mut Bbr,
        stock: &quinn_proto::congestion::Bbr,
    ) -> usize {
        let dbg = format!("{stock:?}");
        let stock_offset: usize = stock_field(&dbg, "current_cycle_offset")
            .parse()
            .expect("numeric current_cycle_offset");
        assert!(
            stock_offset < PACING_GAIN.len() && stock_offset != 1,
            "stock chose invalid initial ProbeBw offset {stock_offset}"
        );
        assert!(
            profiled.cycle_offset < PACING_GAIN.len() && profiled.cycle_offset != 1,
            "profiled chose invalid initial ProbeBw offset {}",
            profiled.cycle_offset
        );
        // Production code picks the initial ProbeBw cycle offset from unseeded RNGs on each side;
        // align only on the entry tick so every subsequent phase advance runs purely via production code.
        profiled.cycle_offset = stock_offset;
        profiled.pacing_gain = PACING_GAIN[stock_offset];
        profiled.update_pacing_rate();
        stock_offset
    }

    /// Constants matching stock BBR in `vendor/quinn-proto/src/congestion/bbr/mod.rs:80-81,113,679-693`:
    /// `K_DEFAULT_HIGH_GAIN = 2.885` (used for both `high_gain` and Startup/Drain `high_cwnd_gain`),
    /// `K_DERIVED_HIGH_CWNDGAIN = 2.0` (`probe_cwnd_gain` in `ProbeBw`),
    /// `K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP = 3`, `DRAIN_TO_TARGET = true`.
    const STOCK: Profile = Profile {
        high_gain: 2.885,
        high_cwnd_gain: 2.885,
        probe_cwnd_gain: 2.0,
        startup_rounds: 3,
        drain_to_target: true,
    };

    /// Full-cycle lockstep test (`Startup -> Drain -> ProbeBw (>= 8 phases) -> ProbeRtt -> ProbeBw`)
    /// driven by a fixed-seed `Pcg32` schedule, asserting `mode`, `min_rtt`,
    /// `exiting_quiescence`, `cycle_offset`, `window()`, and `pacing_rate` at every step.
    #[test]
    fn stock_profile_full_cycle_matches_vendor_bbr_in_lockstep() {
        use rand::SeedableRng;
        use rand_pcg::Pcg32;

        let rtt = captured_rtt();
        let mut rng = Pcg32::seed_from_u64(0xB8B8_570C_u64);
        let t0 = Instant::now();
        let initial_window = 10 * PACKET;

        let mut profiled = Bbr::new(STOCK, initial_window, 1252, Quiescence::ZeroInFlight);
        let mut stock = *factory(BbrProfile::Standard, initial_window)
            .build(t0, 1252)
            .into_any()
            .downcast::<quinn_proto::congestion::Bbr>()
            .expect("Standard profile must construct stock quinn_proto::congestion::Bbr");

        let mut now = t0;
        let mut next_pkt = 1u64;
        let mut send_both = |p: &mut Bbr, s: &mut quinn_proto::congestion::Bbr, t: Instant| {
            let pkt = next_pkt;
            next_pkt += 1;
            let state = if pkt == 1 {
                EMPTY_AFTER_SEND
            } else {
                SendState::default()
            };
            p.on_transmit(t, sent_packet(pkt, state));
            s.on_transmit(t, sent_packet(pkt, state));
            pkt
        };

        assert_full_lockstep_state("init", &profiled, &stock);
        assert_eq!(profiled.mode, Mode::Startup);

        // Phase 1: Startup -> establish constant ~1.2 MB/s bandwidth, then 3 flat rounds to enter Drain.
        // Keep in_flight above target_cwnd(1.0) so Drain is entered and held for at least one step.
        let mut saw_drain = false;
        let mut step_idx = 0u64;
        for round in 0..8u64 {
            let t_send1 = now;
            let p1 = send_both(&mut profiled, &mut stock, t_send1);
            let t_send2 = t_send1 + Duration::from_millis(1);
            let p2 = send_both(&mut profiled, &mut stock, t_send2);

            let sample_rtt = Duration::from_millis(40);
            let t_ack1 = t_send1 + sample_rtt;
            let t_ack2 = t_send2 + sample_rtt;
            let in_flight = 80 * PACKET; // > target_cwnd(1.0) (~48 KB) so Drain does not exit immediately

            profiled.on_ack(t_ack1, Acked(t_send1), PACKET, false, &rtt);
            stock.on_ack(t_ack1, Acked(t_send1), PACKET, false, &rtt);
            profiled.on_ack(t_ack2, Acked(t_send2), PACKET, false, &rtt);
            stock.on_ack(t_ack2, Acked(t_send2), PACKET, false, &rtt);
            profiled.on_end_acks(t_ack2, in_flight, false, Some(p2), [0; 3]);
            stock.on_end_acks(t_ack2, in_flight, false, Some(p2), [0; 3]);
            let _ = p1;
            step_idx += 1;
            assert_full_lockstep_state(
                &format!("startup_round_{round}_step_{step_idx}"),
                &profiled,
                &stock,
            );
            now = t_ack2 + Duration::from_millis(10);
            if profiled.mode == Mode::Drain {
                saw_drain = true;
                break;
            }
        }
        assert!(saw_drain, "expected both controllers to enter Mode::Drain");

        // Phase 2: Drain -> hold while in_flight > target_cwnd(1.0), then exit at exact boundary
        // `in_flight == target_cwnd(1.0)` (catching `<=` vs `<` drift in Drain exit).
        let target_bdp = profiled.target_cwnd(1.0);
        assert!(target_bdp > 4 * 1252);
        let t_hold = now;
        let p_hold = send_both(&mut profiled, &mut stock, t_hold);
        let t_hold_ack = t_hold + Duration::from_millis(42);
        profiled.on_ack(t_hold_ack, Acked(t_hold), PACKET, false, &rtt);
        stock.on_ack(t_hold_ack, Acked(t_hold), PACKET, false, &rtt);
        profiled.on_end_acks(t_hold_ack, target_bdp + 1, false, Some(p_hold), [0; 3]);
        stock.on_end_acks(t_hold_ack, target_bdp + 1, false, Some(p_hold), [0; 3]);
        assert_eq!(profiled.mode, Mode::Drain);
        assert_full_lockstep_state("drain_hold_above_target", &profiled, &stock);

        let t_exit_drain = t_hold_ack + Duration::from_millis(5);
        let p_exit_drain = send_both(&mut profiled, &mut stock, t_exit_drain);
        let t_exit_drain_ack = t_exit_drain + Duration::from_millis(42);
        profiled.on_ack(t_exit_drain_ack, Acked(t_exit_drain), PACKET, false, &rtt);
        stock.on_ack(t_exit_drain_ack, Acked(t_exit_drain), PACKET, false, &rtt);
        profiled.on_end_acks(
            t_exit_drain_ack,
            target_bdp,
            false,
            Some(p_exit_drain),
            [0; 3],
        );
        stock.on_end_acks(
            t_exit_drain_ack,
            target_bdp,
            false,
            Some(p_exit_drain),
            [0; 3],
        );
        assert_eq!(profiled.mode, Mode::ProbeBw);
        let mut last_phase = sync_random_probe_bw_entry(&mut profiled, &stock);
        assert_full_lockstep_state("drain_exit_to_probe_bw", &profiled, &stock);
        now = t_exit_drain_ack;

        // Phase 3: ProbeBw -> advance across at least 8 full phases (covering 1.25 probe, 0.75 drain
        // with drain_to_target, 1.0 cruise, and a fixed-seed loss event).
        let mut phase_advances = 0usize;
        let mut visited_phases = [false; 8];
        visited_phases[last_phase] = true;
        let mut lost_once = false;
        for iter in 0..40usize {
            let jitter_ms = rng.random_range(1u64..=12);
            let t_send = now + Duration::from_millis(2);
            let p = send_both(&mut profiled, &mut stock, t_send);
            // Advance > min_rtt (40 ms) so each step can advance the gain cycle.
            let t_ack = t_send + Duration::from_millis(44 + jitter_ms);
            // Supply sufficient prev_in_flight on >1.0 gain phases and drain <= target on <1.0 phases.
            let in_flight = if profiled.pacing_gain > 1.0 {
                profiled.target_cwnd(1.25) + PACKET
            } else if profiled.pacing_gain < 1.0 && iter % 2 == 0 {
                profiled.target_cwnd(1.0) + PACKET
            } else {
                profiled.target_cwnd(1.0)
            };
            if !lost_once && iter == 5 {
                lost_once = true;
                profiled.on_congestion_event(t_ack, t_send, false, PACKET);
                stock.on_congestion_event(t_ack, t_send, false, PACKET);
            }
            profiled.on_ack(t_ack, Acked(t_send), PACKET, false, &rtt);
            stock.on_ack(t_ack, Acked(t_send), PACKET, false, &rtt);
            profiled.on_end_acks(t_ack, in_flight, false, Some(p), [0; 3]);
            stock.on_end_acks(t_ack, in_flight, false, Some(p), [0; 3]);
            assert_eq!(profiled.mode, Mode::ProbeBw);
            assert_full_lockstep_state(&format!("probe_bw_iter_{iter}"), &profiled, &stock);

            if profiled.cycle_offset != last_phase {
                phase_advances += 1;
                last_phase = profiled.cycle_offset;
                visited_phases[last_phase] = true;
            }
            now = t_ack;
            if phase_advances >= 8 && visited_phases.iter().all(|&v| v) {
                break;
            }
        }
        assert!(
            phase_advances >= 8,
            "expected >= 8 ProbeBw phase advances, got {phase_advances}"
        );
        assert!(
            visited_phases.iter().all(|&v| v),
            "expected all 8 ProbeBw phases visited, got {visited_phases:?}"
        );

        // Phase 4: ProbeBw -> ProbeRtt after 10 s while non-idle (app_limited=true).
        let t_send_exp = now + Duration::from_secs(11);
        let p_exp = send_both(&mut profiled, &mut stock, t_send_exp);
        let t_exp = t_send_exp + Duration::from_millis(60);
        let high_in_flight = profiled.probe_rtt_cwnd() * 2 + 2 * 1252;
        profiled.on_ack(t_exp, Acked(t_send_exp), PACKET, true, &rtt);
        stock.on_ack(t_exp, Acked(t_send_exp), PACKET, true, &rtt);
        profiled.on_end_acks(t_exp, high_in_flight, true, Some(p_exp), [0; 3]);
        stock.on_end_acks(t_exp, high_in_flight, true, Some(p_exp), [0; 3]);
        assert_eq!(profiled.mode, Mode::ProbeRtt);
        assert_full_lockstep_state("enter_probe_rtt", &profiled, &stock);

        // Wait past a premature deadline, then drain below the threshold to arm the timer.
        let t_send_arm = t_exp + Duration::from_millis(220);
        let p_arm = send_both(&mut profiled, &mut stock, t_send_arm);
        let t_arm = t_send_arm + Duration::from_millis(55);
        profiled.on_ack(t_arm, Acked(t_send_arm), PACKET, false, &rtt);
        stock.on_ack(t_arm, Acked(t_send_arm), PACKET, false, &rtt);
        profiled.on_end_acks(t_arm, PACKET, false, Some(p_arm), [0; 3]);
        stock.on_end_acks(t_arm, PACKET, false, Some(p_arm), [0; 3]);
        assert_eq!(profiled.mode, Mode::ProbeRtt);
        assert_full_lockstep_state("probe_rtt_armed_exit", &profiled, &stock);

        // Phase 5: ProbeRtt -> ProbeBw (since full_bandwidth == true) past 200 ms + round_start.
        let t_send_back = t_arm + Duration::from_millis(210);
        let p_back = send_both(&mut profiled, &mut stock, t_send_back);
        let t_back = t_send_back + Duration::from_millis(70);
        profiled.on_ack(t_back, Acked(t_send_back), PACKET, false, &rtt);
        stock.on_ack(t_back, Acked(t_send_back), PACKET, false, &rtt);
        profiled.on_end_acks(t_back, PACKET, false, Some(p_back), [0; 3]);
        stock.on_end_acks(t_back, PACKET, false, Some(p_back), [0; 3]);
        assert_eq!(profiled.mode, Mode::ProbeBw);
        assert_eq!(profiled.rtt.duration(), Duration::from_millis(55));
        let _ = sync_random_probe_bw_entry(&mut profiled, &stock);
        assert_full_lockstep_state("probe_rtt_exit_to_probe_bw", &profiled, &stock);

        // Step 2 more ProbeBw phases after returning from ProbeRtt.
        now = t_back;
        for post in 0..2usize {
            let t_send = now + Duration::from_millis(2);
            let p = send_both(&mut profiled, &mut stock, t_send);
            let t_ack = t_send + Duration::from_millis(65);
            let in_flight = profiled.target_cwnd(1.25) + PACKET;
            profiled.on_ack(t_ack, Acked(t_send), PACKET, false, &rtt);
            stock.on_ack(t_ack, Acked(t_send), PACKET, false, &rtt);
            profiled.on_end_acks(t_ack, in_flight, false, Some(p), [0; 3]);
            stock.on_end_acks(t_ack, in_flight, false, Some(p), [0; 3]);
            assert_eq!(profiled.mode, Mode::ProbeBw);
            assert_full_lockstep_state(&format!("post_probe_rtt_bw_{post}"), &profiled, &stock);
            now = t_ack;
        }
    }

    /// Feed the exact same send/ACK/loss/quiescence/Retry callback sequence to both vendored
    /// stock BBR and Concord's profiled BBR, asserting that `mode`, `min_rtt`, and
    /// `exiting_quiescence` stay in lockstep at every step.
    #[test]
    fn stock_and_profiled_bbr_match_mode_and_state_in_lockstep() {
        let rtt = captured_rtt();
        let t0 = Instant::now();

        for profile in [CONSERVATIVE, AGGRESSIVE] {
            let mut profiled = bbr(profile);
            let mut stock = *factory(BbrProfile::Standard, 32 * PACKET)
                .build(t0, 1252)
                .into_any()
                .downcast::<quinn_proto::congestion::Bbr>()
                .expect("Standard profile must construct stock quinn_proto::congestion::Bbr");

            assert_lockstep_state("init", &profiled, &stock);

            // 1. First send sets exiting_quiescence; a zero-delta ACK consumes it while keeping
            // in_flight > 0 and min_rtt == None.
            profiled.on_transmit(t0, sent_packet(1, EMPTY_AFTER_SEND));
            stock.on_transmit(t0, sent_packet(1, EMPTY_AFTER_SEND));
            profiled.on_transmit(
                t0 + Duration::from_millis(1),
                sent_packet(2, EMPTY_AFTER_SEND),
            );
            stock.on_transmit(
                t0 + Duration::from_millis(1),
                sent_packet(2, EMPTY_AFTER_SEND),
            );
            assert_lockstep_state("initial_sent", &profiled, &stock);

            profiled.on_ack(t0, Acked(t0), PACKET, false, &rtt);
            stock.on_ack(t0, Acked(t0), PACKET, false, &rtt);
            profiled.on_end_acks(t0, PACKET, false, Some(1), [0; 3]);
            stock.on_end_acks(t0, PACKET, false, Some(1), [0; 3]);
            assert_eq!(profiled.mode, Mode::Startup);
            assert_eq!(profiled.rtt.duration(), Duration::ZERO);
            assert!(!exiting_quiescence(&profiled.rtt));
            assert_lockstep_state("zero_delta_consumed_quiescence", &profiled, &stock);

            // 2. First positive RTT sample while exiting_quiescence == false must stay Startup.
            let t_init = t0 + Duration::from_millis(40);
            profiled.on_ack(
                t_init,
                Acked(t0 + Duration::from_millis(1)),
                PACKET,
                false,
                &rtt,
            );
            stock.on_ack(
                t_init,
                Acked(t0 + Duration::from_millis(1)),
                PACKET,
                false,
                &rtt,
            );
            profiled.on_end_acks(t_init, PACKET, false, Some(2), [0; 3]);
            stock.on_end_acks(t_init, PACKET, false, Some(2), [0; 3]);
            assert_eq!(profiled.mode, Mode::Startup);
            assert_eq!(profiled.rtt.duration(), Duration::from_millis(39));
            assert_lockstep_state("first_positive_sample", &profiled, &stock);

            // 3. Loss event while non-idle must not mark idle; continuous non-idle app_limited=true
            // past 10 s must enter ProbeRtt in both implementations.
            let t_loss = t_init + Duration::from_secs(5);
            profiled.on_congestion_event(t_loss, t0, false, PACKET);
            stock.on_congestion_event(t_loss, t0, false, PACKET);
            assert_lockstep_state("loss_event", &profiled, &stock);

            let busy = SendState::default();
            let t_send_exp = t_init + Duration::from_secs(11);
            profiled.on_transmit(t_send_exp, sent_packet(3, busy));
            stock.on_transmit(t_send_exp, sent_packet(3, busy));
            let t_exp = t_send_exp + Duration::from_millis(60);
            profiled.on_ack(t_exp, Acked(t_send_exp), PACKET, true, &rtt);
            stock.on_ack(t_exp, Acked(t_send_exp), PACKET, true, &rtt);
            profiled.on_end_acks(t_exp, PACKET, true, Some(3), [0; 3]);
            stock.on_end_acks(t_exp, PACKET, true, Some(3), [0; 3]);
            assert_eq!(profiled.mode, Mode::ProbeRtt);
            assert_lockstep_state("enter_probe_rtt", &profiled, &stock);

            // 4. Exit ProbeRtt past 200 ms with larger sample (70 ms) -> refreshes ts to t_exit.
            let t_send_exit = t_exp + Duration::from_millis(210);
            profiled.on_transmit(t_send_exit, sent_packet(4, busy));
            stock.on_transmit(t_send_exit, sent_packet(4, busy));
            let t_exit = t_send_exit + Duration::from_millis(70);
            profiled.on_ack(t_exit, Acked(t_send_exit), PACKET, false, &rtt);
            stock.on_ack(t_exit, Acked(t_send_exit), PACKET, false, &rtt);
            profiled.on_end_acks(t_exit, 0, false, Some(4), [0; 3]);
            stock.on_end_acks(t_exit, 0, false, Some(4), [0; 3]);
            assert_eq!(profiled.mode, Mode::Startup);
            assert_lockstep_state("exit_probe_rtt_and_drain", &profiled, &stock);

            // 5. True quiescence (> 10 s after in_flight == 0): send sets exiting_quiescence,
            // first post-idle ACK refreshes min_rtt without entering ProbeRtt.
            let t_resume = t_exit + Duration::from_secs(11);
            profiled.on_transmit(t_resume, sent_packet(5, EMPTY_AFTER_SEND));
            stock.on_transmit(t_resume, sent_packet(5, EMPTY_AFTER_SEND));
            assert_lockstep_state("quiescence_resume_sent", &profiled, &stock);

            let t_resume_ack = t_resume + Duration::from_millis(55);
            profiled.on_ack(t_resume_ack, Acked(t_resume), PACKET, false, &rtt);
            stock.on_ack(t_resume_ack, Acked(t_resume), PACKET, false, &rtt);
            profiled.on_end_acks(t_resume_ack, PACKET, false, Some(5), [0; 3]);
            stock.on_end_acks(t_resume_ack, PACKET, false, Some(5), [0; 3]);
            assert_eq!(profiled.mode, Mode::Startup);
            assert!(!exiting_quiescence(&profiled.rtt));
            assert_lockstep_state("quiescence_resume_ack", &profiled, &stock);

            // 6. Fresh pair: Retry inferred delivery.
            let mut profiled_retry = bbr(profile);
            let mut stock_retry = *factory(BbrProfile::Standard, 32 * PACKET)
                .build(t0, 1252)
                .into_any()
                .downcast::<quinn_proto::congestion::Bbr>()
                .unwrap();
            profiled_retry.on_transmit(t0, sent_packet(0, EMPTY_AFTER_SEND));
            stock_retry.on_transmit(t0, sent_packet(0, EMPTY_AFTER_SEND));
            profiled_retry.on_ack(
                t0 + Duration::from_millis(10),
                Inferred(t0),
                PACKET,
                false,
                &rtt,
            );
            stock_retry.on_ack(
                t0 + Duration::from_millis(10),
                Inferred(t0),
                PACKET,
                false,
                &rtt,
            );
            let t_retry_send = t0 + Duration::from_millis(12);
            profiled_retry.on_transmit(t_retry_send, sent_packet(1, EMPTY_AFTER_SEND));
            stock_retry.on_transmit(t_retry_send, sent_packet(1, EMPTY_AFTER_SEND));
            let t_real = t_retry_send + Duration::from_millis(50);
            profiled_retry.on_ack(t_real, Acked(t_retry_send), PACKET, false, &rtt);
            stock_retry.on_ack(t_real, Acked(t_retry_send), PACKET, false, &rtt);
            profiled_retry.on_end_acks(t_real, 0, false, Some(1), [0; 3]);
            stock_retry.on_end_acks(t_real, 0, false, Some(1), [0; 3]);
            assert_eq!(profiled_retry.rtt.duration(), Duration::from_millis(50));
            assert_lockstep_state("retry_first_real_ack", &profiled_retry, &stock_retry);
        }
    }
}
