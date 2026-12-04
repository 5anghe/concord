use crate::{Duration, Instant};

use super::super::{
    AckedSendTime,
    AppLimitedUpdate::{self, Mark},
    SendState,
};

const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);

/// Concord: the send-side quiescence rule selected by the protocol using BBR.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Quiescence {
    /// TUIC and ShadowQUIC check for empty flight after packet accounting.
    #[default]
    ZeroInFlight,
    /// Hysteria2 checks before accounting and requires an application-limited sender.
    AppLimited,
}

/// Concord: ACK-batch RTT samples and the quiescence latch shared by the BBR controllers.
#[derive(Clone, Debug, Default)]
pub struct BbrRtt {
    rule: Quiescence,
    min_rtt: Option<(Duration, Instant)>,
    batch_min: Option<Duration>,
    exiting_quiescence: bool,
    app_limited_boundary: Option<[u64; 3]>,
    probe_rtt_exit_at: Option<Instant>,
}

impl BbrRtt {
    /// Construct the sampler with the protocol's quiescence rule.
    pub fn new(rule: Quiescence) -> Self {
        Self {
            rule,
            ..Self::default()
        }
    }

    /// Record quiescence facts and dispatch accounting only when present.
    pub fn on_transmit(&mut self, state: SendState, account: impl FnOnce(u64, u64)) {
        self.exiting_quiescence |= match self.rule {
            Quiescence::ZeroInFlight => state.empty_flight_after_send,
            Quiescence::AppLimited => state.app_limited_with_empty_flight,
        };
        if let Some((bytes, last_packet_number)) = state.accounted {
            account(bytes, last_packet_number);
        }
    }

    /// Return whether the sender is application-limited.
    pub fn is_app_limited(&self) -> bool {
        self.app_limited_boundary.is_some()
    }

    /// Apply a Hysteria2 phase update on the model that owns the boundary.
    pub fn update_app_limited(&mut self, update: AppLimitedUpdate) -> bool {
        let mark_allowed = self.rule == Quiescence::AppLimited;
        self.app_limited_boundary = match update {
            AppLimitedUpdate::Mark(boundary) => mark_allowed.then_some(boundary),
            AppLimitedUpdate::Acked(space, number) => self
                .app_limited_boundary
                .filter(|boundary| number < boundary[space as usize]),
        };
        self.is_app_limited()
    }

    /// Admit a real ACK for BBR delivery accounting and record any positive RTT sample.
    pub fn on_ack(&mut self, now: Instant, sent: AckedSendTime) -> Option<Instant> {
        let AckedSendTime::Acked(sent) = sent else {
            return None;
        };
        if let Some(sample) = now.checked_duration_since(sent).filter(|d| !d.is_zero()) {
            self.batch_min = Some(self.batch_min.map_or(sample, |old| old.min(sample)));
        }
        Some(sent)
    }

    /// Settle the ACK batch and report whether expiration warrants trying ProbeRTT.
    pub fn finish_ack_batch(&mut self, now: Instant) -> bool {
        let exiting_quiescence = std::mem::take(&mut self.exiting_quiescence);
        let Some(sample) = self.batch_min.take() else {
            return false;
        };
        let expired = self
            .min_rtt
            .is_some_and(|(_, at)| now.saturating_duration_since(at) > MIN_RTT_EXPIRY);
        if expired || self.min_rtt.is_none_or(|(current, _)| sample < current) {
            self.min_rtt = Some((sample, now));
        }
        expired && !exiting_quiescence
    }

    /// The measured minimum for the congestion model, or zero before a sample.
    pub fn duration(&self) -> Duration {
        self.min_rtt.map_or(Duration::ZERO, |(rtt, _)| rtt)
    }

    fn refresh(&mut self, now: Instant) {
        if let Some((_, at)) = &mut self.min_rtt {
            *at = now;
        }
    }
}

/// Concord: model-specific state and thresholds for the shared ProbeRTT lifecycle.
pub trait ProbeRttModel {
    /// Return the shared send and RTT state.
    fn bbr_rtt(&mut self) -> &mut BbrRtt;
    /// Return the model's current ProbeRTT mode.
    fn in_probe_rtt(&self) -> bool;
    /// Return the exclusive flight limit for starting the ProbeRTT timer.
    fn probe_rtt_exit_threshold(&self) -> u64;
    /// Set the model's mode and pacing gain for ProbeRTT.
    fn enter_probe_rtt(&mut self);
    /// Resume the mode appropriate for the model's bandwidth estimate.
    fn exit_probe_rtt(&mut self, now: Instant);

    /// Mark phase boundaries and drive the ProbeRTT timer from the current ACK batch.
    fn settle_probe_rtt(
        &mut self,
        now: Instant,
        round_start: bool,
        in_flight: u64,
        due: bool,
        next_packet_numbers: [u64; 3],
    ) {
        if !self.in_probe_rtt() {
            if !due {
                return;
            }
            self.enter_probe_rtt();
            self.bbr_rtt().probe_rtt_exit_at = None;
        }

        self.bbr_rtt().update_app_limited(Mark(next_packet_numbers));
        let exit_at = self.bbr_rtt().probe_rtt_exit_at;
        match exit_at {
            None if in_flight < self.probe_rtt_exit_threshold() => {
                self.bbr_rtt().probe_rtt_exit_at = Some(now + PROBE_RTT_TIME);
            }
            Some(exit) if round_start && now >= exit => {
                self.bbr_rtt().refresh(now);
                self.exit_probe_rtt(now);
            }
            _ => {}
        }
    }
}
