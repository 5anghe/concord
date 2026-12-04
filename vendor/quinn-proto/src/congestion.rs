//! Logic for controlling the rate at which data is sent

use crate::{Instant, connection::RttEstimator};
use std::{any::Any, sync::Arc};

mod bbr;
mod cubic;
mod new_reno;

pub use crate::packet::SpaceId;
pub use bbr::{Bbr, BbrConfig, BbrRtt, ProbeRttModel, Quiescence};
pub use cubic::{Cubic, CubicConfig};
pub use new_reno::{NewReno, NewRenoConfig};

/// Concord: send-side quiescence observations accumulated over a transmit batch.
#[derive(Clone, Copy, Debug, Default)]
pub struct SendState {
    /// A packet was sent application-limited with an empty flight before accounting.
    pub app_limited_with_empty_flight: bool,
    /// A packet left the flight empty after its own accounting.
    pub empty_flight_after_send: bool,
    /// Bytes and the last packet number eligible for the existing batch accounting.
    pub accounted: Option<(u64, u64)>,
}

/// Concord: the send time of a delivered packet, with its source.
#[derive(Clone, Copy, Debug)]
pub enum AckedSendTime {
    /// Confirmed by a peer ACK frame.
    Acked(Instant),
    /// Delivery inferred from Retry, which does not supply an ACK timing sample.
    Inferred(Instant),
}

impl AckedSendTime {
    /// The send instant used for delivery accounting.
    pub fn instant(self) -> Instant {
        match self {
            Self::Acked(sent) | Self::Inferred(sent) => sent,
        }
    }
}

/// Concord: signals that update the sending controller's application-limited phase.
pub enum AppLimitedUpdate {
    /// Mark the first packet in each space that can end the phase.
    Mark([u64; 3]),
    /// A packet on the sending path has been acknowledged.
    Acked(SpaceId, u64),
}

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// Concord: an ack-eliciting packet was declared lost, excluding MTU probes and ECN-only events.
    fn on_packet_lost(&mut self, _lost_bytes: u16, _pn: u64, _now: Instant) {}

    /// Concord: report a nonempty ordinary batch and its optional byte accounting.
    fn on_transmit(&mut self, _now: Instant, _state: SendState) {}

    /// Concord: return whether the sender is in the application-limited phase.
    fn is_app_limited(&self) -> bool {
        false
    }

    /// Concord: update the phase and return whether it is active.
    fn update_app_limited(&mut self, _update: AppLimitedUpdate) -> bool {
        false
    }

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    #[allow(unused_variables)]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: AckedSendTime,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    #[allow(unused_variables)]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
        next_packet_numbers: [u64; 3],
    ) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    );

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// Retrieve the congestion window and optional pacing inputs, also used for `qlog` traces.
    /// Pacing inputs may be sampled once per outgoing GSO batch.
    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
            ..ControllerMetrics::default()
        }
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// Common congestion controller metrics
#[derive(Default)]
#[non_exhaustive]
pub struct ControllerMetrics {
    /// Congestion window (bytes)
    pub congestion_window: u64,
    /// Slow start threshold (bytes)
    pub ssthresh: Option<u64>,
    /// Pacing rate (bits/s)
    pub pacing_rate: Option<u64>,
    // Concord: noq#611's send quantum opts in to rate pacing; pacing_rate alone stays diagnostic.
    /// Maximum pacing burst in bytes. Requires `pacing_rate`, in this API's existing bits/s units.
    pub send_quantum: Option<u64>,
    /// Minimum scheduled pacing interval measured from the last transmission.
    pub min_pacing_delay: Option<std::time::Duration>,
}

/// Constructs controllers on demand
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;

    /// Concord: construct a `Controller` for a migrated path (`Connection::migrate`),
    /// defaulting to a fresh [`Self::build`] for stock controllers.
    fn build_migrated(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        self.build(now, current_mtu)
    }
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
