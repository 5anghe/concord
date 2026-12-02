use std::io;

use crate::attach::Gather;
use crate::buffer::ChunkPool;
use crate::seq::Seq;
use crate::stream::SharedState;
use crate::wire::{FLAG_FIN, TcpSegment};

use super::{Event, RecvPayload, State, TIME_WAIT, Tcb, Wakes};

const ACK_RAMP: u64 = 256 * 1024;
const DELAYED_ACK: u64 = 25_000;

impl Tcb {
    /// Accounts one in-order received span of `accepted` bytes, of which `pre_delivered` bytes
    /// were already written straight to the passthrough socket.
    pub(crate) fn commit_received(
        &mut self,
        accepted: usize,
        pre_delivered: usize,
        state: &mut SharedState,
    ) {
        debug_assert!(pre_delivered <= accepted);
        if accepted == 0 {
            return;
        }
        self.rcv_nxt = self.rcv_nxt + accepted as u32;
        self.delivered_total += accepted as u64;
        if pre_delivered > 0 {
            state.record_passed(pre_delivered);
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "input's arguments plus receive payload fact and event"
    )]
    pub(super) fn process_data<'a>(
        &mut self,
        seg: &TcpSegment<'a>,
        payload: RecvPayload<'a>,
        now: u64,
        state: &mut SharedState,
        pool: &ChunkPool,
        wakes: &mut Wakes,
        event: &mut Event,
        gather: &mut Gather<'a>,
    ) {
        let receiving = matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        );
        let mut seq = Seq(seg.seq);
        let mut data = payload.tail;
        let edge = self.right_edge();
        let fin = (seg.has(FLAG_FIN) && receiving).then(|| seq + payload.total_len() as u32);
        let mut took_payload = false;
        if !payload.is_empty() && receiving {
            if state.dropped && !data.is_empty() {
                self.commit_received(payload.pre_delivered, payload.pre_delivered, state);
                self.abort(state, wakes, io::ErrorKind::ConnectionAborted);
                event.closed = true;
                return;
            }
            if payload.pre_delivered == 0 && seq.lt(self.rcv_nxt) {
                let skip = self.rcv_nxt.since(seq) as usize;
                self.dsack = Some((seq, self.rcv_nxt.min(seq + data.len() as u32)));
                data = data.get(skip..).unwrap_or_default();
                seq = self.rcv_nxt;
                self.ack_now = true;
            }
            let room = self.receive_window_room(seq);
            let tail_room = room.saturating_sub(payload.pre_delivered);
            if data.len() > tail_room {
                data = data.get(..tail_room).unwrap_or_default();
            }
            let accepted = payload.pre_delivered + data.len();
            if accepted > 0 {
                took_payload = true;
                if seq == self.rcv_nxt {
                    self.commit_received(accepted, payload.pre_delivered, state);
                    if !data.is_empty() {
                        self.queue_or_gather(data, state, pool, wakes, gather);
                    }
                    if fin == Some(self.rcv_nxt) {
                        self.peer_fin = fin;
                    } else if !self.ooo.is_empty() {
                        self.ack_now = true;
                        gather.write(state, pool);
                        while let Some(ready) = self.ooo.take_ready(self.rcv_nxt) {
                            self.commit_received(ready.len(), 0, state);
                            let mut owned = Gather::default();
                            self.queue_or_gather(&ready, state, pool, wakes, &mut owned);
                            owned.write(state, pool);
                        }
                    }
                    let threshold = (2 * self.mss).min(self.rcv_cap / 2);
                    if self.rcv_nxt.since(self.ack_sent) >= threshold
                        || self.delivered_total < ACK_RAMP
                    {
                        self.ack_now = true;
                    } else {
                        self.ack_pending = true;
                        self.ack_at.get_or_insert(now + DELAYED_ACK);
                    }
                    debug_assert_eq!(
                        self.delivered_total,
                        state.recv_consumed + state.recv.len() as u64 + gather.bytes() as u64
                    );
                    self.measure_receive(now, state);
                } else {
                    let end = seq + data.len() as u32;
                    let stored = self.ooo.insert(seq, data);
                    if !stored {
                        self.dsack = Some((seq, end));
                    }
                    if fin == Some(end) && (stored || self.ooo.covers(seq, end)) {
                        self.peer_fin = fin;
                    }
                    self.ack_now = true;
                }
            }
        }
        // sing-tun `stack_go_tcp_input.go:604-645`: a FIN with no payload taken is kept in order or
        // strictly inside the window; one behind taken payload only when none of it was clipped,
        // and in order before anything queued out of order is joined.
        if !took_payload
            && let Some(fin) = fin
            && (fin == self.rcv_nxt || (fin.gt(self.rcv_nxt) && fin.lt(edge)))
        {
            self.peer_fin = Some(fin);
        }
        if let Some(fin) = self.peer_fin
            && fin == self.rcv_nxt
        {
            self.peer_fin = None;
            self.rcv_nxt = self.rcv_nxt + 1;
            self.ack_now = true;
            state.recv_eof = true;
            wakes.add(state.wake_reader());
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => {
                    self.state = State::TimeWait;
                    self.close_at = Some(now + TIME_WAIT);
                }
                _ => {}
            }
        } else if seg.has(FLAG_FIN) && self.state == State::TimeWait {
            self.ack_now = true;
        }
    }

    /// Hands in-order `data` to the attached socket through `gather`, or queues it for the
    /// application. Caller has already advanced `rcv_nxt` and `delivered_total`.
    fn queue_or_gather<'a>(
        &mut self,
        data: &'a [u8],
        state: &mut SharedState,
        pool: &ChunkPool,
        wakes: &mut Wakes,
        gather: &mut Gather<'a>,
    ) {
        let gathered = state.recv.is_empty()
            && state
                .passthrough
                .as_deref()
                .is_some_and(|socket| gather.push(data, socket));
        if !gathered {
            gather.write(state, pool);
            let socket = if state.recv.is_empty() {
                state.passthrough.clone()
            } else {
                None
            };
            match socket {
                Some(socket) => {
                    let mut alone = Gather::default();
                    alone.push(data, &socket);
                    alone.write(state, pool);
                }
                None => state.recv.push(pool, data),
            }
        }
        wakes.add(state.wake_reader());
    }

    /// Dynamic right-sizing: once per receive round trip, lets the buffer grow to twice what
    /// the application read in that round trip.
    fn measure_receive(&mut self, now: u64, state: &SharedState) {
        match self.rcv_rtt_mark {
            Some((mark, since)) if self.rcv_nxt.ge(mark) => {
                let sample = now.saturating_sub(since).max(1);
                self.rcv_rtt = if self.rcv_rtt == 0 {
                    sample
                } else {
                    (7 * self.rcv_rtt + sample) / 8
                };
                self.rcv_rtt_mark = None;
            }
            None => {
                let window = self.rcv_adv.since(self.rcv_nxt).max(self.mss);
                self.rcv_rtt_mark = Some((self.rcv_nxt + window, now));
            }
            _ => {}
        }
        let base = if self.rcv_rtt > 0 {
            self.rcv_rtt
        } else {
            self.rtt.smoothed()
        };
        if now.saturating_sub(self.drs_time) < base {
            return;
        }
        let copied_total = state.recv_consumed;
        let copied = copied_total - self.drs_copied;
        self.drs_copied = copied_total;
        self.drs_time = now;
        if copied > self.drs_space {
            self.drs_space = copied;
            let want = copied.saturating_mul(2).min(u64::from(self.rcv_cap_max())) as u32;
            if want > self.rcv_cap {
                self.rcv_cap = want;
            }
        }
    }

    /// The window field to advertise, moving the right edge forward but never back, and only
    /// in steps worth a segment.
    pub(super) fn window_field(&mut self, state: &SharedState) -> u16 {
        let used = (state.recv.len() + self.ooo.bytes()) as u32;
        let free = self.rcv_cap.saturating_sub(used);
        let edge = self.rcv_nxt + free;
        let step = self.mss.min(self.rcv_cap / 2);
        if edge.gt(self.rcv_adv)
            && (edge.since(self.rcv_adv) >= step || self.rcv_adv.le(self.rcv_nxt))
            && (free >= step || self.rcv_adv.gt(self.rcv_nxt))
        {
            self.rcv_adv = edge;
        }
        if self.rcv_adv.lt(self.rcv_nxt) {
            self.rcv_adv = self.rcv_nxt;
        }
        let window = self.rcv_adv.since(self.rcv_nxt) >> self.rcv_shift;
        window.min(65_535) as u16
    }

    /// True when the application read enough that the peer should hear about the window now.
    pub fn window_update_due(&self, state: &SharedState) -> bool {
        if !matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) {
            return false;
        }
        let used = (state.recv.len() + self.ooo.bytes()) as u32;
        let free = self.rcv_cap.saturating_sub(used);
        let advertised = self.rcv_adv.since(self.rcv_nxt);
        free >= advertised + 2 * self.mss || (advertised < self.mss && free >= self.mss)
    }

    pub fn request_ack(&mut self) {
        self.ack_now = true;
    }
}
