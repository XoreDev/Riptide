//! Two-tier outbound voice priority scheduler ("Let the Call Borrow the Line")
//! and bounded time-aligned local stutter telemetry ring.
//!
//! Guarantees:
//! - Selected voice/call apps jump ahead of queued bulk tunnel uploads without
//!   starving bulk TCP ACKs (bounded consecutive voice cap).
//! - Unobserved peer RTT samples remain `None` (`Unavailable` in the UI);
//!   never interpolated or attributed to external ISP hops.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_VOICE_QUEUE: usize = 512;
pub const DEFAULT_MAX_BULK_QUEUE: usize = 1024;
pub const MAX_CONSECUTIVE_VOICE: u8 = 8;
pub const STUTTER_HISTORY_CAP: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficClass {
    VoiceInteractive,
    Bulk,
}

#[derive(Clone, Debug)]
struct QueuedItem<T> {
    payload: T,
    bytes: usize,
    enqueued_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dequeued<T> {
    pub class: TrafficClass,
    pub payload: T,
    pub bytes: usize,
    pub sojourn: Duration,
    /// True when this voice packet bypassed one or more waiting bulk packets.
    pub preempted_bulk: bool,
}

/// Bounded starvation-free 2-tier outbound packet scheduler.
pub struct OutboundScheduler<T> {
    voice: VecDeque<QueuedItem<T>>,
    bulk: VecDeque<QueuedItem<T>>,
    max_voice: usize,
    max_bulk: usize,
    consecutive_voice: u8,
    pub dropped_voice: u64,
    pub dropped_bulk: u64,
}

impl<T> Default for OutboundScheduler<T> {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_VOICE_QUEUE, DEFAULT_MAX_BULK_QUEUE)
    }
}

impl<T> OutboundScheduler<T> {
    pub fn with_limits(max_voice: usize, max_bulk: usize) -> Self {
        Self {
            voice: VecDeque::with_capacity(max_voice.min(64)),
            bulk: VecDeque::with_capacity(max_bulk.min(128)),
            max_voice: max_voice.max(1),
            max_bulk: max_bulk.max(1),
            consecutive_voice: 0,
            dropped_voice: 0,
            dropped_bulk: 0,
        }
    }

    pub fn enqueue(&mut self, class: TrafficClass, payload: T, bytes: usize, now: Instant) -> bool {
        let item = QueuedItem { payload, bytes, enqueued_at: now };
        match class {
            TrafficClass::VoiceInteractive => {
                if self.voice.len() >= self.max_voice {
                    self.dropped_voice += 1;
                    return false;
                }
                self.voice.push_back(item);
                true
            }
            TrafficClass::Bulk => {
                if self.bulk.len() >= self.max_bulk {
                    self.dropped_bulk += 1;
                    return false;
                }
                self.bulk.push_back(item);
                true
            }
        }
    }

    pub fn dequeue(&mut self, now: Instant) -> Option<Dequeued<T>> {
        let pick_voice = if !self.voice.is_empty() && !self.bulk.is_empty() {
            self.consecutive_voice < MAX_CONSECUTIVE_VOICE
        } else {
            !self.voice.is_empty()
        };

        if pick_voice {
            let item = self.voice.pop_front()?;
            let preempted_bulk = !self.bulk.is_empty();
            if preempted_bulk {
                self.consecutive_voice = self.consecutive_voice.saturating_add(1);
            }
            Some(Dequeued {
                class: TrafficClass::VoiceInteractive,
                payload: item.payload,
                bytes: item.bytes,
                sojourn: now.saturating_duration_since(item.enqueued_at),
                preempted_bulk,
            })
        } else {
            let item = self.bulk.pop_front()?;
            self.consecutive_voice = 0;
            Some(Dequeued {
                class: TrafficClass::Bulk,
                payload: item.payload,
                bytes: item.bytes,
                sojourn: now.saturating_duration_since(item.enqueued_at),
                preempted_bulk: false,
            })
        }
    }

    pub fn len(&self) -> usize {
        self.voice.len() + self.bulk.len()
    }

    pub fn is_empty(&self) -> bool {
        self.voice.is_empty() && self.bulk.is_empty()
    }
}

/// One 1-second aligned telemetry bucket for the Stutter Diagnostics drawer.
/// Unobserved `peer_rtt_ms` stays `None` (rendered honestly as `Unavailable`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StutterSample {
    pub secs_ago: u16,
    pub local_queue_delay_us: u32,
    pub peer_rtt_ms: Option<u32>,
    pub voice_kbps: u32,
    pub bulk_kbps: u32,
    pub voice_preempted_pkts: u32,
}

#[derive(Clone, Debug, Default)]
pub struct StutterRing {
    buf: VecDeque<StutterSample>,
}

impl StutterRing {
    pub fn push(&mut self, mut sample: StutterSample) {
        for s in &mut self.buf {
            s.secs_ago = s.secs_ago.saturating_add(1);
        }
        sample.secs_ago = 0;
        if self.buf.len() >= STUTTER_HISTORY_CAP {
            self.buf.pop_front();
        }
        self.buf.push_back(sample);
    }

    /// Chronological oldest-to-newest samples for time-aligned charting.
    pub fn snapshot(&self) -> Vec<StutterSample> {
        self.buf.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_preempts_queued_bulk_without_starving_bulk_acks() {
        let mut sched = OutboundScheduler::default();
        let t0 = Instant::now();
        for i in 0..20u32 {
            assert!(sched.enqueue(TrafficClass::Bulk, i, 1280, t0));
        }
        for v in 100..112u32 {
            assert!(sched.enqueue(TrafficClass::VoiceInteractive, v, 160, t0 + Duration::from_millis(1)));
        }

        // First MAX_CONSECUTIVE_VOICE (8) dequeues must be voice packets preempting bulk.
        for expected in 100..108u32 {
            let d = sched.dequeue(t0 + Duration::from_millis(2)).unwrap();
            assert_eq!(d.class, TrafficClass::VoiceInteractive);
            assert_eq!(d.payload, expected);
            assert!(d.preempted_bulk);
        }
        // 9th dequeue yields 1 bulk packet to guarantee starvation-freedom.
        let bulk_turn = sched.dequeue(t0 + Duration::from_millis(2)).unwrap();
        assert_eq!(bulk_turn.class, TrafficClass::Bulk);
        assert_eq!(bulk_turn.payload, 0);
        // Next dequeue resumes remaining voice packets immediately.
        let next_voice = sched.dequeue(t0 + Duration::from_millis(2)).unwrap();
        assert_eq!(next_voice.class, TrafficClass::VoiceInteractive);
        assert_eq!(next_voice.payload, 108);
    }

    #[test]
    fn stutter_ring_preserves_none_rtt_and_caps_at_60_samples() {
        let mut ring = StutterRing::default();
        for i in 0..75u32 {
            ring.push(StutterSample {
                secs_ago: 0,
                local_queue_delay_us: i * 10,
                peer_rtt_ms: if i % 5 == 0 { None } else { Some(28) },
                voice_kbps: 64,
                bulk_kbps: 4500,
                voice_preempted_pkts: 12,
            });
        }
        let snap = ring.snapshot();
        assert_eq!(snap.len(), STUTTER_HISTORY_CAP);
        assert_eq!(snap.last().unwrap().secs_ago, 0);
        assert_eq!(snap.first().unwrap().secs_ago, 59);
        assert!(snap.iter().any(|s| s.peer_rtt_ms.is_none()), "missing RTT must stay None");
    }
}
