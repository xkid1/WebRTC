//! Event queue between the media tasks and the host application.
//!
//! Bounded, never blocks the media path, and sheds load by priority: when
//! full, `Stats` events are dropped first (and counted); lifecycle events
//! (state, track published/removed) are only dropped once the queue holds
//! [`HARD_LIMIT_FACTOR`] times its soft capacity, which needs a consumer that
//! has stopped reading altogether.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use tokio::sync::Notify;

use super::events::ServerEvent;
use super::locks::lock;

/// Lifecycle events may exceed the soft capacity up to this multiple.
const HARD_LIMIT_FACTOR: usize = 4;

#[derive(Debug)]
pub(super) struct EventQueue {
    items: Mutex<VecDeque<ServerEvent>>,
    notify: Notify,
    capacity: usize,
    closed: AtomicBool,
    dropped: AtomicU64,
}

fn is_droppable(e: &ServerEvent) -> bool {
    matches!(e, ServerEvent::Stats { .. })
}

impl EventQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            items: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            capacity,
            closed: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
        }
    }

    /// Enqueue `e`. Returns `false` if it (or an older stats event) had to be
    /// dropped; the drop is counted in [`Self::dropped`].
    pub fn push(&self, e: ServerEvent) -> bool {
        let mut accepted = true;
        {
            let mut q = lock(&self.items);
            if q.len() >= self.capacity {
                if is_droppable(&e) {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                // Make room by shedding the oldest stats event, if any.
                if let Some(i) = q.iter().position(is_droppable) {
                    q.remove(i);
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    accepted = false;
                } else if q.len() >= self.capacity.saturating_mul(HARD_LIMIT_FACTOR) {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            }
            q.push_back(e);
        }
        self.notify.notify_waiters();
        accepted
    }

    /// Next event; `None` once closed and drained.
    pub async fn pop(&self) -> Option<ServerEvent> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before checking so a push in between is not missed.
            notified.as_mut().enable();
            if let Some(e) = lock(&self.items).pop_front() {
                return Some(e);
            }
            if self.closed.load(Ordering::Acquire) {
                return lock(&self.items).pop_front();
            }
            notified.await;
        }
    }

    /// End of stream: pending and future `pop` calls drain, then return `None`.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock(&self.items).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::libs::monitor::{ConnectionState, CounterSnapshot};
    use crate::libs::transport::events::SessionSnapshot;

    fn stats() -> ServerEvent {
        ServerEvent::Stats {
            session: SessionSnapshot {
                session_id: "1".into(),
                room: "r".into(),
                peer_id: "p".into(),
                state: ConnectionState::Connected,
                remote_address: None,
                counters: CounterSnapshot::default(),
                inbound: Vec::new(),
                quality: 5.0,
            },
        }
    }

    fn state(id: &str) -> ServerEvent {
        ServerEvent::SessionState {
            session_id: id.into(),
            room: "r".into(),
            peer_id: "p".into(),
            state: ConnectionState::Closed,
            reason: None,
        }
    }

    #[test]
    fn full_queue_drops_stats_but_keeps_lifecycle_events() {
        let q = EventQueue::new(2);
        assert!(q.push(stats()) && q.push(stats()));
        assert!(!q.push(stats()), "stats dropped when full");
        assert!(!q.push(state("a")), "evicts an old stats event, keeps ours");
        assert_eq!(q.len(), 2);
        assert_eq!(q.dropped(), 2);
        // Only lifecycle events are left: they are kept up to the hard limit.
        assert!(!q.push(state("0")), "sheds the last stats event");
        for i in 1..6 {
            assert!(q.push(state(&i.to_string())));
        }
        assert!(q.push(state("last")));
        assert_eq!(q.len(), 8);
        assert!(!q.push(state("overflow")));
        assert_eq!(q.dropped(), 4);
    }

    #[tokio::test]
    async fn pop_drains_then_ends_after_close() {
        let q = EventQueue::new(4);
        q.push(state("a"));
        q.close();
        assert!(q.pop().await.is_some());
        assert!(q.pop().await.is_none());
    }

    #[tokio::test]
    async fn pop_wakes_on_push() {
        let q = std::sync::Arc::new(EventQueue::new(4));
        let q2 = q.clone();
        let waiter = tokio::spawn(async move { q2.pop().await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        q.push(state("a"));
        assert!(waiter.await.unwrap().is_some());
    }
}
