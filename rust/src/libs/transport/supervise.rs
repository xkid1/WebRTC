//! Supervision of the long-running loops (one receive loop per worker, one
//! tick loop).
//!
//! Panics unwind in release builds (`panic = "unwind"`), so a panic inside a
//! loop ends only that spawned task and surfaces here as a `JoinError`. The
//! supervisor logs it (without the payload, which may hold packet data),
//! counts it in `taskPanics`, and restarts the loop after a short delay. The
//! default panic hook still prints the panic *message* to stderr; only the
//! tracing events omit the payload.
//!
//! Restarts are counted per *crash streak*: once a run has lasted
//! [`STABLE_RUN`] the streak is forgotten, so rare, unrelated panics over a
//! long uptime never exhaust the budget. A loop that panics more than
//! [`MAX_RESTARTS`] times in a streak is given up on: its worker is marked
//! dead, and the server becomes `degraded` (new sessions are refused). Giving
//! up is not permanent. After [`GIVE_UP_COOLDOWN`] the loop is started again,
//! and once it has run stably for [`STABLE_RUN`] the worker is revived and
//! the server leaves the degraded state (if no other loop is failed and no
//! core lock is poisoned). A single bad session or datagram cannot burn the
//! budget: per-session and per-datagram panics are contained where they
//! happen (see `tick.rs`, `ingress.rs`).

use std::future::Future;
use std::sync::Weak;
use std::time::Duration;

use tokio::task::JoinHandle;

use super::server::Inner;
use super::stats::TransportStats;

/// Restarts allowed before a loop is abandoned.
const MAX_RESTARTS: u32 = 10;
/// A run this long ends the crash streak (and heals a given-up loop).
const STABLE_RUN: Duration = Duration::from_secs(60);
/// Pause before a given-up loop is tried again.
const GIVE_UP_COOLDOWN: Duration = Duration::from_secs(30);
/// Delay before restart `n` is `RESTART_DELAY * n`.
const RESTART_DELAY: Duration = Duration::from_millis(100);

/// Aborts its task when dropped, so aborting the supervisor also stops the
/// child loop (a bare `JoinHandle` would detach it).
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct Streak {
    restarts: u32,
    gave_up: bool,
}

/// Run `make()` as a task and restart it if it panics. `worker` is the UDP
/// worker the loop serves, if any.
pub(super) async fn supervise<F, Fut>(
    name: &'static str,
    inner: Weak<Inner>,
    worker: Option<usize>,
    make: F,
) where
    F: Fn() -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut streak = Streak::default();
    loop {
        let mut child = AbortOnDrop(tokio::spawn(make()));
        let Err(e) = wait_for_exit(&mut child, &inner, worker, &mut streak).await else {
            return;
        };
        if !e.is_panic() {
            return; // cancelled
        }
        let Some(this) = inner.upgrade() else { return };
        let count = TransportStats::bump(&this.stats.task_panics);
        streak.restarts += 1;
        tracing::error!(
            task = name,
            ?worker,
            restarts = streak.restarts,
            count,
            "task panicked"
        );
        let delay = if streak.restarts > MAX_RESTARTS {
            if !streak.gave_up {
                streak.gave_up = true;
                this.loop_failed(worker);
            }
            tracing::error!(
                task = name,
                ?worker,
                "task keeps panicking; retrying after a cool-down"
            );
            // One more panic after the cool-down gives up again straight away.
            streak.restarts = MAX_RESTARTS;
            GIVE_UP_COOLDOWN
        } else {
            RESTART_DELAY * streak.restarts
        };
        drop(this);
        tokio::time::sleep(delay).await;
    }
}

/// Wait for the child to end. If it is still running after [`STABLE_RUN`],
/// forget the crash streak and heal a given-up loop.
async fn wait_for_exit(
    child: &mut AbortOnDrop,
    inner: &Weak<Inner>,
    worker: Option<usize>,
    streak: &mut Streak,
) -> Result<(), tokio::task::JoinError> {
    let stable = tokio::time::sleep(STABLE_RUN);
    tokio::pin!(stable);
    let mut healed = false;
    loop {
        tokio::select! {
            result = &mut child.0 => return result,
            () = &mut stable, if !healed => {
                healed = true;
                streak.restarts = 0;
                if std::mem::take(&mut streak.gave_up) {
                    if let Some(this) = inner.upgrade() {
                        this.loop_recovered(worker);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn stops_when_the_server_is_gone() {
        let runs = Arc::new(AtomicU32::new(0));
        let r = runs.clone();
        supervise("test", Weak::new(), None, move || {
            let r = r.clone();
            async move {
                r.fetch_add(1, Ordering::SeqCst);
                panic!("boom");
            }
        })
        .await;
        // `Weak::new()` cannot be upgraded: one run, then the supervisor
        // returns instead of looping. Restart, decay and give-up behaviour
        // are covered in `tests.rs` with a live server.
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    struct SetOnDrop(Arc<AtomicU32>);

    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn aborting_the_supervisor_stops_the_child() {
        let dropped = Arc::new(AtomicU32::new(0));
        let d = dropped.clone();
        let supervisor = tokio::spawn(supervise("test", Weak::new(), None, move || {
            let guard = SetOnDrop(d.clone());
            async move {
                let _guard = guard;
                std::future::pending::<()>().await;
            }
        }));
        tokio::task::yield_now().await;
        supervisor.abort();
        let _ = supervisor.await;
        for _ in 0..50 {
            if dropped.load(Ordering::SeqCst) == 1 {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the child loop was detached instead of aborted");
    }
}
