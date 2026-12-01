//! The per-session DTLS handshake task.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::mpsc;

use super::lifecycle::CloseCaller;
use super::locks::lock;
use super::server::Inner;
use super::session::Session;
use crate::libs::dtls::{self, DtlsIdentity, HandshakeResult, PacketConn};
use crate::libs::monitor::{CloseReason, ConnectionState};
use crate::libs::srtp::{SrtpContext, SrtpKeys};

/// Capacity of the per-session DTLS record channel.
const DTLS_QUEUE: usize = 256;

impl Inner {
    /// Start the handshake task. Safe against a concurrent `close`: `closed`
    /// is re-checked after the channel and the task handle are published.
    pub(super) fn start_dtls(self: &Arc<Self>, session: Arc<Session>) {
        let (tx, rx) = mpsc::channel(DTLS_QUEUE);
        let conn = Arc::new(PacketConn::new(
            rx,
            self.workers[session.worker].socket.clone(),
            session.remote.clone(),
        ));
        let mut slot = lock(&session.dtls_task);
        if session.closed.load(Ordering::Acquire) {
            return;
        }
        *lock(&session.dtls_tx) = Some(tx);
        if session.closed.load(Ordering::Acquire) {
            *lock(&session.dtls_tx) = None;
            return;
        }
        let task = DtlsTask {
            inner: Arc::downgrade(self),
            session: session.clone(),
            identity: self.identity.clone(),
            timeout: Duration::from_millis(self.config.dtls_handshake_timeout_ms),
        };
        *slot = Some(self.runtime.spawn(task.run(conn)));
    }
}

/// Holds a `Weak<Inner>` so a handshake in flight never keeps a dropped
/// server alive.
struct DtlsTask {
    inner: Weak<Inner>,
    session: Arc<Session>,
    identity: DtlsIdentity,
    timeout: Duration,
}

impl DtlsTask {
    async fn run(self, conn: Arc<PacketConn>) {
        let Some(fingerprint) = *lock(&self.session.remote_fingerprint) else {
            return self.finish(CloseReason::DtlsFailed).await;
        };
        if let Some(inner) = self.inner.upgrade() {
            inner.set_state(&self.session, ConnectionState::Connecting);
        }
        let result = dtls::handshake(conn, &self.identity, fingerprint, false, self.timeout).await;
        let HandshakeResult {
            conn,
            remote_keys,
            local_keys,
        } = match result {
            Ok(res) => res,
            Err(e) => {
                tracing::debug!(session = self.session.id, error = %e, "DTLS handshake failed");
                return self.finish(CloseReason::DtlsFailed).await;
            }
        };
        // The raw keys are zeroised when `install` drops them.
        if !self.install(&conn, remote_keys, local_keys) {
            // Closed while the handshake ran: do not keep the connection.
            if let Err(e) = conn.close().await {
                tracing::debug!(error = %e, "DTLS close failed");
            }
            return;
        }
        self.session.confirm_path();
        if let Some(inner) = self.inner.upgrade() {
            inner.set_state(&self.session, ConnectionState::Connected);
            inner.request_keyframes_for(&self.session).await;
        } else {
            return;
        }
        // Drain application data until the peer closes (close_notify / error).
        let mut buf = vec![0u8; 2048];
        while conn.read(&mut buf, None).await.is_ok() {}
        self.finish(CloseReason::Normal).await;
    }

    /// Publish keys and connection unless the session was closed meanwhile.
    /// `SrtpKeys` zeroise on drop, so the raw key material does not outlive
    /// this call.
    fn install(
        &self,
        conn: &Arc<webrtc_dtls::conn::DTLSConn>,
        remote_keys: SrtpKeys,
        local_keys: SrtpKeys,
    ) -> bool {
        let s = &self.session;
        let mut slot = lock(&s.dtls);
        if s.closed.load(Ordering::Acquire) {
            return false;
        }
        *lock(&s.srtp_in) = Some(SrtpContext::new(&remote_keys));
        *lock(&s.srtp_out) = Some(SrtpContext::new(&local_keys));
        // `close` sets `closed` before taking this slot, so if it ran after
        // our check it finds and closes the connection.
        *slot = Some(conn.clone());
        true
    }

    /// Close the session from inside its own task (must not abort itself).
    async fn finish(&self, reason: CloseReason) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        if let Some(closing) = inner.close_sync(self.session.id, reason, CloseCaller::DtlsTask) {
            closing.finish().await;
        }
    }
}
