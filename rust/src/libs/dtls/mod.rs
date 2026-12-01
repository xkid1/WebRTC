//! DTLS-SRTP (RFC 5763/5764) security handshake.
//!
//! The DTLS 1.2 state machine comes from the `webrtc-dtls` crate (used by
//! webrtc-rs in production). We deliberately do not reimplement TLS. This
//! module adds the WebRTC-specific parts:
//!
//! * certificate generation and `a=fingerprint` (SHA-256) formatting,
//! * **fingerprint pinning**: the peer certificate must match the SDP
//!   fingerprint; CA validation is meaningless for self-signed WebRTC certs,
//! * mandatory client certificates and extended master secret,
//! * SRTP keying material export (`EXTRACTOR-dtls_srtp`).

mod conn;

use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use webrtc_dtls::config::{ClientAuthType, Config, ExtendedMasterSecretType};
use webrtc_dtls::conn::DTLSConn;
use webrtc_dtls::crypto::Certificate;
use webrtc_dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use webrtc_util::conn::Conn;
use webrtc_util::KeyingMaterialExporter;

pub use conn::PacketConn;

use crate::libs::srtp::{SrtpKeys, MASTER_KEY_LEN, MASTER_SALT_LEN};
use crate::utils::error::{Error, Result};
use crate::utils::helpers::bytes::{from_hex, to_fingerprint};

/// A local DTLS identity (self-signed ECDSA P-256 certificate).
#[derive(Clone)]
pub struct DtlsIdentity {
    /// Certificate and private key. Never log or serialise it.
    pub certificate: Certificate,
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for DtlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DtlsIdentity({})", self.fingerprint_sdp())
    }
}

impl DtlsIdentity {
    /// Generate a fresh self-signed certificate; its SHA-256 fingerprint is
    /// what the answer announces.
    pub fn generate() -> Result<Self> {
        let certificate = Certificate::generate_self_signed(vec!["rtcstack".to_string()])
            .map_err(|e| Error::Io(e.to_string()))?;
        let der = certificate
            .certificate
            .first()
            .ok_or_else(|| Error::State("empty certificate chain".into()))?;
        let fingerprint = Sha256::digest(der.as_ref()).into();
        Ok(Self {
            certificate,
            fingerprint,
        })
    }

    /// Value for `a=fingerprint:` — `sha-256 AB:CD:...`.
    pub fn fingerprint_sdp(&self) -> String {
        format!("sha-256 {}", to_fingerprint(&self.fingerprint))
    }
}

/// Parse an `a=fingerprint` value. Only SHA-256 is accepted (RFC 8122 §5
/// allows others but SHA-1 is deprecated and browsers use SHA-256).
pub fn parse_fingerprint(value: &str) -> Result<[u8; 32]> {
    let (alg, hex) = value
        .trim()
        .split_once(' ')
        .ok_or_else(|| Error::Malformed("fingerprint".into()))?;
    if !alg.eq_ignore_ascii_case("sha-256") {
        return Err(Error::Unsupported(format!("fingerprint hash {alg}")));
    }
    from_hex(hex)?
        .try_into()
        .map_err(|_| Error::Malformed("fingerprint length".into()))
}

/// Keys after a successful handshake, already oriented for this endpoint.
pub struct HandshakeResult {
    /// The established DTLS connection (keep it alive for the session).
    pub conn: Arc<DTLSConn>,
    /// Keys to decrypt what the peer sends.
    pub remote_keys: SrtpKeys,
    /// Keys to encrypt what we send.
    pub local_keys: SrtpKeys,
}

impl std::fmt::Debug for HandshakeResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HandshakeResult(<keys redacted>)")
    }
}

/// Run a DTLS handshake over `conn`, pinning the peer's certificate to
/// `remote_fingerprint`. `is_client` follows the negotiated `a=setup` role.
pub async fn handshake(
    conn: Arc<dyn Conn + Send + Sync>,
    identity: &DtlsIdentity,
    remote_fingerprint: [u8; 32],
    is_client: bool,
    timeout: Duration,
) -> Result<HandshakeResult> {
    let verify = Arc::new(
        move |certs: &[Vec<u8>], _: &[_]| -> std::result::Result<(), webrtc_dtls::Error> {
            let leaf = certs.first().ok_or(webrtc_dtls::Error::ErrNoCertificates)?;
            let got: [u8; 32] = Sha256::digest(leaf).into();
            if bool::from(got.ct_eq(&remote_fingerprint)) {
                Ok(())
            } else {
                Err(webrtc_dtls::Error::ErrInvalidCertificate)
            }
        },
    );
    let config = Config {
        certificates: vec![identity.certificate.clone()],
        srtp_protection_profiles: vec![SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80],
        client_auth: ClientAuthType::RequireAnyClientCert,
        extended_master_secret: ExtendedMasterSecretType::Require,
        // CA chain validation does not apply to WebRTC; the fingerprint pin above does.
        insecure_skip_verify: true,
        verify_peer_certificate: Some(verify),
        server_name: "rtcstack".into(),
        ..Default::default()
    };
    let dtls = tokio::time::timeout(timeout, DTLSConn::new(conn, config, is_client, None))
        .await
        .map_err(|_| Error::Io("DTLS handshake timed out".into()))?
        .map_err(|e| Error::Auth(format!("DTLS handshake: {e}")))?;

    if dtls.selected_srtpprotection_profile() != SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80
    {
        return Err(Error::Unsupported(
            "peer did not negotiate SRTP_AES128_CM_HMAC_SHA1_80".into(),
        ));
    }
    let state = dtls.connection_state().await;
    let material = state
        .export_keying_material(
            "EXTRACTOR-dtls_srtp",
            &[],
            2 * (MASTER_KEY_LEN + MASTER_SALT_LEN),
        )
        .await
        .map_err(|e| Error::Auth(format!("keying material export: {e:?}")))?;
    let (client, server) = SrtpKeys::split_dtls_material(&material)?;
    let (remote_keys, local_keys) = if is_client {
        (server, client)
    } else {
        (client, server)
    };
    Ok(HandshakeResult {
        conn: Arc::new(dtls),
        remote_keys,
        local_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_format() {
        let id = DtlsIdentity::generate().unwrap();
        let fp = id.fingerprint_sdp();
        assert!(fp.starts_with("sha-256 "));
        assert_eq!(parse_fingerprint(&fp).unwrap(), id.fingerprint);
        assert!(parse_fingerprint("sha-1 AA:BB").is_err());
    }

    #[tokio::test]
    async fn handshake_pins_fingerprint_and_exports_matching_keys() {
        let (a, b) = conn::pipe();
        let (ia, ib) = (
            DtlsIdentity::generate().unwrap(),
            DtlsIdentity::generate().unwrap(),
        );
        let (fa, fb) = (ia.fingerprint, ib.fingerprint);
        let t = Duration::from_secs(5);
        let (ia2, ib2) = (ia.clone(), ib.clone());
        let srv = tokio::spawn(async move { handshake(b, &ib2, fa, false, t).await });
        let cli = handshake(a, &ia2, fb, true, t).await.unwrap();
        let srv = srv.await.unwrap().unwrap();
        assert_eq!(cli.local_keys.master_key, srv.remote_keys.master_key);
        assert_eq!(cli.remote_keys.master_salt, srv.local_keys.master_salt);
    }

    #[tokio::test]
    async fn handshake_rejects_wrong_fingerprint() {
        let (a, b) = conn::pipe();
        let (ia, ib) = (
            DtlsIdentity::generate().unwrap(),
            DtlsIdentity::generate().unwrap(),
        );
        let fa = ia.fingerprint;
        let t = Duration::from_secs(3);
        let ib2 = ib.clone();
        let srv = tokio::spawn(async move { handshake(b, &ib2, fa, false, t).await });
        // Client pins a bogus fingerprint for the server.
        let cli = handshake(a, &ia, [0u8; 32], true, t).await;
        assert!(cli.is_err());
        srv.abort();
    }
}
