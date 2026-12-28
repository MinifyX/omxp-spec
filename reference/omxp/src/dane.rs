//! DANE for `omxp.<domain>` (12 §2, RFC 7671): TLSA records and a rustls
//! verifier that authenticates the policy host against them. Usages DANE-EE
//! (3) and DANE-TA (2), selectors 0 and 1, matching types 0, 1 and 2. PKIX-TA
//! and PKIX-EE (optional in 12 §2) are not supported and count as unusable.

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256, Sha512};
use std::sync::Arc;

/// One TLSA record (RFC 6698 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub mtype: u8,
    pub data: Vec<u8>,
}

impl Tlsa {
    /// DANE-EE or DANE-TA with a known selector and matching type.
    pub fn usable(&self) -> bool {
        matches!(self.usage, 2 | 3) && self.selector <= 1 && self.mtype <= 2
    }

    /// The record matches certificate `der` (RFC 6698 §2.1.2, §2.1.3).
    pub fn matches(&self, der: &[u8]) -> bool {
        let selected = match self.selector {
            0 => der.to_vec(),
            1 => match x509_parser::parse_x509_certificate(der) {
                Ok((_, c)) => c.tbs_certificate.subject_pki.raw.to_vec(),
                Err(_) => return false,
            },
            _ => return false,
        };
        let digest = match self.mtype {
            0 => selected,
            1 => Sha256::digest(&selected).to_vec(),
            2 => Sha512::digest(&selected).to_vec(),
            _ => return false,
        };
        digest == self.data
    }
}

/// Authenticates the server only by its usable TLSA records (12 §2 rule 1):
/// a valid WebPKI certificate does not override a mismatch.
#[derive(Debug)]
pub struct DaneVerifier {
    tlsa: Vec<Tlsa>,
    provider: Arc<CryptoProvider>,
}

impl DaneVerifier {
    // ring as in `server::tls_config`.
    #[allow(deprecated)]
    pub fn new(tlsa: Vec<Tlsa>) -> DaneVerifier {
        DaneVerifier {
            tlsa: tlsa.into_iter().filter(Tlsa::usable).collect(),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for DaneVerifier {
    fn verify_server_cert(
        &self,
        ee: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // DANE-EE: the key or certificate alone, no name or date check (RFC 7671 §5.1).
        if self.tlsa.iter().any(|t| t.usage == 3 && t.matches(ee)) {
            return Ok(ServerCertVerified::assertion());
        }
        // DANE-TA: a trust anchor from the server's chain, or a full
        // certificate in the record (`2 0 0`), then PKIX path and name
        // checks below it (RFC 7671 §5.2).
        for t in self.tlsa.iter().filter(|t| t.usage == 2) {
            let full =
                (t.selector == 0 && t.mtype == 0).then(|| CertificateDer::from(t.data.clone()));
            for ta in intermediates.iter().cloned().chain(full) {
                let mut roots = RootCertStore::empty();
                if !t.matches(&ta) || roots.add(ta).is_err() {
                    continue;
                }
                let pkix = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    self.provider.clone(),
                )
                .build()
                .map_err(|e| rustls::Error::General(e.to_string()))?;
                if pkix
                    .verify_server_cert(ee, intermediates, name, ocsp, now)
                    .is_ok()
                {
                    return Ok(ServerCertVerified::assertion());
                }
            }
        }
        Err(rustls::Error::General(
            "no TLSA record matches (12 §2)".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS 1.3 client configuration that accepts only servers matching `tlsa`.
pub fn client_config(tlsa: Vec<Tlsa>) -> rustls::ClientConfig {
    let v = DaneVerifier::new(tlsa);
    rustls::ClientConfig::builder_with_provider(v.provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is supported")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(v))
        .with_no_client_auth()
}
