//! Pluggable Hardware Enclave (TEE) & Remote Attestation Interface (`vyak_span::attest`).
//!
//! Defines [`AttestationProvider`] for confidential computing backends (Nitro Enclaves,
//! Intel TDX, AMD SEV-SNP) alongside a clearly tagged deterministic [`SimAttestationProvider`]
//! for local verification workflows without enclave hardware.

use crate::{json, pqc};
use std::fmt;

/// 32-byte cryptographic measurement digest of a `.vkb` or `.wasm` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementDigest(pub [u8; 32]);

impl MeasurementDigest {
    pub fn to_hex(&self) -> String {
        pqc::to_hex(&self.0)
    }

    pub fn from_hex(hex: &str) -> Result<Self, AttestationError> {
        let raw = pqc::from_hex(hex).map_err(|_| {
            AttestationError::new("E_ATTEST_INVALID", "invalid hex measurement digest")
        })?;
        if raw.len() != 32 {
            return Err(AttestationError::new(
                "E_ATTEST_INVALID",
                "measurement digest must be 32 bytes",
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(Self(out))
    }
}

/// Identifies the attestation environment inside [`AttestationQuote`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationMode {
    Simulated,
    NitroEnclave,
    IntelTdx,
    AmdSevSnp,
}

impl AttestationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Simulated => "Simulated",
            Self::NitroEnclave => "NitroEnclave",
            Self::IntelTdx => "IntelTdx",
            Self::AmdSevSnp => "AmdSevSnp",
        }
    }
}

/// Attestation error carrying stable code `E_ATTEST_INVALID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationError {
    pub code: &'static str,
    pub message: String,
}

impl AttestationError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error[{}]: {}", self.code, self.message)
    }
}

impl std::error::Error for AttestationError {}

/// Remote attestation evidence bound to a binary measurement and verifier nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationQuote {
    pub mode: AttestationMode,
    pub measurement: MeasurementDigest,
    pub nonce: Vec<u8>,
    pub signature: String,
    pub pubkey: String,
    pub metadata: String,
}

impl AttestationQuote {
    pub fn to_json(&self) -> String {
        let q = json::json_quote;
        format!(
            "{{\"mode\":{},\"measurement\":{},\"nonce_hex\":{},\"signature\":{},\"pubkey\":{},\"metadata\":{}}}",
            q(self.mode.as_str()),
            q(&self.measurement.to_hex()),
            q(&pqc::to_hex(&self.nonce)),
            q(&self.signature),
            q(&self.pubkey),
            q(&self.metadata),
        )
    }

    pub fn from_json(raw: &str) -> Result<Self, AttestationError> {
        let mode_s = json::json_get(raw, "mode")
            .map_err(|_| AttestationError::new("E_ATTEST_INVALID", "missing quote mode"))?;
        let mode = match mode_s.as_str() {
            "Simulated" => AttestationMode::Simulated,
            "NitroEnclave" => AttestationMode::NitroEnclave,
            "IntelTdx" => AttestationMode::IntelTdx,
            "AmdSevSnp" => AttestationMode::AmdSevSnp,
            _ => {
                return Err(AttestationError::new(
                    "E_ATTEST_INVALID",
                    format!("unknown attestation mode `{mode_s}`"),
                ))
            }
        };
        let meas_hex = json::json_get(raw, "measurement")
            .map_err(|_| AttestationError::new("E_ATTEST_INVALID", "missing measurement"))?;
        let measurement = MeasurementDigest::from_hex(&meas_hex)?;
        let nonce_hex = json::json_get(raw, "nonce_hex")
            .map_err(|_| AttestationError::new("E_ATTEST_INVALID", "missing nonce_hex"))?;
        let nonce = pqc::from_hex(&nonce_hex)
            .map_err(|_| AttestationError::new("E_ATTEST_INVALID", "invalid nonce_hex"))?;
        let signature = json::json_get(raw, "signature")
            .map_err(|_| AttestationError::new("E_ATTEST_INVALID", "missing signature"))?;
        let pubkey = json::json_get(raw, "pubkey")
            .map_err(|_| AttestationError::new("E_ATTEST_INVALID", "missing pubkey"))?;
        let metadata = json::json_get(raw, "metadata")
            .map_err(|_| AttestationError::new("E_ATTEST_INVALID", "missing metadata"))?;
        Ok(Self {
            mode,
            measurement,
            nonce,
            signature,
            pubkey,
            metadata,
        })
    }
}

/// Pluggable Hardware Enclave / TEE remote attestation provider contract.
pub trait AttestationProvider {
    fn measure_binary(&self, vkb_bytes: &[u8]) -> MeasurementDigest;

    fn generate_quote(
        &self,
        nonce: &[u8],
        measurement: &MeasurementDigest,
    ) -> Result<AttestationQuote, AttestationError>;

    fn verify_quote(
        &self,
        quote: &AttestationQuote,
        expected_measurement: &MeasurementDigest,
        expected_nonce: &[u8],
    ) -> Result<(), AttestationError>;
}

/// Deterministic software TEE attestation simulator.
///
/// Quotes produced here ALWAYS set `AttestationMode::Simulated` and carry
/// `"SIMULATED_NON_PRODUCTION"` metadata so they cannot be confused with hardware TEE roots.
#[derive(Debug, Clone)]
pub struct SimAttestationProvider {
    root_seed: String,
    require_hardware: bool,
}

impl Default for SimAttestationProvider {
    fn default() -> Self {
        Self::new("vyak-sim-tee-root-v1")
    }
}

impl SimAttestationProvider {
    pub fn new(root_seed: impl Into<String>) -> Self {
        Self {
            root_seed: root_seed.into(),
            require_hardware: false,
        }
    }

    pub fn strict_hardware_verifier(root_seed: impl Into<String>) -> Self {
        Self {
            root_seed: root_seed.into(),
            require_hardware: true,
        }
    }

    fn quote_transcript(
        mode: AttestationMode,
        measurement: &MeasurementDigest,
        nonce: &[u8],
        metadata: &str,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(b"VYAK-TEE-QUOTE-v1\0");
        msg.extend_from_slice(mode.as_str().as_bytes());
        msg.push(0);
        msg.extend_from_slice(&measurement.0);
        msg.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(metadata.as_bytes());
        msg
    }
}

impl AttestationProvider for SimAttestationProvider {
    fn measure_binary(&self, vkb_bytes: &[u8]) -> MeasurementDigest {
        MeasurementDigest(pqc::sha3_256_bytes(vkb_bytes))
    }

    fn generate_quote(
        &self,
        nonce: &[u8],
        measurement: &MeasurementDigest,
    ) -> Result<AttestationQuote, AttestationError> {
        let kp = pqc::hybrid_keygen(&self.root_seed);
        let metadata = "SIMULATED_NON_PRODUCTION".to_string();
        let transcript =
            Self::quote_transcript(AttestationMode::Simulated, measurement, nonce, &metadata);
        let sig = pqc::hybrid_sign(&kp.sk_ed25519, &kp.sk_slh_dsa, &transcript)
            .map_err(|m| AttestationError::new("E_ATTEST_INVALID", m))?;
        let pubkey = format!("{}:{}", kp.pk_ed25519, kp.pk_slh_dsa);
        Ok(AttestationQuote {
            mode: AttestationMode::Simulated,
            measurement: *measurement,
            nonce: nonce.to_vec(),
            signature: sig,
            pubkey,
            metadata,
        })
    }

    fn verify_quote(
        &self,
        quote: &AttestationQuote,
        expected_measurement: &MeasurementDigest,
        expected_nonce: &[u8],
    ) -> Result<(), AttestationError> {
        if self.require_hardware {
            return Err(AttestationError::new(
                "E_ATTEST_INVALID",
                "simulated or non-hardware-rooted TEE quote rejected by strict hardware verifier",
            ));
        }
        if !pqc::ct_eq(&quote.measurement.0, &expected_measurement.0) {
            return Err(AttestationError::new(
                "E_ATTEST_INVALID",
                "TEE binary measurement mismatch",
            ));
        }
        if !pqc::ct_eq(&quote.nonce, expected_nonce) {
            return Err(AttestationError::new(
                "E_ATTEST_INVALID",
                "TEE quote nonce mismatch or replay attempt",
            ));
        }
        let Some((pk_ed, pk_slh)) = quote.pubkey.split_once(':') else {
            return Err(AttestationError::new(
                "E_ATTEST_INVALID",
                "malformed TEE pubkey",
            ));
        };
        let kp = pqc::hybrid_keygen(&self.root_seed);
        if !pqc::ct_eq(pk_ed.as_bytes(), kp.pk_ed25519.as_bytes())
            || !pqc::ct_eq(pk_slh.as_bytes(), kp.pk_slh_dsa.as_bytes())
        {
            return Err(AttestationError::new(
                "E_ATTEST_INVALID",
                "untrusted TEE attestation signer pubkey",
            ));
        }
        let transcript = Self::quote_transcript(
            quote.mode,
            &quote.measurement,
            &quote.nonce,
            &quote.metadata,
        );
        if !pqc::hybrid_verify(pk_ed, pk_slh, &transcript, &quote.signature) {
            return Err(AttestationError::new(
                "E_ATTEST_INVALID",
                "invalid hybrid attestation signature on TEE quote",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_tee_attestation_quote_roundtrip_and_tamper_rejection() {
        let provider = SimAttestationProvider::default();
        let artifact = b"VYKB\x01\x00\x00\x00test-sealed-binary";
        let m = provider.measure_binary(artifact);
        let nonce = b"challenge-nonce-01";
        let quote = provider.generate_quote(nonce, &m).unwrap();
        assert_eq!(quote.mode, AttestationMode::Simulated);
        assert!(quote.metadata.contains("SIMULATED_NON_PRODUCTION"));
        provider.verify_quote(&quote, &m, nonce).unwrap();

        let e_nonce = provider
            .verify_quote(&quote, &m, b"wrong-nonce")
            .unwrap_err();
        assert_eq!(e_nonce.code, "E_ATTEST_INVALID");

        let m_bad = provider.measure_binary(b"tampered-binary");
        let e_meas = provider.verify_quote(&quote, &m_bad, nonce).unwrap_err();
        assert_eq!(e_meas.code, "E_ATTEST_INVALID");

        let hw = SimAttestationProvider::strict_hardware_verifier("vyak-sim-tee-root-v1");
        assert_eq!(
            hw.verify_quote(&quote, &m, nonce).unwrap_err().code,
            "E_ATTEST_INVALID"
        );

        // Adversarial forgery test: attacker modifies quote mode to IntelTdx and signs
        // with the public default simulator root seed — strict hardware verifier must still refuse.
        let mut forged = quote.clone();
        forged.mode = AttestationMode::IntelTdx;
        forged.metadata = "FORGED_TDX".to_string();
        let forged_tx = SimAttestationProvider::quote_transcript(
            forged.mode,
            &forged.measurement,
            &forged.nonce,
            &forged.metadata,
        );
        let kp = pqc::hybrid_keygen("vyak-sim-tee-root-v1");
        forged.signature = pqc::hybrid_sign(&kp.sk_ed25519, &kp.sk_slh_dsa, &forged_tx).unwrap();
        assert_eq!(
            hw.verify_quote(&forged, &m, nonce).unwrap_err().code,
            "E_ATTEST_INVALID"
        );
    }
}
