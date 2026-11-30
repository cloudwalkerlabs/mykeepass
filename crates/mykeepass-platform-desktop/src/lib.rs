//! Desktop OS capability adapters implementing [`mykeepass_core`] traits.
//!
//! Part of the Desktop Shell tier (Linux, macOS, Windows).

use mykeepass_core::{BiometricGate, PlatformError};

/// Placeholder biometric gate until Phase 3 wires `LAContext`, Windows Hello,
/// and Linux Secret Service / polkit.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableBiometricGate;

impl BiometricGate for UnavailableBiometricGate {
    fn is_available(&self) -> bool {
        false
    }

    fn verify(&self, _reason: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unavailable(
            "biometric unlock is not yet configured".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_biometric_gate_reports_unavailable() {
        let gate = UnavailableBiometricGate;
        assert!(!gate.is_available());
        assert!(matches!(
            gate.verify("Unlock vault"),
            Err(PlatformError::Unavailable(_))
        ));
    }
}
