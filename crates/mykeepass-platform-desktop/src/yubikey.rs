//! Hardware `YubiKey` USB HMAC-SHA1 challenge-response adapter implementing
//! [`mykeepass_core::ChallengeResponseProvider`].
//!
//! Uses `challenge_response` with the pure-Rust `nusb` backend on Linux/macOS
//! and the `rusb` backend on Windows.

use challenge_response::ChallengeResponse;
use challenge_response::config::{Config, Mode, Slot};
use mykeepass_core::{ChallengeResponseProvider, PlatformError};
use zeroize::Zeroizing;

/// Desktop USB `YubiKey` HMAC-SHA1 challenge-response provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct YubiKeyChallengeResponse;

impl YubiKeyChallengeResponse {
    /// Creates a new `YubiKey` USB challenge-response provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Probes USB buses for connected `YubiKey` challenge-response devices.
    ///
    /// Returns the number of detected devices, or `0` if none are attached or USB
    /// enumeration is unavailable in this environment.
    #[must_use]
    pub fn detected_device_count() -> usize {
        let Ok(mut cr) = ChallengeResponse::new() else {
            return 0;
        };
        cr.find_all_devices().map_or(0, |v| v.len())
    }

    /// Maps a numeric slot (`1` or `2`) to a [`Slot`].
    ///
    /// # Errors
    /// Returns [`PlatformError::Backend`] for any slot other than `1` or `2`.
    pub fn parse_slot(slot: u8) -> Result<Slot, PlatformError> {
        match slot {
            1 => Ok(Slot::Slot1),
            2 => Ok(Slot::Slot2),
            other => Err(PlatformError::Backend(format!(
                "invalid YubiKey slot {other} (expected 1 or 2)"
            ))),
        }
    }
}

impl ChallengeResponseProvider for YubiKeyChallengeResponse {
    fn challenge_response(&self, slot: u8, challenge: &[u8]) -> Result<[u8; 20], PlatformError> {
        let yk_slot = Self::parse_slot(slot)?;
        if challenge.is_empty() || challenge.len() > 64 {
            return Err(PlatformError::Backend(format!(
                "invalid challenge length {} (expected 1..=64 bytes)",
                challenge.len()
            )));
        }

        let mut cr = ChallengeResponse::new()
            .map_err(|e| PlatformError::Unavailable(format!("USB backend unavailable: {e}")))?;
        let device = cr.find_device().map_err(|e| {
            PlatformError::Unavailable(format!("no YubiKey found (insert key and retry): {e}"))
        })?;

        let config = Config::new_from(device)
            .set_variable_size(true)
            .set_mode(Mode::Sha1)
            .set_slot(yk_slot);

        let hmac = cr
            .challenge_response_hmac(challenge, config)
            .map_err(|e| PlatformError::Backend(format!("YubiKey HMAC-SHA1 failed: {e}")))?;

        let response = Zeroizing::new(hmac.0);
        Ok(*response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_slot_accepts_only_slot_1_and_2() {
        assert_eq!(
            YubiKeyChallengeResponse::parse_slot(1).ok(),
            Some(Slot::Slot1)
        );
        assert_eq!(
            YubiKeyChallengeResponse::parse_slot(2).ok(),
            Some(Slot::Slot2)
        );
        assert!(YubiKeyChallengeResponse::parse_slot(0).is_err());
        assert!(YubiKeyChallengeResponse::parse_slot(3).is_err());
    }

    #[test]
    fn rejects_invalid_challenge_lengths() {
        let provider = YubiKeyChallengeResponse::new();
        assert!(provider.challenge_response(2, &[]).is_err());
        assert!(provider.challenge_response(2, &[0u8; 65]).is_err());
    }
}
