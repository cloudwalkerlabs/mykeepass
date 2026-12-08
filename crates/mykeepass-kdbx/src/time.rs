use jiff::{SignedDuration, Timestamp, civil, tz::Offset};

const UNIX_EPOCH: civil::DateTime = civil::date(1970, 1, 1).at(0, 0, 0, 0);

/// A vault date and time in UTC.
///
/// `KeePass` dates can reach the end of year 9999. Jiff's civil datetime
/// covers that range without reserving space for conversion to other offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VaultTime(civil::DateTime);

impl VaultTime {
    /// Returns the current vault time in UTC.
    #[must_use]
    pub fn now() -> Self {
        Timestamp::now().into()
    }

    /// Returns the UTC calendar fields for display.
    #[must_use]
    pub const fn as_utc(self) -> civil::DateTime {
        self.0
    }

    /// Returns the Unix seconds at the start of the containing second.
    #[must_use]
    pub fn unix_seconds(self) -> i64 {
        let elapsed = self.0.duration_since(UNIX_EPOCH);
        elapsed.as_secs() - i64::from(elapsed.subsec_nanos() < 0)
    }

    /// Builds a vault time from calendar fields expressed in UTC.
    #[must_use]
    pub const fn from_utc(datetime: civil::DateTime) -> Self {
        Self(datetime)
    }

    pub(crate) fn from_unix_seconds(seconds: i64) -> Result<Self, jiff::Error> {
        UNIX_EPOCH
            .checked_add(SignedDuration::from_secs(seconds))
            .map(Self)
    }
}

impl From<Timestamp> for VaultTime {
    fn from(timestamp: Timestamp) -> Self {
        Self(Offset::UTC.to_datetime(timestamp))
    }
}
