//! Exact byte-level write budget metering (`WriteByteMeter`) for handle-confined SQLite store
//! persistence and SARIF file exports (`CS-34`, `CS-37`).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::SecurityError;

/// Atomic cumulative byte-write meter enforced **before** every disk write (lockfiles,
/// serialized SQLite database images, and exported SARIF files).
///
/// Once reserved bytes would exceed [`Self::limit`], [`Self::try_reserve`] fails closed without
/// advancing [`Self::bytes_written`] and before the caller performs any filesystem write.
#[derive(Debug)]
pub struct WriteByteMeter {
    limit: Option<u64>,
    written: AtomicU64,
    capability_enforced: bool,
    budget_label: &'static str,
}

impl WriteByteMeter {
    /// Create a meter enforcing an `FsWrite.max_write_bytes` capability grant.
    ///
    /// Exceeding `limit` fails closed with [`SecurityError::CapabilityDenied`].
    pub const fn for_fs_write_grant(limit: Option<u64>) -> Self {
        Self {
            limit,
            written: AtomicU64::new(0),
            capability_enforced: true,
            budget_label: "FsWrite grant",
        }
    }

    /// Create a meter enforcing a store-level resource bound (`CS-37`).
    ///
    /// Exceeding `limit` fails closed with [`SecurityError::LimitExceeded`].
    pub const fn for_store_limit(limit: u64) -> Self {
        Self {
            limit: Some(limit),
            written: AtomicU64::new(0),
            capability_enforced: false,
            budget_label: "store write budget",
        }
    }

    /// Configured maximum cumulative write bytes, or `None` when unbounded.
    pub const fn limit(&self) -> Option<u64> {
        self.limit
    }

    /// Exact cumulative bytes reserved and written through this meter so far.
    pub fn bytes_written(&self) -> u64 {
        self.written.load(Ordering::Acquire)
    }

    /// Remaining byte headroom before hitting [`Self::limit`], or `None` when unbounded.
    pub fn remaining(&self) -> Option<u64> {
        self.limit
            .map(|cap| cap.saturating_sub(self.bytes_written()))
    }

    /// Atomically reserve `bytes` before performing a disk write for `sink_label`.
    ///
    /// Fails closed without modifying the recorded count when `bytes_written + bytes > limit`.
    pub fn try_reserve(&self, bytes: u64, sink_label: &str) -> Result<(), SecurityError> {
        if bytes == 0 {
            return Ok(());
        }
        let outcome = self
            .written
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                let next = current.checked_add(bytes)?;
                if self.limit.is_some_and(|cap| next > cap) {
                    return None;
                }
                Some(next)
            });

        if outcome.is_ok() {
            return Ok(());
        }

        let current = self.bytes_written();
        let requested_total = current.saturating_add(bytes);
        let limit_desc = self
            .limit
            .map_or_else(|| "u64::MAX".to_owned(), |cap| cap.to_string());
        let message = format!(
            "{sink_label} requires {bytes} bytes (cumulative {requested_total} bytes), exceeding {} ceiling of {limit_desc} bytes",
            self.budget_label
        );
        if self.capability_enforced {
            Err(SecurityError::CapabilityDenied(message))
        } else {
            Err(SecurityError::LimitExceeded(message))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_byte_meter_enforces_cumulative_ceiling_and_fails_closed_without_advancing() {
        let meter = WriteByteMeter::for_fs_write_grant(Some(100));
        meter.try_reserve(60, "first commit").unwrap();
        assert_eq!(meter.bytes_written(), 60);
        assert_eq!(meter.remaining(), Some(40));

        let err = meter.try_reserve(41, "second commit").unwrap_err();
        assert!(matches!(err, SecurityError::CapabilityDenied(_)));
        assert_eq!(meter.bytes_written(), 60);
        assert_eq!(meter.remaining(), Some(40));

        meter.try_reserve(40, "exact fit").unwrap();
        assert_eq!(meter.bytes_written(), 100);
        assert_eq!(meter.remaining(), Some(0));

        let store_meter = WriteByteMeter::for_store_limit(16);
        let store_err = store_meter.try_reserve(17, "oversized").unwrap_err();
        assert!(matches!(store_err, SecurityError::LimitExceeded(_)));
        assert_eq!(store_meter.bytes_written(), 0);
    }
}
