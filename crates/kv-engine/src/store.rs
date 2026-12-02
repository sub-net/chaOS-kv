//! In-memory `no_std` + `alloc` key-value store with monotonic-millisecond TTLs.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Conditional write mode for `SET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetMode {
    Always,
    OnlyIfAbsent,
    OnlyIfExists,
}

/// Outcome of a `SET` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    Written,
    SkippedCondition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub value: Vec<u8>,
    /// Absolute monotonic millisecond deadline (derived from `chaos::time::now_ns() / 1_000_000`).
    pub expires_at_ms: Option<u64>,
}

/// Ring-0 in-memory key-value store backed by `BTreeMap` (O(log N), zero HashDoS, zero resize spikes).
#[derive(Debug, Default)]
pub struct KvStore {
    entries: BTreeMap<Vec<u8>, Entry>,
    used_bytes: usize,
}

impl KvStore {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Approximate payload bytes (sum of live keys + values).
    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Iterate over all non-expired entries (used for NVDIMM WAL compaction and `KEYS`).
    pub fn live_entries(&self, now_ms: u64) -> impl Iterator<Item = (&[u8], &[u8], Option<u64>)> {
        self.entries.iter().filter_map(move |(k, e)| {
            if is_expired(e, now_ms) {
                None
            } else {
                let rem = e.expires_at_ms.map(|dl| dl.saturating_sub(now_ms));
                Some((k.as_slice(), e.value.as_slice(), rem))
            }
        })
    }

    /// Purge a key if its deadline has elapsed. Returns `true` if the key is live.
    fn purge_if_expired(&mut self, key: &[u8], now_ms: u64) -> bool {
        let expired = match self.entries.get(key) {
            Some(e) => is_expired(e, now_ms),
            None => return false,
        };
        if expired {
            self.remove_raw(key);
            false
        } else {
            true
        }
    }

    fn remove_raw(&mut self, key: &[u8]) -> bool {
        if let Some(old) = self.entries.remove(key) {
            self.used_bytes = self
                .used_bytes
                .saturating_sub(key.len().saturating_add(old.value.len()));
            true
        } else {
            false
        }
    }

    pub fn get(&mut self, key: &[u8], now_ms: u64) -> Option<&[u8]> {
        if !self.purge_if_expired(key, now_ms) {
            return None;
        }
        self.entries.get(key).map(|e| e.value.as_slice())
    }

    pub fn exists(&mut self, key: &[u8], now_ms: u64) -> bool {
        self.purge_if_expired(key, now_ms)
    }

    pub fn set(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
        mode: SetMode,
        now_ms: u64,
    ) -> SetOutcome {
        let live = self.purge_if_expired(&key, now_ms);
        match mode {
            SetMode::OnlyIfAbsent if live => return SetOutcome::SkippedCondition,
            SetMode::OnlyIfExists if !live => return SetOutcome::SkippedCondition,
            _ => {}
        }

        let expires_at_ms = ttl_ms.map(|ms| now_ms.saturating_add(ms));
        let added = key.len().saturating_add(value.len());
        if let Some(old) = self.entries.insert(
            key.clone(),
            Entry {
                value,
                expires_at_ms,
            },
        ) {
            self.used_bytes = self
                .used_bytes
                .saturating_sub(key.len().saturating_add(old.value.len()))
                .saturating_add(added);
        } else {
            self.used_bytes = self.used_bytes.saturating_add(added);
        }
        SetOutcome::Written
    }

    pub fn del(&mut self, key: &[u8], now_ms: u64) -> bool {
        if !self.purge_if_expired(key, now_ms) {
            return false;
        }
        self.remove_raw(key)
    }

    pub fn expire(&mut self, key: &[u8], ttl_ms: u64, now_ms: u64) -> bool {
        if !self.purge_if_expired(key, now_ms) {
            return false;
        }
        if ttl_ms == 0 {
            self.remove_raw(key);
            return true;
        }
        if let Some(entry) = self.entries.get_mut(key) {
            entry.expires_at_ms = Some(now_ms.saturating_add(ttl_ms));
            true
        } else {
            false
        }
    }

    /// Return remaining TTL in milliseconds: `Some(Some(rem))` if expiring,
    /// `Some(None)` if persistent (`-1`), `None` if key missing (`-2`).
    pub fn pttl(&mut self, key: &[u8], now_ms: u64) -> Option<Option<u64>> {
        if !self.purge_if_expired(key, now_ms) {
            return None;
        }
        self.entries
            .get(key)
            .map(|e| e.expires_at_ms.map(|dl| dl.saturating_sub(now_ms)))
    }

    /// Increment integer value by `delta` (creating key `"0"` if absent).
    pub fn incr_by(&mut self, key: &[u8], delta: i64, now_ms: u64) -> Result<(i64, Vec<u8>, Option<u64>), ()> {
        let (cur, rem_ttl) = if self.purge_if_expired(key, now_ms) {
            let e = self.entries.get(key).unwrap();
            let s = core::str::from_utf8(&e.value).map_err(|_| ())?;
            let parsed = s.trim().parse::<i64>().map_err(|_| ())?;
            let rem = e.expires_at_ms.map(|dl| dl.saturating_sub(now_ms));
            (parsed, rem)
        } else {
            (0i64, None)
        };

        let next = cur.checked_add(delta).ok_or(())?;
        let val_bytes = alloc::format!("{next}").into_bytes();
        self.set(key.to_vec(), val_bytes.clone(), rem_ttl, SetMode::Always, now_ms);
        Ok((next, val_bytes, rem_ttl))
    }

    pub fn flush(&mut self) {
        self.entries.clear();
        self.used_bytes = 0;
    }

    /// Reclaim expired keys lazily (bounded sweep).
    pub fn sweep_expired(&mut self, now_ms: u64) -> usize {
        let mut expired_keys: Vec<Vec<u8>> = Vec::new();
        for (k, e) in &self.entries {
            if is_expired(e, now_ms) {
                expired_keys.push(k.clone());
            }
        }
        let n = expired_keys.len();
        for k in expired_keys {
            self.remove_raw(&k);
        }
        n
    }
}

#[inline]
fn is_expired(e: &Entry, now_ms: u64) -> bool {
    match e.expires_at_ms {
        Some(dl) => now_ms >= dl,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_nx_xx_and_incr_semantics() {
        let mut s = KvStore::new();
        assert_eq!(
            s.set(b"k".to_vec(), b"v1".to_vec(), Some(100), SetMode::OnlyIfExists, 10),
            SetOutcome::SkippedCondition
        );
        assert_eq!(
            s.set(b"k".to_vec(), b"v1".to_vec(), Some(100), SetMode::OnlyIfAbsent, 10),
            SetOutcome::Written
        );
        assert_eq!(
            s.set(b"k".to_vec(), b"v2".to_vec(), None, SetMode::OnlyIfAbsent, 50),
            SetOutcome::SkippedCondition
        );
        assert_eq!(s.get(b"k", 109), Some(b"v1".as_slice()));
        // Expires at t=110
        assert_eq!(s.get(b"k", 110), None);
        assert_eq!(s.used_bytes(), 0);

        assert_eq!(s.incr_by(b"cnt", 1, 200).unwrap().0, 1);
        assert_eq!(s.incr_by(b"cnt", 41, 200).unwrap().0, 42);
        assert_eq!(s.incr_by(b"cnt", -2, 200).unwrap().0, 40);
    }
}
