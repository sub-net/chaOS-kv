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

    /// Single-lookup read: returns `None` if absent, `Some(Ok(val))` if live, or `Some(Err(()))` if expired.
    #[inline]
    pub fn get_checked(&self, key: &[u8], now_ms: u64) -> Option<Result<&[u8], ()>> {
        match self.entries.get(key) {
            None => None,
            Some(e) if is_expired(e, now_ms) => Some(Err(())),
            Some(e) => Some(Ok(e.value.as_slice())),
        }
    }

    #[inline]
    pub fn get(&mut self, key: &[u8], now_ms: u64) -> Option<&[u8]> {
        let expired = match self.entries.get(key) {
            Some(e) if !is_expired(e, now_ms) => false,
            Some(_) => true,
            None => return None,
        };
        if expired {
            self.remove_raw(key);
            return None;
        }
        self.entries.get(key).map(|e| e.value.as_slice())
    }

    pub fn exists(&mut self, key: &[u8], now_ms: u64) -> bool {
        self.purge_if_expired(key, now_ms)
    }

    /// Insert or overwrite `key` from borrowed slices, reusing existing buffer capacity on update.
    pub fn set_slice(
        &mut self,
        key: &[u8],
        value: &[u8],
        ttl_ms: Option<u64>,
        mode: SetMode,
        now_ms: u64,
    ) -> SetOutcome {
        let expires_at_ms = ttl_ms.map(|ms| now_ms.saturating_add(ms));
        if let Some(entry) = self.entries.get_mut(key) {
            let live = !is_expired(entry, now_ms);
            match mode {
                SetMode::OnlyIfAbsent if live => return SetOutcome::SkippedCondition,
                SetMode::OnlyIfExists if !live => {
                    self.remove_raw(key);
                    return SetOutcome::SkippedCondition;
                }
                _ => {}
            }
            let old_len = entry.value.len();
            entry.value.clear();
            entry.value.extend_from_slice(value);
            entry.expires_at_ms = expires_at_ms;
            self.used_bytes = self
                .used_bytes
                .saturating_sub(old_len)
                .saturating_add(value.len());
            return SetOutcome::Written;
        }

        if mode == SetMode::OnlyIfExists {
            return SetOutcome::SkippedCondition;
        }
        let added = key.len().saturating_add(value.len());
        self.entries.insert(
            key.to_vec(),
            Entry {
                value: value.to_vec(),
                expires_at_ms,
            },
        );
        self.used_bytes = self.used_bytes.saturating_add(added);
        SetOutcome::Written
    }

    pub fn set(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
        mode: SetMode,
        now_ms: u64,
    ) -> SetOutcome {
        let expires_at_ms = ttl_ms.map(|ms| now_ms.saturating_add(ms));
        if let Some(entry) = self.entries.get_mut(key.as_slice()) {
            let live = !is_expired(entry, now_ms);
            match mode {
                SetMode::OnlyIfAbsent if live => return SetOutcome::SkippedCondition,
                SetMode::OnlyIfExists if !live => {
                    self.remove_raw(key.as_slice());
                    return SetOutcome::SkippedCondition;
                }
                _ => {}
            }
            let old_len = entry.value.len();
            let new_len = value.len();
            entry.value = value;
            entry.expires_at_ms = expires_at_ms;
            self.used_bytes = self
                .used_bytes
                .saturating_sub(old_len)
                .saturating_add(new_len);
            return SetOutcome::Written;
        }

        if mode == SetMode::OnlyIfExists {
            return SetOutcome::SkippedCondition;
        }
        let added = key.len().saturating_add(value.len());
        self.entries.insert(
            key,
            Entry {
                value,
                expires_at_ms,
            },
        );
        self.used_bytes = self.used_bytes.saturating_add(added);
        SetOutcome::Written
    }

    pub fn del(&mut self, key: &[u8], now_ms: u64) -> bool {
        if let Some(old) = self.entries.remove(key) {
            self.used_bytes = self
                .used_bytes
                .saturating_sub(key.len().saturating_add(old.value.len()));
            !is_expired(&old, now_ms)
        } else {
            false
        }
    }

    pub fn expire(&mut self, key: &[u8], ttl_ms: u64, now_ms: u64) -> bool {
        if let Some(entry) = self.entries.get_mut(key) {
            if is_expired(entry, now_ms) {
                self.remove_raw(key);
                return false;
            }
            if ttl_ms == 0 {
                self.remove_raw(key);
                return true;
            }
            entry.expires_at_ms = Some(now_ms.saturating_add(ttl_ms));
            true
        } else {
            false
        }
    }

    /// Return remaining TTL in milliseconds: `Some(Some(rem))` if expiring,
    /// `Some(None)` if persistent (`-1`), `None` if key missing (`-2`).
    pub fn pttl(&mut self, key: &[u8], now_ms: u64) -> Option<Option<u64>> {
        let (expired, rem) = match self.entries.get(key) {
            Some(e) if is_expired(e, now_ms) => (true, None),
            Some(e) => (false, Some(e.expires_at_ms.map(|dl| dl.saturating_sub(now_ms)))),
            None => return None,
        };
        if expired {
            self.remove_raw(key);
            None
        } else {
            rem
        }
    }

    /// Increment integer value by `delta` (creating key `"0"` if absent).
    pub fn incr_by(&mut self, key: &[u8], delta: i64, now_ms: u64) -> Result<(i64, Vec<u8>, Option<u64>), ()> {
        let mut num_buf = [0u8; 24];
        if let Some(entry) = self.entries.get_mut(key) {
            let (cur, rem_ttl) = if is_expired(entry, now_ms) {
                (0i64, None)
            } else {
                let s = core::str::from_utf8(&entry.value).map_err(|_| ())?;
                let parsed = s.trim().parse::<i64>().map_err(|_| ())?;
                let rem = entry.expires_at_ms.map(|dl| dl.saturating_sub(now_ms));
                (parsed, rem)
            };
            let next = cur.checked_add(delta).ok_or(())?;
            let encoded = format_i64_stack(next, &mut num_buf);
            let old_len = entry.value.len();
            entry.value.clear();
            entry.value.extend_from_slice(encoded);
            entry.expires_at_ms = rem_ttl.map(|ms| now_ms.saturating_add(ms));
            self.used_bytes = self
                .used_bytes
                .saturating_sub(old_len)
                .saturating_add(encoded.len());
            return Ok((next, encoded.to_vec(), rem_ttl));
        }

        let next = delta;
        let encoded = format_i64_stack(next, &mut num_buf);
        let val_vec = encoded.to_vec();
        let added = key.len().saturating_add(val_vec.len());
        self.entries.insert(
            key.to_vec(),
            Entry {
                value: val_vec.clone(),
                expires_at_ms: None,
            },
        );
        self.used_bytes = self.used_bytes.saturating_add(added);
        Ok((next, val_vec, None))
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

#[inline]
fn format_i64_stack(n: i64, buf: &mut [u8; 24]) -> &[u8] {
    let neg = n < 0;
    let mut u = n.unsigned_abs();
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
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
