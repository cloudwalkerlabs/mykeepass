//! Bounded, sequential, generation-bound keyfile uploads.
use std::{collections::HashMap, time::Duration};
use zeroize::Zeroizing;

pub(crate) const TRANSFER_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryError {
    Invalid,
}

pub(crate) struct Transfer {
    pub generation: u64,
    pub declared: usize,
    pub data: Zeroizing<Vec<u8>>,
    pub finished: bool,
    pub created: Duration,
    pub touched: Duration,
}
impl Transfer {
    pub fn expired(&self, now: Duration) -> bool {
        now.saturating_sub(self.created) >= Duration::from_secs(120)
            || now.saturating_sub(self.touched) >= Duration::from_secs(30)
    }
}
#[derive(Default)]
pub(crate) struct Transfers(pub HashMap<String, Transfer>);
impl Transfers {
    pub fn expire(&mut self, now: Duration) {
        self.0.retain(|_, t| !t.expired(now));
    }
    pub fn begin(
        &mut self,
        generation: u64,
        bytes: usize,
        now: Duration,
    ) -> Result<String, BinaryError> {
        self.expire(now);
        if bytes > TRANSFER_BYTES || self.0.len() >= 2 {
            return Err(BinaryError::Invalid);
        }
        let id = crate::engine::token("t");
        self.0.insert(
            id.clone(),
            Transfer {
                generation,
                declared: bytes,
                data: Zeroizing::new(Vec::new()),
                finished: false,
                created: now,
                touched: now,
            },
        );
        Ok(id)
    }
    pub fn write(
        &mut self,
        id: &str,
        generation: u64,
        offset: u64,
        bytes: &[u8],
        now: Duration,
    ) -> Result<u64, BinaryError> {
        self.expire(now);
        let valid = self.0.get(id).is_some_and(|t| {
            t.generation == generation
                && !t.finished
                && offset == t.data.len() as u64
                && bytes.len() <= CHUNK_BYTES
                && !bytes.is_empty()
                && t.data
                    .len()
                    .checked_add(bytes.len())
                    .is_some_and(|n| n <= t.declared)
        });
        if !valid {
            self.0.remove(id);
            return Err(BinaryError::Invalid);
        }
        let t = self.0.get_mut(id).ok_or(BinaryError::Invalid)?;
        // Reserve the declared capacity once so reallocations cannot leave old
        // copies of keyfile bytes in freed allocations. Limits precede allocation.
        if t.data.capacity() == 0 {
            t.data.reserve_exact(t.declared);
        }
        t.data.extend_from_slice(bytes);
        t.touched = now;
        Ok(t.data.len() as u64)
    }
    pub fn finish(
        &mut self,
        id: &str,
        generation: u64,
        now: Duration,
    ) -> Result<usize, BinaryError> {
        self.expire(now);
        let valid = self
            .0
            .get(id)
            .is_some_and(|t| t.generation == generation && t.data.len() == t.declared);
        if !valid {
            self.0.remove(id);
            return Err(BinaryError::Invalid);
        }
        let t = self.0.get_mut(id).ok_or(BinaryError::Invalid)?;
        t.finished = true;
        t.touched = now;
        Ok(t.declared)
    }
    pub fn consume(
        &mut self,
        id: &str,
        generation: u64,
        now: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, BinaryError> {
        self.expire(now);
        let t = self.0.remove(id).ok_or(BinaryError::Invalid)?;
        if t.generation != generation || !t.finished {
            return Err(BinaryError::Invalid);
        }
        Ok(t.data)
    }
}
