//! Session-scoped access to composite master keys split between memory and the OS keyring.
//!
//! After a crash, a masked `session-master-key:` entry can remain indefinitely.
//! We accept this residue and do not scan the keyring at startup. The missing
//! process share makes it unusable, and saving for the same vault replaces it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use mykeepass_core::SecretStore;
use mykeepass_kdbx::key::CompositeKeyMaterial;
use rand::{RngCore as _, rngs::OsRng};
use zeroize::Zeroizing;

pub(crate) struct SessionKeys {
    store: Arc<dyn SecretStore>,
    keyring_io: Mutex<()>,
    // The keyring and process each hold one share. Dropping the process share
    // revokes access even if deletion fails or the process exits unexpectedly.
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    generation: u64,
    available: bool,
    shares: HashMap<String, CompositeKeyMaterial>,
}

impl SessionKeys {
    pub(crate) fn new(store: Arc<dyn SecretStore>) -> Self {
        Self {
            store,
            keyring_io: Mutex::default(),
            state: Mutex::default(),
        }
    }

    pub(crate) fn enable(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.available = true;
        }
    }

    pub(crate) fn generation(&self) -> Option<u64> {
        let state = self.state.lock().ok()?;
        state.available.then_some(state.generation)
    }

    pub(crate) fn has_key(&self, id: &str) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.available && state.shares.contains_key(id))
    }

    pub(crate) fn get(&self, id: &str, generation: u64) -> Option<CompositeKeyMaterial> {
        let _keyring = self.keyring_io.lock().ok()?;
        {
            let state = self.state.lock().ok()?;
            if !state.available || state.generation != generation || !state.shares.contains_key(id)
            {
                return None;
            }
        }
        let stored = self.store.get_secret(&keyring_entry(id)).ok().flatten();
        let mut state = self.state.lock().ok()?;
        if !state.available || state.generation != generation {
            return None;
        }
        // Never retain a copy of the process share across blocking keyring I/O.
        let mut material = state.shares.get(id)?.clone();
        let Some(stored) = stored.filter(|bytes| bytes.len() == material.len()) else {
            // Stop offering automatic unlock when the other share is unavailable.
            state.shares.remove(id);
            return None;
        };
        for (byte, mask) in material.iter_mut().zip(stored.iter()) {
            *byte ^= mask;
        }
        Some(material)
    }

    pub(crate) fn save(&self, id: &str, key: CompositeKeyMaterial, generation: u64) {
        let Ok(_keyring) = self.keyring_io.lock() else {
            return;
        };
        let mut share = Zeroizing::new([0u8; 32]);
        if OsRng.try_fill_bytes(&mut *share).is_err() {
            return;
        }
        let mut stored = key;
        for (byte, mask) in stored.iter_mut().zip(share.iter()) {
            *byte ^= mask;
        }
        let entry = keyring_entry(id);
        if self.generation() != Some(generation) || self.store.set_secret(&entry, &*stored).is_err()
        {
            return;
        }
        if let Ok(mut state) = self.state.lock()
            && state.available
            && state.generation == generation
        {
            state.shares.insert(id.to_owned(), share);
            return;
        }
        let _ = self.store.delete_secret(&entry);
    }

    pub(crate) fn revoke(&self, os_locked: bool) -> Vec<String> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        if os_locked {
            state.available = false;
        }
        state.generation = state.generation.wrapping_add(1);
        state.shares.drain().map(|(id, _)| id).collect()
    }

    pub(crate) fn delete(&self, ids: Vec<String>) {
        let Ok(_keyring) = self.keyring_io.lock() else {
            return;
        };
        for id in ids {
            if self
                .state
                .lock()
                .is_ok_and(|state| !state.shares.contains_key(&id))
            {
                let _ = self.store.delete_secret(&keyring_entry(&id));
            }
        }
    }

    pub(crate) fn forget(&self, id: &str) {
        let Ok(_keyring) = self.keyring_io.lock() else {
            return;
        };
        if let Ok(mut state) = self.state.lock()
            && state.shares.remove(id).is_some()
        {
            drop(state);
            let _ = self.store.delete_secret(&keyring_entry(id));
        }
    }
}

fn keyring_entry(id: &str) -> String {
    format!("session-master-key:{id}")
}
