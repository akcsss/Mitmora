//! A bounded cache of issued certificates.
//!
//! Behaviour ported from mitmproxy `certs.py` `CertStore` (v12.2.3, MIT): at most 100 issued
//! certificates are kept and the oldest is dropped first. Wildcard lookups and user-supplied
//! certificates (`--certs`) are not supported yet.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use rustls::sign::CertifiedKey;

use crate::authority::CertificateAuthority;
use crate::error::Error;
use crate::leaf_spec::LeafSpec;

/// Number of issued certificates kept (mitmproxy `STORE_CAP`).
const CAPACITY: usize = 100;

/// Issues certificates on demand and caches them by [`LeafSpec`].
#[derive(Debug)]
pub struct CertStore {
    authority: CertificateAuthority,
    cache: Mutex<Cache>,
}

#[derive(Debug, Default)]
struct Cache {
    entries: HashMap<LeafSpec, Arc<CertifiedKey>>,
    /// Insertion order, oldest first.
    order: VecDeque<LeafSpec>,
}

impl CertStore {
    /// Creates an empty store issuing with `authority`.
    pub fn new(authority: CertificateAuthority) -> Self {
        Self {
            authority,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// The certificate authority.
    pub fn authority(&self) -> &CertificateAuthority {
        &self.authority
    }

    /// Returns the cached certificate for `spec`, issuing it first if needed.
    pub fn certificate(&self, spec: &LeafSpec) -> Result<Arc<CertifiedKey>, Error> {
        if let Some(cached) = self.lock().entries.get(spec) {
            return Ok(Arc::clone(cached));
        }
        // Sign outside the lock; a concurrent duplicate is harmless and simply replaced.
        let issued = self.authority.issue(spec)?;
        let mut cache = self.lock();
        if cache
            .entries
            .insert(spec.clone(), Arc::clone(&issued))
            .is_none()
        {
            cache.order.push_back(spec.clone());
        }
        while cache.order.len() > CAPACITY {
            if let Some(oldest) = cache.order.pop_front() {
                cache.entries.remove(&oldest);
            }
        }
        Ok(issued)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Cache> {
        // Every mutation completes before the guard is dropped, so poisoning cannot leave the
        // cache inconsistent.
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leaf_spec::AltName;

    fn spec(host: &str) -> LeafSpec {
        LeafSpec {
            common_name: Some(host.into()),
            alt_names: vec![AltName::from_host(host)],
            organization: None,
        }
    }

    #[test]
    fn certificates_are_cached_per_spec() {
        let store = CertStore::new(CertificateAuthority::generate("test").unwrap());
        let first = store.certificate(&spec("a.mitmora")).unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &store.certificate(&spec("a.mitmora")).unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &store.certificate(&spec("b.mitmora")).unwrap()
        ));
    }

    #[test]
    fn oldest_certificates_are_evicted_beyond_capacity() {
        let store = CertStore::new(CertificateAuthority::generate("test").unwrap());
        let first = store.certificate(&spec("host0.mitmora")).unwrap();
        for index in 1..=CAPACITY {
            store
                .certificate(&spec(&format!("host{index}.mitmora")))
                .unwrap();
        }
        assert_eq!(store.lock().entries.len(), CAPACITY);
        assert!(!Arc::ptr_eq(
            &first,
            &store.certificate(&spec("host0.mitmora")).unwrap()
        ));
    }
}
