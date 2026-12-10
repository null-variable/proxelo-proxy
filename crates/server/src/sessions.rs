//! nginx ssl_session_cache shared:NAME: sessions resumable by ID, kept in a
//! cache every listener and stream naming it shares and that outlives
//! snapshots. OpenSSL's own cache stays off for those contexts; sessions
//! are stored and found through its callbacks, as DER.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use openssl::ssl::{SslContextBuilder, SslSession, SslSessionCacheMode};

/// Sessions by ID, oldest dropped first when full.
pub(crate) struct Cache {
    size: usize,
    entries: HashMap<Vec<u8>, (Vec<u8>, Instant)>,
    order: VecDeque<Vec<u8>>,
}

impl Cache {
    fn get(&mut self, id: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (der, until) = self.entries.get(id)?;
        if *until > now {
            return Some(der.clone());
        }
        self.remove(id);
        None
    }

    fn put(&mut self, id: Vec<u8>, der: Vec<u8>, until: Instant) {
        if self.entries.insert(id.clone(), (der, until)).is_some() {
            self.order.retain(|k| *k != id);
        }
        self.order.push_back(id);
        while self.order.len() > self.size {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
    }

    fn remove(&mut self, id: &[u8]) {
        if self.entries.remove(id).is_some() {
            self.order.retain(|k| k != id);
        }
    }
}

type Caches = HashMap<Box<str>, Arc<Mutex<Cache>>>;

static CACHES: LazyLock<Mutex<Caches>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The cache `name`, created or resized to `size`.
fn cache(name: &str, size: u32) -> Arc<Mutex<Cache>> {
    let mut all = CACHES.lock().unwrap_or_else(|e| e.into_inner());
    let c = all.entry(name.into()).or_insert_with(|| {
        Arc::new(Mutex::new(Cache {
            size: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }))
    });
    c.lock().unwrap_or_else(|e| e.into_inner()).size = size as usize;
    Arc::clone(c)
}

/// Makes `b` keep its sessions in the shared cache `name` of `size`
/// sessions, for `timeout`. `tickets`: the context issues session tickets.
pub(crate) fn share(
    b: &mut SslContextBuilder,
    name: &str,
    size: u32,
    timeout: Duration,
    tickets: bool,
) {
    let c = cache(name, size);
    b.set_session_cache_mode(SslSessionCacheMode::SERVER | SslSessionCacheMode::NO_INTERNAL);
    let store = Arc::clone(&c);
    b.set_new_session_callback(move |ssl, session| {
        // As nginx: OpenSSL reports TLSv1.3 sessions even when a ticket
        // resumes them, so with tickets on those are not cached.
        if tickets && ssl.version2() == Some(openssl::ssl::SslVersion::TLS1_3) {
            return;
        }
        let Ok(der) = session.to_der() else { return };
        let id = session.id().to_vec();
        store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(id, der, Instant::now() + timeout);
    });
    let gone = Arc::clone(&c);
    b.set_remove_session_callback(move |_, session| {
        gone.lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session.id());
    });
    proxelo_ossl::set_get_session_callback(b, move |id| {
        let der = c
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id, Instant::now())?;
        SslSession::from_der(&der).ok()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_evicts_oldest_and_expired() {
        let mut c = Cache {
            size: 2,
            entries: HashMap::new(),
            order: VecDeque::new(),
        };
        let now = Instant::now();
        let later = now + Duration::from_secs(10);
        c.put(b"a".to_vec(), b"A".to_vec(), later);
        c.put(b"b".to_vec(), b"B".to_vec(), later);
        c.put(b"a".to_vec(), b"A2".to_vec(), later);
        c.put(b"c".to_vec(), b"C".to_vec(), later);
        assert_eq!(c.get(b"b", now), None);
        assert_eq!(c.get(b"a", now).as_deref(), Some(&b"A2"[..]));
        assert_eq!(c.get(b"c", later), None);
        c.remove(b"a");
        assert!(c.entries.is_empty() && c.order.is_empty());
    }
}
