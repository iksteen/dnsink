//! Connection limits shared by the stream transports: a cap on all
//! connections and one per client address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub struct ConnectionLimiter {
    total: Arc<Semaphore>,
    per_client: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_client: usize,
}

/// Held for the life of a connection.
pub struct ConnectionPermit {
    _total: OwnedSemaphorePermit,
    per_client: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl ConnectionLimiter {
    pub fn new(max_total: usize, max_per_client: usize) -> ConnectionLimiter {
        ConnectionLimiter {
            total: Arc::new(Semaphore::new(max_total.max(1))),
            per_client: Arc::default(),
            max_per_client: max_per_client.max(1),
        }
    }

    /// A permit for one more connection from `ip`, if within both limits.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<ConnectionPermit> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        let mut map = self.per_client.lock().expect("connection table lock");
        let count = map.entry(ip).or_insert(0);
        if *count >= self.max_per_client {
            return None;
        }
        *count += 1;
        Some(ConnectionPermit {
            _total: total,
            per_client: self.per_client.clone(),
            ip,
        })
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut map = self.per_client.lock().expect("connection table lock");
        if let Some(count) = map.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let l = ConnectionLimiter::new(3, 2);
        let a: IpAddr = "192.168.1.1".parse().unwrap();
        let b: IpAddr = "192.168.1.2".parse().unwrap();
        let a1 = l.try_acquire(a).unwrap();
        let _a2 = l.try_acquire(a).unwrap();
        assert!(l.try_acquire(a).is_none(), "per client");
        let _b1 = l.try_acquire(b).unwrap();
        assert!(l.try_acquire(b).is_none(), "total");
        drop(a1);
        assert!(l.try_acquire(b).is_some(), "released");
        assert!(l.per_client.lock().unwrap().len() <= 2);
    }
}
