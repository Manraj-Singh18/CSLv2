use std::collections::HashMap;
use std::time::SystemTime;

use crate::tls::policy;

pub struct HostRecord {
    pub state: HostState,
    pub last_updated: SystemTime,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostState{
    Unknown,
    HybridSeen,
    ClassicalSeen,
}

pub struct HostStateStore{
    hosts: HashMap<String,HostRecord>,
}
impl HostStateStore{
    pub fn new()->Self{
        let store = HostStateStore{
            hosts: HashMap::new(),
        };
        store
    }
    pub fn get_state(&self, host: &str)-> Option<&HostRecord>{
        self.hosts.get(host)
    }
    pub fn record_hybrid(&mut self, host: &str){
        let server_state = HostRecord{
            state: HostState::HybridSeen,
            last_updated: SystemTime::now(),
        };
        self.hosts.insert(host.to_owned(), server_state);
    }
    pub fn record_classical(&mut self, host: &str){
        // check the previous state of the server
        let prev_state = match self.hosts.get(host) {
            Some(server_host) => server_host.state,
            None => HostState::Unknown,
        };
        match prev_state{
            HostState::HybridSeen => self.record_hybrid(host),
            _ => {
                let server_state = HostRecord{
                    state: HostState::ClassicalSeen,
                    last_updated: SystemTime::now(),
            };
                self.hosts.insert(host.to_owned(), server_state);
            }
        }
    }

    pub fn record_handshake_result(
        &mut self,
        host: &str,
        kx: policy::NegotiatedKX,
    ){
        match kx {
            policy::NegotiatedKX::Hybrid => self.record_hybrid(host),
            policy::NegotiatedKX::Classical => self.record_classical(host),
            policy::NegotiatedKX::Unknown => {}
        }

    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_state_cannot_be_downgraded() {
        let mut store = HostStateStore::new();

        store.record_hybrid("example.com");
        store.record_classical("example.com");

        assert_eq!(
            store.get_state("example.com").unwrap().state,
            HostState::HybridSeen
        );
    }

    #[test]
fn unknown_to_classical() {
    let mut store = HostStateStore::new();

    store.record_classical("example.com");

    assert_eq!(
        store.get_state("example.com").unwrap().state,
        HostState::ClassicalSeen
    );
}

#[test]
fn classical_to_hybrid() {
    let mut store = HostStateStore::new();

    store.record_classical("example.com");
    store.record_hybrid("example.com");

    assert_eq!(
        store.get_state("example.com").unwrap().state,
        HostState::HybridSeen
    );
}

#[test]
fn unknown_to_hybrid() {
    let mut store = HostStateStore::new();

    store.record_hybrid("example.com");

    assert_eq!(
        store.get_state("example.com").unwrap().state,
        HostState::HybridSeen
    );
}
}