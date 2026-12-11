
use std::net::TcpStream;
use std::sync::{Arc,Mutex};
use crate::tls::host_state::HostStateStore;
use std::thread;


use crate::tls::{host_state, policy};
use crate::transport::tcp;

use rustls::{
    ClientConfig,
    ClientConnection,
    pki_types::ServerName,
};

use crate::identity::trust_store;

// --------------------------------------------------
// TLS client configuration
// --------------------------------------------------

pub fn client_config(
    user_policy: policy::KXPOLICY,
) -> Result<ClientConfig, rustls::Error> {
    let roots = trust_store::create_root_store()?;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();

    // Configure supported KX groups according to policy.
    provider.kx_groups = policy::client_policy(user_policy);

    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(config)
}

// --------------------------------------------------
// Common TLS handshake implementation
// --------------------------------------------------

pub fn connect_and_handshake(
    host: &str,
    port: u16,
    config: ClientConfig,
) -> Result<
    (ClientConnection, TcpStream),
    Box<dyn std::error::Error>,
> {
    let client = Arc::new(config);

    let mut stream = tcp::make_connection(host, port)?;

    let server_name = ServerName::try_from(host.to_owned())?;

    let mut connection = ClientConnection::new(client, server_name)?;

    while connection.is_handshaking() {
        connection.complete_io(&mut stream)?;
    }

    Ok((connection, stream))
}

// --------------------------------------------------
// Baseline handshake: PQ preferred
// --------------------------------------------------

pub fn baseline(
    host: &str,
    port: u16,
    store: Arc<Mutex<HostStateStore>>,
) -> Result<
    (ClientConnection, TcpStream),
    Box<dyn std::error::Error>,
> {
    let config = client_config(policy::KXPOLICY::PqPreferred)?;

    let (connection, stream) =
        connect_and_handshake(host, port, config)?;

    let negotiated_group = policy::negotiated_group(&connection);
    let mut store_guard = store.lock().unwrap();
    store_guard.record_handshake_result(host, negotiated_group);

    Ok((connection, stream))
}

// --------------------------------------------------
// PQ-only handshake: hybrid mandatory
// --------------------------------------------------

pub fn pq_only(
    host: &str,
    port: u16,
) -> Result<
    (ClientConnection, TcpStream),
    Box<dyn std::error::Error>,
> {
    let config = client_config(policy::KXPOLICY::PqOnly)?;

    connect_and_handshake(host, port, config)
}

// --------------------------------------------------
// Classical-only handshake
// --------------------------------------------------

pub fn classical_only(
    host: &str,
    port: u16,
) -> Result<
    (ClientConnection, TcpStream),
    Box<dyn std::error::Error>,
> {
    let config = client_config(policy::KXPOLICY::NoPQ)?;

    connect_and_handshake(host, port, config)
}
// --------------------------------------------------
// Probe from classical to hybrid
// --------------------------------------------------

pub fn classical_with_hybrid_probe(
    host: &str,
    port: u16,
    store: Arc<Mutex<HostStateStore>>,
) -> Result<
    (ClientConnection, TcpStream),
    Box<dyn std::error::Error>,
> {
    // Establish the baseline connection.
    let (connection, stream) =
        baseline(host, port, Arc::clone(&store))?;

    // Own the hostname for the background thread.
    let probe_host = host.to_owned();
    let probe_store = Arc::clone(&store);

    thread::spawn(move || {
        let state = {
            let store_guard = probe_store.lock().unwrap();

            store_guard
                .get_state(&probe_host)
                .map(|record| record.state)
        };

        if state == Some(host_state::HostState::ClassicalSeen) {
            match pq_only(&probe_host, port) {
                Ok((_probe_connection, _probe_stream)) => {
                    let mut store_guard = probe_store.lock().unwrap();
                    store_guard.record_hybrid(&probe_host);
                    println!("Hybrid probe succeeded for {probe_host}");
                }

                Err(error) => {
                    println!("Hybrid probe failed for {probe_host}: {error}");
                }
            }
        }
    });

    // Return the original connection immediately.
    Ok((connection, stream))
}


// --------------------------------------------------
// High-level connection entry point
// --------------------------------------------------

pub fn connect(
    host: &str,
    port: u16,
    user_policy: policy::KXPOLICY,
    store: Arc<Mutex<HostStateStore>>,
) -> Result<
    (ClientConnection, TcpStream),
    Box<dyn std::error::Error>,
> {
    match user_policy {
        policy::KXPOLICY::PqPreferred => {
            let state = {
            let store_guard = store.lock().unwrap();
            store_guard.get_state(host).map(|record| record.state)
            };
            match state {
                Some(state) => match state {
                    host_state::HostState::HybridSeen => {
                        pq_only(host, port)
                    }
                    host_state::HostState::ClassicalSeen => {
                        classical_with_hybrid_probe(host,port,store)
                    }
                    host_state::HostState::Unknown => {
                        baseline(host, port, store)
                    }
                },
                None => baseline(host, port, store),
            }
        }

        policy::KXPOLICY::PqOnly => {
            pq_only(host, port)
        }

        policy::KXPOLICY::NoPQ => {
            classical_only(host, port)
        }
    }
}