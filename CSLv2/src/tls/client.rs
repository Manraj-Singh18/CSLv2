
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::tls::host_state::HostStateStore;
use crate::tls::{host_state, policy};
use crate::tls::policy::KXPOLICY::{NoPQ, PqOnly};
use crate::transport::tcp;
use crate::identity::trust_store;

use rustls::{
    ClientConfig,
    ClientConnection,
    pki_types::ServerName,
};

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
        println!("Before complete_io");

        let result = connection.complete_io(&mut stream);

        println!("After complete_io: {:?}", result);

        result?;
    }

    println!("Handshake completed");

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

    {
        let mut store_guard = store.lock().unwrap();
        store_guard.record_handshake_result(host, negotiated_group);
    }

    println!("Baseline: handshake completed");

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
    println!("pq_only(): building hybrid-only config");

    let config = client_config(PqOnly)?;

    println!("pq_only(): starting TCP/TLS connection");

    let result = connect_and_handshake(host, port, config);

    println!("pq_only(): connect_and_handshake returned");

    result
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
    let config = client_config(NoPQ)?;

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
    (
        ClientConnection,
        TcpStream,
        JoinHandle<()>,
    ),
    Box<dyn std::error::Error>,
> {
    // Establish the foreground baseline connection.
    println!("Starting foreground baseline");

    let (connection, stream) =
        baseline(host, port, Arc::clone(&store))?;

    println!("Foreground baseline completed");

    let probe_host = host.to_owned();
    let probe_store = Arc::clone(&store);

    // Start the hybrid-only probe in the background.
    let handle = thread::spawn(move || {
        println!("Background probe thread started");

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
                    println!(
                        "Hybrid probe failed for {probe_host}: {error}"
                    );
                }
            }
        }
    });

    // Return the foreground connection and background thread handle.
    Ok((connection, stream, handle))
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
    (
        ClientConnection,
        TcpStream,
        Option<JoinHandle<()>>,
    ),
    Box<dyn std::error::Error>,
> {
    match user_policy {
        policy::KXPOLICY::PqPreferred => {
            let state = {
                let store_guard = store.lock().unwrap();

                store_guard
                    .get_state(host)
                    .map(|record| record.state)
            };

            match state {
                Some(host_state::HostState::HybridSeen) => {
                    let (connection, stream) = pq_only(host, port)?;

                    Ok((connection, stream, None))
                }

                Some(host_state::HostState::ClassicalSeen) => {
                    let (connection, stream, handle) =
                        classical_with_hybrid_probe(host, port, store)?;

                    Ok((connection, stream, Some(handle)))
                }

                Some(host_state::HostState::Unknown) | None => {
                    let (connection, stream) =
                        baseline(host, port, store)?;

                    Ok((connection, stream, None))
                }
            }
        }

        policy::KXPOLICY::PqOnly => {
            let (connection, stream) = pq_only(host, port)?;

            Ok((connection, stream, None))
        }

        policy::KXPOLICY::NoPQ => {
            let (connection, stream) = classical_only(host, port)?;

            Ok((connection, stream, None))
        }
    }
}
