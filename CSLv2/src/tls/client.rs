use std::net::TcpStream;
use std::sync::Arc;
use crate::tls::policy;
use crate::transport::tcp;
use rustls::{
    ClientConfig,
    ClientConnection,
    RootCertStore,
    pki_types::ServerName,
    crypto::SupportedKxGroup,
};
use rustls::crypto::aws_lc_rs::kx_group::{X25519,
    X25519MLKEM768,
    SECP384R1,
    SECP256R1,
};

use crate::identity::trust_store;

pub fn client_config(policy:policy::KXPOLICY) -> Result<rustls::ClientConfig,rustls::Error>{
    // Creates a root store populated with Mozilla root CAs
    let roots = trust_store::create_root_store();

    // Selects awc_lc_rs as cryptographic provider
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let order = policy::client_policy(policy);
    provider.kx_groups= order;

    // Creates a client config
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();

    Ok(config)
}

pub fn connect_and_handshake(
    host: &str,
    port: u16,
    policy: policy::KXPOLICY,
) -> Result<
    (ClientConnection, TcpStream),
    Box<dyn std::error::Error>
> {
    // Flow: Create client -> make tcp connection -> make client connection (TLS) -> handshake;
    let client = Arc::new(client_config(policy)?);
    let mut stream = tcp::make_connection(host,port)?;
    let server_name = ServerName::try_from(host.to_owned())?;
    let mut connection = ClientConnection::new(client,server_name)?;

    while connection.is_handshaking() {
    connection.complete_io(&mut stream)?;
}
    Ok((connection,stream))

}