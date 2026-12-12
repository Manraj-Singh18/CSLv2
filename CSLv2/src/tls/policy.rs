use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group::{X25519,
    X25519MLKEM768,
    SECP384R1,
    SECP256R1,
};
use rustls::ClientConnection;

#[derive(Debug)]
pub enum NegotiatedKX{
    Hybrid,
    Classical,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KXPOLICY {
    PqOnly,
    PqPreferred,
    NoPQ,
} 

impl Default for KXPOLICY {
    fn default() -> Self {
        KXPOLICY::PqPreferred
    }
}

pub fn client_policy(policy:KXPOLICY) -> Vec<&'static dyn SupportedKxGroup> {
    match policy {
        KXPOLICY::PqOnly =>{
            vec![X25519MLKEM768]
        }
        KXPOLICY::PqPreferred => {
            vec![X25519,X25519MLKEM768,SECP384R1,SECP256R1]
        }
        KXPOLICY::NoPQ => {
            vec![X25519,SECP384R1,SECP256R1]
        }
    }
}

pub fn negotiated_group(connection: &ClientConnection) -> NegotiatedKX {
    let key_exchage = connection
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    match key_exchage.as_deref() {
    Some("X25519MLKEM768") => NegotiatedKX::Hybrid,
    Some("X25519") | Some("SECP384R1") | Some("SECP256R1") => {
        NegotiatedKX::Classical
    }
    _ => NegotiatedKX::Unknown,
}
    
}