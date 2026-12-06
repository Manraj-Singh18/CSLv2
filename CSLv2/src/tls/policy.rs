use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group::{X25519,
    X25519MLKEM768,
    SECP384R1,
    SECP256R1,
};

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
            vec![X25519MLKEM768,X25519,SECP384R1,SECP256R1]
        }
        KXPOLICY::NoPQ => {
            vec![X25519,SECP384R1,SECP256R1]
        }
    }
}