//! Shared WireGuard X25519 key generation for WARP and other VPN providers.
use base64::{engine::general_purpose::STANDARD, Engine};
use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

pub fn generate_keypair() -> (String, String) {
    let private = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&private);
    (STANDARD.encode(private.to_bytes()), STANDARD.encode(public.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keypair_matches_x25519() {
        let (private, public) = generate_keypair();
        let raw: [u8; 32] = STANDARD.decode(private).unwrap().try_into().unwrap();
        let private = StaticSecret::from(raw);
        assert_eq!(STANDARD.encode(PublicKey::from(&private).as_bytes()), public);
    }
}
