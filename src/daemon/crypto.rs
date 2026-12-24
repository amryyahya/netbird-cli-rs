//! WireGuard keys and the NaCl box that protects Management and Signal messages.

use base64::{engine::general_purpose::STANDARD, Engine};
use crypto_box::{aead::Aead, SalsaBox};
use prost::Message;
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};

const NONCE_LEN: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key(pub [u8; 32]);

impl Key {
    pub fn parse(text: &str) -> Option<Key> {
        STANDARD.decode(text).ok()?.try_into().ok().map(Key)
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&STANDARD.encode(self.0))
    }
}

/// Private keys have this type too, so debug output never shows the value.
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// Generates a private key, clamped like the ones the official client stores.
pub fn generate_private_key() -> Key {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    Key(key)
}

pub fn public_key(secret: &StaticSecret) -> Key {
    Key(PublicKey::from(secret).to_bytes())
}

/// An authenticated channel between this device and one remote key.
pub struct SealedChannel(SalsaBox);

impl SealedChannel {
    /// Returns None for a low-order remote key: the shared key would be public knowledge.
    pub fn new(secret: &StaticSecret, remote: Key) -> Option<Self> {
        if !secret
            .diffie_hellman(&PublicKey::from(remote.0))
            .was_contributory()
        {
            return None;
        }
        Some(Self(SalsaBox::new(
            &crypto_box::PublicKey::from(remote.0),
            &crypto_box::SecretKey::from(secret.to_bytes()),
        )))
    }

    pub fn seal(&self, message: &impl Message) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let mut out = nonce.to_vec();
        out.extend(
            self.0
                .encrypt(&nonce.into(), message.encode_to_vec().as_slice())
                .expect("encrypting into memory cannot fail"),
        );
        out
    }

    pub fn open<M: Message + Default>(&self, body: &[u8]) -> Result<M, &'static str> {
        let (nonce, sealed) = body
            .split_at_checked(NONCE_LEN)
            .ok_or("message is too short")?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at the nonce length");
        let plain = self
            .0
            .decrypt(&nonce.into(), sealed)
            .map_err(|_| "message authentication failed")?;
        M::decode(plain.as_slice()).map_err(|_| "message is malformed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_messages_open_only_for_their_recipient() {
        let [a, b, c] = [0; 3].map(|_| StaticSecret::from(generate_private_key().0));
        let sealed = SealedChannel::new(&a, public_key(&b))
            .unwrap()
            .seal(&"hello".to_string());
        let open = |to: &StaticSecret, body: &[u8]| {
            SealedChannel::new(to, public_key(&a))
                .unwrap()
                .open::<String>(body)
        };
        assert_eq!(open(&b, &sealed).unwrap(), "hello");
        assert!(open(&c, &sealed).is_err());
        assert!(open(&b, &sealed[..10]).is_err());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&b, &tampered).is_err());
    }

    #[test]
    fn low_order_keys_are_refused() {
        let secret = StaticSecret::from(generate_private_key().0);
        assert!(SealedChannel::new(&secret, Key([0; 32])).is_none());
    }
}
