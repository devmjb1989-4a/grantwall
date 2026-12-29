use crate::canonical::Principal;
use crate::grant_store::{now_unix_secs, scope_id_for_principal};
use crate::policy::{GrantScope, ResourceTypeId};
use aes_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256SivAead, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use thiserror::Error;

const CAP_PREFIX: &str = "cap1_";
const EPOCH_WINDOW_SECS: u64 = 86_400; // 24-hour deterministic key rotation epoch

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CapabilityError {
    #[error("missing capability prefix")]
    NotACapability,
    #[error("invalid capability encoding")]
    InvalidEncoding,
    #[error("capability verification failed (wrong principal, scope, resource, or tampered)")]
    VerificationFailed,
}

/// Stateless, deterministic AES-256-SIV wire capability codec.
///
/// Deterministic encryption within a `(scope, scope_id, resource_type, day_epoch)` guarantees
/// that identical backend object IDs always rewrite to the exact same wire token for a given
/// caller while making cross-principal guessing or tampering infeasible.
#[derive(Clone)]
pub struct CapabilityCodec {
    master_key: [u8; 32],
}

impl CapabilityCodec {
    pub fn new(master_key: [u8; 32]) -> Self {
        Self { master_key }
    }

    pub fn current_day_epoch() -> u32 {
        (now_unix_secs() / EPOCH_WINDOW_SECS) as u32
    }

    fn derive_siv_cipher(&self, day_epoch: u32) -> Aes256SivAead {
        // AES-256-SIV requires a 64-byte key; derive deterministically via BLAKE3 XOF.
        let mut hasher = blake3::Hasher::new_keyed(&self.master_key);
        hasher.update(b"grantwall-aes256-siv-v1");
        hasher.update(&day_epoch.to_le_bytes());
        let mut key_bytes = [0u8; 64];
        hasher.finalize_xof().fill(&mut key_bytes);
        Aes256SivAead::new_from_slice(&key_bytes).expect("64-byte AES-256-SIV key")
    }

    fn build_aad(
        day_epoch: u32,
        scope: GrantScope,
        scope_id: &str,
        resource_type: ResourceTypeId,
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(16 + scope_id.len());
        aad.extend_from_slice(&day_epoch.to_le_bytes());
        aad.push(scope.tag());
        aad.extend_from_slice(&resource_type.0.to_le_bytes());
        aad.extend_from_slice(scope_id.as_bytes());
        aad
    }

    fn deterministic_nonce(
        &self,
        day_epoch: u32,
        scope: GrantScope,
        scope_id: &str,
        resource_type: ResourceTypeId,
    ) -> [u8; 16] {
        // SIV is misuse-resistant and deterministic for fixed nonce + AAD; deriving a scope-bound
        // 16-byte nonce ensures two distinct principals never share a nonce even on identical IDs.
        let mut hasher = blake3::Hasher::new_keyed(&self.master_key);
        hasher.update(b"grantwall-siv-nonce-v1");
        hasher.update(&day_epoch.to_le_bytes());
        hasher.update(&[scope.tag()]);
        hasher.update(&resource_type.0.to_le_bytes());
        hasher.update(scope_id.as_bytes());
        let mut nonce = [0u8; 16];
        hasher.finalize_xof().fill(&mut nonce);
        nonce
    }

    pub fn encode(
        &self,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        raw_id: &str,
    ) -> String {
        self.encode_at_epoch(
            Self::current_day_epoch(),
            scope,
            principal,
            resource_type,
            raw_id,
        )
    }

    pub fn encode_at_epoch(
        &self,
        day_epoch: u32,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        raw_id: &str,
    ) -> String {
        let scope_id = scope_id_for_principal(scope, principal);
        let cipher = self.derive_siv_cipher(day_epoch);
        let aad = Self::build_aad(day_epoch, scope, &scope_id, resource_type);
        let nonce_bytes = self.deterministic_nonce(day_epoch, scope, &scope_id, resource_type);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: raw_id.as_bytes(),
                    aad: &aad,
                },
            )
            .expect("AES-256-SIV encrypt");
        format!("{CAP_PREFIX}{}", URL_SAFE_NO_PAD.encode(ciphertext))
    }

    /// Decodes a wire capability token using a 2-day sliding epoch window (`today` and `yesterday`).
    pub fn decode(
        &self,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        wire_token: &str,
    ) -> Result<String, CapabilityError> {
        let today = Self::current_day_epoch();
        self.decode_at_epoch(today, scope, principal, resource_type, wire_token)
            .or_else(|_| {
                if today > 0 {
                    self.decode_at_epoch(today - 1, scope, principal, resource_type, wire_token)
                } else {
                    Err(CapabilityError::VerificationFailed)
                }
            })
    }

    pub fn decode_at_epoch(
        &self,
        day_epoch: u32,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        wire_token: &str,
    ) -> Result<String, CapabilityError> {
        let b64 = wire_token
            .strip_prefix(CAP_PREFIX)
            .ok_or(CapabilityError::NotACapability)?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| CapabilityError::InvalidEncoding)?;

        let scope_id = scope_id_for_principal(scope, principal);
        let cipher = self.derive_siv_cipher(day_epoch);
        let aad = Self::build_aad(day_epoch, scope, &scope_id, resource_type);
        let nonce_bytes = self.deterministic_nonce(day_epoch, scope, &scope_id, resource_type);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CapabilityError::VerificationFailed)?;

        String::from_utf8(plaintext).map_err(|_| CapabilityError::VerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_within_scope_and_unforgeable_across_principals() {
        let codec = CapabilityCodec::new([42u8; 32]);
        let alice = Principal {
            user_id: "alice".into(),
            tenant_id: "acme".into(),
            role: "member".into(),
        };
        let bob = Principal {
            user_id: "bob".into(),
            tenant_id: "evilcorp".into(),
            role: "member".into(),
        };

        let t1 = codec.encode(GrantScope::User, &alice, ResourceTypeId(1), "inv_999");
        let t2 = codec.encode(GrantScope::User, &alice, ResourceTypeId(1), "inv_999");
        assert_eq!(t1, t2, "must be deterministic across repeated calls");

        let decoded = codec
            .decode(GrantScope::User, &alice, ResourceTypeId(1), &t1)
            .unwrap();
        assert_eq!(decoded, "inv_999");

        // Bob cannot use Alice's token
        assert_eq!(
            codec
                .decode(GrantScope::User, &bob, ResourceTypeId(1), &t1)
                .unwrap_err(),
            CapabilityError::VerificationFailed
        );

        // Wrong resource type cannot reuse the token
        assert_eq!(
            codec
                .decode(GrantScope::User, &alice, ResourceTypeId(99), &t1)
                .unwrap_err(),
            CapabilityError::VerificationFailed
        );
    }
}
