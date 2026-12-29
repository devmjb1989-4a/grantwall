use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("duplicate JSON object key: {0}")]
    DuplicateJsonKey(String),
    #[error("invalid JSON body: {0}")]
    InvalidJson(String),
    #[error("invalid or forged bearer token")]
    InvalidToken,
}

/// Caller identity pinned by the host MCP gateway (or verified locally in tests/dev).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Principal {
    pub user_id: String,
    pub tenant_id: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Identity {
    Anonymous,
    Authenticated(Principal),
}

impl Identity {
    pub fn principal(&self) -> Option<&Principal> {
        match self {
            Identity::Anonymous => None,
            Identity::Authenticated(p) => Some(p),
        }
    }
}

/// Local-dev / test-only BLAKE3-HMAC bearer token authority (`b64(json).b64(mac)`).
///
/// In production plugin deployments, the host MCP gateway (Envoy/Agent Router, `agentgateway`,
/// Obot, ContextForge) performs OIDC/JWT signature verification and passes verified principal
/// headers (`x-verified-user`, `x-verified-tenant`, `x-verified-role`) into `grantwall`.
#[derive(Clone)]
pub struct TokenAuthority {
    key: [u8; 32],
}

impl TokenAuthority {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn mint(&self, principal: &Principal) -> String {
        let payload = serde_json::to_vec(principal).expect("principal serialization");
        let mac = blake3::keyed_hash(&self.key, &payload);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&payload),
            URL_SAFE_NO_PAD.encode(mac.as_bytes())
        )
    }

    pub fn verify_bearer(&self, auth_header: Option<&str>) -> Result<Identity, CanonicalError> {
        let Some(raw) = auth_header else {
            return Ok(Identity::Anonymous);
        };
        let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) else {
            return Err(CanonicalError::InvalidToken);
        };
        if token.is_empty() {
            return Err(CanonicalError::InvalidToken);
        }
        self.verify_raw_token(token).map(Identity::Authenticated)
    }

    pub fn verify_raw_token(&self, token: &str) -> Result<Principal, CanonicalError> {
        let Some((payload_b64, mac_b64)) = token.split_once('.') else {
            return Err(CanonicalError::InvalidToken);
        };
        let payload = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| CanonicalError::InvalidToken)?;
        let sig = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .map_err(|_| CanonicalError::InvalidToken)?;
        let expected = blake3::keyed_hash(&self.key, &payload);
        if sig.len() != 32 || expected.as_bytes() != sig.as_slice() {
            return Err(CanonicalError::InvalidToken);
        }
        serde_json::from_slice(&payload).map_err(|_| CanonicalError::InvalidToken)
    }
}

/// Parses JSON while strictly rejecting any object with duplicate keys.
pub fn parse_json_no_duplicate_keys(bytes: &[u8]) -> Result<Value, CanonicalError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = UniqueJsonSeed.deserialize(&mut de).map_err(|e| {
        let msg = e.to_string();
        if let Some(rest) = msg.strip_prefix("DUPLICATE_KEY:") {
            let key = rest.split(" at line ").next().unwrap_or(rest);
            CanonicalError::DuplicateJsonKey(key.to_string())
        } else {
            CanonicalError::InvalidJson(msg)
        }
    })?;
    de.end()
        .map_err(|e| CanonicalError::InvalidJson(e.to_string()))?;
    Ok(val)
}

struct UniqueJsonSeed;

impl<'de> DeserializeSeed<'de> for UniqueJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

struct UniqueJsonVisitor;

impl<'de> Visitor<'de> for UniqueJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite float"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(UniqueJsonSeed)? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut obj = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!("DUPLICATE_KEY:{key}")));
            }
            let val = map.next_value_seed(UniqueJsonSeed)?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_json_keys() {
        let dup = br#"{"order_id": 1, "order_id": 2}"#;
        assert_eq!(
            parse_json_no_duplicate_keys(dup).unwrap_err(),
            CanonicalError::DuplicateJsonKey("order_id".into())
        );
        let nested_dup = br#"{"a": {"x": 1, "x": 2}}"#;
        assert_eq!(
            parse_json_no_duplicate_keys(nested_dup).unwrap_err(),
            CanonicalError::DuplicateJsonKey("x".into())
        );
        let ok = br#"{"a": {"x": 1}, "b": [{"x": 2}]}"#;
        assert!(parse_json_no_duplicate_keys(ok).is_ok());
    }

    #[test]
    fn verifies_and_rejects_forged_tokens() {
        let auth = TokenAuthority::new([7u8; 32]);
        let p = Principal {
            user_id: "u1".into(),
            tenant_id: "t1".into(),
            role: "member".into(),
        };
        let tok = auth.mint(&p);
        let id = auth.verify_bearer(Some(&format!("Bearer {tok}"))).unwrap();
        assert_eq!(id, Identity::Authenticated(p));
        assert_eq!(
            auth.verify_bearer(Some(&format!("Bearer {tok}x")))
                .unwrap_err(),
            CanonicalError::InvalidToken
        );
    }
}
