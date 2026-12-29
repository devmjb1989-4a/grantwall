use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IdShape {
    Uuid,
    PrefixedOpaque,
    OpaqueHighEntropy,
    Integer,
    CapToken,
}

const NEGATIVE_FIELD_NAMES: &[&str] = &[
    "count",
    "total",
    "page",
    "per_page",
    "limit",
    "offset",
    "size",
    "status",
    "http_status",
    "version",
    "amount",
    "price",
    "cost",
    "balance",
    "qty",
    "quantity",
    "port",
    "year",
    "month",
    "day",
    "age",
    "score",
    "rank",
    "priority",
    "retries",
    "ttl",
    "expires_in",
    "error",
    "message",
    "name",
    "title",
    "description",
    "email",
    "role",
    "currency",
    "country",
    "timezone",
    "created_at",
    "updated_at",
    "deleted_at",
    "timestamp",
];

pub fn is_negative_field_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    NEGATIVE_FIELD_NAMES.contains(&lower.as_str())
        || lower.ends_with("_count")
        || lower.ends_with("_total")
        || lower.ends_with("_at")
        || lower.ends_with("_ms")
        || lower.ends_with("_cents")
}

pub fn has_positive_field_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "id"
        || lower == "id_"
        || lower.ends_with("_id")
        || key.ends_with("Id")
        || key.ends_with("ID")
        || matches!(
            lower.as_str(),
            "bid" | "uid" | "oid" | "pid" | "cid" | "aid" | "tid"
        )
        || lower == "uuid"
        || lower.ends_with("_uuid")
        || lower == "key"
        || lower.ends_with("_key")
        || lower == "slug"
        || lower == "ref"
        || lower.ends_with("_ref")
}

/// Classifies whether a string value looks like an object identifier.
pub fn classify_id_shape(s: &str) -> Option<IdShape> {
    if s.is_empty() || s.len() > 128 || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    if s.starts_with("cap1_") && s.len() >= 20 {
        return Some(IdShape::CapToken);
    }

    if is_uuid(s) {
        return Some(IdShape::Uuid);
    }

    if s.bytes().all(|b| b.is_ascii_digit()) {
        if s.len() <= 20 {
            return Some(IdShape::Integer);
        }
        return None;
    }

    // Stripe / modern SaaS prefixed IDs: `inv_a8f91c2b`, `proj_01J...`, `ord-9981`
    if let Some((prefix, rest)) = s.split_once('_') {
        if (2..=12).contains(&prefix.len())
            && prefix.bytes().all(|b| b.is_ascii_lowercase())
            && rest.len() >= 4
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && rest.bytes().any(|b| b.is_ascii_digit())
        {
            return Some(IdShape::PrefixedOpaque);
        }
    }

    // High-entropy opaque tokens (ULID, nanoid, hex, base64url)
    if (12..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        let has_digit = s.bytes().any(|b| b.is_ascii_digit());
        let has_alpha = s.bytes().any(|b| b.is_ascii_alphabetic());
        if has_digit && has_alpha && shannon_entropy(s) >= 3.0 {
            return Some(IdShape::OpaqueHighEntropy);
        }
    }

    None
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let b = s.as_bytes();
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_id_shapes_and_field_helpers() {
        assert_eq!(
            classify_id_shape("550e8400-e29b-41d4-a716-446655440000"),
            Some(IdShape::Uuid)
        );
        assert_eq!(
            classify_id_shape("inv_9f8a1234"),
            Some(IdShape::PrefixedOpaque)
        );
        assert_eq!(classify_id_shape("98412"), Some(IdShape::Integer));
        assert!(has_positive_field_name("invoice_id"));
        assert!(has_positive_field_name("id_"));
        assert!(is_negative_field_name("total_count"));
        assert!(is_negative_field_name("amount"));
    }
}
