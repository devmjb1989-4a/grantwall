use crate::canonical::Principal;
use crate::policy::{GrantScope, ResourceTypeId, RouteId};
use dashmap::DashMap;
use moka::sync::Cache;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Fixed 16-byte BLAKE3-keyed grant identifier (zero heap allocation on hot path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GrantKey(pub [u8; 16]);

/// Fixed 16-byte grant metadata -> 32 bytes total per cached grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantEntry {
    pub expires_at_unix: u64,
    pub source_route: RouteId,
    pub flags: u16,
    pub _reserved: u16,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn scope_id_for_principal(scope: GrantScope, principal: &Principal) -> String {
    match scope {
        GrantScope::User => format!("{}:{}", principal.tenant_id, principal.user_id),
        GrantScope::Tenant => principal.tenant_id.clone(),
        GrantScope::Global => "*".to_string(),
    }
}

pub fn derive_grant_key(
    master_key: &[u8; 32],
    scope: GrantScope,
    scope_id: &str,
    epoch: u64,
    resource_type: ResourceTypeId,
    canonical_id: &str,
) -> GrantKey {
    let mut hasher = blake3::Hasher::new_keyed(master_key);
    hasher.update(&[scope.tag()]);
    hasher.update(&(scope_id.len() as u32).to_le_bytes());
    hasher.update(scope_id.as_bytes());
    hasher.update(&epoch.to_le_bytes());
    hasher.update(&resource_type.0.to_le_bytes());
    hasher.update(canonical_id.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    GrantKey(out)
}

pub trait GrantStore: Send + Sync {
    fn get_epoch(&self, scope: GrantScope, scope_id: &str) -> u64;
    fn bump_epoch(&self, scope: GrantScope, scope_id: &str) -> u64;

    #[allow(clippy::too_many_arguments)]
    fn grant(
        &self,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        canonical_id: &str,
        source_route: RouteId,
        ttl: Duration,
        flags: u16,
    );

    fn verify(
        &self,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        canonical_id: &str,
    ) -> Option<GrantEntry>;

    fn entry_count(&self) -> u64;
}

/// Lock-free TinyLFU in-memory GrantStore backed by Moka + O(1) epoch revocation table.
pub struct MokaGrantStore {
    master_key: [u8; 32],
    cache: Cache<GrantKey, GrantEntry>,
    epochs: DashMap<(GrantScope, String), AtomicU64>,
}

impl MokaGrantStore {
    pub fn new(master_key: [u8; 32], max_capacity: u64, default_ttl: Duration) -> Self {
        let cache = Cache::builder()
            .max_capacity(max_capacity)
            .time_to_live(default_ttl)
            .build();
        Self {
            master_key,
            cache,
            epochs: DashMap::new(),
        }
    }
}

impl GrantStore for MokaGrantStore {
    fn get_epoch(&self, scope: GrantScope, scope_id: &str) -> u64 {
        self.epochs
            .get(&(scope, scope_id.to_string()))
            .map(|e| e.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    fn bump_epoch(&self, scope: GrantScope, scope_id: &str) -> u64 {
        let entry = self
            .epochs
            .entry((scope, scope_id.to_string()))
            .or_insert_with(|| AtomicU64::new(0));
        entry.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn grant(
        &self,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        canonical_id: &str,
        source_route: RouteId,
        ttl: Duration,
        flags: u16,
    ) {
        if scope == GrantScope::Global {
            return;
        }
        let scope_id = scope_id_for_principal(scope, principal);
        let epoch = self.get_epoch(scope, &scope_id);
        let key = derive_grant_key(
            &self.master_key,
            scope,
            &scope_id,
            epoch,
            resource_type,
            canonical_id,
        );
        let now = now_unix_secs();
        let entry = GrantEntry {
            expires_at_unix: now.saturating_add(ttl.as_secs()),
            source_route,
            flags,
            _reserved: 0,
        };
        self.cache.insert(key, entry);
    }

    fn verify(
        &self,
        scope: GrantScope,
        principal: &Principal,
        resource_type: ResourceTypeId,
        canonical_id: &str,
    ) -> Option<GrantEntry> {
        if scope == GrantScope::Global {
            return Some(GrantEntry {
                expires_at_unix: u64::MAX,
                source_route: RouteId(0),
                flags: 0,
                _reserved: 0,
            });
        }
        let scope_id = scope_id_for_principal(scope, principal);
        let epoch = self.get_epoch(scope, &scope_id);
        let key = derive_grant_key(
            &self.master_key,
            scope,
            &scope_id,
            epoch,
            resource_type,
            canonical_id,
        );
        let entry = self.cache.get(&key)?;
        if entry.expires_at_unix < now_unix_secs() {
            return None;
        }
        Some(entry)
    }

    fn entry_count(&self) -> u64 {
        self.cache.run_pending_tasks();
        self.cache.entry_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_isolation_and_o1_epoch_revocation() {
        let store = MokaGrantStore::new([9u8; 32], 10_000, Duration::from_secs(600));
        let alice = Principal {
            user_id: "alice".into(),
            tenant_id: "acme".into(),
            role: "member".into(),
        };
        let bob_same_org = Principal {
            user_id: "bob".into(),
            tenant_id: "acme".into(),
            role: "member".into(),
        };
        let eve_other_org = Principal {
            user_id: "eve".into(),
            tenant_id: "evilcorp".into(),
            role: "member".into(),
        };

        // User-scoped grant: only Alice can use it
        store.grant(
            GrantScope::User,
            &alice,
            ResourceTypeId(1),
            "note_1",
            RouteId(1),
            Duration::from_secs(60),
            1,
        );
        assert!(store
            .verify(GrantScope::User, &alice, ResourceTypeId(1), "note_1")
            .is_some());
        assert!(store
            .verify(GrantScope::User, &bob_same_org, ResourceTypeId(1), "note_1")
            .is_none());

        // Tenant-scoped grant: Alice & Bob share it; Eve cannot access it
        store.grant(
            GrantScope::Tenant,
            &alice,
            ResourceTypeId(2),
            "proj_42",
            RouteId(2),
            Duration::from_secs(60),
            1,
        );
        assert!(store
            .verify(
                GrantScope::Tenant,
                &bob_same_org,
                ResourceTypeId(2),
                "proj_42"
            )
            .is_some());
        assert!(store
            .verify(
                GrantScope::Tenant,
                &eve_other_org,
                ResourceTypeId(2),
                "proj_42"
            )
            .is_none());

        // O(1) instant revocation: bump Alice's user epoch
        let scope_id = scope_id_for_principal(GrantScope::User, &alice);
        store.bump_epoch(GrantScope::User, &scope_id);
        assert!(store
            .verify(GrantScope::User, &alice, ResourceTypeId(1), "note_1")
            .is_none());
    }
}
