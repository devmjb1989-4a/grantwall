use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResourceTypeId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GrantScope {
    /// Bound strictly to (tenant_id, user_id)
    User,
    /// Bound to tenant_id (allows intra-org sharing, blocks cross-tenant access)
    Tenant,
    /// Public/global catalog object — exempt from provenance enforcement
    Global,
}

impl GrantScope {
    pub fn tag(self) -> u8 {
        match self {
            GrantScope::User => 1,
            GrantScope::Tenant => 2,
            GrantScope::Global => 3,
        }
    }
}

pub const FLAG_READ: u16 = 0x0001;
pub const FLAG_CREATED_BY_CALLER: u16 = 0x0002;
pub const FLAG_WRITE_APPROVED: u16 = 0x0004;
pub const FLAG_DESTRUCTIVE_APPROVED: u16 = 0x0008;
