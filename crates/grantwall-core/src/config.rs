use crate::mcp::{
    ActionTier, McpAliasMode, McpEnforceMode, McpFirewallConfig, McpToolOverride, ToolTrust,
};
use crate::policy::GrantScope;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyConfigError {
    #[error("failed to read policy file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid YAML policy: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("unsupported policy version {0} (expected 1)")]
    UnsupportedVersion(u32),
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlEnforceMode {
    Enforce,
    Shadow,
    Observe,
}

impl From<YamlEnforceMode> for McpEnforceMode {
    fn from(v: YamlEnforceMode) -> Self {
        match v {
            YamlEnforceMode::Enforce => McpEnforceMode::Enforce,
            YamlEnforceMode::Shadow => McpEnforceMode::Shadow,
            YamlEnforceMode::Observe => McpEnforceMode::Observe,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlAliasMode {
    #[serde(alias = "session_short")]
    Short,
    #[serde(alias = "stateless_siv", alias = "cap1")]
    Siv,
    #[serde(alias = "none")]
    Off,
}

impl From<YamlAliasMode> for McpAliasMode {
    fn from(v: YamlAliasMode) -> Self {
        match v {
            YamlAliasMode::Short => McpAliasMode::SessionShort,
            YamlAliasMode::Siv => McpAliasMode::StatelessSiv,
            YamlAliasMode::Off => McpAliasMode::Off,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlScope {
    User,
    Tenant,
    Global,
}

impl From<YamlScope> for GrantScope {
    fn from(v: YamlScope) -> Self {
        match v {
            YamlScope::User => GrantScope::User,
            YamlScope::Tenant => GrantScope::Tenant,
            YamlScope::Global => GrantScope::Global,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlToolTrust {
    #[serde(alias = "trusted_producer")]
    Trusted,
    #[serde(alias = "untrusted_content")]
    Untrusted,
    Neutral,
}

impl From<YamlToolTrust> for ToolTrust {
    fn from(v: YamlToolTrust) -> Self {
        match v {
            YamlToolTrust::Trusted => ToolTrust::TrustedProducer,
            YamlToolTrust::Untrusted => ToolTrust::UntrustedContent,
            YamlToolTrust::Neutral => ToolTrust::Neutral,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlActionTier {
    Read,
    Write,
    Destructive,
}

impl From<YamlActionTier> for ActionTier {
    fn from(v: YamlActionTier) -> Self {
        match v {
            YamlActionTier::Read => ActionTier::Read,
            YamlActionTier::Write => ActionTier::Write,
            YamlActionTier::Destructive => ActionTier::Destructive,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicyYaml {
    pub trust: Option<YamlToolTrust>,
    pub action_tier: Option<YamlActionTier>,
    pub scope: Option<YamlScope>,
    pub resource_label: Option<String>,
    #[serde(default)]
    pub id_arg_pointers: Vec<String>,
    #[serde(default)]
    pub id_output_pointers: Vec<String>,
}

/// Declarative YAML policy configuration (`grantwall.yaml`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpPolicyFile {
    pub version: Option<u32>,
    mode: Option<YamlEnforceMode>,
    alias_mode: Option<YamlAliasMode>,
    default_scope: Option<YamlScope>,
    grant_ttl_secs: Option<u64>,
    allow_write_from_read: Option<bool>,
    require_capability_alias: Option<bool>,
    strict_structured_ids: Option<bool>,
    #[serde(default)]
    pub untrusted_tools: Vec<String>,
    #[serde(default)]
    pub trusted_producers: Vec<String>,
    #[serde(default)]
    pub tools: HashMap<String, ToolPolicyYaml>,
}

impl McpPolicyFile {
    pub fn from_yaml_str(yaml: &str) -> Result<Self, PolicyConfigError> {
        let parsed: Self = serde_yaml_ng::from_str(yaml)?;
        if let Some(v) = parsed.version {
            if v != 1 {
                return Err(PolicyConfigError::UnsupportedVersion(v));
            }
        }
        Ok(parsed)
    }

    pub fn from_yaml_file(path: impl AsRef<Path>) -> Result<Self, PolicyConfigError> {
        let path_ref = path.as_ref();
        let raw = std::fs::read_to_string(path_ref).map_err(|source| PolicyConfigError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
        Self::from_yaml_str(&raw)
    }

    pub fn into_firewall_config(self) -> McpFirewallConfig {
        let mut cfg = McpFirewallConfig::default();

        if let Some(mode) = self.mode {
            cfg.mode = mode.into();
        }
        if let Some(alias_mode) = self.alias_mode {
            cfg.alias_mode = alias_mode.into();
        }
        if let Some(default_scope) = self.default_scope {
            cfg.default_scope = default_scope.into();
        }
        if let Some(ttl) = self.grant_ttl_secs {
            cfg.grant_ttl_secs = ttl;
        }
        if let Some(v) = self.allow_write_from_read {
            cfg.allow_write_from_read = v;
        }
        if let Some(v) = self.require_capability_alias {
            cfg.require_capability_alias = v;
        }
        if let Some(v) = self.strict_structured_ids {
            cfg.strict_structured_ids = v;
        }

        for tool in self.untrusted_tools {
            let trimmed = tool.trim();
            if !trimmed.is_empty() {
                cfg.tool_overrides
                    .entry(trimmed.to_string())
                    .or_default()
                    .trust = Some(ToolTrust::UntrustedContent);
            }
        }

        for tool in self.trusted_producers {
            let trimmed = tool.trim();
            if !trimmed.is_empty() {
                cfg.tool_overrides
                    .entry(trimmed.to_string())
                    .or_default()
                    .trust = Some(ToolTrust::TrustedProducer);
            }
        }

        for (tool_name, spec) in self.tools {
            let entry = cfg.tool_overrides.entry(tool_name).or_default();
            if let Some(t) = spec.trust {
                entry.trust = Some(t.into());
            }
            if let Some(a) = spec.action_tier {
                entry.action_tier = Some(a.into());
            }
            if let Some(s) = spec.scope {
                entry.scope = Some(s.into());
            }
            if let Some(lbl) = spec.resource_label {
                entry.resource_label = Some(lbl);
            }
            if !spec.id_arg_pointers.is_empty() {
                entry.id_arg_pointers = spec.id_arg_pointers;
            }
            if !spec.id_output_pointers.is_empty() {
                entry.id_output_pointers = spec.id_output_pointers;
            }
        }

        cfg
    }
}

impl McpFirewallConfig {
    pub fn from_yaml_str(yaml: &str) -> Result<Self, PolicyConfigError> {
        Ok(McpPolicyFile::from_yaml_str(yaml)?.into_firewall_config())
    }

    pub fn from_yaml_file(path: impl AsRef<Path>) -> Result<Self, PolicyConfigError> {
        Ok(McpPolicyFile::from_yaml_file(path)?.into_firewall_config())
    }
}

/// Convenience helper for merging `McpToolOverride` entries programmatically.
pub fn merge_tool_override(dst: &mut McpToolOverride, src: McpToolOverride) {
    if src.trust.is_some() {
        dst.trust = src.trust;
    }
    if src.action_tier.is_some() {
        dst.action_tier = src.action_tier;
    }
    if src.scope.is_some() {
        dst.scope = src.scope;
    }
    if src.resource_label.is_some() {
        dst.resource_label = src.resource_label;
    }
    if !src.id_arg_pointers.is_empty() {
        dst.id_arg_pointers = src.id_arg_pointers;
    }
    if !src.id_output_pointers.is_empty() {
        dst.id_output_pointers = src.id_output_pointers;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_policy_with_pointers_and_overrides() {
        let yaml = r#"
version: 1
mode: shadow
alias_mode: siv
default_scope: tenant
grant_ttl_secs: 1800
allow_write_from_read: true
require_capability_alias: true
strict_structured_ids: true
untrusted_tools:
  - read_inbox
trusted_producers:
  - get_iban
tools:
  send_money:
    trust: trusted
    action_tier: write
    scope: user
    resource_label: account
    id_arg_pointers:
      - /recipient
  billing_list_accounts:
    id_output_pointers:
      - /items/*/iban
"#;
        let cfg = McpFirewallConfig::from_yaml_str(yaml).expect("valid yaml policy");
        assert_eq!(cfg.mode, McpEnforceMode::Shadow);
        assert_eq!(cfg.alias_mode, McpAliasMode::StatelessSiv);
        assert_eq!(cfg.default_scope, GrantScope::Tenant);
        assert_eq!(cfg.grant_ttl_secs, 1800);
        assert!(cfg.allow_write_from_read);
        assert!(cfg.require_capability_alias);
        assert!(cfg.strict_structured_ids);

        assert_eq!(
            cfg.tool_overrides["read_inbox"].trust,
            Some(ToolTrust::UntrustedContent)
        );
        assert_eq!(
            cfg.tool_overrides["get_iban"].trust,
            Some(ToolTrust::TrustedProducer)
        );

        let send_money = &cfg.tool_overrides["send_money"];
        assert_eq!(send_money.trust, Some(ToolTrust::TrustedProducer));
        assert_eq!(send_money.action_tier, Some(ActionTier::Write));
        assert_eq!(send_money.scope, Some(GrantScope::User));
        assert_eq!(send_money.resource_label.as_deref(), Some("account"));
        assert_eq!(send_money.id_arg_pointers, vec!["/recipient"]);

        let list_acct = &cfg.tool_overrides["billing_list_accounts"];
        assert_eq!(list_acct.id_output_pointers, vec!["/items/*/iban"]);
    }

    #[test]
    fn rejects_unknown_yaml_fields_and_unsupported_version() {
        let bad_field = "unknown_key: true\n";
        assert!(matches!(
            McpFirewallConfig::from_yaml_str(bad_field),
            Err(PolicyConfigError::Yaml(_))
        ));

        let bad_version = "version: 99\n";
        assert!(matches!(
            McpFirewallConfig::from_yaml_str(bad_version),
            Err(PolicyConfigError::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn parses_repo_example_yaml() {
        let example = include_str!("../../../grantwall.example.yaml");
        let cfg = McpFirewallConfig::from_yaml_str(example).expect("example yaml must parse");
        assert_eq!(cfg.mode, McpEnforceMode::Enforce);
        assert_eq!(cfg.alias_mode, McpAliasMode::SessionShort);
        assert!(cfg.tool_overrides.contains_key("send_money"));
        assert!(cfg.tool_overrides.contains_key("list_beneficiaries"));
    }
}
