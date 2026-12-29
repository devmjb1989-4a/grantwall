use grantwall::{run_mcp_stdio_child, spawn_proxy_server, ProxyState};
use grantwall_core::{
    McpAliasMode, McpEnforceMode, McpFirewall, McpFirewallConfig, McpToolOverride, Principal,
    TokenAuthority, ToolTrust,
};
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

fn parse_bool(val: &str) -> bool {
    matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).map(|v| parse_bool(&v)).unwrap_or(false)
}

fn apply_env_overrides(cfg: &mut McpFirewallConfig) {
    if let Ok(mode) = std::env::var("MCP_MODE") {
        cfg.mode = match mode.to_ascii_lowercase().as_str() {
            "shadow" => McpEnforceMode::Shadow,
            "observe" => McpEnforceMode::Observe,
            _ => McpEnforceMode::Enforce,
        };
    }

    if let Ok(alias) = std::env::var("MCP_ALIAS_MODE") {
        cfg.alias_mode = match alias.to_ascii_lowercase().as_str() {
            "off" | "none" => McpAliasMode::Off,
            "siv" | "cap1" => McpAliasMode::StatelessSiv,
            _ => McpAliasMode::SessionShort,
        };
    }

    if let Ok(v) = std::env::var("MCP_ALLOW_WRITE_FROM_READ") {
        cfg.allow_write_from_read = parse_bool(&v);
    }
    if let Ok(v) = std::env::var("MCP_STRICT_STRUCTURED_IDS") {
        cfg.strict_structured_ids = parse_bool(&v);
    }
    if let Ok(v) = std::env::var("MCP_REQUIRE_ALIAS") {
        cfg.require_capability_alias = parse_bool(&v);
    }

    if let Ok(untrusted_csv) = std::env::var("MCP_UNTRUSTED_TOOLS") {
        for tool in untrusted_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cfg.tool_overrides
                .entry(tool.to_string())
                .and_modify(|ov| ov.trust = Some(ToolTrust::UntrustedContent))
                .or_insert_with(|| McpToolOverride {
                    trust: Some(ToolTrust::UntrustedContent),
                    ..Default::default()
                });
        }
    }
}

fn extract_config_arg(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut config_path: Option<String> = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 1usize;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            after_double_dash = true;
            rest.push(arg.clone());
            i += 1;
            continue;
        }
        if !after_double_dash {
            if let Some(val) = arg.strip_prefix("--config=") {
                config_path = Some(val.to_string());
                i += 1;
                continue;
            }
            if arg == "--config" || arg == "-c" {
                if let Some(next) = args.get(i + 1) {
                    config_path = Some(next.clone());
                    i += 2;
                    continue;
                } else {
                    eprintln!("Error: {arg} requires a path to grantwall.yaml");
                    std::process::exit(2);
                }
            }
        }
        rest.push(arg.clone());
        i += 1;
    }
    (config_path, rest)
}

fn init_tracing() {
    let filter = EnvFilter::from_default_env().add_directive("info".parse().unwrap());
    let json_logs = std::env::var("GRANTWALL_LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false);

    if json_logs {
        tracing_subscriber::fmt()
            .json()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .init();
    }
}

fn derive_key_32(context: &str, material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, material)
}

fn read_os_random_32() -> std::io::Result<[u8; 32]> {
    use std::io::Read;
    let mut buf = [0u8; 32];
    let mut file = std::fs::File::open("/dev/urandom")?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn load_or_generate_key(env_vars: &[&str], context: &str, label: &str) -> [u8; 32] {
    for var in env_vars {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return derive_key_32(context, trimmed.as_bytes());
            }
        }
    }

    match read_os_random_32() {
        Ok(key) => {
            tracing::info!(
                "generated ephemeral {label} from /dev/urandom (set {} for deterministic keys across restarts)",
                env_vars[0]
            );
            key
        }
        Err(e) => {
            tracing::error!(
                "failed to read /dev/urandom for {label} and {} is unset: {e}",
                env_vars[0]
            );
            std::process::exit(2);
        }
    }
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let (cli_config, positional) = extract_config_arg(&raw_args);

    // Always log to stderr so `mcp-stdio` keeps stdout strictly reserved for JSON-RPC 2.0 frames.
    init_tracing();

    let policy_path = cli_config.or_else(|| {
        std::env::var("GRANTWALL_POLICY_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let mut mcp_config = if let Some(path) = &policy_path {
        match McpFirewallConfig::from_yaml_file(path) {
            Ok(cfg) => {
                tracing::info!("loaded grantwall policy from {path}");
                cfg
            }
            Err(e) => {
                tracing::error!("failed to load policy file `{path}`: {e}");
                std::process::exit(2);
            }
        }
    } else {
        McpFirewallConfig::default()
    };
    apply_env_overrides(&mut mcp_config);

    let master_key = load_or_generate_key(
        &["GRANTWALL_MASTER_KEY", "MASTER_KEY"],
        "grantwall master key v1",
        "master key",
    );

    // Subcommand: `grantwall [--config grantwall.yaml] mcp-stdio -- <command> [args...]`
    if positional.first().map(String::as_str) == Some("mcp-stdio") {
        let cmd_start = if positional.get(1).map(String::as_str) == Some("--") {
            2
        } else {
            1
        };
        let Some(command) = positional.get(cmd_start) else {
            eprintln!(
                "Usage: grantwall [--config grantwall.yaml] mcp-stdio -- <command> [args...]"
            );
            std::process::exit(2);
        };
        let cmd_args = positional[cmd_start + 1..].to_vec();
        let principal = Principal {
            user_id: std::env::var("GRANTWALL_PRINCIPAL_USER")
                .unwrap_or_else(|_| "local-user".into()),
            tenant_id: std::env::var("GRANTWALL_PRINCIPAL_TENANT")
                .unwrap_or_else(|_| "local-tenant".into()),
            role: std::env::var("GRANTWALL_PRINCIPAL_ROLE").unwrap_or_else(|_| "member".into()),
        };
        let session_id = std::env::var("GRANTWALL_SESSION_ID")
            .unwrap_or_else(|_| format!("stdio-{}", std::process::id()));

        let firewall = Arc::new(McpFirewall::new(master_key, mcp_config));
        tracing::info!(
            "grantwall mcp-stdio wrapping `{command}` for principal `{}/{}` (session `{session_id}`)",
            principal.tenant_id,
            principal.user_id
        );
        match run_mcp_stdio_child(command, &cmd_args, firewall, session_id, principal).await {
            Ok(code) => std::process::exit(code),
            Err(e) => {
                tracing::error!("mcp-stdio failed: {e}");
                std::process::exit(1);
            }
        }
    }

    // Streamable HTTP `/mcp` + HTTP Filter Webhook `/v1/mcp/filter` server mode
    let listen_addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let mcp_upstream =
        std::env::var("MCP_UPSTREAM_URL").unwrap_or_else(|_| "http://127.0.0.1:5000/mcp".into());
    let trust_gateway_headers = env_flag("TRUST_GATEWAY_HEADERS");

    let mcp_default_principal = std::env::var("MCP_DEFAULT_USER")
        .ok()
        .map(|user_id| Principal {
            tenant_id: std::env::var("MCP_DEFAULT_TENANT")
                .unwrap_or_else(|_| format!("u:{user_id}")),
            user_id,
            role: std::env::var("MCP_DEFAULT_ROLE").unwrap_or_else(|_| "member".into()),
        });

    let token_key = load_or_generate_key(
        &["GRANTWALL_TOKEN_KEY"],
        "grantwall token authority v1",
        "token authority key",
    );
    let authority = TokenAuthority::new(token_key);
    let state = ProxyState::new_mcp(
        mcp_upstream.clone(),
        mcp_default_principal,
        master_key,
        authority,
        trust_gateway_headers,
        mcp_config,
    );

    let listener = TcpListener::bind(&listen_addr).await.expect("bind proxy");
    tracing::info!(
        "grantwall MCP firewall listening on http://{listen_addr} (upstream={mcp_upstream}, trust_gateway_headers={trust_gateway_headers})"
    );

    let handle = spawn_proxy_server(listener, state).await;
    let _ = tokio::signal::ctrl_c().await;
    handle.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_32_is_deterministic_and_domain_separated() {
        let a1 = derive_key_32("grantwall master key v1", b"secret-input");
        let a2 = derive_key_32("grantwall master key v1", b"secret-input");
        let b = derive_key_32("grantwall token authority v1", b"secret-input");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
    }

    #[test]
    fn os_random_keys_are_distinct() {
        let k1 = read_os_random_32().expect("/dev/urandom");
        let k2 = read_os_random_32().expect("/dev/urandom");
        assert_ne!(k1, [0u8; 32]);
        assert_ne!(k1, k2);
    }
}
