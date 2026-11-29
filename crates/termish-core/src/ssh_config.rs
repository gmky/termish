use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::error::{CoreError, Result};
use crate::models::{CredentialSource, Host, JumpChain, JumpChainSetting, JumpHop};

/// Result of parsing one or more OpenSSH config files before committing to the vault.
#[derive(Debug, Clone, Default)]
pub struct SshConfigImportPreview {
    pub hosts: Vec<Host>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct RawHostBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_file: Option<String>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
    forward_agent: Option<bool>,
    server_alive_interval: Option<u64>,
}

/// Parses an OpenSSH config file (recursively resolving relative `Include` paths).
pub fn parse_ssh_config_file(path: &Path) -> Result<SshConfigImportPreview> {
    let mut visited = HashSet::new();
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();

    parse_file_recursive(path, &mut visited, &mut blocks, &mut warnings)?;
    Ok(materialize_blocks(blocks, warnings))
}

/// Parses an OpenSSH config snippet directly from a string (does not follow filesystem `Include`s).
pub fn parse_ssh_config_str(input: &str) -> SshConfigImportPreview {
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();
    parse_lines(input, None, &mut HashSet::new(), &mut blocks, &mut warnings);
    materialize_blocks(blocks, warnings)
}

fn parse_file_recursive(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    blocks: &mut Vec<RawHostBlock>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        warnings.push(format!(
            "Skipping cyclic Include directive for '{}'",
            path.display()
        ));
        return Ok(());
    }

    let content = std::fs::read_to_string(path).map_err(|err| CoreError::SshConfigIo {
        path: path.display().to_string(),
        message: err.to_string(),
    })?;

    let base_dir = path.parent();
    parse_lines(&content, base_dir, visited, blocks, warnings);
    Ok(())
}

fn parse_lines(
    input: &str,
    base_dir: Option<&Path>,
    visited: &mut HashSet<PathBuf>,
    blocks: &mut Vec<RawHostBlock>,
    warnings: &mut Vec<String>,
) {
    let mut current: Option<RawHostBlock> = None;

    for (line_idx, raw_line) in input.lines().enumerate() {
        let stripped = strip_inline_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }

        let Some((key, value)) = split_directive(stripped) else {
            warnings.push(format!(
                "Line {}: could not parse directive '{}'",
                line_idx + 1,
                stripped
            ));
            continue;
        };

        let key_lower = key.to_ascii_lowercase();
        let value = unquote(value.trim());

        match key_lower.as_str() {
            "include" => {
                if let Some(dir) = base_dir {
                    for pattern in value.split_whitespace() {
                        let include_path = expand_tilde_path(pattern);
                        let resolved = if include_path.is_absolute() {
                            include_path
                        } else {
                            dir.join(include_path)
                        };

                        if resolved.exists() && resolved.is_file() {
                            if let Err(err) =
                                parse_file_recursive(&resolved, visited, blocks, warnings)
                            {
                                warnings.push(err.to_string());
                            }
                        } else {
                            warnings.push(format!(
                                "Line {}: Include path '{}' not found or unsupported glob",
                                line_idx + 1,
                                pattern
                            ));
                        }
                    }
                }
            }
            "host" => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                let patterns = value.split_whitespace().map(ToOwned::to_owned).collect();
                current = Some(RawHostBlock {
                    patterns,
                    ..RawHostBlock::default()
                });
            }
            "match" => {
                // Flush active Host block; Match blocks are complex conditional blocks.
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                warnings.push(format!(
                    "Line {}: skipping unsupported 'Match {}' block",
                    line_idx + 1,
                    value
                ));
            }
            _ => {
                let Some(block) = current.as_mut() else {
                    continue;
                };
                match key_lower.as_str() {
                    "hostname" => block.hostname.get_or_insert(value),
                    "user" => block.user.get_or_insert(value),
                    "port" => match value.parse::<u16>() {
                        Ok(port) => {
                            block.port.get_or_insert(port);
                            continue;
                        }
                        Err(_) => {
                            warnings.push(format!(
                                "Line {}: invalid port '{}'",
                                line_idx + 1,
                                value
                            ));
                            continue;
                        }
                    },
                    "identityfile" => block.identity_file.get_or_insert(value),
                    "proxyjump" => block.proxy_jump.get_or_insert(value),
                    "proxycommand" => block.proxy_command.get_or_insert(value),
                    "forwardagent" => {
                        let parsed =
                            matches!(value.to_ascii_lowercase().as_str(), "yes" | "true" | "1");
                        block.forward_agent.get_or_insert(parsed);
                        continue;
                    }
                    "serveraliveinterval" => {
                        if let Ok(secs) = value.parse::<u64>() {
                            block.server_alive_interval.get_or_insert(secs);
                        }
                        continue;
                    }
                    _ => continue,
                };
            }
        }
    }

    if let Some(block) = current {
        blocks.push(block);
    }
}

fn materialize_blocks(blocks: Vec<RawHostBlock>, warnings: Vec<String>) -> SshConfigImportPreview {
    // Collect global defaults from `Host *` blocks (OpenSSH first-match-wins semantics).
    let mut defaults = RawHostBlock::default();
    for block in &blocks {
        if block.patterns.iter().any(|p| p == "*") {
            if defaults.user.is_none() {
                defaults.user = block.user.clone();
            }
            if defaults.port.is_none() {
                defaults.port = block.port;
            }
            if defaults.identity_file.is_none() {
                defaults.identity_file = block.identity_file.clone();
            }
            if defaults.forward_agent.is_none() {
                defaults.forward_agent = block.forward_agent;
            }
            if defaults.server_alive_interval.is_none() {
                defaults.server_alive_interval = block.server_alive_interval;
            }
        }
    }

    // First pass: create concrete Host entries and index them by alias so ProxyJump can link to HostRef.
    let mut hosts = Vec::new();
    let mut raw_proxy_jumps: Vec<(usize, String)> = Vec::new();
    let mut alias_to_id: HashMap<String, uuid::Uuid> = HashMap::new();

    for block in &blocks {
        for pattern in &block.patterns {
            if is_wildcard_or_negated(pattern) {
                continue;
            }

            let hostname = block.hostname.clone().unwrap_or_else(|| pattern.clone());

            let mut host = Host::new(pattern.clone(), hostname);
            host.port = block.port.or(defaults.port).unwrap_or(22);
            host.username = block.user.clone().or_else(|| defaults.user.clone());
            host.forward_agent = block
                .forward_agent
                .or(defaults.forward_agent)
                .unwrap_or(false);
            if let Some(keepalive) = block
                .server_alive_interval
                .or(defaults.server_alive_interval)
            {
                host.keepalive_interval_secs = keepalive;
            }

            if let Some(id_file) = block
                .identity_file
                .as_ref()
                .or(defaults.identity_file.as_ref())
            {
                host.credential = CredentialSource::KeyFile {
                    path: expand_tilde_path(id_file),
                    passphrase: None,
                };
            }

            if let Some(proxy_cmd) = &block.proxy_command
                && !proxy_cmd.eq_ignore_ascii_case("none")
            {
                host.jump_chain = JumpChainSetting::Custom {
                    chain: JumpChain::new(vec![JumpHop::ProxyCommand {
                        command: proxy_cmd.clone(),
                    }]),
                };
            }

            if let Some(proxy_jump) = &block.proxy_jump {
                raw_proxy_jumps.push((hosts.len(), proxy_jump.clone()));
            }

            alias_to_id.entry(pattern.clone()).or_insert(host.id);
            hosts.push(host);
        }
    }

    // Second pass: resolve ProxyJump aliases to HostRef when the bastion is also in the config.
    for (idx, proxy_jump) in raw_proxy_jumps {
        if proxy_jump.eq_ignore_ascii_case("none") {
            hosts[idx].jump_chain = JumpChainSetting::Direct;
            continue;
        }

        let hops: Vec<JumpHop> = proxy_jump
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|entry| parse_jump_entry(entry, &alias_to_id))
            .collect();

        if !hops.is_empty() {
            hosts[idx].jump_chain = JumpChainSetting::Custom {
                chain: JumpChain::new(hops),
            };
        }
    }

    SshConfigImportPreview { hosts, warnings }
}

fn parse_jump_entry(entry: &str, alias_to_id: &HashMap<String, uuid::Uuid>) -> JumpHop {
    if let Some(&host_id) = alias_to_id.get(entry) {
        return JumpHop::HostRef { host_id };
    }

    let (username, host_port) = match entry.split_once('@') {
        Some((user, rest)) => (Some(user.to_owned()), rest),
        None => (None, entry),
    };

    let (hostname, port) = parse_host_and_port(host_port);

    if username.is_none()
        && port == 22
        && let Some(&host_id) = alias_to_id.get(&hostname)
    {
        return JumpHop::HostRef { host_id };
    }

    JumpHop::InlineHost {
        hostname,
        port,
        username,
    }
}

fn parse_host_and_port(input: &str) -> (String, u16) {
    // Handle bracketed IPv6 like [::1]:2222
    if let Some(rest) = input.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(22);
        return (host.to_owned(), port);
    }

    if let Some((host, port_str)) = input.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host.to_owned(), port);
    }

    (input.to_owned(), 22)
}

fn is_wildcard_or_negated(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.starts_with('!')
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut split_idx = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_whitespace() || b == b'=' {
            split_idx = Some(idx);
            break;
        }
    }

    let idx = split_idx?;
    let key = &line[..idx];
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn unquote(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    if let Some(stripped) = raw.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(stripped);
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_hosts_defaults_proxyjump_and_proxycommand() {
        let cfg = r#"
# Global defaults
Host *
    User ops
    ServerAliveInterval 60
    IdentityFile ~/.ssh/id_ed25519

Host bastion
    HostName bastion.example.com
    Port 2222
    User jumpuser
    ForwardAgent yes

Host prod-app
    HostName 10.0.1.50
    ProxyJump bastion

Host multi-hop
    HostName 10.0.2.10
    ProxyJump bastion,admin@10.0.1.5:2200

Host ssm-node
    HostName i-0123456789abcdef0
    ProxyCommand aws ssm start-session --target %h
"#;

        let preview = parse_ssh_config_str(cfg);
        assert!(
            preview.warnings.is_empty(),
            "warnings: {:?}",
            preview.warnings
        );
        assert_eq!(preview.hosts.len(), 4);

        let bastion = preview.hosts.iter().find(|h| h.name == "bastion").unwrap();
        assert_eq!(bastion.hostname, "bastion.example.com");
        assert_eq!(bastion.port, 2222);
        assert_eq!(bastion.username.as_deref(), Some("jumpuser"));
        assert!(bastion.forward_agent);
        assert_eq!(bastion.keepalive_interval_secs, 60);

        let prod_app = preview.hosts.iter().find(|h| h.name == "prod-app").unwrap();
        assert_eq!(prod_app.username.as_deref(), Some("ops"));
        assert_eq!(
            prod_app.jump_chain,
            JumpChainSetting::Custom {
                chain: JumpChain::new(vec![JumpHop::HostRef {
                    host_id: bastion.id
                }])
            }
        );

        let multi = preview
            .hosts
            .iter()
            .find(|h| h.name == "multi-hop")
            .unwrap();
        assert_eq!(
            multi.jump_chain,
            JumpChainSetting::Custom {
                chain: JumpChain::new(vec![
                    JumpHop::HostRef {
                        host_id: bastion.id
                    },
                    JumpHop::InlineHost {
                        hostname: "10.0.1.5".into(),
                        port: 2200,
                        username: Some("admin".into()),
                    }
                ])
            }
        );

        let ssm = preview.hosts.iter().find(|h| h.name == "ssm-node").unwrap();
        assert_eq!(
            ssm.jump_chain,
            JumpChainSetting::Custom {
                chain: JumpChain::new(vec![JumpHop::ProxyCommand {
                    command: "aws ssm start-session --target %h".into()
                }])
            }
        );
    }

    #[test]
    fn parses_include_files_and_guards_against_cycles() {
        let dir = tempdir().expect("tempdir");
        let main_cfg = dir.path().join("config");
        let sub_cfg = dir.path().join("extra.conf");

        std::fs::write(
            &main_cfg,
            "Include extra.conf\nHost alpha\n  HostName 1.1.1.1\n",
        )
        .unwrap();
        std::fs::write(&sub_cfg, "Include config\nHost beta\n  HostName 2.2.2.2\n").unwrap();

        let preview = parse_ssh_config_file(&main_cfg).expect("parse with include");
        assert_eq!(preview.hosts.len(), 2);
        assert!(preview.hosts.iter().any(|h| h.name == "alpha"));
        assert!(preview.hosts.iter().any(|h| h.name == "beta"));
        assert!(
            preview
                .warnings
                .iter()
                .any(|w| w.contains("cyclic Include")),
            "expected cycle warning, got: {:?}",
            preview.warnings
        );
    }

    #[test]
    fn reports_invalid_port_as_warning_without_failing() {
        let cfg = "Host broken\n  HostName 10.0.0.1\n  Port notanumber\n";
        let preview = parse_ssh_config_str(cfg);
        assert_eq!(preview.hosts.len(), 1);
        assert_eq!(preview.hosts[0].port, 22);
        assert_eq!(preview.warnings.len(), 1);
    }
}
