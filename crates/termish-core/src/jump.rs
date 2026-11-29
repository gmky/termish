use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::models::{CredentialSource, Host, HostGroup, JumpChain, JumpChainSetting, JumpHop};

const MAX_JUMP_HOPS: usize = 16;

/// Flattened, cycle-checked bastion hop ready for execution by `termish-ssh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedJumpHop {
    Host {
        host_id: Uuid,
    },
    InlineHost {
        hostname: String,
        port: u16,
        username: Option<String>,
    },
    ProxyCommand {
        command: String,
    },
}

/// Resolves the ordered list of bastion hops required to reach `host_id`,
/// expanding group inheritance and nested bastion chains while detecting cycles.
pub fn resolve_effective_jump_chain(
    host_id: Uuid,
    hosts: &HashMap<Uuid, Host>,
    groups: &HashMap<Uuid, HostGroup>,
) -> Result<Vec<ResolvedJumpHop>> {
    let mut visiting_hosts = HashSet::new();
    let mut out = Vec::new();
    resolve_host_chain_inner(host_id, hosts, groups, &mut visiting_hosts, &mut out)?;
    Ok(out)
}

fn resolve_host_chain_inner(
    host_id: Uuid,
    hosts: &HashMap<Uuid, Host>,
    groups: &HashMap<Uuid, HostGroup>,
    visiting_hosts: &mut HashSet<Uuid>,
    out: &mut Vec<ResolvedJumpHop>,
) -> Result<()> {
    if !visiting_hosts.insert(host_id) {
        return Err(CoreError::JumpChainCycle(host_id));
    }

    let host = hosts
        .get(&host_id)
        .ok_or(CoreError::HostNotFound(host_id))?;

    let direct_chain: Option<JumpChain> = match &host.jump_chain {
        JumpChainSetting::Direct => None,
        JumpChainSetting::Custom { chain } => Some(chain.clone()),
        JumpChainSetting::InheritFromGroup => resolve_group_jump_chain(host.group_id, groups)?,
    };

    if let Some(chain) = direct_chain {
        for hop in chain.hops {
            match hop {
                JumpHop::HostRef {
                    host_id: bastion_id,
                } => {
                    // First expand any hops required to reach this bastion itself.
                    resolve_host_chain_inner(bastion_id, hosts, groups, visiting_hosts, out)?;
                    push_hop(
                        out,
                        ResolvedJumpHop::Host {
                            host_id: bastion_id,
                        },
                    )?;
                }
                JumpHop::InlineHost {
                    hostname,
                    port,
                    username,
                } => {
                    push_hop(
                        out,
                        ResolvedJumpHop::InlineHost {
                            hostname,
                            port,
                            username,
                        },
                    )?;
                }
                JumpHop::ProxyCommand { command } => {
                    push_hop(out, ResolvedJumpHop::ProxyCommand { command })?;
                }
            }
        }
    }

    visiting_hosts.remove(&host_id);
    Ok(())
}

fn push_hop(out: &mut Vec<ResolvedJumpHop>, hop: ResolvedJumpHop) -> Result<()> {
    if out.len() >= MAX_JUMP_HOPS {
        return Err(CoreError::JumpChainTooDeep {
            max_hops: MAX_JUMP_HOPS,
        });
    }
    out.push(hop);
    Ok(())
}

fn resolve_group_jump_chain(
    start_group_id: Option<Uuid>,
    groups: &HashMap<Uuid, HostGroup>,
) -> Result<Option<JumpChain>> {
    let mut visited = HashSet::new();
    let mut cursor = start_group_id;

    while let Some(group_id) = cursor {
        if !visited.insert(group_id) {
            return Err(CoreError::GroupHierarchyCycle(group_id));
        }

        let group = groups
            .get(&group_id)
            .ok_or(CoreError::GroupNotFound(group_id))?;

        if let Some(chain) = &group.default_jump_chain {
            return Ok(Some(chain.clone()));
        }

        cursor = group.parent_id;
    }

    Ok(None)
}

/// Resolves the effective credential source for a host, walking ancestor groups when
/// `CredentialSource::InheritFromGroup` is configured.
pub fn resolve_effective_credential(
    host: &Host,
    groups: &HashMap<Uuid, HostGroup>,
) -> Result<CredentialSource> {
    if host.credential != CredentialSource::InheritFromGroup {
        return Ok(host.credential.clone());
    }

    let mut visited = HashSet::new();
    let mut cursor = host.group_id;

    while let Some(group_id) = cursor {
        if !visited.insert(group_id) {
            return Err(CoreError::GroupHierarchyCycle(group_id));
        }

        let group = groups
            .get(&group_id)
            .ok_or(CoreError::GroupNotFound(group_id))?;

        if let Some(cred) = &group.default_credential
            && *cred != CredentialSource::InheritFromGroup
        {
            return Ok(cred.clone());
        }

        cursor = group.parent_id;
    }

    Ok(CredentialSource::Prompt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SecretRef;

    #[test]
    fn inherits_bastion_from_ancestor_group_and_expands_nested_hops() {
        let bastion_outer = Host::new("dmz-bastion", "bastion.example.com");
        let mut bastion_inner = Host::new("vpc-bastion", "10.10.0.5");
        bastion_inner.jump_chain = JumpChainSetting::Custom {
            chain: JumpChain::new(vec![JumpHop::HostRef {
                host_id: bastion_outer.id,
            }]),
        };

        let mut parent_group = HostGroup::new("Prod AWS");
        parent_group.default_jump_chain = Some(JumpChain::new(vec![JumpHop::HostRef {
            host_id: bastion_inner.id,
        }]));

        let mut child_group = HostGroup::new("Databases");
        child_group.parent_id = Some(parent_group.id);

        let mut target = Host::new("pg-primary", "10.10.20.11");
        target.group_id = Some(child_group.id);
        target.jump_chain = JumpChainSetting::InheritFromGroup;

        let hosts = HashMap::from([
            (bastion_outer.id, bastion_outer.clone()),
            (bastion_inner.id, bastion_inner.clone()),
            (target.id, target.clone()),
        ]);
        let groups = HashMap::from([
            (parent_group.id, parent_group),
            (child_group.id, child_group),
        ]);

        let resolved =
            resolve_effective_jump_chain(target.id, &hosts, &groups).expect("resolve chain");

        assert_eq!(
            resolved,
            vec![
                ResolvedJumpHop::Host {
                    host_id: bastion_outer.id
                },
                ResolvedJumpHop::Host {
                    host_id: bastion_inner.id
                },
            ]
        );
    }

    #[test]
    fn direct_setting_overrides_group_bastion() {
        let bastion = Host::new("bastion", "bastion.example.com");
        let mut group = HostGroup::new("VPC");
        group.default_jump_chain = Some(JumpChain::new(vec![JumpHop::HostRef {
            host_id: bastion.id,
        }]));

        let mut target = Host::new("public-edge", "edge.example.com");
        target.group_id = Some(group.id);
        target.jump_chain = JumpChainSetting::Direct;

        let hosts = HashMap::from([(bastion.id, bastion), (target.id, target.clone())]);
        let groups = HashMap::from([(group.id, group)]);

        let resolved =
            resolve_effective_jump_chain(target.id, &hosts, &groups).expect("resolve direct");
        assert!(resolved.is_empty());
    }

    #[test]
    fn detects_jump_chain_cycle() {
        let mut a = Host::new("a", "a.internal");
        let mut b = Host::new("b", "b.internal");

        a.jump_chain = JumpChainSetting::Custom {
            chain: JumpChain::new(vec![JumpHop::HostRef { host_id: b.id }]),
        };
        b.jump_chain = JumpChainSetting::Custom {
            chain: JumpChain::new(vec![JumpHop::HostRef { host_id: a.id }]),
        };

        let hosts = HashMap::from([(a.id, a.clone()), (b.id, b)]);
        let groups = HashMap::new();

        let err = resolve_effective_jump_chain(a.id, &hosts, &groups).unwrap_err();
        assert_eq!(err, CoreError::JumpChainCycle(a.id));
    }

    #[test]
    fn detects_group_hierarchy_cycle() {
        let mut g1 = HostGroup::new("g1");
        let mut g2 = HostGroup::new("g2");
        g1.parent_id = Some(g2.id);
        g2.parent_id = Some(g1.id);

        let mut host = Host::new("app", "10.0.0.2");
        host.group_id = Some(g1.id);

        let hosts = HashMap::from([(host.id, host.clone())]);
        let groups = HashMap::from([(g1.id, g1.clone()), (g2.id, g2)]);

        let err = resolve_effective_jump_chain(host.id, &hosts, &groups).unwrap_err();
        assert_eq!(err, CoreError::GroupHierarchyCycle(g1.id));
    }

    #[test]
    fn resolves_credential_inheritance_from_parent_group() {
        let provider_id = Uuid::new_v4();
        let expected_cred = CredentialSource::ExternalSecret {
            provider_id,
            reference: SecretRef::new("prod/ssh").with_mount("kv"),
        };

        let mut root = HostGroup::new("Prod");
        root.default_credential = Some(expected_cred.clone());
        let mut child = HostGroup::new("Workers");
        child.parent_id = Some(root.id);

        let mut host = Host::new("worker-1", "10.0.1.9");
        host.group_id = Some(child.id);
        host.credential = CredentialSource::InheritFromGroup;

        let groups = HashMap::from([(root.id, root), (child.id, child)]);
        let cred = resolve_effective_credential(&host, &groups).expect("resolve cred");
        assert_eq!(cred, expected_cred);
    }
}
