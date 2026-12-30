//! What a merged policy may not combine, checked once every layer has spoken.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::backend::world::real_home;
use crate::config::merge::Accumulator;
use crate::config::values::beneath;
use crate::config::{ConfigError, Resolved};
use crate::policy::{Access, DeviceRule, Egress, FsRule, NetworkPolicy, Policy, SharedCache};

pub(super) fn finalize(mut acc: Accumulator) -> Result<Resolved, ConfigError> {
    // The HTTP rule set is checked and assembled before the rest of the
    // policy is taken apart field by field, so it can borrow `acc` freely.
    let http_intercept = std::mem::take(&mut acc.http_intercept);
    let http_allow = std::mem::take(&mut acc.http_allow);
    let http_deny = std::mem::take(&mut acc.http_deny);
    let http_credentials = std::mem::take(&mut acc.http_credentials);
    let http_log = acc.http_log.take();
    let http_source = acc.http_source.clone();
    check_http(&http_intercept, &http_allow, &http_deny, &http_credentials)?;
    let http = crate::policy::HttpPolicy {
        intercept: http_intercept
            .iter()
            .map(|(host, _)| host.clone())
            .collect(),
        allow: http_allow.iter().map(|(rule, _)| rule.clone()).collect(),
        deny: http_deny.iter().map(|(rule, _)| rule.clone()).collect(),
        credentials: http_credentials
            .iter()
            .map(|(binding, _)| binding.clone())
            .collect(),
        log: http_log.as_ref().map(|(path, _)| path.clone()),
        source: http_source.as_ref().map(|path| path.display().to_string()),
    };
    // Self-serve FUSE hands the target mount power over the run's whole
    // namespace, and two guarantees are enforced by mounts the target could
    // then take down: a read-only island is a read-only bind the target could
    // remount writable, and a denial beneath a grant is an empty mount
    // covering the path, which the parent grant would expose. Refuse the
    // combination rather than promise less than the policy says.
    if let Some((true, source)) = &acc.self_fuse {
        let island = acc.read_only.first();
        // A relocation moves where the target sees a grant, so a denial can
        // name that grant from either the host or the visible spelling.
        let conceal = acc.denied.iter().find(|denied| {
            acc.filesystem.keys().any(|granted| {
                beneath(granted, denied)
                    || acc
                        .relocated
                        .get(granted)
                        .is_some_and(|at| beneath(at, denied))
            })
        });
        if let Some(path) = island.or(conceal) {
            let kind = if island.is_some() {
                "a read-only island"
            } else {
                "a denial beneath a grant"
            };
            let why = if island.is_some() {
                "remount writable"
            } else {
                "unmount"
            };
            return Err(ConfigError::Conflict {
                path: source.clone(),
                target: "self_fuse".into(),
                reason: format!(
                    "`{}` is {kind}, enforced by a mount the target could \
                     {why} with the power self_fuse hands it. Clear \
                     `self_fuse`, or drop {kind} from the policy",
                    path.display()
                ),
            });
        }
        // The egress port rules are Landlock rules, and Landlock is the half of
        // confinement this switch gives up: the ruleset that would carry them
        // is built and then not applied, so an allowance would promise a
        // restriction nothing in the run makes. Allow-everything promises no
        // restriction, and a denial is held by the run's own network
        // namespace, so neither is in that position.
        if let Some((_, rule_source)) = acc.egress_rules.first() {
            return Err(ConfigError::Conflict {
                path: source.clone(),
                target: "self_fuse".into(),
                reason: format!(
                    "`{}` is a partial egress allowance, enforced only by \
                     the Landlock ruleset that self_fuse drops. Clear \
                     `self_fuse`, or drop the egress allowance",
                    rule_source.display()
                ),
            });
        }
        // A FUSE mount needs the device node, and a switch that promises
        // full use should not also demand the boilerplate.
        acc.devices
            .entry(PathBuf::from("/dev/fuse"))
            .or_insert(Access::READ | Access::WRITE);
    }

    // The address-space fallback exists to stand in for `memory` where no
    // cgroup can carry it. Without a memory limit in the policy there is
    // nothing for it to stand in for, and it would never apply on any host,
    // so a config carrying one is a mistake to name rather than a key to
    // ignore.
    if let Some(source) = &acc.address_space_source
        && acc.resources.memory_bytes.is_none()
    {
        return Err(ConfigError::Invalid {
            path: source.clone(),
            reason: "`address_space` is a fallback for `memory`, and no \
                     layer sets `memory`, so it could never apply. Set \
                     `memory`, or drop `address_space`"
                .to_owned(),
        });
    }

    let network = {
        let mode = acc.mode.as_ref().map(|(mode, _)| *mode).unwrap_or_default();
        refuse_unenforceable_network_rules(&acc)?;
        NetworkPolicy {
            egress: if !acc.egress_rules.is_empty() {
                Egress::Allow(
                    acc.egress_rules
                        .iter()
                        .map(|(rule, _)| rule.clone())
                        .collect(),
                )
            } else if acc.egress_all.as_ref().is_some_and(|(all, _)| *all) {
                Egress::AllowAll
            } else {
                Egress::DenyAll
            },
            mode,
            broker: acc.broker.as_ref().map(|(broker, _)| *broker),
            bind_ports: acc.bind_ports.clone(),
            publish_ports: acc.publish_ports.clone(),
            mode_source: acc
                .mode
                .as_ref()
                .map(|(_, path)| format!("{}", path.display()))
                .unwrap_or_else(|| "the default (auto)".to_owned()),
            broker_source: acc
                .broker
                .as_ref()
                .map(|(_, path)| path.display().to_string()),
            deny: acc
                .egress_denies
                .iter()
                .map(|(rule, _)| rule.clone())
                .collect(),
            dns: acc.dns.map(|(dns, _)| dns).unwrap_or_default(),
        }
    };
    let caches = place_caches(&acc.caches)?;
    let relocated = acc.relocated.clone();
    let filesystem = acc
        .filesystem
        .into_iter()
        .map(|(path, access)| {
            let at = relocated.get(&path).cloned();
            FsRule { path, access, at }
        })
        .collect();
    let devices = acc
        .devices
        .into_iter()
        .map(|(path, access)| DeviceRule { path, access })
        .collect();

    Ok(Resolved {
        policy: Policy {
            filesystem,
            denied: acc.denied.into_iter().collect(),
            read_only: acc.read_only.into_iter().collect(),
            network,
            devices,
            resources: acc.resources,
            env: acc.env,
            home: acc.home,
            caches,
            self_fuse: matches!(acc.self_fuse, Some((true, _))),
            fuse: acc.fuse,
            sockets: acc.sockets,
            forwards: acc.forwards,
            http,
            workspace: acc.workspace,
        },
        hooks: acc.hooks,
        profiles: Vec::new(),
    })
}

/// The shared caches, unless one is outside the home or within another.
fn place_caches(
    named: &BTreeMap<String, (PathBuf, PathBuf)>,
) -> Result<Vec<SharedCache>, ConfigError> {
    let home = real_home();
    for (name, (at, layer)) in named {
        let invalid = |reason: String| ConfigError::Invalid {
            path: layer.clone(),
            reason: format!("the cache `{name}` at `{}` {reason}", at.display()),
        };
        let is_within = |home: &PathBuf| at.starts_with(home) && at != home;
        if !home.as_ref().is_some_and(is_within) {
            return Err(invalid("is not beneath your home".to_owned()));
        }
        let mut others = named.iter().filter(|(other, _)| *other != name);
        if let Some((other, _)) = others.find(|(_, (above, _))| at.starts_with(above)) {
            return Err(invalid(format!("is within the cache `{other}`")));
        }
    }
    let caches = named.iter().map(|(name, (at, _))| SharedCache {
        name: name.clone(),
        at: at.clone(),
    });
    Ok(caches.collect())
}

/// Refuse network rules no mechanism can enforce.
///
/// The host namespace offers only Landlock's TCP port rules, so a rule that
/// names a destination, allows UDP, or denies DNS would resolve into a policy
/// that means something else. Where the resolved mode is `host`, such a rule
/// is refused, naming the layer that set it. Under `auto` or `private` the
/// namespace decision makes the private namespace required instead.
fn refuse_unenforceable_network_rules(acc: &Accumulator) -> Result<(), ConfigError> {
    let Some((crate::policy::NetworkMode::Host, chosen)) = &acc.mode else {
        return Ok(());
    };
    let chosen = chosen.display();
    for (rule, layer) in &acc.egress_rules {
        if !rule.host.is_any() || rule.protocol == crate::policy::Protocol::Udp {
            let what = if rule.host.is_any() {
                "a UDP allowance".to_owned()
            } else {
                format!("an egress_allow entry for host `{}`", rule.host)
            };
            return Err(ConfigError::Invalid {
                path: layer.clone(),
                reason: format!(
                    "{what} needs the private network namespace, which the host \
                     mode set by {chosen} does not provide; drop the host mode, \
                     or set the rule's host to `*` with protocol `tcp`"
                ),
            });
        }
    }
    if let Some((rule, layer)) = acc.egress_denies.first() {
        return Err(ConfigError::Invalid {
            path: layer.clone(),
            reason: format!(
                "an egress_deny entry for host `{}` needs the private \
                 network namespace, which the host mode set by {chosen} does \
                 not provide",
                rule.host
            ),
        });
    }
    if let Some((crate::policy::DnsSetting::Deny, layer)) = &acc.dns {
        return Err(ConfigError::Invalid {
            path: layer.clone(),
            reason: format!(
                "a DNS denial needs the private network namespace, which the \
                 host mode set by {chosen} does not provide"
            ),
        });
    }
    Ok(())
}

/// Header names a credential may not bind to: the ones the broker strips as
/// hop-by-hop or owns itself, where an attached value would be dropped,
/// misframed, or would contradict a header the broker writes.
const FORBIDDEN_CREDENTIAL_HEADERS: [&str; 10] = [
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Refuse HTTP rules the accumulated layers cannot all honour, whatever the
/// enforcement does later. Every error names the layer and the rule.
///
/// Checked here, where the whole merged rule set is in hand, rather than per
/// layer: a rule written before any intercept entry may be covered by one a
/// later layer adds.
fn check_http(
    http_intercept: &[(crate::policy::HttpHost, PathBuf)],
    http_allow: &[(crate::policy::HttpRule, PathBuf)],
    http_deny: &[(crate::policy::HttpRule, PathBuf)],
    http_credentials: &[(crate::policy::CredentialBinding, PathBuf)],
) -> Result<(), ConfigError> {
    for (listed, path) in http_intercept {
        if *listed == crate::policy::HttpHost::Any {
            return Err(ConfigError::Invalid {
                path: path.clone(),
                reason: "http intercept `*` would intercept every host; name \
                         the hosts instead"
                    .into(),
            });
        }
    }

    // A rule that bounds the method or the path, and every credential, is
    // only enforceable on a host the broker intercepts: that is where the
    // request is visible and the rule can be applied. A bare host rule is a
    // tunnel, and needs no interception.
    let covered = |host: &crate::policy::HttpHost| {
        http_intercept
            .iter()
            .any(|(listed, _)| host_covered_by(host, listed))
    };
    for (rule, path) in http_allow.iter().chain(http_deny) {
        if rule.methods.is_empty() && rule.path.is_none() {
            continue;
        }
        if !covered(&rule.host) {
            return Err(ConfigError::Invalid {
                path: path.clone(),
                reason: format!(
                    "http rule for `{}` bounds a method or a path, which needs \
                     it in the [http] intercept list",
                    rule.host
                ),
            });
        }
    }
    for (credential, path) in http_credentials {
        if !covered(&credential.host) {
            return Err(ConfigError::Invalid {
                path: path.clone(),
                reason: format!(
                    "http credential for `{}` needs it in the [http] \
                     intercept list",
                    credential.host
                ),
            });
        }
        if let crate::policy::AuthShape::Header(name) = &credential.auth {
            let lowered = name.to_ascii_lowercase();
            if FORBIDDEN_CREDENTIAL_HEADERS.contains(&lowered.as_str()) {
                return Err(ConfigError::Invalid {
                    path: path.clone(),
                    reason: format!(
                        "http credential header `{name}` is a framing or \
                         hop-by-hop name the broker owns"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Whether an intercept entry covers a rule's host: an exact entry matches
/// itself, a `*.suffix` entry covers every subdomain of the suffix it names.
fn host_covered_by(host: &crate::policy::HttpHost, listed: &crate::policy::HttpHost) -> bool {
    use crate::policy::HttpHost;
    match (host, listed) {
        (HttpHost::Any, _) => true,
        (HttpHost::Exact(name), listed) => listed.matches(name),
        (HttpHost::Wildcard(suffix), HttpHost::Wildcard(listed_suffix)) => suffix == listed_suffix,
        (HttpHost::Address(addr), listed) => listed.matches(&addr.to_string()),
        (HttpHost::Wildcard(_), _) => false,
    }
}

/// The refusal for HTTP rules that can never be enforced, checked after the
/// flags are mapped on so a `--egress-proxy builtin` on the command line
/// satisfies rules written in config.
///
/// With egress allowed and no broker there is nothing that could enforce the
/// rules, so the run is refused. Under an external broker the rules are not
/// enforced and the caller is warned, which keeps an invocation that carries
/// a global config with rules working.
pub(crate) fn check_http_broker(policy: &Policy) -> anyhow::Result<()> {
    let http = &policy.http;
    let Some(source) = http.source.as_deref() else {
        return Ok(());
    };
    let denied = matches!(policy.network.egress, crate::policy::Egress::DenyAll);
    match policy.network.broker {
        Some(crate::policy::Broker::Builtin) => Ok(()),
        Some(crate::policy::Broker::External(addr, port)) => {
            eprintln!(
                "bailey: warning: the HTTP rules from {source} are not \
                 enforced: egress goes through the external broker at \
                 {addr}:{port}, which applies none of them"
            );
            Ok(())
        }
        None if denied => {
            eprintln!(
                "bailey: warning: the HTTP rules from {source} are not in \
                 force: egress is denied, so no broker runs. Pass \
                 --egress-proxy builtin, or set [network] broker = \"builtin\""
            );
            Ok(())
        }
        None => anyhow::bail!(
            "HTTP rules from {source} need the built-in egress broker: set \
             [network] broker = \"builtin\" or pass --egress-proxy builtin, \
             or remove the rules"
        ),
    }
}
