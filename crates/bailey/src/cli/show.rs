//! `bailey show`, which prints a resolved policy.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use crate::backend::network;
use crate::backend::world::{self, World};
use crate::caches::beneath_home;
use crate::cli::flags::{PolicyArgs, WorkspaceArgs};
use crate::hooks::{self, Hooks};
use crate::launch::Launch;
use crate::launch::network::{
    check_network_contradictions, collect_forwards, collect_publish_ports, network_decision,
};
use crate::launch::target::split_command;
use crate::policy::{Access, Policy};
use crate::profiles;
use crate::workspace;

#[derive(Debug, clap::Args)]
pub(crate) struct ShowArgs {
    #[command(flatten)]
    policy: PolicyArgs,
    #[command(flatten)]
    workspace: WorkspaceArgs,
    /// The target executable, by path or by name on `PATH`. Arguments of its
    /// own may follow, as in `bailey run`, and change nothing here.
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<OsString>,
}

pub(crate) fn cmd_show(args: ShowArgs) -> anyhow::Result<i32> {
    let target = split_command(args.command)?;
    let mut launch = Launch::of(target, &args.policy, None)?;
    launch.work_in(&args.workspace)?;
    print_sources(&launch);
    print_policy(&launch);
    Ok(0)
}

fn print_sources(launch: &Launch) {
    let profiles = match launch.profiles.as_slice() {
        [] => profiles::DEFAULT.to_owned(),
        named => named.join(", "),
    };
    println!("profile base: {profiles}");
    let sources = &launch.sources;
    if sources.is_empty() {
        println!("config layers: (none)");
        println!();
        return;
    }

    println!("config layers (low to high precedence):");
    for source in sources {
        match &source.rejected {
            None => println!("  {} ({})", source.path.display(), source.origin.label()),
            Some(rejected) => println!(
                "  {} ({}) [not applied: {}]",
                source.path.display(),
                source.origin.label(),
                rejected.reason()
            ),
        }
    }

    // The policy below is the one that will apply, so the layers missing from
    // it have to be visible here or the gap looks like a bug in the resolver.
    let remedies: Vec<String> = sources
        .iter()
        .filter_map(|source| {
            source
                .rejected
                .as_ref()
                .and_then(|rejected| rejected.remedy(&source.path))
        })
        .collect();
    if !remedies.is_empty() {
        println!("\nto apply what was skipped:");
        for remedy in remedies {
            println!("  {remedy}");
        }
    }
    println!();
}

/// Print the hooks a policy will run outside the sandbox.
///
/// A hook runs as the caller, unconfined, before any layer of the sandbox is
/// built, so it is the one part of a policy that acts on the host rather than
/// inside the run. Nothing is printed for a policy that runs none, so a config
/// without hooks keeps the report it had.
fn print_hooks(out: &mut impl io::Write, hooks: &Hooks) {
    let [pre_launch_key, post_exit_key] = hooks::HOOK_KEYS;
    if hooks.pre_launch.is_empty() && hooks.post_exit.is_empty() {
        return;
    }
    writeln!(out, "hooks:").expect("writing the policy report");
    for command in &hooks.pre_launch {
        writeln!(out, "  {pre_launch_key}: {command}").expect("writing the policy report");
    }
    for command in &hooks.post_exit {
        writeln!(out, "  {post_exit_key}: {command}").expect("writing the policy report");
    }
}

/// Print the policy of `launch`.
///
/// The body is in [`print_policy_to`] so a test can drive the real report into a
/// buffer. A test that printed only the hooks section would stay green when the
/// section's call site here was deleted, which is the wiring this guards.
fn print_policy(launch: &Launch) {
    print_policy_to(
        &mut io::stdout(),
        &launch.policy,
        &launch.hooks,
        &launch.target.program,
    );
}

/// The decision a run would make for `policy`.
pub(crate) fn network_decision_for_show(
    policy: &Policy,
) -> anyhow::Result<network::NetworkDecision> {
    let forwards = collect_forwards(policy, false)?;
    let publishes = collect_publish_ports(policy, false)?;
    check_network_contradictions(policy, &forwards, &publishes)?;
    network_decision(policy, &forwards, &publishes)
}

/// The report [`print_policy`] prints, written to `out`.
fn print_policy_to(out: &mut impl io::Write, policy: &Policy, hooks: &Hooks, target: &Path) {
    writeln!(out, "filesystem:").expect("writing the policy report");
    if policy.filesystem.is_empty() {
        writeln!(out, "  (none)").expect("writing the policy report");
    }
    for rule in &policy.filesystem {
        let placed = rule
            .at
            .as_ref()
            .map(|at| format!(" -> {}", at.display()))
            .unwrap_or_default();
        writeln!(
            out,
            "  {} {}{placed}",
            access_flags(rule.access),
            rule.path.display()
        )
        .expect("writing the policy report");
    }

    if !policy.read_only.is_empty() {
        let nested: Vec<_> = policy.nested_read_only().collect();
        writeln!(out, "read-only:").expect("writing the policy report");
        for path in &policy.read_only {
            let note = if nested.contains(&path) {
                "  (inside a writable grant: needs isolation)"
            } else {
                ""
            };
            writeln!(out, "  r--- {}{note}", path.display()).expect("writing the policy report");
        }
    }

    if !policy.denied.is_empty() {
        let nested: Vec<_> = policy.nested_denials().collect();
        writeln!(out, "denied:").expect("writing the policy report");
        for path in &policy.denied {
            let note = if nested.contains(&path) {
                "  (nested under a grant: needs isolation)"
            } else {
                ""
            };
            writeln!(out, "  ---- {}{note}", path.display()).expect("writing the policy report");
        }
    }

    if !policy.caches.is_empty() {
        writeln!(out, "shared caches:").expect("writing the policy report");
        for cache in &policy.caches {
            writeln!(out, "  {} at {}", cache.name, beneath_home(&cache.at))
                .expect("writing the policy report");
        }
    }

    writeln!(out, "network:").expect("writing the policy report");
    match &policy.network.egress {
        crate::policy::Egress::DenyAll => {
            writeln!(out, "  egress: denied").expect("writing the policy report");
        }
        crate::policy::Egress::AllowAll => {
            writeln!(out, "  egress: allowed").expect("writing the policy report");
        }
        crate::policy::Egress::Allow(rules) => {
            if rules.is_empty() {
                writeln!(out, "  egress: denied (no rules set)")
                    .expect("writing the policy report");
            } else {
                writeln!(out, "  egress: allowed to:").expect("writing the policy report");
                for rule in rules {
                    match rule.port {
                        Some(port) => {
                            writeln!(out, "    {} {}:{port}", rule.protocol.name(), rule.host)
                                .expect("writing the policy report")
                        }
                        None => writeln!(out, "    {} {}", rule.protocol.name(), rule.host)
                            .expect("writing the policy report"),
                    };
                }
            }
        }
    }
    for rule in &policy.network.deny {
        match rule.port {
            Some(port) => {
                writeln!(out, "  deny {}:{port}", rule.host).expect("writing the policy report")
            }
            None => writeln!(out, "  deny {}", rule.host).expect("writing the policy report"),
        };
    }
    writeln!(
        out,
        "  dns: {} ({})",
        policy.network.dns.name(),
        if policy.network.dns_allowed() {
            "answered by the forwarder"
        } else {
            "dropped"
        }
    )
    .expect("writing the policy report");
    writeln!(out, "  bind_ports: {:?}", policy.network.bind_ports)
        .expect("writing the policy report");
    writeln!(out, "  publish_ports: {:?}", policy.network.publish_ports)
        .expect("writing the policy report");
    match policy.network.broker {
        Some(crate::policy::Broker::External(addr, port)) => {
            writeln!(
                out,
                "  broker: {addr}:{port} (set by {})",
                policy.network.broker_source.as_deref().unwrap_or("unknown")
            )
            .expect("writing the policy report");
        }
        Some(crate::policy::Broker::Builtin) => {
            writeln!(
                out,
                "  broker: builtin (set by {})",
                policy.network.broker_source.as_deref().unwrap_or("unknown")
            )
            .expect("writing the policy report");
        }
        None => {}
    }
    // The same decision a run with this invocation would make, refusal
    // included: a policy the host cannot honour shows as refused here rather
    // than as a mode that would never come into force.
    let decision = network_decision_for_show(policy);
    match &decision {
        Ok(decision) => writeln!(
            out,
            "  mode: {} ({}: {})",
            decision.mode.name(),
            decision.source,
            decision.reason
        )
        .expect("writing the policy report"),
        Err(err) => writeln!(out, "  mode: refused ({err})").expect("writing the policy report"),
    }
    let mode = decision
        .map(|decision| decision.mode)
        .unwrap_or(network::NetworkMode::LandlockOnly);

    if !policy.http.intercept.is_empty()
        || !policy.http.allow.is_empty()
        || !policy.http.deny.is_empty()
        || !policy.http.credentials.is_empty()
        || policy.http.log.is_some()
    {
        writeln!(out, "http:").expect("writing the policy report");
        if let Some(source) = &policy.http.source {
            writeln!(out, "  rules from {source}").expect("writing the policy report");
        }
        if !policy.http.intercept.is_empty() {
            let hosts = policy
                .http
                .intercept
                .iter()
                .map(|host| host.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(out, "  intercept: {hosts}").expect("writing the policy report");
        }
        for (list, rules) in [("allow", &policy.http.allow), ("deny", &policy.http.deny)] {
            for rule in rules {
                let host = match rule.port {
                    Some(port) => format!("{}:{port}", rule.host),
                    None => rule.host.to_string(),
                };
                let head = if rule.methods.is_empty() && rule.path.is_none() {
                    host
                } else {
                    let methods = if rule.methods.is_empty() {
                        "*".to_owned()
                    } else {
                        rule.methods.join(",")
                    };
                    let path = rule
                        .path
                        .as_ref()
                        .map(|p| p.to_string())
                        .unwrap_or_default();
                    format!("{methods} {host}{path}")
                };
                writeln!(out, "  {list} {head}").expect("writing the policy report");
            }
        }
        for credential in &policy.http.credentials {
            let auth = match &credential.auth {
                crate::policy::AuthShape::Bearer => "bearer".to_owned(),
                crate::policy::AuthShape::Header(name) => format!("header:{name}"),
            };
            let source = match &credential.source {
                crate::policy::CredentialSource::Env(name) => format!("env:{name}"),
                crate::policy::CredentialSource::File(path) => {
                    format!("file:{}", path.display())
                }
                crate::policy::CredentialSource::Fd(fd) => format!("fd:{fd}"),
            };
            writeln!(
                out,
                "  credential {} as {auth} from {source}",
                credential.host
            )
            .expect("writing the policy report");
        }
        if let Some(log) = &policy.http.log {
            writeln!(out, "  log: {} (appended as the caller)", log.display())
                .expect("writing the policy report");
        }
    }

    writeln!(out, "devices:").expect("writing the policy report");
    if policy.devices.is_empty() {
        writeln!(out, "  (none)").expect("writing the policy report");
    }
    for rule in &policy.devices {
        writeln!(
            out,
            "  {} {}",
            access_flags(rule.access),
            rule.path.display()
        )
        .expect("writing the policy report");
    }

    print_resources(out, policy);
    print_workspace(out, policy);

    print_hooks(out, hooks);
    if !policy.fuse.is_empty() {
        writeln!(out, "mounts:").expect("writing the policy report");
    }
    for mount in &policy.fuse {
        writeln!(out, "  {} at {}", mount.command, mount.at.display())
            .expect("writing the policy report");
    }

    let world = World::derive(target, policy, crate::backend::isolation::available());
    writeln!(out, "home: {}", world.home_inside.display()).expect("writing the policy report");
    if let Some(kept) = &world.home_host {
        writeln!(out, "  (private; kept in {})", kept.display())
            .expect("writing the policy report");
    }

    writeln!(out, "environment:").expect("writing the policy report");
    for (name, value) in world::environment(policy, &world, Some(network::Inherited::publish(mode)))
    {
        let (name, value) = (name.to_string_lossy(), value.to_string_lossy());
        let origin = if policy.env.set.contains_key(name.as_ref()) {
            "set"
        } else if policy.env.passes(&name) {
            "passed"
        } else {
            "base"
        };
        writeln!(out, "  {name}={value}  ({origin})").expect("writing the policy report");
    }
    if policy.env.set.contains_key("PATH") || policy.env.passes("PATH") {
        return;
    }
    for dir in &policy.env.path {
        if let Err(reason) = world::search_dir(policy, dir) {
            writeln!(out, "  {} is not on PATH: {reason}", dir.display())
                .expect("writing the policy report");
            continue;
        }
        for target in missing_programs(dir) {
            writeln!(
                out,
                "  {} has programs that are links to {}, which does not exist",
                dir.display(),
                target.display()
            )
            .expect("writing the policy report");
        }
    }
}

/// What the links in `dir` lead to and is not there, as when a version manager
/// was moved and its shims were not.
fn missing_programs(dir: &Path) -> BTreeSet<PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| !path.exists())
        .filter_map(|path| std::fs::read_link(path).ok())
        .collect()
}

/// Print the workspace overlay of a policy, with what set each part of it.
fn print_workspace(out: &mut impl io::Write, policy: &Policy) {
    let workspace = &policy.workspace;
    let Some(overlay) = &workspace.overlay else {
        return;
    };
    let source = |source: &Option<String>| match source {
        Some(source) => format!("set by {source}"),
        None => "the default".to_owned(),
    };
    let project = overlay.canonicalize().unwrap_or_else(|_| overlay.clone());
    let mut lines = vec![
        format!(
            "overlay: {} ({})",
            overlay.display(),
            source(&workspace.overlay_source)
        ),
        format!(
            "on_exit: {} ({})",
            workspace.on_exit.name(),
            source(&workspace.on_exit_source)
        ),
        format!(
            "storage: {} ({})",
            workspace.storage.name(),
            source(&workspace.storage_source)
        ),
        format!(
            "disk: {} ({})",
            workspace::layer::size(workspace::cap(policy)),
            source(&workspace.disk_source)
        ),
    ];
    if let Some(granted) = workspace::overridden(policy, &project) {
        lines.push(format!(
            "note: {}",
            workspace::override_note(&project, &granted)
        ));
    }
    writeln!(out, "workspace:").expect("writing the policy report");
    for line in lines {
        writeln!(out, "  {line}").expect("writing the policy report");
    }
}

/// Print each limit that is set, by the name a config gives it. The one on a
/// workspace's storage is printed with the workspace.
fn print_resources(out: &mut impl io::Write, policy: &Policy) {
    let limits = &policy.resources;
    let shown_later = policy.workspace.overlay.is_some();
    let disk = limits.disk_bytes.filter(|_| !shown_later);
    let bytes = |limit: Option<u64>| limit.map(workspace::layer::size);
    let count = |limit: Option<u64>| limit.map(|count| count.to_string());
    let dir = limits.tmp_dir.as_ref();
    let set = [
        ("memory", bytes(limits.memory_bytes)),
        ("address_space", bytes(limits.address_space_bytes)),
        ("pids_max", count(limits.pids_max)),
        ("open_files", count(limits.open_files)),
        ("cpu_percent", count(limits.cpu_percent.map(u64::from))),
        ("file_max", bytes(limits.file_bytes)),
        ("tmp_size", bytes(limits.tmp_bytes)),
        ("shm_size", bytes(limits.shm_bytes)),
        ("tmp_dir", dir.map(|dir| dir.display().to_string())),
        ("disk", bytes(disk)),
        ("caches", bytes(limits.cache_bytes)),
    ];
    writeln!(out, "resources:").expect("writing the policy report");
    if set.iter().all(|(_, limit)| limit.is_none()) {
        writeln!(out, "  (no limits)").expect("writing the policy report");
    }
    for (name, limit) in set {
        if let Some(limit) = limit {
            writeln!(out, "  {name}: {limit}").expect("writing the policy report");
        }
    }
}

fn access_flags(access: Access) -> String {
    let mut flags = String::new();
    flags.push(if access.contains(Access::READ) {
        'r'
    } else {
        '-'
    });
    flags.push(if access.contains(Access::WRITE) {
        'w'
    } else {
        '-'
    });
    flags.push(if access.contains(Access::EXECUTE) {
        'x'
    } else {
        '-'
    });
    // Socket connect is its own grant, so it carries its own letter: a run
    // with read on a directory of sockets must not read as able to talk to
    // them.
    flags.push(if access.contains(Access::CONNECT) {
        'c'
    } else {
        '-'
    });
    flags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::trust::report_commands;
    use crate::policy::Egress;

    /// `show` prints the destination rules and the DNS decision, without
    /// resolving any name: what a policy says is the answer, not what a name
    /// happens to point at today.
    #[test]
    fn show_lists_the_destination_rules_and_the_dns_decision() {
        use crate::policy::{DenyRule, Destination, DnsSetting, EgressRule, Protocol};

        let target = std::path::PathBuf::from("/bin/true");
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(vec![
            EgressRule {
                host: Destination::Name("api.example.com".to_owned()),
                protocol: Protocol::Tcp,
                port: Some(443),
            },
            EgressRule {
                host: Destination::Block(std::net::IpAddr::V4("203.0.113.0".parse().unwrap()), 24),
                protocol: Protocol::Udp,
                port: Some(53),
            },
        ]);
        policy.network.deny = vec![DenyRule {
            host: Destination::Address(std::net::IpAddr::V4("169.254.169.254".parse().unwrap())),
            port: Some(80),
        }];
        policy.network.dns = DnsSetting::Allow;

        let mut out = Vec::new();
        print_policy_to(&mut out, &policy, &Hooks::default(), &target);
        let report = String::from_utf8(out).unwrap();

        assert!(report.contains("  egress: allowed to:"), "{report}");
        assert!(report.contains("    tcp api.example.com:443"), "{report}");
        assert!(report.contains("    udp 203.0.113.0/24:53"), "{report}");
        assert!(report.contains("  deny 169.254.169.254:80"), "{report}");
        assert!(
            report.contains("  dns: allow (answered by the forwarder)"),
            "{report}"
        );
    }

    /// `show` resolves and prints the effective policy, and the hooks are part
    /// of what a policy does, so they belong in the report beside the rest.
    ///
    /// The report is driven through `print_policy`, not through `print_hooks`
    /// directly, because the wiring is what this is guarding: a test that calls
    /// `print_hooks` itself stays green when the call inside `print_policy` is
    /// deleted, which is the failure the section exists to prevent.
    #[test]
    fn show_lists_the_hooks_a_config_runs() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("prog");
        let hooks = Hooks {
            pre_launch: vec!["echo INSTALLING DEPENDENCIES".into()],
            post_exit: vec!["echo CLEANING UP".into()],
        };

        let mut out = Vec::new();
        print_policy_to(&mut out, &Policy::default(), &hooks, &target);
        let report = String::from_utf8(out).unwrap();

        assert!(report.contains("hooks:"), "{report}");
        assert!(
            report.contains("pre_launch: echo INSTALLING DEPENDENCIES"),
            "{report}"
        );
        assert!(report.contains("post_exit: echo CLEANING UP"), "{report}");
    }

    /// The broker's HTTP rules are part of the effective policy, so `show`
    /// reports them: the broker, the intercept list, every rule, and each
    /// credential's host, auth shape and source kind and name. Never a value:
    /// a report the caller pastes into a chat must not carry a secret.
    #[test]
    fn show_lists_the_broker_the_rules_and_the_credential_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("prog");
        let mut policy = Policy::default();
        policy.network.broker = Some(crate::policy::Broker::Builtin);
        policy.network.broker_source = Some("flag --egress-proxy".to_owned());
        policy.http = crate::policy::HttpPolicy {
            intercept: vec![
                crate::policy::HttpHost::parse("api.anthropic.com").unwrap(),
                crate::policy::HttpHost::parse("*.github.com").unwrap(),
            ],
            allow: vec![
                crate::policy::HttpRule {
                    host: crate::policy::HttpHost::parse("api.anthropic.com").unwrap(),
                    port: None,
                    methods: vec!["POST".into()],
                    path: crate::policy::HttpPath::parse("/v1/*"),
                },
                crate::policy::HttpRule {
                    host: crate::policy::HttpHost::parse("registry.npmjs.org").unwrap(),
                    port: Some(443),
                    methods: Vec::new(),
                    path: None,
                },
            ],
            deny: vec![crate::policy::HttpRule {
                host: crate::policy::HttpHost::parse("api.github.com").unwrap(),
                port: None,
                methods: vec!["DELETE".into()],
                path: None,
            }],
            credentials: vec![
                crate::policy::CredentialBinding {
                    host: crate::policy::HttpHost::parse("api.anthropic.com").unwrap(),
                    auth: crate::policy::AuthShape::Header("x-api-key".into()),
                    source: crate::policy::CredentialSource::Env("ANTHROPIC_API_KEY".into()),
                },
                crate::policy::CredentialBinding {
                    host: crate::policy::HttpHost::parse("api.github.com").unwrap(),
                    auth: crate::policy::AuthShape::Bearer,
                    source: crate::policy::CredentialSource::Fd(3),
                },
            ],
            log: Some(dir.path().join("http-log.jsonl")),
            source: Some("~/.config/bailey/config.toml".into()),
        };

        let mut out = Vec::new();
        print_policy_to(&mut out, &policy, &Hooks::default(), &target);
        let report = String::from_utf8(out).unwrap();

        assert!(
            report.contains("  broker: builtin (set by flag --egress-proxy)"),
            "{report}"
        );
        assert!(report.contains("http:"), "{report}");
        assert!(
            report.contains("  rules from ~/.config/bailey/config.toml"),
            "{report}"
        );
        assert!(
            report.contains("  intercept: api.anthropic.com, *.github.com"),
            "{report}"
        );
        assert!(
            report.contains("  allow POST api.anthropic.com/v1/*"),
            "{report}"
        );
        assert!(
            report.contains("  allow registry.npmjs.org:443"),
            "{report}"
        );
        assert!(report.contains("  deny DELETE api.github.com"), "{report}");
        assert!(
            report.contains(
                "  credential api.anthropic.com as header:x-api-key from env:ANTHROPIC_API_KEY"
            ),
            "{report}"
        );
        assert!(
            report.contains("  credential api.github.com as bearer from fd:3"),
            "{report}"
        );
        let log_path = dir.path().join("http-log.jsonl");
        assert!(
            report.contains(&format!(
                "  log: {} (appended as the caller)",
                log_path.display()
            )),
            "{report}"
        );
        // The env name is printed, never a value of it.
        assert!(!report.contains("sk-ant"), "{report}");
    }

    /// A policy that runs no hooks prints no section, so the report of a config
    /// without any is the one it always was. Driven through the same path, so
    /// the pair fails if either half of the wiring goes.
    #[test]
    fn no_hooks_prints_no_hooks_section() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("prog");
        let config = dir.path().join("bailey.toml");
        std::fs::write(&config, "[filesystem]\nread = [\"/granted\"]").unwrap();

        let mut trusted = Vec::new();
        report_commands(&mut trusted, &crate::config::check(&config).unwrap()).unwrap();

        let mut shown = Vec::new();
        print_policy_to(&mut shown, &Policy::default(), &Hooks::default(), &target);
        let report = String::from_utf8(shown).unwrap();

        assert!(
            trusted.is_empty(),
            "no hooks to name: {:?}",
            String::from_utf8_lossy(&trusted)
        );
        assert!(
            !report.contains("hooks:"),
            "a policy with no hooks prints no hooks section: {report}"
        );
    }
}
