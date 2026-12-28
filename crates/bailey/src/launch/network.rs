//! The network of a run: what the policy asks for, and its setup.

use crate::backend::{forward, isolation, network, world};
use crate::cli::flags::{NetworkArgs, apply_network_flags};
use crate::hooks::Lifecycle;
use crate::launch::broker::{
    BuiltinSpawn, resolve_credential_values, set_proxy_variables, wrap_builtin_broker,
};
use crate::launch::firewall::{
    Pin, egress_ruleset, lock_egress_to_broker, pin_destinations, run_nft,
};
use crate::launch::helpers::resolve_helper;
use crate::launch::namespace::{Wrapped, wrap_in_private_namespace};
use crate::policy::{Egress, Policy, PortForward};

/// Reject resolved network settings that contradict each other.
///
/// The check runs after the flags are mapped on, so a flag can rescue a
/// contradiction a config layer wrote: `mode = "host"` beside a forward is
/// refused, but `--proxy-net` beside the same forward raises the mode above
/// the refusal. Every refusal names the layer or flag that set each side.
pub(crate) fn check_network_contradictions(
    policy: &Policy,
    forwards: &[PortForward],
    publishes: &[u16],
) -> anyhow::Result<()> {
    if policy.network.mode == crate::policy::NetworkMode::Host {
        let source = &policy.network.mode_source;
        if let Some((addr, port)) = policy
            .network
            .broker
            .and_then(crate::policy::Broker::external)
        {
            anyhow::bail!(
                "host mode ({source}) cannot hold the broker at {addr}:{port} \
                 ({}), which needs a private namespace",
                policy.network.broker_source.as_deref().unwrap_or("unknown")
            );
        }
        if !publishes.is_empty() {
            anyhow::bail!(
                "host mode ({source}) cannot publish ports, which need a \
                 network namespace of the run's own"
            );
        }
        // Denied-egress forwards are carried by the backend in the namespace
        // the policy builds anyway, so they need nothing host mode gives up.
        // Only forwards under allowed egress need the private namespace.
        if !forwards.is_empty() && !matches!(policy.network.egress, Egress::DenyAll) {
            anyhow::bail!(
                "host mode ({source}) cannot forward ports under allowed \
                 egress, which needs a private namespace"
            );
        }
        if policy.network.needs_egress_namespace() {
            anyhow::bail!(
                "host mode ({source}) cannot carry the policy's destination, \
                 UDP and deny rules, which are enforced in the private \
                 namespace's netfilter rules; drop the rules or the host mode"
            );
        }
    }
    if let Some(source) = &policy.network.broker_source {
        if !forwards.is_empty() {
            anyhow::bail!(
                "the broker set by {source} must remain the only egress, so \
                 the policy's forwards cannot be carried"
            );
        }
        if !publishes.is_empty() {
            anyhow::bail!(
                "the broker set by {source} leaves no route for the host to \
                 reach a published port, so the publications cannot be carried"
            );
        }
    }
    Ok(())
}

/// The user namespace limit the proxy namespace holds.
///
/// With the isolation layer running, the run's own namespace nests inside the
/// proxy namespace and spends its single slot. With the target running in the
/// proxy namespace directly, nothing may be created beneath it at all.
pub(crate) fn proxy_guard_limit(no_isolate: bool) -> u32 {
    if no_isolate { 0 } else { 1 }
}

/// Select forwards carried by pasta rather than the denied-egress backend.
///
/// A forward under a denied egress is the backend's to carry, in the empty
/// namespace the policy builds anyway, so the list is kept whole for the
/// decision to see: a nested run refuses it there, where the namespace it
/// needs cannot be made.
pub(crate) fn collect_forwards(
    policy: &Policy,
    no_isolate: bool,
) -> anyhow::Result<Vec<PortForward>> {
    if policy.forwards.is_empty() {
        return Ok(Vec::new());
    }
    if !matches!(policy.network.egress, Egress::DenyAll) && no_isolate {
        anyhow::bail!("port forwards need namespace isolation; remove --no-isolate");
    }
    forward::validate(&policy.forwards, &policy.network.bind_ports).map_err(anyhow::Error::msg)
}

/// Merge the sandbox ports to publish on host loopback, from the flag and the
/// policy.
pub(crate) fn collect_publish_ports(
    policy: &Policy,
    args: &NetworkArgs,
    no_isolate: bool,
) -> anyhow::Result<Vec<u16>> {
    let mut publishes: Vec<u16> = Vec::new();
    for port in args
        .publish_port
        .iter()
        .chain(policy.network.publish_ports.iter())
    {
        if *port == 0 {
            anyhow::bail!("a published port must be a real port, not 0");
        }
        if !publishes.contains(port) {
            publishes.push(*port);
        }
    }
    if publishes.is_empty() {
        return Ok(publishes);
    }
    if matches!(policy.network.egress, Egress::DenyAll) {
        anyhow::bail!(
            "published ports need allowed egress; a denied network keeps the \
             sandbox unreachable"
        );
    }
    if no_isolate {
        anyhow::bail!("published ports need namespace isolation; remove --no-isolate");
    }
    for forward in &policy.forwards {
        if publishes.contains(&forward.port) {
            anyhow::bail!(
                "port {} is both forwarded and published; one sandbox port \
                 cannot be an inbound forward and a published listener",
                forward.port
            );
        }
        if publishes.contains(&forward.host_port) {
            anyhow::bail!(
                "published port {} is the host side of a forward; the \
                 publication listener would take the port the forward needs",
                forward.host_port
            );
        }
    }
    Ok(publishes)
}

/// What the host can provide for a network decision.
fn host_network_caps() -> network::HostCapabilities {
    network::HostCapabilities {
        user_namespaces: isolation::available(),
        pasta: resolve_helper("pasta").is_ok(),
        nft: resolve_helper("nft").is_ok(),
    }
}

/// The decision a run would make for `policy` with these forwards and
/// publications, whatever network this process starts in.
pub(crate) fn network_decision(
    policy: &Policy,
    forwards: &[PortForward],
    publishes: &[u16],
) -> anyhow::Result<network::NetworkDecision> {
    // Inside a sandbox the host cannot provide anything: the outer filter
    // refuses every namespace this run could try to build, and the decision
    // must say what that costs rather than probe for it.
    let nested = world::inside_sandbox();
    let caps = if nested {
        network::HostCapabilities {
            user_namespaces: false,
            pasta: false,
            nft: false,
        }
    } else {
        host_network_caps()
    };
    network::decide(policy, &caps, nested, forwards, publishes)
}

/// Whether the host holds a routable IPv6 address of its own.
///
/// Read rather than assumed, because a namespace given a v6 route the host
/// cannot follow makes a program try v6 and wait for it to fail. A global-scope
/// address on something other than loopback is the signal that v6 goes
/// anywhere at all.
pub(crate) fn host_has_ipv6() -> bool {
    match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(contents) => ipv6_global_present(&contents),
        // Reading nothing is as good a reason as any to stay on IPv4.
        Err(_) => false,
    }
}

/// Whether `/proc/net/if_inet6` names a global-scope address off the loopback.
///
/// Each line is an address, an interface index, a prefix length, a scope, a set
/// of flags, and a device name. Scope `00` is global; loopback and link-local
/// carry their own and reach nowhere off the host.
fn ipv6_global_present(if_inet6: &str) -> bool {
    if_inet6.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let scope = fields.nth(3);
        let device = fields.nth(1);
        scope == Some("00") && device != Some("lo")
    })
}

/// Establish shared network confinement before hooks or target execution.
///
/// Flags are mapped onto the resolved policy as its highest layer, the
/// contradictions are refused, and one decision covers the wrap, the lockdown,
/// and what the backend reports. The hooks begin once the network is ready, in
/// the process that stays outside it. Returns what the caller should do,
/// whether the caller now runs beneath the guard user namespace of a private
/// namespace this process created, and the decision for the backend to report.
pub(crate) fn prepare_network(
    policy: &mut Policy,
    args: &NetworkArgs,
    guard_limit: u32,
    announce: bool,
    bundle: Option<&std::path::Path>,
    hooks: &Lifecycle,
) -> anyhow::Result<(Wrapped, bool, Option<network::NetworkDecision>, Vec<Pin>)> {
    let no_isolate = guard_limit == 0;
    apply_network_flags(policy, args)?;
    // --no-isolate promises a run of Landlock and seccomp alone, so automatic
    // mode does not hand back a namespace with it. A policy or flag that asks
    // for the private network outright is still honoured: the request is the
    // user's, the fallback is ours.
    if no_isolate && policy.network.mode == crate::policy::NetworkMode::Auto {
        policy.network.mode = crate::policy::NetworkMode::Host;
        policy.network.mode_source = "flag --no-isolate".to_owned();
    }
    // Validate publications first: a run that asks for both should be told
    // about the publication it got wrong, not about a forward it configured
    // correctly.
    let publishes = collect_publish_ports(policy, args, no_isolate)?;
    let forwards = collect_forwards(policy, no_isolate)?;
    // `/etc/hosts` can only be replaced where bailey builds the root, so a
    // hostname rule without the isolation layer would resolve into a rule
    // nothing pins and nothing enforces. Address and CIDR rules need only the
    // namespace, so they are not asked for here. This runs ahead of the
    // contradiction checks because it is the specific reason: with
    // `--no-isolate` there is no root to pin into under any mode.
    if no_isolate && policy.network.needs_pinning() {
        anyhow::bail!(
            "--no-isolate provides no root to pin `/etc/hosts` into, so the \
             policy's hostname rules cannot be honoured; name addresses or \
             CIDR blocks instead, or run with isolation"
        );
    }
    // The private network's DNS contract names one forwarder, written into
    // a generated `resolv.conf`. Under `--no-isolate` there is no root to
    // place it in: the target reads the host's resolver, whose address the
    // namespace's own table drops on the port, so every lookup would fail
    // at runtime. A denied DNS setting needs no forwarder and stays
    // honoured.
    if no_isolate
        && policy.network.dns_allowed()
        && policy.network.mode == crate::policy::NetworkMode::Private
    {
        anyhow::bail!(
            "--no-isolate provides no root to place a generated `resolv.conf` \
             into, so the private network's DNS forwarder cannot be named and \
             the target's questions would be dropped; run with isolation, or \
             set dns = \"deny\" and name addresses or CIDR blocks"
        );
    }
    check_network_contradictions(policy, &forwards, &publishes)?;
    crate::config::check_http_broker(policy)?;
    // A credential's `env:` name leaves with the value alone: it is denied
    // from the target's environment whatever a `pass` says, and a `pass`
    // that would have forwarded one says so.
    for binding in &policy.http.credentials {
        if let crate::policy::CredentialSource::Env(name) = &binding.source {
            if policy.env.passes(name) {
                eprintln!(
                    "bailey: env pass would forward {name}, the credential \
                     for {}; it is denied",
                    binding.host
                );
            }
            policy.env.deny.push(name.clone());
        }
    }
    // A secret that cannot be read refuses the run before anything forks,
    // exactly as a policy that cannot resolve does.
    let builtin_spawn = if policy.network.broker == Some(crate::policy::Broker::Builtin) {
        let credentials = resolve_credential_values(policy)?;
        Some(BuiltinSpawn {
            config: crate::broker::BrokerConfig {
                version: crate::broker::BROKER_PROTOCOL_VERSION,
                http: policy.http.clone(),
                credentials,
                log: policy.http.log.is_some(),
            },
            log_path: policy.http.log.clone(),
        })
    } else {
        None
    };
    // Resolved on the host before anything forks, so the creator and the run
    // see the same addresses and an unresolvable name refuses the run before
    // a namespace is built.
    let pins = pin_destinations(policy)?;
    let decision = network_decision(policy, &forwards, &publishes)?;

    let dns_forward = policy.network.dns_allowed();
    let made_the_namespace = match decision.mode {
        network::NetworkMode::Private | network::NetworkMode::Brokered => {
            // The built-in broker needs the namespace and nothing else: no
            // pasta, no nft, so it works where neither exists. Its path
            // replaces both.
            let wrapped = if let Some(spawn) = builtin_spawn {
                wrap_builtin_broker(spawn, announce, guard_limit, bundle, hooks)?
            } else {
                wrap_in_private_namespace(
                    policy.network.broker,
                    &forwards,
                    &publishes,
                    guard_limit,
                    dns_forward,
                    hooks,
                )?
            };
            match wrapped {
                (Wrapped::Parent(code), _) => {
                    return Ok((Wrapped::Parent(code), false, Some(decision), pins));
                }
                (Wrapped::Creator, builtin_port) => {
                    // The broker was released only after it answered ready,
                    // so its listener is live before the target exists.
                    if let Some(port) = builtin_port {
                        set_proxy_variables(policy, port);
                    }
                    true
                }
                (Wrapped::Unwrapped, _) => false,
            }
        }
        network::NetworkMode::Isolated | network::NetworkMode::LandlockOnly => {
            hooks.begin()?;
            false
        }
    };

    // Inside the namespace now, whether by the wrap above or a re-exec into it.
    // The lockdown goes on before the target is confined and run, so there is
    // no window in which the target has both a network and no egress rule.
    match policy.network.broker {
        Some(crate::policy::Broker::Builtin) => {
            // The built-in path did its own permitting and proxy variables
            // inside the wrap match above, where the handoff's port was in
            // hand. The namespace has no route, so there is no rule to
            // install and no firewall to depend on.
        }
        Some(crate::policy::Broker::External(addr, port)) => {
            // Only the process that created the namespace installs a rule in it.
            // This is not a check on something a caller said; it is which branch of
            // the fork above this process took, and a caller cannot choose that.
            if !made_the_namespace {
                anyhow::bail!(
                    "--egress-proxy installs its firewall rule in a network namespace of \
                     this run's own, and none was created; the run is refused"
                );
            }
            lock_egress_to_broker(addr, port)?;
        }
        None if made_the_namespace => {
            // The rules are the boundary in this mode, so a table that cannot be
            // installed refuses the run: what the policy allows would otherwise
            // be whatever nft's absence leaves open.
            let ruleset = egress_ruleset(&pins, &policy.network, &forwards, &publishes);
            if let Err(err) = run_nft(&ruleset) {
                anyhow::bail!(
                    "the egress rules could not be installed, so the run is refused: {err}"
                );
            }
            for forward in &forwards {
                if announce {
                    eprintln!(
                        "bailey: forward 127.0.0.1:{} to host port {} through pasta",
                        forward.port, forward.host_port
                    );
                }
            }
            for port in &publishes {
                if announce {
                    eprintln!(
                        "bailey: publish host 127.0.0.1:{port} to sandbox port {port} through pasta"
                    );
                }
            }
            if !forwards.is_empty() {
                policy.forwards.clear();
            }
            if !publishes.is_empty() {
                // A policy that lists ports holds the target to them, and one it
                // publishes is one it means to bind.
                let listed = &mut policy.network.bind_ports;
                if !listed.is_empty() {
                    listed.extend_from_slice(&publishes);
                }
                policy.network.publish_ports.clear();
            }
        }
        None => {}
    }

    Ok((
        if made_the_namespace {
            Wrapped::Creator
        } else {
            Wrapped::Unwrapped
        },
        made_the_namespace,
        Some(decision),
        pins,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::flags::test_args::{proxy_args, publish_args};
    use crate::hooks::Hooks;

    fn parsed_proxy_forwards(
        policy: &Policy,
        options: &[&str],
    ) -> anyhow::Result<Vec<PortForward>> {
        let args = proxy_args(options);
        collect_forwards(policy, args.no_isolate)
    }

    #[test]
    fn online_forwards_collect_without_a_flag() {
        let mut policy = Policy::default();
        policy.forwards.push(PortForward {
            port: 8081,
            host_port: 8080,
        });
        // A denied egress keeps the forwards for the backend, which carries
        // them in the namespace the policy builds anyway.
        assert_eq!(
            parsed_proxy_forwards(&policy, &[]).unwrap(),
            policy.forwards
        );
        assert_eq!(
            parsed_proxy_forwards(&policy, &["--proxy-net"]).unwrap(),
            policy.forwards
        );
        assert_eq!(
            parsed_proxy_forwards(&policy, &["--no-proxy-net"]).unwrap(),
            policy.forwards
        );
        assert_eq!(
            parsed_proxy_forwards(&policy, &["--egress-proxy", "169.254.169.1:8443"]).unwrap(),
            policy.forwards
        );
        policy.network.egress = Egress::AllowAll;
        // Allowed egress hands the forwards to pasta, which needs isolation.
        assert!(parsed_proxy_forwards(&policy, &["--proxy-net", "--no-isolate"]).is_err());
        assert_eq!(
            parsed_proxy_forwards(&policy, &["--proxy-net"]).unwrap(),
            policy.forwards
        );
    }

    #[test]
    fn published_ports_collect_from_the_flag_and_the_policy() {
        let args = publish_args(&["--publish-port", "3800"]);
        let policy = |egress: Egress, publish: &[u16]| {
            let mut policy = Policy::default();
            policy.network.egress = egress;
            policy.network.publish_ports = publish.to_vec();
            policy
        };
        assert_eq!(
            collect_publish_ports(&policy(Egress::AllowAll, &[]), &args, false).unwrap(),
            vec![3800]
        );
        // The policy's own publications merge with the flag's, without
        // repeating one.
        assert_eq!(
            collect_publish_ports(
                &policy(Egress::AllowAll, &[3800, 4000]),
                &publish_args(&["--publish-port", "3800"]),
                false
            )
            .unwrap(),
            vec![3800, 4000]
        );
        assert!(collect_publish_ports(&policy(Egress::DenyAll, &[]), &args, false).is_err());
        assert!(collect_publish_ports(&policy(Egress::AllowAll, &[]), &args, true).is_err());
        assert!(
            collect_publish_ports(
                &policy(Egress::AllowAll, &[]),
                &publish_args(&["--publish-port", "0"]),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn published_ports_do_not_collide_with_forwards() {
        let mut policy = Policy::default();
        policy.network.egress = Egress::AllowAll;
        policy.forwards.push(PortForward {
            port: 8081,
            host_port: 8080,
        });
        let publish = |port: &str| {
            let args = publish_args(&["--publish-port", port]);
            collect_publish_ports(&policy, &args, false)
        };
        assert!(publish("8081").is_err(), "the forward's sandbox port");
        assert!(publish("8080").is_err(), "the forward's host port");
        assert_eq!(publish("3800").unwrap(), vec![3800]);
    }

    /// Each contradictory combination the policy-config delta names, refused
    /// with both sides named.
    #[test]
    fn contradictory_network_settings_are_refused_naming_the_layers() {
        let forward = PortForward {
            port: 8081,
            host_port: 8080,
        };
        let forwards = [forward];
        let host_mode = |broker: bool, broker_source: &str| {
            let mut policy = Policy::default();
            policy.network.egress = Egress::AllowAll;
            policy.network.mode = crate::policy::NetworkMode::Host;
            policy.network.mode_source = "/global/bailey.toml".to_owned();
            if broker {
                policy.network.broker = Some(crate::policy::Broker::External(
                    "169.254.169.1".parse().unwrap(),
                    8443,
                ));
                policy.network.broker_source = Some(broker_source.to_owned());
            }
            policy
        };

        // Host mode with a broker.
        let err = check_network_contradictions(&host_mode(true, "/global/bailey.toml"), &[], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("host mode"), "{err}");
        assert!(err.contains("/global/bailey.toml"), "{err}");
        assert!(err.contains("169.254.169.1:8443"), "{err}");

        // Host mode with published ports.
        let err = check_network_contradictions(&host_mode(false, ""), &[], &[3800])
            .unwrap_err()
            .to_string();
        assert!(err.contains("host mode"), "{err}");
        assert!(err.contains("/global/bailey.toml"), "{err}");

        // Host mode with forwards under allowed egress.
        let err = check_network_contradictions(&host_mode(false, ""), &forwards, &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("host mode"), "{err}");
        assert!(err.contains("forward"), "{err}");

        // A broker with forwards, and a broker with published ports.
        let mut brokered = Policy::default();
        brokered.network.egress = Egress::AllowAll;
        brokered.network.broker = Some(crate::policy::Broker::External(
            "169.254.169.1".parse().unwrap(),
            8443,
        ));
        brokered.network.broker_source = Some("/project/bailey.toml".to_owned());
        let err = check_network_contradictions(&brokered, &forwards, &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("broker"), "{err}");
        assert!(err.contains("/project/bailey.toml"), "{err}");
        let err = check_network_contradictions(&brokered, &[], &[3800])
            .unwrap_err()
            .to_string();
        assert!(err.contains("broker"), "{err}");
        assert!(err.contains("/project/bailey.toml"), "{err}");

        // A mode the flags raised above the refusal is no contradiction: this
        // is how --proxy-net rescues a config layer that asked for host mode
        // beside a forward.
        let mut rescued = host_mode(false, "");
        rescued.network.mode = crate::policy::NetworkMode::Private;
        rescued.network.mode_source = "flag --proxy-net".to_owned();
        check_network_contradictions(&rescued, &forwards, &[]).unwrap();

        // A denied-egress forward needs no private namespace, so host mode
        // beside one is no contradiction: the backend carries it in the
        // namespace the policy builds anyway.
        let mut denied = host_mode(false, "");
        denied.network.egress = Egress::DenyAll;
        check_network_contradictions(&denied, &forwards, &[]).unwrap();
    }

    /// `--no-isolate` downgrades the mode to host after resolution, so the
    /// destination rules a profile or project config set would arrive in a
    /// namespace nothing enforces them in. That downgrade is refused, and the
    /// message names what to drop.
    #[test]
    fn the_no_proxy_net_flag_cannot_drop_destination_rules() {
        use crate::policy::Destination;
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(vec![crate::policy::EgressRule {
            host: Destination::Name("api.example.com".to_owned()),
            protocol: crate::policy::Protocol::Tcp,
            port: Some(443),
        }]);
        policy.network.mode = crate::policy::NetworkMode::Host;
        policy.network.mode_source = "flag --no-proxy-net".to_owned();
        let err = check_network_contradictions(&policy, &[], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("host mode"), "{err}");
        assert!(err.contains("--no-proxy-net"), "{err}");
    }

    /// `/etc/hosts` can only be replaced where bailey builds the root, so a
    /// hostname rule beside `--no-isolate` is refused before any namespace is
    /// built.
    #[test]
    fn no_isolate_refuses_a_hostname_rule() {
        use crate::policy::{Destination, EgressRule, Protocol};
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(vec![EgressRule {
            host: Destination::Name("api.example.com".to_owned()),
            protocol: Protocol::Tcp,
            port: Some(443),
        }]);
        let err = prepare_network(
            &mut policy,
            &NetworkArgs::default(),
            proxy_guard_limit(true),
            false,
            None,
            &Lifecycle::of(&Hooks::default()).unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("--no-isolate"), "{err}");
        assert!(err.contains("/etc/hosts"), "{err}");
    }

    /// The private network's DNS forwarder can only be named in a generated
    /// `resolv.conf`, and there is no root to place one in under
    /// `--no-isolate`: the target would read the host's resolver, whose
    /// address the namespace's own table drops on the port. The run is
    /// refused rather than left to fail at its first lookup.
    #[test]
    fn no_isolate_refuses_private_mode_when_dns_is_allowed() {
        let mut policy = Policy::default();
        policy.network.mode = crate::policy::NetworkMode::Private;
        policy.network.egress = Egress::AllowAll;
        let err = prepare_network(
            &mut policy,
            &NetworkArgs::default(),
            proxy_guard_limit(true),
            false,
            None,
            &Lifecycle::of(&Hooks::default()).unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("--no-isolate"), "{err}");
        assert!(err.contains("DNS"), "{err}");

        // A denied DNS setting needs no forwarder, so the run is honoured.
        let mut policy = Policy::default();
        policy.network.mode = crate::policy::NetworkMode::Private;
        policy.network.dns = crate::policy::DnsSetting::Deny;
        // A host without pasta, nft or user namespaces refuses private mode
        // for that reason, which is not the refusal above.
        if let Err(err) = prepare_network(
            &mut policy,
            &NetworkArgs::default(),
            proxy_guard_limit(true),
            false,
            None,
            &Lifecycle::of(&Hooks::default()).unwrap(),
        ) {
            assert!(!err.to_string().contains("--no-isolate"), "{err}");
        }
    }

    #[test]
    fn the_proxy_holds_one_slot_for_the_isolation_layer() {
        assert_eq!(proxy_guard_limit(false), 1);
        assert_eq!(proxy_guard_limit(true), 0);
    }

    #[test]
    fn a_global_v6_address_is_what_marks_the_host_as_reachable() {
        // A global-scope address on wlan0 (scope 00), alongside loopback and a
        // link-local that reach nowhere off the host.
        let with_global = "\
fe80000000000000869e56fffe032b71 04 40 20 80    wlan0
00000000000000000000000000000001 01 80 10 80       lo
24001a005b2bdc94869e56fffe032b71 04 80 00 00    wlan0
";
        assert!(ipv6_global_present(with_global));

        // Loopback and link-local only: no route off the host, so v4 alone.
        let no_global = "\
fe80000000000000869e56fffe032b71 04 40 20 80    wlan0
00000000000000000000000000000001 01 80 10 80       lo
";
        assert!(!ipv6_global_present(no_global));
        assert!(!ipv6_global_present(""));
    }
}
