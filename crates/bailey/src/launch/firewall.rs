//! The netfilter rules of a private network, and the addresses they name.

use std::net::ToSocketAddrs;
use std::time::Instant;

use crate::backend::pidfd::{Bounded, PidFd, SETUP_LIMIT};
use crate::launch::helpers::resolve_helper;
use crate::policy::{Destination, PortForward};

/// The private address a proxied session is given, in place of the host's.
///
/// Every proxied run has a network namespace to itself, so the same address in
/// each collides with nothing: a concurrent run is a separate namespace, not a
/// second interface on one.
pub(crate) const PROXY_ADDRESS_V4: &str = "10.0.2.15";

/// The length of its network's prefix. A shorter one would take the addresses
/// that container engines give to networks of their own.
pub(crate) const PROXY_PREFIX_V4: u8 = 24;

/// The private IPv6 address a proxied session is given, a ULA that routes
/// nowhere on its own; pasta translates it to the host's real source address.
pub(crate) const PROXY_ADDRESS_V6: &str = "fd00::2";

/// A hostname an egress rule names, with the addresses it resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pin {
    /// The hostname as the policy wrote it.
    pub(crate) name: String,
    /// Every address the resolver answered with, in answer order.
    pub(crate) addresses: Vec<std::net::IpAddr>,
}

/// Resolve every hostname the policy's egress rules name.
///
/// Runs on the host, before the namespace exists and the target starts. The
/// addresses feed the netfilter sets and the generated `/etc/hosts`, so the
/// destinations the namespace enforces and the ones a client dials are the
/// same addresses. A mapped answer such as `::ffff:1.2.3.4` is kept in its
/// IPv4 form, because the kernel sends a dial to it as an IPv4 packet. A name
/// that does not resolve refuses the run: a rule naming it could otherwise
/// only ever be a silent no-op.
pub(crate) fn pin_destinations(policy: &crate::policy::Policy) -> anyhow::Result<Vec<Pin>> {
    use crate::policy::{Destination, Egress};
    let mut names: Vec<String> = Vec::new();
    let mut wanted = |host: &Destination| {
        if let Destination::Name(name) = host
            && !names.contains(name)
        {
            names.push(name.clone());
        }
    };
    if let Egress::Allow(rules) = &policy.network.egress {
        for rule in rules {
            wanted(&rule.host);
        }
    }
    for rule in &policy.network.deny {
        wanted(&rule.host);
    }
    let mut pins = Vec::with_capacity(names.len());
    let mut unresolved = Vec::new();
    for name in names {
        match (name.as_str(), 0u16).to_socket_addrs() {
            Ok(addrs) => pins.push(Pin {
                name,
                addresses: addrs.map(|addr| addr.ip().to_canonical()).collect(),
            }),
            Err(err) => unresolved.push(format!("`{name}` ({err})")),
        }
    }
    if !unresolved.is_empty() {
        anyhow::bail!(
            "network rules name {}, which do not resolve; the run is refused. Name an address or CIDR block instead, or fix the name",
            unresolved.join(", ")
        );
    }
    Ok(pins)
}

/// Lock this run's own namespace to the broker, refusing setup on nft failure.
pub(crate) fn lock_egress_to_broker(addr: std::net::Ipv4Addr, port: u16) -> anyhow::Result<()> {
    // A dedicated table, so it is this rule that is added and removed and never
    // another's. IPv6 has no accept rule, so the inet chain drops it entirely.
    //
    // Loopback needs no rule of its own: the chain's policy drops whatever
    // the broker's accept rule does not admit, and the broker itself
    // refuses to dial a loopback address, so host-loopback services stay
    // out of reach while the namespace's own loopback is left to the
    // policy's verdict rather than singled out here.
    let ruleset = format!(
        "table inet bailey_egress {{\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority 0; policy drop;\n\
         \t\tip daddr {addr} tcp dport {port} accept\n\
         \t\tct state established,related accept\n\
         \t}}\n\
         }}\n"
    );

    run_nft(&ruleset).map_err(|err| {
        anyhow::anyhow!("the egress lockdown could not be installed, so the run is refused: {err}")
    })
}

/// The namespace address pasta answers DNS questions at.
///
/// A generated `resolv.conf` names it, the pasta arguments hand it to
/// `--dns-forward`, and the netfilter table admits port 53 to it alone, so
/// DNS reaches pasta's forwarder and nowhere else.
pub(crate) const DNS_FORWARDER_V4: &str = "10.0.2.3";

/// The addresses one destination rule admits, split by family.
#[derive(Default)]
struct RuleAddresses {
    v4: Vec<String>,
    v6: Vec<String>,
}

impl RuleAddresses {
    fn add(&mut self, host: &Destination, pins: &[Pin]) {
        match host {
            Destination::Any => {}
            Destination::Address(addr) => self.push_addr(*addr),
            Destination::Block(addr, prefix) => self.push_block(*addr, *prefix),
            Destination::Name(name) => {
                if let Some(pin) = pins.iter().find(|pin| &pin.name == name) {
                    for addr in &pin.addresses {
                        self.push_addr(*addr);
                    }
                }
            }
        }
    }

    fn push_addr(&mut self, addr: std::net::IpAddr) {
        match addr {
            std::net::IpAddr::V4(v4) => self.v4.push(v4.to_string()),
            std::net::IpAddr::V6(v6) => self.v6.push(v6.to_string()),
        }
    }

    /// A block enters an interval set as its masked base over the prefix, so
    /// host bits set in the config cannot widen the range past the prefix.
    /// A whole-width prefix is a single address and is written as one.
    fn push_block(&mut self, addr: std::net::IpAddr, prefix: u8) {
        match addr {
            std::net::IpAddr::V4(v4) => {
                let bits = (u32::from(v4) as u128 & mask_prefix(prefix, 32)) as u32;
                if prefix == 32 {
                    self.v4.push(std::net::Ipv4Addr::from(bits).to_string());
                } else {
                    self.v4
                        .push(format!("{}/{}", std::net::Ipv4Addr::from(bits), prefix));
                }
            }
            std::net::IpAddr::V6(v6) => {
                let bits = u128::from(v6) & mask_prefix(prefix, 128);
                if prefix == 128 {
                    self.v6.push(std::net::Ipv6Addr::from(bits).to_string());
                } else {
                    self.v6
                        .push(format!("{}/{}", std::net::Ipv6Addr::from(bits), prefix));
                }
            }
        }
    }

    /// The `elements = { ... }` body for one family, when it has any.
    fn elements(&self, v6: bool) -> Option<String> {
        let list = if v6 { &self.v6 } else { &self.v4 };
        (!list.is_empty()).then(|| list.join(", "))
    }
}

/// The address bits kept by a prefix of the given width.
fn mask_prefix(prefix: u8, width: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (width - prefix)
    }
}

/// Build the netfilter table that carries the policy's egress rules.
///
/// One output chain, policy drop, in the order that makes the precedence
/// contract hold: established traffic first, because it was admitted when it
/// was opened; then the deny entries; then port 53, which the `dns` setting
/// alone decides; then the loopback handling the forwards and publications
/// need; then the allowances. A rule whose host names a destination matches
/// a per-port address set, so the rule count stays independent of how many
/// addresses a hostname resolved to.
pub(crate) fn egress_ruleset(
    pins: &[Pin],
    network: &crate::policy::NetworkPolicy,
    forwards: &[PortForward],
    publishes: &[u16],
) -> String {
    use crate::policy::{Egress, Protocol};

    let allows: &[crate::policy::EgressRule] = match &network.egress {
        Egress::Allow(rules) => rules,
        Egress::DenyAll | Egress::AllowAll => &[],
    };
    let dns = network.dns_allowed();

    // Portless denies share one set per family; a ported deny drops both
    // transports on that port, so it gets a set of its own to name. A
    // wildcard ported deny names no address, so it drops the port itself,
    // on both transports, ahead of every allowance.
    let mut denied_any = RuleAddresses::default();
    let mut denied_ports: Vec<(u16, RuleAddresses)> = Vec::new();
    let mut denied_ports_wildcard: Vec<u16> = Vec::new();
    for rule in &network.deny {
        let addresses = {
            let mut addresses = RuleAddresses::default();
            addresses.add(&rule.host, pins);
            addresses
        };
        match rule.port {
            None => {
                denied_any.v4.extend(addresses.v4);
                denied_any.v6.extend(addresses.v6);
            }
            Some(port) if rule.host.is_any() => {
                if !denied_ports_wildcard.contains(&port) {
                    denied_ports_wildcard.push(port);
                }
            }
            Some(port) => {
                if let Some(slot) = denied_ports.iter_mut().find(|(p, _)| *p == port) {
                    slot.1.v4.extend(addresses.v4);
                    slot.1.v6.extend(addresses.v6);
                } else {
                    denied_ports.push((port, addresses));
                }
            }
        }
    }

    // Allowance groups, keyed by port and protocol: every rule naming the
    // same port and the same protocol, and at least one address, shares
    // that set, so a tcp allowance never opens the port for udp or the
    // other way round. An any-host rule needs no set; its accept rule
    // names the port alone.
    let mut allowed_any: Vec<(Protocol, u16)> = Vec::new();
    let mut allowed_sets: Vec<(u16, Protocol, RuleAddresses)> = Vec::new();
    for rule in allows {
        if rule.host.is_any() {
            if !allowed_any.contains(&(rule.protocol, rule.port.unwrap_or(0))) {
                allowed_any.push((rule.protocol, rule.port.unwrap_or(0)));
            }
            continue;
        }
        let Some(port) = rule.port else {
            continue;
        };
        let mut addresses = RuleAddresses::default();
        addresses.add(&rule.host, pins);
        if addresses.v4.is_empty() && addresses.v6.is_empty() {
            continue;
        }
        if let Some(slot) = allowed_sets
            .iter_mut()
            .find(|(p, proto, _)| *p == port && *proto == rule.protocol)
        {
            slot.2.v4.extend(addresses.v4);
            slot.2.v6.extend(addresses.v6);
        } else {
            allowed_sets.push((port, rule.protocol, addresses));
        }
    }

    let mut ruleset = String::from("table inet bailey_egress {\n");
    if let Some(elements) = denied_any.elements(false) {
        ruleset.push_str(&format!(
            "\tset denied4 {{ type ipv4_addr; flags interval; elements = {{ {elements} }} }}\n"
        ));
    }
    if let Some(elements) = denied_any.elements(true) {
        ruleset.push_str(&format!(
            "\tset denied6 {{ type ipv6_addr; flags interval; elements = {{ {elements} }} }}\n"
        ));
    }
    for (port, addresses) in &denied_ports {
        if let Some(elements) = addresses.elements(false) {
            ruleset.push_str(&format!(
                "\tset denied4_{port} {{ type ipv4_addr; flags interval; elements = {{ {elements} }} }}\n"
            ));
        }
        if let Some(elements) = addresses.elements(true) {
            ruleset.push_str(&format!(
                "\tset denied6_{port} {{ type ipv6_addr; flags interval; elements = {{ {elements} }} }}\n"
            ));
        }
    }
    for (port, protocol, addresses) in &allowed_sets {
        let proto = protocol.name();
        if let Some(elements) = addresses.elements(false) {
            ruleset.push_str(&format!(
                "\tset allowed4_{port}_{proto} {{ type ipv4_addr; flags interval; elements = {{ {elements} }} }}\n"
            ));
        }
        if let Some(elements) = addresses.elements(true) {
            ruleset.push_str(&format!(
                "\tset allowed6_{port}_{proto} {{ type ipv6_addr; flags interval; elements = {{ {elements} }} }}\n"
            ));
        }
    }

    ruleset.push_str(
        "\tchain output {\n\
         \t\ttype filter hook output priority 0; policy drop;\n\
         \t\tct state established,related accept\n\
         \t\ticmpv6 type nd-neighbor-solicit accept\n",
    );
    if denied_any.elements(false).is_some() {
        ruleset.push_str("\t\tip daddr @denied4 drop\n");
    }
    if denied_any.elements(true).is_some() {
        ruleset.push_str("\t\tip6 daddr @denied6 drop\n");
    }
    for (port, addresses) in &denied_ports {
        if addresses.elements(false).is_some() {
            ruleset.push_str(&format!(
                "\t\tip daddr @denied4_{port} tcp dport {port} drop\n\
                 \t\tip daddr @denied4_{port} udp dport {port} drop\n"
            ));
        }
        if addresses.elements(true).is_some() {
            ruleset.push_str(&format!(
                "\t\tip6 daddr @denied6_{port} tcp dport {port} drop\n\
                 \t\tip6 daddr @denied6_{port} udp dport {port} drop\n"
            ));
        }
    }
    for port in &denied_ports_wildcard {
        ruleset.push_str(&format!(
            "\t\ttcp dport {port} drop\n\t\tudp dport {port} drop\n"
        ));
    }
    // Port 53 is the `dns` setting's to decide, ahead of every allowance:
    // when it is allowed the questions go to the forwarder and nowhere else,
    // and when it is denied nothing on the port leaves at all.
    if dns {
        ruleset.push_str(&format!(
            "\t\tip daddr {DNS_FORWARDER_V4} udp dport 53 accept\n\
             \t\tip daddr {DNS_FORWARDER_V4} tcp dport 53 accept\n"
        ));
    }
    ruleset.push_str("\t\tudp dport 53 drop\n\t\ttcp dport 53 drop\n");

    // The loopback half is the one the forwards and publications always
    // needed: pasta's namespace-side socket dials the published port, the
    // forward is held to the one address its contract names, and a forward
    // whose port the policy also allows must not become a route to the host
    // service behind it through any other address.
    for port in publishes {
        ruleset.push_str(&format!("\t\tip daddr 127.0.0.1 tcp dport {port} accept\n"));
    }
    for forward in forwards {
        ruleset.push_str(&format!(
            "\t\tip daddr 127.0.0.1 tcp dport {} accept\n",
            forward.port
        ));
    }
    for forward in forwards {
        ruleset.push_str(&format!(
            "\t\tip daddr 127.0.0.0/8 tcp dport {} drop\n\
             \t\tip6 daddr ::1 tcp dport {} drop\n",
            forward.port, forward.port
        ));
        let already_allowed = match &network.egress {
            Egress::AllowAll => true,
            Egress::DenyAll => false,
            Egress::Allow(rules) => rules
                .iter()
                .any(|rule| rule.port == Some(0) || rule.port == Some(forward.port)),
        };
        if already_allowed {
            ruleset.push_str(&format!(
                "\t\tip daddr {PROXY_ADDRESS_V4} tcp dport {} drop\n\
                 \t\tip6 daddr {PROXY_ADDRESS_V6} tcp dport {} drop\n",
                forward.port, forward.port
            ));
        }
    }
    ruleset.push_str("\t\toif \"lo\" accept\n");

    for (protocol, port) in &allowed_any {
        ruleset.push_str(&format!("\t\t{} dport {port} accept\n", protocol.name()));
    }
    for (port, protocol, addresses) in &allowed_sets {
        let proto = protocol.name();
        for (family, set, present) in [
            ("ip", format!("allowed4_{port}_{proto}"), &addresses.v4),
            ("ip6", format!("allowed6_{port}_{proto}"), &addresses.v6),
        ] {
            if present.is_empty() {
                continue;
            }
            ruleset.push_str(&format!(
                "\t\t{family} daddr @{set} {proto} dport {port} accept\n"
            ));
        }
    }
    // Allow-all emits no allowance rules of its own: the chain ends with
    // accept instead, with the denies, the DNS lock and the loopback
    // handling above as the boundary it promises.
    if matches!(network.egress, Egress::AllowAll) {
        ruleset.push_str("\t\taccept\n");
    }
    ruleset.push_str("\t}\n}\n");
    ruleset
}

/// Feeds a ruleset to `nft -f -`, returning an error with nft's own message.
pub(crate) fn run_nft(ruleset: &str) -> anyhow::Result<()> {
    use std::io::{Read, Write};

    let nft = resolve_helper("nft")?;
    let deadline = Instant::now() + SETUP_LIMIT;
    let mut child = std::process::Command::new(&nft)
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|err| anyhow::anyhow!("nft could not run: {err}"))?;
    let process = PidFd::of_child(&mut child)?;
    let stdin = child.stdin.take().expect("nft's stdin is piped");
    let stderr = child.stderr.take().expect("nft's stderr is piped");

    let mut said = String::new();
    let wrote = Bounded::new(stdin, &process, deadline)
        .and_then(|mut stdin| stdin.write_all(ruleset.as_bytes()));
    let read = Bounded::new(stderr, &process, deadline)
        .and_then(|mut stderr| stderr.read_to_string(&mut said));
    let status = process
        .reap_by(&mut child, deadline)
        .map_err(|err| anyhow::anyhow!("nft: {err}"))?;
    if !status.success() {
        anyhow::bail!("nft: {}", said.trim());
    }
    wrote
        .and(read)
        .map_err(|err| anyhow::anyhow!("nft: {err}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Egress, Policy};

    /// The chain a plain allowed run gets: policy drop, replies accepted,
    /// namespace loopback kept alive, and nothing else open.
    /// Without the lookup IPv6 works only while the router's address is
    /// still remembered from before the rules were installed.
    #[test]
    fn the_egress_chain_lets_ipv6_look_up_its_router() {
        let network = crate::policy::NetworkPolicy {
            egress: Egress::DenyAll,
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);
        assert_eq!(rules.matches("icmpv6").count(), 1, "{rules}");
        assert!(rules.contains("\t\ticmpv6 type nd-neighbor-solicit accept\n"));
    }

    #[test]
    fn the_egress_chain_defaults_to_drop_and_keeps_loopback() {
        let network = crate::policy::NetworkPolicy {
            egress: Egress::AllowAll,
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);
        assert!(rules.contains("policy drop;"));
        assert!(rules.contains("ct state established,related accept"));
        // Namespace loopback never reaches the host under bailey's pasta
        // arguments, so keeping it open costs nothing and keeps the servers
        // the target talks to over its own loopback alive.
        assert!(rules.contains("\t\toif \"lo\" accept\n"));
        assert!(!rules.contains("ip daddr 127.0.0.0/8 drop\n"));
        assert!(!rules.contains("\t\tip6 daddr ::1 drop\n"));
        // Automatic DNS reads allow-all as allowed: the questions reach the
        // forwarder, and nothing else on the port leaves.
        assert!(rules.contains("\t\tip daddr 10.0.2.3 udp dport 53 accept\n"));
        assert!(rules.contains("\t\tip daddr 10.0.2.3 tcp dport 53 accept\n"));
        assert!(rules.contains("\t\tudp dport 53 drop\n"));
        assert!(rules.contains("\t\ttcp dport 53 drop\n"));
        assert!(!rules.contains("\t\tudp dport 53 accept\n"));
    }

    #[test]
    fn egress_chain_accepts_only_exact_forwarded_tcp_endpoints() {
        let forwards = [PortForward {
            port: 8081,
            host_port: 8080,
        }];
        let network = crate::policy::NetworkPolicy {
            egress: Egress::AllowAll,
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &forwards, &[]);
        let permit = rules
            .find("ip daddr 127.0.0.1 tcp dport 8081 accept")
            .unwrap();
        let deny_loopback = rules
            .find("ip daddr 127.0.0.0/8 tcp dport 8081 drop")
            .unwrap();
        assert!(permit < deny_loopback);
        let established = rules.find("ct state established,related accept").unwrap();
        assert!(established < permit);
        // All-egress already allows the port, so the drops that keep pasta's
        // listener from exposing the host service are in force.
        assert!(rules.contains("ip daddr 10.0.2.15 tcp dport 8081 drop"));
        assert!(rules.contains("ip6 daddr fd00::2 tcp dport 8081 drop"));
        assert!(rules.contains("ip6 daddr ::1 tcp dport 8081 drop"));
        assert!(!rules.contains("udp dport 8081"));
        assert!(!rules.contains("dport 8080"));
        // No blanket drop may come back: the sandbox's own servers on other
        // loopback addresses and ports stay reachable.
        assert!(!rules.contains("127.0.0.0/8 drop\n"));
        assert!(!rules.contains("\t\tip6 daddr ::1 drop\n"));
    }

    #[test]
    fn proxy_forward_connect_ports_do_not_widen_partial_remote_egress() {
        use crate::policy::{Destination, EgressRule, NetworkPolicy, Protocol};
        let network = NetworkPolicy {
            egress: Egress::Allow(vec![EgressRule {
                host: Destination::Any,
                protocol: Protocol::Tcp,
                port: Some(443),
            }]),
            ..Default::default()
        };
        let forwards = [PortForward {
            port: 8081,
            host_port: 8080,
        }];
        let rules = egress_ruleset(&[], &network, &forwards, &[]);
        // The forward is held to the one endpoint it names, and the 443
        // allowance keeps its plain accept rule.
        let permit = rules
            .find("ip daddr 127.0.0.1 tcp dport 8081 accept")
            .unwrap();
        assert!(rules[permit..].contains("ip daddr 127.0.0.0/8 tcp dport 8081 drop"));
        assert!(rules.contains("\t\ttcp dport 443 accept\n"));
        assert!(!rules.contains("tcp dport 443 drop"));
        // The forward port is not in the egress rules, so nothing protects
        // against it widening: the policy drop already denies it remotely.
        assert!(!rules.contains("ip daddr 10.0.2.15 tcp dport 8081 drop"));
    }

    #[test]
    fn proxy_forwards_preserve_existing_remote_port_allowances() {
        use crate::policy::{Destination, EgressRule, NetworkPolicy, Protocol};
        let forwards = [PortForward {
            port: 8081,
            host_port: 8080,
        }];
        for port in [0, 8081] {
            let network = NetworkPolicy {
                egress: Egress::Allow(vec![EgressRule {
                    host: Destination::Any,
                    protocol: Protocol::Tcp,
                    port: Some(port),
                }]),
                ..Default::default()
            };
            let rules = egress_ruleset(&[], &network, &forwards, &[]);
            // The allowance survives as a plain port accept, and the drops
            // around the forward name addresses, not the whole port.
            assert!(
                rules.contains(&format!("\t\ttcp dport {port} accept\n")),
                "the allowance keeps its accept rule: {rules}"
            );
            assert!(!rules.contains("\t\ttcp dport 8081 drop\n"));
        }
    }

    /// A named host becomes a per-port address set fed by the pins, and the
    /// accept rules match the set: the rule count stays independent of how
    /// many addresses the name resolved to.
    #[test]
    fn destination_rules_become_per_port_address_sets() {
        use crate::policy::{Destination, EgressRule, NetworkPolicy, Protocol};
        let pins = [Pin {
            name: "api.example.com".to_owned(),
            addresses: vec![
                "203.0.113.7".parse().unwrap(),
                "203.0.113.9".parse().unwrap(),
                "2001:db8::7".parse().unwrap(),
            ],
        }];
        let network = NetworkPolicy {
            egress: Egress::Allow(vec![EgressRule {
                host: Destination::Name("api.example.com".to_owned()),
                protocol: Protocol::Tcp,
                port: Some(443),
            }]),
            ..Default::default()
        };
        let rules = egress_ruleset(&pins, &network, &[], &[]);
        assert!(rules.contains(
            "set allowed4_443_tcp { type ipv4_addr; flags interval; elements = { 203.0.113.7, 203.0.113.9 } }"
        ));
        assert!(rules.contains(
            "set allowed6_443_tcp { type ipv6_addr; flags interval; elements = { 2001:db8::7 } }"
        ));
        assert!(rules.contains("ip daddr @allowed4_443_tcp tcp dport 443 accept"));
        assert!(rules.contains("ip6 daddr @allowed6_443_tcp tcp dport 443 accept"));
        // A named rule admits no other protocol on the port.
        assert!(!rules.contains("udp dport 443"));
        assert!(rules.contains("policy drop;"));
    }

    /// Allowance sets are keyed by port and protocol together: `tcp A:443`
    /// and `udp B:443` must not let A travel on udp or B on tcp.
    #[test]
    fn allowance_sets_do_not_cross_protocols() {
        use crate::policy::{Destination, EgressRule, NetworkPolicy, Protocol};
        let network = NetworkPolicy {
            egress: Egress::Allow(vec![
                EgressRule {
                    host: Destination::Address("93.184.216.34".parse().unwrap()),
                    protocol: Protocol::Tcp,
                    port: Some(443),
                },
                EgressRule {
                    host: Destination::Address("198.51.100.7".parse().unwrap()),
                    protocol: Protocol::Udp,
                    port: Some(443),
                },
            ]),
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);

        let tcp_block = rules.split("set allowed4_443_tcp").nth(1).unwrap();
        assert!(tcp_block.contains("93.184.216.34"), "{rules}");
        assert!(
            rules.contains("ip daddr @allowed4_443_tcp tcp dport 443 accept"),
            "{rules}"
        );
        let udp_block = rules.split("set allowed4_443_udp").nth(1).unwrap();
        assert!(udp_block.contains("198.51.100.7"), "{rules}");
        assert!(
            rules.contains("ip daddr @allowed4_443_udp udp dport 443 accept"),
            "{rules}"
        );
        assert!(
            !rules.contains("@allowed4_443_tcp udp dport"),
            "tcp hosts must not be reachable over udp: {rules}"
        );
        assert!(
            !rules.contains("@allowed4_443_udp tcp dport"),
            "udp hosts must not be reachable over tcp: {rules}"
        );
    }

    /// A CIDR block enters its set as the masked base over the prefix, so a
    /// config that writes host bits cannot widen the range.
    #[test]
    fn a_cidr_allowance_masks_host_bits() {
        use crate::policy::{Destination, EgressRule, NetworkPolicy, Protocol};
        let network = NetworkPolicy {
            egress: Egress::Allow(vec![EgressRule {
                host: Destination::Block("10.20.3.4".parse().unwrap(), 16),
                protocol: Protocol::Tcp,
                port: Some(5432),
            }]),
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);
        assert!(rules.contains("elements = { 10.20.0.0/16 }"), "{rules}");
        assert!(rules.contains("ip daddr @allowed4_5432_tcp tcp dport 5432 accept"));
    }

    /// A wildcard deny naming a port drops the port for everyone, on both
    /// transports, ahead of the blanket accept: it is not accepted and
    /// silently ignored.
    #[test]
    fn a_wildcard_deny_with_a_port_drops_the_port() {
        use crate::policy::{DenyRule, Destination, NetworkPolicy};
        let network = NetworkPolicy {
            egress: Egress::AllowAll,
            deny: vec![DenyRule {
                host: Destination::Any,
                port: Some(8080),
            }],
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);
        assert!(rules.contains("\t\ttcp dport 8080 drop\n"), "{rules}");
        assert!(rules.contains("\t\tudp dport 8080 drop\n"), "{rules}");
        let deny = rules.find("tcp dport 8080 drop").unwrap();
        let accept = rules.find("\t\taccept\n").unwrap();
        assert!(deny < accept, "the deny wins ahead of allow-all's accept");
    }

    /// A deny list under full egress drops ahead of the (empty) allowances,
    /// portless denies over whole families, ported denies per port.
    #[test]
    fn deny_rules_drop_ahead_of_every_allowance() {
        use crate::policy::{DenyRule, Destination, NetworkPolicy};
        let network = NetworkPolicy {
            egress: Egress::AllowAll,
            deny: vec![DenyRule {
                host: Destination::Address("169.254.169.254".parse().unwrap()),
                port: None,
            }],
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);
        assert!(rules.contains(
            "set denied4 { type ipv4_addr; flags interval; elements = { 169.254.169.254 } }"
        ));
        let deny = rules.find("ip daddr @denied4 drop").unwrap();
        // Allow-all's blanket accept ends the chain, and the loopback and DNS
        // rules come before it: the deny wins wherever they could overlap.
        let loopback = rules.find("oif \"lo\" accept").unwrap();
        let accept = rules.find("\t\taccept\n").unwrap();
        assert!(deny < loopback && loopback < accept);

        // A ported deny drops both transports on that port only.
        let network = NetworkPolicy {
            egress: Egress::AllowAll,
            deny: vec![DenyRule {
                host: Destination::Block("10.0.0.5".parse().unwrap(), 32),
                port: Some(80),
            }],
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);
        assert!(rules.contains(
            "set denied4_80 { type ipv4_addr; flags interval; elements = { 10.0.0.5 } }"
        ));
        assert!(rules.contains("ip daddr @denied4_80 tcp dport 80 drop"));
        assert!(rules.contains("ip daddr @denied4_80 udp dport 80 drop"));
    }

    /// `egress = "allow"` ends the chain with accept: the deny rules, the
    /// DNS lock and the loopback handling above it are the boundary, and
    /// everything they do not name leaves.
    #[test]
    fn allow_all_ends_the_chain_with_accept() {
        use crate::policy::{DenyRule, Destination, NetworkPolicy};
        let network = NetworkPolicy {
            egress: Egress::AllowAll,
            deny: vec![DenyRule {
                host: Destination::Address("10.9.9.9".parse().unwrap()),
                port: Some(8080),
            }],
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[]);
        let deny = rules
            .find("ip daddr @denied4_8080 tcp dport 8080 drop")
            .unwrap();
        let accept = rules.find("\t\taccept\n").unwrap();
        assert!(deny < accept, "{rules}");
    }

    /// DNS is the setting's alone: allowed, the questions reach the
    /// forwarder and nothing else on the port; denied, nothing does. Both
    /// shapes sit ahead of every allowance.
    #[test]
    fn port_53_follows_the_dns_setting_alone() {
        use crate::policy::{Destination, DnsSetting, EgressRule, NetworkPolicy, Protocol};
        let wildcard = |dns| NetworkPolicy {
            egress: Egress::Allow(vec![EgressRule {
                host: Destination::Any,
                protocol: Protocol::Tcp,
                port: Some(443),
            }]),
            dns,
            ..Default::default()
        };
        let allowed = egress_ruleset(&[], &wildcard(DnsSetting::Auto), &[], &[]);
        assert!(allowed.contains("ip daddr 10.0.2.3 udp dport 53 accept"));
        assert!(allowed.contains("ip daddr 10.0.2.3 tcp dport 53 accept"));
        let dns_accept = allowed.find("udp dport 53 accept").unwrap();
        let dns_drop = allowed.find("\t\tudp dport 53 drop").unwrap();
        let tcp_accept = allowed.find("\t\ttcp dport 443 accept").unwrap();
        assert!(dns_accept < dns_drop && dns_drop < tcp_accept);

        let denied = egress_ruleset(&[], &wildcard(DnsSetting::Deny), &[], &[]);
        assert!(!denied.contains("dport 53 accept"));
        assert!(denied.contains("\t\tudp dport 53 drop\n"));

        // A policy of named hosts only allows no DNS under automatic mode.
        let named = NetworkPolicy {
            egress: Egress::Allow(vec![EgressRule {
                host: Destination::Address("203.0.113.7".parse().unwrap()),
                protocol: Protocol::Tcp,
                port: Some(443),
            }]),
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &named, &[], &[]);
        assert!(!rules.contains("dport 53 accept"));
    }

    /// The resolver is libc's, asked on the host before anything forks, so a
    /// name that only the host's `/etc/hosts` answers is pinned all the same.
    #[test]
    fn pinning_resolves_localhost_to_a_loopback_address() {
        use crate::policy::{Destination, EgressRule, Protocol};
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(vec![EgressRule {
            host: Destination::Name("localhost".to_owned()),
            protocol: Protocol::Tcp,
            port: Some(8080),
        }]);
        let pins = pin_destinations(&policy).unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].name, "localhost");
        assert!(
            pins[0]
                .addresses
                .contains(&std::net::IpAddr::from([127, 0, 0, 1])),
            "loopback is among the pinned addresses: {:?}",
            pins[0].addresses
        );
    }

    #[test]
    fn publication_rules_admit_the_local_connection() {
        let network = crate::policy::NetworkPolicy {
            egress: Egress::AllowAll,
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[3800]);
        let established = rules.find("ct state established,related accept").unwrap();
        let accept = rules
            .find("ip daddr 127.0.0.1 tcp dport 3800 accept")
            .unwrap();
        assert!(established < accept);
        assert!(!rules.contains("127.0.0.0/8 drop"));
        // A publication is not an egress allowance, so it gets no remote drop.
        assert!(!rules.contains("\t\ttcp dport 3800 drop"));
        assert!(!rules.contains("udp dport 3800"));
    }

    #[test]
    fn publication_only_rules_keep_established_replies() {
        let network = crate::policy::NetworkPolicy {
            egress: Egress::AllowAll,
            ..Default::default()
        };
        let rules = egress_ruleset(&[], &network, &[], &[3800]);
        assert!(rules.contains("ct state established,related accept"));
    }

    /// Pins are collected from names in both egress and deny rules. Each name
    /// is asked once, in rule order, and its addresses keep the resolver's
    /// answer order.
    #[test]
    fn pins_cover_egress_and_deny_names_once_in_answer_order() {
        use crate::policy::{DenyRule, Destination, Egress, EgressRule, Policy, Protocol};
        fn named(host: &str) -> Destination {
            Destination::Name(host.to_owned())
        }
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(vec![
            EgressRule {
                host: named("localhost"),
                port: Some(443),
                protocol: Protocol::Tcp,
            },
            EgressRule {
                host: named("other.invalid"),
                port: Some(443),
                protocol: Protocol::Tcp,
            },
        ]);
        policy.network.deny = vec![
            DenyRule {
                host: named("blocked.invalid"),
                port: None,
            },
            DenyRule {
                host: named("localhost"),
                port: Some(80),
            },
        ];

        let err = pin_destinations(&policy).unwrap_err().to_string();
        assert!(
            err.contains("other.invalid"),
            "the egress name is resolved: {err}"
        );
        assert!(
            err.contains("blocked.invalid"),
            "the deny name is resolved: {err}"
        );
        assert!(
            err.contains("refused"),
            "an unresolvable name refuses the run: {err}"
        );

        policy.network.deny.clear();
        policy.network.egress = Egress::Allow(vec![EgressRule {
            host: named("localhost"),
            port: Some(443),
            protocol: Protocol::Tcp,
        }]);
        policy.network.deny.push(DenyRule {
            host: named("localhost"),
            port: Some(80),
        });
        let pins = pin_destinations(&policy).unwrap();
        assert_eq!(pins.len(), 1, "localhost appears once: {pins:?}");
        assert_eq!(pins[0].name, "localhost");
        let expected: Vec<std::net::IpAddr> =
            std::net::ToSocketAddrs::to_socket_addrs(&("localhost", 0u16))
                .unwrap()
                .map(|addr| addr.ip())
                .collect();
        assert_eq!(
            pins[0].addresses, expected,
            "the addresses keep the resolver's answer order"
        );
    }

    /// A mapped answer is pinned in its IPv4 form, so the netfilter sets, the
    /// generated `/etc/hosts`, and the audit all judge the packet the kernel
    /// actually sends.
    #[test]
    fn a_mapped_answer_is_pinned_as_ipv4() {
        use crate::policy::{DenyRule, Destination, Policy};
        let mut policy = Policy::default();
        policy.network.deny.push(DenyRule {
            host: Destination::Name("::ffff:203.0.113.7".to_owned()),
            port: None,
        });
        let pins = pin_destinations(&policy).unwrap();
        assert_eq!(
            pins[0].addresses,
            vec![std::net::IpAddr::from([203, 0, 113, 7])]
        );
    }

    /// A name that does not resolve refuses the run before the target starts.
    #[test]
    fn an_unresolvable_name_refuses_the_run() {
        use crate::policy::{DenyRule, Destination, Policy};
        let mut policy = Policy::default();
        policy.network.deny.push(DenyRule {
            host: Destination::Name("no-such-host.invalid".to_owned()),
            port: None,
        });
        let err = pin_destinations(&policy).unwrap_err().to_string();
        assert!(
            err.contains("no-such-host.invalid"),
            "the refusal names the bad rule: {err}"
        );
        assert!(err.contains("refused"), "the run is refused: {err}");
    }
}
