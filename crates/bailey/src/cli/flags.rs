//! The flags the commands share, and how they become policy.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;

use crate::policy::{OnExit, Policy, Workspace};
use crate::{config, registry};

/// One-off grants given on the command line.
///
/// They form the highest-precedence layer, above `--config`, and need no
/// config file and no trust step: the caller typed them, which is the same
/// standing an explicit config has. Paths resolve the way config paths do,
/// with one difference: relative paths resolve against the working directory,
/// because `--allow-write .` means "from where I am", not "from where the
/// target lives".
#[derive(Debug, Default, clap::Args)]
pub struct QuickGrants {
    /// Grant read access to a path.
    #[arg(long, value_name = "PATH")]
    pub allow_read: Vec<String>,
    /// Grant write access to a path.
    #[arg(long, value_name = "PATH")]
    pub allow_write: Vec<String>,
    /// Grant execute access to a path.
    #[arg(long, value_name = "PATH")]
    pub allow_exec: Vec<String>,
    /// Keep a path read-only inside an allowed writable parent. Needs
    /// isolation to hold.
    #[arg(long, value_name = "PATH")]
    pub read_only: Vec<String>,
    /// Deny a path outright, retracting any grant a config made. Needs
    /// isolation to hold.
    #[arg(long, value_name = "PATH")]
    pub deny: Vec<String>,
    /// Allow connecting to a Unix socket at this path, reading from it and
    /// writing to it. Unset or empty variables refuse the flag rather than
    /// dropping the entry, and the session runtime directory is off limits.
    #[arg(long, value_name = "PATH")]
    pub allow_connect: Vec<String>,
    /// Allow outbound TCP to this port, on any host, next to what a config or
    /// profile already allows.
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub allow_net: Vec<u16>,
    /// Allow HTTP requests through the built-in broker, as
    /// `[METHOD] HOST[:PORT][/PATH]`, where a path ending in `*` bounds the
    /// prefix. Repeatable.
    #[arg(long = "http-allow", value_name = "RULE")]
    pub http_allow: Vec<String>,
    /// Deny HTTP requests, in the same form as `--http-allow`. Checked ahead
    /// of every allowance. Repeatable.
    #[arg(long = "http-deny", value_name = "RULE")]
    pub http_deny: Vec<String>,
    /// Intercept HTTP on a host, so rules can bound methods and paths and
    /// credentials can attach. Repeatable.
    #[arg(long = "http-intercept", value_name = "HOST")]
    pub http_intercept: Vec<String>,
    /// Attach a credential to an intercepted host, as `HOST AUTH SOURCE`,
    /// where AUTH is `bearer` or `header:NAME` and SOURCE is `env:NAME`,
    /// `file:PATH` or `fd:N`. Repeatable.
    #[arg(long = "http-credential", value_name = "BINDING")]
    pub http_credential: Vec<String>,
    /// The append-only JSONL audit log of the built-in broker's decisions.
    #[arg(long = "http-log", value_name = "PATH")]
    pub http_log: Option<String>,
}

impl QuickGrants {
    /// Whether any grant was asked for.
    pub fn is_empty(&self) -> bool {
        self.allow_read.is_empty()
            && self.allow_write.is_empty()
            && self.allow_exec.is_empty()
            && self.read_only.is_empty()
            && self.deny.is_empty()
            && self.allow_connect.is_empty()
            && self.allow_net.is_empty()
            && self.http_allow.is_empty()
            && self.http_deny.is_empty()
            && self.http_intercept.is_empty()
            && self.http_credential.is_empty()
            && self.http_log.is_none()
    }

    /// The layer these flags describe, as TOML, or `None` when no flag was
    /// given.
    pub fn layer(&self) -> anyhow::Result<Option<String>> {
        if self.is_empty() {
            return Ok(None);
        }
        let resolve_all = |paths: &[String]| -> anyhow::Result<Vec<PathBuf>> {
            paths
                .iter()
                .map(|raw| {
                    config::expand_flag_path(raw)
                        .map_err(|err| anyhow::anyhow!("--allow path: {err}"))
                })
                .collect()
        };
        let read = resolve_all(&self.allow_read)?;
        let write = resolve_all(&self.allow_write)?;
        let execute = resolve_all(&self.allow_exec)?;
        for (flag, paths) in [
            ("--allow-read", &read),
            ("--allow-write", &write),
            ("--allow-exec", &execute),
        ] {
            for path in paths.iter().filter(|path| path.symlink_metadata().is_err()) {
                eprintln!(
                    "bailey: warning: `{}` does not exist, so {flag} grants nothing. Name the \
                     directory it is to be created in.",
                    path.display()
                );
            }
        }
        let read_only = resolve_all(&self.read_only)?;
        let deny = resolve_all(&self.deny)?;
        // Socket grants are refused, not dropped: a `--allow-connect` flag
        // is a deliberate, one-off ask, so a variable the run cannot see
        // must fail loudly instead of silently granting nothing.
        let connect = self
            .allow_connect
            .iter()
            .map(|raw| {
                config::expand_connect_entry(raw, &std::env::current_dir()?)
                    .map_err(|err| anyhow::anyhow!("--allow-connect {raw}: {err}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        let mut granted = std::collections::BTreeSet::new();
        for path in read.iter().chain(&write).chain(&execute) {
            granted.insert(path.clone());
        }
        for path in &deny {
            if granted.contains(path) {
                anyhow::bail!(
                    "`{}` is both granted and denied on the command line",
                    path.display()
                );
            }
        }

        let list = |paths: &[PathBuf]| -> String {
            paths
                .iter()
                .map(|path| crate::strings::quoted(&path.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mut out = String::new();
        let mut fs_keys = Vec::new();
        if !read.is_empty() {
            fs_keys.push(format!("read = [{}]", list(&read)));
        }
        if !write.is_empty() {
            fs_keys.push(format!("write = [{}]", list(&write)));
        }
        if !execute.is_empty() {
            fs_keys.push(format!("execute = [{}]", list(&execute)));
        }
        if !read_only.is_empty() {
            fs_keys.push(format!("read_only = [{}]", list(&read_only)));
        }
        if !deny.is_empty() {
            fs_keys.push(format!("deny = [{}]", list(&deny)));
        }
        if !connect.is_empty() {
            fs_keys.push(format!("connect = [{}]", list(&connect)));
        }
        if !fs_keys.is_empty() {
            out.push_str("[filesystem]\n");
            for key in &fs_keys {
                out.push_str(key);
                out.push('\n');
            }
        }
        if !self.allow_net.is_empty() {
            let rules = self
                .allow_net
                .iter()
                .map(|port| format!("{{ host = \"*\", port = {port} }}"))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("[network]\negress_allow = [{rules}]\n"));
        }
        out.push_str(&self.http_layer()?);
        Ok(Some(out))
    }

    /// The `[http]` tables the HTTP flags describe, as one TOML layer body.
    ///
    /// The flag forms mirror the TOML keys: a rule is
    /// `[METHOD] HOST[:PORT][/PATH]`, a binding is `HOST AUTH SOURCE`. The
    /// structural split happens here, so a malformed value is reported
    /// against the flag it came from; whether the host, method, path and
    /// source are well-formed stays with the same code that judges TOML, so
    /// the two spellings cannot drift apart.
    fn http_layer(&self) -> anyhow::Result<String> {
        let quoted = crate::strings::quoted;
        let mut out = String::new();
        if !self.http_intercept.is_empty() || self.http_log.is_some() {
            out.push_str("[http]\n");
            if !self.http_intercept.is_empty() {
                let hosts = self
                    .http_intercept
                    .iter()
                    .map(|host| quoted(host))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("intercept = [{hosts}]\n"));
            }
            if let Some(log) = &self.http_log {
                let path = config::expand_flag_path(log)
                    .map_err(|err| anyhow::anyhow!("--http-log {log}: {err}"))?;
                out.push_str(&format!("log = {}\n", quoted(&path.to_string_lossy())));
            }
        }
        for (list, values) in [("allow", &self.http_allow), ("deny", &self.http_deny)] {
            for value in values {
                let rule = parse_http_rule(value)
                    .map_err(|reason| anyhow::anyhow!("--http-{list} {value:?}: {reason}"))?;
                out.push_str(&format!(
                    "\n[[http.{list}]]\nhost = {}\n",
                    quoted(&rule.host)
                ));
                if let Some(port) = rule.port {
                    out.push_str(&format!("port = {port}\n"));
                }
                if let Some(methods) = rule.methods {
                    let method_list = methods
                        .iter()
                        .map(|method| quoted(method))
                        .collect::<Vec<_>>()
                        .join(", ");
                    out.push_str(&format!("methods = [{method_list}]\n"));
                }
                if let Some(path) = rule.path {
                    out.push_str(&format!("path = {}\n", quoted(&path)));
                }
            }
        }
        for value in &self.http_credential {
            let mut parts = value.splitn(3, char::is_whitespace).map(str::trim);
            let host = parts.next().unwrap_or_default();
            let auth = parts.next().unwrap_or_default();
            let source = parts.next().unwrap_or_default();
            if host.is_empty() || auth.is_empty() || source.is_empty() {
                anyhow::bail!("--http-credential {value:?}: expected HOST AUTH SOURCE");
            }
            out.push_str(&format!(
                "\n[[http.credential]]\nhost = {}\nauth = {}\nsource = {}\n",
                quoted(host),
                quoted(auth),
                quoted(source)
            ));
        }
        Ok(out)
    }
}

/// One parsed `--http-allow` or `--http-deny` value, before validation.
struct FlagRule {
    /// The leading method token, when one was written.
    methods: Option<Vec<String>>,
    /// The host part, a name, `*.suffix`, `*` or an address.
    host: String,
    /// The `:PORT` suffix, when one was written.
    port: Option<u16>,
    /// Everything from the first `/`, kept for the TOML `path` key.
    path: Option<String>,
}

/// Split one `--http-allow` or `--http-deny` value into its
/// `[METHOD] HOST[:PORT][/PATH]` parts, or say what is wrong with it.
///
/// Only the shape is decided here. A port is recognized when the host part
/// carries no colon and the suffix parses as a port, so an IPv6 literal
/// stays a host. Whether the host, method and path are well-formed is
/// resolution's judgement, shared with the TOML spelling.
fn parse_http_rule(value: &str) -> anyhow::Result<FlagRule> {
    let value = value.trim();
    let (methods, rest) = match value.split_once(char::is_whitespace) {
        Some((method, rest)) => (Some(vec![method.trim().to_owned()]), rest.trim()),
        None => (None, value),
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((host, path)) => (host, Some(format!("/{path}"))),
        None => (rest, None),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && !port.is_empty() => {
            let port = port
                .parse::<u16>()
                .map_err(|_| anyhow::anyhow!("port {port:?} is not a port"))?;
            if port == 0 {
                anyhow::bail!("port 0 is not a port a broker rule bounds");
            }
            (host, Some(port))
        }
        _ => (host_port, None),
    };
    if host.is_empty() {
        anyhow::bail!("the rule names no host");
    }
    Ok(FlagRule {
        methods,
        host: host.to_owned(),
        port,
        path,
    })
}

/// Read a timeout as a whole number of seconds, minutes or hours.
pub(crate) fn parse_timeout(value: &str) -> Result<Duration, String> {
    let (number, unit) = match value.char_indices().next_back() {
        Some((at, 's')) => (&value[..at], 1),
        Some((at, 'm')) => (&value[..at], 60),
        Some((at, 'h')) => (&value[..at], 3600),
        _ => (value, 1),
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("give a whole number of seconds, or one followed by s, m or h".into());
    }
    let timeout = number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .map(Duration::from_secs)
        .filter(|timeout| Instant::now().checked_add(*timeout).is_some())
        .ok_or("the timeout is too long")?;
    if timeout.is_zero() {
        return Err("a timeout of zero would end the run as it starts".into());
    }
    Ok(timeout)
}

/// Read the name of a run.
pub(crate) fn parse_name(value: &str) -> Result<String, String> {
    registry::check_name(value).map(|()| value.to_owned())
}

/// Read a signal as its name, with or without `SIG`, or as its number.
pub(crate) fn parse_signal(value: &str) -> Result<Signal, String> {
    let name = value.to_ascii_uppercase();
    let named = match value.parse::<i32>() {
        Ok(number) => Signal::try_from(number),
        Err(_) if name.starts_with("SIG") => name.parse(),
        Err(_) => format!("SIG{name}").parse(),
    };
    named.map_err(|_| "no signal has that name or number".into())
}

/// Working on a project copy-on-write, over whatever the policy says.
#[derive(Debug, Default, clap::Args)]
pub(crate) struct WorkspaceArgs {
    /// Work on this directory copy-on-write: what the target changes in it is
    /// kept apart from the real files until you commit it.
    #[arg(long, value_name = "PATH")]
    overlay: Option<String>,
    /// Summarise what the target would change and drop it. Applies to the
    /// configured overlay, or to the working directory where there is none.
    #[arg(long)]
    dry_run: bool,
}

impl WorkspaceArgs {
    pub(crate) fn apply(&self, workspace: &mut Workspace) -> anyhow::Result<()> {
        if let Some(raw) = &self.overlay {
            let path = config::expand_flag_path(raw)
                .map_err(|reason| anyhow::anyhow!("--overlay: {reason}"))?;
            workspace.overlay = Some(path);
            workspace.overlay_source = Some("--overlay".to_owned());
        }
        if self.dry_run {
            workspace.on_exit = OnExit::Discard;
            workspace.on_exit_source = Some("--dry-run".to_owned());
            if workspace.overlay.is_none() {
                workspace.overlay = Some(std::env::current_dir()?);
                workspace.overlay_source = Some("--dry-run".to_owned());
            }
        }
        Ok(())
    }
}

#[derive(
    Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, clap::Args,
)]
pub(crate) struct NetworkArgs {
    /// Route egress through a private network namespace, so the session sees a
    /// synthetic address and MAC rather than the host's. Needs pasta and user
    /// namespaces; where either is missing the run is refused rather than
    /// silently staying on the host's network.
    #[arg(long, conflicts_with = "no_proxy_net")]
    proxy_net: bool,
    /// Never use a private network namespace, even where one was available.
    #[arg(long)]
    no_proxy_net: bool,
    /// Force all egress through a broker reachable only at ADDR:PORT, or
    /// `builtin` for bailey's own broker on the handed-off listener.
    ///
    /// Implies `--proxy-net`. The private namespace is given ADDR as the host's
    /// loopback stand-in, and a netfilter rule drops every outbound connection
    /// except one to ADDR:PORT, so the session reaches the broker and nothing
    /// else. If the rule cannot be applied the run refuses rather than fall
    /// back to open egress. Needs pasta, user namespaces and `nft`; where one
    /// is missing the run is refused.
    #[arg(
        long,
        value_name = "ADDR:PORT|builtin",
        conflicts_with = "no_proxy_net"
    )]
    egress_proxy: Option<String>,
    /// Publish this sandbox TCP port on host loopback, so a service bound
    /// inside the sandbox is reachable at `127.0.0.1:<PORT>` on the host.
    /// Repeatable. Needs the private namespace, which automatic mode provides
    /// where the host can, and namespace isolation.
    #[arg(long = "publish-port", value_name = "PORT")]
    pub(crate) publish_port: Vec<u16>,
}

/// Reads an `ADDR:PORT` egress-proxy value into an IPv4 address and a port.
pub(crate) fn parse_egress_proxy(value: &str) -> anyhow::Result<(std::net::Ipv4Addr, u16)> {
    let (addr, port) = value
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("--egress-proxy must be ADDR:PORT, got {value:?}"))?;
    let addr = addr
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| anyhow::anyhow!("--egress-proxy address is not IPv4: {addr:?}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("--egress-proxy port is not a port: {port:?}"))?;
    // A Landlock rule on port 0 reads as any port, so a broker named that way
    // would widen egress rather than bound it.
    if port == 0 {
        anyhow::bail!("--egress-proxy port 0 is not a port a broker listens on");
    }
    Ok((addr, port))
}

/// Apply the network flags to the resolved policy as its highest layer.
///
/// `--proxy-net` requests the private namespace, `--no-proxy-net` the host's,
/// and `--egress-proxy` names a broker, which selects the private namespace
/// with it. `--publish-port` ports join the policy's own publications, so the
/// policy a `show` reports is the one this invocation resolves. Whatever a
/// config layer set, a flag passed to this run replaces or extends it, and
/// the source names the flag so the summary says what chose the mode.
pub(crate) fn apply_network_flags(policy: &mut Policy, args: &NetworkArgs) -> anyhow::Result<()> {
    for port in &args.publish_port {
        if !policy.network.publish_ports.contains(port) {
            policy.network.publish_ports.push(*port);
        }
    }
    if args.no_proxy_net {
        policy.network.mode = crate::policy::NetworkMode::Host;
        policy.network.mode_source = "flag --no-proxy-net".to_owned();
    } else if args.proxy_net {
        policy.network.mode = crate::policy::NetworkMode::Private;
        policy.network.mode_source = "flag --proxy-net".to_owned();
    }
    if let Some(proxy) = &args.egress_proxy {
        // The broker needs the private namespace, so naming one selects the
        // mode as well: it outranks a configured host mode the same way
        // --proxy-net does, while a contradiction written entirely in config
        // stays refused.
        policy.network.mode = crate::policy::NetworkMode::Private;
        policy.network.mode_source = "flag --egress-proxy".to_owned();
        let broker = if proxy == "builtin" {
            crate::policy::Broker::Builtin
        } else {
            let (addr, port) = parse_egress_proxy(proxy)?;
            crate::policy::Broker::External(addr, port)
        };
        policy.network.broker = Some(broker);
        policy.network.broker_source = Some("flag --egress-proxy".to_owned());
    }
    Ok(())
}

/// What the layer of command-line grants is called.
pub(crate) const GRANTS: &str = "command-line grants";

/// The command-line grants as `(label, toml)` pairs, empty when none were
/// given.
pub(crate) fn override_layers(grants: &QuickGrants) -> anyhow::Result<Vec<(&'static str, String)>> {
    match grants.layer()? {
        Some(text) => Ok(vec![(GRANTS, text)]),
        None => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::flags::test_args::publish_args;
    use crate::cli::{Cli, Command};
    use crate::policy::Egress;
    use clap::Parser;
    use std::path::Path;

    fn workspace(overlay: Option<&str>, dry_run: bool, configured: Option<&str>) -> Workspace {
        let mut workspace = Workspace {
            overlay: configured.map(PathBuf::from),
            overlay_source: configured.map(|_| "bailey.toml".to_owned()),
            on_exit: OnExit::Commit,
            ..Workspace::default()
        };
        let args = WorkspaceArgs {
            overlay: overlay.map(str::to_owned),
            dry_run,
        };
        args.apply(&mut workspace).unwrap();
        workspace
    }

    #[test]
    fn dry_run_without_config_overlays_the_working_directory() {
        let workspace = workspace(None, true, None);
        assert_eq!(workspace.overlay, std::env::current_dir().ok());
        assert_eq!(workspace.on_exit, OnExit::Discard);
        assert_eq!(workspace.on_exit_source.as_deref(), Some("--dry-run"));
    }

    #[test]
    fn dry_run_keeps_a_configured_path() {
        let workspace = workspace(None, true, Some("/work"));
        assert_eq!(workspace.overlay, Some("/work".into()));
        assert_eq!(workspace.overlay_source.as_deref(), Some("bailey.toml"));
        assert_eq!(workspace.on_exit, OnExit::Discard);
    }

    #[test]
    fn overlay_flag_replaces_the_configured_path() {
        let workspace = workspace(Some("/other"), false, Some("/work"));
        assert_eq!(workspace.overlay, Some("/other".into()));
        assert_eq!(workspace.overlay_source.as_deref(), Some("--overlay"));
        assert_eq!(workspace.on_exit, OnExit::Commit);
    }

    #[test]
    fn run_and_shell_accept_the_same_network_flags_and_conflicts() {
        for command in ["run", "shell"] {
            let parse = |options: &[&str]| {
                Cli::try_parse_from(
                    ["bailey", command]
                        .into_iter()
                        .chain(options.iter().copied())
                        .chain((command == "run").then_some("/bin/true")),
                )
            };
            for (options, proxy, disabled, broker) in [
                (vec!["--proxy-net"], true, false, None),
                (vec!["--no-proxy-net"], false, true, None),
                (
                    vec!["--egress-proxy", "169.254.169.1:8443"],
                    false,
                    false,
                    Some("169.254.169.1:8443"),
                ),
            ] {
                let network = match parse(&options).unwrap().command {
                    Command::Run(args) => args.network,
                    Command::Shell(args) => args.network,
                    _ => unreachable!(),
                };
                assert_eq!(network.proxy_net, proxy);
                assert_eq!(network.no_proxy_net, disabled);
                assert_eq!(network.egress_proxy.as_deref(), broker);
            }
            assert!(parse(&["--proxy-net", "--no-proxy-net"]).is_err());
            assert!(parse(&["--egress-proxy", "169.254.169.1:8443", "--no-proxy-net"]).is_err());
        }
    }

    /// The publication flag lands in the policy itself, so `show` reports the
    /// publications this invocation resolves.
    #[test]
    fn a_publish_port_flag_joins_the_policy() {
        let mut policy = Policy::default();
        policy.network.publish_ports = vec![4000];
        apply_network_flags(
            &mut policy,
            &publish_args(&["--publish-port", "3800", "--publish-port", "4000"]),
        )
        .unwrap();
        assert_eq!(policy.network.publish_ports, vec![4000, 3800]);
    }

    /// `--egress-proxy builtin` selects the built-in broker, and an external
    /// ADDR:PORT keeps parsing as before.
    #[test]
    fn egress_proxy_accepts_builtin_and_the_external_form() {
        let builtin = publish_args(&["--egress-proxy", "builtin"]);
        let mut policy = Policy::default();
        apply_network_flags(&mut policy, &builtin).unwrap();
        assert_eq!(policy.network.broker, Some(crate::policy::Broker::Builtin));
        assert_eq!(policy.network.mode, crate::policy::NetworkMode::Private);

        let mut policy = Policy::default();
        apply_network_flags(
            &mut policy,
            &publish_args(&["--egress-proxy", "169.254.169.1:8443"]),
        )
        .unwrap();
        assert_eq!(
            policy.network.broker,
            Some(crate::policy::Broker::External(
                "169.254.169.1".parse().unwrap(),
                8443
            ))
        );

        assert!(apply_network_flags(&mut policy, &publish_args(&["--egress-proxy", "x"])).is_err());
        assert!(
            apply_network_flags(
                &mut policy,
                &publish_args(&["--egress-proxy", "10.0.0.1:0"])
            )
            .is_err()
        );
    }

    /// The HTTP flags describe the same layer their TOML spelling does:
    /// the generated text resolves to an equal `HttpPolicy`.
    #[test]
    fn http_flags_produce_the_policy_their_toml_spelling_does() {
        let _env = crate::test_support::env_lock();
        let grants = QuickGrants {
            http_intercept: vec!["api.anthropic.com".into(), "api.github.com".into()],
            http_allow: vec![
                "GET api.github.com:443/repos/myorg/*".into(),
                "registry.npmjs.org".into(),
            ],
            http_deny: vec!["DELETE api.github.com/repos/myorg/secrets*".into()],
            http_credential: vec![
                "api.anthropic.com header:x-api-key env:ANTHROPIC_API_KEY".into(),
            ],
            http_log: Some("/tmp/bailey-http.jsonl".into()),
            ..Default::default()
        };
        let flags = grants.layer().unwrap().unwrap();
        let equivalent_toml = "[http]\n\
             intercept = [\"api.anthropic.com\", \"api.github.com\"]\n\
             log = \"/tmp/bailey-http.jsonl\"\n\
             \n\
             [[http.allow]]\n\
             host = \"api.github.com\"\n\
             port = 443\n\
             methods = [\"GET\"]\n\
             path = \"/repos/myorg/*\"\n\
             \n\
             [[http.allow]]\n\
             host = \"registry.npmjs.org\"\n\
             \n\
             [[http.deny]]\n\
             host = \"api.github.com\"\n\
             methods = [\"DELETE\"]\n\
             path = \"/repos/myorg/secrets*\"\n\
             \n\
             [[http.credential]]\n\
             host = \"api.anthropic.com\"\n\
             auth = \"header:x-api-key\"\n\
             source = \"env:ANTHROPIC_API_KEY\"\n";
        assert_eq!(flags, equivalent_toml);

        let resolve = |text: &str| {
            crate::config::resolve_with_bases(
                &[],
                Path::new("/bin/true"),
                None,
                &[("command-line grants", text)],
            )
            .unwrap()
            .policy
            .http
        };
        assert_eq!(resolve(&flags), resolve(equivalent_toml));
        assert_eq!(resolve(&flags).credentials.len(), 1);
        assert_eq!(
            resolve(&flags).log,
            Some(PathBuf::from("/tmp/bailey-http.jsonl"))
        );
    }

    /// Structural problems in a flag value are reported against the flag;
    /// semantic ones surface from resolution with the layer and rule named,
    /// exactly as for TOML.
    #[test]
    fn malformed_http_flag_values_are_refused() {
        let grants = |http_allow: &[&str]| QuickGrants {
            http_allow: http_allow.iter().map(|s| (*s).into()).collect(),
            ..Default::default()
        };
        assert!(grants(&["/only-a-path"]).layer().is_err(), "no host");
        assert!(grants(&["GET :443/p"]).layer().is_err(), "no host");
        assert!(grants(&["GET api.example:notaport/p"]).layer().is_err());
        assert!(grants(&["GET api.example:0/p"]).layer().is_err());

        // Semantic validation stays with resolution, shared with TOML.
        let err = crate::config::resolve_with_bases(
            &[],
            Path::new("/bin/true"),
            None,
            &[(
                "command-line grants",
                grants(&["get api.example"])
                    .layer()
                    .unwrap()
                    .unwrap()
                    .as_str(),
            )],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("uppercase"), "{err}");
    }

    /// Each flag overrides each config value, as the highest layer.
    #[test]
    fn network_flags_override_every_config_value() {
        let config_layer = |mode: &str, broker: bool| {
            let mut policy = Policy::default();
            policy.network.egress = Egress::AllowAll;
            policy.network.mode = crate::policy::NetworkMode::parse(mode).unwrap();
            policy.network.mode_source = "/project/bailey.toml".to_owned();
            if broker {
                policy.network.broker = Some(crate::policy::Broker::External(
                    "169.254.169.9".parse().unwrap(),
                    9000,
                ));
                policy.network.broker_source = Some("/project/bailey.toml".to_owned());
            }
            policy
        };

        // --proxy-net over a config's host mode.
        let mut policy = config_layer("host", false);
        apply_network_flags(&mut policy, &publish_args(&["--proxy-net"])).unwrap();
        assert_eq!(policy.network.mode, crate::policy::NetworkMode::Private);
        assert_eq!(policy.network.mode_source, "flag --proxy-net");

        // --no-proxy-net over a config's private mode.
        let mut policy = config_layer("private", false);
        apply_network_flags(&mut policy, &publish_args(&["--no-proxy-net"])).unwrap();
        assert_eq!(policy.network.mode, crate::policy::NetworkMode::Host);
        assert_eq!(policy.network.mode_source, "flag --no-proxy-net");

        // --egress-proxy over a config's broker.
        let mut policy = config_layer("auto", true);
        apply_network_flags(
            &mut policy,
            &publish_args(&["--egress-proxy", "169.254.169.1:8443"]),
        )
        .unwrap();
        assert_eq!(
            policy.network.broker,
            Some(crate::policy::Broker::External(
                "169.254.169.1".parse().unwrap(),
                8443
            ))
        );
        assert_eq!(
            policy.network.broker_source.as_deref(),
            Some("flag --egress-proxy")
        );

        // --egress-proxy over a config's host mode selects the mode as well:
        // the broker needs the private namespace, so naming one implies
        // --proxy-net.
        let mut policy = config_layer("host", false);
        apply_network_flags(
            &mut policy,
            &publish_args(&["--egress-proxy", "169.254.169.1:8443"]),
        )
        .unwrap();
        assert_eq!(policy.network.mode, crate::policy::NetworkMode::Private);
        assert_eq!(policy.network.mode_source, "flag --egress-proxy");
    }

    #[test]
    fn an_egress_proxy_value_parses_into_an_address_and_port() {
        assert_eq!(
            parse_egress_proxy("169.254.169.1:8443").unwrap(),
            ("169.254.169.1".parse().unwrap(), 8443),
        );
        assert!(parse_egress_proxy("169.254.169.1").is_err()); // no port
        assert!(parse_egress_proxy("not-an-addr:443").is_err()); // not IPv4
        // A Landlock rule on port 0 reads as any port, so a broker named that
        // way would widen egress instead of bounding it.
        assert!(parse_egress_proxy("169.254.169.1:0").is_err());
        assert!(parse_egress_proxy("169.254.169.1:70000").is_err()); // out of range
    }

    #[test]
    fn a_timeout_is_read_in_seconds_minutes_and_hours() {
        for (text, seconds) in [("5", 5), ("90s", 90), ("2m", 120), ("1h", 3600)] {
            assert_eq!(parse_timeout(text), Ok(Duration::from_secs(seconds)));
        }
        for text in ["0", "0s", "", "s", "soon", "-1", "+1", "1.5", "5d", "1 m"] {
            assert!(parse_timeout(text).is_err(), "`{text}` was accepted");
        }
        for text in ["18446744073709551615h", "18446744073709551615"] {
            assert!(parse_timeout(text).is_err(), "`{text}` was accepted");
        }
    }
}

/// The flags of a command line, for the tests of what they lead to.
#[cfg(test)]
pub(crate) mod test_args {
    use super::NetworkArgs;
    use crate::cli::run::RunArgs;
    use crate::cli::{Cli, Command};
    use clap::Parser;

    pub(crate) fn proxy_args(options: &[&str]) -> RunArgs {
        let cli = Cli::try_parse_from(
            ["bailey", "run"]
                .into_iter()
                .chain(options.iter().copied())
                .chain(["/bin/true"]),
        )
        .unwrap();
        match cli.command {
            Command::Run(args) => args,
            _ => unreachable!(),
        }
    }

    pub(crate) fn publish_args(options: &[&str]) -> NetworkArgs {
        proxy_args(options).network
    }
}
