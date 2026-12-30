//! Merging the layers, lowest first, into one accumulated policy.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::config::read::{Layer, RawCache, RawCredential, RawHttpRule, RawNetwork, RawSocket};
use crate::config::validate::finalize;
use crate::config::values::{
    each_version, expand_connect_entry, expand_value, is_token, parse_access, parse_broker,
    parse_destination, parse_size, resolve_named_path, resolve_path, search_dirs, size_value,
};
use crate::config::{ConfigError, Resolved};
use crate::engines;
use crate::hooks::Hooks;
use crate::policy::{
    Access, DenyRule, EgressRule, EnvPolicy, FuseMount, PortForward, ResourceLimits, SocketRelay,
    Workspace,
};
use crate::registry::check_name;

#[derive(Default)]
pub(super) struct Accumulator {
    pub(super) filesystem: BTreeMap<PathBuf, Access>,
    /// Where a granted path appears to the target, for the few that are moved.
    pub(super) relocated: BTreeMap<PathBuf, PathBuf>,
    pub(super) denied: BTreeSet<PathBuf>,
    pub(super) read_only: BTreeSet<PathBuf>,
    /// The egress choice from `egress = "allow" | "deny"`, with the path of
    /// the layer that set it, for the same reason as `self_fuse` above. A
    /// layer that sets only `egress_allow` does not touch it.
    pub(super) egress_all: Option<(bool, PathBuf)>,
    /// The egress allowances, each with the path of the layer that set it,
    /// so a later error can name where the rule came from. The list
    /// accumulates across layers.
    pub(super) egress_rules: Vec<(crate::policy::EgressRule, PathBuf)>,
    /// The egress denials, accumulated across layers with their layer paths.
    pub(super) egress_denies: Vec<(crate::policy::DenyRule, PathBuf)>,
    /// Whether the run may ask DNS questions, with the layer that set it.
    pub(super) dns: Option<(crate::policy::DnsSetting, PathBuf)>,
    /// How the run picks a namespace when egress is allowed, with the layer
    /// that set it, so the summary and `show` can name the source.
    pub(super) mode: Option<(crate::policy::NetworkMode, PathBuf)>,
    /// The egress broker a run is held to, with the layer that set it.
    pub(super) broker: Option<(crate::policy::Broker, PathBuf)>,
    pub(super) bind_ports: Vec<u16>,
    pub(super) publish_ports: Vec<u16>,
    pub(super) devices: BTreeMap<PathBuf, Access>,
    pub(super) resources: ResourceLimits,
    pub(super) workspace: Workspace,
    /// The layer that set the address-space fallback, so the error that
    /// refuses a fallback without a memory limit can name where the key came
    /// from.
    pub(super) address_space_source: Option<PathBuf>,
    pub(super) hooks: Hooks,
    pub(super) env: EnvPolicy,
    pub(super) home: Option<PathBuf>,
    /// The place of each shared cache, with the layer that set it.
    pub(super) caches: BTreeMap<String, (PathBuf, PathBuf)>,
    pub(super) fuse: Vec<FuseMount>,
    /// The self-serve FUSE switch, with the path of the layer that set it,
    /// so a conflicting policy can name where the switch came from.
    pub(super) self_fuse: Option<(bool, PathBuf)>,
    pub(super) sockets: Vec<SocketRelay>,
    pub(super) forwards: Vec<PortForward>,
    /// HTTP interception, rules, bindings and the log for the built-in egress
    /// broker, accumulated across layers, each with the layer path that
    /// contributed it so a refusal can name the layer and the rule.
    pub(super) http_intercept: Vec<(crate::policy::HttpHost, PathBuf)>,
    pub(super) http_allow: Vec<(crate::policy::HttpRule, PathBuf)>,
    pub(super) http_deny: Vec<(crate::policy::HttpRule, PathBuf)>,
    pub(super) http_credentials: Vec<(crate::policy::CredentialBinding, PathBuf)>,
    pub(super) http_log: Option<(PathBuf, PathBuf)>,
    /// Where the first HTTP rule or binding came from, so a refusal outside
    /// the parser can name the layer that asked for it.
    pub(super) http_source: Option<PathBuf>,
}

pub(super) fn merge(layers: &[Layer]) -> Result<Resolved, ConfigError> {
    let mut acc = Accumulator::default();
    for layer in layers {
        apply_layer(&mut acc, layer)?;
    }
    let resolved = finalize(acc)?;
    match engines::granted(&resolved.policy) {
        Some(reason) => Err(ConfigError::Refused(reason)),
        None => Ok(resolved),
    }
}

fn apply_layer(acc: &mut Accumulator, layer: &Layer) -> Result<(), ConfigError> {
    let fs = &layer.raw.filesystem;

    let grants = [
        (fs.read.as_slice(), Access::READ),
        (fs.write.as_slice(), Access::WRITE),
        (fs.execute.as_slice(), Access::EXECUTE),
    ];

    let mut granted: BTreeMap<PathBuf, Access> = BTreeMap::new();
    let mut relocated: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for (paths, access) in grants {
        for raw in paths {
            let Some(path) = resolve_path(raw.path(), &layer.base) else {
                continue;
            };
            if let Some(raw_at) = raw.at() {
                let Some(at) = resolve_path(raw_at, &layer.base) else {
                    return Err(ConfigError::Invalid {
                        path: layer.path.clone(),
                        reason: format!("at must be an absolute path, got {raw_at}"),
                    });
                };
                // Two hierarchies at one location would leave whichever is
                // mounted second covering the first, granting access to a path
                // the target cannot reach.
                if let Some(existing) = relocated.get(&at)
                    && existing != &path
                {
                    return Err(ConfigError::Conflict {
                        path: layer.path.clone(),
                        target: at.display().to_string(),
                        reason: "two different paths are placed at the same location".into(),
                    });
                }
                relocated.insert(at, path.clone());
            }
            *granted.entry(path).or_insert(Access::empty()) |= access;
        }
    }
    for raw in &fs.connect {
        match expand_connect_entry(raw, &layer.base) {
            Ok(path) => {
                *granted.entry(path).or_insert(Access::empty()) |= Access::CONNECT;
            }
            Err(reason) => {
                // A dropped entry is a warning rather than an error: a
                // missing display variable, common under ssh or on a TTY
                // login, must not turn a profile that does not need the
                // display for its work into a refused run.
                eprintln!("bailey: warning: dropping `connect` entry `{raw}`: {reason}");
            }
        }
    }
    for raw in &fs.deny {
        if raw.split('/').any(|name| name != "*" && name.contains('*')) {
            return Err(ConfigError::Invalid {
                path: layer.path.clone(),
                reason: format!("filesystem.deny: in `{raw}`, `*` has to stand for a whole name"),
            });
        }
        let Some(path) = resolve_path(raw, &layer.base) else {
            continue;
        };
        for path in each_version(&path) {
            if granted.contains_key(&path) {
                return Err(ConfigError::Conflict {
                    path: layer.path.clone(),
                    target: path.display().to_string(),
                    reason: "path is both granted and denied in the same layer".into(),
                });
            }
        }
    }

    if fs.reset {
        acc.filesystem.clear();
        acc.denied.clear();
        acc.read_only.clear();
        // Relocations are applied to every rule with a matching path when the
        // policy is finalized, so one left behind would place a later plain
        // grant at an `at` the resetting layer never mentions.
        acc.relocated.clear();
        // Devices are grants like any other, carried in their own list only
        // because they name nodes rather than trees. A profile that means to
        // be the whole of what a run can reach is not, if a lower profile's
        // device nodes come along with it.
        acc.devices.clear();
        // FUSE mounts run commands as the caller, so one left behind from a
        // lower layer is exactly the kind of inheritance a reset exists to
        // refuse.
        acc.fuse.clear();
        // Same standing: a socket relay is a promise to carry a host service
        // in, and one inherited from below would do it silently.
        acc.sockets.clear();
        // A port forward is the same kind of promise, made about a TCP port.
        acc.forwards.clear();
        acc.caches.clear();
        acc.publish_ports.clear();
        // A broker is the same kind of promise made about the whole egress
        // path: a run held to one inherits it silently unless the reset
        // clears it, which is what a reset means here too.
        acc.broker = None;
        // HTTP rules are the same kind of promise made about what may cross
        // the broker, and credentials are a stronger one still.
        acc.http_intercept.clear();
        acc.http_allow.clear();
        acc.http_deny.clear();
        acc.http_credentials.clear();
        acc.http_log = None;
        acc.http_source = None;
    }
    // After the reset, with this layer's grants: a layer that resets and
    // relocates in one breath means to keep its own placement, and clearing
    // after inserting would drop the relocation it just declared.
    for (at, source) in relocated {
        acc.relocated.insert(source, at);
    }
    for (path, access) in granted {
        // A grant in this layer overrides a denial from a lower one.
        acc.denied.remove(&path);
        *acc.filesystem.entry(path).or_insert(Access::empty()) |= access;
    }
    let dropped = |key: &str, raw: &str| {
        eprintln!(
            "bailey: warning: {}: dropping `{key}` entry `{raw}`, which names a variable \
             that is not set",
            layer.path.display()
        );
    };
    for raw in &fs.deny {
        let Some(path) = resolve_path(raw, &layer.base) else {
            if !layer.is_bundled() {
                dropped("deny", raw);
            }
            continue;
        };
        let paths = each_version(&path);
        if paths.is_empty() && !layer.is_bundled() {
            eprintln!(
                "bailey: warning: {}: `deny` entry `{raw}` matches nothing that is there now",
                layer.path.display()
            );
        }
        for path in paths {
            acc.filesystem.remove(&path);
            acc.denied.insert(path);
        }
    }
    for raw in &fs.read_only {
        match resolve_path(raw, &layer.base) {
            Some(path) => {
                acc.read_only.insert(path);
            }
            None => dropped("read_only", raw),
        }
    }

    if let Some(network) = &layer.raw.network {
        if network.egress.is_some() || !network.egress_allow.is_empty() {
            let (all, rules) = build_egress(network, &layer.path)?;
            if let Some(all) = all {
                acc.egress_all = Some((all, layer.path.clone()));
            }
            acc.egress_rules
                .extend(rules.into_iter().map(|rule| (rule, layer.path.clone())));
        }
        if !network.egress_deny.is_empty() {
            let denies = build_egress_deny(network, &layer.path)?;
            acc.egress_denies
                .extend(denies.into_iter().map(|rule| (rule, layer.path.clone())));
        }
        if let Some(dns) = &network.dns {
            let Some(dns) = crate::policy::DnsSetting::parse(dns) else {
                return Err(ConfigError::Invalid {
                    path: layer.path.clone(),
                    reason: format!("network dns `{dns}` is not one of auto, allow, deny"),
                });
            };
            acc.dns = Some((dns, layer.path.clone()));
        }
        if let Some(mode) = &network.mode {
            let Some(mode) = crate::policy::NetworkMode::parse(mode) else {
                return Err(ConfigError::Invalid {
                    path: layer.path.clone(),
                    reason: format!("network mode `{mode}` is not one of auto, private, host"),
                });
            };
            acc.mode = Some((mode, layer.path.clone()));
        }
        if let Some(broker) = &network.broker {
            let broker = parse_broker(broker).map_err(|err| ConfigError::Invalid {
                path: layer.path.clone(),
                reason: format!("network broker: {err}"),
            })?;
            acc.broker = Some((broker, layer.path.clone()));
        }
        for port in &network.bind_ports {
            if !acc.bind_ports.contains(port) {
                acc.bind_ports.push(*port);
            }
        }
        for port in &network.publish_ports {
            if *port == 0 {
                return Err(ConfigError::Invalid {
                    path: layer.path.clone(),
                    reason: "a published port must be a real port, not 0".into(),
                });
            }
            if !acc.publish_ports.contains(port) {
                acc.publish_ports.push(*port);
            }
        }
    }

    apply_http(acc, layer)?;

    if let Some(self_fuse) = layer.raw.self_fuse {
        acc.self_fuse = Some((self_fuse, layer.path.clone()));
    }

    for device in &layer.raw.device {
        let access = parse_access(&device.access).map_err(|reason| ConfigError::Invalid {
            path: layer.path.clone(),
            reason,
        })?;
        let Some(path) = resolve_path(&device.path, &layer.base) else {
            continue;
        };
        *acc.devices.entry(path).or_insert(Access::empty()) |= access;
    }

    for fuse in &layer.raw.fuse {
        let Some(at) = resolve_path(&fuse.at, &layer.base) else {
            return Err(ConfigError::Invalid {
                path: layer.path.clone(),
                reason: format!("fuse mount at `{}` resolves to nothing", fuse.at),
            });
        };
        acc.fuse.push(FuseMount {
            command: fuse.mount.clone(),
            at,
        });
    }

    for socket in &layer.raw.socket {
        acc.sockets
            .push(build_socket(socket, &layer.path, &layer.base)?);
    }

    let mut forward_ports = std::collections::BTreeSet::new();
    for forward in &layer.raw.forward {
        if forward.port == 0 {
            return Err(ConfigError::Invalid {
                path: layer.path.clone(),
                reason: "a forward on port 0 would mean any port, so a real \
                         port is required"
                    .into(),
            });
        }
        if !forward_ports.insert(forward.port) {
            return Err(ConfigError::Conflict {
                path: layer.path.clone(),
                target: forward.port.to_string(),
                reason: "two forwards for the same port in one layer".into(),
            });
        }
        acc.forwards.push(PortForward {
            port: forward.port,
            host_port: forward.host_port.unwrap_or(forward.port),
        });
    }

    if let Some(resources) = &layer.raw.resources {
        if let Some(memory) = &resources.memory {
            acc.resources.memory_bytes =
                Some(parse_size(memory).map_err(|reason| ConfigError::Invalid {
                    path: layer.path.clone(),
                    reason,
                })?);
        }
        if let Some(pids) = resources.pids_max {
            acc.resources.pids_max = Some(pids);
        }
        if let Some(open_files) = resources.open_files {
            if open_files == 0 {
                return Err(ConfigError::Invalid {
                    path: layer.path.clone(),
                    reason: "`open_files = 0` would refuse the target's first \
                             open; name a count the target can live with, or \
                             remove the key"
                        .to_owned(),
                });
            }
            acc.resources.open_files = Some(open_files);
        }
        if let Some(spec) = &resources.address_space {
            acc.resources.address_space_bytes = Some(size_value(spec, &layer.path)?);
            acc.address_space_source = Some(layer.path.clone());
        }
        if let Some(cpu) = resources.cpu_percent {
            acc.resources.cpu_percent = Some(cpu);
        }
        if let Some(size) = &resources.file_max {
            acc.resources.file_bytes = Some(size_value(size, &layer.path)?);
        }
        if let Some(size) = &resources.tmp_size {
            acc.resources.tmp_bytes = Some(size_value(size, &layer.path)?);
        }
        if let Some(size) = &resources.shm_size {
            acc.resources.shm_bytes = Some(size_value(size, &layer.path)?);
        }
        if let Some(dir) = &resources.tmp_dir {
            acc.resources.tmp_dir = Some(std::path::PathBuf::from(dir));
        }
        if let Some(size) = &resources.disk {
            let bytes = size_value(size, &layer.path)?;
            if bytes == 0 {
                return Err(ConfigError::Invalid {
                    path: layer.path.clone(),
                    reason: "`disk = 0` would leave a workspace overlay no \
                             room for a single write; name a size, or remove \
                             the key"
                        .to_owned(),
                });
            }
            acc.resources.disk_bytes = Some(bytes);
            acc.workspace.disk_source = Some(layer.path.display().to_string());
        }
        if let Some(size) = &resources.caches {
            acc.resources.cache_bytes = Some(size_value(size, &layer.path)?);
        }
    }

    if let Some(overlay) = &layer.raw.workspace.overlay {
        let path =
            resolve_named_path(overlay, &layer.base).map_err(|reason| ConfigError::Invalid {
                path: layer.path.clone(),
                reason: format!("workspace.overlay: {reason}"),
            })?;
        acc.workspace.overlay = Some(path);
        acc.workspace.overlay_source = Some(layer.path.display().to_string());
    }
    if let Some(on_exit) = layer.raw.workspace.on_exit {
        acc.workspace.on_exit = on_exit;
        acc.workspace.on_exit_source = Some(layer.path.display().to_string());
    }
    if let Some(storage) = layer.raw.workspace.storage {
        acc.workspace.storage = storage;
        acc.workspace.storage_source = Some(layer.path.display().to_string());
    }

    if let Some(env) = &layer.raw.env {
        if env.reset {
            acc.env = EnvPolicy::default();
        }
        for name in &env.pass {
            if !acc.env.pass.contains(name) {
                acc.env.pass.push(name.clone());
            }
        }
        for (name, value) in &env.set {
            acc.env.set.insert(name.clone(), expand_value(value));
        }
        for name in &env.deny {
            acc.env.pass.retain(|passed| passed != name);
            acc.env.set.remove(name);
            if !acc.env.deny.contains(name) {
                acc.env.deny.push(name.clone());
            }
        }
        let mut path = Vec::new();
        for entry in &env.path {
            path.extend(search_dirs(entry, &layer.base).map_err(|reason| {
                ConfigError::Invalid {
                    path: layer.path.clone(),
                    reason: format!("env.path: {reason}"),
                }
            })?);
        }
        acc.env.path.retain(|earlier| !path.contains(earlier));
        acc.env.path.splice(..0, path);
    }

    if let Some(home) = &layer.raw.home
        && let Some(path) = resolve_path(home, &layer.base)
    {
        acc.home = Some(path);
    }

    for (name, cache) in &layer.raw.caches {
        let invalid = |reason: String| ConfigError::Invalid {
            path: layer.path.clone(),
            reason: format!("the cache `{name}`: {reason}"),
        };
        check_name(name).map_err(invalid)?;
        match cache {
            RawCache::Named(false) => {
                acc.caches.remove(name);
            }
            RawCache::Named(true) => {
                return Err(invalid(
                    "give the path where it appears, or `false` to drop it".to_owned(),
                ));
            }
            RawCache::At(place) => {
                let at = resolve_named_path(place, &layer.base).map_err(invalid)?;
                acc.caches.insert(name.clone(), (at, layer.path.clone()));
            }
        }
    }

    if let Some(hooks) = &layer.raw.hooks {
        if hooks.reset {
            // Hooks run as the caller before the target is confined, so a
            // layer that means to start clean has to be able to retract what
            // a lower layer left, not only add to it.
            acc.hooks = Hooks::default();
        }
        acc.hooks
            .pre_launch
            .extend(hooks.pre_launch.iter().cloned());
        acc.hooks.post_exit.extend(hooks.post_exit.iter().cloned());
        if !hooks.on_violation.is_empty() {
            eprintln!(
                "bailey: warning: `hooks.on_violation` in {} is ignored; it was \
                 removed because Landlock denies silently and no signal reaches \
                 bailey to trigger it. Use `bailey run --explain` to see what a program \
                 wanted.",
                layer.path.display()
            );
        }
    }

    Ok(())
}

/// Build one socket relay from a config entry.
///
/// A named `service` gets bailey's paths for it, taken from the session the
/// run is launched from. An explicit entry names both ends itself, and the
/// two spellings are refused together: a service's paths are bailey's to
/// know, and a custom socket's are the config's.
fn build_socket(raw: &RawSocket, path: &Path, base: &Path) -> Result<SocketRelay, ConfigError> {
    if let Some(service) = &raw.service {
        if raw.host.is_some() || raw.at.is_some() {
            return Err(ConfigError::Invalid {
                path: path.to_path_buf(),
                reason: format!(
                    "socket service `{service}` chooses its own paths; name \
                     either a service or a host and at, not both"
                ),
            });
        }
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".runtime")));
        let invalid = |reason: String| ConfigError::Invalid {
            path: path.to_path_buf(),
            reason,
        };
        return match service.as_str() {
            "wayland" => {
                let dir = runtime.ok_or_else(|| {
                    invalid("service `wayland` needs XDG_RUNTIME_DIR, which is not set".into())
                })?;
                Ok(SocketRelay {
                    host: dir.join("wayland-0"),
                    at: dir.join("wayland-0"),
                    service: Some(service.clone()),
                })
            }
            "pulse" => {
                let dir = runtime.ok_or_else(|| {
                    invalid("service `pulse` needs XDG_RUNTIME_DIR, which is not set".into())
                })?;
                Ok(SocketRelay {
                    host: dir.join("pulse").join("native"),
                    at: dir.join("pulse").join("native"),
                    service: Some(service.clone()),
                })
            }
            "dbus" => {
                let dir = runtime.ok_or_else(|| {
                    invalid("service `dbus` needs XDG_RUNTIME_DIR, which is not set".into())
                })?;
                Ok(SocketRelay {
                    host: dir.join("bus"),
                    at: dir.join("bus"),
                    service: Some(service.clone()),
                })
            }
            "x11" => {
                // The display number is the socket's name: `:1` means X1.
                let number = std::env::var("DISPLAY")
                    .ok()
                    .and_then(|display| {
                        display
                            .split(':')
                            .next_back()
                            .and_then(|rest| rest.split('.').next().map(str::to_owned))
                    })
                    .unwrap_or_else(|| "0".into());
                let valid = !number.is_empty() && number.chars().all(|ch| ch.is_ascii_digit());
                if !valid {
                    return Err(invalid(format!(
                        "service `x11` could not read a display number from \
                         DISPLAY `{}`",
                        std::env::var("DISPLAY").unwrap_or_default()
                    )));
                }
                let socket = PathBuf::from(format!("/tmp/.X11-unix/X{number}"));
                Ok(SocketRelay {
                    at: socket.clone(),
                    host: socket.clone(),
                    service: Some(service.clone()),
                })
            }
            "url-open" => {
                let dir = runtime.ok_or_else(|| {
                    invalid("service `url-open` needs XDG_RUNTIME_DIR, which is not set".into())
                })?;
                // The socket is bailey's own: the host side of this relay is
                // the broker, not another program, so the host path is the
                // same path and never used.
                let at = dir.join("url-open");
                Ok(SocketRelay {
                    host: at.clone(),
                    at,
                    service: Some(service.clone()),
                })
            }
            other => Err(invalid(format!(
                "unknown socket service `{other}`; the known ones are wayland, \
                 x11, pulse, dbus, and url-open"
            ))),
        };
    }
    let Some(host) = &raw.host else {
        return Err(ConfigError::Invalid {
            path: path.to_path_buf(),
            reason: "a [[socket]] entry needs either a `service` or a `host`".into(),
        });
    };
    let Some(host) = resolve_path(host, base) else {
        return Err(ConfigError::Invalid {
            path: path.to_path_buf(),
            reason: format!("socket host `{host}` resolves to nothing"),
        });
    };
    let at = match &raw.at {
        Some(at) => resolve_path(at, base).ok_or_else(|| ConfigError::Invalid {
            path: path.to_path_buf(),
            reason: format!("socket at `{at}` resolves to nothing"),
        })?,
        None => host.clone(),
    };
    Ok(SocketRelay {
        host,
        at,
        service: None,
    })
}

/// Build one `[[http.allow]]` or `[[http.deny]]` rule, with the error naming
/// the layer and the rule's host.
fn build_http_rule(
    raw: &RawHttpRule,
    path: &Path,
    list: &str,
) -> Result<crate::policy::HttpRule, ConfigError> {
    let invalid = |reason: String| ConfigError::Invalid {
        path: path.to_path_buf(),
        reason: format!("http {list} rule for `{}`: {reason}", raw.host),
    };
    let Some(host) = crate::policy::HttpHost::parse(&raw.host) else {
        return Err(invalid(
            "the host is not a name, `*.suffix`, `*` or an address".into(),
        ));
    };
    for method in &raw.methods {
        if !is_token(method) || *method != method.to_uppercase() {
            return Err(invalid(format!(
                "method `{method}` is not an uppercase token"
            )));
        }
    }
    let path_rule = match &raw.path {
        None => None,
        Some(path) => Some(
            crate::policy::HttpPath::parse(path)
                .ok_or_else(|| invalid("`path` must be an exact path or a `prefix*`".into()))?,
        ),
    };
    Ok(crate::policy::HttpRule {
        host,
        port: raw.port,
        methods: raw.methods.clone(),
        path: path_rule,
    })
}

/// Build one `[[http.credential]]` binding.
fn build_credential(
    raw: &RawCredential,
    path: &Path,
    base: &Path,
) -> Result<crate::policy::CredentialBinding, ConfigError> {
    let invalid = |reason: String| ConfigError::Invalid {
        path: path.to_path_buf(),
        reason: format!("http credential for `{}`: {reason}", raw.host),
    };
    let Some(host) = crate::policy::HttpHost::parse(&raw.host) else {
        return Err(invalid(
            "the host is not a name, `*.suffix`, `*` or an address".into(),
        ));
    };
    let auth = if raw.auth == "bearer" {
        crate::policy::AuthShape::Bearer
    } else if let Some(name) = raw.auth.strip_prefix("header:") {
        // A credential cannot ride a header the broker strips or writes
        // itself: the attachment would be silently dropped or would
        // corrupt the framing.
        let lowered = name.to_ascii_lowercase();
        if !is_token(name) {
            return Err(invalid(format!("auth `{}` is not a header name", raw.auth)));
        }
        if crate::policy::HOP_BY_HOP_HEADERS.contains(&lowered.as_str()) {
            return Err(invalid(format!(
                "auth `{}` names a header the broker writes or strips itself",
                raw.auth
            )));
        }
        crate::policy::AuthShape::Header(name.to_owned())
    } else {
        return Err(invalid("auth must be `bearer` or `header:NAME`".into()));
    };
    let source = if let Some(name) = raw.source.strip_prefix("env:") {
        if name.is_empty() {
            return Err(invalid("`env:` needs a variable name".into()));
        }
        crate::policy::CredentialSource::Env(name.to_owned())
    } else if let Some(file) = raw.source.strip_prefix("file:") {
        if file.is_empty() {
            return Err(invalid("`file:` needs a path".into()));
        }
        // Absolute, or relative to the config file, `~` expanded: the parent
        // reads the value long after this layer is gone, so the path must be
        // settled here, where the layer's base is still known.
        let Some(resolved) = resolve_path(file, base) else {
            return Err(invalid(format!("`file:` path `{file}` must resolve")));
        };
        crate::policy::CredentialSource::File(resolved)
    } else if let Some(fd) = raw.source.strip_prefix("fd:") {
        let fd = fd
            .parse::<u32>()
            .map_err(|_| invalid(format!("`fd:` needs a descriptor number, got {fd:?}")))?;
        crate::policy::CredentialSource::Fd(fd)
    } else {
        return Err(invalid(
            "source must be `env:NAME`, `file:PATH` or `fd:N`".into(),
        ));
    };
    Ok(crate::policy::CredentialBinding { host, auth, source })
}

/// Accumulate one layer's `[http]` tables into the broker's rule set.
///
/// The lists accumulate across layers; `[filesystem] reset = true` cleared
/// them before this runs. What resolution refuses instead of the parser
/// (credentials and log entries from layers a target could have written, a
/// rule no intercept entry covers, `*` in the intercept list) is 2.4 and
/// 2.5's business, not the parser's.
fn apply_http(acc: &mut Accumulator, layer: &Layer) -> Result<(), ConfigError> {
    let http = &layer.raw.http;
    for listed in &http.intercept {
        let Some(host) = crate::policy::HttpHost::parse(listed) else {
            return Err(ConfigError::Invalid {
                path: layer.path.clone(),
                reason: format!(
                    "http intercept `{listed}` is not a name, `*.suffix` or an address"
                ),
            });
        };
        if !acc.http_intercept.iter().any(|(known, _)| known == &host) {
            acc.http_intercept.push((host, layer.path.clone()));
        }
    }
    for raw in &http.allow {
        acc.http_allow.push((
            build_http_rule(raw, &layer.path, "allow")?,
            layer.path.clone(),
        ));
    }
    for raw in &http.deny {
        acc.http_deny.push((
            build_http_rule(raw, &layer.path, "deny")?,
            layer.path.clone(),
        ));
    }
    for raw in &http.credential {
        if !layer.origin.may_hold_secrets() {
            return Err(refused_secret_key(
                layer,
                &format!("http credential for `{}`", raw.host),
                "binds one of the caller's secrets to a host",
            ));
        }
        let built = build_credential(raw, &layer.path, &layer.base)?;
        // The value leaves the machine when the broker attaches it, so the
        // variable that holds it must not reach the target's environment
        // whatever a pass or set says.
        if let crate::policy::CredentialSource::Env(name) = &built.source
            && !acc.env.deny.contains(name)
        {
            acc.env.deny.push(name.clone());
        }
        acc.http_credentials.push((built, layer.path.clone()));
    }
    if let Some(log) = &http.log {
        if !layer.origin.may_hold_secrets() {
            return Err(refused_secret_key(
                layer,
                "[http] log",
                "chooses the file bailey appends the audit log to",
            ));
        }
        let Some(resolved) = resolve_path(log, &layer.base) else {
            return Err(ConfigError::Invalid {
                path: layer.path.clone(),
                reason: format!("http log `{log}` must be an absolute path"),
            });
        };
        acc.http_log = Some((resolved, layer.path.clone()));
    }
    let carried_anything = !http.intercept.is_empty()
        || !http.allow.is_empty()
        || !http.deny.is_empty()
        || !http.credential.is_empty()
        || http.log.is_some();
    if carried_anything {
        acc.http_source.get_or_insert_with(|| layer.path.clone());
    }
    Ok(())
}

/// The refusal for a key only the caller's own config may carry, from a layer
/// found by walking up the directory tree. Trusted or not, such a file was
/// still written by the project being confined, and it is the caller, not the
/// project, who chooses which secrets leave the machine and where they are
/// recorded. The error names the file, so an agent reading its tool's output
/// knows which rule to move.
fn refused_secret_key(layer: &Layer, key: &str, what: &str) -> ConfigError {
    ConfigError::Invalid {
        path: layer.path.clone(),
        reason: format!(
            "{key} is refused from {} config: it {what}, a choice the \
             project being confined must not make. Move it to a profile, \
             the global config, `--config` or a command-line flag",
            layer.origin.label()
        ),
    }
}

/// The `egress = "allow" | "deny"` choice, when the layer set one, and the
/// layer's parsed allowances. An `egress_allow` entry without a port is
/// rejected rather than dropped: silently ignoring the rule would resolve
/// "allow this destination" into a full deny.
fn build_egress(
    network: &RawNetwork,
    path: &Path,
) -> Result<(Option<bool>, Vec<EgressRule>), ConfigError> {
    let mut rules = Vec::with_capacity(network.egress_allow.len());
    for rule in &network.egress_allow {
        let Some(port) = rule.port else {
            return Err(ConfigError::Invalid {
                path: path.to_path_buf(),
                reason: format!(
                    "egress_allow entry for host `{}` has no port; \
                     outbound rules are matched by port, so a port is required",
                    rule.host
                ),
            });
        };
        if port == 53 {
            return Err(ConfigError::Invalid {
                path: path.to_path_buf(),
                reason: format!(
                    "egress_allow entry for host `{}` names port 53; DNS is \
                     decided by the `dns` setting, not by an egress rule",
                    rule.host
                ),
            });
        }
        let host = parse_destination(&rule.host).map_err(|reason| ConfigError::Invalid {
            path: path.to_path_buf(),
            reason: format!("egress_allow entry for host `{}`: {reason}", rule.host),
        })?;
        let protocol = match rule.protocol.as_deref() {
            None => crate::policy::Protocol::Tcp,
            Some(value) => {
                let Some(protocol) = crate::policy::Protocol::parse(value) else {
                    return Err(ConfigError::Invalid {
                        path: path.to_path_buf(),
                        reason: format!(
                            "egress_allow entry for host `{}` names protocol \
                             `{value}`; the accepted values are tcp and udp",
                            rule.host
                        ),
                    });
                };
                protocol
            }
        };
        rules.push(EgressRule {
            host,
            port: Some(port),
            protocol,
        });
    }
    let all = match network.egress.as_deref() {
        Some("allow") => Some(true),
        Some(other) if other != "deny" => {
            return Err(ConfigError::Invalid {
                path: path.to_path_buf(),
                reason: format!("network egress `{other}` is not one of allow, deny"),
            });
        }
        _ => None,
    };
    Ok((all, rules))
}

/// Build a layer's egress denials.
///
/// A deny naming loopback is rejected: loopback inside the namespace is
/// governed by forwards and publications, and a deny there would contradict a
/// forward of the same port.
fn build_egress_deny(network: &RawNetwork, path: &Path) -> Result<Vec<DenyRule>, ConfigError> {
    let mut denies = Vec::with_capacity(network.egress_deny.len());
    for rule in &network.egress_deny {
        let host = parse_destination(&rule.host).map_err(|reason| ConfigError::Invalid {
            path: path.to_path_buf(),
            reason: format!("egress_deny entry for host `{}`: {reason}", rule.host),
        })?;
        if host.covers_loopback() {
            return Err(ConfigError::Invalid {
                path: path.to_path_buf(),
                reason: format!(
                    "egress_deny entry names loopback ({}); loopback is \
                     governed by forwards and publications, not by egress rules",
                    rule.host
                ),
            });
        }
        denies.push(DenyRule {
            host,
            port: rule.port,
        });
    }
    Ok(denies)
}
