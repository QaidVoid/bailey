//! The values of a config: paths, sizes, access and destinations.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::config::ConfigError;
use crate::policy::{Access, Destination};

/// Build the egress intent for a layer.
///
/// Parse the value `[network] broker` and `--egress-proxy` accept: the
/// built-in broker, or one address.
pub(super) fn parse_broker(value: &str) -> Result<crate::policy::Broker, String> {
    if value == "builtin" {
        return Ok(crate::policy::Broker::Builtin);
    }
    parse_address(value).map(|(addr, port)| crate::policy::Broker::External(addr, port))
}

/// Read an `ADDR:PORT` value into an IPv4 address and a port.
pub(super) fn parse_address(value: &str) -> Result<(std::net::Ipv4Addr, u16), String> {
    let (addr, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("expected `builtin` or ADDR:PORT, got {value:?}"))?;
    let addr = addr
        .parse()
        .map_err(|_| format!("the address is not IPv4: {addr:?}"))?;
    let port = port.parse().map_err(|_| format!("not a port: {port:?}"))?;
    // A Landlock rule on port 0 reads as any port, so a broker named that way
    // would widen egress rather than bound it.
    if port == 0 {
        return Err("no broker listens on port 0".to_owned());
    }
    Ok((addr, port))
}

/// Whether a string is an RFC 9110 token, which is what a method and a
/// header name must be.
pub(super) fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Parse the `host` value of an egress or deny rule.
///
/// `*` means any destination. An address or `address/prefix` is parsed as
/// such; everything else is a hostname, which a later step resolves and
/// pins. A wildcard anywhere but alone is rejected now rather than at start,
/// because a wildcard name cannot be pinned to addresses.
pub(super) fn parse_destination(raw: &str) -> Result<Destination, String> {
    if raw == "*" {
        return Ok(Destination::Any);
    }
    if raw.contains('*') {
        return Err(
            "a wildcard name cannot be pinned to addresses; name the hosts \
             or address blocks you need"
                .to_owned(),
        );
    }
    if let Ok(addr) = raw.parse::<std::net::IpAddr>() {
        return Ok(Destination::Address(addr));
    }
    if let Some((addr, prefix)) = raw.rsplit_once('/') {
        let Ok(addr) = addr.parse::<std::net::IpAddr>() else {
            return Err(format!(
                "`{addr}` in `{raw}` is neither an address nor a hostname"
            ));
        };
        let Ok(prefix) = prefix.parse::<u8>() else {
            return Err(format!("`{prefix}` in `{raw}` is not a prefix length"));
        };
        let width = match addr {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if prefix > width {
            return Err(format!(
                "prefix /{prefix} is too long for {addr}; the longest is /{width}"
            ));
        }
        return Ok(Destination::Block(addr, prefix));
    }
    let plausible = !raw.is_empty()
        && !raw.contains(['/', ' ', '\t', ':', '$'])
        && raw.len() <= 253
        && raw.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    if !plausible {
        return Err(format!(
            "`{raw}` is neither an address, a CIDR block, `*`, nor a plausible hostname"
        ));
    }
    Ok(Destination::Name(raw.to_owned()))
}

/// Resolve one `connect` entry, under the stricter rules a socket grant needs.
///
/// A widened `connect` entry is a door into another program, so this is
/// deliberately narrower than [`resolve_path`]:
/// - A variable that is unset, or set to the empty string, is an error rather
///   than a path that matches nothing.
/// - A variable whose value is absolute replaces everything to its left, the
///   way joining an absolute component does. Wayland defines an absolute
///   `WAYLAND_DISPLAY`, so the profile templates stay correct for a
///   compositor that sets one.
/// - An entry that used a variable and resolves to an existing directory is
///   an error: the variable was meant to name a socket, and a directory there
///   would make every socket beneath it connectable.
/// - An entry that resolves to the session runtime directory, to an ancestor
///   of it, or to `/` is an error whether or not it used a variable. Those
///   are the directories whose sockets the connect list exists to separate.
///
/// A literal directory entry is fine and covers every socket beneath it, and
/// a path that does not exist yet is kept, to be skipped at enforcement like
/// any missing grant. The directory check is a `stat` against the host now.
pub(crate) fn expand_connect_entry(raw: &str, base: &Path) -> Result<PathBuf, String> {
    let mut out = String::new();
    let mut rest = raw;
    let mut used_variable = false;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            break;
        };
        let name = &after[..end];
        let value = match variable(name) {
            Some(value) => value.to_string_lossy().into_owned(),
            None => {
                return Err(format!(
                    "variable `${{{name}}}` is not set, and a connect entry \
                     must name a socket"
                ));
            }
        };
        if value.is_empty() {
            return Err(format!(
                "variable `${{{name}}}` is empty, and a connect entry must \
                 name a socket"
            ));
        }
        used_variable = true;
        if value.starts_with('/') {
            out.clear();
        }
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    if out.trim().is_empty() {
        return Err("expands to nothing".to_owned());
    }
    let expanded = expand_tilde(&out);
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        base.join(expanded)
    };
    let path = normalize_lexical(&joined);
    if used_variable && path.is_dir() {
        return Err(format!(
            "resolves to the directory {}, and a variable there is meant to \
             name a socket; a directory would make every socket beneath it \
             connectable",
            path.display()
        ));
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        && Path::new(&runtime).is_absolute()
        && Path::new(&runtime).starts_with(&path)
    {
        return Err(
            "would make the session runtime directory, or an ancestor of it, \
             connectable; connect there is granted socket by socket"
                .to_owned(),
        );
    }
    Ok(path)
}

pub(super) fn parse_access(spec: &str) -> Result<Access, String> {
    let mut access = Access::empty();
    for ch in spec.chars() {
        match ch {
            'r' => access |= Access::READ,
            'w' => access |= Access::WRITE,
            'x' => access |= Access::EXECUTE,
            other => return Err(format!("unknown access character `{other}` in `{spec}`")),
        }
    }
    if access.is_empty() {
        return Err(format!("empty access specifier `{spec}`"));
    }
    Ok(access)
}

pub(super) fn size_value(spec: &str, path: &Path) -> Result<u64, ConfigError> {
    parse_size(spec).map_err(|reason| ConfigError::Invalid {
        path: path.to_path_buf(),
        reason,
    })
}

pub(super) fn parse_size(spec: &str) -> Result<u64, String> {
    let spec = spec.trim();
    let split = spec
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(spec.len());
    let (number, suffix) = spec.split_at(split);
    let number: f64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid size `{spec}`"))?;
    // A negative or infinite size casts to a wrapped value rather than
    // failing, and the strictest possible limit is what a typo would produce:
    // `memory = "-1"` would mean every allocation fails, which reads as a bug
    // in the program rather than in the policy.
    if !number.is_finite() || number.is_sign_negative() {
        return Err(format!("size `{spec}` must be zero or more"));
    }
    let multiplier: f64 = match suffix.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "kib" => 1_024.0,
        "m" | "mb" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "g" | "gb" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "t" | "tb" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        other => return Err(format!("unknown size suffix `{other}` in `{spec}`")),
    };
    let bytes = number * multiplier;
    if bytes > u64::MAX as f64 {
        return Err(format!("size `{spec}` is larger than this can express"));
    }
    Ok(bytes as u64)
}

pub(super) fn resolve_path(raw: &str, base: &Path) -> Option<PathBuf> {
    let (raw, had_unset) = expand_variables_tracked(raw);
    if had_unset || raw.trim().is_empty() {
        return None;
    }
    let expanded = expand_tilde(&raw);
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        base.join(expanded)
    };
    Some(normalize_lexical(&joined))
}

/// The directories an entry of `env.path` names, resolved the way a grant is.
pub(super) fn search_dirs(raw: &str, base: &Path) -> Result<Vec<PathBuf>, String> {
    let Some(path) = resolve_path(raw, base) else {
        return Ok(Vec::new());
    };
    if raw.contains(':') {
        return Err(format!(
            "`{raw}` holds a colon, which separates directories"
        ));
    }
    let mut found = each_version(&path);
    found.retain(|dir| !dir.is_file());
    Ok(found)
}

/// The paths that `path` names. A component `*` stands for every directory there,
/// and for every file as well where it is the last, the highest version first.
/// Version managers put the version of a tool into its path.
pub(super) fn each_version(path: &Path) -> Vec<PathBuf> {
    let mut found = vec![PathBuf::new()];
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        found = if component.as_os_str() == "*" {
            let last = components.peek().is_none();
            let all = found.iter().flat_map(|dir| versions(dir));
            all.filter(|path| last || path.is_dir()).collect()
        } else {
            found.iter().map(|dir| dir.join(component)).collect()
        };
    }
    found
}

/// What is in `dir`, the highest version first.
fn versions(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    found.sort_by_cached_key(|path| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        std::cmp::Reverse(version(&name))
    });
    found
}

/// What orders `name` among the versions of a tool. One with a suffix, such as a
/// release candidate, comes before the version itself.
fn version(name: &str) -> (Vec<u64>, bool, Vec<u64>, String) {
    let start = name.find(|c: char| c.is_ascii_digit()).unwrap_or(0);
    let end = name[start..]
        .find(char::is_alphabetic)
        .map_or(name.len(), |suffix| start + suffix);
    let numbers = |text: &str| {
        text.split(|c: char| !c.is_ascii_digit())
            .filter_map(|number| number.parse().ok())
            .collect()
    };
    let (release, suffix) = name.split_at(end);
    let plain = suffix.is_empty();
    (numbers(release), plain, numbers(suffix), name.to_owned())
}

/// Resolve a path written in a quick-grant command-line flag the way a path
/// written in config is: `${VAR}` and a leading `~` expand, then the result is
/// made absolute against the working directory and lexically normalized.
///
/// Unlike a grant in a config file, an unset variable is an error rather than a
/// grant that quietly matches nothing. A flag names exactly one path, and one
/// dropped in expansion would leave the run narrower than the command line
/// says, which is the kind of silence this tool exists to refuse.
pub fn expand_flag_path(raw: &str) -> Result<PathBuf, String> {
    let cwd = std::env::current_dir().unwrap_or_default();
    resolve_named_path(raw, &cwd)
}

/// Resolve a path that has to name something, against `base`.
pub(super) fn resolve_named_path(raw: &str, base: &Path) -> Result<PathBuf, String> {
    let (expanded, had_unset) = expand_variables_tracked(raw);
    if expanded.trim().is_empty() {
        return Err(format!(
            "`{raw}` expands to nothing, and this must name a real path"
        ));
    }
    if had_unset {
        return Err(format!(
            "`{raw}` names a variable that is not set, and this must name a real path"
        ));
    }
    Ok(normalize_lexical(&base.join(expand_tilde(&expanded))))
}

/// Collapse `.` and `..` components without touching the filesystem, so that
/// equivalent spellings of a path resolve to the same key during merge.
///
/// A `..` above the root is dropped, because an absolute path has nothing above
/// `/`, and a key that kept one would match no rule. A relative path that pops
/// past its own start keeps the `..`, because collapsing it to nothing would
/// produce the empty path, which is a prefix of every path and so matches
/// every rule.
pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;

    let absolute = path.is_absolute();
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !absolute {
                    out.push("..");
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// True when `child` lies strictly beneath `parent`, component for component.
pub(super) fn beneath(parent: &Path, child: &Path) -> bool {
    child.starts_with(parent) && child != parent
}

/// Expand `${VAR}` references against the environment.
///
/// Paths such as the session runtime directory cannot be written literally in a
/// shared profile, because they contain the user's own id. An unset variable
/// expands to nothing, and [`resolve_path`] drops a path that names one, since
/// what is left of it could match something unintended.
fn expand_variables(raw: &str) -> String {
    expand_variables_tracked(raw).0
}

/// The same expansion, reporting whether any named variable was unset.
///
/// A config grant that matches nothing is a documented silence; a flag grant
/// that silently names a different path is a lie on the command line, so
/// [`expand_flag_path`] refuses where this would drop.
fn expand_variables_tracked(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len());
    let mut had_unset = false;
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return (out, had_unset);
        };
        let name = &after[..end];
        match variable(name) {
            Some(value) => out.push_str(&value.to_string_lossy()),
            None => had_unset = true,
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    (out, had_unset)
}

/// The value of an environment variable.
///
/// `PWD` is always the directory the run was launched from, which is how a
/// profile grants "wherever I am" without a file in every project. A shell
/// exports it with the links that were followed. A program that changed its
/// directory and then started bailey left it naming another one, and that one is
/// not what the caller means to grant.
fn variable(name: &str) -> Option<OsString> {
    let value = std::env::var_os(name);
    if name != "PWD" {
        return value;
    }
    let here = std::env::current_dir().ok()?;
    let same = |path: &OsString| {
        let path = Path::new(path);
        path.is_absolute() && path.canonicalize().is_ok_and(|path| path == here)
    };
    value.filter(same).or(Some(here.into()))
}

/// Expand a value written in config the way a path written in config is.
///
/// Most of what people set here is a path: `PATH`, `LD_LIBRARY_PATH`, a cache
/// directory. Writing `${HOME}/...` in one and having it arrive verbatim, while
/// the same text in `[filesystem]` resolves, is a trap: it looks right and
/// silently is not. A leading `~` is expanded too, though `${HOME}` is what
/// works for the later entries of a list like `PATH`.
pub(super) fn expand_value(raw: &str) -> String {
    let expanded = expand_variables(raw);
    match expanded.strip_prefix("~/") {
        Some(rest) => match std::env::var_os("HOME") {
            Some(home) => format!("{}/{rest}", home.to_string_lossy()),
            None => expanded,
        },
        None => expanded,
    }
}

fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return Path::new(&home).join(rest);
    }
    PathBuf::from(raw)
}

pub(super) fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_higher_than_its_candidates_and_lower_than_the_next() {
        let ascending = [
            "go1.9.7",
            "go1.24rc1",
            "go1.24rc2",
            "go1.24",
            "go1.24.1",
            "go2",
        ];
        assert!(ascending.is_sorted_by_key(|name| version(name)));
        assert!(version("v1.10-rc1") < version("v1.10"));
        assert!(version("cpython-3.9.1-linux-x86_64") < version("cpython-3.14.0-linux-x86_64"));
        assert!(version("system") < version("3.14"));
    }
}
