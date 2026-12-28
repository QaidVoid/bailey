use std::fs;
use std::path::{Path, PathBuf};

use super::*;
use crate::config::merge::merge;
use crate::config::read::{
    CONFIG_NAME, Layer, RawGrant, RawLayer, discover, global_config_path, load_verified_layer,
    parse_layer, parse_layer_bytes,
};
use crate::config::values::{expand_flag_path, normalize_lexical, parse_address, parse_size};
use crate::policy::{
    Access, DenyRule, Destination, DnsSetting, Egress, EgressRule, NetworkMode, OnExit, Policy,
    PortForward, Protocol, Storage,
};

/// A layer found by no discovery walk, as a profile or the global config
/// would be: free to carry the caller-secret keys.
fn layer(base: &str, toml_src: &str) -> Layer {
    Layer {
        path: PathBuf::from(base).join(CONFIG_NAME),
        base: PathBuf::from(base),
        origin: Origin::Global,
        raw: toml::from_str(toml_src).expect("valid test config"),
    }
}

/// A layer as a trusted discovered file arrives: parsed from the bytes
/// the trust decision was made against, carrying the origin its discovery
/// walk gave it. The path is a real file path so the error text names the
/// file a user would see.
fn discovered_layer(path: &Path, text: &str, origin: Origin) -> Layer {
    parse_layer_bytes(path, text.as_bytes(), origin).expect("valid test config")
}

/// A layer whose TOML may not parse, for tests that expect a parse
/// error rather than a merge error. The error text is all the test sees.
fn raw_layer(toml_src: &str) -> Result<(), String> {
    toml::from_str::<RawLayer>(toml_src)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

#[test]
fn additive_merge_across_layers() {
    let layers = [
        layer("/base", "[filesystem]\nread = [\"/a\"]"),
        layer("/base", "[filesystem]\nread = [\"/b\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    let paths: Vec<_> = resolved
        .policy
        .filesystem
        .iter()
        .map(|rule| rule.path.clone())
        .collect();
    assert_eq!(paths, vec![PathBuf::from("/a"), PathBuf::from("/b")]);
}

#[test]
fn workspace_overlay_resolves_against_the_layer() {
    let layers = [layer("/work/proj", "[workspace]\noverlay = \"./\"")];
    let workspace = merge(&layers).unwrap().policy.workspace;
    assert_eq!(workspace.overlay, Some(PathBuf::from("/work/proj")));
    assert_eq!(
        workspace.overlay_source.as_deref(),
        Some("/work/proj/bailey.toml")
    );
    assert_eq!(workspace.on_exit, OnExit::Ask);
    assert_eq!(workspace.on_exit_source, None);
}

#[test]
fn workspace_scalars_follow_the_nearest_layer() {
    let layers = [
        layer(
            "/work",
            "[workspace]\noverlay = \"a\"\non_exit = \"commit\"\nstorage = \"disk\"",
        ),
        layer("/work/near", "[workspace]\noverlay = \"b\""),
    ];
    let workspace = merge(&layers).unwrap().policy.workspace;
    assert_eq!(workspace.overlay, Some(PathBuf::from("/work/near/b")));
    assert_eq!(
        workspace.overlay_source.as_deref(),
        Some("/work/near/bailey.toml")
    );
    assert_eq!(workspace.storage, Storage::Disk);
    assert_eq!(
        workspace.storage_source.as_deref(),
        Some("/work/bailey.toml")
    );
    assert_eq!(workspace.on_exit, OnExit::Commit);
    assert_eq!(
        workspace.on_exit_source.as_deref(),
        Some("/work/bailey.toml")
    );
}

#[test]
fn workspace_rejects_an_unknown_on_exit() {
    let error = parse_layer(
        "/work/bailey.toml",
        "[workspace]\non_exit = \"merge\"",
        Path::new("/work"),
        Origin::Global,
    )
    .err()
    .expect("an unknown action must be refused")
    .to_string();
    for part in ["/work/bailey.toml", "ask", "commit", "discard", "keep"] {
        assert!(error.contains(part), "`{part}` is missing from: {error}");
    }
}

#[test]
fn workspace_rejects_a_path_that_names_nothing() {
    for overlay in ["", "${BAILEY_TEST_UNSET_VAR}/proj"] {
        let text = format!("[workspace]\noverlay = \"{overlay}\"");
        let error = merge(&[layer("/base", &text)]).unwrap_err().to_string();
        assert!(error.contains("workspace.overlay"), "{error}");
    }
}

#[test]
fn disk_parses_like_memory() {
    for size in ["512", "64MiB", "2g"] {
        let text = format!("[resources]\ndisk = \"{size}\"\nmemory = \"{size}\"");
        let resources = merge(&[layer("/base", &text)]).unwrap().policy.resources;
        assert!(resources.disk_bytes.is_some());
        assert_eq!(resources.disk_bytes, resources.memory_bytes);
    }
}

#[test]
fn disk_follows_the_nearest_layer() {
    let layers = [
        layer("/far", "[resources]\ndisk = \"1GiB\""),
        layer("/near", "[resources]\ndisk = \"64MiB\""),
    ];
    let policy = merge(&layers).unwrap().policy;
    assert_eq!(policy.resources.disk_bytes, Some(64 << 20));
    assert_eq!(
        policy.workspace.disk_source.as_deref(),
        Some("/near/bailey.toml")
    );
}

#[test]
fn disk_rejects_zero() {
    let error = merge(&[layer("/base", "[resources]\ndisk = \"0\"")])
        .unwrap_err()
        .to_string();
    assert!(error.contains("disk"), "{error}");
}

/// Resource keys follow the nearest layer that sets them, exactly as the
/// other per-key merges do.
#[test]
fn an_open_file_limit_follows_the_nearest_layer() {
    let on_then_off = [
        layer("/base", "[resources]\nopen_files = 256"),
        layer("/base", "[resources]\nopen_files = 1024"),
    ];
    let resolved = merge(&on_then_off).unwrap();
    assert_eq!(resolved.policy.resources.open_files, Some(1024));
}

#[test]
fn a_zero_open_file_limit_is_refused() {
    let layers = [layer("/base", "[resources]\nopen_files = 0")];
    let error = merge(&layers).unwrap_err();
    assert!(
        error.to_string().contains("open_files"),
        "the refusal must name the key: {error}"
    );
    assert!(
        error.to_string().contains("/base"),
        "the refusal must name the layer: {error}"
    );
}

#[test]
fn an_address_space_fallback_without_memory_is_refused() {
    let layers = [layer("/base", "[resources]\naddress_space = \"8GiB\"")];
    let error = merge(&layers).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("address_space"),
        "the refusal must name the key: {message}"
    );
    assert!(
        message.contains("fallback for `memory`"),
        "the refusal must say what the key stands in for: {message}"
    );
    assert!(
        message.contains("/base"),
        "the refusal must name the layer that set it: {message}"
    );
}

#[test]
fn a_fallback_and_memory_from_different_layers_carry_both() {
    let layers = [
        layer("/global", "[resources]\nmemory = \"2GiB\""),
        layer("/project", "[resources]\naddress_space = \"8GiB\""),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.resources.memory_bytes,
        Some(2 * 1024 * 1024 * 1024)
    );
    assert_eq!(
        resolved.policy.resources.address_space_bytes,
        Some(8 * 1024 * 1024 * 1024)
    );
}

/// `host_port` defaults to the sandbox port, which is what nearly every
/// local daemon case wants: the target dials the port it knows.
#[test]
fn a_forward_defaults_to_the_same_port_on_the_host() {
    let layers = [layer("/base", "[[forward]]\nport = 9876")];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.forwards,
        vec![PortForward {
            port: 9876,
            host_port: 9876
        }]
    );
}

#[test]
fn a_forward_may_land_on_a_different_host_port() {
    let layers = [layer(
        "/base",
        "[[forward]]\nport = 5432\nhost_port = 15432",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.forwards[0].host_port, 15432);
}

/// Port 0 would bind an arbitrary port, which the target cannot dial by
/// number, so the forward could never be used as written.
#[test]
fn a_forward_on_port_zero_is_refused() {
    let layers = [layer("/base", "[[forward]]\nport = 0")];
    assert!(merge(&layers).is_err());
}

#[test]
fn two_forwards_on_one_port_in_a_layer_are_refused() {
    let layers = [layer(
        "/base",
        "[[forward]]\nport = 8080\nhost_port = 80\n[[forward]]\nport = 8080\nhost_port = 81",
    )];
    assert!(merge(&layers).is_err());
}

/// A misspelled key is an error rather than a rule that quietly does
/// nothing, which is the promise `deny_unknown_fields` makes.
#[test]
fn an_unknown_network_key_is_refused() {
    assert!(toml::from_str::<RawLayer>("[network]\npublish_port = [3800]").is_err());
}

#[test]
fn publish_ports_accumulate_and_deduplicate() {
    let layers = [
        layer("/base", "[network]\npublish_ports = [3800, 4000]"),
        layer("/base", "[network]\npublish_ports = [4000, 4567]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.network.publish_ports,
        vec![3800, 4000, 4567]
    );
}

#[test]
fn publish_port_zero_is_refused() {
    let layers = [layer("/base", "[network]\npublish_ports = [0]")];
    assert!(merge(&layers).is_err());
}

#[test]
fn a_reset_clears_published_ports() {
    let layers = [
        layer("/base", "[network]\npublish_ports = [3800]"),
        layer(
            "/base",
            "[filesystem]\nreset = true\n[network]\npublish_ports = [4000]",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.publish_ports, vec![4000]);
}

#[test]
fn a_reset_clears_forwards() {
    // The filesystem reset is the layer-level one: fuse mounts, socket
    // relays and forwards all clear with it, since inheriting any of them
    // from below would carry a promise the profile never made.
    let layers = [
        layer("/base", "[[forward]]\nport = 9876"),
        layer(
            "/base",
            "[filesystem]\nreset = true\n[[forward]]\nport = 6379",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved
            .policy
            .forwards
            .iter()
            .map(|f| f.port)
            .collect::<Vec<_>>(),
        vec![6379]
    );
}

#[test]
fn later_layer_deny_removes_earlier_grant() {
    let layers = [
        layer("/base", "[filesystem]\nread = [\"/a\"]"),
        layer("/base", "[filesystem]\ndeny = [\"/a\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.filesystem.is_empty());
    assert_eq!(resolved.policy.denied, vec![PathBuf::from("/a")]);
}

/// A `connect` entry is its own grant: read on a directory never reads as
/// the right to talk to the sockets in it.
#[test]
fn a_connect_entry_grants_the_connect_right_alone() {
    let layers = [layer(
        "/base",
        "[filesystem]\nconnect = [\"/tmp/srv.sock\"]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.filesystem.len(), 1);
    assert_eq!(
        resolved.policy.filesystem[0].path,
        PathBuf::from("/tmp/srv.sock")
    );
    assert_eq!(resolved.policy.filesystem[0].access, Access::CONNECT);
}

#[test]
fn a_path_written_and_connectable_carries_both_bits() {
    let layers = [layer(
        "/base",
        "[filesystem]\nwrite = [\"/x\"]\nconnect = [\"/x\"]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.filesystem.len(), 1);
    assert_eq!(
        resolved.policy.filesystem[0].access,
        Access::WRITE | Access::CONNECT
    );
}

#[test]
fn an_exact_deny_retracts_a_connect_grant() {
    let layers = [
        layer("/base", "[filesystem]\nconnect = [\"/s\"]"),
        layer("/base", "[filesystem]\ndeny = [\"/s\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.filesystem.is_empty());
}

#[test]
fn a_reset_clears_connect_grants() {
    let layers = [
        layer("/base", "[filesystem]\nconnect = [\"/s\"]"),
        layer("/base", "[filesystem]\nreset = true\nread = [\"/keep\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved
            .policy
            .filesystem
            .iter()
            .map(|rule| rule.path.clone())
            .collect::<Vec<_>>(),
        vec![PathBuf::from("/keep")]
    );
}

#[test]
fn a_connect_entry_on_a_relative_path_resolves_against_the_layer() {
    let layers = [layer("/base", "[filesystem]\nconnect = [\"run.sock\"]")];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.filesystem[0].path,
        PathBuf::from("/base/run.sock")
    );
}

#[test]
fn a_connect_entry_in_the_same_layer_as_its_deny_is_refused() {
    let layers = [layer(
        "/base",
        "[filesystem]\nconnect = [\"/s\"]\ndeny = [\"/s\"]",
    )];
    assert!(merge(&layers).is_err());
}

/// The Wayland template is the entry every shared profile will carry, so
/// every shape the compositor's environment can give it must end in a
/// grant that names the socket, never the runtime directory or anything
/// above it. An unset or empty variable, an absolute value, and a name
/// that turns out to be a directory are all shapes a real session has.
#[test]
fn the_wayland_template_never_grants_above_the_socket() {
    let _env = crate::test_support::env_lock();
    let runtime = tempfile::tempdir().unwrap();
    let rt = runtime.path();
    fs::create_dir(rt.join("sub")).unwrap();
    // SAFETY: test-only process-global state; no other test in this
    // binary reads these two names.
    unsafe { std::env::set_var("XDG_RUNTIME_DIR", rt) };

    let cases: [(&str, Option<&str>); 5] = [
        ("unset", None),
        ("empty", Some("")),
        ("a socket name", Some("wayland-1")),
        ("an absolute path", Some("/elsewhere/absolute-wayland-1")),
        ("a directory name", Some("sub")),
    ];
    for (what, display) in cases {
        match display {
            Some(value) => unsafe { std::env::set_var("WAYLAND_DISPLAY", value) },
            None => unsafe { std::env::remove_var("WAYLAND_DISPLAY") },
        }
        let layers = [layer(
            "/base",
            "[filesystem]\nconnect = [\"${XDG_RUNTIME_DIR}/${WAYLAND_DISPLAY}\"]",
        )];
        let resolved = merge(&layers).unwrap();

        // Whatever the entry became, the runtime directory itself and
        // every directory above it are never among the grants. The socket
        // sits inside the runtime directory, so grants beneath it are the
        // point.
        for rule in &resolved.policy.filesystem {
            assert_ne!(
                rule.path, rt,
                "{what}: the runtime directory itself must not be connectable"
            );
            assert!(
                !rt.starts_with(&rule.path),
                "{what}: a grant reached above the socket: {}",
                rule.path.display()
            );
            assert_ne!(
                rule.path,
                rt.join("sub"),
                "{what}: the variable named a directory and a grant was made on it"
            );
        }
        match display {
            // A dropped entry grants nothing: the run proceeds without the
            // display rather than with everything around it.
            None | Some("") | Some("sub") => {
                assert!(
                    resolved.policy.filesystem.is_empty(),
                    "{what}: the entry must be dropped, not widened: {:?}",
                    resolved.policy.filesystem
                );
            }
            Some("wayland-1") => {
                assert_eq!(
                    resolved.policy.filesystem[0].path,
                    rt.join("wayland-1"),
                    "{what}: the socket path is what gets the grant"
                );
                assert_eq!(resolved.policy.filesystem[0].access, Access::CONNECT);
            }
            Some("/elsewhere/absolute-wayland-1") => {
                assert_eq!(
                    resolved.policy.filesystem[0].path,
                    PathBuf::from("/elsewhere/absolute-wayland-1"),
                    "{what}: an absolute value replaces the runtime prefix"
                );
            }
            other => unreachable!("unhandled case {other:?}"),
        }
    }
    unsafe { std::env::remove_var("WAYLAND_DISPLAY") };
    unsafe { std::env::remove_var("XDG_RUNTIME_DIR") };
}

#[test]
fn a_tmp_dir_backs_tmp_with_disk_instead_of_a_tmpfs() {
    let layers = [layer(
        "/base",
        "[resources]\ntmp_dir = \"/scratch/tmp\"\ntmp_size = \"512m\"",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.resources.tmp_dir,
        Some(PathBuf::from("/scratch/tmp"))
    );
}

#[test]
fn nested_deny_survives_a_granted_parent() {
    let layers = [
        layer("/base", "[filesystem]\nread = [\"/a\"]"),
        layer("/base", "[filesystem]\ndeny = [\"/a/secret\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.filesystem.len(), 1);
    assert_eq!(resolved.policy.filesystem[0].path, PathBuf::from("/a"));
    assert_eq!(resolved.policy.denied, vec![PathBuf::from("/a/secret")]);
}

/// A `..` that walks above the root lands on the root, so a deny spelled
/// with one still retracts the grant it names. A literal `..` surviving
/// normalisation would leave the deny keyed at a path no rule holds.
#[test]
fn a_deny_that_pops_above_the_root_still_names_its_grant() {
    let layers = [
        layer("/base", "[filesystem]\nread = [\"/a/granted\"]"),
        layer(
            "/base",
            "[filesystem]\ndeny = [\"/a/granted/../../../a/granted\"]",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.filesystem.is_empty());
    assert_eq!(resolved.policy.denied, vec![PathBuf::from("/a/granted")]);
}

#[test]
fn later_grant_overrides_an_earlier_denial() {
    let layers = [
        layer("/base", "[filesystem]\ndeny = [\"/a\"]"),
        layer("/base", "[filesystem]\nread = [\"/a\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.denied.is_empty());
    assert_eq!(resolved.policy.filesystem[0].path, PathBuf::from("/a"));
}

/// A layer that resets and relocates in one breath keeps its own
/// placement. Clearing after inserting dropped it, which left a relocated
/// grant applied at its host path: the target then had no `/workspace` and
/// no `/state` at all.
#[test]
fn a_reset_keeps_the_resetting_layer_s_own_relocation() {
    let layers = [
        layer("/base", "[filesystem]\nwrite = [\"/lower\"]"),
        layer(
            "/base",
            "[filesystem]\nreset = true\nwrite = [{ path = \"/a\", at = \"/workspace\" }]",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    let rule = resolved
        .policy
        .filesystem
        .iter()
        .find(|rule| rule.path == Path::new("/a"))
        .expect("the relocated grant survives its own reset");
    assert_eq!(rule.at, Some(PathBuf::from("/workspace")));
}

#[test]
fn a_reset_clears_relocations_too() {
    // `path` is the host path and `at` is where the target sees it, so a
    // relocation surviving a reset places a later plain grant somewhere
    // the resetting layer never named.
    let layers = [
        layer(
            "/base",
            "[filesystem]\nwrite = [{ path = \"/a\", at = \"/x\" }]",
        ),
        layer("/base", "[filesystem]\nreset = true\nwrite = [\"/a\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.filesystem[0].at, None);
}

#[test]
fn a_negative_or_unrepresentable_size_is_refused() {
    // These reached the run as the strictest possible limit, which reads
    // as a broken program rather than a broken policy.
    assert!(parse_size("-1").is_err());
    assert!(parse_size("-5m").is_err());
    assert!(parse_size("1e30").is_err());
    assert!(parse_size("-0.5g").is_err());

    assert_eq!(parse_size("0"), Ok(0));
    assert_eq!(parse_size("4g"), Ok(4_000_000_000));
    assert_eq!(parse_size("1kib"), Ok(1_024));
}

#[test]
fn reset_clears_denials_too() {
    let layers = [
        layer("/base", "[filesystem]\ndeny = [\"/a/secret\"]"),
        layer("/base", "[filesystem]\nreset = true\nread = [\"/a\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.denied.is_empty());
}

/// Devices are grants carried in a list of their own, so a reset that
/// left them would hand every device a profile named to a layer that
/// meant to start from nothing.
#[test]
fn a_reset_clears_device_grants_too() {
    let layers = [
        layer(
            "/base",
            "[filesystem]\nread = [\"/a\"]\n[[device]]\npath = \"/dev/tty\"\naccess = \"rw\"",
        ),
        layer("/base", "[filesystem]\nreset = true\nread = [\"/a\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.devices.is_empty());
}

/// Hooks run as the caller before the target is confined, so a layer
/// that means to start clean has to be able to retract what a lower
/// layer left rather than only add to it.
#[test]
fn a_hook_reset_retracts_lower_layers_hooks() {
    let layers = [
        layer(
            "/base",
            "[hooks]\npre_launch = [\"lower\"]\npost_exit = [\"lower-exit\"]",
        ),
        layer("/base", "[hooks]\nreset = true\npre_launch = [\"upper\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.hooks.pre_launch, vec!["upper".to_owned()]);
    assert!(resolved.hooks.post_exit.is_empty());
}

/// The global config is read from HOME, and inside a sandbox HOME is the
/// private home the confined target writes to. A config planted there
/// would run its hooks as the caller before any confinement exists, so
/// the layer is refused outright, the way the trust store is.
///
/// Only the refusal is asserted: a concurrent test touching the same
/// variables can only ever take a source away, so an absence holds either
/// way, while asserting the layer's presence outside a sandbox would race
/// with them.
#[test]
fn the_global_config_is_not_read_inside_a_sandbox() {
    let _env = crate::test_support::env_lock();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("bailey").join("config.toml");
    std::fs::create_dir_all(global.parent().unwrap()).unwrap();
    std::fs::write(&global, "[filesystem]\nread = [\"/a\"]").unwrap();
    unsafe { std::env::set_var("XDG_CONFIG_HOME", dir.path()) };
    unsafe { std::env::set_var("BAILEY_SANDBOX", "1") };

    let sources = discover(Path::new("/bin/true"), None);
    unsafe { std::env::remove_var("BAILEY_SANDBOX") };
    unsafe { std::env::remove_var("XDG_CONFIG_HOME") };

    assert!(
        !sources.iter().any(|source| source.origin == Origin::Global),
        "a planted global config must not become a layer inside a sandbox"
    );
}

/// A relative `XDG_CONFIG_HOME` resolves against the working
/// directory, so the project a run is launched from would supply the global
/// layer, which discovery applies with no trust record. It names no global
/// config instead, and a relative `HOME` is refused the same way.
///
/// Only the returned path is asserted. The warning is written to stderr,
/// which libtest captures per thread rather than at the descriptor, so a
/// test cannot read it; the naming is covered by running the binary.
#[test]
fn a_relative_xdg_config_home_names_no_global_config() {
    let _env = crate::test_support::env_lock();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("bailey")).unwrap();
    std::fs::write(
        dir.path().join("bailey").join("config.toml"),
        "[filesystem]\nread = [\"/planted\"]",
    )
    .unwrap();

    unsafe { std::env::set_var("XDG_CONFIG_HOME", dir.path()) };
    let absolute = global_config_path();

    unsafe { std::env::set_var("XDG_CONFIG_HOME", "./relative") };
    let relative = global_config_path();

    unsafe { std::env::set_var("XDG_CONFIG_HOME", "/nonexistent-absolute") };
    let other_absolute = global_config_path();

    unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
    unsafe { std::env::set_var("HOME", "relative-home") };
    let relative_home = global_config_path();
    unsafe { std::env::remove_var("HOME") };

    assert_eq!(
        absolute.as_deref(),
        Some(dir.path().join("bailey").join("config.toml").as_path()),
        "an absolute XDG_CONFIG_HOME still names the global config"
    );
    assert_eq!(
        relative, None,
        "a relative XDG_CONFIG_HOME names no global config at all"
    );
    assert_eq!(
        other_absolute.as_deref(),
        Some(Path::new("/nonexistent-absolute/bailey/config.toml")),
        "an absolute value pointing nowhere is still the path it names"
    );
    assert_eq!(
        relative_home, None,
        "a relative HOME names no global config either"
    );
}

#[test]
fn reset_clears_prior_grants() {
    let layers = [
        layer("/base", "[filesystem]\nread = [\"/a\"]"),
        layer("/base", "[filesystem]\nreset = true\nread = [\"/b\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    let paths: Vec<_> = resolved
        .policy
        .filesystem
        .iter()
        .map(|rule| rule.path.clone())
        .collect();
    assert_eq!(paths, vec![PathBuf::from("/b")]);
}

#[test]
fn same_layer_grant_and_deny_conflicts() {
    let layers = [layer(
        "/base",
        "[filesystem]\nread = [\"/a\"]\ndeny = [\"/a\"]",
    )];
    assert!(matches!(merge(&layers), Err(ConfigError::Conflict { .. })));
}

#[test]
fn combined_access_flags_merge() {
    let layers = [
        layer("/base", "[filesystem]\nread = [\"/a\"]"),
        layer("/base", "[filesystem]\nwrite = [\"/a\"]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.filesystem.len(), 1);
    assert_eq!(
        resolved.policy.filesystem[0].access,
        Access::READ | Access::WRITE
    );
}

#[test]
fn relative_paths_resolve_against_layer_base() {
    let layers = [layer("/base", "[filesystem]\nread = [\"assets\"]")];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.filesystem[0].path,
        PathBuf::from("/base/assets")
    );
}

#[test]
fn egress_override_and_bind_ports_accumulate() {
    let layers = [
        layer("/base", "[network]\negress = \"deny\"\nbind_ports = [1]"),
        layer("/base", "[network]\negress = \"allow\"\nbind_ports = [2]"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.egress, Egress::AllowAll);
    assert_eq!(resolved.policy.network.bind_ports, vec![1, 2]);
}

#[test]
fn nearest_layer_wins_for_mode_and_broker() {
    let layers = [
        layer(
            "/global",
            "[network]\nmode = \"host\"\nbroker = \"169.254.169.1:8443\"",
        ),
        layer(
            "/project",
            "[network]\nmode = \"private\"\nbroker = \"169.254.169.2:9000\"",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.mode, NetworkMode::Private);
    assert_eq!(
        resolved.policy.network.broker,
        Some(crate::policy::Broker::External(
            "169.254.169.2".parse().unwrap(),
            9000
        ))
    );
    assert_eq!(resolved.policy.network.mode_source, "/project/bailey.toml");
    assert_eq!(
        resolved.policy.network.broker_source.as_deref(),
        Some("/project/bailey.toml")
    );
}

#[test]
fn mode_defaults_to_auto_with_a_named_source() {
    let resolved = merge(&[layer("/base", "[filesystem]\nread = [\"/a\"]")]).unwrap();
    assert_eq!(resolved.policy.network.mode, NetworkMode::Auto);
    assert_eq!(resolved.policy.network.mode_source, "the default (auto)");
    assert_eq!(resolved.policy.network.broker, None);
    assert_eq!(resolved.policy.network.broker_source, None);
}

#[test]
fn builtin_is_a_broker_value_and_beats_an_address_below() {
    let layers = [
        layer("/global", "[network]\nbroker = \"169.254.169.1:8443\""),
        layer("/project", "[network]\nbroker = \"builtin\""),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.network.broker,
        Some(crate::policy::Broker::Builtin)
    );

    let reversed = [
        layer("/project", "[network]\nbroker = \"builtin\""),
        layer("/global", "[network]\nbroker = \"169.254.169.1:8443\""),
    ];
    let resolved = merge(&reversed).unwrap();
    assert_eq!(
        resolved.policy.network.broker,
        Some(crate::policy::Broker::External(
            "169.254.169.1".parse().unwrap(),
            8443
        ))
    );
}

#[test]
fn a_bad_broker_value_is_rejected_naming_the_layer() {
    let err = merge(&[layer("/base", "[network]\nbroker = \"nope\"")])
        .unwrap_err()
        .to_string();
    assert!(err.contains("/base"), "{err}");
    assert!(err.contains("broker"), "{err}");
}

#[test]
fn http_rules_accumulate_across_layers() {
    let layers = [
        layer(
            "/global",
            "[http]\nintercept = [\"api.anthropic.com\"]\n\n[[http.allow]]\nhost = \"registry.npmjs.org\"",
        ),
        layer(
            "/project",
            "[http]\nintercept = [\"api.github.com\"]\n\n[[http.allow]]\nhost = \"api.github.com\"\nmethods = [\"GET\"]\npath = \"/repos/myorg/*\"\n\n[[http.deny]]\nhost = \"api.github.com\"\npath = \"/repos/myorg/secrets*\"",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    let http = &resolved.policy.http;
    assert_eq!(
        http.intercept,
        vec![
            crate::policy::HttpHost::parse("api.anthropic.com").unwrap(),
            crate::policy::HttpHost::parse("api.github.com").unwrap(),
        ]
    );
    assert_eq!(http.allow.len(), 2);
    assert_eq!(
        http.allow[0].host,
        crate::policy::HttpHost::parse("registry.npmjs.org").unwrap()
    );
    assert_eq!(http.allow[1].methods, vec!["GET"]);
    assert_eq!(
        http.allow[1].path,
        Some(crate::policy::HttpPath::parse("/repos/myorg/*").unwrap())
    );
    assert_eq!(http.deny.len(), 1);
    assert_eq!(http.credentials, Vec::new());
    assert_eq!(http.log, None);
}

#[test]
fn a_filesystem_reset_clears_the_http_rules() {
    let layers = [
        layer(
            "/global",
            "[http]\nintercept = [\"api.anthropic.com\"]\nlog = \"/var/log/bailey-http.jsonl\"\n\n[[http.allow]]\nhost = \"registry.npmjs.org\"\n\n[[http.credential]]\nhost = \"api.anthropic.com\"\nauth = \"header:x-api-key\"\nsource = \"env:ANTHROPIC_API_KEY\"",
        ),
        layer(
            "/project",
            "[filesystem]\nreset = true\n\n[http]\nintercept = [\"api.github.com\"]",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    let http = &resolved.policy.http;
    assert_eq!(
        http.intercept,
        vec![crate::policy::HttpHost::parse("api.github.com").unwrap()]
    );
    assert_eq!(http.allow, Vec::new());
    assert_eq!(http.deny, Vec::new());
    assert_eq!(http.credentials, Vec::new());
    assert_eq!(http.log, None);
}

#[test]
fn a_credential_binding_parses_all_three_sources() {
    let layers = [layer(
        "/caller",
        "[http]\nintercept = [\"api.anthropic.com\", \"api.github.com\", \"api.openai.com\"]\n\n[[http.credential]]\nhost = \"api.anthropic.com\"\nauth = \"bearer\"\nsource = \"env:KEY\"\n\n[[http.credential]]\nhost = \"api.github.com\"\nauth = \"header:x-api-key\"\nsource = \"file:/run/secrets/key\"\n\n[[http.credential]]\nhost = \"api.openai.com\"\nauth = \"bearer\"\nsource = \"fd:7\"",
    )];
    let resolved = merge(&layers).unwrap();
    let creds = &resolved.policy.http.credentials;
    assert_eq!(creds.len(), 3);
    assert_eq!(creds[0].auth, crate::policy::AuthShape::Bearer);
    assert_eq!(
        creds[1].auth,
        crate::policy::AuthShape::Header("x-api-key".into())
    );
    assert_eq!(creds[2].source, crate::policy::CredentialSource::Fd(7));
}

#[test]
fn a_method_or_path_rule_needs_an_intercept_entry() {
    let err = merge(&[layer(
        "/base",
        "[[http.allow]]\nhost = \"api.github.com\"\nmethods = [\"GET\"]\npath = \"/repos/*\"",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("/base"), "{err}");
    assert!(err.contains("api.github.com"), "{err}");
    assert!(err.contains("intercept"), "{err}");

    // A wildcard intercept entry covers the subdomains a rule names.
    let resolved = merge(&[layer(
        "/base",
        "[http]\nintercept = [\"*.github.com\"]\n\n[[http.allow]]\nhost = \"api.github.com\"\nmethods = [\"GET\"]",
    )])
    .unwrap();
    assert_eq!(resolved.policy.http.allow.len(), 1);

    // A bare host rule needs no interception.
    let resolved = merge(&[layer(
        "/base",
        "[[http.allow]]\nhost = \"registry.npmjs.org\"",
    )])
    .unwrap();
    assert_eq!(resolved.policy.http.allow.len(), 1);
}

#[test]
fn a_star_in_the_intercept_list_is_refused() {
    let err = merge(&[layer("/base", "[http]\nintercept = [\"*\"]")])
        .unwrap_err()
        .to_string();
    assert!(err.contains("/base"), "{err}");
    assert!(err.contains("intercept"), "{err}");
}

#[test]
fn a_credential_for_an_uncovered_host_is_refused() {
    let err = merge(&[layer(
        "/base",
        "[http]\nintercept = [\"api.anthropic.com\"]\n\n[[http.credential]]\nhost = \"api.openai.com\"\nauth = \"bearer\"\nsource = \"env:KEY\"",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("/base"), "{err}");
    assert!(err.contains("api.openai.com"), "{err}");
}

#[test]
fn a_credential_on_a_framing_or_hop_by_hop_header_is_refused() {
    for header in [
        "transfer-encoding",
        "content-length",
        "connection",
        "TE",
        "host",
    ] {
        let err = merge(&[layer(
            "/base",
            &format!(
                "[http]\nintercept = [\"api.anthropic.com\"]\n\n[[http.credential]]\nhost = \"api.anthropic.com\"\nauth = \"header:{header}\"\nsource = \"env:KEY\""
            ),
        )])
        .unwrap_err()
        .to_string();
        assert!(err.contains(header), "{header}: {err}");
    }
}

#[test]
fn http_rules_with_allowed_egress_and_no_broker_are_refused() {
    let policy_with_rules = |broker: Option<crate::policy::Broker>| {
        let mut policy = Policy::default();
        policy.network.egress = Egress::AllowAll;
        policy.http.source = Some("/caller/bailey.toml".to_owned());
        policy.http.allow.push(crate::policy::HttpRule {
            host: crate::policy::HttpHost::parse("api.anthropic.com").unwrap(),
            port: None,
            methods: Vec::new(),
            path: None,
        });
        policy.network.broker = broker;
        policy
    };

    let err = crate::config::check_http_broker(&policy_with_rules(None)).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("/caller/bailey.toml"), "{text}");
    assert!(text.contains("builtin"), "{text}");

    // The builtin broker satisfies the rules.
    crate::config::check_http_broker(&policy_with_rules(Some(crate::policy::Broker::Builtin)))
        .unwrap();

    // An external broker warns rather than refusing.
    crate::config::check_http_broker(&policy_with_rules(Some(crate::policy::Broker::External(
        "169.254.169.1".parse().unwrap(),
        8443,
    ))))
    .unwrap();
}

#[test]
fn http_rules_with_denied_egress_and_no_broker_warn_only() {
    let mut policy = Policy::default();
    policy.network.egress = Egress::DenyAll;
    policy.http.source = Some("/caller/bailey.toml".to_owned());
    crate::config::check_http_broker(&policy).unwrap();
}

#[test]
fn a_bad_http_rule_is_rejected_naming_the_layer_and_rule() {
    let err = merge(&[layer(
        "/base",
        "[[http.allow]]\nhost = \"api.github.com\"\nmethods = [\"get\"]",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("/base"), "{err}");
    assert!(err.contains("api.github.com"), "{err}");
    assert!(err.contains("uppercase"), "{err}");

    let err = merge(&[layer(
        "/base",
        "[[http.credential]]\nhost = \"api.anthropic.com\"\nauth = \"cookie\"\nsource = \"env:KEY\"",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("/base"), "{err}");
    assert!(err.contains("auth"), "{err}");

    let err = merge(&[layer(
        "/base",
        "[[http.credential]]\nhost = \"api.anthropic.com\"\nauth = \"bearer\"\nsource = \"keyring:KEY\"",
    )])
    .unwrap_err()
    .to_string();
    assert!(err.contains("source"), "{err}");

    let err = merge(&[layer("/base", "[http]\nintercept = [\"bücher.example\"]")])
        .unwrap_err()
        .to_string();
    assert!(err.contains("intercept"), "{err}");
}

#[test]
fn unknown_http_keys_are_rejected() {
    let err = raw_layer("[http]\ncache = true").unwrap_err();
    assert!(err.contains("cache"), "{err}");

    let err = raw_layer("[[http.allow]]\nhost = \"a.example\"\nheaders = []").unwrap_err();
    assert!(err.contains("headers"), "{err}");

    let err = raw_layer(
        "[[http.credential]]\nhost = \"a.example\"\nauth = \"bearer\"\nsource = \"env:K\"\nttl = 5",
    )
    .unwrap_err();
    assert!(err.contains("ttl"), "{err}");
}

/// A `bailey.toml` found by walking up to the target or the working
/// directory is refused `[[http.credential]]` and `[http] log` even once
/// trusted. Trusted means it may describe what the project reaches. It may
/// not choose which of the caller's secrets leave, or where the log is
/// written.
#[test]
fn a_discovered_credential_is_refused_naming_the_file() {
    for origin in [Origin::Target, Origin::WorkingDir] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_NAME);
        let text = "[http]\nintercept = [\"api.anthropic.com\"]\n\n\
                    [[http.credential]]\nhost = \"api.anthropic.com\"\n\
                    auth = \"bearer\"\nsource = \"env:ANTHROPIC_API_KEY\"";
        let err = merge(&[discovered_layer(&path, text, origin)])
            .unwrap_err()
            .to_string();
        assert!(err.contains(path.display().to_string().as_str()), "{err}");
        assert!(err.contains("api.anthropic.com"), "{err}");
        assert!(err.contains("credential"), "{err}");
    }
}

#[test]
fn a_discovered_log_path_is_refused_naming_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(CONFIG_NAME);
    let text = "[http]\nlog = \"http-broker.jsonl\"";
    let err = merge(&[discovered_layer(&path, text, Origin::WorkingDir)])
        .unwrap_err()
        .to_string();
    assert!(err.contains(path.display().to_string().as_str()), "{err}");
    assert!(err.contains("log"), "{err}");
}

/// The refusal is about the keys, not the file: the same discovered layer
/// still contributes its intercept, allow and deny rules, which only
/// narrow or widen reach.
#[test]
fn a_discovered_file_s_http_rules_still_apply() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(CONFIG_NAME);
    let text = "[http]\nintercept = [\"api.anthropic.com\"]\n\n\
                [[http.allow]]\nhost = \"api.anthropic.com\"\n\
                methods = [\"POST\"]\npath = \"/v1/*\"";
    let resolved = merge(&[discovered_layer(&path, text, Origin::WorkingDir)]).unwrap();
    let host = crate::policy::HttpHost::parse("api.anthropic.com").unwrap();
    assert_eq!(resolved.policy.http.intercept, vec![host.clone()]);
    assert_eq!(resolved.policy.http.allow.len(), 1);
    assert_eq!(resolved.policy.http.allow[0].host, host);
    assert_eq!(resolved.policy.http.allow[0].methods, vec!["POST"]);
}

/// Profiles, the global config and the command line are the caller's own
/// choices, so they may carry the caller-secret keys end to end.
#[test]
fn a_credential_from_the_caller_s_own_config_is_accepted() {
    let credential = "[http]\nintercept = [\"api.anthropic.com\"]\n\n\
                      [[http.credential]]\nhost = \"api.anthropic.com\"\n\
                      auth = \"bearer\"\nsource = \"env:ANTHROPIC_API_KEY\"";

    // The global config.
    let resolved = merge(&[layer("/home/me/.config/bailey", credential)]).unwrap();
    assert_eq!(resolved.policy.http.credentials.len(), 1);

    // A named profile, through the same path `resolve` builds.
    let _env = crate::test_support::env_lock();
    let resolved = resolve_with_bases(
        &[("profile:ai-agent", credential, Origin::Profile)],
        Path::new("/bin/true"),
        None,
        &[],
    )
    .unwrap();
    assert_eq!(resolved.policy.http.credentials.len(), 1);

    // Command-line grants, which arrive as overrides.
    let resolved = resolve_with_bases(
        &[],
        Path::new("/bin/true"),
        None,
        &[("command-line grants", credential)],
    )
    .unwrap();
    assert_eq!(resolved.policy.http.credentials.len(), 1);
}

#[test]
fn unknown_mode_is_rejected_naming_the_layer_and_values() {
    let layers = [layer("/base", "[network]\nmode = \"vpn\"")];
    let err = merge(&layers).unwrap_err();
    assert!(matches!(err, ConfigError::Invalid { .. }));
    let text = err.to_string();
    assert!(text.contains("/base"), "the layer is named: {text}");
    assert!(
        text.contains("auto"),
        "the accepted values are named: {text}"
    );
}

#[test]
fn malformed_broker_is_rejected_naming_the_layer() {
    let layers = [layer("/base", "[network]\nbroker = \"localhost\"")];
    let err = merge(&layers).unwrap_err();
    assert!(matches!(err, ConfigError::Invalid { .. }));
    let text = err.to_string();
    assert!(text.contains("/base"), "the layer is named: {text}");
    assert!(
        text.contains("ADDR:PORT"),
        "the expected form is named: {text}"
    );
}

/// The host namespace has nothing that carries a destination rule, a UDP
/// allowance, an egress denial, or a DNS denial, so a policy naming any
/// of them beside an explicit `mode = "host"` is refused at resolution,
/// naming the layer that set each side.
#[test]
fn host_mode_with_a_destination_rule_is_refused() {
    let layers = [
        layer("/global", "[network]\nmode = \"host\""),
        layer(
            "/project",
            "[network]\negress_allow = [{ host = \"api.example.com\", port = 443 }]",
        ),
    ];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("api.example.com"), "{err}");
    assert!(err.contains("/project/bailey.toml"), "{err}");
}

#[test]
fn host_mode_with_a_udp_rule_is_refused() {
    let layers = [layer(
        "/base",
        "[network]\nmode = \"host\"\negress_allow = [{ host = \"*\", port = 27015, protocol = \"udp\" }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("UDP allowance"), "{err}");
}

#[test]
fn host_mode_with_a_deny_rule_is_refused() {
    let layers = [layer(
        "/base",
        "[network]\nmode = \"host\"\negress_deny = [{ host = \"169.254.169.254\" }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("169.254.169.254"), "{err}");
}

#[test]
fn host_mode_with_a_dns_denial_is_refused() {
    let layers = [layer("/base", "[network]\nmode = \"host\"\ndns = \"deny\"")];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("DNS denial"), "{err}");
}

/// A port-only TCP allowance is exactly what Landlock enforces, so host
/// mode beside one stays coherent.
#[test]
fn host_mode_with_a_port_only_rule_is_unchanged() {
    let layers = [layer(
        "/base",
        "[network]\nmode = \"host\"\negress_allow = [{ host = \"*\", port = 443 }]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.mode, NetworkMode::Host);
}

#[test]
fn reset_clears_an_inherited_broker() {
    let layers = [
        layer("/global", "[network]\nbroker = \"169.254.169.1:8443\""),
        layer("/project", "[filesystem]\nreset = true"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.broker, None);
    assert_eq!(resolved.policy.network.broker_source, None);
}

#[test]
fn reset_does_not_clear_the_mode() {
    let layers = [
        layer("/global", "[network]\nmode = \"private\""),
        layer("/project", "[filesystem]\nreset = true"),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.mode, NetworkMode::Private);
}

#[test]
fn portless_egress_rule_is_rejected() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"example.com\" }]",
    )];
    let err = merge(&layers).unwrap_err();
    assert!(matches!(err, ConfigError::Invalid { .. }));
    assert!(err.to_string().contains("example.com"));
}

#[test]
fn egress_rule_with_port_resolves() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"*\", port = 443 }]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.network.egress,
        Egress::Allow(vec![EgressRule {
            host: Destination::Any,
            protocol: Protocol::Tcp,
            port: Some(443),
        }])
    );
}

/// The protocol names are few on purpose; anything else is a typo to
/// catch, not a transport to guess at.
#[test]
fn an_unknown_protocol_is_rejected() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"*\", port = 443, protocol = \"sctp\" }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("sctp"), "{err}");
    assert!(err.contains("tcp") && err.contains("udp"), "{err}");
}

#[test]
fn a_udp_rule_resolves_with_its_protocol() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"*\", port = 27015, protocol = \"udp\" }]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.network.egress,
        Egress::Allow(vec![EgressRule {
            host: Destination::Any,
            protocol: Protocol::Udp,
            port: Some(27015),
        }])
    );
}

/// A prefix longer than the address has no addresses in it, and a name
/// with a slash is not a name the resolver can be asked for.
#[test]
fn a_malformed_cidr_is_rejected() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"203.0.113.0/33\", port = 443 }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("prefix"), "{err}");

    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"example.com/24\", port = 443 }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("neither an address"), "{err}");
}

#[test]
fn a_cidr_rule_resolves_to_a_block() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"203.0.113.0/24\", port = 443 }]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.network.egress,
        Egress::Allow(vec![EgressRule {
            host: Destination::Block("203.0.113.0".parse().unwrap(), 24),
            protocol: Protocol::Tcp,
            port: Some(443),
        }])
    );
}

/// A wildcard name cannot be pinned to addresses, so `*.example.com` is
/// refused rather than silently read as one fixed host.
#[test]
fn a_wildcard_subdomain_is_rejected() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"*.example.com\", port = 443 }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("wildcard"), "{err}");
}

/// Port 53 is DNS, and DNS is decided by the `dns` setting alone; an
/// egress rule naming it would read as a second way to allow DNS.
#[test]
fn an_egress_rule_for_port_53_is_rejected() {
    let layers = [layer(
        "/base",
        "[network]\negress_allow = [{ host = \"*\", port = 53 }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("port 53") && err.contains("dns"), "{err}");
}

/// Loopback inside the namespace is governed by forwards and
/// publications; a deny there would contradict a forward of the same
/// port.
#[test]
fn a_deny_rule_for_loopback_is_rejected() {
    let layers = [layer(
        "/base",
        "[network]\negress_deny = [{ host = \"127.0.0.1\" }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("loopback"), "{err}");

    // A range that contains loopback is refused too.
    let layers = [layer(
        "/base",
        "[network]\negress_deny = [{ host = \"127.0.0.0/8\" }]",
    )];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("loopback"), "{err}");
}

#[test]
fn a_deny_rule_resolves_and_accumulates_across_layers() {
    let layers = [
        layer(
            "/base",
            "[network]\negress_deny = [{ host = \"169.254.169.254\" }]",
        ),
        layer(
            "/project",
            "[network]\negress_deny = [{ host = \"169.254.170.2\", port = 80 }]",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.network.deny,
        vec![
            DenyRule {
                host: Destination::Address("169.254.169.254".parse().unwrap()),
                port: None,
            },
            DenyRule {
                host: Destination::Address("169.254.170.2".parse().unwrap()),
                port: Some(80),
            },
        ]
    );
}

/// A deny list works under full egress too: `egress = "allow"` plus
/// `egress_deny` is the usual "everything except" shape.
#[test]
fn a_deny_list_under_full_egress_resolves() {
    let layers = [layer(
        "/base",
        "[network]\negress = \"allow\"\negress_deny = [{ host = \"169.254.169.254\" }]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.egress, Egress::AllowAll);
    assert_eq!(resolved.policy.network.deny.len(), 1);
}

#[test]
fn dns_merges_as_a_scalar() {
    let layers = [
        layer("/base", "[network]\ndns = \"allow\""),
        layer("/project", "[network]\ndns = \"deny\""),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.network.dns, DnsSetting::Deny);
}

#[test]
fn an_unknown_dns_value_is_rejected_naming_the_layer() {
    let layers = [layer("/deep", "[network]\ndns = \"proxy\"")];
    let err = merge(&layers).unwrap_err().to_string();
    assert!(err.contains("/deep/bailey.toml"), "{err}");
    assert!(err.contains("proxy"), "{err}");
}

#[test]
fn variables_expand_in_paths() {
    let _env = crate::test_support::env_lock();
    unsafe { std::env::set_var("BAILEY_TEST_DIR", "/run/user/4242") };
    let layers = [layer(
        "/base",
        "[filesystem]\nread = [\"${BAILEY_TEST_DIR}/wayland-0\"]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.filesystem[0].path,
        PathBuf::from("/run/user/4242/wayland-0")
    );
}

#[test]
fn pwd_expands_to_the_invocation_directory() {
    // A profile grants "wherever I am" with ${PWD}, which is what lets a
    // per-program policy work without a config file in every project.
    let _env = crate::test_support::env_lock();
    let here = std::env::current_dir().unwrap();
    let layers = [layer("/base", "[filesystem]\nread = [\"${PWD}\"]")];
    for told in [None, Some("/usr"), here.to_str()] {
        match told {
            Some(told) => unsafe { std::env::set_var("PWD", told) },
            None => unsafe { std::env::remove_var("PWD") },
        }
        let resolved = merge(&layers).unwrap();
        assert_eq!(resolved.policy.filesystem[0].path, here, "{told:?}");
    }
}

#[test]
fn a_read_only_path_is_carried_into_the_policy() {
    let layers = [layer(
        "/base",
        "[filesystem]\nwrite = [\"/work\"]\nread_only = [\"/work/keep\"]",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.read_only, vec![PathBuf::from("/work/keep")]);
    assert_eq!(resolved.policy.nested_read_only().count(), 1);
}

#[test]
fn a_path_naming_an_unset_variable_is_dropped() {
    let layers = [layer(
        "/base",
        "[filesystem]\n\
         read = [\"${BAILEY_TEST_UNSET}/thing\"]\n\
         write = [\"./work/${BAILEY_TEST_UNSET}/out\"]\n\
         deny = [\"/work/${BAILEY_TEST_UNSET}\"]\n\
         read_only = [\"/work/${BAILEY_TEST_UNSET}/keep\"]",
    )];
    let policy = merge(&layers).unwrap().policy;
    assert!(policy.filesystem.is_empty(), "{:?}", policy.filesystem);
    assert!(policy.denied.is_empty() && policy.read_only.is_empty());
}

#[test]
fn a_grant_an_unset_variable_emptied_is_dropped() {
    let _env = crate::test_support::env_lock();
    unsafe { std::env::remove_var("BAILEY_TEST_EMPTY_GRANT") };
    let layers = [layer(
        "/base",
        "[filesystem]\nread = [\"${BAILEY_TEST_EMPTY_GRANT}\"]",
    )];
    let resolved = merge(&layers).unwrap();
    assert!(
        resolved.policy.filesystem.is_empty(),
        "an empty expansion must not fall back to the config's own directory"
    );
}

#[test]
fn env_values_expand_like_paths_do() {
    let _env = crate::test_support::env_lock();
    unsafe { std::env::set_var("BAILEY_TEST_BIN", "/opt/toolchain/bin") };
    let layers = [layer(
        "/base",
        "[env]\nset = { PATH = \"${BAILEY_TEST_BIN}:/usr/bin\", PLAIN = \"literal\" }",
    )];
    let resolved = merge(&layers).unwrap();
    assert_eq!(
        resolved.policy.env.set.get("PATH").map(String::as_str),
        Some("/opt/toolchain/bin:/usr/bin"),
        "a path written in env is a path"
    );
    assert_eq!(
        resolved.policy.env.set.get("PLAIN").map(String::as_str),
        Some("literal"),
        "and a value with nothing to expand is left alone"
    );
}

/// A discovered layer is applied from the bytes its trust decision was made
/// against, not from a second read. The seam is `load_verified_layer`: given
/// a source that carries the bytes it was checked against, those are what
/// gets parsed, whatever the file says now.
#[test]
fn a_verified_layer_is_parsed_from_the_bytes_it_was_checked_against() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bailey.toml");
    std::fs::write(&path, "[filesystem]\nread = [\"/swapped-in\"]\n").unwrap();
    let verified = b"[filesystem]\nread = [\"/accepted\"]\n".to_vec();

    let source = Source {
        path: path.clone(),
        origin: Origin::WorkingDir,
        rejected: None,
        verified: Some(verified),
    };
    let layer = load_verified_layer(&source).unwrap();
    let paths: Vec<&str> = layer
        .raw
        .filesystem
        .read
        .iter()
        .map(RawGrant::path)
        .collect();
    assert_eq!(
        paths,
        vec!["/accepted"],
        "the layer must come from the verified bytes, not the file"
    );
}

/// A layer the user supplied on the command line was never trust-checked, so
/// it has no verified bytes and is read from disk as before.
#[test]
fn an_unchecked_layer_is_read_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("given.toml");
    std::fs::write(&path, "[filesystem]\nread = [\"/given\"]\n").unwrap();
    let source = Source {
        path: path.clone(),
        origin: Origin::Explicit,
        rejected: None,
        verified: None,
    };
    let layer = load_verified_layer(&source).unwrap();
    let paths: Vec<&str> = layer
        .raw
        .filesystem
        .read
        .iter()
        .map(RawGrant::path)
        .collect();
    assert_eq!(paths, vec!["/given"]);
}

#[test]
fn size_parsing() {
    assert_eq!(parse_size("512").unwrap(), 512);
    assert_eq!(parse_size("2GiB").unwrap(), 2 * 1024 * 1024 * 1024);
    assert_eq!(parse_size("1 MB").unwrap(), 1_000_000);
    assert!(parse_size("2Gigs").is_err());
}

/// Command-line grants sit above every file, `--config` included, which is
/// the whole point of typing them: the caller narrows or widens a policy
/// for one run without editing anything.
#[test]
fn an_override_deny_retracts_an_explicit_config_grant() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("given.toml");
    std::fs::write(&config, "[filesystem]\nread = [\"/granted\"]").unwrap();
    let resolved = resolve_with_bases(
        &[],
        Path::new("/bin/true"),
        Some(&config),
        &[("command-line grants", "[filesystem]\ndeny = [\"/granted\"]")],
    )
    .unwrap();
    assert!(
        resolved.policy.filesystem.is_empty(),
        "the override retracts the file's grant"
    );
    assert_eq!(resolved.policy.denied, vec![PathBuf::from("/granted")]);
}

#[test]
fn an_override_grant_overrides_an_explicit_config_denial() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("given.toml");
    std::fs::write(&config, "[filesystem]\ndeny = [\"/kept-out\"]").unwrap();
    let resolved = resolve_with_bases(
        &[],
        Path::new("/bin/true"),
        Some(&config),
        &[(
            "command-line grants",
            "[filesystem]\nread = [\"/kept-out\"]",
        )],
    )
    .unwrap();
    assert!(resolved.policy.denied.is_empty());
    assert_eq!(
        resolved.policy.filesystem[0].path,
        PathBuf::from("/kept-out")
    );
}

/// Egress is a scalar where later layers replace earlier ones, so a
/// `--allow-net` flag replaces whatever a file chose. That is the
/// documented precedence, not an accident to preserve.
#[test]
fn an_override_replaces_the_config_s_egress_choice() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("given.toml");
    std::fs::write(&config, "[network]\negress = \"allow\"").unwrap();
    let resolved = resolve_with_bases(
        &[],
        Path::new("/bin/true"),
        Some(&config),
        &[(
            "command-line grants",
            "[network]\negress_allow = [{ host = \"*\", port = 443 }]",
        )],
    )
    .unwrap();
    assert_eq!(
        resolved.policy.network.egress,
        Egress::Allow(vec![EgressRule {
            host: Destination::Any,
            protocol: Protocol::Tcp,
            port: Some(443)
        }])
    );
}

#[test]
fn flag_paths_resolve_against_the_working_directory() {
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        expand_flag_path("assets").unwrap(),
        normalize_lexical(&cwd.join("assets"))
    );
    assert_eq!(
        expand_flag_path("/absolute/path").unwrap(),
        PathBuf::from("/absolute/path")
    );
}

#[test]
fn flag_paths_expand_variables() {
    let _env = crate::test_support::env_lock();
    unsafe { std::env::set_var("BAILEY_TEST_FLAG_PATH", "/opt/flag") };
    assert_eq!(
        expand_flag_path("${BAILEY_TEST_FLAG_PATH}/bin").unwrap(),
        PathBuf::from("/opt/flag/bin")
    );
}

/// A flag names exactly one path, so a variable that is unset is refused
/// rather than left to point the grant somewhere else.
#[test]
fn a_flag_path_with_an_unset_variable_is_refused() {
    let err = expand_flag_path("${BAILEY_TEST_UNSET_VAR}/bin").unwrap_err();
    assert!(err.contains("is not set"), "{err}");
    let err = expand_flag_path("${BAILEY_TEST_UNSET_VAR}").unwrap_err();
    assert!(err.contains("expands to nothing"), "{err}");
    assert!(expand_flag_path("").is_err());
}

#[test]
fn flag_paths_expand_a_leading_tilde() {
    let _env = crate::test_support::env_lock();
    unsafe { std::env::set_var("HOME", "/home/tester") };
    assert_eq!(
        expand_flag_path("~/notes").unwrap(),
        PathBuf::from("/home/tester/notes")
    );
}

/// A `..` above the root names the root, so no normalised path carries a
/// parent component for a key to trip over.
#[test]
fn normalize_lexical_drops_a_parent_above_the_root() {
    assert_eq!(
        normalize_lexical(Path::new("/a/granted/../../../a/granted")),
        PathBuf::from("/a/granted")
    );
    assert_eq!(normalize_lexical(Path::new("/..")), PathBuf::from("/"));
    assert_eq!(
        normalize_lexical(Path::new("/a/./b")),
        PathBuf::from("/a/b")
    );
    // A relative path that pops past its own start keeps its `..`, because
    // the empty path is a prefix of everything and would match every rule.
    assert_eq!(normalize_lexical(Path::new("..")), PathBuf::from(".."));
    assert_eq!(normalize_lexical(Path::new("a/../..")), PathBuf::from(".."));
    assert_eq!(
        normalize_lexical(Path::new("a/b/../../..")),
        PathBuf::from("..")
    );
}

#[test]
fn fuse_mounts_accumulate_and_resolve_at() {
    let layers = [
        layer("/base", "[[fuse]]\nmount = \"one\"\nat = \"/mnt/a\""),
        layer("/base", "[[fuse]]\nmount = \"two\"\nat = \"rel\""),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.fuse.len(), 2);
    assert_eq!(resolved.policy.fuse[0].at, PathBuf::from("/mnt/a"));
    assert_eq!(resolved.policy.fuse[1].at, PathBuf::from("/base/rel"));
}

/// FUSE mounts run commands as the caller, so one left behind from a lower
/// layer is exactly the inheritance a reset exists to refuse.
#[test]
fn a_reset_clears_fuse_mounts_too() {
    let layers = [
        layer("/base", "[[fuse]]\nmount = \"one\"\nat = \"/mnt/a\""),
        layer(
            "/base",
            "[filesystem]\nreset = true\nread = [\"/a\"]\n[[fuse]]\nmount = \"two\"\nat = \"/mnt/b\"",
        ),
    ];
    let resolved = merge(&layers).unwrap();
    assert_eq!(resolved.policy.fuse.len(), 1);
    assert_eq!(resolved.policy.fuse[0].command, "two");
}

#[test]
fn unknown_fuse_keys_are_refused() {
    // The refusal happens at deserialize, before any merging.
    let parsed: Result<RawLayer, _> =
        toml::from_str("[[fuse]]\nmount = \"one\"\nat = \"/mnt/a\"\nextra = \"x\"");
    assert!(parsed.is_err());
}

#[test]
fn self_fuse_reaches_the_policy_and_brings_the_device() {
    let resolved = merge(&[layer(
        "/base",
        "self_fuse = true\n[filesystem]\nread = [\"/a\"]",
    )])
    .unwrap();
    assert!(resolved.policy.self_fuse);
    assert!(resolved.policy.devices.iter().any(
        |rule| rule.path == *"/dev/fuse" && rule.access.contains(Access::READ | Access::WRITE)
    ));
}

/// The switch means "nearest layer that sets it", the same standing an
/// `egress` setting has, so a project can turn off what a profile turned
/// on.
#[test]
fn self_fuse_follows_the_nearest_layer() {
    let on_then_off = [
        layer("/base", "self_fuse = true"),
        layer("/base", "self_fuse = false"),
    ];
    assert!(!merge(&on_then_off).unwrap().policy.self_fuse);
    let off_then_on = [
        layer("/base", "self_fuse = false"),
        layer("/base", "self_fuse = true"),
    ];
    assert!(merge(&off_then_on).unwrap().policy.self_fuse);
}

/// The read-only guarantee is a mount the target could unmount with the
/// power self_fuse hands it, so the two are refused together.
#[test]
fn self_fuse_with_a_read_only_island_is_refused() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[filesystem]\nwrite = [\"/a\"]\nread_only = [\"/a/keep\"]",
    )];
    assert!(merge(&layers).is_err());
}

/// A denial beneath a grant is enforced by an empty mount over the path,
/// which the parent grant would expose again once the target can unmount.
#[test]
fn self_fuse_with_a_denial_beneath_a_grant_is_refused() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[filesystem]\nread = [\"/a\"]\ndeny = [\"/a/secret\"]",
    )];
    assert!(merge(&layers).is_err());
}

/// The visible spelling is where the target acts, so a denial written
/// there is enforced by a mount just as much as the host spelling is.
#[test]
fn a_relocated_visible_deny_is_recognised() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[filesystem]\nread = [{ path = \"/a\", at = \"/v\" }]\ndeny = [\"/v/secret\"]",
    )];
    let error = merge(&layers).unwrap_err().to_string();
    assert!(
        error.contains("self_fuse") && error.contains("/v/secret"),
        "the refusal names the denial: {error}"
    );
}

/// The host spelling of the same denial was always caught, and stays so.
#[test]
fn a_relocated_host_deny_is_still_refused() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[filesystem]\nread = [{ path = \"/a\", at = \"/v\" }]\ndeny = [\"/a/secret\"]",
    )];
    assert!(merge(&layers).is_err());
}

/// A read-only island is a read-only bind wherever it sits: with mount
/// power the target could remount it writable, so even one no grant
/// reaches is refused.
#[test]
fn self_fuse_with_an_unnested_read_only_island_is_refused() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[filesystem]\nread = [\"/a\"]\nread_only = [\"/c/keep\"]",
    )];
    assert!(merge(&layers).is_err());
}

/// A denial no grant reaches needs no mount to enforce, so it costs
/// nothing and is left alone.
#[test]
fn self_fuse_with_an_unnested_denial_is_accepted() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[filesystem]\nread = [\"/a\"]\ndeny = [\"/b/secret\"]",
    )];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.self_fuse);
    assert!(resolved.policy.read_only.is_empty());
    assert_eq!(resolved.policy.denied.len(), 1);
}

/// The egress port rules are Landlock rules, and Landlock is the half a
/// self_fuse run gives up. An allowance therefore promises a restriction
/// nothing in that run makes, so it is refused rather than quietly dropped.
#[test]
fn self_fuse_with_an_egress_allowance_is_refused() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[network]\negress_allow = [{ host = \"*\", port = 443 }]",
    )];
    let error = merge(&layers).unwrap_err().to_string();
    assert!(
        error.contains("self_fuse") && error.contains("egress allowance"),
        "the refusal names both things to change: {error}"
    );
}

/// The two directives usually reach each other from different files, and
/// the advice is only actionable if it names both of them.
#[test]
fn self_fuse_and_an_egress_allowance_refused_across_layers() {
    let layers = [
        layer("/over", "self_fuse = true"),
        layer(
            "/deep",
            "[network]\negress_allow = [{ host = \"*\", port = 443 }]",
        ),
    ];
    let error = merge(&layers).unwrap_err().to_string();
    assert!(
        error.contains("/over/bailey.toml") && error.contains("/deep/bailey.toml"),
        "both layers are named: {error}"
    );
}

/// An allowance absent altogether leaves the denial to the network
/// namespace, which self_fuse does not touch.
#[test]
fn self_fuse_without_an_egress_allowance_is_unchanged() {
    let layers = [layer(
        "/base",
        "self_fuse = true\n[filesystem]\nread = [\"/a\"]",
    )];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.self_fuse);
    assert_eq!(resolved.policy.network.egress, Egress::DenyAll);
}

/// Allow-everything promises no restriction, so there is nothing for a
/// dropped Landlock ruleset to have been enforcing. This assumes no bound
/// port: a bound port is restricted by that same ruleset, and that
/// restriction is dropped too.
#[test]
fn self_fuse_with_egress_allow_all_is_unchanged() {
    let layers = [
        layer("/base", "self_fuse = true\n[filesystem]\nread = [\"/a\"]"),
        layer("/base", "[network]\negress = \"allow\""),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.self_fuse);
    assert_eq!(resolved.policy.network.egress, Egress::AllowAll);
}

/// A denial is held by the network namespace rather than by Landlock, so
/// self_fuse costs it nothing.
#[test]
fn self_fuse_with_egress_denied_is_unchanged() {
    let layers = [
        layer("/base", "self_fuse = true\n[filesystem]\nread = [\"/a\"]"),
        layer("/base", "[network]\negress = \"deny\""),
    ];
    let resolved = merge(&layers).unwrap();
    assert!(resolved.policy.self_fuse);
    assert_eq!(resolved.policy.network.egress, Egress::DenyAll);
}

#[test]
fn a_broker_address_is_an_ipv4_address_and_a_port() {
    assert_eq!(
        parse_address("169.254.169.1:8443").unwrap(),
        ("169.254.169.1".parse().unwrap(), 8443),
    );
    for value in [
        "169.254.169.1",
        "not-an-addr:443",
        "169.254.169.1:0",
        "169.254.169.1:70000",
    ] {
        assert!(parse_address(value).is_err(), "`{value}` was accepted");
    }
}
