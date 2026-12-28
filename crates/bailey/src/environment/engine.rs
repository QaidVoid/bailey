//! What a container engine finds in an environment for containers.

use std::path::{Path, PathBuf};

use crate::backend::idmap::{self, Range};
use crate::backend::isolation::{BindMount, IsolationPlan, host_identity};
use crate::backend::world::runtime_dir_inside;
use crate::policy::{Access, DeviceRule, Policy};

/// Where the files bailey writes for an engine are. It is in a filesystem in
/// memory of the environment's own.
const FILES: &str = "/run/bailey";

/// The devices an engine opens: one for a filesystem of its own where the
/// kernel's overlay does not work, and one for the network of its containers.
const DEVICES: [&str; 2] = ["/dev/fuse", "/dev/net/tun"];

/// What does not work in an environment, turned off. The filter refuses
/// keyrings, and the limits of the environment hold for all containers.
const DEFAULTS: &str = "[containers]\nkeyring = false\ncgroups = \"disabled\"\n\n\
                        [engine]\ncgroup_manager = \"cgroupfs\"\nevents_logger = \"file\"\n";

/// Give `policy` the devices and the variables of an engine. What it sets
/// already stays.
pub(super) fn furnish(policy: &mut Policy) {
    let devices = DEVICES.iter().filter(|device| Path::new(device).exists());
    policy.devices.extend(devices.map(|device| DeviceRule {
        path: device.into(),
        access: Access::READ | Access::WRITE,
    }));
    let runtime = runtime_dir(policy).display().to_string();
    for (name, value) in [
        (
            "DOCKER_HOST",
            format!("unix://{runtime}/podman/podman.sock"),
        ),
        ("XDG_RUNTIME_DIR", runtime),
        (
            "CONTAINERS_CONF_OVERRIDE",
            format!("{FILES}/containers.conf"),
        ),
    ] {
        policy.env.set.entry(name.into()).or_insert(value);
    }
}

fn runtime_dir(policy: &Policy) -> PathBuf {
    let usual = || PathBuf::from(format!("/run/user/{}", host_identity().0));
    runtime_dir_inside(policy).unwrap_or_else(usual)
}

/// Have `plan` hold what an engine needs to use `range`: the programs that map
/// ids, the files that say which, and a `/run` of its own.
pub(crate) fn plan(plan: &mut IsolationPlan, policy: &Policy, range: Range) -> Result<(), String> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(host_identity().0));
    let user = user.ok().flatten();
    let user = user.ok_or("the user running bailey has no name")?.name;
    let this = std::env::current_exe().map_err(|error| error.to_string())?;

    let helpers = idmap::helpers()?;
    let written = [("subuid", range.uids), ("subgid", range.gids)];
    let bind = |source, at| BindMount {
        source,
        at,
        is_dir: false,
    };
    plan.binds
        .extend(helpers.map(|helper| bind(this.clone(), helper.canonicalize().unwrap_or(helper))));
    plan.binds.extend(written.map(|(name, _)| {
        let source = format!("{}{FILES}/{name}", plan.staging.display());
        bind(source.into(), Path::new("/etc").join(name))
    }));
    plan.runtime_dir = Some(runtime_dir(policy));
    plan.run_files = written
        .map(|(name, ids)| (format!("{FILES}/{name}").into(), format!("{user}:{ids}\n")))
        .into_iter()
        .chain([(format!("{FILES}/containers.conf").into(), DEFAULTS.into())])
        .collect();
    Ok(())
}
