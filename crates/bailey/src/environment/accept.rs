//! What a policy may not ask of an environment.

use std::path::{Path, PathBuf};

use crate::backend::enforce::runtime_dir_host;
use crate::backend::world::{World, real_home};
use crate::policy::{Access, CredentialSource, Policy};
use crate::workspace::{self, Host, resolved};

/// Refuse a policy that would let an environment change the host, or reach
/// what it cannot be kept from there.
///
/// Every host path is read-only in an environment, and no Landlock rules hold
/// there, so what only they could enforce is refused where it would matter.
pub(super) fn check(policy: &Policy, project: &Path, shell: &Path) -> Result<(), String> {
    if policy.self_fuse {
        return Err(
            "the policy sets `self_fuse`, and every program of an environment may already mount \
             in a user namespace it creates"
                .into(),
        );
    }
    if let Some(mount) = policy.fuse.first() {
        return Err(format!(
            "the policy names a `[[fuse]]` mount at `{}`, which an environment cannot have; \
             mount it from inside",
            mount.at.display()
        ));
    }
    if let Some(dir) = &policy.resources.tmp_dir {
        return Err(format!(
            "the policy backs `/tmp` with `{}` through `[resources] tmp_dir`, which would write \
             the host",
            dir.display()
        ));
    }
    if let Some(binding) = policy
        .http
        .credentials
        .iter()
        .find(|binding| matches!(binding.source, CredentialSource::Fd(_)))
    {
        return Err(format!(
            "the policy reads the credential for {} from a descriptor, which an environment \
             cannot keep; name a file or a variable",
            binding.host
        ));
    }
    let runtime = runtime_dirs();
    for rule in &policy.filesystem {
        let path = resolved(&rule.path);
        let shown = rule.path.display();
        if rule.access.contains(Access::WRITE) && !path.starts_with(project) {
            return Err(format!(
                "the policy grants write access to `{shown}`, and an environment may write \
                 nothing of the host outside its project"
            ));
        }
        if rule.access == Access::CONNECT {
            continue;
        }
        if runtime.iter().any(|dir| dir.starts_with(&path)) {
            return Err(format!(
                "the policy grants `{shown}`, which holds the sockets of your session, and every \
                 socket in a granted directory can be connected to in an environment; name the \
                 one it needs in a `connect` entry"
            ));
        }
        if real_home().is_some_and(|home| resolved(&home).starts_with(&path)) {
            return Err(format!(
                "the policy grants `{shown}`, which holds your home, and an environment has a \
                 home of its own"
            ));
        }
    }
    let host = Host {
        isolate: true,
        nested: false,
        userns: true,
    };
    let world = World::derive(shell, policy, true);
    let store = super::store::root();
    workspace::check(policy, project, &world, host, store.as_deref())
}

fn runtime_dirs() -> Vec<PathBuf> {
    let session = PathBuf::from(format!("/run/user/{}", unsafe { libc::geteuid() }));
    runtime_dir_host()
        .into_iter()
        .chain([session])
        .map(|dir| resolved(&dir))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{FsRule, FuseMount};

    fn refusal(change: impl FnOnce(&mut Policy)) -> Option<String> {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let project = project.canonicalize().unwrap();
        let mut policy = Policy {
            home: Some(dir.path().join("home")),
            ..Policy::default()
        };
        policy
            .filesystem
            .push(grant(&project, Access::READ | Access::WRITE));
        change(&mut policy);
        check(&policy, &project, Path::new("/bin/sh")).err()
    }

    fn grant(path: &Path, access: Access) -> FsRule {
        FsRule {
            path: path.to_path_buf(),
            access,
            at: None,
        }
    }

    #[test]
    fn a_write_grant_on_the_project_is_accepted() {
        assert_eq!(refusal(|_| {}), None);
    }

    #[test]
    fn a_write_grant_outside_the_project_is_refused() {
        let said = refusal(|policy| {
            policy
                .filesystem
                .push(grant(Path::new("/var/tmp"), Access::WRITE));
        });
        assert!(said.unwrap().contains("write access to `/var/tmp`"));
    }

    #[test]
    fn a_grant_that_holds_the_session_sockets_is_refused() {
        for path in ["/run", "/run/user"] {
            let said = refusal(|policy| {
                policy.filesystem.push(grant(Path::new(path), Access::READ));
            });
            let said = said.unwrap();
            assert!(said.contains(&format!("`{path}`")), "{said}");
            assert!(said.contains("`connect` entry"), "{said}");
        }
    }

    #[test]
    fn a_listed_socket_is_accepted() {
        let socket = PathBuf::from(format!("/run/user/{}/bus", unsafe { libc::geteuid() }));
        let said = refusal(|policy| policy.filesystem.push(grant(&socket, Access::CONNECT)));
        assert_eq!(said, None);
    }

    #[test]
    fn a_grant_that_holds_the_home_is_refused() {
        let _env = crate::test_support::env_lock();
        let home = real_home().unwrap();
        let said = refusal(|policy| policy.filesystem.push(grant(&home, Access::READ)));
        assert!(said.unwrap().contains("home of its own"));
    }

    #[test]
    fn a_host_directory_behind_tmp_is_refused() {
        let said = refusal(|policy| policy.resources.tmp_dir = Some("/var/tmp".into()));
        assert!(said.unwrap().contains("tmp_dir"));
    }

    #[test]
    fn mounts_of_the_policy_are_refused() {
        let said = refusal(|policy| policy.self_fuse = true);
        assert!(said.unwrap().contains("self_fuse"));
        let said = refusal(|policy| {
            policy.fuse.push(FuseMount {
                at: "/mnt/data".into(),
                command: "true".into(),
            });
        });
        assert!(said.unwrap().contains("/mnt/data"));
    }
}
