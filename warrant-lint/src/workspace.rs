//! What cargo knows about the workspace being checked, for telling a
//! `[warrant_lint.default]` key that names nothing from one that names a
//! module of a target this build does not see (#22 gaps follow-up,
//! provisional; see [`Warrant::check_default_keys`](crate)), and which
//! crates are the workspace's, for the facts file (M2b, M2c), and what the
//! packages outside it are, for fingerprints (M3c).
//!
//! Asked of the same cargo that runs rustc (`CARGO`), in the package's
//! directory (`CARGO_MANIFEST_DIR`), with `cargo metadata --offline`, which
//! reads manifests and the lockfile and never the network. Anything that
//! goes wrong gives `None`, and the checks that need it are skipped: a
//! missed typo is better than a false one.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use warrant_core::fingerprint::Package;

/// The targets of the workspace's packages, and the crates they depend on.
pub struct Workspace {
    /// The workspace's root directory, as cargo gives it (absolute).
    pub root: std::path::PathBuf,
    /// For each target of a workspace member: its kinds (`lib`, `bin`,
    /// `proc-macro`, `example`, ...), its crate name (with `_` for `-`), and
    /// its package's directory.
    pub targets: Vec<Target>,
    /// The crate names of every package's library in the dependency graph,
    /// workspace members included, sorted; only the members' when read
    /// without dependencies.
    pub crates: Vec<String>,
    /// For each crate name of a library of a package outside the
    /// workspace, from a registry or git, its packages: what a fingerprint
    /// names them by (M3c). As `cargo warrant facts` reads them
    /// (`cargo-warrant/src/collect.rs`); a path dependency outside the
    /// workspace is left out, so a fingerprint counts it open. Empty when
    /// read without dependencies.
    pub packages: BTreeMap<String, BTreeSet<Package>>,
}

/// One target of a workspace member.
pub struct Target {
    pub kinds: Vec<String>,
    pub crate_name: String,
    pub package_dir: String,
    /// Its package's name.
    pub package: String,
}

impl Workspace {
    /// Reads the workspace of the package being compiled, if cargo is
    /// running this compilation and can say. Without `dependencies`, with
    /// `--no-deps`, which is enough for the members' targets and several
    /// times quicker (M2b measured 0.02 s against up to 0.09 s), but leaves
    /// out the dependencies' crates.
    pub fn read(dependencies: bool) -> Option<Workspace> {
        let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")?;
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut command = Command::new(cargo);
        command
            .current_dir(&manifest_dir)
            .args(["metadata", "--format-version", "1", "--offline"]);
        if !dependencies {
            command.arg("--no-deps");
        }
        let output = command.output().ok()?;
        if !output.status.success() {
            return None;
        }
        let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        let root = std::path::PathBuf::from(metadata["workspace_root"].as_str()?);
        let members: Vec<&str> = metadata["workspace_members"]
            .as_array()?
            .iter()
            .filter_map(|id| id.as_str())
            .collect();
        let mut targets = Vec::new();
        let mut crates = Vec::new();
        let mut packages: BTreeMap<String, BTreeSet<Package>> = BTreeMap::new();
        for package in metadata["packages"].as_array()? {
            let id = package["id"].as_str()?;
            let member = members.contains(&id);
            let source = match package["source"].as_str() {
                Some(source)
                    if source.starts_with("registry+") || source.starts_with("sparse+") =>
                {
                    Some("registry".to_owned())
                }
                Some(source) if source.starts_with("git+") => source
                    .rsplit_once('#')
                    .map(|(_, commit)| format!("git {commit}")),
                _ => None,
            };
            let manifest = package["manifest_path"].as_str()?;
            let package_dir = std::path::Path::new(manifest)
                .parent()?
                .to_string_lossy()
                .into_owned();
            for target in package["targets"].as_array()? {
                let kinds: Vec<String> = target["kind"]
                    .as_array()?
                    .iter()
                    .filter_map(|kind| kind.as_str().map(str::to_owned))
                    .collect();
                let crate_name = target["name"].as_str()?.replace('-', "_");
                if kinds.iter().any(|kind| is_library(kind)) {
                    crates.push(crate_name.clone());
                    if let (false, Some(source), Some(name), Some(version)) = (
                        member,
                        &source,
                        package["name"].as_str(),
                        package["version"].as_str(),
                    ) {
                        packages
                            .entry(crate_name.clone())
                            .or_default()
                            .insert(Package {
                                name: name.to_owned(),
                                version: version.to_owned(),
                                source: source.clone(),
                            });
                    }
                }
                if member {
                    targets.push(Target {
                        kinds,
                        crate_name,
                        package_dir: package_dir.clone(),
                        package: package["name"].as_str()?.to_owned(),
                    });
                }
            }
        }
        crates.sort();
        crates.dedup();
        Some(Workspace {
            root,
            targets,
            crates,
            packages,
        })
    }

    /// The workspace's libraries and binaries, for the keys of `dylint.toml`
    /// that name nothing.
    pub fn crates(&self) -> Vec<warrant_core::unmatched::Crate> {
        self.targets
            .iter()
            .filter_map(|target| {
                let bin = target.kinds.iter().any(|kind| kind == "bin");
                (bin || target.kinds.iter().any(|kind| is_library(kind))).then(|| {
                    warrant_core::unmatched::Crate {
                        name: target.crate_name.clone(),
                        bin,
                        dir: target.package_dir.clone(),
                        package: target.package.clone(),
                    }
                })
            })
            .collect()
    }

    /// Whether some workspace target has crate name `name`.
    pub fn has_target(&self, name: &str) -> bool {
        self.targets.iter().any(|target| target.crate_name == name)
    }
}

/// Whether a target of kind `kind` is a library other crates can depend on.
fn is_library(kind: &str) -> bool {
    matches!(
        kind,
        "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
    )
}
