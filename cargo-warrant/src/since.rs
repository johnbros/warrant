//! `cargo warrant check --since <base>` (#59, provisional): which members
//! to check, read without building, and passed on as `-p` to the run, the
//! package selection of #53.
//!
//! This module reads what the selection needs (the paths changed since the
//! base, the members and their files, the dependency graph, `dylint.toml`
//! and the working tree's snapshot files); the selection itself is
//! `warrant_core::since::select`, where *why it is sound* is summarised.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use warrant_core::since::{self, Selection};

use crate::collect::{self, Packages, Workspace};

/// What `check --since` runs `cargo dylint` with, and the note that says
/// what it selected and why.
pub struct Plan {
    pub dylint: Vec<String>,
    pub note: String,
}

/// The packages Warrant's own crates are published as: a package outside
/// the workspace that depends on one of them can carry claims.
const WARRANT_PACKAGES: [&str; 2] = ["warrant-core", "warrant-macros"];

/// Works out what to check since `commit` (the revision `base`, resolved),
/// and the arguments for `cargo dylint`: `dylint_args` with a `-p` for each
/// member selected, or unchanged for the whole workspace.
pub fn plan(root: &Path, base: &str, commit: &str, dylint_args: &[String]) -> Result<Plan, String> {
    let packages = Packages::read(dylint_args);
    if packages.select() {
        return Err(
            "`--since` selects the packages to check itself; leave out `-p`, `--package` and \
             `--exclude`"
                .to_owned(),
        );
    }
    let whole = |reason: String| Plan {
        dylint: dylint_args.to_vec(),
        note: format!("since `{base}`: checking the whole workspace: {reason}"),
    };
    if std::env::var_os("DYLINT_TOML").is_some() {
        return Ok(whole(
            "`DYLINT_TOML` is set, so `dylint.toml` may not be the lint's configuration".to_owned(),
        ));
    }
    let text = match std::fs::read_to_string(root.join("dylint.toml")) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(format!("could not read `dylint.toml`: {error}")),
    };
    let table: toml::Table = text
        .parse()
        .map_err(|error| format!("`dylint.toml` in the working tree: {error}"))?;
    let section = table.get("warrant_lint");
    let Some(dir) = section
        .and_then(|section| section.get("snapshot"))
        .and_then(toml::Value::as_str)
    else {
        return Ok(whole(
            "`dylint.toml` names no snapshot directory, so which crates declare claims can't be \
             read"
                .to_owned(),
        ));
    };
    let dir = dir.trim_end_matches('/').to_owned();
    let mut keys = Vec::new();
    for name in ["default", "claims"] {
        if let Some(entries) = section
            .and_then(|section| section.get(name))
            .and_then(toml::Value::as_table)
        {
            keys.extend(entries.keys().cloned());
        }
    }
    let changed = changed_paths(root, commit)?;
    let workspace = Workspace::read(root)?;
    let tests = tests_checked(dylint_args);
    let graph = Graph::read(root, &packages, tests)?;
    let printed = workspace.printed();

    let mut members = Vec::new();
    let member_dirs: Vec<&Path> = workspace
        .members
        .values()
        .map(|m| m.dir.as_path())
        .collect();
    for (id, member) in &workspace.members {
        let Ok(relative) = member.dir.strip_prefix(root) else {
            return Ok(whole(format!(
                "`{}` is outside the workspace root, where changes are looked for",
                member.name
            )));
        };
        let mut files = Vec::new();
        let mut outside = None;
        walk(
            root,
            &member.dir,
            &member_dirs,
            &workspace.target_dir,
            &mut files,
            &mut outside,
        )?;
        if outside.is_none()
            && let Some(source) = member
                .sources
                .iter()
                .find(|source| !source.starts_with(&member.dir))
        {
            outside = Some(format!(
                "a target's source, `{}`, is outside its directory",
                source.display()
            ));
        }
        let node = printed
            .iter()
            .filter(|(_, member_id)| *member_id == id)
            .find_map(|(printed, _)| graph.index.get(printed.as_str()).copied());
        let (depends_on, warrant_package) = match node {
            Some(node) => graph.reach(node, &printed, &workspace),
            None => (BTreeSet::new(), None),
        };
        members.push(since::Member {
            name: member.name.clone(),
            dir: slashed(relative),
            targets: member.targets.clone(),
            proc_macro: member.proc_macro,
            files,
            outside,
            depends_on,
            warrant_package,
        });
    }
    let (_, files) = crate::Side::WorkingTree.snapshot_files(root, Some(&dir))?;
    // The wire files too: a member that defines a version constant is
    // selected for it (M4a).
    let mut snapshot_files = crate::claims_files(&files);
    snapshot_files.extend(crate::wire_files(&files));
    let selection = since::select(
        &since::Workspace {
            members,
            snapshot_dir: dir,
            snapshot_files,
            keys,
        },
        &changed,
    );
    let selected = match selection {
        Selection::Whole(reason) => return Ok(whole(reason)),
        Selection::Members(selected) => selected,
    };
    // `-p` with the package id, which names one package even where another
    // package has the same name.
    let ids: BTreeMap<&str, &str> = workspace
        .members
        .iter()
        .map(|(id, member)| (member.name.as_str(), id.as_str()))
        .collect();
    let mut dylint = dylint_args.to_vec();
    let at = match dylint.iter().position(|arg| arg == "--") {
        Some(index) => index + 1,
        None => {
            dylint.push("--".to_owned());
            dylint.len()
        }
    };
    let mut selection = Vec::new();
    for (name, _) in &selected {
        selection.push("-p".to_owned());
        selection.push(ids.get(name.as_str()).copied().unwrap_or(name).to_owned());
    }
    dylint.splice(at..at, selection);
    let listed: Vec<String> = selected
        .iter()
        .map(|(name, reason)| format!("{name} ({reason})"))
        .collect();
    Ok(Plan {
        dylint,
        note: format!(
            "since `{base}`: checking {} and the members they depend on",
            listed.join(", ")
        ),
    })
}

/// The paths, relative to `root`, that differ between `commit` and the
/// working tree: changed, added, deleted or not tracked (and not ignored).
fn changed_paths(root: &Path, commit: &str) -> Result<Vec<String>, String> {
    let mut paths = BTreeSet::new();
    for args in [
        &[
            "diff",
            "--name-only",
            "--no-renames",
            "--relative",
            "-z",
            commit,
            "--",
        ][..],
        &["ls-files", "--others", "--exclude-standard", "-z"][..],
    ] {
        let listing = crate::git(root, args)
            .map_err(|error| format!("could not list the files changed since the base: {error}"))?;
        for path in listing.split(|&byte| byte == 0).filter(|p| !p.is_empty()) {
            paths.insert(String::from_utf8_lossy(path).into_owned());
        }
    }
    Ok(paths.into_iter().collect())
}

/// Whether `cargo check`'s arguments build tests, benches or examples,
/// which bring in dev-dependencies.
fn tests_checked(dylint_args: &[String]) -> bool {
    let (_, check) = collect::split(dylint_args);
    check.iter().any(|arg| {
        [
            "--tests",
            "--test",
            "--all-targets",
            "--benches",
            "--bench",
            "--examples",
            "--example",
        ]
        .iter()
        .any(|flag| arg == flag || arg.starts_with(&format!("{flag}=")))
    })
}

/// Collects `dir`'s Rust files (`.rs` and `Cargo.toml`), `(path from
/// root, text)`, leaving out other members' directories (those under it),
/// the target directory and `.git`; notes a symbolic link in `outside`,
/// since what it points to may be anywhere.
fn walk(
    root: &Path,
    dir: &Path,
    members: &[&Path],
    target_dir: &Path,
    files: &mut Vec<(String, String)>,
    outside: &mut Option<String>,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|error| format!("could not read `{}`: {error}", dir.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()
        .map_err(|error| format!("could not read `{}`: {error}", dir.display()))?;
    entries.sort();
    for path in entries {
        let relative = slashed(path.strip_prefix(root).unwrap_or(&path));
        // Not this member's: `.git`, the target directory (which may be a
        // link), and other members' directories.
        if path.file_name().is_some_and(|name| name == ".git")
            || path == target_dir
            || members.contains(&path.as_path())
        {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| format!("could not read `{relative}`: {error}"))?;
        if metadata.is_symlink() {
            if outside.is_none() {
                *outside = Some(format!("`{relative}` is a symbolic link"));
            }
        } else if metadata.is_dir() {
            walk(root, &path, members, target_dir, files, outside)?;
        } else if path.extension().is_some_and(|e| e == "rs")
            || path.file_name().is_some_and(|name| name == "Cargo.toml")
        {
            let bytes = std::fs::read(&path)
                .map_err(|error| format!("could not read `{relative}`: {error}"))?;
            files.push((relative, String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
    Ok(())
}

/// `path` with `/` between its components.
fn slashed(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// The package graph `cargo tree` prints for the whole workspace, as
/// `cargo check` would resolve it with the same features and target.
#[derive(Debug, Default)]
struct Graph {
    /// Each package as printed (`<name> v<version>[ (proc-macro)][ (<source>)]`).
    nodes: Vec<String>,
    index: BTreeMap<String, usize>,
    /// What each package depends on.
    edges: Vec<BTreeSet<usize>>,
}

impl Graph {
    fn read(root: &Path, packages: &Packages, tests: bool) -> Result<Graph, String> {
        let edges = if tests {
            "normal,build,dev"
        } else {
            "normal,build"
        };
        let output = collect::cargo()
            .current_dir(root)
            .args([
                "tree",
                "--color",
                "never",
                "--workspace",
                "--edges",
                edges,
                "--prefix",
                "depth",
                "--format",
                "{p}",
            ])
            .args(&packages.tree_args)
            .output()
            .map_err(|error| format!("could not run `cargo tree`: {error}"))?;
        if !output.status.success() {
            let stderr = crate::collect::cargo_error(&output.stderr);
            let stderr = stderr.as_str();
            return Err(format!(
                "could not read the workspace's dependencies: {}",
                stderr.strip_prefix("error: ").unwrap_or(stderr)
            ));
        }
        Ok(Graph::parse(&String::from_utf8_lossy(&output.stdout)))
    }

    /// Reads `cargo tree --prefix depth --format {p}`'s output: each line
    /// depends on the closest line above it one level up. A package printed
    /// again (`(*)`) has its dependencies listed where it was first printed.
    fn parse(tree: &str) -> Graph {
        let mut graph = Graph::default();
        let mut stack: Vec<usize> = Vec::new();
        for line in tree.lines() {
            let package = line.trim_start_matches(|c: char| c.is_ascii_digit());
            let Ok(depth) = line[..line.len() - package.len()].parse::<usize>() else {
                continue;
            };
            let package = package.strip_suffix(" (*)").unwrap_or(package);
            let node = match graph.index.get(package) {
                Some(&node) => node,
                None => {
                    graph.nodes.push(package.to_owned());
                    graph.edges.push(BTreeSet::new());
                    graph
                        .index
                        .insert(package.to_owned(), graph.nodes.len() - 1);
                    graph.nodes.len() - 1
                }
            };
            stack.truncate(depth);
            if let Some(&parent) = stack.last() {
                graph.edges[parent].insert(node);
            }
            stack.push(node);
        }
        graph
    }

    /// The members `node` depends on, directly or not, by name, and the
    /// first package outside the workspace (by how it is printed) that it
    /// depends on and that depends on one of Warrant's own.
    fn reach(
        &self,
        node: usize,
        printed: &BTreeMap<String, &str>,
        workspace: &Workspace,
    ) -> (BTreeSet<String>, Option<String>) {
        let name = |node: usize| self.nodes[node].split(" v").next().unwrap_or_default();
        let member = |node: usize| {
            printed
                .get(self.nodes[node].as_str())
                .and_then(|id| workspace.members.get(*id))
        };
        let mut seen = BTreeSet::from([node]);
        let mut queue = VecDeque::from([node]);
        let mut members = BTreeSet::new();
        let mut warrant = BTreeSet::new();
        while let Some(next) = queue.pop_front() {
            for &dependency in &self.edges[next] {
                if seen.insert(dependency) {
                    queue.push_back(dependency);
                }
            }
            if next == node {
                continue;
            }
            match member(next) {
                Some(found) => {
                    members.insert(found.name.clone());
                }
                None if !WARRANT_PACKAGES.contains(&name(next))
                    && self.edges[next]
                        .iter()
                        .any(|&d| WARRANT_PACKAGES.contains(&name(d))) =>
                {
                    warrant.insert(self.nodes[next].clone());
                }
                None => {}
            }
        }
        (members, warrant.into_iter().next())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dependency_graph() {
        let tree = "\
0app v0.1.0 (/w/app)
1sim v0.1.0 (/w/sim)
2warrant-macros v0.0.0 (proc-macro)
3warrant-core v0.0.0
1ext v1.0.0
2rules v2.0.0
3warrant-macros v0.0.0 (proc-macro) (*)
1sim v0.1.0 (/w/sim) (*)

0client v0.1.0 (/w/client)
1sim v0.1.0 (/w/sim) (*)
1serde v1.0.0

0sim v0.1.0 (/w/sim) (*)
";
        let graph = Graph::parse(tree);
        let id = |name: &str| graph.index[name];
        assert_eq!(
            graph.edges[id("app v0.1.0 (/w/app)")],
            BTreeSet::from([id("sim v0.1.0 (/w/sim)"), id("ext v1.0.0")])
        );
        assert_eq!(
            graph.edges[id("sim v0.1.0 (/w/sim)")],
            BTreeSet::from([id("warrant-macros v0.0.0 (proc-macro)")])
        );
        assert_eq!(
            graph.edges[id("rules v2.0.0")],
            BTreeSet::from([id("warrant-macros v0.0.0 (proc-macro)")])
        );
        let member = |name: &str| collect::Member {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            dir: PathBuf::from(format!("/w/{name}")),
            targets: Vec::new(),
            proc_macro: false,
            sources: Vec::new(),
            flux: false,
            flux_ignore: false,
            depends_on: Vec::new(),
            testing: false,
        };
        let workspace = Workspace {
            members: BTreeMap::from([
                ("app-id".to_owned(), member("app")),
                ("client-id".to_owned(), member("client")),
                ("sim-id".to_owned(), member("sim")),
            ]),
            targets: BTreeSet::new(),
            target_dir: PathBuf::from("/w/target"),
        };
        let printed = workspace.printed();
        // `app` reaches `rules`, outside the workspace, which depends on
        // Warrant; `client` reaches `sim`, a member, which does too, and
        // that is left to the member's own rules.
        assert_eq!(
            graph.reach(id("app v0.1.0 (/w/app)"), &printed, &workspace),
            (
                BTreeSet::from(["sim".to_owned()]),
                Some("rules v2.0.0".to_owned())
            )
        );
        assert_eq!(
            graph.reach(id("client v0.1.0 (/w/client)"), &printed, &workspace),
            (BTreeSet::from(["sim".to_owned()]), None)
        );
    }

    #[test]
    fn tests_bring_in_dev_dependencies() {
        let args = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert!(!tests_checked(&args(&["--path", "lint", "--", "--locked"])));
        assert!(tests_checked(&args(&["--all", "--", "--all-targets"])));
        assert!(tests_checked(&args(&["--all", "--", "--test=it"])));
        // `cargo dylint`'s own arguments are not `cargo check`'s.
        assert!(!tests_checked(&args(&["--tests"])));
    }
}
