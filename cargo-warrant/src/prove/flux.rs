//! Reading what Flux writes (M3c-3, provisional): `cargo flux -Vv`, cargo's
//! JSON messages from `cargo flux --message-format json`, and the files
//! `-Ftimings`, `-Fdump-dep-graph` and `-Fdump-rty` leave in a unit's log
//! directory. None of it is a stable interface of Flux's; each reader here
//! takes only the fields it needs and says what it could not read, and
//! `warrant_core::prove` errs towards no entry on anything missing.
//!
//! Pure functions of the texts and the workspace root, so the tests replay
//! recorded output (`cargo-warrant/tests/flux/`) without Flux.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde_json::Value;
use warrant_core::facts::Location;
use warrant_core::prove::{FluxError, FluxNode, FluxUnit};

/// What `cargo flux -Vv` says about the Flux installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// The commit its sysroot was built from, as Flux records it: the full
    /// commit, with `*` after it if the tree it was built from was modified.
    pub commit: String,
    /// The commit's date, as Flux prints it.
    pub date: String,
    /// The sysroot, if printed.
    pub sysroot: Option<String>,
    /// The toolchain Flux runs with, if printed.
    pub toolchain: Option<String>,
}

/// Reads `cargo flux -Vv`'s output: ``cargo-flux <commit> (<date>)``, then
/// `sysroot: <dir>` and `toolchain: <name>` lines.
pub fn read_version(text: &str) -> Result<Version, String> {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let mut words = first.split_whitespace();
    let (Some("cargo-flux"), Some(commit), Some(date), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(format!(
            "`cargo flux -Vv` printed `{first}`, not `cargo-flux <commit> (<date>)`"
        ));
    };
    let date = date
        .strip_prefix('(')
        .and_then(|date| date.strip_suffix(')'))
        .unwrap_or(date);
    let mut version = Version {
        commit: commit.to_owned(),
        date: date.to_owned(),
        sysroot: None,
        toolchain: None,
    };
    for line in lines {
        if let Some(sysroot) = line.strip_prefix("sysroot: ") {
            version.sysroot = Some(sysroot.to_owned());
        } else if let Some(toolchain) = line.strip_prefix("toolchain: ") {
            version.toolchain = Some(toolchain.to_owned());
        }
    }
    Ok(version)
}

/// The unit a cargo message's `target` is: its crate name and `lib` or
/// `bin`; `None` for any other kind of target (a build script, a test).
pub fn unit_of(target: &Value) -> Option<(String, String)> {
    let name = target["name"].as_str()?.replace('-', "_");
    let kinds: Vec<&str> = target["kind"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let kind = if kinds.contains(&"bin") {
        "bin"
    } else if kinds.iter().any(|kind| {
        matches!(
            *kind,
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
        )
    }) {
        "lib"
    } else {
        return None;
    };
    Some((name, kind.to_owned()))
}

/// The errors in cargo's JSON messages, by unit (`(crate, kind)`): each
/// `compiler-message` at an error level but rustc's closing "aborting due
/// to" one, with the item Flux's rerun note names, its message and its
/// primary span's label, and where that span starts (relative to `root`).
/// Lines that are not JSON, and other messages, are skipped.
pub fn read_messages(text: &str, root: &Path) -> BTreeMap<(String, String), Vec<FluxError>> {
    let mut errors: BTreeMap<(String, String), Vec<FluxError>> = BTreeMap::new();
    for line in text.lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if message["reason"].as_str() != Some("compiler-message") {
            continue;
        }
        let Some(unit) = unit_of(&message["target"]) else {
            continue;
        };
        let diagnostic = &message["message"];
        let level = diagnostic["level"].as_str().unwrap_or_default();
        let text = diagnostic["message"].as_str().unwrap_or_default();
        if !level.starts_with("error") || text.starts_with("aborting due to") {
            continue;
        }
        errors
            .entry(unit)
            .or_default()
            .push(read_error(diagnostic, root));
    }
    errors
}

/// The error messages in cargo's JSON messages, by unit, as a recording
/// keeps them: each `compiler-message` at an error level, with only the
/// target's name and kind, one JSON line each.
pub fn error_messages(text: &str) -> BTreeMap<(String, String), Vec<String>> {
    let mut kept: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if message["reason"].as_str() != Some("compiler-message")
            || !message["message"]["level"]
                .as_str()
                .is_some_and(|level| level.starts_with("error"))
        {
            continue;
        }
        let Some(unit) = unit_of(&message["target"]) else {
            continue;
        };
        let normalized = serde_json::json!({
            "reason": "compiler-message",
            "target": { "name": message["target"]["name"], "kind": message["target"]["kind"] },
            "message": message["message"],
        });
        kept.entry(unit).or_default().push(normalized.to_string());
    }
    kept
}

/// The name of the timings file `-Ftimings` writes for `crate_name`.
pub fn timings_file(crate_name: &str) -> String {
    format!("{crate_name}-timings.json")
}

/// One error diagnostic: see [`read_messages`].
fn read_error(diagnostic: &Value, root: &Path) -> FluxError {
    let mut message = diagnostic["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let primary = diagnostic["spans"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|span| span["is_primary"].as_bool() == Some(true));
    let mut at = None;
    if let Some(span) = primary {
        if let Some(label) = span["label"].as_str().filter(|label| !label.is_empty()) {
            message.push_str(": ");
            message.push_str(label);
        }
        at = span["file_name"].as_str().and_then(|file| {
            location(
                file,
                span["line_start"].as_u64()?,
                span["column_start"].as_u64()?,
                root,
            )
        });
    }
    let item = diagnostic["children"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|child| child["message"].as_str())
        .find_map(rerun_item);
    FluxError { item, message, at }
}

/// The item Flux's rerun note names: ``to rerun: `cargo flux check -p fx
/// --only-check='def:mul24'` `` names `mul24`. The pattern is shell-quoted
/// (`'\''` for a quote).
pub fn rerun_item(note: &str) -> Option<String> {
    let rest = note.strip_prefix("to rerun: ")?;
    let quoted = rest.split_once("--only-check=")?.1.strip_prefix('\'')?;
    let mut pattern = String::new();
    let mut rest = quoted;
    loop {
        let end = rest.find('\'')?;
        pattern.push_str(&rest[..end]);
        rest = &rest[end + 1..];
        match rest.strip_prefix("\\''") {
            Some(after) => {
                pattern.push('\'');
                rest = after;
            }
            None => break,
        }
    }
    pattern
        .strip_prefix("def:")
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
}

/// The paths of the functions a `<crate>-timings.json` lists: those whose
/// bodies Flux checked.
pub fn read_timings(text: &str) -> Result<Vec<String>, String> {
    let timings: Value = serde_json::from_str(text).map_err(|error| format!("{error}"))?;
    timings["functions"]
        .as_array()
        .ok_or("no `functions` list")?
        .iter()
        .map(|function| {
            function["def_path"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "a function with no `def_path`".to_owned())
        })
        .collect()
}

/// The nodes of a `call_graph.json`: each function's number, path, where
/// its definition starts, relative to `root` (`None` outside it), and the
/// numbers of the local functions it calls.
pub fn read_call_graph(text: &str, root: &Path) -> Result<Vec<FluxNode>, String> {
    let graph: Value = serde_json::from_str(text).map_err(|error| format!("{error}"))?;
    graph
        .as_array()
        .ok_or("not a list of nodes")?
        .iter()
        .map(|node| {
            let path = node["path"].as_str().ok_or("a node with no `path`")?;
            let span = &node["span"];
            let at = span["file"].as_str().and_then(|file| {
                location(
                    file,
                    span["start_line"].as_u64()?,
                    span["start_col"].as_u64()?,
                    root,
                )
            });
            let uid = node["uid"].as_u64().ok_or("a node with no `uid`")?;
            let deps = node["deps"]
                .as_array()
                .ok_or("a node with no `deps`")?
                .iter()
                .map(|dep| {
                    dep.as_u64()
                        .ok_or("a node with a `deps` entry that is no number")
                })
                .collect::<Result<Vec<u64>, _>>()?;
            Ok(FluxNode {
                uid,
                path: path.to_owned(),
                at,
                deps,
            })
        })
        .collect()
}

/// `file`, relative to `root` with `/` between its parts, at `line` and
/// `column`; `None` for a file outside `root`.
pub fn location(file: &str, line: u64, column: u64, root: &Path) -> Option<Location> {
    let path = Path::new(file);
    let relative = if path.is_absolute() {
        match path.strip_prefix(root) {
            Ok(relative) => relative.to_path_buf(),
            Err(_) => {
                let root = root.canonicalize().ok()?;
                path.canonicalize()
                    .ok()?
                    .strip_prefix(root)
                    .ok()?
                    .to_path_buf()
            }
        }
    } else {
        path.to_path_buf()
    };
    let parts: Vec<&str> = relative
        .components()
        .map(|part| match part {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<_>>()?;
    Location::parse(&format!("{}:{line}:{column}", parts.join("/")))
}

/// What Flux left in one unit's log directory, `dir`, for crate
/// `crate_name` (errors are added from the messages): `None` for `checked`
/// if there is no timings file.
pub fn read_unit(dir: &Path, crate_name: &str, root: &Path) -> Result<FluxUnit, String> {
    let read = |name: &str| -> Result<Option<String>, String> {
        let file = dir.join(name);
        match std::fs::read_to_string(&file) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("could not read `{}`: {error}", file.display())),
        }
    };
    let named = |name: &str, problem: String| {
        format!(
            "`{}`: {problem} (is this the Flux `dylint.toml` pins?)",
            dir.join(name).display()
        )
    };
    let timings = timings_file(crate_name);
    let checked = match read(&timings)? {
        Some(text) => Some(read_timings(&text).map_err(|problem| named(&timings, problem))?),
        None => None,
    };
    let nodes = match read(CALL_GRAPH)? {
        Some(text) => read_call_graph(&text, root).map_err(|problem| named(CALL_GRAPH, problem))?,
        None => Vec::new(),
    };
    let mut signatures = BTreeMap::new();
    let prefix = format!("{crate_name}.");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(key) = name
                .strip_prefix(&prefix)
                .and_then(|rest| rest.strip_suffix(".rty"))
                .filter(|key| !key.ends_with(".generics"))
            else {
                continue;
            };
            if let Some(text) = read(&name)? {
                signatures.insert(key.to_owned(), text);
            }
        }
    }
    Ok(FluxUnit {
        checked,
        nodes,
        signatures,
        errors: Vec::new(),
        ignore_default: false,
    })
}

/// The name of the call graph `-Fdump-dep-graph` writes.
pub const CALL_GRAPH: &str = "call_graph.json";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        let version = read_version(
            "cargo-flux 94a22733fc198adc88b5f84855c2846dea4874d6 (2026-12-17)\nsysroot: \
             /home/u/.flux/sysroot\ntoolchain: nightly-2026-11-23-x86_64-unknown-linux-gnu\n",
        )
        .unwrap();
        assert_eq!(version.commit, "94a22733fc198adc88b5f84855c2846dea4874d6");
        assert_eq!(version.date, "2026-12-17");
        assert_eq!(version.sysroot.as_deref(), Some("/home/u/.flux/sysroot"));
        assert_eq!(
            version.toolchain.as_deref(),
            Some("nightly-2026-11-23-x86_64-unknown-linux-gnu")
        );
        assert!(read_version("flux 1.0\n").is_err());
        assert_eq!(
            read_version("cargo-flux 94a2273* (2026-12-17)\n")
                .unwrap()
                .commit,
            "94a2273*"
        );
    }

    #[test]
    fn rerun_notes() {
        assert_eq!(
            rerun_item("to rerun: `cargo flux check -p fx --only-check='def:mul24_unclamped'`")
                .as_deref(),
            Some("mul24_unclamped")
        );
        assert_eq!(
            rerun_item(
                "to rerun: `cargo flux check --only-check='def:<Fx as std::ops::Add>::add'`"
            )
            .as_deref(),
            Some("<Fx as std::ops::Add>::add")
        );
        assert_eq!(
            rerun_item("to rerun: `cargo flux check --only-check='def:a'\\''b'`").as_deref(),
            Some("a'b")
        );
        assert_eq!(
            rerun_item("this is the condition that cannot be proved"),
            None
        );
        assert_eq!(
            rerun_item("to rerun: `cargo flux check --only-check='span:a.rs:1:1'`"),
            None
        );
    }

    #[test]
    fn locations() {
        let root = Path::new("/w/fx");
        assert_eq!(
            location("/w/fx/src/lib.rs", 11, 1, root).map(|at| at.to_string()),
            Some("src/lib.rs:11:1".to_owned())
        );
        assert_eq!(
            location("src/lib.rs", 37, 5, root).map(|at| at.to_string()),
            Some("src/lib.rs:37:5".to_owned())
        );
        assert_eq!(location("/elsewhere/lib.rs", 1, 1, root), None);
        assert_eq!(location("../lib.rs", 1, 1, root), None);
    }
}
