//! Writes the claims snapshot (#13, provisional): every `#[warrant]` claim
//! declared in the crate being checked, one sorted line per function, in a
//! file committed with the code. What the file says is `warrant-core`'s
//! [`Snapshot`]; this module collects the entries and writes the file.
//!
//! Off unless `dylint.toml` sets `[warrant_lint] snapshot = "dir"`. Each
//! crate gets its own file, `<dir>/<crate>.<lib|bin>.claims`, written whole
//! by the one rustc process that checks that crate, so crates checked in
//! parallel never touch the same file. It is written atomically, and only
//! when its text changes; a crate that declares nothing has its file removed.

use std::path::{Path, PathBuf};
use std::process::Command;

use rustc_hir::def::DefKind;
use rustc_lint::LateContext;
use rustc_middle::ty::print::with_no_trimmed_paths;
use rustc_structures::CrateType;
use warrant_core::Snapshot;

use crate::claims_of;

/// Writes the snapshot for the crate being checked into `dir`, relative to
/// the workspace root. Problems are reported as errors.
pub fn write(cx: &LateContext<'_>, dir: &str) {
    let tcx = cx.tcx;
    let sess = tcx.sess;
    let crate_name = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE);
    let crate_name = crate_name.as_str();
    // A test harness build (`cargo check --tests`) is the same crate again
    // with its tests added, and a build script is not part of the crate's
    // contract. Neither gets a file, so neither overwrites the real one.
    if sess.opts.test || crate_name.starts_with("build_script_") {
        return;
    }
    let kind = if tcx.crate_types().contains(&CrateType::Executable) {
        "bin"
    } else {
        "lib"
    };

    let mut snapshot = Snapshot::new();
    for def_id in tcx.hir_crate_items(()).definitions() {
        let def_id = def_id.to_def_id();
        if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn) {
            continue;
        }
        if let Some(claims) = claims_of(cx, def_id) {
            // Untrimmed, so a path does not change when an unrelated item
            // with the same name appears elsewhere in the crate graph.
            let path = with_no_trimmed_paths!(tcx.def_path_str(def_id));
            snapshot.add(path, &claims);
        }
    }
    for path in snapshot.duplicate_paths() {
        tcx.dcx().warn(format!(
            "warrant_lint: more than one function in this crate prints as `{path}` (say, two \
             functions of that name in different blocks of one function), so their lines in the \
             claims snapshot can't be told apart"
        ));
    }

    let root = match workspace_root() {
        Ok(root) => root,
        Err(error) => {
            tcx.dcx().err(format!(
                "warrant_lint: could not find the workspace root to write the claims snapshot \
                 in: {error}"
            ));
            return;
        }
    };
    let file = root.join(dir).join(format!("{crate_name}.{kind}.claims"));
    let result = if snapshot.is_empty() {
        remove(&file)
    } else {
        write_if_changed(&file, &snapshot.render(crate_name, kind))
    };
    if let Err(error) = result {
        tcx.dcx().err(format!(
            "warrant_lint: could not write the claims snapshot `{dir}/{crate_name}.{kind}.claims`: \
             {error}"
        ));
    }
}

/// The root of the workspace being checked, where `dylint.toml` is read
/// from. Cargo runs rustc with `CARGO` and `CARGO_MANIFEST_DIR` set; this
/// asks the same cargo where the workspace of that package is, which is how
/// Dylint finds `dylint.toml` too.
fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .ok_or("`CARGO_MANIFEST_DIR` is not set; is this run through `cargo dylint`?")?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(&manifest_dir)
        .args([
            "locate-project",
            "--workspace",
            "--message-format",
            "plain",
            "--offline",
        ])
        .output()
        .map_err(|error| format!("could not run `cargo locate-project`: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cargo locate-project` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let manifest = String::from_utf8(output.stdout)
        .map_err(|_| "`cargo locate-project` printed a path that is not UTF-8")?;
    Path::new(manifest.trim())
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("`{}` has no parent directory", manifest.trim()))
}

/// Writes `text` to `file` unless it already holds exactly that, through a
/// temporary file in the same directory renamed over it, so a reader never
/// sees half a file.
fn write_if_changed(file: &Path, text: &str) -> std::io::Result<()> {
    if std::fs::read(file).is_ok_and(|old| old == text.as_bytes()) {
        return Ok(());
    }
    let dir = file.parent().expect("the snapshot file is in a directory");
    std::fs::create_dir_all(dir)?;
    let name = file
        .file_name()
        .expect("the snapshot file has a name")
        .to_string_lossy();
    let temp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    std::fs::write(&temp, text)?;
    std::fs::rename(&temp, file).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

/// Removes `file` if it exists: a crate that no longer declares any claims
/// should not keep a snapshot listing old ones.
fn remove(file: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}
