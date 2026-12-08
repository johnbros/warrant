//! Writes the facts file (Milestone 2, M2b, #49, provisional): what
//! `cargo warrant diff --consumers` needs to know about the crate being
//! checked and the snapshot leaves out. The format is `warrant-core`'s
//! [`Facts`]; this module fills it in and writes it.
//!
//! The file goes beside the unit's own output in cargo's target directory,
//! `<out_dir>/<crate><extra-filename>.warrant-facts`, always: a unit cargo
//! calls fresh had its facts written by the same compile that wrote its
//! `.rmeta`, so cargo's fingerprint for the unit is the facts'. Not for a
//! test harness build or a build script, which have no snapshot either.
//!
//! A unit that fails its checks emits no `compiler-artifact` message, which
//! is how `cargo-warrant` finds every other unit's facts. So when
//! `WARRANT_FACTS_RUN` names a directory (`cargo-warrant` sets it for the
//! runs it starts), the lint also writes a file there, named after the
//! facts file, holding the facts file's path. Cargo does not track the
//! variable, so setting it rechecks nothing; a unit cargo does not recheck
//! is found through its artifact message instead.

use std::path::{Path, PathBuf};

use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LOCAL_CRATE};
use rustc_lint::LateContext;
use rustc_middle::ty::TyCtxt;
use warrant_core::facts::{DefHash, FACTS_EXTENSION, Facts, Function, ImplOf};

use crate::snapshot::Collected;
use crate::workspace::Workspace;

/// The variable `cargo-warrant` names its run's directory in.
const RUN_VARIABLE: &str = "WARRANT_FACTS_RUN";

/// Writes the facts for the crate being checked. `edges` are `(caller,
/// callee)` as found; those to a function outside the workspace (or, if
/// cargo can't say what the workspace is, outside this crate) are left out.
/// `inherits` says whether an impl method is held to its trait method's
/// declared contract. A file that can't be written is a warning: the check
/// itself is not affected.
pub fn write(
    cx: &LateContext<'_>,
    collected: &Collected,
    edges: &[(DefId, DefId)],
    workspace: Option<&Workspace>,
    inherits: impl Fn(DefId) -> bool,
) {
    let tcx = cx.tcx;
    let in_workspace = |def_id: DefId| {
        def_id.krate == LOCAL_CRATE
            || workspace.is_some_and(|workspace| {
                workspace.has_target(tcx.crate_name(def_id.krate).as_str())
            })
    };
    let mut facts = Facts {
        lint_version: env!("CARGO_PKG_VERSION").to_owned(),
        crate_name: collected.crate_name.clone(),
        kind: collected.kind.to_owned(),
        snapshot: (!collected.snapshot.is_empty()).then(|| {
            collected
                .snapshot
                .render(&collected.crate_name, collected.kind)
        }),
        ..Facts::default()
    };
    for (def_id, path, line) in &collected.functions {
        facts.functions.push(Function {
            hash: hash(tcx, *def_id),
            path: path.clone(),
            line: line.clone(),
        });
        if let Some(trait_fn) = tcx.trait_item_of(*def_id)
            && matches!(tcx.def_kind(trait_fn), DefKind::AssocFn)
            && in_workspace(trait_fn)
        {
            facts.impls.push(ImplOf {
                impl_fn: hash(tcx, *def_id),
                trait_fn: hash(tcx, trait_fn),
                inherits: inherits(*def_id),
            });
        }
    }
    facts.calls = edges
        .iter()
        .filter(|(_, callee)| in_workspace(*callee))
        .map(|&(caller, callee)| (hash(tcx, caller), hash(tcx, callee)))
        .collect();

    let file = tcx.output_filenames(()).with_extension(FACTS_EXTENSION);
    if let Err(error) = write_atomically(&file, &facts.render()) {
        tcx.dcx().warn(format!(
            "warrant_lint: could not write the facts file `{}`: {error}",
            file.display()
        ));
        return;
    }
    if let Some(run) = std::env::var_os(RUN_VARIABLE) {
        let note = file.file_name().map(|name| PathBuf::from(run).join(name));
        let result = match (note, std::path::absolute(&file)) {
            (Some(note), Ok(file)) => std::fs::write(note, format!("{}\n", file.display())),
            (None, _) => Ok(()),
            (_, Err(error)) => Err(error),
        };
        if let Err(error) = result {
            tcx.dcx().warn(format!(
                "warrant_lint: could not note the facts file in `{RUN_VARIABLE}`: {error}"
            ));
        }
    }
}

/// `def_id`'s `DefPathHash`.
fn hash(tcx: TyCtxt<'_>, def_id: DefId) -> DefHash {
    let (high, low) = tcx.def_path_hash(def_id).0.split();
    DefHash((u128::from(high.as_u64()) << 64) | u128::from(low.as_u64()))
}

/// Writes `text` to `file` through a temporary file in the same directory
/// renamed over it, so a reader never sees half a file.
fn write_atomically(file: &Path, text: &str) -> std::io::Result<()> {
    let dir = file.parent().unwrap_or(Path::new("."));
    let name = file
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    std::fs::write(&temp, text)?;
    std::fs::rename(&temp, file).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}
