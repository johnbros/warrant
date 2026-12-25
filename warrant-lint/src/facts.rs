//! Writes the facts file (Milestone 2, M2b, #49, provisional): what
//! `cargo warrant diff --consumers` needs to know about the crate being
//! checked and the snapshot leaves out. The format is `warrant-core`'s
//! [`Facts`]; this module fills it in and writes it.
//!
//! The file goes beside the unit's own output in cargo's target directory,
//! `<out_dir>/<crate><extra-filename>.warrant-facts`, always: a unit cargo
//! calls fresh had its facts written by the same compile that wrote its
//! `.rmeta`, so cargo's fingerprint for the unit is the facts'. Not for a
//! build script, which has no snapshot either. A test harness build (an
//! integration test, or a crate built with its tests) gets a file of kind
//! `test` holding only its `tested` and `golden` records (v14, M4b; v17,
//! M4c; [`write_tested`]).
//!
//! A unit that fails its checks emits no `compiler-artifact` message, which
//! is how `cargo-warrant` finds every other unit's facts. So when
//! `WARRANT_FACTS_RUN` names a directory (`cargo-warrant` sets it for the
//! runs it starts), the lint also writes a file there, named after the
//! facts file, holding the facts file's path. Cargo does not track the
//! variable, so setting it rechecks nothing; a unit cargo does not recheck
//! is found through its artifact message instead.

use std::path::{Component, Path, PathBuf};

use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LOCAL_CRATE};
use rustc_lint::LateContext;
use rustc_middle::ty::TyCtxt;
use rustc_span::{FileName, Span};
use warrant_core::facts::{
    DefHash, Exceeds, Extent, FACTS_EXTENSION, Facts, Follows, Function, ImplOf, Location, Vouched,
};

use crate::VouchedAt;
use crate::snapshot::Collected;
use crate::workspace::Workspace;

/// What [`crate::fingerprint::records`] gives: items, `(from, to)` edges,
/// ends.
pub type Fingerprints = (
    Vec<(DefId, warrant_core::fingerprint::Item)>,
    Vec<(DefId, DefId)>,
    Vec<(DefId, warrant_core::fingerprint::End)>,
);

/// The variable `cargo-warrant` names its run's directory in.
const RUN_VARIABLE: &str = "WARRANT_FACTS_RUN";

/// Writes the facts for the crate being checked. `edges` are `(caller,
/// callee)` as found; those to a function outside the workspace (or, if
/// cargo can't say what the workspace is, outside this crate) are left out.
/// `exceeds` are the crate's impls that do more than their table entries,
/// and `vouched` the places its functions with claims took an entry's word
/// for an impl in the workspace (M2c). `inherits` says whether an impl
/// method is held to its trait method's declared contract. `follows` are
/// the local functions with no claims its functions with claims followed
/// calls into (#66), with the lints of what was found there. `reached` are
/// the impls a check found a function with claims reaches through generic
/// code (v9), and `function_fps` each function's fingerprint, when
/// `dylint.toml` names a verifier (v9, M3c), with `sites`, where each is
/// defined (v10) and where its body is (v16, #111), and what Flux's verdict
/// on each does not cover, `(gaps, rests)` (v18, #118).
/// `fingerprints` are the items a fingerprint covers, what each reaches in
/// the workspace, and their ends (M3c, see [`crate::fingerprint`]); a
/// `uses` edge already a `call` edge is left out. A file that can't be
/// written is a warning: the check itself is not affected. `wire` are the
/// crate's wire roots (v12, M4a, see [`crate::wire`]) and the further
/// version constants they name (v15, #106), `codec` its codec
/// claims (v14, M4b, see [`crate::codec`]), and `given` the
/// impls of traits outside the workspace it hands to generic code (v13,
/// #103, see [`crate::fingerprint`]), and `modules` and `key_level` the
/// crate's modules and the level `warrant_unmatched_default` has in its
/// root (v20, #126).
#[allow(clippy::too_many_arguments)]
pub fn write(
    cx: &LateContext<'_>,
    collected: &Collected,
    edges: &[(DefId, DefId)],
    reached: &[(DefId, DefId)],
    function_fps: &[(DefId, warrant_core::fingerprint::Digest)],
    sites: Vec<warrant_core::facts::Site>,
    flux: Vec<warrant_core::facts::FluxRecord>,
    (gaps, rests): (
        Vec<(DefHash, warrant_core::facts::Gap)>,
        Vec<warrant_core::facts::Rest>,
    ),
    exceeds: Vec<Exceeds>,
    vouched: &[VouchedAt],
    follows: &[(DefId, DefId, Vec<String>)],
    fingerprints: Fingerprints,
    wire: (
        Vec<warrant_core::facts::WireRoot>,
        Vec<warrant_core::facts::WireRoot>,
    ),
    codec: Vec<warrant_core::facts::CodecClaim>,
    given: Vec<warrant_core::facts::Given>,
    (modules, key_level): (Vec<String>, warrant_core::facts::KeyLevel),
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
    facts.reached = reached
        .iter()
        .filter(|(_, impl_fn)| in_workspace(*impl_fn))
        .map(|&(caller, impl_fn)| (hash(tcx, caller), hash(tcx, impl_fn)))
        .collect();
    facts.fingerprints = function_fps
        .iter()
        .map(|&(function, digest)| (hash(tcx, function), digest))
        .collect();
    facts.sites = sites;
    facts.flux = flux;
    facts.gaps = gaps;
    facts.rests = rests;
    facts.exceeds = exceeds;
    facts.vouched = vouched
        .iter()
        .filter(|vouched| in_workspace(vouched.impl_fn))
        .map(|vouched| Vouched {
            caller: hash(tcx, vouched.caller),
            held: vouched.held.clone(),
            claims: vouched.claims.clone(),
            impl_fn: hash(tcx, vouched.impl_fn),
            used: vouched.used.clone(),
            at: vouched.at.clone(),
            via: vouched.via.clone(),
        })
        .collect();
    facts.follows = follows
        .iter()
        .map(|(caller, helper, lints)| Follows {
            caller: hash(tcx, *caller),
            helper: hash(tcx, *helper),
            lints: lints.clone(),
        })
        .collect();

    let (items, uses, ends) = fingerprints;
    facts.items = items.into_iter().map(|(_, item)| item).collect();
    let calls: std::collections::HashSet<(DefHash, DefHash)> =
        facts.calls.iter().copied().collect();
    facts.uses = uses
        .into_iter()
        .map(|(from, to)| (hash(tcx, from), hash(tcx, to)))
        .filter(|edge| !calls.contains(edge))
        .collect();
    facts.ends = ends.into_iter().map(|(_, end)| end).collect();
    (facts.wire, facts.also) = wire;
    facts.codec = codec;
    facts.given = given;
    facts.modules = modules;
    facts.key_level = key_level;
    write_file(tcx, &facts);
}

/// Writes the facts of a test harness build (v14, M4b): its `tested` and
/// `golden` (v17, M4c) records (see [`crate::tested`]), and nothing else.
pub fn write_tested(
    cx: &LateContext<'_>,
    tested: Vec<warrant_core::facts::Tested>,
    golden: Vec<warrant_core::facts::Golden>,
) {
    let tcx = cx.tcx;
    let facts = Facts {
        lint_version: env!("CARGO_PKG_VERSION").to_owned(),
        crate_name: tcx.crate_name(LOCAL_CRATE).to_string(),
        kind: "test".to_owned(),
        tested,
        golden,
        ..Facts::default()
    };
    write_file(tcx, &facts);
}

/// Writes `facts` beside the unit's output, and notes the file in the
/// run's directory.
fn write_file(tcx: TyCtxt<'_>, facts: &Facts) {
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

/// Where `span` starts, as rustc's `-->` line says it, with the file
/// relative to the workspace's root (#73): `app/src/main.rs:12:5`. `None` for
/// a file outside the workspace (a dependency's, or std's) or with no path
/// on disk, so the facts never hold an absolute path. rustc reads a
/// workspace member's files by paths relative to the directory cargo runs
/// it in; those are made absolute against it first.
pub fn location(tcx: TyCtxt<'_>, span: Span, workspace: &Workspace) -> Option<Location> {
    let loc = tcx.sess.source_map().lookup_char_pos(span.lo());
    let FileName::Real(name) = &loc.file.name else {
        return None;
    };
    let path = std::path::absolute(name.local_path()?).ok()?;
    let relative = match path.strip_prefix(&workspace.root) {
        Ok(relative) => relative.to_path_buf(),
        // A root reached through a symbolic link.
        Err(_) => {
            let root = workspace.root.canonicalize().ok()?;
            path.canonicalize()
                .ok()?
                .strip_prefix(root)
                .ok()?
                .to_path_buf()
        }
    };
    let parts: Vec<&str> = relative
        .components()
        .map(|part| match part {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<_>>()?;
    Location::parse(&format!(
        "{}:{}:{}",
        parts.join("/"),
        loc.line,
        loc.col.0 + 1
    ))
}

/// Where `span` is, as [`location`] gives its start, with the line and
/// column just past its end (#111): `src/lib.rs:12:30-14:2`. `None` where
/// [`location`] gives none, or the span ends in another file.
pub fn extent(tcx: TyCtxt<'_>, span: Span, workspace: &Workspace) -> Option<Extent> {
    let start = location(tcx, span, workspace)?;
    let source_map = tcx.sess.source_map();
    let (lo, hi) = (
        source_map.lookup_char_pos(span.lo()),
        source_map.lookup_char_pos(span.hi()),
    );
    if !std::sync::Arc::ptr_eq(&lo.file, &hi.file) {
        return None;
    }
    Extent::parse(&format!("{start}-{}:{}", hi.line, hi.col.0 + 1))
}

/// `def_id`'s `DefPathHash`.
pub fn hash(tcx: TyCtxt<'_>, def_id: DefId) -> DefHash {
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
