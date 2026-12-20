//! The roots of wire groups (M4a, provisional; `docs/DESIGN.md`,
//! *Milestone 4*): the functions with a `wire(version = PATH)` claim, the
//! version constant each names, and its value, written to the facts as
//! `wire` records (facts v12). `cargo-warrant` groups them by constant
//! across the workspace and fingerprints each group
//! (`warrant_core::wire`).
//!
//! The attribute writes no claims marker for a `wire(...)` claim. It
//! inserts an item at the top of the function's body instead:
//!
//! ```rust,ignore
//! const _: () = { const __WARRANT_WIRE: () = { let _ = PATH; }; __WARRANT_WIRE };
//! ```
//!
//! so rustc resolves `PATH` where the function is (a typo is rustc's
//! error), and the constant counts as used. The lint finds each
//! `__WARRANT_WIRE`, whose parent is the anonymous constant and whose
//! grandparent the root, and reads what `PATH` resolves to. Neither item is
//! part of any fingerprint ([`items`]): they are the claim, which the
//! root's own text already holds. The same goes for the items of codec
//! claims (M4b, [`crate::codec`]).

use std::collections::HashSet;

use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{ExprKind, StmtKind};
use rustc_lint::LateContext;
use rustc_middle::mir;
use rustc_middle::ty::print::with_no_visible_paths;
use rustc_middle::ty::{self, TyCtxt};
use rustc_span::Span;
use warrant_core::facts::WireRoot;

use crate::{ClaimDiag, WARRANT_WIRE, facts, snapshot};

/// The name of the constant the attribute inserts (`warrant-macros`'
/// `WIRE_ITEM`).
const WIRE_ITEM: &str = "__WARRANT_WIRE";

/// The items the attribute inserted for `wire(...)` claims, and for
/// `roundtrip(...)` and `canonical(...)` claims (M4b, [`crate::codec`]):
/// each `__WARRANT_WIRE`, `__WARRANT_ROUNDTRIP` and `__WARRANT_CANONICAL`,
/// and the anonymous constant around it.
pub fn items(tcx: TyCtxt<'_>) -> HashSet<LocalDefId> {
    let mut found = HashSet::new();
    for owner in tcx.hir_crate_items(()).owners() {
        let def_id = owner.def_id;
        if is_inserted(tcx, def_id) || crate::codec::inserted(tcx, def_id).is_some() {
            found.insert(def_id);
            let parent = tcx.local_parent(def_id);
            if matches!(tcx.def_kind(parent), DefKind::Const { .. })
                && tcx.opt_item_name(parent.to_def_id()) == Some(rustc_span::kw::Underscore)
            {
                found.insert(parent);
            }
        }
    }
    found
}

/// Whether `def_id` is a `__WARRANT_WIRE` constant.
fn is_inserted(tcx: TyCtxt<'_>, def_id: LocalDefId) -> bool {
    matches!(tcx.def_kind(def_id), DefKind::Const { .. })
        && tcx
            .opt_item_name(def_id.to_def_id())
            .is_some_and(|name| name.as_str() == WIRE_ITEM)
}

/// The crate's wire roots, each with its constant's crate, path and value,
/// reporting `warrant_wire` where a claim names no integer constant, or a
/// function has two.
pub fn roots(cx: &LateContext<'_>) -> Vec<WireRoot> {
    let tcx = cx.tcx;
    // For each root, the inserted items in it, in the order rustc lists
    // them.
    let mut by_root: Vec<(LocalDefId, Vec<LocalDefId>)> = Vec::new();
    for owner in tcx.hir_crate_items(()).owners() {
        let def_id = owner.def_id;
        if !is_inserted(tcx, def_id) {
            continue;
        }
        let parent = tcx.local_parent(def_id);
        let root = tcx.local_parent(parent);
        if matches!(tcx.def_kind(root), DefKind::Fn | DefKind::AssocFn) {
            match by_root.iter_mut().find(|(known, _)| *known == root) {
                Some((_, inserted)) => inserted.push(def_id),
                None => by_root.push((root, vec![def_id])),
            }
        }
    }
    let mut roots = Vec::new();
    for (root, inserted) in by_root {
        let root_span = tcx.def_span(root);
        if inserted.len() > 1 {
            let name = snapshot::snapshot_path(tcx, root.to_def_id());
            emit(
                cx,
                root,
                root_span,
                format!("`{name}` has {} `wire(...)` claims", inserted.len()),
                vec![
                    "a function writes or reads one encoding, versioned by one constant".to_owned(),
                ],
                vec![
                    "keep one `wire(version = PATH)` claim, in one `#[warrant(...)]` attribute"
                        .to_owned(),
                ],
            );
            continue;
        }
        let Some((constant, span)) = named(tcx, inserted[0]) else {
            continue;
        };
        let written = tcx
            .sess
            .source_map()
            .span_to_snippet(span)
            .unwrap_or_else(|_| "the version".to_owned());
        let constant = match constant {
            Some(constant) => constant,
            None => {
                emit(
                    cx,
                    root,
                    span,
                    format!("`{written}` is not a constant"),
                    vec![
                        "a `wire(version = ...)` claim names the `const` whose value versions \
                         the encoding"
                            .to_owned(),
                    ],
                    vec![
                        "name a `const` item or an associated constant of an integer type"
                            .to_owned(),
                    ],
                );
                continue;
            }
        };
        let ty = tcx.type_of(constant).instantiate_identity().skip_norm_wip();
        if !matches!(ty.kind(), ty::Int(_) | ty::Uint(_)) {
            emit(
                cx,
                root,
                span,
                format!("`{written}` is a constant of type `{ty}`, not an integer"),
                vec![
                    "a version is compared as a number, so `cargo warrant check` can tell a \
                     bump from a change that kept it"
                        .to_owned(),
                ],
                vec![format!(
                    "give the encoding an integer version, e.g. `const {}: u32 = 1;`",
                    tcx.item_name(constant)
                )],
            );
            continue;
        }
        let value = if tcx.generics_of(constant).count() != 0 {
            None
        } else {
            match tcx.const_eval_poly(constant).ok() {
                Some(mir::ConstValue::Scalar(mir::interpret::Scalar::Int(int))) => {
                    Some(if ty.is_signed() {
                        int.to_int(int.size()).to_string()
                    } else {
                        int.to_uint(int.size()).to_string()
                    })
                }
                _ => None,
            }
        };
        let Some(value) = value else {
            emit(
                cx,
                root,
                span,
                format!("`{written}` has no one value here"),
                vec![
                    "a constant of a trait, or of a generic impl, depends on the type it is \
                     read through"
                        .to_owned(),
                ],
                vec![
                    "name the constant itself: a `const` item, or one of an impl with no \
                     generic parameters"
                        .to_owned(),
                ],
            );
            continue;
        };
        let crate_name = tcx.crate_name(constant.krate).to_string();
        let path = if constant.is_local() {
            snapshot::snapshot_path(tcx, constant)
        } else {
            let path = with_no_visible_paths!(snapshot::snapshot_path(tcx, constant));
            path.strip_prefix(&format!("{crate_name}::"))
                .map(str::to_owned)
                .unwrap_or(path)
        };
        roots.push(WireRoot {
            root: facts::hash(tcx, root.to_def_id()),
            constant: facts::hash(tcx, constant),
            crate_name,
            path,
            value,
        });
    }
    roots
}

/// What the `__WARRANT_WIRE` item `inserted` names, and where the claim
/// writes it: `Some` constant, or `None` for anything else. `None` overall
/// if its body is not the attribute's.
fn named(tcx: TyCtxt<'_>, inserted: LocalDefId) -> Option<(Option<DefId>, Span)> {
    let body = tcx.hir_body_owned_by(inserted);
    let ExprKind::Block(block, _) = body.value.kind else {
        return None;
    };
    let [stmt] = block.stmts else {
        return None;
    };
    let StmtKind::Let(local) = stmt.kind else {
        return None;
    };
    let init = local.init?;
    let ExprKind::Path(ref qpath) = init.kind else {
        return None;
    };
    let constant = match tcx.typeck(inserted).qpath_res(qpath, init.hir_id) {
        Res::Def(DefKind::Const { .. } | DefKind::AssocConst { .. }, def_id) => Some(def_id),
        _ => None,
    };
    Some((constant, init.span))
}

/// Reports `warrant_wire` at `span`, at the level in force at `root`.
fn emit(
    cx: &LateContext<'_>,
    root: LocalDefId,
    span: Span,
    message: String,
    notes: Vec<String>,
    helps: Vec<String>,
) {
    cx.tcx.emit_node_span_lint(
        WARRANT_WIRE,
        cx.tcx.local_def_id_to_hir_id(root),
        span,
        ClaimDiag {
            message,
            span_notes: Vec::new(),
            notes,
            helps,
        },
    );
}
