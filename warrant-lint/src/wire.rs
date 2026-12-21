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

/// The name of the constant the attribute inserts for each `also = PATH`
/// of a `wire(...)` claim (#106; `warrant-macros`' `ALSO_ITEM`).
const ALSO_ITEM: &str = "__WARRANT_WIRE_ALSO";

/// The items the attribute inserted for `wire(...)` claims, and for
/// `roundtrip(...)` and `canonical(...)` claims (M4b, [`crate::codec`]):
/// each `__WARRANT_WIRE`, `__WARRANT_WIRE_ALSO` (#106),
/// `__WARRANT_ROUNDTRIP` and `__WARRANT_CANONICAL`, the anonymous
/// constant around it, and the `use` item in it that names a decoder by
/// name (#107).
pub fn items(tcx: TyCtxt<'_>) -> HashSet<LocalDefId> {
    let mut found = HashSet::new();
    for owner in tcx.hir_crate_items(()).owners() {
        let def_id = owner.def_id;
        if matches!(tcx.def_kind(def_id), DefKind::Use) {
            let parent = tcx.local_parent(def_id);
            if crate::codec::inserted(tcx, parent).is_some() {
                found.insert(def_id);
            }
            continue;
        }
        if is_inserted(tcx, def_id)
            || is_also(tcx, def_id)
            || crate::codec::inserted(tcx, def_id).is_some()
        {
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

/// The functions of the crate with a `wire(...)` claim: the roots (M4a),
/// for the `golden` records of a test unit (M4c, [`crate::tested`]).
pub fn root_functions(tcx: TyCtxt<'_>) -> HashSet<LocalDefId> {
    tcx.hir_crate_items(())
        .owners()
        .map(|owner| owner.def_id)
        .filter(|def_id| is_inserted(tcx, *def_id))
        .map(|def_id| tcx.local_parent(tcx.local_parent(def_id)))
        .filter(|root| matches!(tcx.def_kind(*root), DefKind::Fn | DefKind::AssocFn))
        .collect()
}

/// Whether `def_id` is a `__WARRANT_WIRE` constant.
fn is_inserted(tcx: TyCtxt<'_>, def_id: LocalDefId) -> bool {
    is_named(tcx, def_id, WIRE_ITEM)
}

/// Whether `def_id` is a `__WARRANT_WIRE_ALSO` constant (#106).
fn is_also(tcx: TyCtxt<'_>, def_id: LocalDefId) -> bool {
    is_named(tcx, def_id, ALSO_ITEM)
}

/// Whether `def_id` is a constant named `name`.
fn is_named(tcx: TyCtxt<'_>, def_id: LocalDefId, name: &str) -> bool {
    matches!(tcx.def_kind(def_id), DefKind::Const { .. })
        && tcx
            .opt_item_name(def_id.to_def_id())
            .is_some_and(|item| item.as_str() == name)
}

/// The roots of a crate's wire claims (M4a), and the further version
/// constants they name with `also` (#106): one [`WireRoot`] each, `root`
/// the root and `constant` the constant named.
pub struct Roots {
    /// The roots and their version constants (`wire` records).
    pub wire: Vec<WireRoot>,
    /// Their further version constants (`also` records).
    pub also: Vec<WireRoot>,
}

/// The crate's wire roots, each with its constant's crate, path and value,
/// and the further version constants each names with `also` (#106),
/// reporting `warrant_wire` where a claim names no integer constant, a
/// function has two claims, or an `also` names the group's own constant
/// or comes with no `version`.
pub fn roots(cx: &LateContext<'_>) -> Roots {
    let tcx = cx.tcx;
    // For each root, the inserted items in it, in the order rustc lists
    // them: its `__WARRANT_WIRE`s, then its `__WARRANT_WIRE_ALSO`s.
    let mut by_root: Vec<(LocalDefId, Vec<LocalDefId>, Vec<LocalDefId>)> = Vec::new();
    for owner in tcx.hir_crate_items(()).owners() {
        let def_id = owner.def_id;
        let also = is_also(tcx, def_id);
        if !also && !is_inserted(tcx, def_id) {
            continue;
        }
        let parent = tcx.local_parent(def_id);
        let root = tcx.local_parent(parent);
        if matches!(tcx.def_kind(root), DefKind::Fn | DefKind::AssocFn) {
            let index = match by_root.iter().position(|(known, ..)| *known == root) {
                Some(index) => index,
                None => {
                    by_root.push((root, Vec::new(), Vec::new()));
                    by_root.len() - 1
                }
            };
            if also {
                by_root[index].2.push(def_id);
            } else {
                by_root[index].1.push(def_id);
            }
        }
    }
    let mut roots = Roots {
        wire: Vec::new(),
        also: Vec::new(),
    };
    for (root, inserted, also) in by_root {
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
        let Some(&version) = inserted.first() else {
            let name = snapshot::snapshot_path(tcx, root.to_def_id());
            emit(
                cx,
                root,
                root_span,
                format!("`{name}` names a further version constant with no `wire(...)` claim"),
                vec![
                    "an `also = PATH` is a further version constant of a group, which a \
                     `version` names"
                        .to_owned(),
                ],
                vec!["write both in one claim: `wire(version = PATH, also = PATH)`".to_owned()],
            );
            continue;
        };
        let Some(constant) = read_constant(cx, root, version, "version") else {
            continue;
        };
        for item in also {
            let Some(further) = read_constant(cx, root, item, "also") else {
                continue;
            };
            if further.constant == constant.constant {
                let span = named(tcx, item).map_or(root_span, |(_, span)| span);
                emit(
                    cx,
                    root,
                    span,
                    format!(
                        "`{}` is the group's own version constant",
                        snippet(tcx, span, "the constant")
                    ),
                    vec![
                        "an `also = PATH` names a further constant that versions the group \
                         beside the one `version` names"
                            .to_owned(),
                    ],
                    vec!["remove this `also`".to_owned()],
                );
                continue;
            }
            roots.also.push(WireRoot {
                root: facts::hash(tcx, root.to_def_id()),
                ..further
            });
        }
        roots.wire.push(WireRoot {
            root: facts::hash(tcx, root.to_def_id()),
            ..constant
        });
    }
    roots
}

/// The source text at `span`, or `otherwise`.
fn snippet(tcx: TyCtxt<'_>, span: Span, otherwise: &str) -> String {
    tcx.sess
        .source_map()
        .span_to_snippet(span)
        .unwrap_or_else(|_| otherwise.to_owned())
}

/// The constant the inserted item `inserted` of `root` names, as a record
/// whose `root` is left for the caller, with its crate, path and value;
/// `None`, having reported `warrant_wire`, if it is not an integer
/// constant with one value. `key` is the claim's key the item is for,
/// `version` or `also`.
fn read_constant(
    cx: &LateContext<'_>,
    root: LocalDefId,
    inserted: LocalDefId,
    key: &str,
) -> Option<WireRoot> {
    let tcx = cx.tcx;
    let (constant, span) = named(tcx, inserted)?;
    let written = snippet(tcx, span, "the version");
    let constant = match constant {
        Some(constant) => constant,
        None => {
            emit(
                cx,
                root,
                span,
                format!("`{written}` is not a constant"),
                vec![format!(
                    "a `wire({key} = ...)` claim names the `const` whose value versions the \
                     encoding"
                )],
                vec!["name a `const` item or an associated constant of an integer type".to_owned()],
            );
            return None;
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
                "a version is compared as a number, so `cargo warrant check` can tell a bump \
                 from a change that kept it"
                    .to_owned(),
            ],
            vec![format!(
                "give the encoding an integer version, e.g. `const {}: u32 = 1;`",
                tcx.item_name(constant)
            )],
        );
        return None;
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
                "a constant of a trait, or of a generic impl, depends on the type it is read \
                 through"
                    .to_owned(),
            ],
            vec![
                "name the constant itself: a `const` item, or one of an impl with no generic \
                 parameters"
                    .to_owned(),
            ],
        );
        return None;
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
    Some(WireRoot {
        root: facts::hash(tcx, root.to_def_id()),
        constant: facts::hash(tcx, constant),
        crate_name,
        path,
        value,
        key: crate::codec::key(tcx, root.to_def_id()),
    })
}

/// What the `__WARRANT_WIRE` (or `__WARRANT_WIRE_ALSO`) item `inserted` names, and where the claim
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
