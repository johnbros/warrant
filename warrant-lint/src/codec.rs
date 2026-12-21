//! Codec claims (M4b, provisional; `docs/DESIGN.md`, *As built: M4b*):
//! `roundtrip(PATH)` and `canonical(PATH)` on an encoder, naming its
//! decoder, written to the facts as `codec` records (facts v14).
//! `cargo-warrant` joins them with the `tested` records of the workspace's
//! test units ([`crate::tested`]) into the evidence lines of the wire files
//! (`warrant_core::wire::evidence`).
//!
//! As for `wire(...)` ([`crate::wire`]), the attribute writes no claims
//! marker. It inserts an item at the top of the encoder's body:
//!
//! ```rust,ignore
//! const _: () = { const __WARRANT_ROUNDTRIP: () = { let _ = PATH; }; __WARRANT_ROUNDTRIP };
//! ```
//!
//! (`__WARRANT_CANONICAL` for `canonical(...)`), so rustc resolves `PATH`
//! where the encoder is. A plain path to a function is named by a `use`
//! item instead, `#[allow(unused_imports)] use PATH as _;`, which rustc
//! resolves by name without inferring the decoder's type arguments (#107),
//! so a decoder with an argument-position `impl Trait` can be named. The
//! lint reads what it resolves to: a function, or a trait method resolved
//! to the impl's method. Anything else is reported under `warrant_wire`.

use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LOCAL_CRATE, LocalDefId};
use rustc_hir::{ExprKind, ItemKind, StmtKind};
use rustc_lint::LateContext;
use rustc_middle::ty::print::{with_crate_prefix, with_no_visible_paths};
use rustc_middle::ty::{self, TyCtxt};
use rustc_span::Span;
use warrant_core::facts::{CodecClaim, CodecProperty, Keyed};

use crate::{ClaimDiag, WARRANT_WIRE, facts, snapshot};

/// The names of the constants the attribute inserts (`warrant-macros`'
/// `ROUNDTRIP_ITEM` and `CANONICAL_ITEM`), with their claims.
pub const ITEMS: [(&str, CodecProperty); 2] = [
    ("__WARRANT_ROUNDTRIP", CodecProperty::Roundtrip),
    ("__WARRANT_CANONICAL", CodecProperty::Canonical),
];

/// The claim a `__WARRANT_ROUNDTRIP` or `__WARRANT_CANONICAL` constant
/// makes, if `def_id` is one.
pub fn inserted(tcx: TyCtxt<'_>, def_id: LocalDefId) -> Option<CodecProperty> {
    if !matches!(tcx.def_kind(def_id), DefKind::Const { .. }) {
        return None;
    }
    let name = tcx.opt_item_name(def_id.to_def_id())?;
    ITEMS
        .iter()
        .find(|(item, _)| name.as_str() == *item)
        .map(|(_, property)| *property)
}

/// One codec claim of the crate, by `DefId`s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim {
    pub encoder: LocalDefId,
    pub property: CodecProperty,
    pub decoder: DefId,
}

/// The crate's codec claims, in the order rustc lists the inserted items.
/// With `report`, reports `warrant_wire` where a claim names no one
/// function, names the encoder itself, or a function has two claims of one
/// kind; those claims are left out.
pub fn claims(cx: &LateContext<'_>, report: bool) -> Vec<Claim> {
    let tcx = cx.tcx;
    // For each encoder and claim, the inserted items, in order.
    let mut by_encoder: Vec<(LocalDefId, CodecProperty, Vec<LocalDefId>)> = Vec::new();
    for owner in tcx.hir_crate_items(()).owners() {
        let def_id = owner.def_id;
        let Some(property) = inserted(tcx, def_id) else {
            continue;
        };
        let encoder = tcx.local_parent(tcx.local_parent(def_id));
        if !matches!(tcx.def_kind(encoder), DefKind::Fn | DefKind::AssocFn) {
            continue;
        }
        match by_encoder
            .iter_mut()
            .find(|(known, kind, _)| *known == encoder && *kind == property)
        {
            Some((.., items)) => items.push(def_id),
            None => by_encoder.push((encoder, property, vec![def_id])),
        }
    }
    let mut claims = Vec::new();
    for (encoder, property, items) in by_encoder {
        let emit = |span: Span, message: String, notes: Vec<String>, helps: Vec<String>| {
            if report {
                emit(cx, encoder, span, message, notes, helps);
            }
        };
        if items.len() > 1 {
            let name = snapshot::snapshot_path(tcx, encoder.to_def_id());
            emit(
                tcx.def_span(encoder),
                format!("`{name}` has {} `{property}(...)` claims", items.len()),
                vec![format!(
                    "a `{property}(...)` claim names the one decoder that reads what the \
                     function writes"
                )],
                vec![format!(
                    "keep one `{property}(PATH)` claim, in one `#[warrant(...)]` attribute"
                )],
            );
            continue;
        }
        let Some((decoder, span)) = named(tcx, items[0]) else {
            continue;
        };
        let written = tcx
            .sess
            .source_map()
            .span_to_snippet(span)
            .unwrap_or_else(|_| "the decoder".to_owned());
        let decoder = match decoder {
            Named::Function(decoder) => decoder,
            Named::Other => {
                emit(
                    span,
                    format!("`{written}` is not a function"),
                    vec![format!(
                        "a `{property}(...)` claim names the decoder: the function that reads \
                         what this one writes"
                    )],
                    vec![format!(
                        "name a function or a method, e.g. `{property}(decode_frame)`"
                    )],
                );
                continue;
            }
            Named::TraitMethod => {
                emit(
                    span,
                    format!("`{written}` is a trait method with no one impl here"),
                    vec![
                        "which impl's method decodes depends on a type the claim does not name"
                            .to_owned(),
                    ],
                    vec![format!(
                        "name the impl's method, e.g. `{property}(<Frame as Decode>::decode)`"
                    )],
                );
                continue;
            }
        };
        if decoder == encoder.to_def_id() {
            emit(
                span,
                format!("`{written}` is this function itself"),
                vec![format!(
                    "a `{property}(...)` claim is about two functions: this encoder, and the \
                     decoder that reads what it writes"
                )],
                vec!["name the function that reads what this one writes".to_owned()],
            );
            continue;
        }
        claims.push(Claim {
            encoder,
            property,
            decoder,
        });
    }
    claims
}

/// The facts' record of `claim`.
pub fn record(tcx: TyCtxt<'_>, claim: &Claim) -> CodecClaim {
    CodecClaim {
        encoder: facts::hash(tcx, claim.encoder.to_def_id()),
        property: claim.property,
        encoder_key: key(tcx, claim.encoder.to_def_id()),
        decoder: facts::hash(tcx, claim.decoder),
        decoder_keyed: keyed(tcx, claim.decoder),
        decoder_path: path(tcx, claim.decoder),
    }
}

/// What a codec claim's path names.
enum Named {
    Function(DefId),
    /// A trait method whose impl is not known.
    TraitMethod,
    /// Anything else.
    Other,
}

/// What the inserted item `inserted` names, and where the claim writes it.
/// `None` if its body is not the attribute's. A plain path is named by a
/// `use` item, resolved by name (#107); any other by `let _ = PATH;`.
fn named(tcx: TyCtxt<'_>, inserted: LocalDefId) -> Option<(Named, Span)> {
    let body = tcx.hir_body_owned_by(inserted);
    let ExprKind::Block(block, _) = body.value.kind else {
        return None;
    };
    let [stmt] = block.stmts else {
        return None;
    };
    if let StmtKind::Item(item) = stmt.kind {
        let ItemKind::Use(tree) = tcx.hir_item(item).kind else {
            return None;
        };
        let path = tree.prefix;
        let named = match path.res.value_ns {
            Some(Res::Def(DefKind::Fn, def_id)) => Named::Function(def_id),
            _ => Named::Other,
        };
        return Some((named, path.span));
    }
    let StmtKind::Let(local) = stmt.kind else {
        return None;
    };
    let init = local.init?;
    let ExprKind::Path(ref qpath) = init.kind else {
        return None;
    };
    let typeck = tcx.typeck(inserted);
    let named = match typeck.qpath_res(qpath, init.hir_id) {
        Res::Def(DefKind::Fn, def_id) => Named::Function(def_id),
        Res::Def(DefKind::AssocFn, def_id) => {
            if tcx.trait_of_assoc(def_id).is_some() {
                let args = typeck.node_args(init.hir_id);
                let typing_env = ty::TypingEnv::post_analysis(tcx, inserted);
                match ty::Instance::try_resolve(tcx, typing_env, def_id, args) {
                    Ok(Some(instance)) => match instance.def {
                        ty::InstanceKind::Item(impl_fn) if impl_fn != def_id => {
                            Named::Function(impl_fn)
                        }
                        // A default method the impl does not override: the
                        // trait's own body decodes.
                        ty::InstanceKind::Item(_) => Named::Function(def_id),
                        _ => Named::TraitMethod,
                    },
                    _ => Named::TraitMethod,
                }
            } else {
                Named::Function(def_id)
            }
        }
        _ => Named::Other,
    };
    Some((named, init.span))
}

/// `def_id`'s key in the facts: its crate, and its path printed the same
/// from every crate (`codec::encode_frame`, `<types::Frame as
/// codec::Decode>::decode`), so that the crate that makes a claim, its test
/// harness build and an integration test name a function alike. Its
/// `DefPathHash` is not: a test harness build is another crate to rustc.
pub fn keyed(tcx: TyCtxt<'_>, def_id: DefId) -> Keyed {
    Keyed {
        crate_name: tcx.crate_name(def_id.krate).to_string(),
        key: key(tcx, def_id),
    }
}

/// The path of [`keyed`]: the claims snapshot's path for the function,
/// with each path in it printed from its defining crate, never through a
/// re-export, the local crate's by its name.
pub fn key(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    let printed = with_no_visible_paths!(with_crate_prefix!(snapshot::snapshot_path(tcx, def_id)));
    let local = tcx.crate_name(LOCAL_CRATE);
    let local = local.as_str();
    // `crate::` is a keyword's path, never part of a longer name.
    let mut key = String::with_capacity(printed.len());
    let mut rest = printed.as_str();
    while let Some(index) = rest.find("crate::") {
        let before = &rest[..index];
        let starts = before
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        key.push_str(before);
        key.push_str(if starts { local } else { "crate" });
        key.push_str("::");
        rest = &rest[index + "crate::".len()..];
    }
    key.push_str(rest);
    key
}

/// `def_id`'s path in its crate, as `cargo warrant wire` prints it after
/// the crate's name.
pub fn path(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    if def_id.is_local() {
        return snapshot::snapshot_path(tcx, def_id);
    }
    let crate_name = tcx.crate_name(def_id.krate).to_string();
    let path = with_no_visible_paths!(snapshot::snapshot_path(tcx, def_id));
    path.strip_prefix(&format!("{crate_name}::"))
        .map(str::to_owned)
        .unwrap_or(path)
}

/// Reports `warrant_wire` at `span`, at the level in force at `encoder`.
fn emit(
    cx: &LateContext<'_>,
    encoder: LocalDefId,
    span: Span,
    message: String,
    notes: Vec<String>,
    helps: Vec<String>,
) {
    cx.tcx.emit_node_span_lint(
        WARRANT_WIRE,
        cx.tcx.local_def_id_to_hir_id(encoder),
        span,
        ClaimDiag {
            message,
            span_notes: Vec::new(),
            notes,
            helps,
        },
    );
}
