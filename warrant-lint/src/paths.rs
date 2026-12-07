//! The paths claims tables are keyed by.
//!
//! A table key has to be something a user can write down, and has to come
//! out the same however the function was reached. So it is built from the
//! callee's `DefId`, not from the call's text:
//!
//! - A free function or a type is named by rustc's *visible* path: the
//!   shortest public path from a direct dependency. That is the path users
//!   write (`std::vec::Vec`, `std::iter::Iterator`), even though those items
//!   are defined in `alloc` and `core` (`alloc::vec::Vec`,
//!   `core::iter::traits::iterator::Iterator`).
//! - A method in an inherent `impl` is named after the type, with no generic
//!   arguments: `std::vec::Vec::push`, not `std::vec::Vec::<T, A>::push`.
//!   Methods on primitive types use the type's name: `str::trim`,
//!   `slice::iter`, `u32::checked_add`.
//! - A trait method is named after the trait: `std::clone::Clone::clone`.
//!   Method calls on a concrete type resolve to the trait's method, never to
//!   the impl, so this is what the lint sees for `x.clone()`.
//!
//! - A function of the crate being checked is named with the crate's name
//!   first (`app::receipt::Order::label`). Table entries apply to one only
//!   if a macro from another crate generated it (see `generated_elsewhere`
//!   in `lib.rs`).
//!
//! Visible paths depend on the crate being checked in two ways worth knowing:
//! in a `#![no_std]` crate, items print as `core::...`/`alloc::...`, and a
//! direct dependency that re-exports a std item at a shorter path wins. In
//! both cases the help on `warrant_unknown_callee` shows the path to use.

use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LOCAL_CRATE};
use rustc_middle::ty::print::with_no_trimmed_paths;
use rustc_middle::ty::{self, Ty, TyCtxt};

/// The table key for a function, or `None` if it has no path a user could
/// write (a method in an `impl` on a reference or tuple type, say).
pub fn function_path(tcx: TyCtxt<'_>, def_id: DefId) -> Option<String> {
    if tcx.def_kind(def_id) == DefKind::AssocFn {
        let parent = tcx.parent(def_id);
        let name = tcx.item_name(def_id);
        let base = match tcx.def_kind(parent) {
            DefKind::Trait => item_path(tcx, parent),
            DefKind::Impl { of_trait: true } => item_path(tcx, tcx.impl_trait_id(parent)),
            DefKind::Impl { of_trait: false } => {
                let self_ty = tcx
                    .type_of(parent)
                    .instantiate_identity()
                    .skip_normalization();
                match self_ty.kind() {
                    // `impl dyn Any { fn downcast_ref(..) }` reads best as
                    // the trait's.
                    ty::Dynamic(predicates, ..) => item_path(tcx, predicates.principal_def_id()?),
                    _ => type_path(tcx, self_ty)?,
                }
            }
            _ => return Some(item_path(tcx, def_id)),
        };
        return Some(format!("{base}::{name}"));
    }
    Some(item_path(tcx, def_id))
}

/// The path of a type that methods can be named under: an ADT's visible
/// path, or a primitive's name. `None` for anything else.
pub fn type_path(tcx: TyCtxt<'_>, ty: Ty<'_>) -> Option<String> {
    let name = match ty.kind() {
        ty::Adt(adt, _) => return Some(item_path(tcx, adt.did())),
        ty::Foreign(def_id) => return Some(item_path(tcx, *def_id)),
        ty::Bool => "bool",
        ty::Char => "char",
        ty::Str => "str",
        ty::Slice(_) => "slice",
        ty::Array(..) => "array",
        ty::RawPtr(..) => "pointer",
        ty::FnPtr(..) => "fn",
        ty::Int(int) => int.name_str(),
        ty::Uint(uint) => uint.name_str(),
        ty::Float(float) => float.name_str(),
        _ => return None,
    };
    Some(name.to_owned())
}

/// Whether `ty` is defined outside the crate being checked. Primitives are.
pub fn is_foreign_type(ty: Ty<'_>) -> bool {
    match ty.kind() {
        ty::Adt(adt, _) => !adt.did().is_local(),
        ty::Foreign(def_id) => !def_id.is_local(),
        _ => true,
    }
}

/// The visible path of an item, with no trimming. Never contains generic
/// arguments for a function, type or trait. An item of the crate being
/// checked, which rustc prints without its crate, is given the crate's name
/// (`app::receipt::Order`), as other crates of the workspace would name it.
fn item_path(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    let path = with_no_trimmed_paths!(tcx.def_path_str(def_id));
    if def_id.is_local() {
        format!("{}::{path}", tcx.crate_name(LOCAL_CRATE))
    } else {
        path
    }
}

/// Whether `def_id` lives in the standard library, whose functions a user
/// can't annotate.
pub fn is_std(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    matches!(
        tcx.crate_name(def_id.krate).as_str(),
        "std" | "core" | "alloc"
    )
}
