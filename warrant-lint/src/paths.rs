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

/// The impl key (#78) of method `method` in the impl `trait_ref` selects,
/// `<std::process::Stdio as std::convert::From<std::fs::File>>::from`: the
/// type called on named as in its other keys (without references and
/// generic arguments), the trait by its visible path, and the trait's
/// generic arguments after `Self` written out in full ([`full_type`]).
/// `None` if the trait has no generic arguments (the type's key names the
/// impl already), if the type is the crate's own, or if an argument can't
/// be written out.
pub fn impl_key<'tcx>(
    tcx: TyCtxt<'tcx>,
    trait_ref: ty::TraitRef<'tcx>,
    method: &str,
) -> Option<String> {
    let self_ty = trait_ref.self_ty().peel_refs();
    if !is_foreign_type(self_ty) {
        return None;
    }
    let ty = type_path(tcx, self_ty)?;
    let mut args = Vec::new();
    for arg in trait_ref.args.iter().skip(1) {
        match arg.kind() {
            ty::GenericArgKind::Lifetime(_) => {}
            ty::GenericArgKind::Type(arg) => args.push(full_type(tcx, arg)?),
            ty::GenericArgKind::Const(_) => return None,
        }
    }
    if args.is_empty() {
        return None;
    }
    Some(warrant_core::impl_key(
        &ty,
        &item_path(tcx, trait_ref.def_id),
        &args,
        method,
    ))
}

/// A type written out in full, as an impl key's trait arguments are
/// (`warrant_core::impl_key`): an ADT's or foreign type's visible path with
/// its generic arguments (lifetimes and arguments left at their defaults
/// left out, `std::vec::Vec<u8>`), a primitive's name, `&T`, `&mut T`,
/// `[T]` and tuples. `None` for anything else (a type parameter, `dyn`, a
/// pointer, an array, a closure), which has no impl key.
pub fn full_type<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<String> {
    let text = match *ty.kind() {
        ty::Adt(adt, args) => {
            let path = item_path(tcx, adt.did());
            let mut written = Vec::new();
            for arg in tcx.generics_of(adt.did()).own_args_no_defaults(tcx, args) {
                match arg.kind() {
                    ty::GenericArgKind::Lifetime(_) => {}
                    ty::GenericArgKind::Type(arg) => written.push(full_type(tcx, arg)?),
                    ty::GenericArgKind::Const(_) => return None,
                }
            }
            if written.is_empty() {
                path
            } else {
                format!("{path}<{}>", written.join(", "))
            }
        }
        ty::Foreign(def_id) => item_path(tcx, def_id),
        ty::Bool | ty::Char | ty::Str | ty::Int(_) | ty::Uint(_) | ty::Float(_) => {
            type_path(tcx, ty)?
        }
        ty::Ref(_, inner, mutability) => {
            format!("&{}{}", mutability.prefix_str(), full_type(tcx, inner)?)
        }
        ty::Slice(inner) => format!("[{}]", full_type(tcx, inner)?),
        ty::Tuple(items) => {
            let items: Vec<String> = items
                .iter()
                .map(|item| full_type(tcx, item))
                .collect::<Option<_>>()?;
            match items.as_slice() {
                [one] => format!("({one},)"),
                _ => format!("({})", items.join(", ")),
            }
        }
        _ => return None,
    };
    Some(text)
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
