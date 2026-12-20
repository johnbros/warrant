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
//!
//! An item of another crate outside the standard library can have other
//! names besides its visible path (#87): its defining path, and the paths at
//! which loaded crates re-export it. Only direct dependencies count for the
//! visible path, so a trait `serde` re-exports from `serde_core` is
//! `serde::Deserialize` in a crate that depends on `serde`, and
//! `serde_core::de::Deserialize` in one that only depends on `serde_json`.
//! When the table says nothing about the visible path and something about
//! one of the other names, that name is the item's key (see
//! [`other_name`]).

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock};

use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LOCAL_CRATE};
use rustc_middle::ty::print::{with_no_trimmed_paths, with_no_visible_paths};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::kw;

use crate::config::Config;

/// The configuration whose table chooses between an item's names (see
/// [`other_name`]), set once when the lint is registered.
static CONFIG: OnceLock<Arc<Config>> = OnceLock::new();

/// Sets the configuration keys are chosen against. Called once, when the
/// lint is registered; a second call changes nothing.
pub fn use_config(config: Arc<Config>) {
    let _ = CONFIG.set(config);
}

thread_local! {
    /// For each item a crate the table names re-exports, the paths it is
    /// re-exported at (see [`reexports`]), built when first needed. Only
    /// looked up, never iterated.
    static REEXPORTS: RefCell<Option<HashMap<DefId, Vec<String>>>> = const { RefCell::new(None) };
    /// The name [`other_name`] chose for each item it was asked about.
    static CHOSEN: RefCell<HashMap<DefId, Option<String>>> = RefCell::new(HashMap::new());
}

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

/// The visible path of an item, with no trimming, or the other name the
/// table knows it by ([`other_name`]). Never contains generic arguments for
/// a function, type or trait. An item of the crate being checked, which
/// rustc prints without its crate, is given the crate's name
/// (`app::receipt::Order`), as other crates of the workspace would name it.
fn item_path(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    let path = with_no_trimmed_paths!(tcx.def_path_str(def_id));
    if def_id.is_local() {
        format!("{}::{path}", tcx.crate_name(LOCAL_CRATE))
    } else if is_std(tcx, def_id) {
        path
    } else {
        other_name(tcx, def_id, &path).unwrap_or(path)
    }
}

/// The name to key an item of another crate outside the standard library
/// by, when it is not its visible path `visible` (#87): if the table says
/// nothing about `visible` ([`warrant_core::Table::mentions`]), the first,
/// by number of segments and then alphabetically, of the item's other names
/// that it does say something about. The other names are its defining path
/// (`serde_core::de::Deserialize`) and the paths at which a loaded crate
/// the table names re-exports it (`serde::Deserialize`, `serde::de::Deserialize`,
/// [`reexports`]). `None` to keep `visible`.
///
/// Rustc's visible path only counts the crate's direct dependencies, so it
/// names a trait `serde` re-exports from `serde_core` by `serde_core`'s
/// own path in a crate that depends on `serde_json` and not on `serde`,
/// where entries written for `serde` would otherwise miss it. The
/// standard library needs none of this: `std` is a direct dependency of
/// every crate that uses it, and its re-exports of `core` and `alloc` are
/// the visible paths. The visible path keeps priority, so a table that
/// mentions it decides by it as before, and nothing here depends on the
/// order crates or entries are found in.
fn other_name(tcx: TyCtxt<'_>, def_id: DefId, visible: &str) -> Option<String> {
    let table = &CONFIG.get()?.table;
    if table.mentions(visible) {
        return None;
    }
    if let Some(chosen) = CHOSEN.with_borrow(|chosen| chosen.get(&def_id).cloned()) {
        return chosen;
    }
    let mut names = vec![with_no_trimmed_paths!(with_no_visible_paths!(
        tcx.def_path_str(def_id)
    ))];
    names.extend(reexports(tcx, def_id));
    names.retain(|name| name != visible && table.mentions(name));
    names.sort_by(|a, b| {
        a.matches("::")
            .count()
            .cmp(&b.matches("::").count())
            .then_with(|| a.cmp(b))
    });
    let chosen = names.into_iter().next();
    CHOSEN.with_borrow_mut(|cache| cache.insert(def_id, chosen.clone()));
    chosen
}

/// The paths at which crates the table has entries for re-export `def_id`
/// publicly: `serde::Deserialize` and `serde::de::Deserialize` for
/// `serde_core::de::Deserialize`, which `serde` re-exports itself and
/// through its re-export of the module `serde_core::de`. Each such crate's
/// public modules are walked once, breadth first, with the modules it
/// re-exports from other crates, but not into the standard library, whose
/// items keep their visible paths. Crates the table does not name are not
/// walked: a name in them could not be one the table mentions.
fn reexports(tcx: TyCtxt<'_>, def_id: DefId) -> Vec<String> {
    REEXPORTS.with_borrow_mut(|index| {
        index
            .get_or_insert_with(|| reexport_index(tcx))
            .get(&def_id)
            .cloned()
            .unwrap_or_default()
    })
}

/// The index [`reexports`] reads, built by walking every loaded crate whose
/// name is the first segment of a table entry.
fn reexport_index(tcx: TyCtxt<'_>) -> HashMap<DefId, Vec<String>> {
    let mut index: HashMap<DefId, Vec<String>> = HashMap::new();
    let Some(config) = CONFIG.get() else {
        return index;
    };
    let named: BTreeSet<&str> = config
        .table
        .entries()
        .map(|entry| entry.pattern.krate())
        .collect();
    for &krate in tcx.crates(()) {
        let name = tcx.crate_name(krate);
        let root = krate.as_def_id();
        if !named.contains(name.as_str()) || is_std(tcx, root) {
            continue;
        }
        let mut walked = HashSet::from([root]);
        let mut queue = VecDeque::from([(root, name.to_string())]);
        while let Some((module, path)) = queue.pop_front() {
            for child in tcx.module_children(module) {
                if !child.vis.is_public() || child.ident.name == kw::Underscore {
                    continue;
                }
                let Res::Def(kind, item) = child.res else {
                    continue;
                };
                if item.is_local() || is_std(tcx, item) {
                    continue;
                }
                let path = format!("{path}::{}", child.ident);
                match kind {
                    DefKind::Mod => {
                        if walked.insert(item) {
                            queue.push_back((item, path));
                        }
                    }
                    DefKind::Fn
                    | DefKind::Trait
                    | DefKind::Struct
                    | DefKind::Enum
                    | DefKind::Union
                    | DefKind::ForeignTy => {
                        let paths = index.entry(item).or_default();
                        if !paths.contains(&path) {
                            paths.push(path);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    index
}

/// Whether `def_id` lives in the standard library, whose functions a user
/// can't annotate.
pub fn is_std(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    matches!(
        tcx.crate_name(def_id.krate).as_str(),
        "std" | "core" | "alloc"
    )
}
