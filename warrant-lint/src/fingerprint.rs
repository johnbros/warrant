//! Collects what fingerprints are computed from (M3c-1, provisional;
//! `docs/DESIGN.md`, *Fingerprints*): for every item of the crate a
//! fingerprint covers, its own digest, what it reaches in the workspace,
//! and its ends outside the crate, written to the facts as `item`, `uses`
//! and `end` records (facts v8). The digest and the closure are
//! `warrant-core`'s [`warrant_core::fingerprint`], which never involves
//! rustc; this module only reads the item's text and resolves what it
//! refers to.
//!
//! What an item refers to is noted while the lint pass walks the crate,
//! which it does anyway: every resolved path ([`Reach::note_path`]) and
//! every expression ([`Reach::note_expr`]) is charged to the HIR owner it
//! is in, when that owner is an item a fingerprint covers. That is the only
//! work done per expression, besides one lookup of the generic callee's
//! bounds where a call passes a type of the workspace; the texts, digests
//! and types of bodies are read once, at the end ([`records`]).
//!
//! - *Paths*: what a path names, a variant counting as its enum and a
//!   constructor as its type: functions, types, aliases, constants,
//!   statics, macros. `Self` counts as the impl's type.
//! - *Calls*: the function or method called, and the impl method that runs
//!   where instance resolution can say (as the effects check resolves it).
//!   A trait method that resolves to no one function (`dyn Trait`, a
//!   generic parameter) is an open end; so is a call through a function
//!   value. A trait's associated constant read through a type is resolved
//!   to the impl's the same way. A function named as a value is resolved
//!   as a call to it is (#103).
//! - *Open ends reach impls*: at a trait of the workspace, every impl of
//!   the method in this crate (the closure joins other crates' through
//!   their `impl` records). At a trait outside it (std's `Write`, `From`,
//!   `Iterator`; #103), every impl of the trait for a workspace type this
//!   crate can see, its own and its workspace dependencies', whose trait
//!   arguments may match (`From<Raw>` rules out `From<u8>`): the impl's
//!   own method, or, where the trait's default body runs (std's code, not
//!   seen), every method of the impl.
//! - *Generic callees*: a call that passes a type of the workspace to
//!   generic code reaches the trait impls the callee's bounds select for
//!   it, followed through the bounds of the impls they select, all of their
//!   methods (a generic callee is assumed to call any of them, as the
//!   effects check assumes); and a conversion of one to `dyn Trait`
//!   reaches its impl of the trait, which calls through the `dyn` may run.
//!   Where the callee is outside the workspace (std's `Into::into`,
//!   `io::copy`), a bound its arguments leave on a generic parameter of the
//!   caller, or meet with a `dyn` value, runs code no one function names:
//!   an open end at the trait, reaching the impls a trait method's open end
//!   does, every method of each (#103); a function-trait bound so left is
//!   a call through a function value. Where the callee is in the
//!   workspace, its own body's open ends say that, and the impls of traits
//!   outside the workspace the bounds select are *given* (facts v13): the
//!   generic code they are handed to may be in a crate that can't see them,
//!   so the closure follows them from an open end at the trait. A
//!   conversion to `dyn` gives them too.
//! - *Implicit dereferences* through `Deref` impls.
//! - *Types of bodies*: every type of the workspace in a body's expressions
//!   and patterns, so a type built or read without being named is reached.
//!   A type outside the workspace found only this way is not an end: the
//!   code that produced it is.
//! - *Macros*: every macro whose expansion produced a reference, local ones
//!   as items reached, others as ends; an item a macro generated has the
//!   text of the invocation, and reaches the macro.
//! - *Destructors*: a type of the crate reaches its `Drop` impl.
//!
//! A reference is *written* when it appears in the item's own tokens or in
//! a local `macro_rules!` macro's, and *expanded* when a macro from another
//! crate or a desugaring produced it (std's derives, `format_args!`, `?`,
//! `for`). Only the crate's items, and those of other workspace members,
//! are reached by hash (`uses`, or the facts' `call` edges); anything
//! outside the crate is also an end, by crate and path, so the crate's
//! facts alone give a closure in the crate scope.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rustc_hir::def::{CtorOf, DefKind, Res};
use rustc_hir::def_id::{CrateNum, DefId, LocalDefId};
use rustc_hir::{Expr, ExprKind, HirId, Path, QPath};
use rustc_lint::LateContext;
use rustc_middle::traits::{BuiltinImplSource, ImplSource};
use rustc_middle::ty::adjustment::{Adjust, PointerCoercion};
use rustc_middle::ty::fast_reject::DeepRejectCtxt;
use rustc_middle::ty::print::with_no_visible_paths;
use rustc_middle::ty::{self, GenericArgsRef, Ty, TyCtxt, TypeVisitableExt, Upcast};
use rustc_span::{ExpnKind, MacroKind, Span};
use warrant_core::fingerprint::{
    End, EndKind, Item, Kind, Lexed, NO_CRATE, item_digest, read_item,
};

use crate::{CallKind, call_of, is_trait_method, overloaded_derefs, snapshot, unsize_coercion};

/// What an item refers to, as noted.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Target {
    /// An item, of this crate or another, and how it was reached (open
    /// for a trait method that resolves to no one function).
    Def(DefId, EndKind),
    /// A call through a function value of this type (as printed), which
    /// names no function.
    Value(String),
}

/// What the crate's items refer to, noted during the lint pass. Only
/// looked up and added to while noting; sorted when written.
#[derive(Default)]
pub struct Reach {
    /// For each item a fingerprint covers, what it refers to.
    refs: RefCell<HashMap<LocalDefId, HashSet<Target>>>,
    /// For each item, the macro expansions already walked.
    expansions: RefCell<HashSet<(LocalDefId, rustc_span::ExpnId)>>,
    /// Whether the crate gets facts at all (not a test harness build or a
    /// build script), worked out when first asked.
    active: OnceCell<bool>,
    /// For each crate, whether it is the workspace's.
    workspace_crates: RefCell<HashMap<CrateNum, bool>>,
    /// The items `#[warrant(wire(...))]` inserted (M4a), which no
    /// fingerprint covers, found when first asked.
    wire_items: OnceCell<HashSet<LocalDefId>>,
    /// For each trait outside the workspace an open end reached, its impls
    /// for workspace types this crate can see, found when first asked.
    impls: RefCell<HashMap<DefId, Vec<DefId>>>,
    /// `(impl method, trait)`: the methods of impls of traits outside the
    /// workspace, for workspace types, that a call hands to generic code of
    /// the workspace or a conversion to `dyn` makes callable (#103).
    given: RefCell<HashSet<(DefId, DefId)>>,
    /// `(item, trait)`: the traits outside the workspace whose blanket
    /// impls an item's open ends were followed into (see
    /// [`Reach::forward`]).
    forwarded: RefCell<HashSet<(LocalDefId, DefId)>>,
    /// For each function whose open ends at a generic parameter may be
    /// resolved at its callers (see [`resolvable`], #108), what its
    /// expressions that involve its generic parameters noted, kept apart
    /// until every use of it in the crate is known.
    deferred: RefCell<HashMap<LocalDefId, Deferred>>,
    /// The function whose [`Deferred`] noting goes to, while one of its
    /// expressions that involve its generic parameters is noted.
    deferring: Cell<Option<LocalDefId>>,
    /// For each function, whether it is [`resolvable`], worked out when
    /// first asked.
    resolvable: RefCell<HashMap<LocalDefId, bool>>,
}

/// What a [`resolvable`] function's expressions that involve its generic
/// parameters noted with those parameters unknown (#108). Where every use
/// of the function in the crate has concrete type arguments, the
/// expressions are noted again once per use, with its arguments, and this
/// is dropped; otherwise it is what the function reaches, as before.
#[derive(Default)]
struct Deferred {
    /// What they refer to, open ends included.
    refs: HashSet<Target>,
    /// The macro expansions walked for them (see [`Reach::macros`]).
    expansions: HashSet<rustc_span::ExpnId>,
    /// The traits whose blanket impls their open ends were followed into
    /// (see [`Reach::forward`]).
    forwarded: HashSet<DefId>,
    /// The expressions, in the order the walk met them.
    exprs: Vec<HirId>,
}

/// std's collections whose behaviour comes from impls of one of their type
/// arguments (#109), by diagnostic item: which type argument, and the
/// traits whose impls for it decide what the collection does. Iterating a
/// `BTreeMap` calls no `Ord`, but the order it yields is its key type's
/// `Ord`, fixed by whoever inserted; so a function naming one of these
/// types, in its signature or its body, reaches the impls of these traits
/// for a type of the workspace in that argument, and a generic parameter
/// there is an open end at each trait. The last column names the types of
/// the collection's module that yield or hold its elements in the order it
/// keeps (its iterators, ranges, set operations, entries), whose same type
/// argument decides the same way: a function handed `btree_map::Keys<'_,
/// Key, V>` reads keys in `Key`'s order as one handed the map does. Data,
/// extended as needed.
const ELEMENT_IMPLS: &[(&str, usize, &[&str], &[&str])] = &[
    (
        "BTreeMap",
        0,
        &["Ord", "PartialOrd", "PartialEq", "Eq"],
        &[
            "Entry",
            "ExtractIf",
            "IntoIter",
            "IntoKeys",
            "IntoValues",
            "Iter",
            "IterMut",
            "Keys",
            "OccupiedEntry",
            "Range",
            "RangeMut",
            "VacantEntry",
            "Values",
            "ValuesMut",
        ],
    ),
    (
        "BTreeSet",
        0,
        &["Ord", "PartialOrd", "PartialEq", "Eq"],
        &[
            "Difference",
            "ExtractIf",
            "Intersection",
            "IntoIter",
            "Iter",
            "Range",
            "SymmetricDifference",
            "Union",
        ],
    ),
    (
        "BinaryHeap",
        0,
        &["Ord", "PartialOrd", "PartialEq", "Eq"],
        &[
            "Drain",
            "DrainSorted",
            "IntoIter",
            "IntoIterSorted",
            "Iter",
            "PeekMut",
        ],
    ),
    (
        "HashMap",
        0,
        &["Hash", "PartialEq", "Eq"],
        &[
            "Drain",
            "Entry",
            "ExtractIf",
            "IntoIter",
            "IntoKeys",
            "IntoValues",
            "Iter",
            "IterMut",
            "Keys",
            "OccupiedEntry",
            "VacantEntry",
            "Values",
            "ValuesMut",
        ],
    ),
    (
        "HashSet",
        0,
        &["Hash", "PartialEq", "Eq"],
        &[
            "Difference",
            "Drain",
            "ExtractIf",
            "Intersection",
            "IntoIter",
            "Iter",
            "SymmetricDifference",
            "Union",
        ],
    ),
];

/// Whether `def_id` is a function whose open ends at its generic parameters
/// may be resolved at its callers, as monomorphisation would (#108): a
/// free function or inherent method of the crate, generic over a type or
/// a constant, that no other crate can reach or call by name. Whether
/// every use of it has concrete type arguments is found later (see
/// [`uses`]).
fn resolvable(tcx: TyCtxt<'_>, def_id: LocalDefId) -> bool {
    match tcx.def_kind(def_id) {
        DefKind::Fn => {}
        DefKind::AssocFn
            if tcx.def_kind(tcx.local_parent(def_id)) == (DefKind::Impl { of_trait: false }) => {}
        _ => return false,
    }
    tcx.generics_of(def_id).requires_monomorphization(tcx)
        && !tcx.effective_visibilities(()).is_reachable(def_id)
        && !tcx.codegen_fn_attrs(def_id).contains_extern_indicator()
}

/// Every use, in the crate, of each function of `wanted`: the generic
/// arguments of each call or mention as a value, in the order the bodies
/// are met, each once; `None` for a function used once with arguments
/// that are not all known (a generic parameter of the user's).
fn uses<'tcx>(
    tcx: TyCtxt<'tcx>,
    wanted: &HashSet<LocalDefId>,
) -> HashMap<LocalDefId, Option<Vec<GenericArgsRef<'tcx>>>> {
    let mut found: HashMap<LocalDefId, Option<Vec<GenericArgsRef<'tcx>>>> = HashMap::new();
    let mut record = |def_id: DefId, args: GenericArgsRef<'tcx>| {
        let Some(local) = def_id.as_local().filter(|local| wanted.contains(local)) else {
            return;
        };
        let args = tcx.erase_and_anonymize_regions(args);
        let entry = found.entry(local).or_insert_with(|| Some(Vec::new()));
        if args.has_param()
            || args.has_infer()
            || args.references_error()
            || args.has_escaping_bound_vars()
        {
            *entry = None;
        } else if let Some(list) = entry
            && !list.contains(&args)
        {
            list.push(args);
        }
    };
    for owner in tcx.hir_body_owners() {
        if tcx.typeck_root_def_id_local(owner) != owner {
            continue;
        }
        let typeck = tcx.typeck(owner);
        // A function named, called or not, has a function item type there,
        // which may also sit inside another type.
        for (_, ty) in typeck.node_types().items_in_stable_order() {
            for ty in ty.walk().filter_map(|arg| arg.as_type()) {
                if let ty::FnDef(def_id, args) = *ty.kind() {
                    record(def_id, args.skip_binder());
                }
            }
        }
        // A method call names its method only here.
        for (local_id, res) in typeck.type_dependent_defs().items_in_stable_order() {
            if let Ok((DefKind::AssocFn | DefKind::Fn, def_id)) = *res {
                let hir_id = HirId {
                    owner: typeck.hir_owner,
                    local_id,
                };
                record(def_id, typeck.node_args(hir_id));
            }
        }
    }
    found
}

/// Whether `ty` holds a function pointer: a function value whose function
/// is not known from its type (#104).
fn mentions_fn_ptr(ty: Ty<'_>) -> bool {
    ty.walk()
        .filter_map(|arg| arg.as_type())
        .any(|ty| matches!(ty.kind(), ty::FnPtr(..)))
}

/// Whether a call with arguments `args` hands over a function pointer whose
/// function is not known (#104): an argument whose type holds one, other
/// than a function item or closure converted to one right there
/// (`LazyLock::new(|| ..)`, `map(mask as fn(u8) -> u8)`), whose code is
/// reached as a function named as a value, or as the caller's own. `ty_in`
/// instantiates a type read from the body (see [`Reach::note_expr_with`]).
fn unknown_fn_ptrs<'tcx>(
    cx: &LateContext<'tcx>,
    args: &[&'tcx Expr<'tcx>],
    ty_in: &dyn Fn(Ty<'tcx>) -> Ty<'tcx>,
) -> bool {
    let typeck = cx.typeck_results();
    args.iter().any(|arg| {
        if !mentions_fn_ptr(ty_in(typeck.expr_ty_adjusted(arg))) {
            return false;
        }
        let converted = typeck.expr_adjustments(arg).iter().any(|adjustment| {
            matches!(
                adjustment.kind,
                Adjust::Pointer(
                    PointerCoercion::ReifyFnPointer(_) | PointerCoercion::ClosureFnPointer(_)
                )
            )
        });
        let cast = matches!(arg.kind, ExprKind::Cast(inner, _)
            if matches!(typeck.expr_ty(inner).kind(), ty::FnDef(..) | ty::Closure(..)));
        !(converted || cast)
    })
}

/// Whether what [`Reach::note_expr`] reads for `expr`, in the body of
/// `caller`, mentions a generic parameter: its generic arguments, its type
/// and adjustments, or those of the call it is.
fn involves_params<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>, caller: DefId) -> bool {
    let tcx = cx.tcx;
    let typeck = cx.typeck_results();
    let param = |ty: Ty<'tcx>| tcx.erase_and_anonymize_regions(ty).has_param();
    tcx.erase_and_anonymize_regions(typeck.node_args(expr.hir_id))
        .has_param()
        || param(typeck.expr_ty(expr))
        || typeck
            .expr_adjustments(expr)
            .iter()
            .any(|adjustment| param(adjustment.target))
        || match call_of(cx, expr, caller) {
            Some(CallKind::Direct(call)) => tcx.erase_and_anonymize_regions(call.args).has_param(),
            Some(CallKind::Value(ty, _)) => param(ty),
            None => false,
        }
}

/// [`ELEMENT_IMPLS`], resolved: each collection type, and each public type
/// of its module the table names, with the index of the type argument
/// that decides, and the traits. A name std does not have here is left
/// out.
fn element_impls(tcx: TyCtxt<'_>) -> Vec<(DefId, usize, Vec<DefId>)> {
    let item = |name: &str| tcx.get_diagnostic_item(rustc_span::Symbol::intern(name));
    let mut rows = Vec::new();
    for (collection, index, traits, related) in ELEMENT_IMPLS {
        let Some(collection) = item(collection) else {
            continue;
        };
        let traits: Vec<DefId> = traits.iter().filter_map(|name| item(name)).collect();
        rows.push((collection, *index, traits.clone()));
        let module = tcx.parent(collection);
        for child in tcx.module_children(module) {
            if !child.vis.is_public() || !related.contains(&child.ident.as_str()) {
                continue;
            }
            if let Res::Def(DefKind::Struct | DefKind::Enum, def_id) = child.res {
                rows.push((def_id, *index, traits.clone()));
            }
        }
    }
    rows
}

/// How [`Reach::select`] treats what it can't select an impl for.
#[derive(Clone, Copy)]
struct Selecting {
    /// The callee is outside the workspace, so its code is not seen: a bound
    /// left on a generic parameter of the caller, or met with a `dyn` value,
    /// is an open end at its trait.
    open: bool,
    /// The selected impls of traits outside the workspace are given (see
    /// [`Reach::given`]).
    give: bool,
    /// With `open`, a function pointer met by a function-trait bound is a
    /// call through a function value too: the call hands one over whose
    /// function is not known (see [`unknown_fn_ptrs`], #104).
    fn_ptrs: bool,
}

/// Whether `trait_id` is `FnPtr`, which only the compiler implements, and
/// only for function pointers: what runs for a bound on it (comparing,
/// hashing or printing the pointer) is no code of the workspace, nor are
/// its supertraits' methods (`Clone`) for it. Other traits only the
/// compiler implements (`Sized`, `Unsize`, `Destruct`) hold for types of
/// the workspace, so they don't count.
fn fn_ptr(tcx: TyCtxt<'_>, trait_id: DefId) -> bool {
    tcx.is_lang_item(trait_id, rustc_attr_ir::LangItem::FnPtrTrait)
}

/// Whether `impl_id` is bounded on [`fn_ptr`], so that it applies to no
/// type of the workspace (`impl<F: FnPtr> PartialEq for F`).
fn builtin_only(tcx: TyCtxt<'_>, impl_id: DefId) -> bool {
    let identity = ty::GenericArgs::identity_for_item(tcx, impl_id);
    tcx.clauses_of(impl_id)
        .instantiate(tcx, identity)
        .clauses
        .into_iter()
        .any(|clause| {
            clause
                .skip_normalization()
                .as_trait_clause()
                .is_some_and(|predicate| fn_ptr(tcx, predicate.def_id()))
        })
}

/// Whether `ty` mentions a generic parameter other than inside a closure,
/// a coroutine or a function item, whose code is the caller's own body or
/// a function it names.
fn mentions_param(ty: Ty<'_>) -> bool {
    let mut walk = ty.walk();
    while let Some(arg) = walk.next() {
        if let Some(ty) = arg.as_type() {
            match ty.kind() {
                ty::Param(_) => return true,
                ty::Closure(..)
                | ty::CoroutineClosure(..)
                | ty::Coroutine(..)
                | ty::CoroutineWitness(..)
                | ty::FnDef(..) => walk.skip_current_subtree(),
                _ => {}
            }
        }
    }
    false
}

/// Whether `ty` mentions a `dyn` type.
fn mentions_dyn(ty: Ty<'_>) -> bool {
    ty.walk()
        .filter_map(|arg| arg.as_type())
        .any(|ty| matches!(ty.kind(), ty::Dynamic(..)))
}

/// The kind of item `def_id` is, if a fingerprint covers it.
fn item_kind(tcx: TyCtxt<'_>, def_id: DefId) -> Option<Kind> {
    Some(match tcx.def_kind(def_id) {
        DefKind::Fn | DefKind::AssocFn => Kind::Fn,
        DefKind::Struct
        | DefKind::Enum
        | DefKind::Union
        | DefKind::TyAlias
        | DefKind::AssocTy
        | DefKind::ForeignTy => Kind::Type,
        DefKind::Const { .. } | DefKind::AssocConst { .. } => Kind::Const,
        DefKind::Static { .. } => Kind::Static,
        DefKind::Macro(_) => Kind::Macro,
        _ => return None,
    })
}

/// What a reference to `def_id` reaches: the item itself, a variant's enum,
/// a constructor's type; `None` for what no fingerprint covers (modules,
/// traits, parameters, fields).
fn target_of(tcx: TyCtxt<'_>, def_id: DefId) -> Option<DefId> {
    let def_id = match tcx.def_kind(def_id) {
        DefKind::Ctor(CtorOf::Struct, _) | DefKind::Variant => tcx.parent(def_id),
        DefKind::Ctor(CtorOf::Variant, _) => tcx.parent(tcx.parent(def_id)),
        _ => def_id,
    };
    item_kind(tcx, def_id).map(|_| def_id)
}

/// Whether `span` is in the item's own tokens, or in a local
/// `macro_rules!` macro's (followed back to where it is called): a
/// reference there is written.
fn written(span: Span) -> bool {
    let mut span = span;
    while span.from_expansion() {
        let data = span.ctxt().outer_expn_data();
        match data.kind {
            ExpnKind::Macro(MacroKind::Bang, _)
                if data.macro_def_id.is_some_and(|def_id| def_id.is_local()) =>
            {
                span = data.call_site;
            }
            _ => return false,
        }
    }
    true
}

/// How a reference at `span` reaches what it names.
fn how(span: Span) -> EndKind {
    if written(span) {
        EndKind::Written
    } else {
        EndKind::Expanded
    }
}

/// How the impl method a call resolves to was found.
enum Resolved<'tcx> {
    /// The function that runs, possibly the trait method's default body,
    /// with its generic arguments.
    Item(DefId, GenericArgsRef<'tcx>),
    /// No one function: `dyn Trait`, or a type not known here.
    Open,
    /// Not a trait method, or an impl the compiler builds itself.
    Other,
}

impl Reach {
    /// Whether this compilation writes facts (see `snapshot::collect`).
    fn active(&self, tcx: TyCtxt<'_>) -> bool {
        *self.active.get_or_init(|| {
            !tcx.sess.opts.test
                && !tcx
                    .crate_name(rustc_hir::def_id::LOCAL_CRATE)
                    .as_str()
                    .starts_with("build_script_")
        })
    }

    /// The item a fingerprint covers that `hir_id` is in, if any.
    fn owner(&self, tcx: TyCtxt<'_>, hir_id: HirId) -> Option<LocalDefId> {
        if !self.active(tcx) {
            return None;
        }
        let owner = hir_id.owner.def_id;
        match item_kind(tcx, owner.to_def_id())? {
            Kind::Const if self.is_wire_item(tcx, owner) => None,
            _ => Some(owner),
        }
    }

    /// Whether `def_id` is an item `#[warrant(wire(...))]` inserted (see
    /// [`crate::wire`]): the claim, not code.
    fn is_wire_item(&self, tcx: TyCtxt<'_>, def_id: LocalDefId) -> bool {
        self.wire_items
            .get_or_init(|| crate::wire::items(tcx))
            .contains(&def_id)
    }

    fn add(&self, owner: LocalDefId, target: Target) {
        if self.deferring.get() == Some(owner) {
            self.deferred
                .borrow_mut()
                .entry(owner)
                .or_default()
                .refs
                .insert(target);
            return;
        }
        self.refs
            .borrow_mut()
            .entry(owner)
            .or_default()
            .insert(target);
    }

    /// Notes a reference from `owner` to `def_id` at `span`, and the macros
    /// whose expansion produced it.
    fn reference(&self, tcx: TyCtxt<'_>, owner: LocalDefId, def_id: DefId, span: Span) {
        self.macros(owner, span);
        if let Some(target) = target_of(tcx, def_id) {
            self.add(owner, Target::Def(target, how(span)));
        }
    }

    /// Notes the macros whose expansion produced `span`, each expansion
    /// once per item: a local macro is reached, another is an end, written
    /// if it is called in the item's own tokens.
    fn macros(&self, owner: LocalDefId, span: Span) {
        let mut span = span;
        while span.from_expansion() {
            let expn = span.ctxt().outer_expn();
            let fresh = if self.deferring.get() == Some(owner) {
                self.deferred
                    .borrow_mut()
                    .entry(owner)
                    .or_default()
                    .expansions
                    .insert(expn)
            } else {
                self.expansions.borrow_mut().insert((owner, expn))
            };
            if !fresh {
                return;
            }
            let data = expn.expn_data();
            if let Some(def_id) = data.macro_def_id {
                self.add(owner, Target::Def(def_id, how(data.call_site)));
            }
            span = data.call_site;
        }
    }

    /// Notes what a path names (in a signature, a type, a pattern or an
    /// expression), for the item it is in.
    pub fn note_path(&self, cx: &LateContext<'_>, path: &Path<'_>, hir_id: HirId) {
        let tcx = cx.tcx;
        let Some(owner) = self.owner(tcx, hir_id) else {
            return;
        };
        match path.res {
            Res::Def(_, def_id) => self.reference(tcx, owner, def_id, path.span),
            Res::SelfTyAlias { alias_to, .. } | Res::SelfCtor(alias_to) => {
                self.macros(owner, path.span);
                let self_ty = tcx
                    .type_of(alias_to)
                    .instantiate_identity()
                    .skip_normalization();
                for ty in self_ty.walk().filter_map(|arg| arg.as_type()) {
                    if let ty::Adt(adt, _) = ty.kind() {
                        self.add(owner, Target::Def(adt.did(), how(path.span)));
                    }
                }
            }
            _ => {}
        }
    }

    /// Notes what an expression refers to beyond its paths, for the item it
    /// is in: a path resolved through a type, the function a call runs, an
    /// open end, the impls a generic callee's bounds select, a `Deref` impl
    /// run implicitly. `caller` is the function whose body it is in (its
    /// typeck root). In a [`resolvable`] function, an expression that
    /// involves its generic parameters is noted apart, to be noted again
    /// with each use's arguments once the uses are known (#108).
    pub fn note_expr<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        expr: &'tcx Expr<'tcx>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let Some(owner) = self.owner(tcx, expr.hir_id) else {
            return;
        };
        let deferred = caller == owner.to_def_id()
            && *self
                .resolvable
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| resolvable(tcx, owner))
            && involves_params(cx, expr, caller);
        if !deferred {
            self.note_expr_with(cx, owner, expr, caller, in_workspace, None);
            return;
        }
        self.deferred
            .borrow_mut()
            .entry(owner)
            .or_default()
            .exprs
            .push(expr.hir_id);
        self.deferring.set(Some(owner));
        self.note_expr_with(cx, owner, expr, caller, in_workspace, None);
        self.deferring.set(None);
    }

    /// [`Reach::note_expr`]'s work, for `owner`, with the generic arguments
    /// and types read from the body instantiated with `instance` where
    /// given: the arguments of one use of a [`resolvable`] function.
    #[allow(clippy::too_many_arguments)]
    fn note_expr_with<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        expr: &'tcx Expr<'tcx>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
        instance: Option<GenericArgsRef<'tcx>>,
    ) {
        let tcx = cx.tcx;
        let typeck = cx.typeck_results();
        let args_in = |args: GenericArgsRef<'tcx>| match instance {
            Some(instance) => ty::EarlyBinder::bind(tcx, args)
                .instantiate(tcx, instance)
                .skip_normalization(),
            None => args,
        };
        let ty_in = |ty: Ty<'tcx>| match instance {
            Some(instance) => ty::EarlyBinder::bind(tcx, ty)
                .instantiate(tcx, instance)
                .skip_normalization(),
            None => ty,
        };
        let span = expr.span;
        self.macros(owner, span);
        if let ExprKind::Path(ref qpath) = expr.kind
            && let Res::Def(kind, def_id) = cx.qpath_res(qpath, expr.hir_id)
        {
            if matches!(qpath, QPath::TypeRelative(..)) {
                self.reference(tcx, owner, def_id, span);
            }
            // A trait's constant read through a type: the impl's.
            if matches!(kind, DefKind::AssocConst { .. })
                && tcx.def_kind(tcx.parent(def_id)) == DefKind::Trait
            {
                let args = args_in(typeck.node_args(expr.hir_id));
                self.trait_item(cx, owner, def_id, args, caller, span, in_workspace);
            }
        }
        match call_of(cx, expr, caller) {
            Some(CallKind::Direct(call)) => {
                let fn_ptrs = unknown_fn_ptrs(cx, &call.arg_exprs, &ty_in);
                self.call(
                    cx,
                    owner,
                    call.def_id,
                    args_in(call.args),
                    caller,
                    Some(span),
                    fn_ptrs,
                    in_workspace,
                );
            }
            Some(CallKind::Value(ty, _)) => {
                let ty = ty_in(ty);
                let typing_env = ty::TypingEnv::post_analysis(tcx, caller);
                let ty = if instance.is_some() {
                    tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(ty))
                        .unwrap_or(ty)
                } else {
                    ty
                };
                match *ty.peel_refs().kind() {
                    // A use's function item, called through the parameter.
                    ty::FnDef(def_id, args) if instance.is_some() => {
                        let args = args.skip_binder();
                        self.call(cx, owner, def_id, args, caller, None, true, in_workspace);
                    }
                    // A use's closure: its code is the body it is written
                    // in, reached by the walk of the use's arguments.
                    ty::Closure(..) | ty::CoroutineClosure(..) if instance.is_some() => {}
                    _ => self.add(owner, Target::Value(value_type(tcx, ty))),
                }
            }
            None => {}
        }
        // A function named as a value (`map(T::from)`, `map(encode::<W>)`)
        // runs where it is called, with these arguments: resolved as a call
        // to it is. The callee of a call is the call's.
        if let ExprKind::Path(ref qpath) = expr.kind
            && let Res::Def(DefKind::Fn | DefKind::AssocFn, def_id) =
                cx.qpath_res(qpath, expr.hir_id)
            && !matches!(
                tcx.parent_hir_node(expr.hir_id),
                rustc_hir::Node::Expr(Expr { kind: ExprKind::Call(callee, _), .. })
                    if callee.hir_id == expr.hir_id
            )
        {
            let args = args_in(typeck.node_args(expr.hir_id));
            self.call(
                cx,
                owner,
                def_id,
                args,
                caller,
                Some(span),
                true,
                in_workspace,
            );
        }
        self.coercion(cx, owner, expr, caller, in_workspace, &ty_in);
        for (source, method) in overloaded_derefs(cx, expr) {
            let args = tcx.mk_args(&[ty_in(source).into()]);
            if let Resolved::Item(def_id, _) = self.resolve(cx, method, args, caller)
                && (def_id.is_local() || in_workspace(def_id))
            {
                self.add(owner, Target::Def(def_id, EndKind::Expanded));
            }
        }
    }

    /// Notes a call from `owner` to `def_id` with `args` at `span`, in the
    /// body of `caller`: the function, the impl method that runs or an open
    /// end, and what the callee's bounds reach. With no `span`, the call is
    /// one a use of a [`resolvable`] function makes through its generic
    /// parameter, which no token of the function names: expanded. With
    /// `fn_ptrs`, a function pointer among `args` may point to a function
    /// not known here (see [`unknown_fn_ptrs`]).
    #[allow(clippy::too_many_arguments)]
    fn call<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        caller: DefId,
        span: Option<Span>,
        fn_ptrs: bool,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let note = |def_id: DefId| match span {
            Some(span) => self.reference(tcx, owner, def_id, span),
            None => {
                if let Some(target) = target_of(tcx, def_id) {
                    self.add(owner, Target::Def(target, EndKind::Expanded));
                }
            }
        };
        note(def_id);
        let (runs, args, seen) = match self.resolve(cx, def_id, args, caller) {
            Resolved::Item(runs, runs_args) => {
                let ours = runs.is_local() || in_workspace(runs);
                if runs != def_id && ours {
                    note(runs);
                }
                (runs, runs_args, ours)
            }
            Resolved::Open => {
                self.open(cx, owner, def_id, Some(args), caller, in_workspace);
                // The open end says that unknown code runs here.
                (def_id, args, true)
            }
            Resolved::Other => (def_id, args, def_id.is_local() || in_workspace(def_id)),
        };
        self.bounds(cx, owner, runs, args, caller, in_workspace, seen, fn_ptrs);
    }

    /// The function a call to `def_id` with `args` runs, in the body of
    /// `caller`.
    fn resolve<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        caller: DefId,
    ) -> Resolved<'tcx> {
        let tcx = cx.tcx;
        if !is_trait_method(cx, def_id) {
            return Resolved::Other;
        }
        if args.len() != tcx.generics_of(def_id).count() || args.has_escaping_bound_vars() {
            return Resolved::Open;
        }
        let typing_env = ty::TypingEnv::post_analysis(tcx, caller);
        let Ok(args) =
            tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(args))
        else {
            return Resolved::Open;
        };
        match ty::Instance::try_resolve(tcx, typing_env, def_id, args) {
            Ok(Some(instance)) => match instance.def {
                ty::InstanceKind::Item(item) => Resolved::Item(item, instance.args),
                ty::InstanceKind::Virtual(..) => Resolved::Open,
                _ => Resolved::Other,
            },
            _ => Resolved::Open,
        }
    }

    /// Notes an open end at trait method (or constant) `def_id`, read with
    /// `args` (its trait's arguments first) where known, and the impls the
    /// workspace knows can run there. For a trait of the workspace, the
    /// impls of it in this crate: the closure joins those of other crates
    /// through their `impl` records. For a trait outside the workspace,
    /// whose impls in other crates have no such records, those this crate
    /// can see (see [`Reach::impls_of`]): the impl's own item, or, where
    /// the trait's default body runs, every method of the impl, since that
    /// body is not seen.
    fn open<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        def_id: DefId,
        args: Option<GenericArgsRef<'tcx>>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        self.add(owner, Target::Def(def_id, EndKind::Open));
        let trait_id = tcx.parent(def_id);
        if trait_id.is_local() || self.workspace_crate(trait_id, in_workspace) {
            if let Some(impls) = tcx.all_local_trait_impls(()).get(&trait_id) {
                for impl_id in impls {
                    if let Some(&item) = tcx.impl_item_implementor_ids(*impl_id).get(&def_id) {
                        self.add(owner, Target::Def(item, EndKind::Expanded));
                    }
                }
            }
            return;
        }
        let trait_args = args
            .filter(|args| args.len() >= tcx.generics_of(trait_id).count())
            .map(|args| ty::TraitRef::from_assoc(tcx, trait_id, args).args);
        let method = matches!(tcx.def_kind(def_id), DefKind::AssocFn);
        for impl_id in self.impls_of(tcx, trait_id, in_workspace) {
            if trait_args.is_some_and(|args| !may_apply(tcx, impl_id, args)) {
                continue;
            }
            match tcx.impl_item_implementor_ids(impl_id).get(&def_id) {
                Some(&item) => self.add(owner, Target::Def(item, EndKind::Expanded)),
                None if method => self.methods(tcx, owner, impl_id),
                None => {}
            }
        }
        self.forward(cx, owner, trait_id, trait_args, caller, in_workspace);
    }

    /// Notes an open end at trait `trait_ref`, a bound that code outside
    /// the workspace was given with a type it does not know (#103), and
    /// every method of each impl the workspace knows can run there. For a
    /// trait of the workspace, an open end at each of its methods (see
    /// [`Reach::open`]).
    fn open_trait<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        trait_ref: ty::TraitRef<'tcx>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let trait_id = trait_ref.def_id;
        if trait_id.is_local() || self.workspace_crate(trait_id, in_workspace) {
            for &item in tcx.associated_item_def_ids(trait_id) {
                if tcx.def_kind(item) == DefKind::AssocFn {
                    self.open(cx, owner, item, None, caller, in_workspace);
                }
            }
            return;
        }
        self.add(owner, Target::Def(trait_id, EndKind::Open));
        for impl_id in self.impls_of(tcx, trait_id, in_workspace) {
            if may_apply(tcx, impl_id, trait_ref.args) {
                self.methods(tcx, owner, impl_id);
            }
        }
        self.forward(
            cx,
            owner,
            trait_id,
            Some(trait_ref.args),
            caller,
            in_workspace,
        );
    }

    /// Follows the blanket impls of `trait_id`, a trait outside the
    /// workspace, that may be what runs for it read with `args` (`Self`
    /// first) where known: `impl<T, U: From<T>> Into<U> for T` runs `From`
    /// impls of the workspace. Their bounds, on types not known here, are
    /// open ends at their traits (see [`Reach::select`]). Once per item and
    /// trait, which also ends a cycle of blanket impls.
    fn forward<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        trait_id: DefId,
        args: Option<GenericArgsRef<'tcx>>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let fresh = if self.deferring.get() == Some(owner) {
            self.deferred
                .borrow_mut()
                .entry(owner)
                .or_default()
                .forwarded
                .insert(trait_id)
        } else {
            self.forwarded.borrow_mut().insert((owner, trait_id))
        };
        if !fresh {
            return;
        }
        for &impl_id in tcx.trait_impls_of(trait_id).blanket_impls() {
            if args.is_some_and(|args| !may_apply(tcx, impl_id, args)) {
                continue;
            }
            let Some(impl_ref) = tcx.impl_opt_trait_ref(impl_id) else {
                continue;
            };
            // `impl<F: FnPtr> PartialEq for F` runs no code of the workspace.
            if builtin_only(tcx, impl_id) {
                continue;
            }
            // The impl's parameters the trait's arguments give (`U` is
            // `Wide` for `Into<Wide>`); the others stay unknown.
            let mut given: Vec<ty::GenericArg<'tcx>> =
                ty::GenericArgs::identity_for_item(tcx, impl_id).to_vec();
            if let Some(args) = args {
                let impl_args = impl_ref.instantiate_identity().skip_norm_wip().args;
                for (impl_arg, arg) in impl_args.iter().zip(args.iter()) {
                    if let Some(ty) = impl_arg.as_type()
                        && let ty::Param(param) = ty.kind()
                        && let Some(slot) = given.get_mut(param.index as usize)
                    {
                        *slot = arg;
                    }
                }
            }
            let clauses = tcx
                .clauses_of(impl_id)
                .instantiate(tcx, tcx.mk_args(&given))
                .clauses
                .into_iter()
                .map(|clause| clause.skip_normalization())
                .collect();
            let how = Selecting {
                open: true,
                give: false,
                fn_ptrs: true,
            };
            self.select(cx, owner, clauses, caller, in_workspace, how);
        }
    }

    /// Notes every method of `impl_id` as reached.
    fn methods(&self, tcx: TyCtxt<'_>, owner: LocalDefId, impl_id: DefId) {
        for &item in tcx.associated_item_def_ids(impl_id) {
            if tcx.def_kind(item) == DefKind::AssocFn {
                self.add(owner, Target::Def(item, EndKind::Expanded));
            }
        }
    }

    /// The impls of `trait_id`, a trait outside the workspace, for types of
    /// the workspace that this crate can see: its own, and those of the
    /// workspace crates it depends on. Looked up once per trait.
    fn impls_of(
        &self,
        tcx: TyCtxt<'_>,
        trait_id: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) -> Vec<DefId> {
        if let Some(impls) = self.impls.borrow().get(&trait_id) {
            return impls.clone();
        }
        let impls: Vec<DefId> = tcx
            .all_impls(trait_id)
            .filter(|impl_id| impl_id.is_local() || self.workspace_crate(*impl_id, in_workspace))
            .collect();
        self.impls.borrow_mut().insert(trait_id, impls.clone());
        impls
    }

    /// Notes the impl item a trait's associated item `def_id` read with
    /// `args` (its trait's arguments first) is, or an open end.
    #[allow(clippy::too_many_arguments)]
    fn trait_item<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        caller: DefId,
        span: Span,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let trait_id = tcx.parent(def_id);
        let typing_env = ty::TypingEnv::post_analysis(tcx, caller);
        let selected = (args.len() >= tcx.generics_of(trait_id).count())
            .then(|| ty::TraitRef::from_assoc(tcx, trait_id, args))
            .and_then(|trait_ref| {
                tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(trait_ref))
                    .ok()
            })
            .filter(|trait_ref| !trait_ref.has_param() && !trait_ref.has_escaping_bound_vars())
            .and_then(|trait_ref| {
                match tcx.codegen_select_candidate(typing_env.as_query_input(trait_ref)) {
                    Ok(ImplSource::UserDefined(data)) => Some(data.impl_def_id),
                    _ => None,
                }
            });
        match selected {
            Some(impl_id) => {
                if let Some(&item) = tcx.impl_item_implementor_ids(impl_id).get(&def_id) {
                    self.reference(tcx, owner, item, span);
                }
            }
            None => self.open(cx, owner, def_id, Some(args), caller, in_workspace),
        }
    }

    /// Notes the trait impls of workspace types that the bounds of
    /// `def_id`, called with `args`, select, followed through the bounds of
    /// the impls they select: a generic callee may call any of their
    /// methods. `seen` says whether the callee's code is seen (it is in the
    /// workspace, or the call is already an open end): where it is not, a
    /// bound left on a generic parameter of the caller, or met with a `dyn`
    /// value, is an open end at its trait. Where the callee is in the
    /// workspace, the impls of traits outside it are given (see
    /// [`Reach::given`]). Nothing is looked up unless `args` hold a type of
    /// the workspace, or, for a callee not seen, a generic parameter, a
    /// `dyn` type, or, with `fn_ptrs`, a function pointer (#104).
    #[allow(clippy::too_many_arguments)]
    fn bounds<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
        seen: bool,
        fn_ptrs: bool,
    ) {
        let tcx = cx.tcx;
        let types = || {
            args.iter()
                .flat_map(|arg| arg.walk())
                .filter_map(|arg| arg.as_type())
        };
        let ours = types().any(|ty| self.holds_ours(ty, in_workspace));
        let unknown = !seen
            && types().any(|ty| {
                mentions_param(ty) || mentions_dyn(ty) || (fn_ptrs && mentions_fn_ptr(ty))
            });
        if !(ours || unknown) || args.len() != tcx.generics_of(def_id).count() {
            return;
        }
        let clauses = tcx
            .clauses_of(def_id)
            .instantiate(tcx, args)
            .clauses
            .into_iter()
            .map(|clause| clause.skip_normalization())
            .collect();
        let give = def_id.is_local() || in_workspace(def_id);
        let how = Selecting {
            open: !seen,
            give,
            fn_ptrs,
        };
        self.select(cx, owner, clauses, caller, in_workspace, how);
    }

    /// Whether `ty` is a type of the workspace.
    fn holds_ours(&self, ty: Ty<'_>, in_workspace: &dyn Fn(DefId) -> bool) -> bool {
        matches!(ty.kind(), ty::Adt(adt, _)
            if adt.did().is_local() || self.workspace_crate(adt.did(), in_workspace))
    }

    /// Notes the trait impls of workspace types that a conversion of a value
    /// to `dyn Trait` in `expr` makes callable through the `dyn`: those of
    /// the trait for the type converted.
    fn coercion<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        expr: &'tcx Expr<'tcx>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
        ty_in: &dyn Fn(Ty<'tcx>) -> Ty<'tcx>,
    ) {
        let tcx = cx.tcx;
        let Some((source, target, _)) = unsize_coercion(cx, expr) else {
            return;
        };
        let (source, target) = (ty_in(source), ty_in(target));
        if !source
            .walk()
            .filter_map(|arg| arg.as_type())
            .any(|ty| self.holds_ours(ty, in_workspace))
        {
            return;
        }
        let ty::Dynamic(predicates, ..) = *target.kind() else {
            return;
        };
        let Some(trait_ref) = predicates
            .principal()
            .and_then(|principal| principal.with_self_ty(tcx, source).no_bound_vars())
        else {
            return;
        };
        let clause: ty::Clause<'tcx> = ty::Binder::dummy(trait_ref).upcast(tcx);
        let how = Selecting {
            open: false,
            give: true,
            fn_ptrs: false,
        };
        self.select(cx, owner, vec![clause], caller, in_workspace, how);
    }

    /// Notes the impls of workspace types `clauses` select, and those the
    /// bounds of the impls they select in turn select, with their
    /// supertraits: all of their methods. With `how.open`, a bound on a
    /// generic parameter of the caller, or met by a `dyn` type, is an open
    /// end (see [`Reach::open_trait`]); a function-trait bound so met, a
    /// call through a function value. With `how.give`, the impls of traits
    /// outside the workspace selected are given.
    fn select<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        clauses: Vec<ty::Clause<'tcx>>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
        how: Selecting,
    ) {
        /// How many impls deep to follow bounds, as the effects check does.
        const DEPTH: usize = 8;
        let tcx = cx.tcx;
        let ours = |def_id: DefId| def_id.is_local() || self.workspace_crate(def_id, in_workspace);
        let typing_env = ty::TypingEnv::post_analysis(tcx, caller);
        let mut work: Vec<(ty::Clause<'tcx>, usize)> =
            clauses.into_iter().map(|clause| (clause, 0)).collect();
        let mut seen: Vec<ty::TraitRef<'tcx>> = Vec::new();
        while let Some((clause, depth)) = work.pop() {
            // `F: FnPtr` runs no code of the workspace, nor does its
            // supertrait `Clone` for it.
            if clause
                .as_trait_clause()
                .is_some_and(|predicate| fn_ptr(tcx, predicate.def_id()))
            {
                continue;
            }
            for clause in ty::elaborate::elaborate(tcx, [clause]) {
                let Some(predicate) = clause.as_trait_clause() else {
                    continue;
                };
                let predicate = tcx.instantiate_bound_regions_with_erased(predicate);
                let trait_id = predicate.def_id();
                let fn_trait = tcx.is_fn_trait(trait_id);
                if predicate.polarity != ty::ClausePolarity::Positive
                    || (fn_trait && !how.open)
                    || tcx.trait_is_auto(trait_id)
                    || predicate.trait_ref.has_escaping_bound_vars()
                {
                    continue;
                }
                let Ok(trait_ref) = tcx.try_normalize_erasing_regions(
                    typing_env,
                    ty::Unnormalized::new_wip(predicate.trait_ref),
                ) else {
                    continue;
                };
                if trait_ref.references_error()
                    || trait_ref.has_escaping_bound_vars()
                    || trait_ref.has_opaque_types()
                    || seen.contains(&trait_ref)
                {
                    continue;
                }
                seen.push(trait_ref);
                // What runs for a bound on a generic parameter of the caller,
                // or for a `dyn` value, is not known here.
                let unknown = |object: bool| {
                    if fn_trait {
                        let self_ty = trait_ref.self_ty();
                        if !matches!(
                            self_ty.peel_refs().kind(),
                            ty::Closure(..) | ty::CoroutineClosure(..) | ty::FnDef(..)
                        ) {
                            self.add(owner, Target::Value(value_type(tcx, self_ty)));
                        }
                    } else if object || has_methods(tcx, trait_id) {
                        self.open_trait(cx, owner, trait_ref, caller, in_workspace);
                    }
                };
                if trait_ref.has_param() {
                    if how.open && trait_ref.args.types().any(mentions_param) {
                        unknown(false);
                    }
                    continue;
                }
                // A function pointer handed to code not seen, called
                // through a function-trait bound (`map(f)` with `f: fn(u8)
                // -> u8`): which function runs is not known (#104).
                if fn_trait
                    && how.open
                    && how.fn_ptrs
                    && matches!(trait_ref.self_ty().peel_refs().kind(), ty::FnPtr(..))
                {
                    unknown(false);
                    continue;
                }
                let data = match tcx.codegen_select_candidate(typing_env.as_query_input(trait_ref))
                {
                    Ok(ImplSource::UserDefined(data)) if !fn_trait => data,
                    Ok(ImplSource::Builtin(BuiltinImplSource::Object(_), _)) if how.open => {
                        unknown(true);
                        continue;
                    }
                    _ => continue,
                };
                if ours(data.impl_def_id) {
                    let given = how.give && !ours(trait_id);
                    for &item in tcx.associated_item_def_ids(data.impl_def_id) {
                        if tcx.def_kind(item) == DefKind::AssocFn {
                            self.add(owner, Target::Def(item, EndKind::Expanded));
                            if given {
                                self.given.borrow_mut().insert((item, trait_id));
                            }
                        }
                    }
                }
                if depth < DEPTH {
                    work.extend(
                        tcx.clauses_of(data.impl_def_id)
                            .instantiate(tcx, data.args)
                            .clauses
                            .into_iter()
                            .map(|clause| (clause.skip_normalization(), depth + 1)),
                    );
                }
            }
        }
    }

    /// Notes the impls of `traits` for `ty`, the type argument of a std
    /// collection that decides what it does ([`ELEMENT_IMPLS`], #109), for
    /// `owner`, which names the collection: those of the workspace that are
    /// selected, through std's own impls (a tuple's `Ord` runs its fields'),
    /// all their methods; and, for a generic parameter, an open end at each
    /// trait.
    fn elements<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        ty: Ty<'tcx>,
        traits: &[DefId],
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let clauses = traits
            .iter()
            .map(|&trait_id| {
                // `Self`, and `Rhs` where the trait has it (`PartialEq`).
                let count = tcx.generics_of(trait_id).count();
                let trait_ref = ty::TraitRef::new(tcx, trait_id, std::iter::repeat_n(ty, count));
                ty::Binder::dummy(trait_ref).upcast(tcx)
            })
            .collect();
        let how = Selecting {
            open: true,
            give: false,
            fn_ptrs: true,
        };
        self.select(cx, owner, clauses, owner.to_def_id(), in_workspace, how);
    }

    /// Resolves the open ends of [`resolvable`] functions at their generic
    /// parameters (#108), once every expression of the crate is noted:
    /// where every use of one in the crate has concrete type arguments (and
    /// there is one), what its expressions that involve its parameters
    /// noted apart is dropped, and they are noted again once per use, with
    /// its arguments, as the call would monomorphise; and what the
    /// arguments bring in is reached (see [`Reach::instance`]). Otherwise
    /// what they noted is what the function reaches, open ends included.
    /// `keyed` are the other functions to try: those naming a collection of
    /// [`ELEMENT_IMPLS`] over a generic parameter. Returns each function
    /// resolved, with its uses' arguments.
    fn resolve_deferred<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        keyed: &[LocalDefId],
        in_workspace: &dyn Fn(DefId) -> bool,
    ) -> HashMap<LocalDefId, Vec<GenericArgsRef<'tcx>>> {
        let tcx = cx.tcx;
        let deferred = self.deferred.take();
        let mut wanted: HashSet<LocalDefId> = deferred.keys().copied().collect();
        wanted.extend(keyed.iter().copied().filter(|owner| {
            *self
                .resolvable
                .borrow_mut()
                .entry(*owner)
                .or_insert_with(|| resolvable(tcx, *owner))
        }));
        if wanted.is_empty() {
            return HashMap::new();
        }
        let uses = uses(tcx, &wanted);
        let resolved: HashMap<LocalDefId, Vec<GenericArgsRef<'tcx>>> = uses
            .into_iter()
            .filter_map(|(owner, instances)| Some((owner, instances?)))
            .filter(|(_, instances)| !instances.is_empty())
            .collect();
        for (owner, noted) in deferred {
            let Some(instances) = resolved.get(&owner) else {
                self.refs
                    .borrow_mut()
                    .entry(owner)
                    .or_default()
                    .extend(noted.refs);
                self.expansions
                    .borrow_mut()
                    .extend(noted.expansions.into_iter().map(|expn| (owner, expn)));
                self.forwarded.borrow_mut().extend(
                    noted
                        .forwarded
                        .into_iter()
                        .map(|trait_id| (owner, trait_id)),
                );
                continue;
            };
            let Some(body) = tcx.hir_maybe_body_owned_by(owner) else {
                continue;
            };
            let inner = LateContext {
                tcx,
                enclosing_body: Some(body.id()),
                typeck_results: Some(tcx.typeck(owner)),
                param_env: tcx.param_env(owner),
                effective_visibilities: cx.effective_visibilities,
                last_node_with_lint_attrs: tcx.local_def_id_to_hir_id(owner),
                generics: None,
                only_module: false,
            };
            for &instance in instances {
                for &hir_id in &noted.exprs {
                    let expr = tcx.hir_expect_expr(hir_id);
                    let caller = owner.to_def_id();
                    self.note_expr_with(&inner, owner, expr, caller, in_workspace, Some(instance));
                }
            }
        }
        for (&owner, instances) in &resolved {
            for &instance in instances {
                self.instance(cx, owner, instance, in_workspace);
            }
        }
        resolved
    }

    /// Notes what the arguments of one use of [`resolvable`] function
    /// `owner` bring into it: the types of the workspace among them, as its
    /// body's types are; a closure's or coroutine's code, written in
    /// another function, which is reached; and a function item, called as
    /// a call to it is.
    fn instance<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        instance: GenericArgsRef<'tcx>,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let caller = owner.to_def_id();
        for ty in instance
            .iter()
            .flat_map(|arg| arg.walk())
            .filter_map(|arg| arg.as_type())
        {
            match *ty.kind() {
                ty::Adt(adt, _) if self.holds_ours(ty, in_workspace) => {
                    self.add(owner, Target::Def(adt.did(), EndKind::Expanded));
                }
                ty::Closure(def_id, _)
                | ty::CoroutineClosure(def_id, _)
                | ty::Coroutine(def_id, _) => {
                    let root = tcx.typeck_root_def_id(def_id);
                    if root != caller && (root.is_local() || in_workspace(root)) {
                        self.add(owner, Target::Def(root, EndKind::Expanded));
                    }
                }
                ty::FnDef(def_id, args) => {
                    let args = args.skip_binder();
                    self.call(cx, owner, def_id, args, caller, None, true, in_workspace);
                }
                _ => {}
            }
        }
    }

    /// The `given` records (facts v13, #103): each impl method of a trait
    /// outside the workspace the crate hands to generic code, with the
    /// trait by its crate and path.
    pub fn given(&self, tcx: TyCtxt<'_>) -> Vec<warrant_core::facts::Given> {
        let mut names: HashMap<DefId, (String, String)> = HashMap::new();
        self.given
            .take()
            .into_iter()
            .map(|(impl_fn, trait_id)| {
                let (crate_name, trait_path) = names
                    .entry(trait_id)
                    .or_insert_with(|| end_name(tcx, trait_id))
                    .clone();
                warrant_core::facts::Given {
                    impl_fn: crate::facts::hash(tcx, impl_fn),
                    crate_name,
                    trait_path,
                }
            })
            .collect()
    }

    /// Whether `def_id` is in a crate of the workspace other than this one,
    /// cached per crate.
    fn workspace_crate(&self, def_id: DefId, in_workspace: &dyn Fn(DefId) -> bool) -> bool {
        *self
            .workspace_crates
            .borrow_mut()
            .entry(def_id.krate)
            .or_insert_with(|| in_workspace(def_id))
    }
}

/// Whether trait `trait_id` has a method of its own (`Sized`, `Copy` and
/// other markers have none: a bound on them runs no code, though a
/// supertrait's, which [`ty::elaborate`] lists too, may).
fn has_methods(tcx: TyCtxt<'_>, trait_id: DefId) -> bool {
    tcx.associated_item_def_ids(trait_id)
        .iter()
        .any(|&item| tcx.def_kind(item) == DefKind::AssocFn)
}

/// Whether impl `impl_id` may be the one that runs for a trait read with
/// `args` (`Self` first), where what `Self` is may not be known: a generic
/// parameter (any impl), a `dyn` type, or a type holding a generic
/// parameter (`Vec<T>`, whose impl calls `T`'s), which are not compared.
/// The other arguments must be able to match the impl's (`From<Raw>` rules
/// out an impl of `From<u8>`), parameters on either side matching
/// anything.
fn may_apply<'tcx>(tcx: TyCtxt<'tcx>, impl_id: DefId, args: GenericArgsRef<'tcx>) -> bool {
    let Some(impl_ref) = tcx.impl_opt_trait_ref(impl_id) else {
        return false;
    };
    let impl_args = impl_ref.instantiate_identity().skip_norm_wip().args;
    if impl_args.len() != args.len() || args.is_empty() {
        return true;
    }
    let self_ty = args.type_at(0);
    let any_self = matches!(self_ty.kind(), ty::Param(_));
    let from = if any_self || !(mentions_param(self_ty) || mentions_dyn(self_ty)) {
        0
    } else {
        1
    };
    DeepRejectCtxt::relate_infer_infer(tcx)
        .args_may_unify(tcx.mk_args(&args[from..]), tcx.mk_args(&impl_args[from..]))
}

/// A function value's type, as an open end names it: a function pointer's,
/// a `dyn` type's or a type parameter's as rustc prints them, and anything
/// else (a closure, an opaque type), whose printed form could carry a
/// place in a file, by what it is.
fn value_type<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> String {
    let ty = ty.peel_refs();
    match ty.kind() {
        ty::FnPtr(..) | ty::Dynamic(..) | ty::Param(_) => {
            rustc_middle::ty::print::with_no_trimmed_paths!(with_no_visible_paths!(
                tcx.erase_and_anonymize_regions(ty).to_string()
            ))
        }
        ty::Closure(..) | ty::CoroutineClosure(..) => "a closure".to_owned(),
        _ => "a function value".to_owned(),
    }
}

/// An item outside the crate, as an end names it: its crate, and its path
/// as rustc prints it without re-exports, so it does not depend on which
/// crates re-export it.
fn end_name(tcx: TyCtxt<'_>, def_id: DefId) -> (String, String) {
    (
        tcx.crate_name(def_id.krate).to_string(),
        with_no_visible_paths!(snapshot::snapshot_path(tcx, def_id)),
    )
}

/// The records for the crate's facts (facts v8): every item a fingerprint
/// covers with its digest, the items of the workspace each reaches
/// (`(from, to)`, local or of another member, as `in_workspace` says), and
/// its ends outside the crate. `paths` are the snapshot paths already
/// worked out for the crate's functions.
pub fn records<'tcx>(
    cx: &LateContext<'tcx>,
    reach: &Reach,
    paths: &HashMap<DefId, String>,
    in_workspace: &dyn Fn(DefId) -> bool,
) -> (Vec<(DefId, Item)>, Vec<(DefId, DefId)>, Vec<(DefId, End)>) {
    let tcx = cx.tcx;
    let sm = tcx.sess.source_map();
    let owners: Vec<(LocalDefId, Kind)> = tcx
        .hir_crate_items(())
        .owners()
        .filter_map(|owner| {
            let def_id = owner.def_id;
            // What the compiler adds to the crate (the proc-macro
            // harness's declarations) has no text of its own.
            if matches!(
                tcx.def_span(def_id).ctxt().outer_expn_data().kind,
                ExpnKind::AstPass(_)
            ) {
                return None;
            }
            match item_kind(tcx, def_id.to_def_id())? {
                Kind::Const if reach.is_wire_item(tcx, def_id) => None,
                kind => Some((def_id, kind)),
            }
        })
        .collect();

    // Each item's text, read from its source file, which is lexed once.
    // An item a macro generated has the text of the invocation.
    let mut by_file: HashMap<rustc_span::BytePos, (Arc<rustc_span::SourceFile>, Vec<usize>)> =
        HashMap::new();
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(owners.len());
    for (index, (def_id, _)) in owners.iter().enumerate() {
        let hir_id = tcx.local_def_id_to_hir_id(*def_id);
        let span = tcx.hir_span_with_body(hir_id);
        if span.from_expansion() {
            reach.macros(*def_id, span);
        }
        let span = span.source_callsite();
        let lo = sm.lookup_byte_offset(span.lo());
        let hi = sm.lookup_byte_offset(span.hi());
        let hi = if Arc::ptr_eq(&lo.sf, &hi.sf) {
            hi.pos.0 as usize
        } else {
            lo.pos.0 as usize
        };
        spans.push((lo.pos.0 as usize, hi));
        by_file
            .entry(lo.sf.start_pos)
            .or_insert_with(|| (Arc::clone(&lo.sf), Vec::new()))
            .1
            .push(index);
    }
    let mut digests = vec![None; owners.len()];
    for (file, indices) in by_file.values() {
        let Some(src) = file.src.as_ref() else {
            continue;
        };
        let lexed = Lexed::new(src);
        for &index in indices {
            let (lo, hi) = spans[index];
            digests[index] = Some(read_item(lexed.item_text(lo, hi)));
        }
    }

    // The collections of [`ELEMENT_IMPLS`] each function, constant or
    // static names in its signature or body, by the type argument that
    // decides (#109); then the open ends of resolvable functions resolved
    // (#108), which those over a generic parameter wait for.
    let table = element_impls(tcx);
    let mut keys: Vec<(LocalDefId, Vec<(Ty<'tcx>, usize)>)> = Vec::new();
    if !table.is_empty() {
        for (def_id, kind) in &owners {
            if !matches!(kind, Kind::Fn | Kind::Const | Kind::Static) {
                continue;
            }
            let from = def_id.to_def_id();
            let mut types: Vec<Ty<'tcx>> = Vec::new();
            if matches!(tcx.def_kind(from), DefKind::Fn | DefKind::AssocFn) {
                let sig = tcx.fn_sig(from).instantiate_identity().skip_normalization();
                let sig = tcx.instantiate_bound_regions_with_erased(sig);
                types.extend(sig.inputs_and_output.iter());
            }
            if tcx.hir_maybe_body_owned_by(*def_id).is_some()
                && tcx.typeck_root_def_id(from) == from
            {
                let typeck = tcx.typeck(*def_id);
                types.extend(
                    typeck
                        .node_types()
                        .items_in_stable_order()
                        .into_iter()
                        .map(|(_, ty)| *ty),
                );
            }
            let mut found: Vec<(Ty<'tcx>, usize)> = Vec::new();
            for ty in types.into_iter().flat_map(|ty| ty.walk()) {
                let Some(ty) = ty.as_type() else { continue };
                let ty::Adt(adt, args) = ty.kind() else {
                    continue;
                };
                for (row, (collection, index, _)) in table.iter().enumerate() {
                    if adt.did() != *collection {
                        continue;
                    }
                    let Some(key) = args.types().nth(*index) else {
                        continue;
                    };
                    // Regions don't decide which impl runs; one bound by a
                    // function pointer's or `dyn` type's binder the key is
                    // read from inside of would escape it.
                    let key = ty::fold_regions(tcx, key, |_, _| tcx.lifetimes.re_erased);
                    if key.has_escaping_bound_vars() {
                        continue;
                    }
                    // Only a type of the workspace, a `dyn` type or a
                    // generic parameter can bring in the workspace's impls.
                    let relevant = key.has_param()
                        || mentions_dyn(key)
                        || key
                            .walk()
                            .filter_map(|arg| arg.as_type())
                            .any(|ty| reach.holds_ours(ty, in_workspace));
                    if relevant && !found.contains(&(key, row)) {
                        found.push((key, row));
                    }
                }
            }
            if !found.is_empty() {
                keys.push((*def_id, found));
            }
        }
    }
    let keyed: Vec<LocalDefId> = keys
        .iter()
        .filter(|(_, found)| found.iter().any(|(key, _)| key.has_param()))
        .map(|(def_id, _)| *def_id)
        .collect();
    let resolved = reach.resolve_deferred(cx, &keyed, in_workspace);
    for (def_id, found) in &keys {
        for &(key, row) in found {
            let traits = &table[row].2;
            match resolved.get(def_id) {
                Some(instances) if key.has_param() => {
                    for &instance in instances {
                        let key = ty::EarlyBinder::bind(tcx, key)
                            .instantiate(tcx, instance)
                            .skip_normalization();
                        reach.elements(cx, *def_id, key, traits, in_workspace);
                    }
                }
                _ => reach.elements(cx, *def_id, key, traits, in_workspace),
            }
        }
    }

    let refs = reach.refs.take();
    let mut items = Vec::with_capacity(owners.len());
    let mut uses = Vec::new();
    let mut ends = Vec::new();
    let mut names: HashMap<DefId, (String, String)> = HashMap::new();
    for ((def_id, kind), digest) in owners.into_iter().zip(digests) {
        let from = def_id.to_def_id();
        let path = paths
            .get(&from)
            .cloned()
            .unwrap_or_else(|| snapshot::snapshot_path(tcx, from));
        // A file rustc did not keep the text of: the item's path stands in
        // for its text, so the digest is at least the same every time.
        let (digest, cfg) =
            digest.unwrap_or_else(|| (item_digest(&format!("(no source) {path}")), false));
        items.push((
            from,
            Item {
                hash: crate::facts::hash(tcx, from),
                path,
                kind,
                digest,
                cfg,
            },
        ));
        let mut targets: Vec<Target> = refs
            .get(&def_id)
            .map(|targets| targets.iter().cloned().collect())
            .unwrap_or_default();
        // The types of its body, of the workspace.
        if tcx.hir_maybe_body_owned_by(def_id).is_some() && tcx.typeck_root_def_id(from) == from {
            let found: RefCell<HashSet<DefId>> = RefCell::default();
            tcx.typeck(def_id).node_types().items().all(|(_, ty)| {
                for ty in ty.walk().filter_map(|arg| arg.as_type()) {
                    if let ty::Adt(adt, _) = ty.kind() {
                        found.borrow_mut().insert(adt.did());
                    }
                }
                true
            });
            targets.extend(
                found
                    .into_inner()
                    .into_iter()
                    .filter(|adt| adt.is_local() || reach.workspace_crate(*adt, in_workspace))
                    .map(|adt| Target::Def(adt, EndKind::Expanded)),
            );
        }
        // A type of the crate reaches its destructor.
        if matches!(
            tcx.def_kind(from),
            DefKind::Struct | DefKind::Enum | DefKind::Union
        ) && let Some(destructor) = tcx.adt_destructor(from)
        {
            targets.push(Target::Def(destructor.did, EndKind::Expanded));
        }
        for target in targets {
            match target {
                Target::Def(to, how) => {
                    if to == from {
                        continue;
                    }
                    let ours = to.is_local() || reach.workspace_crate(to, in_workspace);
                    if ours && how != EndKind::Open {
                        uses.push((from, to));
                    }
                    if !to.is_local() || how == EndKind::Open {
                        let (crate_name, path) =
                            names.entry(to).or_insert_with(|| end_name(tcx, to)).clone();
                        ends.push((
                            from,
                            End {
                                from: crate::facts::hash(tcx, from),
                                crate_name,
                                path,
                                kind: how,
                            },
                        ));
                    }
                }
                Target::Value(ty) => ends.push((
                    from,
                    End {
                        from: crate::facts::hash(tcx, from),
                        crate_name: NO_CRATE.to_owned(),
                        path: ty,
                        kind: EndKind::Open,
                    },
                )),
            }
        }
    }
    // An end both written and expanded is written.
    let written: HashSet<(DefId, String, String)> = ends
        .iter()
        .filter(|(_, end)| end.kind == EndKind::Written)
        .map(|(from, end)| (*from, end.crate_name.clone(), end.path.clone()))
        .collect();
    ends.retain(|(from, end)| {
        end.kind != EndKind::Expanded
            || !written.contains(&(*from, end.crate_name.clone(), end.path.clone()))
    });
    (items, uses, ends)
}
