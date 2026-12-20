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
//!   generic parameter) is an open end, and every impl of it in this crate
//!   is reached; so is a call through a function value. A trait's
//!   associated constant read through a type is resolved to the impl's the
//!   same way.
//! - *Generic callees*: a call that passes a type of the workspace to
//!   generic code reaches the trait impls the callee's bounds select for
//!   it, followed through the bounds of the impls they select, all of their
//!   methods (a generic callee is assumed to call any of them, as the
//!   effects check assumes); and a conversion of one to `dyn Trait`
//!   reaches its impl of the trait, which calls through the `dyn` may run.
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

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rustc_hir::def::{CtorOf, DefKind, Res};
use rustc_hir::def_id::{CrateNum, DefId, LocalDefId};
use rustc_hir::{Expr, ExprKind, HirId, Path, QPath};
use rustc_lint::LateContext;
use rustc_middle::traits::ImplSource;
use rustc_middle::ty::print::with_no_visible_paths;
use rustc_middle::ty::{self, GenericArgsRef, Ty, TyCtxt, TypeVisitableExt, Upcast};
use rustc_span::{ExpnKind, MacroKind, Span};
use warrant_core::fingerprint::{End, EndKind, Item, Kind, Lexed, NO_CRATE, item_digest};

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
            if !self.expansions.borrow_mut().insert((owner, expn)) {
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
    /// typeck root).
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
        let typeck = cx.typeck_results();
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
                let args = typeck.node_args(expr.hir_id);
                self.trait_item(cx, owner, def_id, args, caller, span);
            }
        }
        match call_of(cx, expr, caller) {
            Some(CallKind::Direct(call)) => {
                self.reference(tcx, owner, call.def_id, span);
                let (runs, args) = match self.resolve(cx, call.def_id, call.args, caller) {
                    Resolved::Item(def_id, args) => {
                        if def_id != call.def_id && (def_id.is_local() || in_workspace(def_id)) {
                            self.reference(tcx, owner, def_id, span);
                        }
                        (def_id, args)
                    }
                    Resolved::Open => {
                        self.open(tcx, owner, call.def_id);
                        (call.def_id, call.args)
                    }
                    Resolved::Other => (call.def_id, call.args),
                };
                self.bounds(cx, owner, runs, args, caller, in_workspace);
            }
            Some(CallKind::Value(ty, _)) => {
                self.add(owner, Target::Value(value_type(tcx, ty)));
            }
            None => {}
        }
        self.coercion(cx, owner, expr, caller, in_workspace);
        for (source, method) in overloaded_derefs(cx, expr) {
            let args = tcx.mk_args(&[source.into()]);
            if let Resolved::Item(def_id, _) = self.resolve(cx, method, args, caller)
                && (def_id.is_local() || in_workspace(def_id))
            {
                self.add(owner, Target::Def(def_id, EndKind::Expanded));
            }
        }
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

    /// Notes an open end at trait method (or constant) `def_id`, and the
    /// impls of it in this crate, which the workspace knows can run.
    fn open(&self, tcx: TyCtxt<'_>, owner: LocalDefId, def_id: DefId) {
        self.add(owner, Target::Def(def_id, EndKind::Open));
        let trait_id = tcx.parent(def_id);
        if let Some(impls) = tcx.all_local_trait_impls(()).get(&trait_id) {
            for impl_id in impls {
                if let Some(&item) = tcx.impl_item_implementor_ids(*impl_id).get(&def_id) {
                    self.add(owner, Target::Def(item, EndKind::Expanded));
                }
            }
        }
    }

    /// Notes the impl item a trait's associated item `def_id` read with
    /// `args` (its trait's arguments first) is, or an open end.
    fn trait_item<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        caller: DefId,
        span: Span,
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
            None => self.open(tcx, owner, def_id),
        }
    }

    /// Notes the trait impls of workspace types that the bounds of
    /// `def_id`, called with `args`, select, followed through the bounds of
    /// the impls they select: a generic callee may call any of their
    /// methods. Nothing is looked up unless `args` hold a type of the
    /// workspace.
    fn bounds<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
    ) {
        let tcx = cx.tcx;
        let given = args
            .iter()
            .flat_map(|arg| arg.walk())
            .filter_map(|arg| arg.as_type())
            .any(|ty| self.holds_ours(ty, in_workspace));
        if !given || args.len() != tcx.generics_of(def_id).count() {
            return;
        }
        let clauses = tcx
            .clauses_of(def_id)
            .instantiate(tcx, args)
            .clauses
            .into_iter()
            .map(|clause| clause.skip_normalization())
            .collect();
        self.select(cx, owner, clauses, caller, in_workspace);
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
    ) {
        let tcx = cx.tcx;
        let Some((source, target, _)) = unsize_coercion(cx, expr) else {
            return;
        };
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
        self.select(cx, owner, vec![clause], caller, in_workspace);
    }

    /// Notes the impls of workspace types `clauses` select, and those the
    /// bounds of the impls they select in turn select, with their
    /// supertraits: all of their methods.
    fn select<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        owner: LocalDefId,
        clauses: Vec<ty::Clause<'tcx>>,
        caller: DefId,
        in_workspace: &dyn Fn(DefId) -> bool,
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
            for clause in ty::elaborate::elaborate(tcx, [clause]) {
                let Some(predicate) = clause.as_trait_clause() else {
                    continue;
                };
                let predicate = tcx.instantiate_bound_regions_with_erased(predicate);
                let trait_id = predicate.def_id();
                if predicate.polarity != ty::ClausePolarity::Positive
                    || tcx.is_fn_trait(trait_id)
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
                    || trait_ref.has_param()
                    || trait_ref.has_escaping_bound_vars()
                    || trait_ref.has_opaque_types()
                    || seen.contains(&trait_ref)
                {
                    continue;
                }
                seen.push(trait_ref);
                let Ok(ImplSource::UserDefined(data)) =
                    tcx.codegen_select_candidate(typing_env.as_query_input(trait_ref))
                else {
                    continue;
                };
                if ours(data.impl_def_id) {
                    for &item in tcx.associated_item_def_ids(data.impl_def_id) {
                        if tcx.def_kind(item) == DefKind::AssocFn {
                            self.add(owner, Target::Def(item, EndKind::Expanded));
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
pub fn records(
    cx: &LateContext<'_>,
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
            digests[index] = Some(item_digest(lexed.item_text(lo, hi)));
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
        let digest = digest.unwrap_or_else(|| item_digest(&format!("(no source) {path}")));
        items.push((
            from,
            Item {
                hash: crate::facts::hash(tcx, from),
                path,
                kind,
                digest,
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
