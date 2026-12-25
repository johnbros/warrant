//! What Flux's verdict on a function does not cover (#118, provisional;
//! `docs/DESIGN.md`, *What a proof covers*), read from MIR for `cargo
//! warrant prove`: the facts' `gap` and `rests` records (v18), written with
//! the fingerprints, when `dylint.toml` names a verifier.
//!
//! At the pin, Flux reports a panic at a call to std or to a function it
//! can't see into, and an overflow or a division by zero at `+`, `-`, `*`,
//! `/`, `%` and negation. It does not look at these, so a function it
//! verified may panic there:
//!
//! - *a shift's amount*: `x << n` and `x >> n` with `n` at or past `x`'s
//!   width panic with overflow checks on, and Flux passes every one. Here,
//!   each shift operator on integers whose amount [`crate::asserts::Shifts`]
//!   can't bound below the width at every pointer width the project builds
//!   for is a gap. The operators are read, not the asserts rustc builds for
//!   them, which are not there in a build with overflow checks off; and
//!   whatever `implicit_panics` selects, so that selecting `overflow` later
//!   never meets a proof recorded without it.
//! - *a call through a function pointer*: no function is named, and Flux
//!   passes the call (it reports one through `F: Fn` or `dyn Fn`).
//! - *a destructor*: Flux checks a `Drop` impl of the crate as a function
//!   of its own, and reports nothing where a value of the type is dropped,
//!   nor in the std code that drops one. A workspace type's is what the
//!   function *rests* on; one of a type from a dependency outside the
//!   workspace, or of the type behind a `dyn`, is a gap. std's own don't
//!   panic.
//!
//! What a function *rests* on is every function of the workspace its body
//! may run: Flux checks each function against the signatures of those it
//! calls and takes their no-panic check as done, so its verdict is only as
//! good as theirs. `prove` had this from Flux's own call graph, which has
//! no edges for a call in a closure, a trait method called through a
//! generic parameter or a `dyn`, or a destructor, no functions of other
//! crates, and which Flux dumps without most of the crate when a function
//! of it is recursive. Here:
//!
//! - a call rests on the function called, or the impl's method instance
//!   resolution gives; a workspace trait's method that resolves to none, on
//!   every impl of it this crate can see, and the trait's own body where
//!   an impl leaves it;
//! - a call to generic code of the workspace, on every method of the impls
//!   of workspace traits its bounds select, since the callee's crate may
//!   not see them; and a conversion to `dyn` of a workspace trait, on
//!   those of the type converted. (Flux itself reports a call of a method
//!   of a trait outside the workspace, or of a type parameter's.)
//! - a value the function owns, in a local or a temporary, on the `Drop`
//!   impls dropping it may run, whether it is dropped there or handed on;
//!   and so for a type a call names in its generic arguments, since the
//!   callee may drop one the function only refers to (`Vec::<P>::clear`).
//!
//! A closure's or an `async` block's body is its function's.

use rustc_attr_ir::LangItem;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::mir::{self, BinOp, CastKind, Rvalue, StatementKind, TerminatorKind};
use rustc_middle::traits::ImplSource;
use rustc_middle::ty::adjustment::PointerCoercion;
use rustc_middle::ty::{self, GenericArgsRef, Ty, TyCtxt, Upcast};
use rustc_span::Span;
use warrant_core::facts::{GapKind, RestKind};

use crate::asserts::{Shifts, Unbounded, with_mir};
use crate::paths;

/// What one function's body holds.
#[derive(Default)]
pub struct Found {
    /// What Flux does not check in it, and where.
    pub gaps: Vec<(Span, GapKind)>,
    /// The workspace's functions it may run.
    pub rests: Vec<(DefId, RestKind)>,
}

impl Found {
    fn rest(&mut self, def_id: DefId, how: RestKind) {
        if !self.rests.contains(&(def_id, how)) {
            self.rests.push((def_id, how));
        }
    }
}

/// Reads the body of `def`, a function, and of the closures in it.
/// `widths` are the pointer widths the project builds for, narrowest first,
/// and `ours` whether an item is the workspace's.
pub fn of(tcx: TyCtxt<'_>, def: LocalDefId, widths: &[u64], ours: &dyn Fn(DefId) -> bool) -> Found {
    let mut found = Found::default();
    if tcx.hir_maybe_body_owned_by(def).is_none() {
        return found;
    }
    for body in tcx.nested_bodies_within(def).iter().chain([def]) {
        let read = with_mir(tcx, body, |mir| {
            Reader {
                tcx,
                typing_env: ty::TypingEnv::post_analysis(tcx, body.to_def_id()),
                mir,
                ours,
                found: &mut found,
            }
            .read(&Shifts::new(tcx, body, mir, widths));
        });
        if read.is_none() && tcx.def_kind(body).is_fn_like() {
            found.gaps.push((tcx.def_span(body), GapKind::Unread));
        }
    }
    found
}

struct Reader<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    typing_env: ty::TypingEnv<'tcx>,
    mir: &'a mir::Body<'tcx>,
    ours: &'a dyn Fn(DefId) -> bool,
    found: &'a mut Found,
}

impl<'tcx> Reader<'_, 'tcx> {
    fn read(&mut self, shifts: &Shifts<'_, 'tcx>) {
        let mut seen = Vec::new();
        for data in self.mir.basic_blocks.iter() {
            // Unwinding: a panic came first.
            if data.is_cleanup {
                continue;
            }
            for statement in &data.statements {
                let StatementKind::Assign(assign) = &statement.kind else {
                    continue;
                };
                match &assign.1 {
                    Rvalue::BinaryOp(BinOp::Shl | BinOp::Shr, operands) => {
                        let (value, amount) = &**operands;
                        if let Some(Unbounded { bits, mask }) = shifts.unbounded(value, amount) {
                            let span = statement.source_info.span;
                            let code = self.code(span);
                            let shift = GapKind::Shift { bits, mask, code };
                            self.found.gaps.push((span, shift));
                        }
                    }
                    Rvalue::Cast(
                        CastKind::PointerCoercion(PointerCoercion::Unsize, _),
                        operand,
                        target,
                    ) => {
                        let source = operand.ty(&self.mir.local_decls, self.tcx);
                        self.unsized_to(source, *target);
                    }
                    _ => {}
                }
            }
            let terminator = data.terminator();
            let span = terminator.source_info.span;
            if let TerminatorKind::Drop { place, .. } = &terminator.kind {
                let ty = place.ty(&self.mir.local_decls, self.tcx).ty;
                self.dropped(ty, span, &mut seen);
            }
            if let TerminatorKind::Call { func, .. } | TerminatorKind::TailCall { func, .. } =
                &terminator.kind
            {
                let ty = func.ty(&self.mir.local_decls, self.tcx);
                match *ty.kind() {
                    ty::FnDef(def_id, args) => {
                        for arg in self.call(def_id, args.skip_binder()) {
                            self.dropped(arg, span, &mut seen);
                        }
                    }
                    ty::FnPtr(..) => {
                        let code = self.code(span);
                        self.found.gaps.push((span, GapKind::Pointer { code }));
                    }
                    _ => {}
                }
            }
        }
        let owned: Vec<(Ty<'tcx>, Span)> = self
            .mir
            .local_decls
            .iter()
            .map(|local| (local.ty, local.source_info.span))
            .collect();
        for (ty, span) in owned {
            self.dropped(ty, span, &mut seen);
        }
    }

    /// The source at `span`, on one line, cut short.
    fn code(&self, span: Span) -> String {
        const LONGEST: usize = 60;
        let snippet = self
            .tcx
            .sess
            .source_map()
            .span_to_snippet(span.source_callsite())
            .unwrap_or_default();
        let mut code = snippet.split_whitespace().collect::<Vec<_>>().join(" ");
        if code.chars().count() > LONGEST {
            code = code.chars().take(LONGEST).collect::<String>() + "...";
        }
        if code.is_empty() {
            code.push('?');
        }
        code
    }

    /// `value` with its regions erased and its aliases normalised, if they
    /// can be.
    fn normal<T: ty::TypeFoldable<TyCtxt<'tcx>>>(&self, value: T) -> Option<T> {
        let value = self.tcx.erase_and_anonymize_regions(value);
        self.tcx
            .try_normalize_erasing_regions(self.typing_env, ty::Unnormalized::new_wip(value))
            .ok()
    }

    /// A call to `def_id` with `args`: what it may run, and the types its
    /// generic arguments name, which it may drop.
    fn call(&mut self, def_id: DefId, args: GenericArgsRef<'tcx>) -> Vec<Ty<'tcx>> {
        let tcx = self.tcx;
        if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn) {
            return Vec::new();
        }
        // Arguments that can't be normalised (they name a parameter's
        // projection) are as good as they are.
        let args = self.normal(args).unwrap_or(args);
        let Some(trait_id) = tcx.trait_of_assoc(def_id) else {
            if (self.ours)(def_id) {
                self.found.rest(def_id, RestKind::Calls);
                self.bounds(def_id, args);
            }
            return args.types().collect();
        };
        let resolved = match ty::Instance::try_resolve(tcx, self.typing_env, def_id, args) {
            Ok(Some(instance)) => match instance.def {
                ty::InstanceKind::Item(item) => Some((item, instance.args)),
                ty::InstanceKind::Virtual(..) => None,
                // A shim: a clone of a tuple, a call of a function pointer.
                _ => return Vec::new(),
            },
            _ => None,
        };
        match resolved {
            Some((item, args)) => {
                // A closure's body is read with its function's.
                if (self.ours)(item) && tcx.typeck_root_def_id(item) == item {
                    self.found.rest(item, RestKind::Calls);
                    self.bounds(item, args);
                }
                if tcx.is_closure_like(item) {
                    Vec::new()
                } else {
                    args.types().collect()
                }
            }
            None => {
                if (self.ours)(trait_id) {
                    self.every_impl(trait_id, def_id);
                }
                // Not `Self`, which the method takes by value only from a
                // local of its type.
                args.types().skip(1).collect()
            }
        }
    }

    /// Every body that may run for a call to `method` of workspace trait
    /// `trait_id` that resolves to no one impl.
    fn every_impl(&mut self, trait_id: DefId, method: DefId) {
        let tcx = self.tcx;
        for impl_id in tcx.all_impls(trait_id) {
            if let Some(&item) = tcx.impl_item_implementor_ids(impl_id).get(&method) {
                self.found.rest(item, RestKind::Calls);
            }
        }
        if tcx.defaultness(method).has_value() {
            self.found.rest(method, RestKind::Calls);
        }
    }

    /// Every method of the impls of workspace traits the bounds of
    /// `def_id`, code of the workspace called with `args`, select.
    fn bounds(&mut self, def_id: DefId, args: GenericArgsRef<'tcx>) {
        let tcx = self.tcx;
        if args.types().next().is_none() || args.len() != tcx.generics_of(def_id).count() {
            return;
        }
        let clauses = tcx
            .clauses_of(def_id)
            .instantiate(tcx, args)
            .clauses
            .into_iter()
            .map(|clause| clause.skip_normalization())
            .collect();
        self.select(clauses);
    }

    /// A conversion of a `source` to a `target` that is a `dyn`: every
    /// method of the impl of the workspace trait for the type converted.
    fn unsized_to(&mut self, source: Ty<'tcx>, target: Ty<'tcx>) {
        let tcx = self.tcx;
        let mut clauses: Vec<ty::Clause<'tcx>> = Vec::new();
        for target in target.walk().filter_map(|arg| arg.as_type()) {
            let ty::Dynamic(predicates, ..) = *target.kind() else {
                continue;
            };
            let Some(principal) = predicates.principal() else {
                continue;
            };
            if !(self.ours)(principal.def_id()) {
                continue;
            }
            for source in source.walk().filter_map(|arg| arg.as_type()) {
                if !matches!(source.kind(), ty::Dynamic(..))
                    && let Some(trait_ref) = principal.with_self_ty(tcx, source).no_bound_vars()
                {
                    clauses.push(ty::Binder::dummy(trait_ref).upcast(tcx));
                }
            }
        }
        self.select(clauses);
    }

    /// Every method of the impls `clauses` select of workspace traits, and
    /// of those the impls' own bounds select in turn.
    fn select(&mut self, clauses: Vec<ty::Clause<'tcx>>) {
        /// How many trait references to follow: impls whose bounds are on
        /// ever larger types would not end.
        const MOST: usize = 1000;
        let tcx = self.tcx;
        let mut work = clauses;
        let mut seen: Vec<ty::TraitRef<'tcx>> = Vec::new();
        while let Some(clause) = work.pop() {
            for clause in ty::elaborate::elaborate(tcx, [clause]) {
                let Some(predicate) = clause.as_trait_clause() else {
                    continue;
                };
                let predicate = tcx.instantiate_bound_regions_with_erased(predicate);
                let trait_id = predicate.def_id();
                if !(self.ours)(trait_id) || tcx.trait_is_auto(trait_id) {
                    continue;
                }
                let Some(trait_ref) = self.normal(predicate.trait_ref) else {
                    continue;
                };
                if seen.contains(&trait_ref) || seen.len() >= MOST {
                    continue;
                }
                seen.push(trait_ref);
                match tcx.codegen_select_candidate(self.typing_env.as_query_input(trait_ref)) {
                    Ok(ImplSource::UserDefined(data)) => {
                        self.methods(trait_id, data.impl_def_id);
                        work.extend(
                            tcx.clauses_of(data.impl_def_id)
                                .instantiate(tcx, data.args)
                                .clauses
                                .into_iter()
                                .map(|clause| clause.skip_normalization()),
                        );
                    }
                    // A bound on a type parameter of this function, or on a
                    // `dyn`: any impl.
                    Ok(ImplSource::Param(..)) => {
                        for &method in tcx.associated_item_def_ids(trait_id) {
                            if tcx.def_kind(method) == DefKind::AssocFn {
                                self.every_impl(trait_id, method);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Every method of `impl_id`, an impl of `trait_id`, the trait's own
    /// body where it leaves one.
    fn methods(&mut self, trait_id: DefId, impl_id: DefId) {
        let tcx = self.tcx;
        let implemented = tcx.impl_item_implementor_ids(impl_id);
        for &method in tcx.associated_item_def_ids(trait_id) {
            if tcx.def_kind(method) != DefKind::AssocFn {
                continue;
            }
            if let Some(&item) = implemented.get(&method) {
                self.found.rest(item, RestKind::Calls);
            } else if tcx.defaultness(method).has_value() {
                self.found.rest(method, RestKind::Calls);
            }
        }
    }

    /// The destructors that dropping a `ty`, of the local declared at
    /// `span`, may run: its own, and those of what it holds. A type from
    /// outside the workspace may hold its generic arguments behind private
    /// fields.
    fn dropped(&mut self, ty: Ty<'tcx>, span: Span, seen: &mut Vec<Ty<'tcx>>) {
        let tcx = self.tcx;
        let Some(ty) = self.normal(ty) else {
            return;
        };
        if seen.contains(&ty) || !ty.needs_drop(tcx, self.typing_env) {
            return;
        }
        seen.push(ty);
        match *ty.kind() {
            ty::Adt(adt, args) => {
                if tcx.is_lang_item(adt.did(), LangItem::ManuallyDrop) {
                    return;
                }
                let ours = (self.ours)(adt.did());
                if let Some(destructor) = tcx.adt_destructor(adt.did()) {
                    if ours {
                        self.found.rest(destructor.did, RestKind::Drops);
                    } else if !paths::is_std(tcx, adt.did()) {
                        let name = tcx.def_path_str(adt.did());
                        self.found.gaps.push((span, GapKind::Drop { name }));
                    }
                }
                if !paths::is_std(tcx, adt.did()) {
                    for field in adt.all_fields() {
                        self.dropped(field.ty(tcx, args).skip_normalization(), span, seen);
                    }
                }
                if !ours {
                    for arg in args.types() {
                        self.dropped(arg, span, seen);
                    }
                }
            }
            ty::Tuple(parts) => {
                for part in parts {
                    self.dropped(part, span, seen);
                }
            }
            ty::Array(element, _) | ty::Slice(element) => self.dropped(element, span, seen),
            ty::Closure(_, args) => {
                for part in args.as_closure().upvar_tys() {
                    self.dropped(part, span, seen);
                }
            }
            ty::Dynamic(..) => {
                let name = ty.to_string();
                self.found.gaps.push((span, GapKind::Drop { name }));
            }
            _ => {}
        }
    }
}
