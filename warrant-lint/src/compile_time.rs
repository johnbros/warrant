//! `const fn`s that only ever run at compile time (#76, provisional).
//!
//! `const` and `static` items, array lengths, repeat counts, const generic
//! arguments, enum discriminants and inline `const { }` blocks are evaluated
//! by the compiler, where a failing check is a compile error, not a panic:
//! they are not read (#24). A `const fn` is read, since it can also run at
//! run time; but one that no other crate can reach (by effective visibility,
//! not the `pub` keyword) and that this crate only ever uses in those places
//! runs at compile time only, and is left out the same way. The crate sees
//! every use, so this is a proof, not an assumption: a new run-time use
//! brings the body back.
//!
//! A use is in a compile-time context if the body it is written in is one
//! of those, or a `const fn` that itself qualifies (transitively; a cycle of
//! such functions qualifies). Any other use is at run time: a call from a
//! function or a closure, and naming the function as a value anywhere,
//! since a function pointer can be called at run time. A `const fn` with a
//! closure in its body does not qualify either, since the closure can be
//! returned and called at run time. A trait's or a trait impl's method, and
//! one exported by name (`#[no_mangle]`, `#[export_name]`), never qualify.
//!
//! The uses are found by walking every body in the crate (macro-generated
//! ones included) with its own type information, so the result does not
//! depend on the order items are visited in. It is only looked up.

use std::collections::{HashMap, HashSet};

use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::LocalDefId;
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{BodyOwnerKind, Expr, ExprKind, HirId, QPath};
use rustc_middle::middle::privacy::EffectiveVisibilities;
use rustc_middle::ty::{TyCtxt, TypeckResults};

/// Where a function is used.
#[derive(Clone, Copy)]
enum Use {
    /// In a `const` or `static` item, an anonymous constant or an inline
    /// `const { }` block.
    CompileTime,
    /// Called directly in the body of this candidate.
    InConstFn(LocalDefId),
    /// Anywhere else, or named as a value.
    RunTime,
}

/// The crate's `const fn`s that only ever run at compile time.
pub fn compile_time_only(tcx: TyCtxt<'_>) -> HashSet<LocalDefId> {
    let visibilities = tcx.effective_visibilities(());
    let mut qualifying: HashSet<LocalDefId> = tcx
        .hir_crate_items(())
        .definitions()
        .filter(|&def| is_candidate(tcx, visibilities, def))
        .collect();
    if qualifying.is_empty() {
        return qualifying;
    }
    let mut uses: HashMap<LocalDefId, Vec<Use>> = HashMap::new();
    for owner in tcx.hir_body_owners() {
        let context = match tcx.hir_body_owner_kind(owner) {
            BodyOwnerKind::Const { .. } | BodyOwnerKind::Static(_) => Use::CompileTime,
            BodyOwnerKind::Fn if qualifying.contains(&owner) => Use::InConstFn(owner),
            BodyOwnerKind::Closure => {
                let root = tcx.typeck_root_def_id_local(owner);
                if qualifying.contains(&root) {
                    uses.entry(root).or_default().push(Use::RunTime);
                }
                Use::RunTime
            }
            BodyOwnerKind::Fn | BodyOwnerKind::GlobalAsm => Use::RunTime,
        };
        let mut finder = Uses {
            typeck: tcx.typeck(owner),
            candidates: &qualifying,
            context,
            uses: &mut uses,
        };
        finder.visit_body(tcx.hir_body_owned_by(owner));
    }
    // The greatest set in which every use of each function is at compile
    // time or in a function of the set: drop those with any other use until
    // none is left to drop. Which are dropped first does not change the
    // result.
    loop {
        let dropped: Vec<LocalDefId> = qualifying
            .iter()
            .copied()
            .filter(|def| {
                uses.get(def).is_some_and(|uses| {
                    uses.iter().any(|used| match used {
                        Use::CompileTime => false,
                        Use::InConstFn(caller) => !qualifying.contains(caller),
                        Use::RunTime => true,
                    })
                })
            })
            .collect();
        if dropped.is_empty() {
            return qualifying;
        }
        for def in dropped {
            qualifying.remove(&def);
        }
    }
}

/// A local `const fn` or inherent `const` method that no other crate can
/// reach or call by name.
fn is_candidate(tcx: TyCtxt<'_>, visibilities: &EffectiveVisibilities, def: LocalDefId) -> bool {
    match tcx.def_kind(def) {
        DefKind::Fn => {}
        DefKind::AssocFn
            if tcx.def_kind(tcx.local_parent(def)) == (DefKind::Impl { of_trait: false }) => {}
        _ => return false,
    }
    tcx.is_const_fn(def.to_def_id())
        && !visibilities.is_reachable(def)
        && !tcx.codegen_fn_attrs(def).contains_extern_indicator()
}

/// Records the uses of the candidates in one body, nested bodies left out:
/// each is walked as a body of its own.
struct Uses<'a, 'tcx> {
    typeck: &'tcx TypeckResults<'tcx>,
    candidates: &'a HashSet<LocalDefId>,
    context: Use,
    uses: &'a mut HashMap<LocalDefId, Vec<Use>>,
}

impl Uses<'_, '_> {
    fn named(&self, qpath: &QPath<'_>, hir_id: HirId) -> Option<LocalDefId> {
        match self.typeck.qpath_res(qpath, hir_id) {
            Res::Def(DefKind::Fn | DefKind::AssocFn, def) => def
                .as_local()
                .filter(|local| self.candidates.contains(local)),
            _ => None,
        }
    }

    fn record(&mut self, def: LocalDefId, used: Use) {
        self.uses.entry(def).or_default().push(used);
    }
}

impl<'tcx> Visitor<'tcx> for Uses<'_, 'tcx> {
    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        match expr.kind {
            ExprKind::Call(callee, args) if let ExprKind::Path(qpath) = &callee.kind => {
                if let Some(def) = self.named(qpath, callee.hir_id) {
                    // A direct call: its path is not a function value.
                    self.record(def, self.context);
                    for arg in args {
                        self.visit_expr(arg);
                    }
                    return;
                }
            }
            ExprKind::MethodCall(..) => {
                if let Some(def) = self
                    .typeck
                    .type_dependent_def_id(expr.hir_id)
                    .and_then(|def| def.as_local())
                    .filter(|def| self.candidates.contains(def))
                {
                    self.record(def, self.context);
                }
            }
            ExprKind::Path(qpath) => {
                if let Some(def) = self.named(&qpath, expr.hir_id) {
                    self.record(def, Use::RunTime);
                }
            }
            _ => {}
        }
        intravisit::walk_expr(self, expr);
    }
}
