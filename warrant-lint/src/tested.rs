//! The evidence for codec claims in a test unit (M4b, provisional;
//! `docs/DESIGN.md`, *As built: M4b*): which tests run
//! `warrant_testing::roundtrip` or `warrant_testing::canonical` with an
//! encode argument that reaches an encoder and a decode argument that
//! reaches its decoder, written to the test unit's facts as `tested`
//! records (facts v14), and reported under `warrant_tested`, allowed by
//! default.
//!
//! A test is a function the test harness runs: rustc's `--test` build adds
//! a `static` of type `test::TestDescAndFn` for each `#[test]`, whose body
//! names the function. A test's code is its body, the closures in it, and
//! the local functions with no claims it calls or names (helpers, as #66
//! follows them), transitively. In that code, each call to
//! `warrant_testing::roundtrip(value, encode, decode)` or
//! `warrant_testing::canonical(bytes, decode, encode)` is read:
//!
//! - what an argument *reaches*: for a closure, every function its body
//!   calls or names, and for a function item passed as it is, that
//!   function; a trait method resolved to the impl's method where the
//!   types say which; then, for each local function with no claims among
//!   them, what its body reaches, transitively. Functions of other crates
//!   are not followed. Any other argument (a variable holding a closure, a
//!   call that returns one) reaches nothing the lint can name: such a call
//!   is evidence for no claim. Unknown is not evidence.
//! - the pairs it is evidence for: an encoder its encode argument reaches
//!   and a decoder its decode argument reaches, both functions of the
//!   workspace. An encoder of this crate counts only with the decoder its
//!   claim names (its claims are visible here); one of another crate with
//!   any decoder the call reaches, which `cargo-warrant` matches against
//!   the claims of the encoder's own crate.
//!
//! Functions are named by [`crate::codec::keyed`]: a test harness build is
//! another crate to rustc, whose `DefPathHash`es differ from the crate's.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{Expr, ExprKind, HirId};
use rustc_lint::LateContext;
use rustc_middle::hir::nested_filter::OnlyBodies;
use rustc_middle::ty::{self, GenericArgsRef, TyCtxt, TypeVisitableExt, TypeckResults};
use rustc_span::Span;
use warrant_core::facts::{CodecProperty, Tested};

use crate::codec::{self, Claim};
use crate::{ClaimDiag, WARRANT_TESTED, snapshot};

/// The crate whose functions are the checks.
const CHECKS_CRATE: &str = "warrant_testing";

/// The test unit's `tested` records, sorted, reporting `warrant_tested` at
/// each check. `in_workspace` says whether a function is the workspace's;
/// `claimed` whether a local function has claims of its own (a marker).
pub fn records(
    cx: &LateContext<'_>,
    in_workspace: &dyn Fn(DefId) -> bool,
    claimed: &dyn Fn(DefId) -> bool,
) -> Vec<Tested> {
    let tcx = cx.tcx;
    let claims = codec::claims(cx, false);
    let inserted: HashSet<LocalDefId> = crate::wire::items(tcx)
        .into_iter()
        .map(|item| tcx.local_parent(item))
        .collect();
    let finder = Finder {
        tcx,
        claims: &claims,
        // A local function with no claims, no codec or wire claim (an
        // inserted item in it), and not a test: a helper.
        helper: &|def_id: DefId| {
            def_id.as_local().is_some_and(|local| {
                matches!(tcx.def_kind(local), DefKind::Fn | DefKind::AssocFn)
                    && tcx.hir_maybe_body_owned_by(local).is_some()
                    && !claimed(def_id)
                    && !inserted.contains(&local)
                    && !inserted.iter().any(|item| tcx.local_parent(*item) == local)
            })
        },
        in_workspace,
    };
    let mut records = BTreeSet::new();
    for (test, name) in tests(tcx) {
        for check in finder.checks(test) {
            let pairs = finder.pairs(&check);
            report(cx, &finder, &name, &check, &pairs);
            for (encoder, decoder) in pairs {
                records.insert(Tested {
                    test: name.clone(),
                    property: check.property,
                    encoder: codec::keyed(tcx, encoder),
                    decoder: codec::keyed(tcx, decoder),
                });
            }
        }
    }
    records.into_iter().collect()
}

/// The crate's tests, each with its path, sorted by path: the local
/// function each `test::TestDescAndFn` static names.
fn tests(tcx: TyCtxt<'_>) -> Vec<(LocalDefId, String)> {
    let mut found = BTreeMap::new();
    for owner in tcx.hir_crate_items(()).owners() {
        let def_id = owner.def_id;
        if !matches!(tcx.def_kind(def_id), DefKind::Static { .. }) {
            continue;
        }
        let ty = tcx.type_of(def_id).instantiate_identity().skip_norm_wip();
        let ty::Adt(adt, _) = ty.kind() else {
            continue;
        };
        if tcx.crate_name(adt.did().krate).as_str() != "test"
            || tcx.item_name(adt.did()).as_str() != "TestDescAndFn"
        {
            continue;
        }
        let Some(body) = tcx.hir_maybe_body_owned_by(def_id) else {
            continue;
        };
        let typeck = tcx.typeck(def_id);
        let mut test = None;
        let mut walker = Walker {
            tcx,
            visit: |expr: &Expr<'_>| {
                if test.is_none()
                    && let ExprKind::Path(qpath) = &expr.kind
                    && let Res::Def(DefKind::Fn, named) = typeck.qpath_res(qpath, expr.hir_id)
                    && let Some(local) = named.as_local()
                {
                    test = Some(local);
                }
            },
        };
        walker.visit_expr(body.value);
        if let Some(test) = test {
            found.insert(snapshot::snapshot_path(tcx, test.to_def_id()), test);
        }
    }
    found.into_iter().map(|(name, test)| (test, name)).collect()
}

/// One call to a check in a test's code.
struct Check {
    property: CodecProperty,
    /// The call.
    span: Span,
    hir_id: HirId,
    /// What its encode and decode arguments reach; `None` for an argument
    /// the lint can't follow.
    encode: Option<HashSet<DefId>>,
    decode: Option<HashSet<DefId>>,
    /// Where each argument is, for the report.
    spans: (Span, Span),
}

/// Finds the checks a test runs and what they reach.
struct Finder<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    claims: &'a [Claim],
    helper: &'a dyn Fn(DefId) -> bool,
    in_workspace: &'a dyn Fn(DefId) -> bool,
}

impl<'tcx> Finder<'_, 'tcx> {
    /// The checks in `test`'s code: its body and the helpers it reaches.
    fn checks(&self, test: LocalDefId) -> Vec<Check> {
        let tcx = self.tcx;
        let mut checks = Vec::new();
        let mut walked = HashSet::new();
        let mut queue = vec![test];
        while let Some(function) = queue.pop() {
            if !walked.insert(function) {
                continue;
            }
            let Some(body) = tcx.hir_maybe_body_owned_by(function) else {
                continue;
            };
            let typeck = tcx.typeck(function);
            let mut found = Vec::new();
            let mut walker = Walker {
                tcx,
                visit: |expr: &'tcx Expr<'tcx>| found.push(expr),
            };
            walker.visit_expr(body.value);
            for expr in found {
                if let Some(check) = self.check(function, typeck, expr) {
                    checks.push(check);
                    continue;
                }
                for named in self.named(function, typeck, expr) {
                    if (self.helper)(named)
                        && let Some(local) = named.as_local()
                    {
                        queue.push(local);
                    }
                }
            }
        }
        checks.sort_by_key(|check| check.span.lo());
        checks
    }

    /// The check `expr` calls, if it is a call to one.
    fn check(
        &self,
        function: LocalDefId,
        typeck: &'tcx TypeckResults<'tcx>,
        expr: &'tcx Expr<'tcx>,
    ) -> Option<Check> {
        let tcx = self.tcx;
        let ExprKind::Call(callee, args) = expr.kind else {
            return None;
        };
        let ty::FnDef(def_id, _) = *typeck.expr_ty_adjusted_opt(callee)?.kind() else {
            return None;
        };
        if tcx.crate_name(def_id.krate).as_str() != CHECKS_CRATE
            || tcx.opt_parent(def_id) != Some(def_id.krate.as_def_id())
        {
            return None;
        }
        let (property, encode, decode) = match tcx.item_name(def_id).as_str() {
            "roundtrip" => (CodecProperty::Roundtrip, args.get(1)?, args.get(2)?),
            "canonical" => (CodecProperty::Canonical, args.get(2)?, args.get(1)?),
            _ => return None,
        };
        Some(Check {
            property,
            span: expr.span,
            hir_id: expr.hir_id,
            encode: self.reach(function, typeck, encode),
            decode: self.reach(function, typeck, decode),
            spans: (encode.span, decode.span),
        })
    }

    /// What the argument `arg` reaches, `None` if the lint can't follow
    /// it.
    fn reach(
        &self,
        function: LocalDefId,
        typeck: &'tcx TypeckResults<'tcx>,
        arg: &'tcx Expr<'tcx>,
    ) -> Option<HashSet<DefId>> {
        let tcx = self.tcx;
        let mut arg = arg;
        while let ExprKind::AddrOf(_, _, inner) = arg.kind {
            arg = inner;
        }
        let mut reached = HashSet::new();
        match arg.kind {
            ExprKind::Closure(closure) => {
                let body = tcx.hir_body(closure.body);
                let mut found = Vec::new();
                let mut walker = Walker {
                    tcx,
                    visit: |expr: &'tcx Expr<'tcx>| found.push(expr),
                };
                walker.visit_expr(body.value);
                for expr in found {
                    reached.extend(self.named(function, typeck, expr));
                }
            }
            ExprKind::Path(_) => {
                let named = self.named(function, typeck, arg);
                if named.is_empty() {
                    return None;
                }
                reached.extend(named);
            }
            _ => return None,
        }
        // Into the helpers, transitively.
        let mut queue: Vec<DefId> = reached.iter().copied().collect();
        let mut walked = HashSet::new();
        while let Some(def_id) = queue.pop() {
            if !(self.helper)(def_id) || !walked.insert(def_id) {
                continue;
            }
            let local = def_id.expect_local();
            let Some(body) = tcx.hir_maybe_body_owned_by(local) else {
                continue;
            };
            let typeck = tcx.typeck(local);
            let mut found = Vec::new();
            let mut walker = Walker {
                tcx,
                visit: |expr: &'tcx Expr<'tcx>| found.push(expr),
            };
            walker.visit_expr(body.value);
            for expr in found {
                for named in self.named(local, typeck, expr) {
                    if reached.insert(named) {
                        queue.push(named);
                    }
                }
            }
        }
        Some(reached)
    }

    /// The functions `expr` itself calls or names: a call's callee, a
    /// method call's method, a function item named as a value; a trait
    /// method resolved to the impl's method where the types say which.
    fn named(
        &self,
        function: LocalDefId,
        typeck: &'tcx TypeckResults<'tcx>,
        expr: &'tcx Expr<'tcx>,
    ) -> Vec<DefId> {
        let found = match expr.kind {
            ExprKind::MethodCall(..) => typeck
                .type_dependent_def(expr.hir_id)
                .filter(|(kind, _)| matches!(kind, DefKind::AssocFn))
                .map(|(_, def_id)| (def_id, typeck.node_args(expr.hir_id))),
            // A path's type says what it names, called or not.
            ExprKind::Path(_) => match typeck.expr_ty_opt(expr).map(|ty| *ty.kind()) {
                Some(ty::FnDef(def_id, args)) => Some((def_id, args.skip_binder())),
                _ => None,
            },
            _ => None,
        };
        found
            .map(|(def_id, args)| vec![self.resolved(function, def_id, args)])
            .unwrap_or_default()
    }

    /// The impl method a call to trait method `def_id` with `args` runs,
    /// where the types say which; else `def_id`.
    fn resolved(&self, function: LocalDefId, def_id: DefId, args: GenericArgsRef<'tcx>) -> DefId {
        let tcx = self.tcx;
        if tcx.trait_of_assoc(def_id).is_none()
            || args.len() != tcx.generics_of(def_id).count()
            || args.has_escaping_bound_vars()
        {
            return def_id;
        }
        let typing_env = ty::TypingEnv::post_analysis(tcx, function);
        let Ok(args) =
            tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(args))
        else {
            return def_id;
        };
        match ty::Instance::try_resolve(tcx, typing_env, def_id, args) {
            Ok(Some(instance)) => match instance.def {
                ty::InstanceKind::Item(impl_fn) => impl_fn,
                _ => def_id,
            },
            _ => def_id,
        }
    }

    /// Whether `def_id` may be one side of a claim: a function of the
    /// workspace, not one of the checks' crate.
    fn candidate(&self, def_id: DefId) -> bool {
        (self.in_workspace)(def_id)
            && self.tcx.crate_name(def_id.krate).as_str() != CHECKS_CRATE
            && matches!(self.tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)
    }

    /// The `(encoder, decoder)` pairs `check` is evidence for, sorted.
    fn pairs(&self, check: &Check) -> Vec<(DefId, DefId)> {
        let tcx = self.tcx;
        let (Some(encode), Some(decode)) = (&check.encode, &check.decode) else {
            return Vec::new();
        };
        let candidate = |def_id: &&DefId| self.candidate(**def_id);
        let mut pairs = BTreeMap::new();
        for encoder in encode.iter().filter(candidate) {
            for decoder in decode.iter().filter(candidate) {
                if encoder == decoder {
                    continue;
                }
                let counts = match encoder.as_local() {
                    Some(local) => self.claims.iter().any(|claim| {
                        claim.encoder == local
                            && claim.property == check.property
                            && claim.decoder == *decoder
                    }),
                    None => true,
                };
                if counts {
                    pairs.insert(
                        (codec::key(tcx, *encoder), codec::key(tcx, *decoder)),
                        (*encoder, *decoder),
                    );
                }
            }
        }
        pairs.into_values().collect()
    }
}

/// Reports `warrant_tested` at `check` in the test `test`: what it is
/// evidence for, or, when nothing, the functions of the workspace each
/// side reaches.
fn report(
    cx: &LateContext<'_>,
    finder: &Finder<'_, '_>,
    test: &str,
    check: &Check,
    pairs: &[(DefId, DefId)],
) {
    let tcx = cx.tcx;
    let property = check.property;
    let (message, span_notes, helps) = if pairs.is_empty() {
        let side = |reached: &Option<HashSet<DefId>>, span: Span, what: &str| {
            let note = match reached {
                None => format!(
                    "the lint can't follow this {what} argument: write a closure, or name the \
                     function"
                ),
                Some(reached) => {
                    let mut names: Vec<String> = reached
                        .iter()
                        .filter(|def_id| finder.candidate(**def_id))
                        .map(|def_id| format!("`{}`", codec::key(tcx, *def_id)))
                        .collect();
                    names.sort();
                    names.dedup();
                    if names.is_empty() {
                        format!("this {what} argument reaches no function of the workspace")
                    } else {
                        format!("this {what} argument reaches {}", names.join(", "))
                    }
                }
            };
            (span, note)
        };
        (
            format!("this `{property}` check in `{test}` is evidence for no claim"),
            vec![
                side(&check.encode, check.spans.0, "encode"),
                side(&check.decode, check.spans.1, "decode"),
            ],
            vec![format!(
                "a check backs a `{property}(...)` claim when its encode argument reaches the \
                 encoder and its decode argument the decoder the claim names"
            )],
        )
    } else {
        let pairs: Vec<String> = pairs
            .iter()
            .map(|(encoder, decoder)| {
                format!(
                    "`{} -> {}`",
                    codec::key(tcx, *encoder),
                    codec::key(tcx, *decoder)
                )
            })
            .collect();
        (
            format!(
                "this `{property}` check in `{test}` is evidence for {}",
                pairs.join(", ")
            ),
            Vec::new(),
            Vec::new(),
        )
    };
    tcx.emit_node_span_lint(
        WARRANT_TESTED,
        check.hir_id,
        check.span,
        ClaimDiag {
            message,
            span_notes,
            notes: Vec::new(),
            helps,
        },
    );
}

/// Every expression of a body, with the closures in it (bodies that share
/// its type-check results); other nested bodies (constants) are left out.
struct Walker<'tcx, F> {
    tcx: TyCtxt<'tcx>,
    visit: F,
}

impl<'tcx, F: FnMut(&'tcx Expr<'tcx>)> Visitor<'tcx> for Walker<'tcx, F> {
    type NestedFilter = OnlyBodies;

    fn maybe_tcx(&mut self) -> TyCtxt<'tcx> {
        self.tcx
    }

    fn visit_nested_body(&mut self, id: rustc_hir::BodyId) {
        let owner = self.tcx.hir_body_owner_def_id(id).to_def_id();
        if self.tcx.is_typeck_child(owner) {
            intravisit::walk_body(self, self.tcx.hir_body(id));
        }
    }

    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        (self.visit)(expr);
        intravisit::walk_expr(self, expr);
    }
}
