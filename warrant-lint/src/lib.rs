//! Dylint library that checks Warrant claims.
//!
//! The check is modular. A function with a claim is checked against what its
//! callees *declare*, never against their bodies. If every declared function
//! passes, an effect any number of calls deep is still accounted for, because
//! each link in the chain had to declare it. That keeps the analysis local,
//! fast, and independent of the order functions are visited in.
//!
//! A callee with no claim is unknown. It is reported, not assumed pure.

#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_lint;
extern crate rustc_session;
extern crate rustc_span;

use dylint_linting::{declare_lint, declare_lint_pass};
use rustc_errors::{Diag, DiagCtxtHandle, Diagnostic, Level};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::DefId;
use rustc_hir::{Expr, ExprKind};
use rustc_lint::{LateContext, LateLintPass, LintContext, LintStore};
use rustc_session::Session;
use rustc_span::Span;
use warrant_core::{Claims, Effect};

dylint_linting::dylint_library!();

declare_lint! {
    /// ### What it does
    ///
    /// Checks that a function with a `#[warrant(...)]` claim only calls
    /// functions whose declared effects it also declares.
    ///
    /// ### Why is this bad?
    ///
    /// A function's effects are its own plus those of everything it calls. A
    /// `pure` function that reaches a `db_write` is not pure, and every caller
    /// relying on that claim is now wrong.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// #[warrant(effects(db_write))]
    /// fn save(id: u32) {}
    ///
    /// #[warrant(pure)]
    /// fn total(id: u32) {
    ///     save(id); // error: `total` is declared `pure`
    /// }
    /// ```
    pub WARRANT_EFFECTS,
    Deny,
    "a function reaches an effect its `#[warrant]` claim does not declare"
}

declare_lint! {
    /// ### What it does
    ///
    /// Reports calls from a function with a `#[warrant(...)]` claim to a
    /// function that has none.
    ///
    /// ### Why is this bad?
    ///
    /// The callee's effects are unknown, so the caller's claim cannot be
    /// checked. Warrant does not assume an undeclared function is pure.
    pub WARRANT_UNKNOWN_CALLEE,
    Warn,
    "a function with a `#[warrant]` claim calls a function without one"
}

declare_lint! {
    /// ### What it does
    ///
    /// Checks that a function declared `idempotent` only calls functions that
    /// are safe to call again: ones declared `pure` or `idempotent`, or ones
    /// whose declared effects are all retry-safe (`db_read`, `may_panic`).
    ///
    /// ### Why is this bad?
    ///
    /// `idempotent` tells callers a retry is safe. If the function calls
    /// something that writes, touches the filesystem or the network without
    /// itself being `idempotent`, a retry repeats that effect, and every
    /// caller that retries on the strength of the claim is now wrong.
    ///
    /// `idempotent` is asserted on the function that first claims it (an
    /// upsert, say) and checked on every `idempotent` function above it.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// #[warrant(effects(network))]
    /// fn charge_card(id: u32) {}
    ///
    /// #[warrant(idempotent, effects(network))]
    /// fn retry_charge(id: u32) {
    ///     charge_card(id); // error: `charge_card` is not idempotent
    /// }
    /// ```
    pub WARRANT_IDEMPOTENT,
    Deny,
    "a function declared `idempotent` calls one that is not safe to repeat"
}

declare_lint_pass!(Warrant => [WARRANT_EFFECTS, WARRANT_IDEMPOTENT, WARRANT_UNKNOWN_CALLEE]);

/// Registers the lints with rustc. Dylint calls this when it loads the library.
#[unsafe(no_mangle)]
pub fn register_lints(sess: &Session, lint_store: &mut LintStore) {
    dylint_linting::init_config(sess);
    lint_store.register_lints(&[WARRANT_EFFECTS, WARRANT_IDEMPOTENT, WARRANT_UNKNOWN_CALLEE]);
    lint_store.register_late_lint_pass(Box::new(|_| Box::new(Warrant)));
}

impl<'tcx> LateLintPass<'tcx> for Warrant {
    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        let Some(callee) = callee_of(cx, expr) else {
            return;
        };
        let Some(body) = cx.enclosing_body else {
            return;
        };
        // A call inside a closure counts against the function that owns the
        // closure, so climb to the outermost body owner.
        let owner = cx.tcx.hir_body_owner_def_id(body).to_def_id();
        let caller = cx.tcx.typeck_root_def_id(owner);

        let Some(caller_claims) = claims_of(cx, caller) else {
            return;
        };
        let call = Call {
            span: expr.span,
            caller: cx.tcx.def_path_str(caller),
            callee: cx.tcx.def_path_str(callee),
            callee_span: cx.tcx.def_span(callee),
        };

        let Some(callee_claims) = claims_of(cx, callee) else {
            cx.emit_span_lint(
                WARRANT_UNKNOWN_CALLEE,
                call.span,
                ClaimDiag {
                    message: format!(
                        "`{}` calls `{}`, which has no `#[warrant]` claim",
                        call.caller, call.callee
                    ),
                    note: Some("its effects are unknown, so this call cannot be checked".into()),
                    span_note: None,
                },
            );
            return;
        };

        // The two checks are independent, so one call can fail both. Each is
        // reported under its own lint, so either can be allowed on its own.
        check_effects(cx, &call, &caller_claims, &callee_claims);
        if caller_claims.is_idempotent() {
            check_idempotent(cx, &call, &callee_claims);
        }
    }
}

/// A direct call from a function with a claim, named for diagnostics.
struct Call {
    /// The call expression.
    span: Span,
    /// Path of the calling function.
    caller: String,
    /// Path of the called function.
    callee: String,
    /// Where the called function is declared.
    callee_span: Span,
}

impl Call {
    fn declared_here(&self) -> Option<(Span, String)> {
        Some((
            self.callee_span,
            format!("`{}` is declared here", self.callee),
        ))
    }
}

/// Reports `call` if the callee declares effects the caller does not.
fn check_effects(
    cx: &LateContext<'_>,
    call: &Call,
    caller_claims: &Claims,
    callee_claims: &Claims,
) {
    let undeclared: Vec<Effect> = callee_claims
        .effects
        .difference(&caller_claims.effects)
        .copied()
        .collect();
    if undeclared.is_empty() {
        return;
    }
    let Call { caller, callee, .. } = call;
    let effects = list_effects(&undeclared);
    let message = if caller_claims.is_pure() {
        format!("`{caller}` is declared `pure` but calls `{callee}`, which has {effects}")
    } else {
        format!("`{caller}` calls `{callee}`, which has {effects} that `{caller}` does not declare")
    };
    cx.emit_span_lint(
        WARRANT_EFFECTS,
        call.span,
        ClaimDiag {
            message,
            note: None,
            span_note: call.declared_here(),
        },
    );
}

/// Reports `call`, made from an `idempotent` function, if the callee is not
/// safe to call again. The rule itself lives in `warrant-core`.
fn check_idempotent(cx: &LateContext<'_>, call: &Call, callee_claims: &Claims) {
    let hazards = callee_claims.retry_hazards();
    if hazards.is_empty() {
        return;
    }
    let Call { caller, callee, .. } = call;
    let pronoun = if hazards.len() == 1 { "it" } else { "them" };
    cx.emit_span_lint(
        WARRANT_IDEMPOTENT,
        call.span,
        ClaimDiag {
            message: format!(
                "`{caller}` is declared `idempotent` but calls `{callee}`, which is not"
            ),
            note: Some(format!(
                "`{callee}` has {} and is not declared `idempotent`, so a retry may repeat {pronoun}",
                list_effects(&hazards)
            )),
            span_note: call.declared_here(),
        },
    );
}

/// "effect `a`" or "effects `a`, `b`".
fn list_effects(effects: &[Effect]) -> String {
    let names = effects
        .iter()
        .map(|effect| format!("`{effect}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let noun = if effects.len() == 1 {
        "effect"
    } else {
        "effects"
    };
    format!("{noun} {names}")
}

/// One Warrant diagnostic: a message, plus an optional note and an optional
/// note pointing at another span.
struct ClaimDiag {
    message: String,
    note: Option<String>,
    span_note: Option<(Span, String)>,
}

impl<'a> Diagnostic<'a> for ClaimDiag {
    fn into_diag(self, dcx: DiagCtxtHandle<'a>, level: Level) -> Diag<'a> {
        let mut diag = Diag::new(dcx, level, self.message);
        if let Some((span, note)) = self.span_note {
            diag.span_note(span, note);
        }
        if let Some(note) = self.note {
            diag.note(note);
        }
        diag
    }
}

/// The function or method a call expression resolves to, if it is a direct
/// call. Calls through function pointers and closure values resolve to
/// nothing here.
fn callee_of<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> Option<DefId> {
    match expr.kind {
        ExprKind::Call(callee, _) => {
            let ExprKind::Path(ref qpath) = callee.kind else {
                return None;
            };
            match cx.qpath_res(qpath, callee.hir_id) {
                Res::Def(DefKind::Fn | DefKind::AssocFn, def_id) => Some(def_id),
                _ => None,
            }
        }
        ExprKind::MethodCall(..) => cx.typeck_results().type_dependent_def_id(expr.hir_id),
        _ => None,
    }
}

/// The claims declared on `def_id`, read from the marker `warrant-macros`
/// leaves behind.
fn claims_of(cx: &LateContext<'_>, def_id: DefId) -> Option<Claims> {
    // `get_all_attrs` is deprecated in favour of `find_attr!` for attributes
    // rustc parses itself. The marker is free text in a doc attribute, which
    // is the case the deprecation note says this method is still for.
    #[allow(deprecated)]
    let attrs = cx.tcx.get_all_attrs(def_id);
    attrs
        .iter()
        .filter_map(|attr| attr.doc_str())
        .find_map(|doc| Claims::from_marker(doc.as_str()))
        .and_then(Result::ok)
}

#[test]
fn ui() {
    dylint_testing::ui_test_examples(env!("CARGO_PKG_NAME"));
}
