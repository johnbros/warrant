//! Dylint library that checks Warrant claims.
//!
//! The check is modular. A function with a claim is checked against what its
//! callees *declare*, never against their bodies. If every declared function
//! passes, an effect any number of calls deep is still accounted for, because
//! each link in the chain had to declare it. That keeps the analysis local,
//! fast, and independent of the order functions are visited in.
//!
//! A callee declares its claims with `#[warrant(...)]`. Code the user can't
//! annotate (the standard library, other crates) gets claims from a table
//! instead; see [`config`] and `std.toml`. A callee with neither is unknown.
//! It is reported, not assumed pure.

#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_lint;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;

mod config;
mod paths;

use std::borrow::Cow;
use std::sync::Arc;

use dylint_linting::{declare_lint, impl_lint_pass};
use rustc_errors::{Diag, DiagCtxtHandle, Diagnostic, Level};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::DefId;
use rustc_hir::{Expr, ExprKind};
use rustc_lint::{LateContext, LateLintPass, LintContext, LintStore};
use rustc_middle::ty::{self, GenericArgsRef, Ty};
use rustc_session::Session;
use rustc_span::Span;
use warrant_core::{Claims, Effect, Entry};

use crate::config::{Config, Origin};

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
    /// A function has claims if it carries a `#[warrant(...)]` attribute or,
    /// for code outside the crate being checked, if the claims table has an
    /// entry for it: the built-in table for the standard library, extended
    /// by `[warrant_lint.claims]` in the workspace's `dylint.toml`.
    ///
    /// ### Why is this bad?
    ///
    /// The callee's effects are unknown, so the caller's claim cannot be
    /// checked. Warrant does not assume an undeclared function is pure.
    pub WARRANT_UNKNOWN_CALLEE,
    Warn,
    "a function with a `#[warrant]` claim calls a function whose claims are unknown"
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

impl_lint_pass!(Warrant => [WARRANT_EFFECTS, WARRANT_IDEMPOTENT, WARRANT_UNKNOWN_CALLEE]);

/// The lint pass. Holds the claims table, read once per compiler session.
struct Warrant {
    config: Arc<Config>,
}

/// Registers the lints with rustc. Dylint calls this when it loads the library.
#[unsafe(no_mangle)]
pub fn register_lints(sess: &Session, lint_store: &mut LintStore) {
    dylint_linting::init_config(sess);
    let config = Arc::new(Config::load());
    lint_store.register_lints(&[WARRANT_EFFECTS, WARRANT_IDEMPOTENT, WARRANT_UNKNOWN_CALLEE]);
    lint_store.register_late_lint_pass(Box::new(move |_| {
        Box::new(Warrant {
            config: Arc::clone(&config),
        })
    }));
}

impl<'tcx> LateLintPass<'tcx> for Warrant {
    fn check_crate(&mut self, cx: &LateContext<'tcx>) {
        // A bad entry is an error, not a warning: a claim the user meant to
        // state is missing, and lints may pass that should not.
        for error in &self.config.errors {
            cx.tcx.dcx().err(format!("warrant_lint: {error}"));
        }
    }

    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        let Some(call) = call_of(cx, expr) else {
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
        let caller_name = cx.tcx.def_path_str(caller);
        let site = Site {
            caller,
            caller_name: &caller_name,
            caller_claims: &caller_claims,
            span: report_span(cx, expr.span),
        };

        let callee = self.resolve(cx, call.def_id, call.self_type(cx));
        check_call(cx, &site, &callee, None);

        // A table entry vouches for the function it names, not for functions
        // handed to it: `ids.iter().map(save_user)` calls `save_user`.
        // Closures written inline are already covered, because the calls in
        // their bodies count against the enclosing function.
        if matches!(callee.claims, Some((_, Source::Table(_)))) {
            for arg in call.arg_exprs {
                self.check_function_value(cx, &site, &callee, arg);
            }
        }
    }
}

impl Warrant {
    /// Finds the claims of `def_id`. `self_ty` is, for a trait method, the
    /// type it is called on.
    ///
    /// A `#[warrant]` claim on the function itself always wins. Otherwise,
    /// for a function outside the crate being checked, the claims table is
    /// consulted. A trait method called on a concrete foreign type is first
    /// looked up under that type (`std::fs::File::read_to_string`), then
    /// under the trait (`std::io::Read::read_to_string`).
    fn resolve<'a, 'tcx>(
        &'a self,
        cx: &LateContext<'tcx>,
        def_id: DefId,
        self_ty: Option<Ty<'tcx>>,
    ) -> Callee<'a> {
        let tcx = cx.tcx;
        if let Some(claims) = claims_of(cx, def_id) {
            return Callee {
                def_id,
                name: tcx.def_path_str(def_id),
                claims: Some((Cow::Owned(claims), Source::Marker)),
                keys: Vec::new(),
            };
        }
        // Local code is annotated, not tabled.
        if def_id.is_local() {
            return Callee {
                def_id,
                name: tcx.def_path_str(def_id),
                claims: None,
                keys: Vec::new(),
            };
        }

        let path = paths::function_path(tcx, def_id);
        let typed = self_ty
            .filter(|ty| paths::is_foreign_type(*ty))
            .and_then(|ty| paths::type_path(tcx, ty))
            .map(|ty| format!("{ty}::{}", tcx.item_name(def_id)));

        for key in [&typed, &path].into_iter().flatten() {
            if let Some(entry) = self.config.table.lookup(key) {
                return Callee {
                    def_id,
                    name: key.clone(),
                    claims: Some((Cow::Borrowed(&entry.claims), Source::Table(entry))),
                    keys: Vec::new(),
                };
            }
        }
        Callee {
            def_id,
            name: path.clone().unwrap_or_else(|| tcx.def_path_str(def_id)),
            claims: None,
            keys: [path, typed].into_iter().flatten().collect(),
        }
    }

    /// Checks an argument passed to a function whose claims come from the
    /// table, in case the argument is a function the callee may call.
    fn check_function_value<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        outer: &Callee<'_>,
        arg: &'tcx Expr<'tcx>,
    ) {
        let tcx = cx.tcx;
        let ty = cx.typeck_results().expr_ty(arg).peel_refs();
        let opaque = match *ty.kind() {
            // A named function: check it as if it were called here.
            ty::FnDef(def_id, args) => {
                let passed = self.resolve(cx, def_id, self_type(cx, def_id, args.skip_binder()));
                let site = Site {
                    span: report_span(cx, arg.span),
                    ..*site
                };
                check_call(cx, &site, &passed, Some(&outer.name));
                return;
            }
            ty::FnPtr(..) => true,
            // A closure defined in this function has had its body checked.
            ty::Closure(def_id, _) => tcx.typeck_root_def_id(def_id) != site.caller,
            ty::Dynamic(predicates, ..) => predicates
                .principal_def_id()
                .is_some_and(|trait_id| tcx.is_fn_trait(trait_id)),
            ty::Param(_) => cx.param_env.caller_bounds().any(|clause| {
                clause.as_trait_clause().is_some_and(|bound| {
                    let bound = bound.skip_binder();
                    bound.self_ty() == ty && tcx.is_fn_trait(bound.def_id())
                })
            }),
            ty::Alias(
                _,
                ty::AliasTy {
                    kind: ty::AliasTyKind::Opaque { def_id },
                    ..
                },
            ) => tcx.item_bounds(def_id).skip_binder().iter().any(|clause| {
                clause
                    .as_trait_clause()
                    .is_some_and(|bound| tcx.is_fn_trait(bound.skip_binder().def_id()))
            }),
            _ => false,
        };
        if opaque {
            cx.emit_span_lint(
                WARRANT_UNKNOWN_CALLEE,
                report_span(cx, arg.span),
                ClaimDiag {
                    message: format!(
                        "`{}` passes a function value to `{}`, which may call it",
                        site.caller_name, outer.name
                    ),
                    span_note: None,
                    notes: vec![format!(
                        "what the function value does is unknown, so this call cannot be \
                         checked; the claims on `{}` don't cover what it is given",
                        outer.name
                    )],
                    help: None,
                },
            );
        }
    }
}

/// A call from a function with claims, as seen from the caller.
#[derive(Clone, Copy)]
struct Site<'a> {
    caller: DefId,
    /// Path of the calling function.
    caller_name: &'a str,
    caller_claims: &'a Claims,
    /// Where to report: the call, or the outermost macro call it came from.
    span: Span,
}

/// A called function and what is known about it.
struct Callee<'a> {
    def_id: DefId,
    /// How diagnostics name it: its path, or the table key that matched.
    name: String,
    claims: Option<(Cow<'a, Claims>, Source<'a>)>,
    /// For an unknown foreign function, the table keys that would cover it.
    keys: Vec<String>,
}

/// Where a callee's claims come from.
enum Source<'a> {
    /// Its own `#[warrant(...)]` attribute.
    Marker,
    /// A claims-table entry.
    Table(&'a Entry<Origin>),
}

/// Runs every check on one call. `passed_to` is set when the callee is not
/// called here but handed to a function that may call it.
fn check_call(cx: &LateContext<'_>, site: &Site<'_>, callee: &Callee<'_>, passed_to: Option<&str>) {
    let Some((callee_claims, source)) = &callee.claims else {
        report_unknown(cx, site, callee, passed_to);
        return;
    };
    let mut notes = Vec::new();
    if let Some(outer) = passed_to {
        notes.push(format!(
            "`{}` is passed to `{outer}`, which may call it",
            callee.name
        ));
    }
    let span_note = match source {
        Source::Marker => Some((
            cx.tcx.def_span(callee.def_id),
            format!("`{}` is declared here", callee.name),
        )),
        Source::Table(entry) => {
            notes.push(format!(
                "the claims on `{}` come from {}: `{entry}`",
                callee.name, entry.source
            ));
            None
        }
    };
    let context = Context { span_note, notes };

    // The two checks are independent, so one call can fail both. Each is
    // reported under its own lint, so either can be allowed on its own.
    check_effects(cx, site, callee, callee_claims, &context);
    if site.caller_claims.is_idempotent() {
        check_idempotent(cx, site, callee, callee_claims, &context);
    }
}

/// What every diagnostic about one callee says about where its claims came
/// from.
struct Context {
    span_note: Option<(Span, String)>,
    notes: Vec<String>,
}

/// Reports `call` if the callee declares effects the caller does not.
fn check_effects(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    callee_claims: &Claims,
    context: &Context,
) {
    let undeclared: Vec<Effect> = callee_claims
        .effects
        .difference(&site.caller_claims.effects)
        .copied()
        .collect();
    if undeclared.is_empty() {
        return;
    }
    let caller = site.caller_name;
    let callee = &callee.name;
    let effects = list_effects(&undeclared);
    let message = if site.caller_claims.is_pure() {
        format!("`{caller}` is declared `pure` but calls `{callee}`, which has {effects}")
    } else {
        format!("`{caller}` calls `{callee}`, which has {effects} that `{caller}` does not declare")
    };
    cx.emit_span_lint(
        WARRANT_EFFECTS,
        site.span,
        ClaimDiag {
            message,
            span_note: context.span_note.clone(),
            notes: context.notes.clone(),
            help: None,
        },
    );
}

/// Reports `call`, made from an `idempotent` function, if the callee is not
/// safe to call again. The rule itself lives in `warrant-core`.
fn check_idempotent(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    callee_claims: &Claims,
    context: &Context,
) {
    let hazards = callee_claims.retry_hazards();
    if hazards.is_empty() {
        return;
    }
    let caller = site.caller_name;
    let callee = &callee.name;
    let pronoun = if hazards.len() == 1 { "it" } else { "them" };
    let mut notes = context.notes.clone();
    notes.push(format!(
        "`{callee}` has {} and is not declared `idempotent`, so a retry may repeat {pronoun}",
        list_effects(&hazards)
    ));
    cx.emit_span_lint(
        WARRANT_IDEMPOTENT,
        site.span,
        ClaimDiag {
            message: format!(
                "`{caller}` is declared `idempotent` but calls `{callee}`, which is not"
            ),
            span_note: context.span_note.clone(),
            notes,
            help: None,
        },
    );
}

/// Reports a call to a function with no claims, saying how to give it some.
fn report_unknown(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    passed_to: Option<&str>,
) {
    let caller = site.caller_name;
    let name = &callee.name;
    let mut notes = Vec::new();
    if let Some(outer) = passed_to {
        notes.push(format!(
            "`{name}` is passed to `{outer}`, which may call it"
        ));
    }
    notes.push("its effects are unknown, so this call cannot be checked".into());
    let (message, help) = if callee.def_id.is_local() {
        (
            format!("`{caller}` calls `{name}`, which has no `#[warrant]` claim"),
            format!("add a `#[warrant(...)]` claim to `{name}`"),
        )
    } else {
        let mut help = if paths::is_std(cx.tcx, callee.def_id) {
            String::from("declare its claims in `dylint.toml`")
        } else {
            format!(
                "if you can edit `{name}`, add a `#[warrant(...)]` claim to it; otherwise \
                 declare its claims in `dylint.toml`"
            )
        };
        help.push_str(", written as in `#[warrant(...)]`:\n[warrant_lint.claims]");
        for key in &callee.keys {
            help.push_str(&format!("\n\"{key}\" = \"...\""));
        }
        if callee.keys.len() > 1 {
            help.push_str("\n(the first line covers every type; the second only this one)");
        }
        (
            format!("`{caller}` calls `{name}`, which has no `#[warrant]` claim or table entry"),
            help,
        )
    };
    cx.emit_span_lint(
        WARRANT_UNKNOWN_CALLEE,
        site.span,
        ClaimDiag {
            message,
            span_note: None,
            notes,
            help: Some(help),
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

/// One Warrant diagnostic: a message, an optional note pointing at another
/// span, notes, and an optional help.
struct ClaimDiag {
    message: String,
    span_note: Option<(Span, String)>,
    notes: Vec<String>,
    help: Option<String>,
}

impl<'a> Diagnostic<'a> for ClaimDiag {
    fn into_diag(self, dcx: DiagCtxtHandle<'a>, level: Level) -> Diag<'a> {
        let mut diag = Diag::new(dcx, level, self.message);
        if let Some((span, note)) = self.span_note {
            diag.span_note(span, note);
        }
        for note in self.notes {
            diag.note(note);
        }
        if let Some(help) = self.help {
            diag.help(help);
        }
        diag
    }
}

/// A direct call: the function called, its generic arguments, and the
/// expressions passed to it (receiver first, for a method call).
struct Call<'tcx> {
    def_id: DefId,
    args: GenericArgsRef<'tcx>,
    arg_exprs: Vec<&'tcx Expr<'tcx>>,
}

/// The function or method a call expression resolves to, if it is a direct
/// call. Calls through function pointers and closure values resolve to
/// nothing here.
fn call_of<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> Option<Call<'tcx>> {
    let typeck = cx.typeck_results();
    match expr.kind {
        ExprKind::Call(callee, args) => {
            let ExprKind::Path(ref qpath) = callee.kind else {
                return None;
            };
            let Res::Def(DefKind::Fn | DefKind::AssocFn, def_id) =
                cx.qpath_res(qpath, callee.hir_id)
            else {
                return None;
            };
            Some(Call {
                def_id,
                args: typeck.node_args(callee.hir_id),
                arg_exprs: args.iter().collect(),
            })
        }
        ExprKind::MethodCall(_, receiver, args, _) => Some(Call {
            def_id: typeck.type_dependent_def_id(expr.hir_id)?,
            args: typeck.node_args(expr.hir_id),
            arg_exprs: std::iter::once(receiver).chain(args).collect(),
        }),
        _ => None,
    }
}

impl<'tcx> Call<'tcx> {
    /// For a call to a trait method, the type it is called on, without
    /// references.
    fn self_type(&self, cx: &LateContext<'tcx>) -> Option<Ty<'tcx>> {
        if let Some(ty) = self_type(cx, self.def_id, self.args) {
            return Some(ty);
        }
        // The calls a `for` loop desugars to (`IntoIterator::into_iter`,
        // `Iterator::next`) record no generic arguments. Their first argument
        // is the receiver, so its type is the type called on.
        let receiver = self.arg_exprs.first()?;
        let method =
            is_trait_method(cx, self.def_id) && cx.tcx.associated_item(self.def_id).is_method();
        method.then(|| cx.typeck_results().expr_ty(receiver).peel_refs())
    }
}

/// For a trait method called with generic arguments `args`, the type it is
/// called on, without references.
fn self_type<'tcx>(
    cx: &LateContext<'tcx>,
    def_id: DefId,
    args: GenericArgsRef<'tcx>,
) -> Option<Ty<'tcx>> {
    if !is_trait_method(cx, def_id) {
        return None;
    }
    Some(args.first()?.as_type()?.peel_refs())
}

fn is_trait_method(cx: &LateContext<'_>, def_id: DefId) -> bool {
    cx.tcx.def_kind(def_id) == DefKind::AssocFn
        && cx.tcx.def_kind(cx.tcx.parent(def_id)) == DefKind::Trait
}

/// Where to report a call. A call written in the source is reported where it
/// is. A call that a macro from another crate produced (`panic!`, `format!`,
/// `?`) has no source of its own, and rustc would drop a lint reported
/// inside it, so it is reported at the macro call in the user's code.
fn report_span(cx: &LateContext<'_>, span: Span) -> Span {
    if span.in_external_macro(cx.sess().source_map()) {
        span.source_callsite()
    } else {
        span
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

#[cfg(test)]
mod tests {
    use dylint_testing::ui::Test;

    const NAME: &str = env!("CARGO_PKG_NAME");

    /// Fixtures that run with no `dylint.toml`: the built-in table only.
    #[test]
    fn ui() {
        for example in ["pass", "fail", "std_pass", "std_fail"] {
            Test::example(NAME, example).run();
        }
    }

    /// Fixtures that run with a `dylint.toml` of their own.
    #[test]
    fn ui_with_config() {
        Test::example(NAME, "config")
            .dylint_toml(include_str!("../ui/config.dylint.toml"))
            .run();
        Test::example(NAME, "bad_config")
            .dylint_toml(include_str!("../ui/bad_config.dylint.toml"))
            .run();
    }
}
