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
//! It is reported, not assumed pure. So is a call through a function value
//! (a function pointer, `dyn Fn`, generic `F: Fn`), whose target can't be
//! named. In a function declared `pure`, or `idempotent` or `deterministic`
//! (not asserted), that is an error, `warrant_unverified`, since the claim
//! can't be shown at all; elsewhere it is a warning, `warrant_unknown_callee`,
//! naming the claim it leaves unchecked.
//!
//! A function declared `deterministic` may only call functions that are
//! `deterministic` too (`warrant_deterministic`).
//!
//! A call through a trait is checked against the trait method's claims, so
//! the crate's impls of that trait are held to them too: an impl method with
//! its own `#[warrant]` must claim no more, and one without is checked as if
//! it carried the trait method's claims.

#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_lint;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_structures;

mod config;
mod paths;
mod snapshot;

use std::borrow::Cow;
use std::sync::Arc;

use dylint_linting::{declare_lint, impl_lint_pass};
use rustc_errors::{Diag, DiagCtxtHandle, Diagnostic, Level};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::DefId;
use rustc_hir::{Expr, ExprKind, ImplItem, ImplItemKind, OpaqueTyOrigin};
use rustc_lint::{LateContext, LateLintPass, Lint, LintContext, LintStore};
use rustc_middle::ty::{self, GenericArgsRef, Ty, TypeVisitableExt};
use rustc_session::Session;

use rustc_span::{DesugaringKind, Span};
use warrant_core::{Claims, Effect, Entry, Property};

use crate::config::{Config, Origin};

dylint_linting::dylint_library!();

declare_lint! {
    /// ### What it does
    ///
    /// Checks that a function with a `#[warrant(...)]` claim only calls
    /// functions whose declared effects it also declares, and that a trait
    /// impl method declares no effects the trait method it implements does
    /// not. An impl method without a claim is held to the trait method's.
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
    /// function that has none, and calls whose target it can't name: through
    /// a function pointer, `dyn Fn`, generic `F: Fn` or a closure made
    /// elsewhere, or an `.await` on a future made elsewhere.
    ///
    /// A function has claims if it carries a `#[warrant(...)]` attribute or,
    /// for code outside the crate being checked, if the claims table has an
    /// entry for it: the built-in table for the standard library, extended
    /// by `[warrant_lint.claims]` in the workspace's `dylint.toml`.
    ///
    /// This lint covers callers whose claim is only `effects(...)`, or an
    /// asserted `idempotent` or `deterministic`. In a function declared
    /// `pure`, or (not asserted) `idempotent` or `deterministic`, the same
    /// call is an error instead, under `warrant_unverified`; each call gets
    /// one diagnostic or the other.
    ///
    /// ### Why is this bad?
    ///
    /// The callee's effects are unknown, so the caller's declared effects
    /// are not fully checked. Warrant does not assume an undeclared function
    /// is pure.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// fn undeclared(id: u32) {}
    ///
    /// #[warrant(effects(db_read))]
    /// fn load(id: u32) {
    ///     undeclared(id); // warning: `effects(db_read)` is not fully checked
    /// }
    /// ```
    pub WARRANT_UNKNOWN_CALLEE,
    Warn,
    "a function with a `#[warrant]` claim calls a function whose claims are unknown"
}

declare_lint! {
    /// ### What it does
    ///
    /// Reports calls from a function declared `pure`, or `idempotent` or
    /// `deterministic` without `assert(...)`, to a function with no claims,
    /// and calls whose target it can't name, exactly as
    /// `warrant_unknown_callee` does for other claims, but as an error. A
    /// call that leaves more than one of them unverified is reported once,
    /// naming them all.
    ///
    /// An unannotated trait impl method held to a trait method's `pure`,
    /// `idempotent` or `deterministic` is checked the same way.
    ///
    /// ### Why is this bad?
    ///
    /// `pure`, `idempotent` and `deterministic` are promises about
    /// everything the function does, and they are the claims callers lean on
    /// most: a `pure` result gets cached, an `idempotent` call gets retried,
    /// a `deterministic` result gets compared with another machine's. None
    /// holds unless every call in the body is known to keep to it, so a
    /// function with an unknown call can't be shown to have the property. As
    /// a warning, a build full of such calls stays green while the claims
    /// are unchecked.
    ///
    /// To accept one such function deliberately, `#[allow]` or `#[expect]`
    /// this lint on it; `warrant_unknown_callee` keeps its meaning elsewhere.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// fn undeclared(id: u32) -> u32 { id }
    ///
    /// #[warrant(pure)]
    /// fn total(id: u32) -> u32 {
    ///     undeclared(id) // error: `total` can't be shown `pure`
    /// }
    /// ```
    pub WARRANT_UNVERIFIED,
    Deny,
    "a function declared `pure`, `idempotent` or `deterministic` calls a function whose claims \
     are unknown"
}

declare_lint! {
    /// ### What it does
    ///
    /// Checks that a function declared `idempotent` only calls functions that
    /// are safe to call again: ones declared `pure` or `idempotent`, or ones
    /// whose declared effects are all retry-safe (`clock`, `console`,
    /// `db_read`, `env`, `may_panic`, `random`).
    /// An impl of a trait method declared `idempotent` must be safe to call
    /// again by the same rule.
    ///
    /// ### Why is this bad?
    ///
    /// `idempotent` tells callers a retry is safe. If the function calls
    /// something that writes, touches the filesystem or the network without
    /// itself being `idempotent`, a retry repeats that effect, and every
    /// caller that retries on the strength of the claim is now wrong.
    ///
    /// `idempotent` is asserted on the function that first claims it (an
    /// upsert, say), written `assert(idempotent)`, and checked on every
    /// `idempotent` function above it. An asserted function's body is not
    /// checked by this lint; its effects still are, by `warrant_effects`.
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

declare_lint! {
    /// ### What it does
    ///
    /// Checks that a function declared `deterministic` only calls functions
    /// that are `deterministic` too: declared so with `#[warrant(...)]`
    /// (checked or asserted), or, for code outside the crate being checked,
    /// given `deterministic` by a claims-table entry. An impl of a trait
    /// method declared `deterministic` must be `deterministic` itself.
    ///
    /// A callee whose effects a `deterministic` function can't have (any
    /// but `may_panic`) is reported by `warrant_effects` instead, once.
    ///
    /// ### Why is this bad?
    ///
    /// `deterministic` tells callers the same arguments give the same result
    /// on every run and machine, which is what replaying a log on another
    /// machine relies on. `pure` is not enough: a `pure` function may read an
    /// atomic another thread changed, or iterate a `HashMap`, whose order
    /// differs between runs. So `pure` does not imply `deterministic`.
    ///
    /// Where determinism is first claimed over code that is not (collecting
    /// from a `HashMap`, then sorting), write `assert(deterministic)`: the
    /// body is not checked by this lint, its effects still are.
    ///
    /// Not checked: built-in arithmetic on floats, which is not a call;
    /// `usize`'s width; `unsafe` code; `Drop` impls; impls in other crates
    /// of traits the table says are `deterministic`.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// #[warrant(pure)]
    /// fn tick_count(counter: &AtomicU64) -> u64 { counter.load(Relaxed) }
    ///
    /// #[warrant(deterministic)]
    /// fn step(counter: &AtomicU64) -> u64 {
    ///     tick_count(counter) // error: `tick_count` is not `deterministic`
    /// }
    /// ```
    pub WARRANT_DETERMINISTIC,
    Deny,
    "a function declared `deterministic` calls one that is not"
}

impl_lint_pass!(Warrant => [
    WARRANT_DETERMINISTIC,
    WARRANT_EFFECTS,
    WARRANT_IDEMPOTENT,
    WARRANT_UNKNOWN_CALLEE,
    WARRANT_UNVERIFIED
]);

/// The lint pass. Holds the claims table, read once per compiler session.
struct Warrant {
    config: Arc<Config>,
}

/// Registers the lints with rustc. Dylint calls this when it loads the library.
#[unsafe(no_mangle)]
pub fn register_lints(sess: &Session, lint_store: &mut LintStore) {
    dylint_linting::init_config(sess);
    let config = Arc::new(Config::load());
    lint_store.register_lints(&[
        WARRANT_DETERMINISTIC,
        WARRANT_EFFECTS,
        WARRANT_IDEMPOTENT,
        WARRANT_UNKNOWN_CALLEE,
        WARRANT_UNVERIFIED,
    ]);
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

    /// Writes the claims snapshot, if `dylint.toml` asks for one. This runs
    /// after every other check, and also when they found violations: the
    /// snapshot records what is claimed, not whether it holds.
    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        if let Some(dir) = &self.config.snapshot {
            snapshot::write(cx, dir);
        }
    }

    fn check_impl_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx ImplItem<'tcx>) {
        if let ImplItemKind::Fn(..) = item.kind {
            self.check_conformance(cx, item.owner_id.to_def_id());
        }
    }

    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        let Some(body) = cx.enclosing_body else {
            return;
        };
        // A call inside a closure (or an `async` block) counts against the
        // function that owns it, so climb to the outermost body owner.
        let owner = cx.tcx.hir_body_owner_def_id(body).to_def_id();
        let caller = cx.tcx.typeck_root_def_id(owner);

        let Some(call) = call_of(cx, expr, caller) else {
            return;
        };
        let Some(governing) = self.governing(cx, caller) else {
            return;
        };
        let caller_name = cx.tcx.def_path_str(caller);
        let site = Site {
            caller,
            caller_name: &caller_name,
            caller_claims: &governing.claims,
            inherited: governing.inherited.as_ref(),
            span: report_span(cx, expr.span),
        };

        let call = match call {
            CallKind::Direct(call) => call,
            CallKind::Value(ty) => {
                report_value_call(cx, &site, ty);
                return;
            }
        };
        // `x.await` desugars to `IntoFuture::into_future(x)`, then a loop of
        // `Future::poll(Pin::new_unchecked(..), get_context(..))`. What runs
        // is the awaited future, so that is what is checked, once.
        if expr.span.desugaring_kind() == Some(DesugaringKind::Await) {
            if Some(call.def_id) == cx.tcx.lang_items().into_future_fn()
                && let Some(awaited) = call.arg_exprs.first()
            {
                self.check_await(cx, &site, awaited);
            }
            return;
        }
        let callee = self.resolve(cx, call.def_id, Some(call.args), call.self_type(cx));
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
    /// The claims the body of `def_id` is checked against, if any: its own
    /// `#[warrant]`, or, for a trait impl method without one, the claims on
    /// the trait method it implements.
    ///
    /// Callers that reach the impl through the trait were checked against the
    /// trait method's claims, so an impl that says nothing is held to them,
    /// exactly as if it had repeated them in its own attribute. An assertion
    /// on the trait method is not inherited: it vouches for the trait
    /// method's own default body, and an impl that says nothing has its body
    /// checked against a plain `idempotent` or `deterministic`.
    fn governing<'a>(&'a self, cx: &LateContext<'_>, def_id: DefId) -> Option<Governing<'a>> {
        if let Some(claims) = claims_of(cx, def_id) {
            return Some(Governing {
                claims,
                inherited: None,
            });
        }
        let trait_fn = cx.tcx.trait_item_of(def_id)?;
        let bound = self.resolve(cx, trait_fn, None, None);
        let (claims, _) = bound.claims.as_ref()?;
        Some(Governing {
            claims: claims.without_assertions(),
            inherited: Some(bound),
        })
    }

    /// Checks that a trait impl method with its own `#[warrant]` claims no
    /// more than the trait method it implements. (One without a claim is
    /// held to the trait method's claims instead; see [`Self::governing`].)
    fn check_conformance(&self, cx: &LateContext<'_>, impl_fn: DefId) {
        let tcx = cx.tcx;
        let Some(claims) = claims_of(cx, impl_fn) else {
            return;
        };
        let Some(trait_fn) = tcx.trait_item_of(impl_fn) else {
            return;
        };
        let bound = self.resolve(cx, trait_fn, None, None);
        let Some((bound_claims, source)) = &bound.claims else {
            // A trait method with no claims promises callers nothing, and
            // callers through it are already told its effects are unknown.
            return;
        };
        let excess = claims.excess_over(bound_claims);
        if excess.is_empty() {
            return;
        }

        let name = tcx.def_path_str(impl_fn);
        let trait_name = &bound.name;
        let mut span_notes = Vec::new();
        let mut notes = Vec::new();
        match source {
            Source::Marker => span_notes.push((
                tcx.def_span(bound.def_id),
                format!("`{trait_name}` is declared here"),
            )),
            Source::Table(entries) => notes.push(table_note(trait_name, entries)),
        }
        notes.push(format!(
            "calls through the trait are checked against the claims on `{trait_name}`, so \
             every implementation must keep within them"
        ));
        let widen = match source {
            Source::Marker => format!("widen the claim on `{trait_name}`"),
            Source::Table(_) => format!(
                "declare the claims every implementation may have under `\"{trait_name}\"` in \
                 `dylint.toml`"
            ),
        };
        let span = tcx.def_span(impl_fn);

        if !excess.effects.is_empty() {
            let effects = list_effects(&excess.effects);
            let strict = strict_property(bound_claims, &excess.effects);
            let mut notes = notes.clone();
            if strict == Some(Property::Deterministic) {
                notes.push(DETERMINISTIC_ALLOWS_NO_EFFECTS.into());
            }
            let message = if let Some(property) = strict {
                format!(
                    "`{name}` declares {effects}, but implements `{trait_name}`, which is \
                     `{property}`"
                )
            } else {
                format!(
                    "`{name}` declares {effects} that `{trait_name}`, the trait method it \
                     implements, does not"
                )
            };
            cx.emit_span_lint(
                WARRANT_EFFECTS,
                span,
                ClaimDiag {
                    message,
                    span_notes: span_notes.clone(),
                    notes,
                    helps: vec![format!(
                        "move the effect out of this implementation (an inherent method can have \
                         a claim of its own), or {widen}; every caller through the trait must \
                         then declare it"
                    )],
                },
            );
        }
        if !excess.retry_hazards.is_empty() {
            let mut notes = notes.clone();
            let pronoun = pronoun(&excess.retry_hazards);
            notes.push(format!(
                "`{name}` has {} and is not declared `idempotent`, so a retry may repeat {pronoun}",
                list_effects(&excess.retry_hazards)
            ));
            cx.emit_span_lint(
                WARRANT_IDEMPOTENT,
                span,
                ClaimDiag {
                    message: format!(
                        "`{name}` implements `{trait_name}`, which is `idempotent`, but is not \
                         declared `idempotent` itself"
                    ),
                    span_notes: span_notes.clone(),
                    notes,
                    helps: vec![format!(
                        "if repeating `{name}` is harmless, declare it `idempotent` (or \
                         `assert(idempotent)` if what it calls can't show it); otherwise it breaks \
                         the promise callers of `{trait_name}` rely on"
                    )],
                },
            );
        }
        if excess.nondeterministic {
            let mut notes = notes;
            notes.push(format!(
                "`{name}` is not declared `deterministic`, so it may give different results on \
                 different runs or machines"
            ));
            if claims.is_pure() {
                notes.push(PURE_IS_NOT_DETERMINISTIC.into());
            }
            cx.emit_span_lint(
                WARRANT_DETERMINISTIC,
                span,
                ClaimDiag {
                    message: format!(
                        "`{name}` implements `{trait_name}`, which is `deterministic`, but is not \
                         declared `deterministic` itself"
                    ),
                    span_notes,
                    notes,
                    helps: vec![format!(
                        "if `{name}` always gives the same result for the same arguments, declare \
                         it `deterministic` (or `assert(deterministic)` if what it calls can't show \
                         it); otherwise it breaks the promise callers of `{trait_name}` rely on"
                    )],
                },
            );
        }
    }

    /// Finds the claims of `def_id`, called with generic arguments `args`.
    /// `self_ty` is, for a trait method, the type it is called on.
    ///
    /// A `#[warrant]` claim always wins: first one on the impl method a trait
    /// method call resolves to, if the type is known here
    /// (`order.clone()` on a local `Order`), then one on the function or
    /// trait method itself. An impl method without one is held to the trait
    /// method's claims, so falling back to them is sound. Otherwise, for a
    /// function outside the crate being checked, the claims table is
    /// consulted. A trait method called on a concrete foreign type has two
    /// keys, the type's (`std::fs::File::read_to_string`) and the trait's
    /// (`std::io::Read::read_to_string`); `Table::lookup_method` combines
    /// them: an exact entry for the type's key decides alone, and otherwise
    /// the call keeps to every entry that matches.
    fn resolve<'a, 'tcx>(
        &'a self,
        cx: &LateContext<'tcx>,
        def_id: DefId,
        args: Option<GenericArgsRef<'tcx>>,
        self_ty: Option<Ty<'tcx>>,
    ) -> Callee<'a> {
        let tcx = cx.tcx;
        let impl_fn = args.and_then(|args| impl_of_call(cx, def_id, args));
        if let Some(impl_fn) = impl_fn
            && let Some(claims) = claims_of(cx, impl_fn)
        {
            return Callee {
                def_id: impl_fn,
                name: tcx.def_path_str(impl_fn),
                claims: Some((Cow::Owned(claims), Source::Marker)),
                keys: Vec::new(),
                impl_fn: None,
            };
        }
        if let Some(claims) = claims_of(cx, def_id) {
            return Callee {
                def_id,
                name: tcx.def_path_str(def_id),
                claims: Some((Cow::Owned(claims), Source::Marker)),
                keys: Vec::new(),
                impl_fn,
            };
        }
        // Local code is annotated, not tabled.
        if def_id.is_local() {
            return Callee {
                def_id,
                name: tcx.def_path_str(def_id),
                claims: None,
                keys: Vec::new(),
                impl_fn,
            };
        }

        let path = paths::function_path(tcx, def_id);
        let typed = self_ty
            .filter(|ty| paths::is_foreign_type(*ty))
            .and_then(|ty| paths::type_path(tcx, ty))
            .map(|ty| format!("{ty}::{}", tcx.item_name(def_id)));

        if let Some(found) = self
            .config
            .table
            .lookup_method(typed.as_deref(), path.as_deref())
        {
            let key = if found.typed { &typed } else { &path };
            return Callee {
                def_id,
                name: key.clone().unwrap_or_default(),
                claims: Some((found.claims, Source::Table(found.entries))),
                keys: Vec::new(),
                impl_fn,
            };
        }
        Callee {
            def_id,
            name: path.clone().unwrap_or_else(|| tcx.def_path_str(def_id)),
            claims: None,
            keys: [path, typed].into_iter().flatten().collect(),
            impl_fn,
        }
    }

    /// Checks `awaited.await`.
    ///
    /// A future returned by a named function (an `async fn`, or one returning
    /// `impl Future`) was made by a call in this function body, which has
    /// been checked, and that function's claims cover what its future does.
    /// An `async` block written in this function has had its body checked
    /// as part of it. Any other future was made elsewhere: what polling it
    /// does is looked up as `Future::poll` for its type, and is unknown
    /// unless that has claims.
    fn check_await<'tcx>(&self, cx: &LateContext<'tcx>, site: &Site<'_>, awaited: &Expr<'tcx>) {
        let tcx = cx.tcx;
        let ty = cx.typeck_results().expr_ty(awaited);
        match *ty.kind() {
            ty::Coroutine(def_id, _) if tcx.typeck_root_def_id(def_id) == site.caller => return,
            ty::Alias(
                _,
                ty::AliasTy {
                    kind: ty::AliasTyKind::Opaque { def_id },
                    ..
                },
            ) if matches!(
                tcx.opaque_ty_origin(def_id),
                OpaqueTyOrigin::FnReturn { .. } | OpaqueTyOrigin::AsyncFn { .. }
            ) =>
            {
                return;
            }
            _ => {}
        }
        let Some(poll) = tcx.lang_items().future_poll_fn() else {
            return;
        };
        let callee = self.resolve(cx, poll, Some(tcx.mk_args(&[ty.into()])), Some(ty));
        if callee.claims.is_some() {
            check_call(cx, site, &callee, None);
            return;
        }
        let lint = unknown_call_lint(site).name_lower();
        report_unknown_call(
            cx,
            site,
            site.span,
            inherited_context(cx, site),
            UnknownCall {
                what: format!("awaits a future of type `{ty}`, whose effects are unknown"),
                notes: vec![
                    "a future returned by a named function, or an `async` block written in the \
                     same function, is checked where it is made; this one was made elsewhere, so \
                     what it does when polled is unknown"
                        .into(),
                ],
                help: format!(
                    "await the call that makes the future in this function, or, once you have \
                     checked every future this can be, allow `{lint}` here"
                ),
            },
        );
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
                if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn) {
                    return; // A tuple struct or variant constructor.
                }
                let args = args.skip_binder();
                let passed = self.resolve(cx, def_id, Some(args), self_type(cx, def_id, args));
                let site = Site {
                    span: report_span(cx, arg.span),
                    ..*site
                };
                check_call(cx, &site, &passed, Some(&outer.name));
                return;
            }
            ty::FnPtr(..) => true,
            // A closure defined in this function has had its body checked.
            ty::Closure(def_id, _) | ty::CoroutineClosure(def_id, _) => {
                tcx.typeck_root_def_id(def_id) != site.caller
            }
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
            let lint = unknown_call_lint(site).name_lower();
            report_unknown_call(
                cx,
                site,
                report_span(cx, arg.span),
                inherited_context(cx, site),
                UnknownCall {
                    what: format!(
                        "passes a function value to `{}`, which may call it",
                        outer.name
                    ),
                    notes: vec![format!(
                        "what the function value does is unknown, so this call cannot be \
                         checked; the claims on `{}` don't cover what it is given",
                        outer.name
                    )],
                    help: format!(
                        "pass a function with a `#[warrant(...)]` claim by name instead, or, once \
                         you have checked every function this can be, allow `{lint}` here"
                    ),
                },
            );
        }
    }
}

/// The claims a function's body is checked against.
struct Governing<'a> {
    claims: Claims,
    /// For a trait impl method with no `#[warrant]` of its own, the trait
    /// method whose claims it is held to.
    inherited: Option<Callee<'a>>,
}

/// A call from a function with claims, as seen from the caller.
#[derive(Clone, Copy)]
struct Site<'a> {
    caller: DefId,
    /// Path of the calling function.
    caller_name: &'a str,
    caller_claims: &'a Claims,
    /// Set when `caller_claims` are inherited from this trait method.
    inherited: Option<&'a Callee<'a>>,
    /// Where to report: the call, or the outermost macro call it came from.
    span: Span,
}

/// A called function and what is known about it.
struct Callee<'a> {
    /// The function whose claims these are: the function called, or the impl
    /// method a trait method call resolves to if that has claims of its own.
    def_id: DefId,
    /// How diagnostics name it: its path, or the table key that matched.
    name: String,
    claims: Option<(Cow<'a, Claims>, Source<'a>)>,
    /// For an unknown foreign function, the table keys that would cover it.
    keys: Vec<String>,
    /// For a trait method call whose impl is known here, that impl method,
    /// when its claims were not used.
    impl_fn: Option<DefId>,
}

/// Where a callee's claims come from.
enum Source<'a> {
    /// Its own `#[warrant(...)]` attribute.
    Marker,
    /// A claims-table entry, or, for a trait method on a type that neither
    /// key names exactly, the type's entry and the trait's, combined
    /// (`Table::lookup_method`).
    Table(Vec<&'a Entry<Origin>>),
}

/// The note saying which table entries a callee's claims come from.
fn table_note(name: &str, entries: &[&Entry<Origin>]) -> String {
    match entries {
        [entry] => format!(
            "the claims on `{name}` come from {}: `{entry}`",
            entry.source
        ),
        [by_type, by_trait] => {
            let entries = if by_type.source == by_trait.source {
                format!(
                    "two entries in {}, `{by_type}` for its type and `{by_trait}` for the trait \
                     method",
                    by_type.source
                )
            } else {
                format!(
                    "`{by_type}` from {}, for its type, and `{by_trait}` from {}, for the trait \
                     method",
                    by_type.source, by_trait.source
                )
            };
            format!(
                "the claims on `{name}` combine {entries}: neither names this method on this \
                 type, so it has the effects of both and only the properties both give"
            )
        }
        _ => unreachable!("a table lookup finds one entry or two"),
    }
}

/// Runs every check on one call. `passed_to` is set when the callee is not
/// called here but handed to a function that may call it.
fn check_call(cx: &LateContext<'_>, site: &Site<'_>, callee: &Callee<'_>, passed_to: Option<&str>) {
    let Some((callee_claims, source)) = &callee.claims else {
        report_unknown(cx, site, callee, passed_to);
        return;
    };
    let mut context = inherited_context(cx, site);
    if let Some(outer) = passed_to {
        context.notes.push(format!(
            "`{}` is passed to `{outer}`, which may call it",
            callee.name
        ));
    }
    match source {
        Source::Marker => context.span_notes.push((
            cx.tcx.def_span(callee.def_id),
            format!("`{}` is declared here", callee.name),
        )),
        Source::Table(entries) => context.notes.push(table_note(&callee.name, entries)),
    }

    // The checks are independent, so one call can fail more than one. Each
    // is reported under its own lint, so any can be allowed on its own. A
    // caller that asserts `idempotent` or `deterministic` is not checked for
    // it. A callee with an effect a `deterministic` caller can't have is
    // reported for the effect only (see `Claims::excess_over`).
    let excess = callee_claims.excess_in_body_of(site.caller_claims);
    check_effects(cx, site, callee, &excess.effects, &context);
    check_idempotent(cx, site, callee, &excess.retry_hazards, &context);
    if excess.nondeterministic {
        check_deterministic(cx, site, callee, callee_claims, &context);
    }
}

/// Explains, in a note, why a `pure` callee or impl does not count as
/// `deterministic`.
const PURE_IS_NOT_DETERMINISTIC: &str = "`pure` does not imply `deterministic`: a `pure` \
     function may read memory another thread changes, such as an atomic, or depend on the \
     order a `HashMap` iterates in, which differs between runs";

/// Explains, in a note, why an effect is an error under `deterministic`
/// rather than something to declare.
const DETERMINISTIC_ALLOWS_NO_EFFECTS: &str = "`deterministic` allows no effect except \
     `may_panic`: whatever else a function does can give a different result on another run or \
     machine";

/// The property that makes `effects` impossible in claims bounded by
/// `bound`, if one does: `pure` allows no effects, `deterministic` none but
/// `may_panic`. Such effects can't be fixed by declaring them.
fn strict_property(bound: &Claims, effects: &[Effect]) -> Option<Property> {
    if bound.is_pure() {
        Some(Property::Pure)
    } else if bound.is_deterministic() && effects.iter().any(|&e| e != Effect::MayPanic) {
        Some(Property::Deterministic)
    } else {
        None
    }
}

/// Reports a call, made from a `deterministic` function, to a callee that
/// is not `deterministic`. The rule itself lives in `warrant-core`.
fn check_deterministic(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    callee_claims: &Claims,
    context: &Context,
) {
    let caller = site.caller_name;
    let name = &callee.name;
    let mut notes = context.notes.clone();
    notes.push(format!(
        "`{name}` is not declared `deterministic`, so it may give different results on different \
         runs or machines"
    ));
    if callee_claims.is_pure() {
        notes.push(PURE_IS_NOT_DETERMINISTIC.into());
    }
    let mut helps = Vec::new();
    match &callee.claims {
        Some((_, Source::Table(_))) => {
            // The matched entry is cited above; an exact entry for this one
            // function overrides it, whichever layer it came from.
            let mut claims = callee_claims.clone();
            claims.properties.insert(Property::Deterministic);
            helps.push(format!(
                "if `{name}` really is deterministic, say so in `dylint.toml`:\n\
                 [warrant_lint.claims]\n\"{name}\" = \"{claims}\""
            ));
        }
        _ => helps.push(format!(
            "if `{name}` always gives the same result for the same arguments, declare it \
             `deterministic` (or `assert(deterministic)` if what it calls can't show it)"
        )),
    }
    helps.push(match site.inherited {
        None => format!(
            "if `{caller}` really is deterministic, write `assert(deterministic)` instead of \
             `deterministic`; nothing will check it"
        ),
        Some(_) => format!(
            "if `{caller}` really is deterministic, give it its own \
             `#[warrant(assert(deterministic), ...)]`; nothing will check it"
        ),
    });
    cx.emit_span_lint(
        WARRANT_DETERMINISTIC,
        site.span,
        ClaimDiag {
            message: format!(
                "`{caller}` {} but calls `{name}`, which is not",
                caller_is(site, "deterministic")
            ),
            span_notes: context.span_notes.clone(),
            notes,
            helps,
        },
    );
}

/// What every diagnostic about one call says about where the claims involved
/// came from.
#[derive(Default)]
struct Context {
    span_notes: Vec<(Span, String)>,
    notes: Vec<String>,
}

/// For a caller held to its trait method's claims, says so and where those
/// claims come from.
fn inherited_context(cx: &LateContext<'_>, site: &Site<'_>) -> Context {
    let mut context = Context::default();
    let Some(trait_fn) = site.inherited else {
        return context;
    };
    let caller = site.caller_name;
    let name = &trait_fn.name;
    let why = format!(
        "`{caller}` has no `#[warrant]` of its own, so it is held to the claims on `{name}`, \
         the trait method it implements: calls through the trait were checked against them"
    );
    match &trait_fn.claims {
        Some((_, Source::Marker)) => {
            context
                .span_notes
                .push((cx.tcx.def_span(trait_fn.def_id), why));
        }
        Some((_, Source::Table(entries))) => {
            context.notes.push(why);
            context.notes.push(table_note(name, entries));
        }
        None => {}
    }
    context
}

/// How diagnostics describe the caller's claim: "is declared `pure`", or,
/// for a caller held to its trait method's claims, "implements `T::f`,
/// which is `pure`,".
fn caller_is(site: &Site<'_>, property: &str) -> String {
    caller_is_all(site, &format!("`{property}`"))
}

/// [`caller_is`] for a list of properties already quoted: "is declared
/// `deterministic` and `pure`".
fn caller_is_all(site: &Site<'_>, properties: &str) -> String {
    match site.inherited {
        None => format!("is declared {properties}"),
        Some(trait_fn) => format!("implements `{}`, which is {properties},", trait_fn.name),
    }
}

/// Reports a call to a callee with effects the caller does not declare.
fn check_effects(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    undeclared: &[Effect],
    context: &Context,
) {
    if undeclared.is_empty() {
        return;
    }
    let caller = site.caller_name;
    let callee = &callee.name;
    let effects = list_effects(undeclared);
    let strict = strict_property(site.caller_claims, undeclared);
    let mut notes = context.notes.clone();
    if strict == Some(Property::Deterministic) {
        notes.push(DETERMINISTIC_ALLOWS_NO_EFFECTS.into());
    }
    let message = match (strict, site.inherited) {
        (Some(property), _) => format!(
            "`{caller}` {} but calls `{callee}`, which has {effects}",
            caller_is(site, property.name())
        ),
        (None, None) => format!(
            "`{caller}` calls `{callee}`, which has {effects} that `{caller}` does not declare"
        ),
        (None, Some(trait_fn)) => format!(
            "`{caller}` calls `{callee}`, which has {effects} that `{}`, the trait method it \
             implements, does not declare",
            trait_fn.name
        ),
    };
    cx.emit_span_lint(
        WARRANT_EFFECTS,
        site.span,
        ClaimDiag {
            message,
            span_notes: context.span_notes.clone(),
            notes,
            helps: Vec::new(),
        },
    );
}

/// Reports a call, made from an `idempotent` function, to a callee that is
/// not safe to call again. The rule itself lives in `warrant-core`.
fn check_idempotent(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    hazards: &[Effect],
    context: &Context,
) {
    if hazards.is_empty() {
        return;
    }
    let caller = site.caller_name;
    let callee = &callee.name;
    let mut notes = context.notes.clone();
    notes.push(format!(
        "`{callee}` has {} and is not declared `idempotent`, so a retry may repeat {}",
        list_effects(hazards),
        pronoun(hazards)
    ));
    // Idempotency has to be asserted somewhere; say how.
    let help = match site.inherited {
        None => format!(
            "if `{caller}` really is safe to retry, write `assert(idempotent)` instead of \
             `idempotent`; nothing will check it"
        ),
        Some(_) => format!(
            "if `{caller}` really is safe to retry, give it its own \
             `#[warrant(assert(idempotent), ...)]`; nothing will check it"
        ),
    };
    cx.emit_span_lint(
        WARRANT_IDEMPOTENT,
        site.span,
        ClaimDiag {
            message: format!(
                "`{caller}` {} but calls `{callee}`, which is not",
                caller_is(site, "idempotent")
            ),
            span_notes: context.span_notes.clone(),
            notes,
            helps: vec![help],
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
    let name = &callee.name;
    let mut context = inherited_context(cx, site);
    if let Some(outer) = passed_to {
        context.notes.push(format!(
            "`{name}` is passed to `{outer}`, which may call it"
        ));
    }
    let local_impl = callee.impl_fn.filter(|impl_fn| impl_fn.is_local());
    let (what, help) = if callee.def_id.is_local() {
        let help = match local_impl {
            Some(impl_fn) => format!(
                "add a `#[warrant(...)]` claim to `{name}`, which every implementation must then \
                 keep to, or to `{}`",
                cx.tcx.def_path_str(impl_fn)
            ),
            None => format!("add a `#[warrant(...)]` claim to `{name}`"),
        };
        (
            format!("calls `{name}`, which has no `#[warrant]` claim"),
            help,
        )
    } else if let Some(impl_fn) = local_impl {
        // A trait from elsewhere with no claims, implemented here: the impl
        // is what the user can annotate.
        let impl_name = cx.tcx.def_path_str(impl_fn);
        (
            format!(
                "calls `{impl_name}`, which has no `#[warrant]` claim, and `{name}`, the trait \
                 method it implements, has no table entry"
            ),
            format!("add a `#[warrant(...)]` claim to `{impl_name}`"),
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
            format!("calls `{name}`, which has no `#[warrant]` claim or table entry"),
            help,
        )
    };
    report_unknown_call(
        cx,
        site,
        site.span,
        context,
        UnknownCall {
            what,
            notes: Vec::new(),
            help,
        },
    );
}

/// Reports a call through a function value: a function pointer, a `dyn Fn`,
/// a generic `F: Fn`, or a closure made somewhere else. Which function runs
/// is decided at run time, so its effects are unknown.
fn report_value_call(cx: &LateContext<'_>, site: &Site<'_>, ty: Ty<'_>) {
    let lint = unknown_call_lint(site).name_lower();
    report_unknown_call(
        cx,
        site,
        site.span,
        inherited_context(cx, site),
        UnknownCall {
            what: format!("calls a function value of type `{ty}`, whose effects are unknown"),
            notes: vec![
                "only calls to a named function or method, or to a closure written in the same \
                 function, can be checked; a function pointer, `dyn Fn`, generic `F: Fn` or \
                 closure made elsewhere could be any function"
                    .into(),
            ],
            help: format!(
                "call a function with a `#[warrant(...)]` claim by name instead, or, once you \
                 have checked every function this can be, allow `{lint}` here"
            ),
        },
    );
}

/// A call whose effects are unknown, as a diagnostic describes it.
struct UnknownCall {
    /// What the caller does, completing "`f` ...": "calls `g`, which has no
    /// `#[warrant]` claim".
    what: String,
    /// Notes about this kind of call, after those about the caller.
    notes: Vec<String>,
    /// How to give the call claims, or to avoid it.
    help: String,
}

/// The lint an unknown call from `site` is reported under:
/// `warrant_unverified` (deny) if the caller is held to `pure`, or a checked
/// `idempotent` or `deterministic`, which the call leaves unverified, and
/// `warrant_unknown_callee` (warn) otherwise. The rule is
/// `Claims::checked_properties` in `warrant-core`.
fn unknown_call_lint(site: &Site<'_>) -> &'static Lint {
    if !site.caller_claims.checked_properties().is_empty() {
        WARRANT_UNVERIFIED
    } else {
        WARRANT_UNKNOWN_CALLEE
    }
}

/// Reports a call whose effects are unknown, once, under the lint
/// [`unknown_call_lint`] picks, saying which claim it leaves unchecked.
fn report_unknown_call(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    span: Span,
    context: Context,
    call: UnknownCall,
) {
    let caller = site.caller_name;
    let what = call.what;
    let mut notes = context.notes;
    notes.extend(call.notes);
    let mut helps = vec![call.help];
    let checked = site.caller_claims.checked_properties();
    let message = match checked.as_slice() {
        [] => match site.inherited {
            None => format!(
                "`{caller}` {what}, so the claim `{}` on `{caller}` is not fully checked",
                site.caller_claims
            ),
            Some(trait_fn) => format!(
                "`{caller}` {what}, so the claim `{}` it inherits from `{}` is not fully checked",
                site.caller_claims, trait_fn.name
            ),
        },
        properties => {
            // One diagnostic per call, naming every claim it leaves
            // unverified, with a way to weaken each.
            let names = properties
                .iter()
                .map(|property| format!("`{property}`"))
                .collect::<Vec<_>>()
                .join(" and ");
            let (verb, pronoun) = if properties.len() == 1 {
                ("is", "it")
            } else {
                ("are", "them")
            };
            let unknown = if properties.contains(&Property::Deterministic) {
                "claims"
            } else {
                "effects"
            };
            notes.push(format!(
                "{names} {verb} checked against every call in the body, so a call with unknown \
                 {unknown} leaves {pronoun} unverified"
            ));
            for (i, &property) in properties.iter().enumerate() {
                let lead = if i == 0 { "otherwise," } else { "and" };
                helps.push(format!("{lead} {}", weaken_help(site, property)));
            }
            format!("`{caller}` {} but {what}", caller_is_all(site, &names))
        }
    };
    cx.emit_span_lint(
        unknown_call_lint(site),
        span,
        ClaimDiag {
            message,
            span_notes: context.span_notes,
            notes,
            helps,
        },
    );
}

/// For an unknown call that leaves `property` unverified, the way out that
/// does not give the call claims: a weaker claim, under which it is only a
/// warning.
fn weaken_help(site: &Site<'_>, property: Property) -> String {
    let caller = site.caller_name;
    match (property, site.inherited) {
        (Property::Pure, None) => format!(
            "weaken the claim: declare the `effects(...)` `{caller}` may have instead of `pure`"
        ),
        (Property::Idempotent, None) => format!(
            "weaken the claim: if `{caller}` really is safe to retry, write \
             `assert(idempotent)` instead of `idempotent` (nothing will check it); if not, drop \
             `idempotent`"
        ),
        (Property::Pure, Some(trait_fn)) => format!(
            "move this call out of `{caller}`, or weaken the claim on `{}`",
            trait_fn.name
        ),
        (Property::Idempotent, Some(_)) => format!(
            "if `{caller}` really is safe to retry, give it its own \
             `#[warrant(assert(idempotent), ...)]`; nothing will check it"
        ),
        (Property::Deterministic, None) => format!(
            "weaken the claim: if `{caller}` really is deterministic, write \
             `assert(deterministic)` instead of `deterministic` (nothing will check it); if not, \
             drop `deterministic`"
        ),
        (Property::Deterministic, Some(_)) => format!(
            "if `{caller}` really is deterministic, give it its own \
             `#[warrant(assert(deterministic), ...)]`; nothing will check it"
        ),
    }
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

/// "it" or "them", for a list of effects.
fn pronoun(effects: &[Effect]) -> &'static str {
    if effects.len() == 1 { "it" } else { "them" }
}

/// One Warrant diagnostic: a message, notes pointing at other spans, notes,
/// and helps.
struct ClaimDiag {
    message: String,
    span_notes: Vec<(Span, String)>,
    notes: Vec<String>,
    helps: Vec<String>,
}

impl<'a> Diagnostic<'a> for ClaimDiag {
    fn into_diag(self, dcx: DiagCtxtHandle<'a>, level: Level) -> Diag<'a> {
        let mut diag = Diag::new(dcx, level, self.message);
        for (span, note) in self.span_notes {
            diag.span_note(span, note);
        }
        for note in self.notes {
            diag.note(note);
        }
        for help in self.helps {
            diag.help(help);
        }
        diag
    }
}

/// What a call expression calls.
enum CallKind<'tcx> {
    /// A function or method the lint can name.
    Direct(Call<'tcx>),
    /// A function value of this type: which function runs is not known here.
    Value(Ty<'tcx>),
}

/// A direct call: the function called, its generic arguments, and the
/// expressions passed to it (receiver first, for a method call; operands,
/// for an operator).
struct Call<'tcx> {
    def_id: DefId,
    args: GenericArgsRef<'tcx>,
    arg_exprs: Vec<&'tcx Expr<'tcx>>,
}

/// What `expr` calls, if it is a call made in the body of `caller`.
///
/// That is a call to a named function or method, an operator on a type that
/// overloads it (`a + b` calls `Add::add`, `v[i]` calls `Index::index`), or
/// a call through a function value. Calls to constructors (`Some(x)`) and to
/// closures written in `caller`, whose bodies are checked as part of it, are
/// not calls here.
fn call_of<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx Expr<'tcx>,
    caller: DefId,
) -> Option<CallKind<'tcx>> {
    let typeck = cx.typeck_results();
    let call = |def_id, args, arg_exprs| {
        Some(CallKind::Direct(Call {
            def_id,
            args,
            arg_exprs,
        }))
    };
    match expr.kind {
        ExprKind::Call(callee, args) => {
            let arg_exprs = args.iter().collect();
            if let ExprKind::Path(ref qpath) = callee.kind {
                match cx.qpath_res(qpath, callee.hir_id) {
                    Res::Def(DefKind::Fn | DefKind::AssocFn, def_id) => {
                        return call(def_id, typeck.node_args(callee.hir_id), arg_exprs);
                    }
                    Res::Def(DefKind::Ctor(..), _) | Res::SelfCtor(_) => return None,
                    // A local, a static, a const: look at its type.
                    _ => {}
                }
            }
            let ty = typeck.expr_ty(callee);
            match *ty.peel_refs().kind() {
                // `let f = save; f(1)` calls `save`.
                ty::FnDef(def_id, args) => match cx.tcx.def_kind(def_id) {
                    DefKind::Fn | DefKind::AssocFn => call(def_id, args.skip_binder(), arg_exprs),
                    _ => None,
                },
                ty::Closure(def_id, _) | ty::CoroutineClosure(def_id, _)
                    if cx.tcx.typeck_root_def_id(def_id) == caller =>
                {
                    None
                }
                _ => Some(CallKind::Value(ty)),
            }
        }
        ExprKind::MethodCall(_, receiver, args, _) => call(
            typeck.type_dependent_def_id(expr.hir_id)?,
            typeck.node_args(expr.hir_id),
            std::iter::once(receiver).chain(args).collect(),
        ),
        // rustc records a method only for an operator it did not build in,
        // so arithmetic on numbers and indexing a slice are not calls.
        ExprKind::Binary(_, lhs, rhs)
        | ExprKind::AssignOp(_, lhs, rhs)
        | ExprKind::Index(lhs, rhs, _) => call(
            typeck.type_dependent_def_id(expr.hir_id)?,
            typeck.node_args(expr.hir_id),
            vec![lhs, rhs],
        ),
        ExprKind::Unary(_, operand) => call(
            typeck.type_dependent_def_id(expr.hir_id)?,
            typeck.node_args(expr.hir_id),
            vec![operand],
        ),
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

/// For a call to trait method `def_id` with generic arguments `args`, the
/// impl method that runs, when the type is known here. `None` for a call
/// through `dyn Trait` or a generic `T: Trait`, for a default method the
/// impl does not override, and for impls rustc builds itself.
fn impl_of_call<'tcx>(
    cx: &LateContext<'tcx>,
    def_id: DefId,
    args: GenericArgsRef<'tcx>,
) -> Option<DefId> {
    let tcx = cx.tcx;
    // Calls a `for` loop desugars to record no generic arguments.
    if !is_trait_method(cx, def_id)
        || args.len() != tcx.generics_of(def_id).count()
        || args.has_escaping_bound_vars()
    {
        return None;
    }
    let typing_env = cx.typing_env();
    let args = tcx
        .try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(args))
        .ok()?;
    let instance = ty::Instance::try_resolve(tcx, typing_env, def_id, args).ok()??;
    match instance.def {
        ty::InstanceKind::Item(impl_fn) if impl_fn != def_id => Some(impl_fn),
        _ => None,
    }
}

fn is_trait_method(cx: &LateContext<'_>, def_id: DefId) -> bool {
    cx.tcx.def_kind(def_id) == DefKind::AssocFn
        && cx.tcx.def_kind(cx.tcx.parent(def_id)) == DefKind::Trait
}

/// Where to report a call. A call written in the source is reported where it
/// is. A call that a macro from another crate produced (`panic!`, `format!`,
/// `?`, a `#[derive]`) has no source of its own, and rustc would drop a lint
/// reported inside it, so it is reported at the macro call in the user's
/// code.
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
        for example in [
            "pass",
            "fail",
            "std_pass",
            "std_fail",
            "traits_pass",
            "traits_fail",
            "calls_pass",
            "calls_fail",
            "det_pass",
            "det_fail",
        ] {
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
