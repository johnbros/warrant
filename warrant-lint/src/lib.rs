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
//! (a function pointer, `dyn Fn` or closure from a struct field or a call),
//! whose target can't be named. A function value that can only be one of
//! several named functions (`(if c { f } else { g })(x)`) is a call to each.
//! A call through one of the function's own
//! parameters is a callback: the function's claims describe what it does
//! apart from its callbacks, and every function with claims that passes one
//! answers for it where it passes it (#22, provisional). In a function declared `pure`, or `idempotent` or `deterministic`
//! (not asserted), that is an error, `warrant_unverified`, since the claim
//! can't be shown at all; elsewhere it is a warning, `warrant_unknown_callee`,
//! naming the claim it leaves unchecked.
//!
//! A function declared `deterministic` may only call functions that are
//! `deterministic` too (`warrant_deterministic`).
//!
//! `[warrant_lint.default]` in `dylint.toml` gives whole crates or modules a
//! default claim (#23, provisional): a function defined there with no
//! `#[warrant]` of its own is checked, and seen by its callers in every crate
//! of the workspace, exactly as if it carried the default. Its own
//! `#[warrant]` always wins. Not covered: functions in `extern` blocks, trait
//! impl methods held to a trait method's declared contract (they inherit
//! it), and trait impls a macro from another crate generated, every
//! `#[derive]` included, which keep the rules below. See
//! [`Warrant::default_for`].
//!
//! A trait method's claims come from one of two places, and they bind the
//! crate's impls differently (#16, provisional):
//!
//! - A *declared contract*, a `#[warrant]` on the trait method itself. Calls
//!   through the trait are checked against it, so every impl is held to it:
//!   one with its own `#[warrant]` must claim no more, and one without is
//!   checked as if it carried the trait method's claims.
//! - A *table entry* for a trait from elsewhere (`Iterator::next`,
//!   `Display::fmt`). That is an assumption about impls the lint can't see,
//!   not a contract on the ones it can. An impl with its own `#[warrant]` may
//!   claim anything, and a call that resolves to it uses those claims. One
//!   without is checked quietly against the entry, following calls into the
//!   crate's own functions with no claims (#54): if it keeps to it, calls
//!   that resolve to it get the entry's claims; if it falls short only of a
//!   property (`deterministic`), they get the entry's claims less that
//!   property, and nothing is said at the impl; otherwise it gets one warning
//!   (`warrant_impl_exceeds_default`), and calls that resolve to it are calls
//!   with unknown claims. A type whose impl claims more than the entry, or
//!   does not keep to it, and that is passed to generic code (a call whose
//!   generic arguments reach the impl through the callee's trait bounds) or
//!   converted to `dyn Trait`, brings that excess to the call or conversion.

#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_ast;
extern crate rustc_attr_ir;
extern crate rustc_const_eval;
extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_lint;
extern crate rustc_middle;
extern crate rustc_mir_dataflow;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_structures;

mod asserts;
mod codec;
mod compile_time;
mod config;
mod eval;
mod facts;
mod fingerprint;
mod flux_attrs;
mod gaps;
mod paths;
mod proofs;
mod snapshot;
mod tested;
mod wire;
mod workspace;

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use dylint_linting::{declare_lint, impl_lint_pass};
use rustc_attr_ir::LangItem;
use rustc_errors::{Diag, DiagCtxtHandle, Diagnostic, Level};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{
    BinOpKind, BindingMode, Expr, ExprKind, HirId, ImplItem, ImplItemKind, Mutability, Node,
    OpaqueTyOrigin, PatKind, UnOp,
};
use rustc_lint::{LateContext, LateLintPass, Lint, LintContext, LintStore};
use rustc_middle::hir::nested_filter::OnlyBodies;
use rustc_middle::mir::{self, ClearCrossCrate, TerminatorKind};
use rustc_middle::traits::ImplSource;
use rustc_middle::ty::adjustment::{Adjust, DerefAdjustKind, PointerCoercion};
use rustc_middle::ty::print::{with_no_trimmed_paths, with_no_visible_paths};
use rustc_middle::ty::{self, GenericArgsRef, Ty, TyCtxt, TypeVisitableExt, Upcast};
use rustc_mir_dataflow::impls::MaybeInitializedPlaces;
use rustc_mir_dataflow::move_paths::{LookupResult, MoveData};
use rustc_mir_dataflow::{Analysis, on_all_children_bits};
use rustc_session::Session;

use rustc_span::{DesugaringKind, ExpnKind, MacroKind, Span, sym};
use warrant_core::implicit::{ImplicitPanics, PanicKind, Panics};
use warrant_core::widths::{self, PointerWidths};
use warrant_core::{Claims, Effect, Entry, Found, Property};

use crate::config::{Config, Divisor, IndexPanic, Mark, Origin, RangePanic};

dylint_linting::dylint_library!();

declare_lint! {
    /// ### What it does
    ///
    /// Checks that a function with a `#[warrant(...)]` claim, or a default
    /// claim from `[warrant_lint.default]` in `dylint.toml`, only calls
    /// functions whose declared effects it also declares, and that a trait
    /// impl method declares no effects the trait method it implements does
    /// not, when the trait method has a `#[warrant]` of its own. An impl
    /// method without a claim is held to such a trait method's.
    ///
    /// A call that passes a type to generic code, or converts it to `dyn
    /// Trait`, is also charged with what the type's own trait impls claim
    /// beyond the claims table's entry for the trait method (see
    /// `warrant_impl_exceeds_default`).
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
    /// a function pointer, `dyn Fn` or closure read from a field or returned
    /// by a call, or an `.await` on a future made elsewhere. A call through
    /// one of the function's own parameters is not reported: it is a
    /// callback, and the function's callers answer for it where they pass
    /// it, by the same checks as any call.
    ///
    /// A function has claims if it carries a `#[warrant(...)]` attribute, if
    /// a default in `[warrant_lint.default]` covers the module it is defined
    /// in (in this crate or another of the workspace), or, for code outside
    /// the crate being checked or a function a macro from another crate
    /// generated in it, if the claims table has an entry for it: the
    /// built-in table for the standard library, extended by
    /// `[warrant_lint.claims]` in the workspace's `dylint.toml`.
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
    /// With more than one pointer width listed in `dylint.toml`
    /// (`pointer_widths = [32, 64]`, #72), an `as` cast whose result
    /// differs between them is reported too: `hash as usize` keeps the low
    /// 32 bits of a `u64` on a 32-bit target and all 64 on a 64-bit one.
    ///
    /// Not checked: built-in arithmetic on floats, which is not a call;
    /// other values that depend on `usize`'s width (`usize::MAX`,
    /// `size_of`, overflow); `unsafe` code; `Drop` impls; impls in other
    /// crates of traits the table says are `deterministic`.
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

declare_lint! {
    /// ### What it does
    ///
    /// Reports a trait impl method with no `#[warrant(...)]` of its own whose
    /// body does not keep to the claims a claims table gives the trait method
    /// it implements by an effect or an unknown call: an `Iterator::next`
    /// that reads a file, a `Display::fmt` that prints. One that misses only
    /// a property (a `Display` that prints a path, which is not
    /// `deterministic`) is not reported: calls that reach it are checked
    /// against the table's claims less that property, so a `deterministic`
    /// caller is told there. An impl a default from `[warrant_lint.default]`
    /// covers is not checked quietly: its body is held to the default, with
    /// errors; derived impls are never covered, and are checked this way.
    ///
    /// A table entry for a trait method (`"std::iter::Iterator::next" =
    /// "pure, deterministic"`) is an assumption about the impls the lint
    /// can't see, used for calls through generic code and `dyn`. It does not
    /// bind the crate's own impls: an impl with its own `#[warrant]` may
    /// claim anything, and calls that resolve to it are checked against
    /// that. An impl without one is checked quietly against the entry,
    /// following calls into the crate's own functions with no claims of
    /// their own (#54). If it keeps to it, nothing is reported and calls that
    /// resolve to it get the entry's claims. If it does not, this warning is
    /// reported once, at the impl (saying it *may* do more when all it was
    /// found to do beyond the entry is calls whose claims are unknown), and
    /// every call with a claim in the same crate that resolves to
    /// the impl, or passes its type to generic code that may call it, is
    /// reported as a call with unknown claims (`warrant_unverified` or
    /// `warrant_unknown_callee`). Crates that depend on this one never check
    /// its body, and assume the entry's claims for it (#16, #34).
    ///
    /// ### Why is this bad?
    ///
    /// Nothing says what the impl does, and it does more than code calling
    /// the trait assumes. This warning is the only place that shows: other
    /// crates with claims that use the type are not told. Code that never
    /// claims anything is unaffected, so this is a warning, not an error. In
    /// a crate with no claims of its own whose types no crate with claims
    /// uses, `#![allow(unknown_lints, warrant_impl_exceeds_default)]` at the
    /// crate root silences it without a dependency on Warrant.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// impl Iterator for Lines {
    ///     type Item = String;
    ///     fn next(&mut self) -> Option<String> { // warning: reads a file
    ///         std::fs::read_to_string(&self.path).ok()
    ///     }
    /// }
    /// ```
    ///
    /// Declare what it does instead: `#[warrant(effects(fs))]` on `next`.
    pub WARRANT_IMPL_EXCEEDS_DEFAULT,
    Warn,
    "a trait impl method with no `#[warrant]` does more than the claims table assumes for the \
     trait method"
}

declare_lint! {
    /// ### What it does
    ///
    /// Reports a key in `dylint.toml`'s `[warrant_lint.default]` or
    /// `[warrant_lint.implicit_panics]` that names nothing, so its default
    /// covers nothing, or its value charges nothing: a module path whose crate is
    /// the one being checked but that names none of its modules
    /// (`"sim::wrold"`), or a crate name that is neither a workspace crate
    /// nor one of their dependencies (`"smi"`).
    ///
    /// A module path is checked in the build of the crate it names. A
    /// package's library and binary can share a crate name but not
    /// modules, so a binary's build accepts the modules of the library of
    /// the same name too, and a library's build leaves its keys to a binary
    /// of the same name if there is one. A crate name is checked once per
    /// workspace, in the build of its first library (or binary) by name.
    /// Both ask cargo what the workspace's targets are (`cargo metadata
    /// --offline`); if it can't say, nothing is reported.
    ///
    /// ### Why is this bad?
    ///
    /// A misspelt key leaves the code it was meant for unchecked, silently.
    ///
    /// ### Known problems
    ///
    /// A module compiled out by `cfg` in this build (`#[cfg(windows)] mod
    /// win;`) is not seen, so a key for it is reported; allow the lint in
    /// the crate root of the crate it names (`#![allow(warrant_unmatched_default)]`).
    pub WARRANT_UNMATCHED_DEFAULT,
    Warn,
    "a key in `[warrant_lint.default]` or `[warrant_lint.implicit_panics]` names no module or \
     crate, so it does nothing"
}

declare_lint! {
    /// ### What it does
    ///
    /// Reports a `wire(version = PATH)` claim (M4a) whose `PATH` is not a
    /// constant of an integer type with one value (a `static`, a function,
    /// a `&str` constant, a trait's associated constant read through a
    /// type), and a function with two `wire(...)` claims. From M4b, also a
    /// `roundtrip(PATH)` or `canonical(PATH)` claim whose `PATH` names no
    /// one function (a constant, a type's constructor, a trait method whose
    /// impl the claim does not say), or the encoder itself, and a function
    /// with two claims of one kind.
    ///
    /// ### Why is this bad?
    ///
    /// `cargo warrant check` tells a version bump from a change that kept
    /// the version by comparing the constant's values as integers. With no
    /// integer value there is nothing to compare, and the function's
    /// encoding is not versioned.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// const PROTOCOL_VERSION: &str = "3"; // not an integer
    ///
    /// #[warrant(wire(version = PROTOCOL_VERSION))] // error
    /// fn encode_frame(frame: &Frame, out: &mut Vec<u8>) { /* ... */ }
    /// ```
    ///
    /// Use instead: `const PROTOCOL_VERSION: u16 = 3;`
    pub WARRANT_WIRE,
    Deny,
    "a `wire(version = PATH)` claim names no integer constant, or a codec claim no decoder"
}

declare_lint! {
    /// ### What it does
    ///
    /// In a test harness build (`cargo check --tests`, which `cargo
    /// warrant check` and `wire` run when the workspace makes a
    /// `roundtrip(...)` or `canonical(...)` claim, M4b, or may check golden
    /// bytes, M4c), reports at each call to `warrant_testing::roundtrip` or
    /// `warrant_testing::canonical` in a test which encoder and decoder it
    /// is evidence for, and at each call to `warrant_testing::golden` which
    /// wire groups' roots it is evidence for, or, when none, what its
    /// arguments reach.
    ///
    /// ### Why is this bad?
    ///
    /// It is not: allowed by default, it is a window onto what the lint
    /// counts as evidence. Turn it on (`#![warn(warrant_tested)]` in a
    /// test target) to see why a claim reads `not tested`.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// #![warn(warrant_tested)]
    ///
    /// #[test]
    /// fn frames() {
    ///     // warning: this `roundtrip` check in `frames` is evidence for
    ///     // `codec::encode_frame -> codec::decode_frame`
    ///     warrant_testing::roundtrip(&frame, |f| encode_frame(f), |b| decode_frame(b)).unwrap();
    /// }
    /// ```
    pub WARRANT_TESTED,
    Allow,
    "what a `warrant_testing` check in a test is evidence for"
}

impl_lint_pass!(Warrant => [
    WARRANT_DETERMINISTIC,
    WARRANT_EFFECTS,
    WARRANT_IDEMPOTENT,
    WARRANT_IMPL_EXCEEDS_DEFAULT,
    WARRANT_UNKNOWN_CALLEE,
    WARRANT_UNMATCHED_DEFAULT,
    WARRANT_UNVERIFIED,
    WARRANT_TESTED,
    WARRANT_WIRE
]);

/// The lint pass. Holds the claims table, read once per compiler session,
/// and what the quiet checks of impls (see [`Warrant::table_default`]) found.
struct Warrant {
    config: Arc<Config>,
    /// For each impl method checked quietly against a table entry, what its
    /// body does beyond the entry; empty if it keeps to it. Only looked up,
    /// never iterated, so its order can't reach the output.
    quiet: RefCell<HashMap<DefId, Rc<Quiet>>>,
    /// For each local function with no claims of its own that a quiet check
    /// followed a call into, by the claims it was walked against (written
    /// out), what its body does beyond them (see [`Warrant::follow`]). Only
    /// looked up, never iterated.
    followed: RefCell<HashMap<(DefId, String), Rc<Quiet>>>,
    /// The quiet checks under way, innermost last (see
    /// [`Warrant::quietly`]).
    in_progress: RefCell<Vec<Frame>>,
    /// Results of quiet checks that relied on assuming that one further
    /// down the stack, still under way, keeps to its claims (a cycle), with
    /// the position of the lowest such one: kept only while it is under way.
    /// Only searched by key.
    provisional: RefCell<Vec<(QuietKey, usize, Rc<Quiet>)>>,
    /// Diagnostics about calls, held until the end of the calling
    /// function's body, so that repeats can be shortened and the calls one
    /// macro makes merged (see [`flush`]).
    out: Sink,
    /// For each function, the destructors already reported as run by a
    /// value it drops, so that each is reported once per function (see
    /// [`Warrant::check_drop_glue`]). Only looked up, never iterated.
    drops_reported: RefCell<Vec<(DefId, String)>>,
    /// Whether the crate being checked claims anything (see
    /// [`Warrant::crate_has_claims`]), worked out when first asked.
    has_claims: OnceCell<bool>,
    /// For each function, what its line in the claims snapshot says besides
    /// its claims (see [`Noted`]). Only looked up, never iterated.
    noted: RefCell<HashMap<DefId, Noted>>,
    /// `(caller, callee)` for every function a body names, for the facts
    /// file (see [`facts`]): sorted by hash and filtered to the workspace
    /// when written, so the order they are found in can't reach it.
    edges: RefCell<Vec<(DefId, DefId)>>,
    /// What cargo knows about the workspace, read when first needed.
    workspace: OnceCell<Option<workspace::Workspace>>,
    /// Every place a function with claims took a table entry's word for a
    /// trait impl method with no `#[warrant]` in the workspace, for the
    /// facts file (see [`facts`]): sorted when written.
    vouched: RefCell<Vec<VouchedAt>>,
    /// `(caller, helper, lints)` for every call from a function with claims
    /// into a local function with none that the check followed into its
    /// body (#66), with the lints (by name, sorted) of what it found there
    /// beyond the caller's claims, for the facts file (see [`facts`]):
    /// sorted when written.
    follows: RefCell<Vec<(DefId, DefId, Vec<String>)>>,
    /// The crate's `const fn`s that only ever run at compile time, whose
    /// bodies are not read (#76, see [`compile_time`]), worked out when
    /// first asked. Only looked up, never iterated.
    compile_time: OnceCell<HashSet<LocalDefId>>,
    /// The lazy statics' initialisers whose edges are being noted, innermost
    /// last, so that one that forces itself is noted once (see
    /// [`Warrant::note_edges`]).
    noting_initialisers: RefCell<Vec<DefId>>,
    /// What each item of the crate refers to, for the fingerprint records
    /// in the facts file (M3c, see [`fingerprint`]). Noted before any body
    /// is checked (see [`Warrant::note_crate`]), so that fingerprints are
    /// known while bodies are checked.
    reach: fingerprint::Reach,
    /// `(caller, impl)` for the impls a check found a function with claims
    /// reaches through generic code or a conversion to `dyn`, for the facts
    /// file's `reached` records (v9). Kept apart from `edges`, which
    /// fingerprints are computed from before any check (M3c).
    reached: RefCell<Vec<(DefId, DefId)>>,
    /// The fingerprint records, computed once, when first needed (see
    /// [`Warrant::records`]).
    records: OnceCell<facts::Fingerprints>,
    /// Each function's fingerprint, when `dylint.toml` names a verifier
    /// (M3c, see [`proofs`]); empty otherwise.
    fingerprints: HashMap<DefId, warrant_core::fingerprint::Digest>,
    /// What the crate's proofs file says of each function it lists as
    /// verified, when `dylint.toml` names a verifier (M3c). Only looked up.
    proofs: HashMap<DefId, proofs::ProofState>,
    /// For each local function whose proof holds under its `requires` and
    /// that is called, the check of its body under the proof, whose
    /// discharged panics its callers answer for (see
    /// [`Warrant::requires`]). Only looked up.
    proven: RefCell<HashMap<DefId, Rc<Quiet>>>,
    /// The function whose body is being checked, whose module's
    /// `implicit_panics` decides what is charged there and which claims
    /// table its calls are looked up in (#113); `None` outside a body.
    scope: Cell<Option<DefId>>,
    /// The claims snapshots of other workspace crates, read when a call
    /// into one needs its marks (see [`Warrant::requires`]). Only looked
    /// up.
    foreign_snapshots: RefCell<HashMap<String, Option<warrant_core::SnapshotFile>>>,
}

/// A place where the check of a function with claims took a table entry's
/// word for an impl method with no `#[warrant]` in the workspace: a call
/// that resolves to it, generic code given its type, a conversion of its
/// type to `dyn`, or drop glue that runs it. `cargo warrant check` joins
/// these with what the impl's own crate's check found (M2c, #34).
#[derive(Clone)]
struct VouchedAt {
    caller: DefId,
    held: warrant_core::facts::Held,
    /// What the caller's body is checked against.
    claims: Claims,
    impl_fn: DefId,
    /// The claims the check took for the impl.
    used: Claims,
    /// Where in the caller's body, relative to the workspace root (#73).
    at: Option<warrant_core::facts::Location>,
    /// What the caller does, completing "`caller` ...".
    via: String,
}

/// What a quiet check of a body found it does beyond the claims it was
/// checked against, and where it took a table entry's word for an impl.
#[derive(Default)]
struct Quiet {
    findings: Vec<Finding>,
    vouched: Vec<VouchedAt>,
    /// The kinds of the `may_panic` charges in the body that a fresh proof
    /// the walk was made under discharged (M3c, see [`Proof`]).
    discharged: Panics,
}

/// What a quiet check is of: a local trait impl method with no `#[warrant]`,
/// against the table's entry for its trait method, or a local function with
/// no claims of its own that one follows a call into, against the claims it
/// is walked with (written out).
#[derive(Clone, PartialEq, Eq)]
enum QuietKey {
    Impl(DefId),
    Helper(DefId, String),
    /// A local function's own check, under its proof.
    Proven(DefId),
}

/// Restores [`Warrant::scope`] when dropped.
struct ScopeGuard<'a> {
    cell: &'a Cell<Option<DefId>>,
    before: Option<DefId>,
}

impl Drop for ScopeGuard<'_> {
    fn drop(&mut self) {
        self.cell.set(self.before);
    }
}

/// A quiet check under way.
struct Frame {
    key: QuietKey,
    /// The lowest position in the stack of a check under way that this one
    /// relied on assuming keeps to its claims (a cycle back to it); its own
    /// position if none.
    low: usize,
}

/// A trait impl method a call reaches through a type it is given, with no
/// `#[warrant]`, whose claims are taken from the table's entry for its
/// trait method (see [`Warrant::impl_excess`]): the claims taken, and its
/// path.
struct Vouch {
    impl_fn: DefId,
    name: String,
    used: Claims,
}

/// What a call or conversion reaches through the types it is given (see
/// [`Warrant::reached`]): the impls that do more than the table's entries,
/// and those taken at the entries' word.
#[derive(Default)]
struct Reach {
    found: Vec<Reached>,
    vouched: Vec<Vouch>,
}

/// What a function's line in the claims snapshot says besides its claims
/// and the default they come from.
#[derive(Default)]
struct Noted {
    /// The function's own parameters its claims hold apart from (#36):
    /// streams and callbacks its body calls through or hands on, which its
    /// callers answer for where they pass them. By position, with name.
    apart_from: BTreeMap<usize, String>,
    /// The lints a finding of which against the function's claims, in its
    /// body, was not reported because the lint is allowed (`allowed`) or
    /// expected (`expected`) there (#41), or was reported at warn level
    /// (`warned`, #61), so the build passed, by name, sorted.
    allowed: BTreeSet<String>,
    expected: BTreeSet<String>,
    warned: BTreeSet<String>,
}

/// Registers the lints with rustc. Dylint calls this when it loads the library.
#[unsafe(no_mangle)]
pub fn register_lints(sess: &Session, lint_store: &mut LintStore) {
    dylint_linting::init_config(sess);
    let config = Arc::new(Config::load());
    paths::use_config(Arc::clone(&config));
    proofs::track(sess, &config);
    lint_store.register_lints(&[
        WARRANT_DETERMINISTIC,
        WARRANT_EFFECTS,
        WARRANT_IDEMPOTENT,
        WARRANT_IMPL_EXCEEDS_DEFAULT,
        WARRANT_UNKNOWN_CALLEE,
        WARRANT_UNVERIFIED,
        WARRANT_TESTED,
        WARRANT_WIRE,
    ]);
    lint_store.register_late_lint_pass(Box::new(move |_| {
        Box::new(Warrant {
            config: Arc::clone(&config),
            quiet: RefCell::default(),
            followed: RefCell::default(),
            in_progress: RefCell::default(),
            provisional: RefCell::default(),
            out: Sink::Emit(RefCell::default()),
            drops_reported: RefCell::default(),
            has_claims: OnceCell::new(),
            noted: RefCell::default(),
            edges: RefCell::default(),
            workspace: OnceCell::new(),
            vouched: RefCell::default(),
            follows: RefCell::default(),
            compile_time: OnceCell::new(),
            noting_initialisers: RefCell::default(),
            reach: fingerprint::Reach::default(),
            reached: RefCell::default(),
            records: OnceCell::new(),
            fingerprints: HashMap::new(),
            proofs: HashMap::new(),
            proven: RefCell::default(),
            scope: Cell::new(None),
            foreign_snapshots: RefCell::default(),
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
        // What each body names, before any is checked: fingerprints are
        // computed from it, and a proof is honoured only while its
        // function's fingerprint matches (M3c).
        self.note_crate(cx);
        if self.config.verifier.is_some() {
            self.fingerprints = self.function_fingerprints(cx);
            self.proofs = proofs::read(cx, &self.config, &self.fingerprints);
        }
    }

    /// Writes the claims snapshot, if `dylint.toml` asks for one, and the
    /// facts file, always (see [`facts`]). This runs after every other
    /// check, and also when they found violations: the snapshot records what
    /// is claimed, not whether it holds (#35).
    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        // Anything not flushed at the end of its function's body.
        self.flush(cx, None);
        self.check_default_keys(cx);
        // A test harness build writes only the evidence for codec claims
        // (M4b) and golden bytes (M4c): no snapshot, and none of the other
        // records, which are the crate's own build's.
        if cx.tcx.sess.opts.test {
            let (tested, golden) =
                tested::records(cx, &|def_id| self.in_workspace(cx, def_id), &|def_id| {
                    claims_of(cx, def_id).is_some()
                });
            facts::write_tested(cx, tested, golden);
            return;
        }
        let wire::Roots {
            wire: wire_roots,
            also: wire_also,
        } = wire::roots(cx);
        let codec_claims: Vec<warrant_core::facts::CodecClaim> = codec::claims(cx, true)
            .iter()
            .map(|claim| codec::record(cx.tcx, claim))
            .collect();
        let collected = {
            let noted = self.noted.borrow();
            snapshot::collect(
                cx,
                &self.config.defaults,
                |def_id| self.default_for(cx, def_id),
                |def_id| self.tabled(cx, def_id),
                |def_id| {
                    let governing = self.governing(cx, def_id)?;
                    governing.inherited.is_some().then_some(governing.claims)
                },
                |def_id, marks| {
                    // Only where the proof discharged something (M3c).
                    if let (Some(verifier), Some(state)) =
                        (self.config.verifier, self.proofs.get(&def_id))
                        && !state.discharged.get().is_empty()
                    {
                        marks.set_proof(warrant_core::ProofMark {
                            verifier,
                            requires: state.verdict == warrant_core::proofs::Verdict::Requires,
                            kinds: Some(state.discharged.get()),
                        });
                    }
                    let Some(noted) = noted.get(&def_id) else {
                        return;
                    };
                    for name in noted.apart_from.values() {
                        marks.add_apart_from(name);
                    }
                    for lint in &noted.allowed {
                        marks.add_allowed(lint);
                    }
                    for lint in &noted.expected {
                        marks.add_expected(lint);
                    }
                    for lint in &noted.warned {
                        marks.add_warned(lint);
                    }
                },
            )
        };
        // A build script has neither.
        let Some(collected) = collected else {
            return;
        };
        // Under `--cap-lints`, which `cargo warrant prove` passes when a
        // crate's denied findings stop cargo before the units that depend
        // on it (#110), rustc caps each finding's level, so the `warn(..)`
        // marks would be wrong: the snapshot is left as it is.
        if let Some(dir) = &self.config.snapshot
            && cx.tcx.sess.opts.lint_cap.is_none()
        {
            snapshot::write(cx, dir, &collected);
        }
        // Each impl the crate checks quietly was checked when its item was
        // visited; this only reads the results (and records what a check
        // not kept, in a cycle, takes the table's word for, again).
        let exceeds: Vec<warrant_core::facts::Exceeds> = collected
            .functions
            .iter()
            .filter_map(|(def_id, ..)| self.exceeds(cx, *def_id))
            .collect();
        self.records(cx);
        let fingerprints = self.records.take().expect("computed above");
        let edges = self.edges.take();
        let reached = self.reached.take();
        let vouched = self.vouched.take();
        let follows = self.follows.take();
        let mut function_fps: Vec<(DefId, warrant_core::fingerprint::Digest)> = self
            .fingerprints
            .iter()
            .map(|(def_id, digest)| (*def_id, *digest))
            .collect();
        function_fps.sort_by_key(|(def_id, _)| facts::hash(cx.tcx, *def_id));
        // Where each function is defined, for `cargo warrant prove` to
        // join Flux's output to (v10, M3c), and where its body is (v16,
        // #111): with the fingerprints, only when a verifier is named.
        let sites: Vec<warrant_core::facts::Site> = function_fps
            .iter()
            .map(|(def_id, _)| warrant_core::facts::Site {
                function: facts::hash(cx.tcx, *def_id),
                at: self.location(cx, cx.tcx.def_span(*def_id)),
                key: cx.tcx.def_path(*def_id).to_filename_friendly_no_crate(),
                // Where its body is, to pin an error Flux names no item
                // for to it (v16, #111).
                body: def_id
                    .as_local()
                    .and_then(|local| cx.tcx.hir_maybe_body_owned_by(local))
                    .zip(self.workspace())
                    .and_then(|(body, workspace)| {
                        facts::extent(cx.tcx, body.value.span, workspace)
                    }),
            })
            .collect();
        // The Flux attributes on each and around it (v11, #102), with them.
        let local: Vec<_> = function_fps
            .iter()
            .filter_map(|(def_id, _)| def_id.as_local())
            .collect();
        let flux = flux_attrs::records(cx, &local);
        // What Flux's verdict on each does not cover (v18, #118), with them.
        let (gaps, rests) = self.gaps(cx, &local);
        facts::write(
            cx,
            &collected,
            &edges,
            &reached,
            &function_fps,
            sites,
            flux,
            (gaps, rests),
            exceeds,
            &vouched,
            &follows,
            fingerprints,
            (wire_roots, wire_also),
            codec_claims,
            self.reach.given(cx.tcx),
            self.workspace(),
            |impl_fn| {
                self.governing(cx, impl_fn)
                    .is_some_and(|governing| governing.inherited.is_some())
            },
        );
    }

    /// Reports what was found in the body of a function (not a closure in
    /// it, whose calls count against the function), now that all of it has
    /// been seen.
    fn check_body_post(&mut self, cx: &LateContext<'tcx>, body: &rustc_hir::Body<'tcx>) {
        let owner = cx.tcx.hir_body_owner_def_id(body.id()).to_def_id();
        if cx.tcx.typeck_root_def_id(owner) == owner {
            if !self.compile_time_only(cx.tcx, owner)
                && let Some(governing) = self.governing(cx, owner)
            {
                self.check_drops(cx, owner, &governing, &self.out);
                self.check_asserts(cx, owner, &governing, &self.out);
            }
            self.flush(cx, Some(owner));
            self.drops_reported
                .borrow_mut()
                .retain(|(caller, _)| *caller != owner);
        }
    }

    fn check_impl_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx ImplItem<'tcx>) {
        if let ImplItemKind::Fn(..) = item.kind {
            let impl_fn = item.owner_id.to_def_id();
            self.check_conformance(cx, impl_fn);
            self.check_table_default(cx, impl_fn);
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
        if !self.compile_time_only(cx.tcx, caller) {
            self.check_in_body(cx, expr, caller, None, &self.out);
        }
    }
}

impl Warrant {
    /// Whether `def_id` is a `const fn` of this crate that only ever runs at
    /// compile time, whose body is not read, as the compile-time code #24
    /// leaves out is not (#76, see [`compile_time`]).
    fn compile_time_only(&self, tcx: TyCtxt<'_>, def_id: DefId) -> bool {
        def_id.as_local().is_some_and(|local| {
            self.compile_time
                .get_or_init(|| compile_time::compile_time_only(tcx))
                .contains(&local)
        })
    }

    /// What cargo knows about the workspace, if it can say; read once. The
    /// dependencies' crates are only needed to check the keys that name
    /// crates and modules (see [`Self::check_default_keys`]) and for
    /// fingerprints, so they are read only when there are such keys or a
    /// verifier.
    fn workspace(&self) -> Option<&workspace::Workspace> {
        self.workspace
            .get_or_init(|| {
                workspace::Workspace::read(
                    !self.config.defaults.is_empty()
                        || !self.config.implicit.modules.is_empty()
                        || self.config.verifier.is_some(),
                )
            })
            .as_ref()
    }

    /// Records, for the facts file, every function `expr` names in the body
    /// of `caller`, in any function, with or without claims: what it calls
    /// (a trait method resolved to the impl where instance resolution can,
    /// as [`impl_of_call`] does for the check), an overloaded operator, the
    /// `Deref` impls an implicit dereference runs, and a function named as
    /// a value (`map(save)`). Only the cheap half of a check: no claims are
    /// looked up. Bodies of constants and statics are not functions', and
    /// record nothing.
    fn note_edges<'tcx>(&self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>, caller: DefId) {
        let tcx = cx.tcx;
        if !matches!(tcx.def_kind(caller), DefKind::Fn | DefKind::AssocFn) {
            return;
        }
        let mut found: Vec<(DefId, Option<GenericArgsRef<'tcx>>)> = Vec::new();
        // Forcing a lazy static whose initialiser the lint sees runs the
        // initialiser (#85): what it names counts as named here.
        let mut forced: Vec<LazyStatic<'tcx>> = Vec::new();
        if let Some(CallKind::Direct(call)) = call_of(cx, expr, caller) {
            found.push((call.def_id, Some(call.args)));
            if let Some(arg) = call.arg_exprs.first() {
                let key = lazy_key(cx, call.def_id, call.self_type(cx));
                forced.extend(lazy_static(cx, &key, arg, None));
            }
        }
        for (source, method) in overloaded_derefs(cx, expr) {
            found.push((method, Some(tcx.mk_args(&[source.into()]))));
            let key = lazy_key(cx, method, Some(source));
            forced.extend(lazy_static(cx, &key, expr, Some(source)));
        }
        // A function named as a value, not as the callee of a call (which
        // `call_of` saw above, with its arguments).
        if let ExprKind::Path(_) = expr.kind
            && let ty::FnDef(def_id, args) = *cx.typeck_results().expr_ty(expr).kind()
        {
            let callee_of_call = matches!(
                tcx.parent_hir_node(expr.hir_id),
                Node::Expr(Expr { kind: ExprKind::Call(callee, _), .. }) if callee.hir_id == expr.hir_id
            );
            if !callee_of_call {
                found.push((def_id, Some(args.skip_binder())));
            }
        }
        {
            let mut edges = self.edges.borrow_mut();
            for (callee, args) in found {
                if !matches!(tcx.def_kind(callee), DefKind::Fn | DefKind::AssocFn) {
                    continue;
                }
                // A std trait's method may resolve to an impl in the
                // workspace (`next` on the crate's own iterator).
                let target = args
                    .and_then(|args| impl_of_call(cx, callee, args))
                    .unwrap_or(callee);
                if !paths::is_std(tcx, target) {
                    edges.push((caller, target));
                }
            }
        }
        for lazy in forced {
            self.note_initialiser_edges(cx, &lazy, caller);
        }
    }

    /// Records, for the facts file, what the initialiser of `lazy` names,
    /// as named by `caller`, which forces it (#85): the function it is, or
    /// what the closure's body names.
    fn note_initialiser_edges<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        lazy: &LazyStatic<'tcx>,
        caller: DefId,
    ) {
        let tcx = cx.tcx;
        let closure = match lazy.init {
            Initialiser::Fn(init, args) => {
                let target = impl_of_call(cx, init, args).unwrap_or(init);
                if !paths::is_std(tcx, target) {
                    self.edges.borrow_mut().push((caller, target));
                }
                return;
            }
            Initialiser::Closure(closure) => closure,
        };
        if self.noting_initialisers.borrow().contains(&closure) {
            return;
        }
        let local = closure.expect_local();
        let Some(body) = tcx.hir_maybe_body_owned_by(local) else {
            return;
        };
        self.noting_initialisers.borrow_mut().push(closure);
        let inner = LateContext {
            tcx,
            enclosing_body: Some(body.id()),
            typeck_results: Some(tcx.typeck(local)),
            param_env: tcx.param_env(closure),
            effective_visibilities: cx.effective_visibilities,
            last_node_with_lint_attrs: tcx.local_def_id_to_hir_id(local),
            generics: None,
            only_module: false,
        };
        let mut walker = BodyWalker {
            tcx,
            visit: |expr| self.note_edges(&inner, expr, caller),
        };
        walker.visit_body(body);
        self.noting_initialisers.borrow_mut().pop();
    }

    /// Records, for the facts file, the impls `caller` reaches through
    /// generic code or a conversion to `dyn`, where a check computed them:
    /// `reached` records (v9), which fingerprints leave out, as they depend
    /// on the check's verdicts.
    fn note_reached(&self, caller: DefId, reached: &[Reached]) {
        self.reached
            .borrow_mut()
            .extend(reached.iter().map(|reached| (caller, reached.impl_fn)));
    }

    /// Notes, for the facts file and the fingerprints, what every item of
    /// the crate names (see [`fingerprint::Reach`]) and every function each
    /// body names (see [`Self::note_edges`]), before any body is checked:
    /// the same walk the lint pass makes, with each body's type information
    /// (see [`Noter`]), so that what a body names does not depend on what
    /// the checks find (M3c).
    fn note_crate(&self, cx: &LateContext<'_>) {
        let mut noter = Noter {
            warrant: self,
            base: cx,
            body: None,
        };
        cx.tcx.hir_walk_toplevel_module(&mut noter);
    }

    /// The fingerprint records (facts v8): the items, what each reaches in
    /// the workspace, and their ends; computed once.
    fn records(&self, cx: &LateContext<'_>) -> &facts::Fingerprints {
        self.records.get_or_init(|| {
            fingerprint::records(cx, &self.reach, &HashMap::new(), &|def_id| {
                self.in_workspace(cx, def_id)
            })
        })
    }

    /// Each function's fingerprint in the crate (see
    /// [`warrant_core::fingerprint::Scope::closure`]): its closure over the
    /// `call` and `uses` edges, with the workspace's members and the
    /// packages outside it as cargo names them (M3c).
    fn function_fingerprints(
        &self,
        cx: &LateContext<'_>,
    ) -> HashMap<DefId, warrant_core::fingerprint::Digest> {
        use warrant_core::fingerprint::{Kind, Origins, Scope};
        let tcx = cx.tcx;
        let crate_name = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).to_string();
        let edges: Vec<(DefId, DefId)> = self.edges.borrow().clone();
        let (items, uses, ends) = self.records(cx);
        let hashes: Vec<warrant_core::fingerprint::Item> =
            items.iter().map(|(_, item)| item.clone()).collect();
        let ends: Vec<warrant_core::fingerprint::End> =
            ends.iter().map(|(_, end)| end.clone()).collect();
        let pairs: Vec<_> = edges
            .iter()
            .chain(uses)
            .map(|&(from, to)| (facts::hash(tcx, from), facts::hash(tcx, to)))
            .collect();
        let scope = Scope::new(&crate_name, &hashes, pairs, &ends);
        let mut origins = Origins::default();
        match self.workspace() {
            Some(workspace) => {
                origins.workspace = workspace
                    .targets
                    .iter()
                    .map(|target| target.crate_name.clone())
                    .collect();
                origins.packages = workspace.packages.clone();
            }
            None => {
                origins.workspace.insert(crate_name.clone());
            }
        }
        items
            .iter()
            .filter(|(_, item)| item.kind == Kind::Fn)
            .filter_map(|(def_id, item)| {
                Some((*def_id, scope.closure(item.hash, &origins)?.fingerprint))
            })
            .collect()
    }

    /// What Flux's verdict on each of `functions` does not cover, for the
    /// facts file (v18, #118, see [`gaps`]): what it passes without
    /// checking, and the workspace's functions a proof rests on.
    fn gaps(
        &self,
        cx: &LateContext<'_>,
        functions: &[LocalDefId],
    ) -> (
        Vec<(warrant_core::facts::DefHash, warrant_core::facts::Gap)>,
        Vec<warrant_core::facts::Rest>,
    ) {
        let tcx = cx.tcx;
        let target = u32::from(tcx.sess.target.pointer_width);
        let narrowest = self
            .config
            .pointer_widths
            .as_ref()
            .and_then(|widths| widths.widths().min())
            .map_or(target, |width| width.min(target));
        let (mut gaps, mut rests) = (Vec::new(), Vec::new());
        for &function in functions {
            let from = facts::hash(tcx, function.to_def_id());
            let found = gaps::of(tcx, function, u64::from(narrowest), &|def_id| {
                self.in_workspace(cx, def_id)
            });
            gaps.extend(found.gaps.into_iter().map(|(span, kind)| {
                let at = self.location(cx, span.source_callsite());
                (from, warrant_core::facts::Gap { at, kind })
            }));
            rests.extend(
                found
                    .rests
                    .into_iter()
                    .map(|(def_id, how)| warrant_core::facts::Rest {
                        from,
                        to: facts::hash(tcx, def_id),
                        how,
                        path: snapshot::snapshot_path(tcx, def_id),
                    }),
            );
        }
        (gaps, rests)
    }

    /// Where `span` is, relative to the workspace root, for the facts file
    /// (#73), if cargo can say what the workspace is and the file is in it.
    fn location(&self, cx: &LateContext<'_>, span: Span) -> Option<warrant_core::facts::Location> {
        facts::location(cx.tcx, span, self.workspace()?)
    }

    /// Whether `def_id` is a function of this crate or of a library of
    /// another workspace member, if cargo can say what the workspace is.
    fn in_workspace(&self, cx: &LateContext<'_>, def_id: DefId) -> bool {
        def_id.is_local()
            || self.workspace().is_some_and(|workspace| {
                workspace.has_target(cx.tcx.crate_name(def_id.krate).as_str())
            })
    }

    /// Records, for the facts file, that the check at `site` took `used`,
    /// a table entry's claims, for `impl_fn`, a trait impl method with no
    /// `#[warrant]`, if it is in the workspace: `via` says what the caller
    /// does, completing "`caller` ...". `cargo warrant check` joins these
    /// with what the impl's own crate found its body does (M2c, #34).
    fn note_vouched(
        &self,
        cx: &LateContext<'_>,
        site: &Site<'_>,
        impl_fn: DefId,
        used: &Claims,
        via: String,
    ) {
        if !self.in_workspace(cx, impl_fn) {
            return;
        }
        let vouched = VouchedAt {
            caller: site.caller,
            held: held_at(site),
            claims: site.caller_claims.clone(),
            impl_fn,
            used: used.clone(),
            at: self.location(cx, site.span),
            via,
        };
        // A quiet check keeps them with its result, recorded when it ends,
        // or, in a helper it follows, for each check that follows it there.
        match site.sink {
            Sink::Collect(quiet) => quiet.borrow_mut().vouched.push(vouched),
            Sink::Emit(_) => self.vouched.borrow_mut().push(vouched),
        }
    }

    /// Records, for the facts file, each impl in `vouched` that the call
    /// or conversion at `site` reaches `through` its types, taken at the
    /// table's word.
    fn note_vouched_through(
        &self,
        cx: &LateContext<'_>,
        site: &Site<'_>,
        through: &Through<'_>,
        vouched: &[Vouch],
    ) {
        for vouch in vouched {
            let via = through.phrase_names(&format!("`{}`", vouch.name));
            self.note_vouched(cx, site, vouch.impl_fn, &vouch.used, via);
        }
    }

    /// For a callee whose claims are a table entry's for a trait method and
    /// that resolves to an impl method with no `#[warrant]` in the
    /// workspace, or that is a local such impl checked quietly and given the
    /// entry's claims less a property, that impl and the claims taken for
    /// it. An entry for the type itself (`"store::Ticks::next"`) is the
    /// project's own word for it, and is not counted.
    fn vouched_callee(&self, cx: &LateContext<'_>, callee: &Callee<'_>) -> Option<(DefId, Claims)> {
        let (claims, source) = callee.claims.as_ref()?;
        let impl_fn = match source {
            Source::Table(_) => {
                let impl_fn = callee.impl_fn?;
                if !self.in_workspace(cx, impl_fn)
                    || paths::function_path(cx.tcx, callee.def_id).as_deref()
                        != Some(callee.name.as_str())
                {
                    return None;
                }
                let quiet = if impl_fn.is_local() {
                    self.table_default(cx, impl_fn).is_some()
                } else {
                    self.declared(cx, impl_fn).is_none()
                };
                if !quiet {
                    return None;
                }
                impl_fn
            }
            Source::Default(..) => callee.def_id,
            _ => return None,
        };
        Some((impl_fn, claims.as_ref().clone()))
    }

    /// Runs every check on one call ([`check_call`]), noting for the facts
    /// file a callee taken at a table entry's word (see
    /// [`Self::vouched_callee`]). A call to a local function with no claims
    /// is followed into its body instead (see [`Self::follow`]), and this
    /// returns `true`.
    fn check_callee(
        &self,
        cx: &LateContext<'_>,
        site: &Site<'_>,
        callee: &Callee<'_>,
        why: Option<&str>,
    ) -> bool {
        if self.follow(cx, site, callee, why) {
            return true;
        }
        if let Some((impl_fn, used)) = self.vouched_callee(cx, callee) {
            let via = format!("{} `{}`", site.calls, fn_name(cx.tcx, impl_fn));
            self.note_vouched(cx, site, impl_fn, &used, via);
        }
        match self.requires(cx, callee) {
            Some(requires) => {
                let mut charged = callee.clone();
                if let Some((claims, source)) = &callee.claims {
                    charged.claims = Some((Cow::Owned(with_may_panic(claims)), source.clone()));
                }
                check_call(cx, site, &charged, why, Some(&requires), &self.config);
            }
            None => check_call(cx, site, callee, why, None, &self.config),
        }
        false
    }

    /// What a call to `callee` is charged when its proof holds only for the
    /// arguments its `requires` allows, and discharged panics in its body:
    /// its snapshot line is marked `by(flux[..], requires)`, and the call is
    /// charged `may_panic`, which a caller with a fresh proof of its own
    /// discharges (M3c). Only the kinds of panic the module of the body
    /// being checked selects count, and those that are always charged
    /// (#113, #120): a caller is never charged for a kind its own setting
    /// leaves out. For a local callee, the proofs file's entry is fresh, and
    /// the kinds are those its proof discharges
    /// ([`Self::discharged_by_proof`]); for one in another workspace crate,
    /// they are those the mark on its line lists in that crate's claims
    /// snapshot, which cargo wrote when it checked that crate first. `None`
    /// if the call is charged nothing.
    fn requires(&self, cx: &LateContext<'_>, callee: &Callee<'_>) -> Option<RequiresCallee> {
        let verifier = self.config.verifier?;
        let Some((_, Source::Marker | Source::Covered(_))) = &callee.claims else {
            return None;
        };
        let tcx = cx.tcx;
        let def_id = callee.def_id;
        let discharged = if def_id.is_local() {
            let state = self.proofs.get(&def_id)?;
            if state.verdict != warrant_core::proofs::Verdict::Requires || state.stale.is_some() {
                return None;
            }
            self.discharged_by_proof(cx, def_id)
        } else {
            if !self.in_workspace(cx, def_id) {
                return None;
            }
            let krate = tcx.crate_name(def_id.krate).to_string();
            let path = warrant_core::proofs::local_path(
                &with_no_visible_paths!(snapshot::snapshot_path(tcx, def_id)),
                &krate,
            );
            self.foreign_requires(&krate, &path)?
        };
        let charged = discharged.and(Panics::charged_under(&self.scope_kinds(tcx)));
        if charged.is_empty() {
            return None;
        }
        // Who is charged: every caller, for a panic that is always charged;
        // for others, one whose module selects a kind of them.
        let only = if charged.always() {
            String::new()
        } else {
            let kinds: Vec<String> = charged.names().map(|name| format!("`{name}`")).collect();
            format!(
                ", as `implicit_panics` selects {} in its module",
                join_list(kinds)
            )
        };
        let mark = warrant_core::ProofMark {
            verifier,
            requires: true,
            kinds: Some(discharged),
        };
        Some(RequiresCallee {
            charged,
            note: format!(
                "`{}` is proven not to panic by {verifier} only for the arguments its `requires` \
                 allows (`{mark}`), so a caller without a fresh proof of its own is charged \
                 `may_panic` for calling it{only}",
                callee.name
            ),
        })
    }

    /// The kinds of the `may_panic` charges in the body of local function
    /// `def_id` that its fresh proof discharges, as on its snapshot line:
    /// found by a quiet walk under the proof, once, since a caller may be
    /// checked before it.
    fn discharged_by_proof(&self, cx: &LateContext<'_>, def_id: DefId) -> Panics {
        let quiet = self.quietly(QuietKey::Proven(def_id), || {
            let Some(governing) = self.governing(cx, def_id) else {
                return Quiet::default();
            };
            let discharged = Cell::default();
            let governing = Governing {
                proof: Proof::Fresh(&discharged),
                ..governing
            };
            let quiet = self.walk_quietly(cx, def_id, &governing);
            // The walk leaves the destructors it reported; the function's
            // own check reports them again.
            self.drops_reported
                .borrow_mut()
                .retain(|(caller, _)| *caller != def_id);
            quiet
        });
        quiet.discharged
    }

    /// Makes `def_id` the function whose body is checked (see
    /// [`Self::scope`]) until the guard is dropped.
    fn enter(&self, def_id: DefId) -> ScopeGuard<'_> {
        ScopeGuard {
            cell: &self.scope,
            before: self.scope.replace(Some(def_id)),
        }
    }

    /// What `implicit_panics` charges in the body of `def_id` (#113): its
    /// module's value, with the key of
    /// the table's entry that gives it (`None` for the default).
    fn implicit_of(&self, tcx: TyCtxt<'_>, def_id: DefId) -> (Option<String>, ImplicitPanics) {
        let implicit = &self.config.implicit;
        let (key, value) = if implicit.modules.is_empty() {
            (None, self.config.implicit_panics.clone())
        } else {
            let module = module_path(tcx, def_id);
            let (key, value) = implicit.for_module(&module);
            (key.map(str::to_owned), value)
        };
        (key, value)
    }

    /// What is charged in the body being checked ([`Self::scope`]); the
    /// default outside one.
    fn scope_kinds(&self, tcx: TyCtxt<'_>) -> ImplicitPanics {
        match self.scope.get() {
            Some(def_id) => self.implicit_of(tcx, def_id).1,
            None => self.config.implicit_panics.clone(),
        }
    }

    /// The claims table calls in the body being checked are looked up in:
    /// the one layered for what its module charges (#113).
    fn table(&self, tcx: TyCtxt<'_>) -> &warrant_core::Table<Origin> {
        if self.config.tables.is_empty() {
            return &self.config.table;
        }
        self.config.table_for(&self.scope_kinds(tcx))
    }

    /// The kinds of panic discharged for `path` in the claims snapshot of
    /// `krate`, another workspace crate's library, if its line is marked
    /// `by(..., requires)`. A snapshot older than v10, whose marks don't
    /// list them, is taken to say one that is always charged.
    fn foreign_requires(&self, krate: &str, path: &str) -> Option<Panics> {
        let mut snapshots = self.foreign_snapshots.borrow_mut();
        let file = snapshots.entry(krate.to_owned()).or_insert_with(|| {
            let dir = self.config.snapshot.as_deref()?;
            let root = snapshot::workspace_root().ok()?;
            let text =
                std::fs::read_to_string(root.join(dir).join(format!("{krate}.lib.claims"))).ok()?;
            warrant_core::SnapshotFile::parse(&text).ok()
        });
        file.as_ref()?
            .lines
            .iter()
            .filter(|line| line.path == path)
            .filter_map(|line| line.marks.proof())
            .find(|proof| proof.requires)
            .map(|proof| proof.kinds.unwrap_or(Panics::ALWAYS))
    }

    /// Checks a call at `site` that forces `lazy`, a lazy static whose
    /// initialiser the lint sees (#85): as a call to the initialiser, which
    /// the first force runs. A closure is followed into, as a local helper
    /// with no claims is (#66); a function is checked as a call to it,
    /// which follows it too if it is a local one with no claims. What the
    /// initialiser does beyond the caller's claims is reported at the force,
    /// with the static and its initialiser named. A `may_panic` there is
    /// also what poisoning charges: once the initialiser has panicked,
    /// every later force panics too, and an initialiser that can't panic
    /// can't poison it.
    fn check_lazy<'tcx>(&self, cx: &LateContext<'tcx>, site: &Site<'_>, lazy: &LazyStatic<'tcx>) {
        let tcx = cx.tcx;
        let item = fn_name(tcx, lazy.item);
        let forces = if site.implicit.is_some() {
            "implicitly forces"
        } else {
            "forces"
        };
        let new = &lazy.new;
        let (kind, runs) = if tcx.def_kind(lazy.item) == DefKind::Const {
            (
                "const",
                "each use of it is a new value, which runs it when first forced (and panics on \
                 every later force once it has panicked)",
            )
        } else {
            (
                "static",
                "the first force runs it, and once it has panicked every later force panics too",
            )
        };
        match lazy.init {
            Initialiser::Closure(closure) => {
                let into = Followed {
                    target: closure,
                    name: &item,
                    does: format!("{forces} `{item}`, whose initialiser"),
                    notes: &[],
                    why: format!(
                        "`{item}` is a `{kind}` of this crate made with `{new}` from a closure, its \
                         initialiser: {runs}; so the closure's body, and those of the functions \
                         with no claims it calls, are checked against the claims of `{}`, which \
                         forces it",
                        site.caller_name
                    ),
                };
                self.follow_into(cx, site, &into);
            }
            Initialiser::Fn(init, args) => {
                let callee = self.resolve(cx, init, Some(args), None);
                let calls = format!("{forces} `{item}`, whose initialiser is");
                let why = format!(
                    "`{item}` is a `{kind}` of this crate made with `{new}` from `{}`, its \
                     initialiser: {runs}; so forcing it is checked as a call to `{}`",
                    callee.name, callee.name
                );
                let lazy_site = Site {
                    calls: &calls,
                    ..*site
                };
                self.check_callee(cx, &lazy_site, &callee, Some(&why));
            }
        }
    }
}

impl Warrant {
    /// Checks one expression in the body of `caller` against the claims
    /// that govern it: `governing` if given (a quiet check of an impl
    /// against a table entry), otherwise [`Self::governing`]. What it finds
    /// goes to `sink`.
    fn check_in_body<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        expr: &'tcx Expr<'tcx>,
        caller: DefId,
        governing: Option<&Governing<'_>>,
        sink: &Sink,
    ) {
        let _scope = self.enter(caller);
        let call = call_of(cx, expr, caller);
        let coercion = unsize_coercion(cx, expr);
        let derefs = overloaded_derefs(cx, expr);
        let cast = match expr.kind {
            ExprKind::Cast(inner, _) => self
                .config
                .pointer_widths
                .as_ref()
                .filter(|widths| widths.checks_casts())
                .map(|widths| (inner, widths)),
            _ => None,
        };
        if call.is_none() && coercion.is_none() && derefs.is_empty() && cast.is_none() {
            return;
        }
        let owned;
        let governing = match governing {
            Some(governing) => governing,
            None => {
                let Some(governing) = self.governing(cx, caller) else {
                    return;
                };
                owned = governing;
                &owned
            }
        };
        let caller_name = fn_name(cx.tcx, caller);
        let site = Site {
            caller,
            caller_name: &caller_name,
            caller_claims: &governing.claims,
            inherited: governing.inherited.as_ref(),
            default: governing.default,
            proof: governing.proof,
            span: report_span(cx, expr.span),
            hir_id: expr.hir_id,
            macro_call: macro_call(cx.tcx, expr),
            choice: None,
            sink,
            calls: "calls",
            implicit: None,
            help: None,
            secondary: false,
        };
        if let Some(call) = call {
            self.check_call_expr(cx, &site, expr, call);
        }
        if let Some((source, target, owned)) = coercion {
            self.check_coercion(cx, &site, source, target, owned);
        }
        if !derefs.is_empty() {
            self.check_derefs(cx, &site, expr, &derefs);
        }
        if let Some((inner, widths)) = cast {
            check_cast(
                cx,
                &site,
                expr,
                inner,
                widths,
                &self.implicit_of(cx.tcx, caller).1,
            );
        }
    }

    /// Checks the calls to `Deref::deref` and `DerefMut::deref_mut` rustc
    /// inserts, with no call expression, where the expression at `site` is
    /// dereferenced implicitly: auto-deref for a method call, field access or
    /// index (`wrapper.len()`), and deref coercion (`&wrapper` passed where
    /// a `&Target` is expected). `derefs` are the types dereferenced, in
    /// order, with the method; each is checked exactly as an explicit call
    /// on that type would be, by #16's rules. Diagnostics with the same
    /// problem about several layers of one expression are one.
    fn check_derefs<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        expr: &'tcx Expr<'tcx>,
        derefs: &[(Ty<'tcx>, DefId)],
    ) {
        let tcx = cx.tcx;
        let mut seen: Vec<String> = Vec::new();
        for &(source, method) in derefs {
            let args = tcx.mk_args(&[source.into()]);
            let callee = self.resolve(cx, method, Some(args), Some(source));
            if seen.contains(&callee.name) {
                continue;
            }
            seen.push(callee.name.clone());
            let note = format!(
                "a value of type `{source}` is dereferenced here with no `*` (auto-deref for a \
                 method call, field or index, or a deref coercion), so rustc calls `{}` here",
                callee.name
            );
            let deref_site = Site {
                calls: "implicitly calls",
                implicit: Some(&note),
                choice: (derefs.len() > 1)
                    .then_some((site.span, "this expression also implicitly calls")),
                ..*site
            };
            if let Some(lazy) = lazy_static(cx, &callee.name, expr, Some(source)) {
                self.check_lazy(cx, &deref_site, &lazy);
                continue;
            }
            self.check_callee(cx, &deref_site, &callee, None);
            if let Some((claims, from)) = &callee.claims {
                let lazy = matches!(from, Source::Table(_));
                let reach = self.reached_by_call(cx, site.caller, method, args, &callee, lazy);
                let through = Through::Call(deref_site.calls, &callee.name);
                self.note_vouched_through(cx, &deref_site, &through, &reach.vouched);
                check_reached(cx, &deref_site, &through, claims, &reach.found);
            }
        }
    }

    /// Checks one call made in a function with claims.
    fn check_call_expr<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        expr: &'tcx Expr<'tcx>,
        call: CallKind<'tcx>,
    ) {
        let call = match call {
            CallKind::Direct(call) => call,
            CallKind::Value(ty, callee) => {
                // A function value the lint can trace to named functions is
                // a call to each of them. One of the function's own
                // parameters is a callback: its claims mean "what I do
                // apart from the callbacks I am given", and whoever passes
                // one answers for it, where it is passed.
                match function_value_targets(cx, callee, site.caller) {
                    Some(targets) => {
                        self.note_apart_from(site, &targets.params);
                        self.check_choice(cx, site, expr, &targets.named);
                    }
                    None => report_value_call(cx, site, ty, callee),
                }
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
                self.check_await(cx, site, awaited);
            }
            return;
        }
        let mut callee = self.resolve(cx, call.def_id, Some(call.args), call.self_type(cx));
        // Forcing a lazy static whose initialiser the lint sees is charged
        // with what the initialiser does (#85).
        if let Some(forced) = call.arg_exprs.first()
            && let Some(lazy) = lazy_static(cx, &callee.name, forced, None)
        {
            self.check_lazy(cx, site, &lazy);
            return;
        }
        let precondition = precondition_holds(cx, &call, expr, &mut callee, &self.config);
        let followed = self.check_callee(cx, site, &callee, precondition.as_deref());
        // A helper followed was walked against the claims of the body that
        // calls it, and is treated here as claiming them, as a local
        // function with that claim would be (#54, #66).
        let claims = match &callee.claims {
            Some((claims, source)) => Some((claims.as_ref(), matches!(source, Source::Table(_)))),
            None if followed => Some((site.caller_claims, false)),
            None => None,
        };

        // Claims, from a table entry or a `#[warrant]`, vouch for the
        // function they name, not for functions handed to it:
        // `ids.iter().map(save_user)` and `with_db(save_user)` call
        // `save_user`, and the caller answers for it here. This does not
        // depend on seeing which parameters the callee calls, so it is the
        // same for a callee in another crate. Closures written inline are
        // already covered, because the calls in their bodies count against
        // the enclosing function.
        if claims.is_some() {
            for arg in &call.arg_exprs {
                self.check_function_value(cx, site, &callee, arg);
            }
        }

        // The types the call is instantiated with may bring trait impls
        // that claim more than the table entries the callee was given claims
        // under.
        if let Some((claims, lazy)) = claims {
            let reach =
                self.reached_by_call(cx, site.caller, call.def_id, call.args, &callee, lazy);
            let through = Through::Call(site.calls, &callee.name);
            self.note_vouched_through(cx, site, &through, &reach.vouched);
            check_reached(cx, site, &through, claims, &reach.found);
            self.check_moved_into(cx, site, call.def_id, call.args, &callee);
        }
    }

    /// Checks `expr`, a call through a function value that can be any of
    /// the named functions `named` (`if c { canonicalize } else {
    /// resolve_path }(path)`), as a call to each: the call may do what any
    /// of them does. Diagnostics about several candidates with the same
    /// problem become one, naming them all (see [`Warrant::flush`]); a
    /// candidate with unknown claims is reported on its own, as it needs its
    /// own claim. Functions passed as arguments are checked once.
    fn check_choice<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        expr: &'tcx Expr<'tcx>,
        named: &[&'tcx Expr<'tcx>],
    ) {
        let ExprKind::Call(_, args) = expr.kind else {
            return;
        };
        let typeck = cx.typeck_results();
        let mut candidates: Vec<(DefId, GenericArgsRef<'tcx>)> = Vec::new();
        for path in named {
            if let ty::FnDef(def_id, args) = *typeck.expr_ty(path).kind() {
                let args = args.skip_binder();
                if !candidates.contains(&(def_id, args)) {
                    candidates.push((def_id, args));
                }
            }
        }
        let callees: Vec<(Callee<'_>, DefId, GenericArgsRef<'tcx>)> = candidates
            .iter()
            .map(|&(def_id, args)| {
                let callee = self.resolve(cx, def_id, Some(args), self_type(cx, def_id, args));
                (callee, def_id, args)
            })
            .collect();
        let why = (callees.len() > 1).then(|| {
            format!(
                "the function called here is chosen when it runs, from {}; each is checked as if \
                 it were called here",
                join_names(callees.iter().map(|(callee, ..)| callee.name.as_str()))
            )
        });
        let choice_site = Site {
            choice: why.as_ref().map(|_| (site.span, "this call may also run")),
            ..*site
        };
        let mut args_checked = false;
        for (callee, def_id, generic_args) in &callees {
            self.check_callee(cx, &choice_site, callee, why.as_deref());
            let Some((claims, source)) = &callee.claims else {
                continue;
            };
            if !args_checked {
                args_checked = true;
                for arg in args {
                    self.check_function_value(cx, site, callee, arg);
                }
            }
            let lazy = matches!(source, Source::Table(_));
            let reach = self.reached_by_call(cx, site.caller, *def_id, generic_args, callee, lazy);
            let through = Through::Call(choice_site.calls, &callee.name);
            self.note_vouched_through(cx, &choice_site, &through, &reach.vouched);
            check_reached(cx, &choice_site, &through, claims, &reach.found);
        }
    }

    /// Checks a conversion of `source` to `dyn Trait` (`target`) in a
    /// function with claims. Calls through the `dyn` are checked against
    /// the trait methods' claims, so an impl of the trait for `source` that
    /// claims more than a table entry for them brings that excess here.
    ///
    /// With `owned`, the conversion is inside an owning pointer (`Box<Guard>`
    /// to `Box<dyn Any>`), so whoever drops the `dyn` runs `source`'s drop
    /// glue, which the `dyn` hides from them: its destructors are charged
    /// here, like a stream converted to `dyn Write`.
    fn check_coercion<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        source: Ty<'tcx>,
        target: Ty<'tcx>,
        owned: bool,
    ) {
        let tcx = cx.tcx;
        if owned {
            let why = format!(
                "a value of type `{source}` is converted to `{target}` here; dropping it later runs \
                 `{source}`'s destructors, which the `dyn` hides from whoever drops it, so they are \
                 checked here"
            );
            let does = format!(
                "converts a value of type `{source}` to `{target}`, which may be dropped later"
            );
            self.check_drop_glue(cx, site, source, &does, &why);
        }
        let ty::Dynamic(predicates, ..) = *target.kind() else {
            return;
        };
        let Some(principal) = predicates.principal() else {
            return;
        };
        let Some(trait_ref) = principal.with_self_ty(tcx, source).no_bound_vars() else {
            return;
        };
        let typing_env = ty::TypingEnv::post_analysis(tcx, site.caller);
        let clause: ty::Clause<'tcx> = ty::Binder::dummy(trait_ref).upcast(tcx);
        let Reach {
            found: reached,
            vouched,
        } = self.reached(cx, typing_env, vec![clause], &[], &[], None);
        self.note_reached(site.caller, &reached);
        let through = Through::Dyn {
            source: source.to_string(),
            target: target.to_string(),
        };
        self.note_vouched_through(cx, site, &through, &vouched);
        if reached.is_empty() {
            return;
        }
        // The calls through the `dyn` are checked against the trait
        // methods' table entries; only what goes beyond them is new here.
        let baseline = reached
            .iter()
            .map(|reached| reached.table_claims.clone())
            .reduce(|a, b| a.meet(&b))
            .unwrap_or_default();
        check_reached(cx, site, &through, &baseline, &reached);
    }

    /// The claims the body of `def_id` is checked against, if any: its own
    /// `#[warrant]`, or, for a trait impl method without one, the claims on
    /// the trait method it implements, when they are a `#[warrant]` on the
    /// trait method (a declared contract).
    ///
    /// Callers that reach the impl through the trait were checked against the
    /// trait method's claims, so an impl that says nothing is held to them,
    /// exactly as if it had repeated them in its own attribute. An assertion
    /// on the trait method is not inherited: it vouches for the trait
    /// method's own default body, and an impl that says nothing has its body
    /// checked against a plain `idempotent` or `deterministic`.
    ///
    /// Claims from a table entry for the trait method do not govern the
    /// impl: its body is checked quietly against them instead (see
    /// [`Self::table_default`]).
    fn governing<'a>(&'a self, cx: &LateContext<'_>, def_id: DefId) -> Option<Governing<'a>> {
        // A test harness build (`--tests`) checks nothing against a default:
        // the crate's own build checks every function a default covers, and
        // tests and `#[cfg(test)]` code are not covered. Calls still see
        // defaults, so the rest of the build checks the same as without
        // tests.
        let test_build = cx.tcx.sess.opts.test;
        if let Some((claims, default)) = self.declared(cx, def_id) {
            if default.is_some() && test_build {
                return None;
            }
            return Some(Governing {
                claims,
                inherited: None,
                default,
                proof: self.proof_of(def_id),
            });
        }
        let trait_fn = cx.tcx.trait_item_of(def_id)?;
        let bound = self.resolve(cx, trait_fn, None, None);
        let claims = match bound.claims.as_ref()? {
            (claims, Source::Marker) => claims.without_assertions(),
            (claims, Source::Covered(_)) if !test_build => claims.without_assertions(),
            _ => return None,
        };
        Some(Governing {
            claims,
            inherited: Some(bound),
            default: None,
            proof: self.proof_of(def_id),
        })
    }

    /// What the crate's proofs file says of `def_id`'s body (M3c): a fresh
    /// proof, which discharges its `may_panic` charges, a stale one, or
    /// none.
    fn proof_of(&self, def_id: DefId) -> Proof<'_> {
        match self.proofs.get(&def_id) {
            Some(state) => match &state.stale {
                None => Proof::Fresh(&state.discharged),
                Some(note) => Proof::Stale(note),
            },
            None => Proof::None,
        }
    }

    /// The claims `def_id` declares: its own `#[warrant]`, or else the
    /// default from `[warrant_lint.default]` that covers it (see
    /// [`Self::default_for`]), with that default.
    fn declared(
        &self,
        cx: &LateContext<'_>,
        def_id: DefId,
    ) -> Option<(Claims, Option<&Entry<Origin>>)> {
        if let Some(claims) = claims_of(cx, def_id) {
            return Some((claims, None));
        }
        let entry = self.default_for(cx, def_id)?;
        Some((entry.claims.clone(), Some(entry)))
    }

    /// The default from `[warrant_lint.default]` that `def_id`, a function
    /// with no `#[warrant]` of its own in this crate or another, is treated
    /// as declaring (#23, provisional): the one for the most specific module
    /// it is defined in, if any. Every crate of the workspace reads the same
    /// `dylint.toml`, so a call from another crate sees the same claim the
    /// function's body was checked against in its own.
    ///
    /// Not covered, whatever the module:
    ///
    /// - anything but a function or method (closures are part of the
    ///   function they are written in; `const` and `static` items are not
    ///   functions), a function in an `extern` block (it has no body to
    ///   check), and build scripts;
    /// - a trait impl method whose trait method has a declared contract (a
    ///   `#[warrant]`, or a default of its own): it is held to that, as
    ///   today;
    /// - a trait impl method a macro from another crate generated, which
    ///   includes every `#[derive]`, std's (`Clone`, `Debug`, `Hash`) and
    ///   third-party ones: nobody wrote it and it can't carry a `#[warrant]`,
    ///   so it keeps today's rules (checked quietly against a table entry
    ///   for its trait method, or unknown), and calls to it are checked by
    ///   those;
    /// - a function a macro from another crate generated that a claims-table
    ///   entry names (#22): the entry is the only exception such a function
    ///   can have, so it wins.
    fn default_for(&self, cx: &LateContext<'_>, def_id: DefId) -> Option<&Entry<Origin>> {
        let defaults = &self.config.defaults;
        if defaults.is_empty() {
            return None;
        }
        let tcx = cx.tcx;
        if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)
            || tcx.is_foreign_item(def_id)
            || tcx
                .crate_name(def_id.krate)
                .as_str()
                .starts_with("build_script_")
        {
            return None;
        }
        let entry = defaults.lookup(&module_path(tcx, def_id))?;
        let trait_fn = tcx.trait_item_of(def_id);
        if Written::of(tcx, def_id).table_may_cover() {
            if trait_fn.is_some() {
                return None;
            }
            if paths::function_path(tcx, def_id)
                .is_some_and(|path| self.config.table.lookup(&path).is_some())
            {
                return None;
            }
        }
        if let Some(trait_fn) = trait_fn
            && self.declared(cx, trait_fn).is_some()
        {
            return None;
        }
        Some(entry)
    }

    /// The claims a claims-table entry gives local function `def_id`, one
    /// with no `#[warrant]` and no default (#52, provisional), where calls
    /// to it see them: in this crate, if a macro from another crate
    /// generated it (#22); in the workspace's other crates, which are
    /// "outside" for the table, if they can reach it (it is reachable from
    /// outside a library crate). Not for a trait impl method: calls to it
    /// are keyed by its trait method, whose entry is about every impl.
    ///
    /// The key is the function's path with the crate's name first, as
    /// another crate would name it (`paths::function_path`); a re-export
    /// that gives it a shorter visible path elsewhere changes the key there.
    fn tabled(&self, cx: &LateContext<'_>, def_id: DefId) -> Option<Claims> {
        let tcx = cx.tcx;
        let local = def_id.as_local()?;
        if tcx.trait_item_of(def_id).is_some() {
            return None;
        }
        let library = !tcx
            .crate_types()
            .contains(&rustc_structures::CrateType::Executable);
        if !generated_elsewhere(tcx, def_id)
            && !(library && cx.effective_visibilities.is_reachable(local))
        {
            return None;
        }
        let path = paths::function_path(tcx, def_id)?;
        Some(self.config.table.lookup(&path)?.claims.clone())
    }

    /// For a local trait impl method with no `#[warrant]` of its own, whose
    /// trait method has claims from a table entry: the trait method, and
    /// what the impl's body does beyond those claims, each where it does
    /// it (none if it keeps to them). `None` for any other function.
    ///
    /// The body is checked quietly, with nothing reported, the first time
    /// this is asked, whether by the impl itself or by a call that resolves
    /// to it, and the result is kept, so it does not depend on the order
    /// items are visited in. Calls into local functions with no claims of
    /// their own are followed (#54, see [`Self::follow`]); cycles are
    /// handled by [`Self::quietly`].
    fn table_default<'a>(
        &'a self,
        cx: &LateContext<'_>,
        impl_fn: DefId,
    ) -> Option<TableDefault<'a>> {
        let tcx = cx.tcx;
        if !impl_fn.is_local() || self.declared(cx, impl_fn).is_some() {
            return None;
        }
        let trait_fn = tcx.trait_item_of(impl_fn)?;
        let bound = self.resolve(cx, trait_fn, None, None);
        let Some((claims, Source::Table(_))) = &bound.claims else {
            return None;
        };
        let governing = Governing {
            claims: claims.without_assertions(),
            inherited: Some(bound.clone()),
            default: None,
            proof: Proof::None,
        };
        let quiet = self.quietly(QuietKey::Impl(impl_fn), || {
            let quiet = self.walk_quietly(cx, impl_fn, &governing);
            // What the check took the table's word for is recorded each
            // time it runs; the facts file drops repeats.
            self.vouched
                .borrow_mut()
                .extend(quiet.vouched.iter().cloned());
            quiet
        });
        Some(TableDefault {
            trait_fn: bound,
            quiet,
        })
    }

    /// The result of the quiet check `key`, worked out with `walk` unless it
    /// is known. Results are kept, so a body is walked once per claims it is
    /// checked against.
    ///
    /// A check asked for again while it is under way (a recursive `clone`,
    /// helpers that call each other) is assumed to find nothing more there:
    /// the check under way finds what its own body does, and gathers what
    /// the others in the cycle do through the calls it follows, so its
    /// result is complete once it ends. The results of the others, which
    /// relied on that assumption, may not be: they are kept only until the
    /// check they relied on ends, so that a cycle is walked once while it
    /// is under way, and are worked out again, complete, when next asked.
    fn quietly(&self, key: QuietKey, walk: impl FnOnce() -> Quiet) -> Rc<Quiet> {
        let done = match &key {
            QuietKey::Impl(impl_fn) => self.quiet.borrow().get(impl_fn).cloned(),
            QuietKey::Helper(def_id, claims) => self
                .followed
                .borrow()
                .get(&(*def_id, claims.clone()))
                .cloned(),
            QuietKey::Proven(def_id) => self.proven.borrow().get(def_id).cloned(),
        };
        if let Some(done) = done {
            return done;
        }
        let kept = self
            .provisional
            .borrow()
            .iter()
            .find(|(k, ..)| *k == key)
            .map(|(_, low, quiet)| (*low, Rc::clone(quiet)));
        if let Some((low, quiet)) = kept {
            self.relies_on(low);
            return quiet;
        }
        let under_way = self
            .in_progress
            .borrow()
            .iter()
            .position(|frame| frame.key == key);
        if let Some(at) = under_way {
            self.relies_on(at);
            return Rc::default();
        }
        let at = {
            let mut stack = self.in_progress.borrow_mut();
            let at = stack.len();
            stack.push(Frame {
                key: key.clone(),
                low: at,
            });
            at
        };
        let quiet = Rc::new(walk());
        let frame = self
            .in_progress
            .borrow_mut()
            .pop()
            .expect("the quiet check pushed its frame");
        // What relied on this check, or on one above it, may be incomplete.
        self.provisional
            .borrow_mut()
            .retain(|(_, low, _)| *low < at);
        if frame.low < at {
            self.provisional
                .borrow_mut()
                .push((key, frame.low, Rc::clone(&quiet)));
            self.relies_on(frame.low);
        } else {
            match key {
                QuietKey::Impl(impl_fn) => {
                    self.quiet.borrow_mut().insert(impl_fn, Rc::clone(&quiet));
                }
                QuietKey::Helper(def_id, claims) => {
                    self.followed
                        .borrow_mut()
                        .insert((def_id, claims), Rc::clone(&quiet));
                }
                QuietKey::Proven(def_id) => {
                    self.proven.borrow_mut().insert(def_id, Rc::clone(&quiet));
                }
            }
        }
        quiet
    }

    /// Notes that the quiet check under way relied on assuming that the one
    /// at position `at` in the stack finds nothing more.
    fn relies_on(&self, at: usize) {
        if let Some(top) = self.in_progress.borrow_mut().last_mut() {
            top.low = top.low.min(at);
        }
    }

    /// Checks the body of local function `def_id` against `governing`,
    /// collecting what it finds instead of reporting it.
    fn walk_quietly(
        &self,
        cx: &LateContext<'_>,
        def_id: DefId,
        governing: &Governing<'_>,
    ) -> Quiet {
        let tcx = cx.tcx;
        let local = def_id.expect_local();
        if self.compile_time_only(tcx, def_id) {
            return Quiet::default();
        }
        let Some(body) = tcx.hir_maybe_body_owned_by(local) else {
            return Quiet::default();
        };
        // The same checks as in the lint pass, with this body's type
        // information in place of the one being visited.
        let inner = LateContext {
            tcx,
            enclosing_body: Some(body.id()),
            typeck_results: Some(tcx.typeck(local)),
            param_env: tcx.param_env(def_id),
            effective_visibilities: cx.effective_visibilities,
            last_node_with_lint_attrs: tcx.local_def_id_to_hir_id(local),
            generics: None,
            only_module: false,
        };
        let sink = Sink::Collect(RefCell::default());
        let mut walker = BodyWalker {
            tcx,
            visit: |expr| self.check_in_body(&inner, expr, def_id, Some(governing), &sink),
        };
        // Destructors reported in an earlier quiet check of this body are
        // reported again.
        self.drops_reported
            .borrow_mut()
            .retain(|(caller, _)| *caller != def_id);
        walker.visit_body(body);
        self.check_drops(&inner, def_id, governing, &sink);
        self.check_asserts(&inner, def_id, governing, &sink);
        match sink {
            Sink::Collect(quiet) => {
                let mut quiet = quiet.into_inner();
                if let Proof::Fresh(discharged) = governing.proof {
                    quiet.discharged = quiet.discharged | discharged.get();
                }
                quiet
            }
            Sink::Emit(_) => unreachable!("the sink collects"),
        }
    }

    /// The local function a call to `callee` runs, if a quiet check follows
    /// the call into its body (#54): `callee` has no claims, and what runs
    /// is a function of this crate, written in it (not by a macro from
    /// another crate), with a body and no claims of its own (no
    /// `#[warrant]`, no default; table entries do not apply to it): a plain
    /// function or inherent method, or the impl method a call of a trait
    /// method with no claims resolves to. Not followed: calls through a
    /// function value, `dyn` or a type parameter (which impl runs is not
    /// known), functions in other crates or in `extern` blocks, and impl
    /// methods of traits with a table entry or a declared contract, which
    /// have claims (an impl that does more than its entry is unknown).
    fn followable(&self, cx: &LateContext<'_>, callee: &Callee<'_>) -> Option<DefId> {
        let tcx = cx.tcx;
        if callee.claims.is_some()
            || callee.exceeds_default.is_some()
            || callee.unlisted_stream.is_some()
        {
            return None;
        }
        let target = if is_trait_method(cx, callee.def_id) {
            callee.impl_fn?
        } else {
            callee.def_id
        };
        let local = target.as_local()?;
        if !matches!(tcx.def_kind(target), DefKind::Fn | DefKind::AssocFn)
            || tcx.is_foreign_item(target)
            || generated_elsewhere(tcx, target)
            || self.declared(cx, target).is_some()
            || tcx.hir_maybe_body_owned_by(local).is_none()
        {
            return None;
        }
        Some(target)
    }

    /// Follows a call to `callee`, a local function with no claims of its
    /// own (see [`Self::followable`]), into its body: from a quiet check
    /// (#54), and from a function with claims (#66). The body is walked
    /// quietly against the claims of the one that calls it, once per claims,
    /// and what it does beyond them counts as done here, with the chain that
    /// leads to it ("calls `halt`, which calls
    /// `std::net::TcpStream::shutdown`, which has effect `network`"): a quiet
    /// check collects it, and a function with claims is told it at the call
    /// (see [`report_through`]). A helper that keeps to them adds nothing.
    /// Of what a helper does, the first finding of each kind (its lint, and
    /// the effects or property it misses) is kept, so a chain of helpers
    /// does not multiply findings. `why` says why the callee counts as
    /// called here, if it is not called by name. Returns whether the call
    /// was followed.
    fn follow(
        &self,
        cx: &LateContext<'_>,
        site: &Site<'_>,
        callee: &Callee<'_>,
        why: Option<&str>,
    ) -> bool {
        let Some(target) = self.followable(cx, callee) else {
            return false;
        };
        let name = fn_name(cx.tcx, target);
        let notes: Vec<String> = why
            .map(str::to_owned)
            .into_iter()
            .chain(hand_written_note(callee))
            .collect();
        let into = Followed {
            target,
            name: &name,
            does: format!("{} `{name}`, which", site.calls),
            notes: &notes,
            why: format!(
                "`{name}` is a function of this crate with no claims of its own, so its body, \
                 and those of the functions with none it calls, are checked against the claims \
                 of `{}`, which calls it",
                site.caller_name
            ),
        };
        self.follow_into(cx, site, &into);
        true
    }

    /// Walks `into.target`, a local body with no claims of its own (a
    /// helper [`Self::follow`] follows a call into, or a lazy static's
    /// initialiser, #85), quietly against the claims at `site`, once per
    /// claims, and counts what it does beyond them as done at `site`: a
    /// quiet check collects it, and a function with claims is told it (see
    /// [`report_through`]).
    fn follow_into(&self, cx: &LateContext<'_>, site: &Site<'_>, into: &Followed<'_>) {
        let target = into.target;
        // The helper's walk says nothing about the function it is walked
        // for, so that one walk serves every function with the same claims:
        // what is said about the caller is said where it is reported.
        // Under a fresh proof the helper's `may_panic` charges are
        // discharged too, so it is walked apart from the walk without one.
        let discharged = Cell::default();
        let fresh = matches!(site.proof, Proof::Fresh(_));
        let governing = Governing {
            claims: site.caller_claims.clone(),
            inherited: None,
            default: None,
            proof: if fresh {
                Proof::Fresh(&discharged)
            } else {
                Proof::None
            },
        };
        let mut claims = site.caller_claims.to_string();
        if fresh {
            claims.push_str(", by a proof");
        }
        let key = QuietKey::Helper(target, claims);
        let quiet = self.quietly(key, || {
            let quiet = self.walk_quietly(cx, target, &governing);
            let mut findings: Vec<Finding> = Vec::new();
            for finding in quiet.findings {
                if !findings.iter().any(|kept| kept.class == finding.class) {
                    findings.push(finding);
                }
            }
            let mut vouched: Vec<VouchedAt> = Vec::new();
            for vouch in quiet.vouched {
                if !vouched
                    .iter()
                    .any(|kept| kept.impl_fn == vouch.impl_fn && kept.used == vouch.used)
                {
                    vouched.push(vouch);
                }
            }
            Quiet {
                findings,
                vouched,
                discharged: quiet.discharged | discharged.get(),
            }
        });
        site.proof.discharge(quiet.discharged);
        let held = held_at(site);
        let at = self.location(cx, site.span);
        let vouched = quiet.vouched.iter().map(|vouch| VouchedAt {
            caller: site.caller,
            held: held.clone(),
            claims: site.caller_claims.clone(),
            at: at.clone(),
            via: format!("{} {}", into.does, vouch.via),
            ..vouch.clone()
        });
        let collected = match site.sink {
            Sink::Collect(collected) => collected,
            Sink::Emit(_) => {
                for finding in &quiet.findings {
                    report_through(cx, site, into, finding);
                }
                self.vouched.borrow_mut().extend(vouched);
                // Facts v5 record the functions followed; an initialiser
                // written as a closure is not one.
                if matches!(cx.tcx.def_kind(target), DefKind::Fn | DefKind::AssocFn) {
                    let mut lints: Vec<String> = quiet
                        .findings
                        .iter()
                        .map(|finding| finding.lint.name_lower())
                        .collect();
                    lints.sort();
                    lints.dedup();
                    self.follows.borrow_mut().push((site.caller, target, lints));
                }
                return;
            }
        };
        let mut collected = collected.borrow_mut();
        collected.vouched.extend(vouched);
        for finding in &quiet.findings {
            // An `allow` at the call accepts what the helper does, as it
            // would a finding made here.
            if cx
                .tcx
                .lint_level_spec_at_node(finding.lint, site.hir_id)
                .is_allow()
            {
                continue;
            }
            collected.findings.push(Finding {
                span: site.span,
                short: format!("{} {}", into.does, finding.short),
                through: Some(into.name.to_owned()),
                ..finding.clone()
            });
        }
    }

    /// For the facts file: what the quiet check of `impl_fn`, a local trait
    /// impl method with no `#[warrant]`, found it does beyond the table's
    /// entry for its trait method, if anything, including when all it
    /// misses is a property, which is not warned about here (see
    /// [`Self::check_table_default`]) but matters to a crate that claims
    /// the property and uses the impl (M2c, #34). Whether it only may do
    /// more, and the calls whose claims are unknown, are what that warning's
    /// headline says, so `cargo warrant check` says the same (#56).
    fn exceeds(
        &self,
        cx: &LateContext<'_>,
        impl_fn: DefId,
    ) -> Option<warrant_core::facts::Exceeds> {
        let default = self.table_default(cx, impl_fn)?;
        if default.keeps() {
            return None;
        }
        let Some((claims, Source::Table(entries))) = &default.trait_fn.claims else {
            return None;
        };
        let name = &default.trait_fn.name;
        Some(warrant_core::facts::Exceeds {
            impl_fn: facts::hash(cx.tcx, impl_fn),
            trait_fn: name.clone(),
            entry: claims.without_assertions(),
            treated: default.claims(),
            may: default
                .may_keep()
                .then(|| unknown_callees(&default.quiet.findings)),
            entry_note: table_note(name, entries),
            does: default
                .quiet
                .findings
                .iter()
                .map(|f| f.short.clone())
                .collect(),
        })
    }

    /// Warns about a local trait impl method with no `#[warrant]` whose body
    /// does not keep to the table's claims for its trait method.
    fn check_table_default(&self, cx: &LateContext<'_>, impl_fn: DefId) {
        let Some(default) = self.table_default(cx, impl_fn) else {
            return;
        };
        if default.keeps() {
            return;
        }
        let tcx = cx.tcx;
        // An impl that falls short only of a property (`deterministic`: a
        // `Display` that prints a path, a `From` that calls the crate's own
        // `#[warrant(pure)]` helper, a derived `Clone` of a `OnceLock`), with
        // no effect the entry does not allow and no unknown call, is not
        // warned about, derived or written by hand. The error belongs where
        // the property is claimed: code that reaches the impl is checked
        // against the table's claims less that property, and a note says
        // why. Warning at every such impl would charge crates that never
        // claim `deterministic` (#22 follow-up for derives; Refs #22 for
        // impls written by hand).
        if default.claims().is_some() {
            return;
        }
        let TableDefault { trait_fn, quiet } = &default;
        let findings = &quiet.findings;
        let name = fn_name(tcx, impl_fn);
        let trait_name = &trait_fn.name;
        const SHOWN: usize = 3;
        let span = report_span(cx, tcx.def_span(impl_fn));
        let mut span_notes: Vec<(Span, String)> = Vec::new();
        let mut notes = Vec::new();
        for finding in findings.iter().take(SHOWN) {
            // In a derived impl, every call is reported at the `#[derive]`.
            if finding.span == span {
                let note = format!("it {}", finding.short);
                if !notes.contains(&note) {
                    notes.push(note);
                }
            } else {
                span_notes.push((finding.span, format!("here it {}", finding.short)));
            }
        }
        if let Some((_, Source::Table(entries))) = &trait_fn.claims {
            notes.push(table_note(trait_name, entries));
        }
        let may = default.may_keep();
        if findings.len() > SHOWN {
            notes.push(format!(
                "and {} more calls {}",
                findings.len() - SHOWN,
                if may {
                    "whose claims are unknown"
                } else {
                    "that do not keep to them"
                }
            ));
        }
        let treated = match default.claims() {
            Some(claims) => format!("is checked as if `{name}` claimed `{claims}`"),
            None => "is told the call's claims are unknown".into(),
        };
        // Only markers cross crates, and a dependency's bodies are never
        // checked again: a crate with claims that uses the type takes the
        // table's word for the impl, and is told nothing (#16). This warning
        // is the only place that shows, so it stays in a crate with no
        // claims too (#34), with a way to silence it there.
        notes.push(format!(
            "code with a claim in this crate that calls `{name}` on a known type, passes the \
             type to generic code, or converts it to `dyn`, {treated}; crates that depend on \
             this one don't check its body and assume the table's claims for it, as do calls \
             here where the lint can't see the type (inside std, or through a `dyn` made \
             elsewhere)"
        ));
        let mut helps = vec![if is_derived(tcx, impl_fn) {
            format!(
                "`{name}` is derived, so it can't carry a claim; implement the trait by hand with \
                 a `#[warrant(...)]` claim to give it one"
            )
        } else {
            format!(
                "declare what `{name}` does with `#[warrant(...)]`; it may claim more than the \
                 table does, and code that calls it is then checked against that"
            )
        }];
        if !self.crate_has_claims(cx) {
            helps.push(
                "this crate has no claims of its own: if no crate with claims uses this impl, \
                 `#![allow(unknown_lints, warrant_impl_exceeds_default)]` at the crate root \
                 silences this warning, and needs no dependency on `warrant-macros`"
                    .into(),
            );
        }
        cx.emit_span_lint(
            WARRANT_IMPL_EXCEEDS_DEFAULT,
            span,
            ClaimDiag {
                message: if may {
                    // All it was found to do is call something whose claims
                    // are unknown (#54). `Self::exceeds` records the same
                    // for `cargo warrant check` (#56).
                    format!(
                        "`{name}` has no `#[warrant]` claim, and calls {}, whose claims are \
                         unknown, so it may do more than the claims the table gives \
                         `{trait_name}`",
                        unknown_callees(findings)
                    )
                } else {
                    format!(
                        "`{name}` has no `#[warrant]` claim, and does more than the claims the \
                         table gives `{trait_name}`"
                    )
                },
                span_notes,
                notes,
                helps,
            },
        );
    }

    /// Whether the crate being checked claims anything: a `#[warrant]` on
    /// one of its functions, or a default in `dylint.toml` for it or one of
    /// its modules. Worked out once, from the crate's items in definition
    /// order, so it does not depend on the order they are checked in.
    fn crate_has_claims(&self, cx: &LateContext<'_>) -> bool {
        *self.has_claims.get_or_init(|| {
            let tcx = cx.tcx;
            let krate = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE);
            self.config
                .defaults
                .for_crate(krate.as_str())
                .next()
                .is_some()
                || tcx.hir_crate_items(()).definitions().any(|def_id| {
                    let def_id = def_id.to_def_id();
                    matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)
                        && claims_of(cx, def_id).is_some()
                })
        })
    }

    /// Checks that a trait impl method with its own `#[warrant]` claims no
    /// more than the trait method it implements, when the trait method's
    /// claims are a `#[warrant]` of its own. (One without a claim is held to
    /// the trait method's claims instead; see [`Self::governing`].) A table
    /// entry for the trait method binds no impl: an impl with its own claims
    /// may claim more, and calls that resolve to it are checked against
    /// them.
    fn check_conformance(&self, cx: &LateContext<'_>, impl_fn: DefId) {
        let tcx = cx.tcx;
        let Some(claims) = claims_of(cx, impl_fn) else {
            return;
        };
        let Some(trait_fn) = tcx.trait_item_of(impl_fn) else {
            return;
        };
        let bound = self.resolve(cx, trait_fn, None, None);
        // A trait method with no claims promises callers nothing, and
        // callers through it are already told its effects are unknown.
        let (bound_claims, default) = match &bound.claims {
            Some((claims, Source::Marker)) => (claims, None),
            Some((claims, Source::Covered(entry))) => (claims, Some(*entry)),
            _ => return,
        };
        let excess = claims.excess_over(bound_claims);
        if excess.is_empty() {
            return;
        }

        let name = fn_name(tcx, impl_fn);
        let trait_name = &bound.name;
        let mut span_notes = Vec::new();
        let mut notes = Vec::new();
        let widen = match default {
            None => {
                span_notes.push((
                    tcx.def_span(bound.def_id),
                    format!("`{trait_name}` is declared here"),
                ));
                format!("widen the claim on `{trait_name}`")
            }
            Some(entry) => {
                notes.push(covered_note(trait_name, entry));
                format!("give `{trait_name}` its own `#[warrant(...)]` with a wider claim")
            }
        };
        notes.push(format!(
            "calls through the trait are checked against the claims on `{trait_name}`, so \
             every implementation must keep within them"
        ));
        let span = tcx.def_span(impl_fn);
        // An impl that claims more than its trait method, accepted with
        // `allow` or `expect`, says so on its line in the snapshot: callers
        // through the trait believe less than it does.
        for (lint, found) in [
            (WARRANT_EFFECTS, !excess.effects.is_empty()),
            (WARRANT_IDEMPOTENT, !excess.retry_hazards.is_empty()),
            (WARRANT_DETERMINISTIC, excess.nondeterministic),
        ] {
            if found {
                self.note_silenced(tcx, impl_fn, lint, cx.last_node_with_lint_attrs);
            }
        }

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
    /// (`order.clone()` on a local `Order`), whether the impl is in this
    /// crate or another, then one on the function or trait method itself.
    /// An impl method without one is held to a trait method's `#[warrant]`,
    /// so falling back to it is sound. Otherwise, for a function outside the
    /// crate being checked, the claims table is consulted. A trait method
    /// called on a concrete foreign type has two keys, the type's
    /// (`std::fs::File::read_to_string`) and the trait's
    /// (`std::io::Read::read_to_string`); `Table::lookup_method` combines
    /// them: an exact entry for the type's key decides alone, and otherwise
    /// the call keeps to every entry that matches.
    ///
    /// A table entry for a trait method does not bind the crate's impls of
    /// it. A call that resolves to a local impl without a `#[warrant]` gets
    /// the entry's claims only if the impl keeps to them (see
    /// [`Self::table_default`]); if not, its claims are unknown. An impl in
    /// another crate without a `#[warrant]` is not compiled here, and the
    /// entry vouches for it.
    fn resolve<'a, 'tcx>(
        &'a self,
        cx: &LateContext<'tcx>,
        def_id: DefId,
        args: Option<GenericArgsRef<'tcx>>,
        self_ty: Option<Ty<'tcx>>,
    ) -> Callee<'a> {
        let tcx = cx.tcx;
        let impl_fn = args.and_then(|args| impl_of_call(cx, def_id, args));
        let source =
            |default: Option<&'a Entry<Origin>>| default.map_or(Source::Marker, Source::Covered);
        if let Some(impl_fn) = impl_fn
            && let Some((claims, default)) = self.declared(cx, impl_fn)
        {
            return Callee {
                def_id: impl_fn,
                name: fn_name(tcx, impl_fn),
                claims: Some((Cow::Owned(claims), source(default))),
                keys: Vec::new(),
                impl_fn: None,
                exceeds_default: None,
                hand_written_entry: None,
                unlisted_stream: None,
                withheld: None,
            };
        }
        if let Some((claims, default)) = self.declared(cx, def_id) {
            return Callee {
                def_id,
                name: fn_name(tcx, def_id),
                claims: Some((Cow::Owned(claims), source(default))),
                keys: Vec::new(),
                impl_fn,
                exceeds_default: None,
                hand_written_entry: None,
                unlisted_stream: None,
                withheld: None,
            };
        }
        // Local code is annotated, not tabled, except a function a macro
        // from another crate generated, which can't carry a `#[warrant]`.
        if def_id.is_local() && !generated_elsewhere(tcx, def_id) {
            let hand_written_entry =
                paths::function_path(tcx, def_id).and_then(|path| self.table(tcx).lookup(&path));
            return Callee {
                def_id,
                name: fn_name(tcx, def_id),
                claims: None,
                keys: Vec::new(),
                impl_fn,
                exceeds_default: None,
                hand_written_entry,
                unlisted_stream: None,
                withheld: None,
            };
        }
        // A local impl without a claim that does more than the table's
        // entry for its trait method: if all it misses is a property, it
        // has the entry's claims less that property; otherwise what it does
        // is unknown.
        if let Some(impl_fn) = impl_fn
            && let Some(default) = self.table_default(cx, impl_fn)
            && !default.keeps()
        {
            let name = fn_name(tcx, impl_fn);
            return match default.claims() {
                Some(claims) => Callee {
                    def_id: impl_fn,
                    name,
                    claims: Some((
                        Cow::Owned(claims),
                        Source::Default(Box::new(default.trait_fn.clone()), default.shortfall()),
                    )),
                    keys: Vec::new(),
                    impl_fn: None,
                    exceeds_default: None,
                    hand_written_entry: None,
                    unlisted_stream: None,
                    withheld: None,
                },
                None => Callee {
                    def_id: impl_fn,
                    name,
                    claims: None,
                    keys: Vec::new(),
                    impl_fn: None,
                    exceeds_default: Some((Box::new(default.trait_fn.clone()), default.may_keep())),
                    hand_written_entry: None,
                    unlisted_stream: None,
                    withheld: None,
                },
            };
        }

        let path = paths::function_path(tcx, def_id);
        // A method called on an `impl Trait` a function returned is keyed
        // by the type it hides (`File::write` for `fn log() -> impl
        // Write`), which a direct call on it would have.
        let post_analysis = cx.typing_env().with_post_analysis_normalized(tcx);
        // A division or remainder by a `NonZero` can't panic, but the
        // integer's own key (`u32::div`) is `may_panic` under
        // `implicit_panics`: such a call is keyed by the trait alone.
        let typed = self_ty
            .filter(|_| !args.is_some_and(|args| divides_by_non_zero(tcx, def_id, args)))
            .map(|ty| reveal(tcx, post_analysis, ty).peel_refs())
            .filter(|ty| paths::is_foreign_type(*ty))
            .and_then(|ty| paths::type_path(tcx, ty))
            .map(|ty| format!("{ty}::{}", tcx.item_name(def_id)));
        // A method of one impl of a generic trait has a key of its own
        // (#78), `<std::process::Stdio as std::convert::From<std::fs::File>>::from`,
        // whose entry decides alone.
        let impl_key = args.and_then(|args| impl_key_of_call(cx, def_id, args));
        if let Some(key) = &impl_key
            && let Some(entry) = self.table(tcx).lookup(key)
        {
            let withheld = (entry.source != Origin::DylintToml)
                .then(|| self.config.withheld(key))
                .flatten()
                .map(|(reason, _)| reason);
            return Callee {
                def_id,
                name: key.clone(),
                claims: Some((Cow::Borrowed(&entry.claims), Source::Table(vec![entry]))),
                keys: Vec::new(),
                impl_fn,
                exceeds_default: None,
                hand_written_entry: None,
                unlisted_stream: None,
                withheld,
            };
        }
        // Left out on purpose (#64, #78): neither the type's prefix entry
        // nor the trait's entry vouches for it.
        if let Some((key, reason)) = [&impl_key, &typed]
            .into_iter()
            .flatten()
            .find_map(|key| self.left_out(tcx, key).map(|reason| (key, reason)))
        {
            return Callee {
                def_id,
                name: key.clone(),
                claims: None,
                keys: vec![key.clone()],
                impl_fn,
                exceeds_default: None,
                hand_written_entry: None,
                unlisted_stream: None,
                withheld: Some(reason),
            };
        }

        if let Some(found) = self
            .table(tcx)
            .lookup_method(typed.as_deref(), path.as_deref())
        {
            // The I/O traits' entries describe each method apart from the
            // stream; on a concrete type from elsewhere, what the stream
            // does needs an entry for the type, unless the type wraps
            // another stream, which generic code is charged with through
            // the impl's bound.
            if !found.typed
                && let Some(typed) = &typed
                && is_io_trait(tcx, tcx.parent(def_id))
                && !self.wraps_stream(cx, def_id, args, impl_fn)
            {
                let type_key = typed.rsplit_once("::").map_or(typed.as_str(), |(ty, _)| ty);
                // A stream left out on purpose (#78: a pipe's ends): the
                // reason, not the lines to add.
                if let Some((reason, true)) = self.config.withheld(&format!("{type_key}::*")) {
                    return Callee {
                        def_id,
                        name: typed.clone(),
                        claims: None,
                        keys: vec![typed.clone()],
                        impl_fn,
                        exceeds_default: None,
                        hand_written_entry: None,
                        unlisted_stream: None,
                        withheld: Some(reason),
                    };
                }
                return Callee {
                    def_id,
                    name: typed.clone(),
                    claims: None,
                    keys: vec![format!("{type_key}::*"), typed.clone()],
                    impl_fn,
                    exceeds_default: None,
                    hand_written_entry: None,
                    unlisted_stream: found.entries.first().copied(),
                    withheld: None,
                };
            }
            let key = if found.typed { &typed } else { &path };
            // A reason the built-in table gives for its own entries, not
            // for one the project wrote.
            let withheld = key
                .as_deref()
                .filter(|_| found.entries.iter().any(|e| e.source != Origin::DylintToml))
                .and_then(|key| self.config.withheld(key))
                .map(|(reason, _)| reason);
            return Callee {
                def_id,
                name: key.clone().unwrap_or_default(),
                claims: Some((found.claims, Source::Table(found.entries))),
                keys: Vec::new(),
                impl_fn,
                exceeds_default: None,
                hand_written_entry: None,
                unlisted_stream: None,
                withheld,
            };
        }
        let name = path.clone().unwrap_or_else(|| fn_name(tcx, def_id));
        let keys: Vec<String> = [path, typed].into_iter().flatten().collect();
        // Left out on purpose: only an exact reason counts, since a prefix's
        // is about the methods the table lists under it.
        let withheld = keys.iter().find_map(|key| match self.config.withheld(key) {
            Some((reason, true)) => Some(reason),
            _ => None,
        });
        Callee {
            def_id,
            name,
            claims: None,
            keys,
            impl_fn,
            exceeds_default: None,
            hand_written_entry: None,
            unlisted_stream: None,
            withheld,
        }
    }

    /// The built-in table's reason for leaving `key`, the type-qualified
    /// key of a trait method (`std::process::Stdio::from`) or an impl key
    /// (#78), out on purpose: an exact reason in `[warrant_lint.withheld]`
    /// for a key with no exact entry. The call is then unknown, whatever
    /// prefix entry for the type or entry for the trait would otherwise
    /// vouch for it, as dropping a value with such a `::drop` key is (#64).
    /// `None` if one of the project's own entries matches the key: the
    /// decision is then the project's.
    fn left_out(&self, tcx: TyCtxt<'_>, key: &str) -> Option<&str> {
        let Some((reason, true)) = self.config.withheld(key) else {
            return None;
        };
        match self.table(tcx).lookup(key) {
            Some(entry) if entry.source == Origin::DylintToml || !entry.pattern.is_prefix() => None,
            _ => Some(reason),
        }
    }

    /// For a call of trait method `trait_fn` with generic arguments `args`,
    /// whether the impl that runs wraps another stream (see
    /// [`is_stream_wrapper`]). `impl_fn` is the impl method, if the trait
    /// method resolves to one. `false` if the impl can't be selected.
    fn wraps_stream<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        trait_fn: DefId,
        args: Option<GenericArgsRef<'tcx>>,
        impl_fn: Option<DefId>,
    ) -> bool {
        let tcx = cx.tcx;
        if let Some(impl_fn) = impl_fn {
            return is_stream_wrapper(tcx, tcx.parent(impl_fn));
        }
        let Some(args) = args.filter(|args| {
            args.len() == tcx.generics_of(trait_fn).count() && !args.has_escaping_bound_vars()
        }) else {
            return false;
        };
        let typing_env = cx.typing_env().with_post_analysis_normalized(tcx);
        let Ok(args) =
            tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(args))
        else {
            return false;
        };
        let trait_ref = ty::TraitRef::from_assoc(tcx, tcx.parent(trait_fn), args);
        match tcx.codegen_select_candidate(typing_env.as_query_input(trait_ref)) {
            Ok(ImplSource::UserDefined(data)) => is_stream_wrapper(tcx, data.impl_def_id),
            _ => false,
        }
    }

    /// The trait impls a call to `def_id` with generic arguments `args` may
    /// reach through its trait bounds and that claim more than the table's
    /// entry for the trait method they implement (see [`Self::reached`]).
    ///
    /// The bounds are those of the function that runs, when rustc can tell
    /// which (the impl method a trait method call resolves to), and of the
    /// function named otherwise. The impl `callee` stands for is left out:
    /// its own claims were already checked.
    ///
    /// With `lazy`, for a callee whose claims come from the table, an
    /// iterator that the callee returns, alone or inside another (an adapter
    /// such as `map` or `filter` returns `Map<Self, F>`, `by_ref` `&mut
    /// Self`, and `into_iter` on an iterator `Self`), is taken not to be
    /// iterated by it: its `Iterator` impl is reached where the result is
    /// used, and charged there, once. That holds for std's adapters, which
    /// std documents as lazy ("iterators are lazy and do nothing unless
    /// consumed"), and only for the iterator traits: `Vec::clone` returns
    /// the type it clones and does call `Clone::clone` on its elements. A
    /// function the crate wrote could call `next` and return the iterator,
    /// so its calls are not given this.
    fn reached_by_call<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        caller: DefId,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        callee: &Callee<'_>,
        lazy: bool,
    ) -> Reach {
        let tcx = cx.tcx;
        if args.is_empty()
            || args.has_escaping_bound_vars()
            || args.len() != tcx.generics_of(def_id).count()
        {
            return Reach::default();
        }
        let typing_env = ty::TypingEnv::post_analysis(tcx, caller);
        let Ok(args) =
            tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(args))
        else {
            return Reach::default();
        };
        let called = def_id;
        let given_args = args;
        let (def_id, args) = match ty::Instance::try_resolve(tcx, typing_env, def_id, args) {
            Ok(Some(instance)) => match instance.def {
                ty::InstanceKind::Item(item) => (item, instance.args),
                _ => (def_id, args),
            },
            _ => (def_id, args),
        };
        // A blanket impl's method (`impl<T, U: From<T>> Into<U> for T`)
        // hands what it is given on through its bounds (`Stdio:
        // From<PipeReader>`): name the type given, not the bound's.
        let given = tcx
            .impl_of_assoc(def_id)
            .filter(|&impl_id| {
                def_id != called
                    && matches!(
                        tcx.type_of(impl_id)
                            .instantiate_identity()
                            .skip_normalization()
                            .kind(),
                        ty::Param(_)
                    )
            })
            .and_then(|_| given_args.first()?.as_type());
        let clauses = tcx
            .clauses_of(def_id)
            .instantiate(tcx, args)
            .clauses
            .into_iter()
            .map(|clause| clause.skip_normalization())
            .collect();
        let exclude: Vec<DefId> = [Some(callee.def_id), callee.impl_fn]
            .into_iter()
            .flatten()
            .collect();
        let returned: Vec<Ty<'tcx>> = if lazy {
            let output = tcx.instantiate_bound_regions_with_erased(
                tcx.fn_sig(def_id)
                    .instantiate(tcx, args)
                    .skip_normalization()
                    .output(),
            );
            match tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(output)) {
                Ok(output) => output.walk().filter_map(|arg| arg.as_type()).collect(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let reach = self.reached(cx, typing_env, clauses, &exclude, &returned, given);
        self.note_reached(caller, &reach.found);
        reach
    }

    /// The trait impls that `clauses` (a callee's trait bounds, instantiated)
    /// select, followed through the bounds of the impls they select in turn
    /// (`Filter<Stream, F>: Iterator` needs `Stream: Iterator`) and through
    /// supertraits (`T: Ord` brings `T: PartialEq`), whose methods claim
    /// more than the table's entry for the trait method they implement, or,
    /// with no claim, do more than it (see [`Self::table_default`]). In the
    /// order found, each impl method once, leaving out those in `exclude`
    /// and the impls of the types in `returned`. `given`, for the bounds of
    /// a blanket impl's method, is the type the call was given, which the
    /// notes name as passed (#78).
    ///
    /// A generic callee is assumed to call any method of the impls its
    /// bounds select. That over-approximates (`size_hint` on an iterator
    /// does not call `next`), and it misses calls a callee makes through
    /// trait objects or specialisation it does not state in its bounds.
    fn reached<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        typing_env: ty::TypingEnv<'tcx>,
        clauses: Vec<ty::Clause<'tcx>>,
        exclude: &[DefId],
        returned: &[Ty<'tcx>],
        given: Option<Ty<'tcx>>,
    ) -> Reach {
        /// How many impls deep to follow bounds (`Rev<Filter<Map<..>>>`).
        const DEPTH: usize = 8;
        let tcx = cx.tcx;
        let mut found: Vec<Reached> = Vec::new();
        let mut vouched: Vec<Vouch> = Vec::new();
        let mut seen: Vec<ty::TraitRef<'tcx>> = Vec::new();
        // Each bound with its depth and, for one a blanket impl hands on
        // (`impl<T, U: From<T>> Into<U> for T`), the type that was given:
        // `File` for `Stdio: From<File>` reached from `File: Into<Stdio>`.
        let mut work: Vec<(ty::Clause<'tcx>, usize, Option<Ty<'tcx>>)> = clauses
            .into_iter()
            .rev()
            .map(|clause| (clause, 0, given))
            .collect();
        while let Some((clause, depth, given)) = work.pop() {
            for clause in ty::elaborate::elaborate(tcx, [clause]) {
                let Some(predicate) = clause.as_trait_clause() else {
                    continue;
                };
                // A higher-ranked bound (`T: for<'de> Deserialize<'de>`,
                // which serde's `DeserializeOwned` stands for as a
                // supertrait and through its blanket impl, #88) holds at
                // every lifetime, and selects the same impl at each: impl
                // selection after type checking ignores lifetimes, as
                // codegen's does. Bound types or constants, which stable
                // Rust can't write, stay bound and are skipped below.
                let predicate = tcx.instantiate_bound_regions_with_erased(predicate);
                if predicate.trait_ref.has_escaping_bound_vars() {
                    continue;
                }
                let trait_id = predicate.def_id();
                if predicate.polarity != ty::ClausePolarity::Positive
                    || tcx.is_fn_trait(trait_id)
                    || tcx.trait_is_auto(trait_id)
                {
                    continue;
                }
                let Ok(trait_ref) = tcx.try_normalize_erasing_regions(
                    typing_env,
                    ty::Unnormalized::new_wip(predicate.trait_ref),
                ) else {
                    continue;
                };
                let trait_ref = reveal_self(tcx, typing_env, trait_ref);
                if trait_ref.references_error()
                    || trait_ref.has_escaping_bound_vars()
                    || matches!(trait_ref.self_ty().kind(), ty::Param(_))
                    || (returned.contains(&trait_ref.self_ty()) && is_lazy_trait(tcx, trait_id))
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
                let reach = self.impl_excess(cx, data.impl_def_id, trait_ref);
                for excess in reach.found {
                    if exclude.contains(&excess.impl_fn)
                        || found.iter().any(|known| known.impl_fn == excess.impl_fn)
                    {
                        continue;
                    }
                    found.push(Reached {
                        ty: given.unwrap_or(trait_ref.self_ty()).to_string(),
                        ..excess
                    });
                }
                for vouch in reach.vouched {
                    if !exclude.contains(&vouch.impl_fn)
                        && !vouched
                            .iter()
                            .any(|known: &Vouch| known.impl_fn == vouch.impl_fn)
                    {
                        vouched.push(vouch);
                    }
                }
                if depth < DEPTH {
                    let blanket = matches!(
                        tcx.type_of(data.impl_def_id)
                            .instantiate_identity()
                            .skip_normalization()
                            .kind(),
                        ty::Param(_)
                    );
                    let given = blanket.then(|| given.unwrap_or(trait_ref.self_ty()));
                    let nested = tcx.clauses_of(data.impl_def_id).instantiate(tcx, data.args);
                    for clause in nested.clauses.into_iter().rev() {
                        work.push((clause.skip_normalization(), depth + 1, given));
                    }
                }
            }
        }
        Reach { found, vouched }
    }

    /// The methods of trait impl `impl_id` (in this crate or another), for
    /// `self_ty`, that claim more than the table's entry for the trait
    /// method they implement, or, local and without a claim, do more than
    /// it.
    ///
    /// An impl in another crate with no marker has its methods looked up in
    /// the table under the type's key as well as the trait's, as a call on
    /// the type would be (`std::fs::File::read` and `std::io::Read::read`),
    /// and is reached if that gives more than the trait's entry alone: once,
    /// with every such method's claims combined, named after the first. A
    /// blanket impl for a type parameter, or a reference to one (`impl<T:
    /// Display> ToString for T`, `impl<R: Read> Read for &mut R`), is left
    /// to the impls its bounds select. A panic a type's entry lists is one
    /// its caller triggers through arguments or state; generic code that
    /// reaches the impl is that caller, and std's keeps the trait's
    /// contract, so `may_panic` from a type's entry is not charged here
    /// (`consume` on a slice panics past the end, which `Lines::next` never
    /// asks for). An I/O impl with no entry for its type that is not a
    /// wrapper (see [`is_stream_wrapper`]) is reached as unknown.
    fn impl_excess<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        impl_id: DefId,
        trait_ref: ty::TraitRef<'tcx>,
    ) -> Reach {
        let tcx = cx.tcx;
        let self_ty = trait_ref.self_ty();
        let mut found = Vec::new();
        let mut vouched = Vec::new();
        let mut foreign: Option<Reached> = None;
        // A std impl for a type with no path (`*const T`, `fn()`) prints as
        // `core::hash::impls::<impl Hash for *const T>::hash`; name it by
        // the type it was reached for instead.
        let name_of = |impl_fn: DefId, trait_fn: DefId| {
            let name = fn_name(tcx, impl_fn);
            if name.contains("<impl ") {
                let trait_path = tcx.def_path_str(tcx.parent(trait_fn));
                format!("<{self_ty} as {trait_path}>::{}", tcx.item_name(impl_fn))
            } else {
                name
            }
        };
        // The impl methods taken at the table's word (see `Vouch`).
        let mut vouch = |impl_fn: DefId, trait_fn: DefId, used: &Claims| {
            if self.in_workspace(cx, impl_fn) {
                vouched.push(Vouch {
                    impl_fn,
                    name: name_of(impl_fn, trait_fn),
                    used: used.clone(),
                });
            }
        };
        let header = tcx
            .type_of(impl_id)
            .instantiate_identity()
            .skip_normalization()
            .peel_refs();
        // `impl<F: FnPtr> Hash for F` is for `fn` pointers, not a blanket
        // impl that hands on to another.
        let delegates = matches!(header.kind(), ty::Param(_))
            && !matches!(self_ty.peel_refs().kind(), ty::FnPtr(..));
        let type_key = paths::type_path(tcx, self_ty.peel_refs());
        for &impl_fn in tcx.associated_item_def_ids(impl_id) {
            if tcx.def_kind(impl_fn) != DefKind::AssocFn {
                continue;
            }
            let Some(trait_fn) = tcx.trait_item_of(impl_fn) else {
                continue;
            };
            let bound = self.resolve(cx, trait_fn, None, None);
            let Some((table_claims, Source::Table(entries))) = &bound.claims else {
                continue;
            };
            // Whatever `implicit_panics` selects, unless an entry says so.
            let mut panics = Panics::ALWAYS;
            let (claims, kind, note) = match self.declared(cx, impl_fn) {
                Some((claims, _)) if claims.excess_over(table_claims).is_empty() => continue,
                Some((claims, None)) => (Some(claims), ReachedKind::Declared, None),
                Some((claims, Some(_))) => (Some(claims), ReachedKind::Covered, None),
                None if impl_fn.is_local() => match self.table_default(cx, impl_fn) {
                    Some(default) if !default.keeps() => {
                        let why = default.shortfall();
                        let may = default.may_keep();
                        let claims = default.claims();
                        if let Some(claims) = &claims {
                            vouch(impl_fn, trait_fn, claims);
                        }
                        (claims, ReachedKind::Quiet { why, may }, None)
                    }
                    Some(_) => {
                        vouch(impl_fn, trait_fn, table_claims);
                        continue;
                    }
                    None => continue,
                },
                None => {
                    let Some(ty) = type_key.as_ref().filter(|_| !delegates) else {
                        continue;
                    };
                    let method = tcx.item_name(impl_fn);
                    let typed_key = format!("{ty}::{method}");
                    // This impl's own key (#78) decides alone; one left
                    // out on purpose is unknown.
                    let impl_key = paths::impl_key(tcx, trait_ref, method.as_str());
                    let exact = impl_key
                        .as_ref()
                        .and_then(|key| Some((key, self.table(tcx).lookup(key)?)));
                    let withheld = [impl_key.as_ref(), Some(&typed_key)]
                        .into_iter()
                        .flatten()
                        .find_map(|key| self.left_out(tcx, key).map(|reason| (key, reason)))
                        .filter(|_| exact.is_none());
                    let (key, found) = match exact {
                        Some((key, entry)) => (
                            key.clone(),
                            Some(Found {
                                claims: Cow::Borrowed(&entry.claims),
                                entries: vec![entry],
                                typed: true,
                            }),
                        ),
                        None => (
                            typed_key.clone(),
                            self.table(tcx)
                                .lookup_method(Some(&typed_key), Some(&bound.name)),
                        ),
                    };
                    match (withheld, found) {
                        (Some((key, reason)), _) => (
                            None,
                            ReachedKind::Withheld {
                                key: key.clone(),
                                reason: reason.to_owned(),
                            },
                            None,
                        ),
                        (None, Some(typed)) if typed.typed => {
                            // A documented panic is one the generic code
                            // would trigger, and std's keeps the trait's
                            // contract; an implicit one (#57: overflow, an
                            // index out of range) depends on the values the
                            // caller hands over, so it is charged here.
                            let implicit = typed
                                .entries
                                .iter()
                                .any(|entry| entry.source == Origin::ImplicitPanics);
                            panics = entry_panics(&typed.entries);
                            let mut claims = typed.claims.into_owned();
                            if !implicit
                                && !table_claims.effects.contains(&Effect::MayPanic)
                                && claims.effects.remove(&Effect::MayPanic)
                                && claims.effects.is_empty()
                            {
                                claims.properties.insert(Property::Pure);
                            }
                            if claims.excess_over(table_claims).is_empty() {
                                continue;
                            }
                            let note = table_note(&key, &typed.entries);
                            let withheld = typed
                                .entries
                                .iter()
                                .any(|entry| entry.source != Origin::DylintToml)
                                .then(|| self.config.withheld(&key))
                                .flatten()
                                .map(|(reason, _)| reason.to_owned());
                            (
                                Some(claims),
                                ReachedKind::Table { key, withheld },
                                Some(note),
                            )
                        }
                        (None, _)
                            if is_io_trait(tcx, tcx.parent(trait_fn))
                                && !is_stream_wrapper(tcx, impl_id) =>
                        {
                            // A stream left out on purpose (#78: a pipe's
                            // ends) has a reason instead of keys to add.
                            match self.config.withheld(&format!("{ty}::*")) {
                                Some((reason, true)) => (
                                    None,
                                    ReachedKind::Withheld {
                                        key,
                                        reason: reason.to_owned(),
                                    },
                                    None,
                                ),
                                _ => (None, ReachedKind::Unlisted { key }, None),
                            }
                        }
                        _ => {
                            vouch(impl_fn, trait_fn, table_claims);
                            continue;
                        }
                    }
                }
            };
            let reached = Reached {
                impl_fn,
                name: name_of(impl_fn, trait_fn),
                ty: String::new(),
                trait_fn: bound.name.clone(),
                table_claims: table_claims.clone().into_owned(),
                table_note: note.unwrap_or_else(|| table_note(&bound.name, entries)),
                claims,
                panics,
                kind,
            };
            if !matches!(
                reached.kind,
                ReachedKind::Table { .. }
                    | ReachedKind::Unlisted { .. }
                    | ReachedKind::Withheld { .. }
            ) {
                found.push(reached);
                continue;
            }
            // One impl in another crate is one thing the call reaches: its
            // methods' claims combine, and one with no entry makes it
            // unknown.
            foreign = Some(match foreign {
                None => reached,
                Some(mut first) => match (&first.claims, &reached.claims) {
                    (Some(a), Some(b)) => {
                        first.claims = Some(a.meet(b));
                        first.panics = first.panics | reached.panics;
                        first
                    }
                    (Some(_), None) => reached,
                    (None, _) => first,
                },
            });
        }
        found.extend(foreign);
        Reach { found, vouched }
    }

    /// Checks `awaited.await`.
    ///
    /// A future returned by a named function (an `async fn`, or one returning
    /// `impl Future`) was made by a call in this function body, which has
    /// been checked, and that function's claims cover what its future does.
    /// An `async` block written in this function has had its body checked
    /// as part of it. For any other future, what polling it does is looked
    /// up as `Future::poll` for its type, and is unknown unless that has
    /// claims. The diagnostic then says where the future comes from (the
    /// call awaited, when it is one, #65) and, for a named type from another
    /// crate, the table key to add, `"<type>::poll"`, as the help for an
    /// unknown callee does (see [`Warrant::await_help`]).
    fn check_await<'tcx>(&self, cx: &LateContext<'tcx>, site: &Site<'_>, awaited: &Expr<'tcx>) {
        let tcx = cx.tcx;
        let ty = cx.typeck_results().expr_ty(awaited);
        match *ty.kind() {
            ty::Coroutine(def_id, _)
                if tcx.typeck_root_def_id(def_id) == tcx.typeck_root_def_id(site.caller) =>
            {
                return;
            }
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
            self.check_callee(cx, site, &callee, None);
            return;
        }
        let lint = unknown_call_lint(site).name_lower();
        let made = made_from(cx, awaited);
        let made_by = made_by_call(cx, made);
        let note = match &made_by {
            // A constructor or struct literal: the value is the future.
            _ if built_here(cx, made) => format!(
                "this future is built in this function, as a value of type `{ty}`, so what \
                 polling it does is looked up as `std::future::Future::poll` on that type"
            ),
            // The call is checked as any call is; its claims don't say what
            // polling a future of a named type does.
            Some(MadeBy::Call(name)) => format!(
                "this future is made by the call to `{name}`; the claims of a function cover the \
                 future it returns only for an `async fn` or one that returns `impl Future`, so \
                 what polling a future of type `{ty}` does is looked up as \
                 `std::future::Future::poll` on that type"
            ),
            Some(MadeBy::Value) => format!(
                "this future is returned by a call through a function value, which could be any \
                 function, so what polling a future of type `{ty}` does is looked up as \
                 `std::future::Future::poll` on that type"
            ),
            None => "a future returned by a named function, or an `async` block written in the \
                     same function, is checked where it is made; this one was made elsewhere, so \
                     what it does when polled is unknown"
                .into(),
        };
        let help = self.await_help(cx, &callee, ty, made_by.as_ref(), &lint);
        report_unknown_call(
            cx,
            site,
            site.span,
            inherited_context(cx, site),
            UnknownCall {
                what: format!("awaits a future of type `{ty}`, whose effects are unknown"),
                notes: vec![note],
                help,
                callee: format!("`std::future::Future::poll` on a future of type `{ty}`"),
            },
            None,
        );
    }

    /// The help for awaiting a future of type `ty` whose `poll` has no
    /// claims (`callee`, `Future::poll` resolved for it): for a local impl,
    /// to give it a claim; for a named type from another crate, the table
    /// key to add, `"<type>::poll"`, and the prefix of the type's module
    /// where one entry there is safe (see [`Config::module_prefix`]), unless
    /// the built-in table leaves that key out on purpose (#71), when it
    /// says why; otherwise, where the future is made by the call awaited,
    /// to make that function `async`, and in any case to allow the lint
    /// once every future it can be has been checked.
    fn await_help<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        callee: &Callee<'_>,
        ty: Ty<'tcx>,
        made_by: Option<&MadeBy>,
        lint: &str,
    ) -> String {
        let tcx = cx.tcx;
        if let Some(impl_fn) = callee.impl_fn.filter(|impl_fn| impl_fn.is_local()) {
            return format!(
                "add a `#[warrant(...)]` claim to `{}` saying what polling it does",
                fn_name(tcx, impl_fn)
            );
        }
        if let Some(key) = named_future_key(tcx, ty) {
            if let Some((reason, true)) = self.config.withheld(&key) {
                return format!(
                    "the built-in table leaves `{key}` out on purpose, so its claims stay \
                     unknown: {reason}"
                );
            }
            let mut help = String::from(
                "if you know what polling it does, declare it in `dylint.toml`, written as in \
                 `#[warrant(...)]`:\n[warrant_lint.claims]",
            );
            let module = self.config.module_prefix(&key, FUTURE_POLL);
            if let Some(module) = &module {
                help.push_str(&format!("\n\"{module}::*\" = \"...\""));
            }
            help.push_str(&format!("\n\"{key}\" = \"...\""));
            if let Some(module) = &module {
                help.push_str(&format!(
                    "\n(the first line covers everything under `{module}`; the second only \
                     polling this type)"
                ));
            }
            return help;
        }
        match made_by {
            Some(MadeBy::Call(name)) => format!(
                "if you can change it, make `{name}` an `async fn` or have it return `impl \
                 Future`, so that its claims cover the future; otherwise, once you have checked \
                 every future this can be, allow `{lint}` here"
            ),
            Some(MadeBy::Value) | None => format!(
                "await the call that makes the future in this function, or, once you have \
                 checked every future this can be, allow `{lint}` here"
            ),
        }
    }

    /// Checks an argument passed to a function with claims, in case the
    /// argument is a function the callee may call: the callee's claims don't
    /// cover what it is given, so the caller answers for it here.
    ///
    /// A named function is checked as if it were called here. A closure
    /// written in the caller has had its body checked as part of it. One of
    /// the caller's own parameters, handed on, is its own caller's to answer
    /// for. Any other function value (a function pointer, `dyn Fn` or
    /// closure from a struct field, or returned by a call) is unknown.
    fn check_function_value<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        outer: &Callee<'_>,
        arg: &'tcx Expr<'tcx>,
    ) {
        let tcx = cx.tcx;
        // Named functions (one, or a choice of several), and the caller's
        // own parameters, which are its callers' to answer for: the
        // caller's claims hold apart from those that are callbacks or
        // streams, handed on here (or, as the receiver, called through).
        if let Some(targets) = function_value_targets(cx, arg, site.caller) {
            let handed: Vec<OwnParam<'_>> = targets
                .params
                .into_iter()
                .filter(|param| is_callback_type(cx, param.ty) || is_stream_type(cx, param.ty))
                .collect();
            self.note_apart_from(site, &handed);
            for path in targets.named {
                let ty::FnDef(def_id, args) = *cx.typeck_results().expr_ty(path).kind() else {
                    continue;
                };
                let args = args.skip_binder();
                let passed = self.resolve(cx, def_id, Some(args), self_type(cx, def_id, args));
                let site = Site {
                    span: report_span(cx, path.span),
                    ..*site
                };
                let why = format!(
                    "`{}` is passed to `{}`, which may call it",
                    passed.name, outer.name
                );
                self.check_callee(cx, &site, &passed, Some(&why));
            }
            return;
        }
        // A stream in a `mut` parameter (a `Box<dyn Read>` is read through
        // `&mut`), which may be reassigned, so is never a callback, is still
        // checked against the trait's entries.
        if let Some(ValueOrigin::Parameter(param)) = value_origin(cx, arg, site.caller)
            && is_stream_type(cx, param.ty)
        {
            self.note_apart_from(site, &[param]);
        }
        let ty = cx.typeck_results().expr_ty(arg).peel_refs();
        // A function behind a smart pointer (`Box<dyn Fn>`, `Rc<F>`) is
        // called just the same. A named function in a `Box` was checked
        // where it was boxed, as an argument to `Box::new`.
        let (ty, behind_pointer) = match peel_smart_pointers(cx, ty) {
            inner if inner == ty => (ty, false),
            inner => (inner, true),
        };
        let opaque = match *ty.kind() {
            ty::FnDef(..) if behind_pointer => false,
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
                let why = format!(
                    "`{}` is passed to `{}`, which may call it",
                    passed.name, outer.name
                );
                self.check_callee(cx, &site, &passed, Some(&why));
                return;
            }
            // A closure defined in this function has had its body checked
            // (in a lazy static's initialiser, #85, the caller is the closure
            // given to `new`, and the closures in it are checked with it).
            ty::Closure(def_id, _) | ty::CoroutineClosure(def_id, _) => {
                tcx.typeck_root_def_id(def_id) != tcx.typeck_root_def_id(site.caller)
            }
            _ => is_callback_type(cx, ty),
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
                    callee: format!("a function value it passes to `{}`", outer.name),
                },
                None,
            );
        }
    }
}

// --- Destructors -------------------------------------------------------------

/// How a value comes to be dropped in a function, for the note that says so.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DropKind {
    /// It goes out of scope (a binding, a parameter or a temporary), on at
    /// least one path where it was not moved out.
    ScopeEnd,
    /// The place holding it is assigned a new value.
    Overwritten,
}

/// A value a function body drops, read from its MIR.
struct Dropped<'tcx> {
    ty: Ty<'tcx>,
    /// The binding, parameter or temporary's expression; for an overwrite,
    /// the assignment.
    span: Span,
    /// Where lint levels are read for it.
    hir_id: HirId,
    kind: DropKind,
}

/// One destructor a value's drop glue runs that does more than the table's
/// entry for `Drop::drop` (see [`Warrant::drop_parts`]).
struct DropPart<'a, 'tcx> {
    /// The type whose drop glue it is part of.
    owner: Ty<'tcx>,
    /// Its claims, or, for one reached through the bounds of a `Drop` impl
    /// (`impl<W: Write> Drop for BufWriter<W>` flushes through `W::write`),
    /// `None` and `reached` set.
    callee: Option<Callee<'a>>,
    reached: Option<Reached>,
}

/// A destructor a value's drop glue runs whose claims are taken from the
/// table's entry for `Drop::drop` (or, through a `Drop` impl's bounds, for
/// another trait method), with no `#[warrant]` of its own, in the workspace
/// (see [`Warrant::note_vouched`]).
struct DropVouch<'tcx> {
    /// The type whose drop glue it is part of.
    owner: Ty<'tcx>,
    vouch: Vouch,
    /// For one reached through the bounds of a `Drop` impl, that `drop`.
    through: Option<String>,
}

impl DropVouch<'_> {
    /// What the function does, completing "`caller` ...", given what it
    /// does with the value ("drops a value of type `Guard`").
    fn via(&self, does: &str) -> String {
        match &self.through {
            None => format!("{does}, running `{}`", self.vouch.name),
            Some(drop) => format!(
                "{does}, running `{drop}`, which may call `{}`",
                self.vouch.name
            ),
        }
    }
}

impl<'a, 'tcx> DropPart<'a, 'tcx> {
    /// How diagnostics name it.
    fn name(&self) -> &str {
        match (&self.callee, &self.reached) {
            (Some(callee), _) => &callee.name,
            (None, Some(reached)) => &reached.name,
            (None, None) => unreachable!("a part is a destructor or what one reaches"),
        }
    }

    /// Its claims, if known.
    fn claims(&self) -> Option<&Claims> {
        match (&self.callee, &self.reached) {
            (Some(callee), _) => callee.claims.as_ref().map(|(claims, _)| claims.as_ref()),
            (None, Some(reached)) => reached.claims.as_ref(),
            (None, None) => None,
        }
    }
}

impl Warrant {
    /// Checks the values the body of `caller` (and the closures and `async`
    /// blocks in it) drops, against `governing`, its claims. Each value's
    /// drop glue is checked by [`Self::check_drop_glue`].
    ///
    /// Which values are dropped is read from the MIR rustc built for borrow
    /// checking (`mir_promoted`), which every function body has by the time
    /// lints run and which nothing has yet consumed in a `cargo check`
    /// build. Its `Drop` terminators are every drop a scope schedules; a
    /// value moved out on every path to one (returned, passed on by value,
    /// `mem::forget`) is not dropped there, which the same dataflow analysis
    /// rustc's drop elaboration uses (`MaybeInitializedPlaces`) tells. Drops
    /// on unwind paths are left out: they run only if something panics, and
    /// the value would be dropped on the normal path anyway, or was moved
    /// out of it. Where that MIR was already consumed (a `const fn`, whose
    /// MIR const evaluation elaborated first, or a build that generates
    /// code), the elaborated MIR is read instead, if it is still there.
    fn check_drops(
        &self,
        cx: &LateContext<'_>,
        caller: DefId,
        governing: &Governing<'_>,
        sink: &Sink,
    ) {
        let _scope = self.enter(caller);
        let tcx = cx.tcx;
        let Some(local) = caller.as_local() else {
            return;
        };
        let mut dropped = Vec::new();
        for body in tcx.nested_bodies_within(local).iter().chain([local]) {
            dropped.extend(dropped_in(tcx, body));
        }
        dropped.sort_by_key(|d| (d.span.lo(), d.span.hi()));
        if dropped.is_empty() {
            return;
        }
        let caller_name = fn_name(tcx, caller);
        for value in dropped {
            let site = Site {
                caller,
                caller_name: &caller_name,
                caller_claims: &governing.claims,
                inherited: governing.inherited.as_ref(),
                default: governing.default,
                proof: governing.proof,
                span: report_span(cx, value.span),
                hir_id: value.hir_id,
                macro_call: None,
                choice: None,
                sink,
                calls: "calls",
                implicit: None,
                help: None,
                secondary: true,
            };
            let why = match value.kind {
                DropKind::ScopeEnd => format!(
                    "a value of type `{}` is dropped in `{caller_name}`: it goes out of scope here \
                     on a path where it was not moved out, returned or forgotten, so its \
                     destructors run",
                    value.ty
                ),
                DropKind::Overwritten => format!(
                    "a value of type `{}` is dropped in `{caller_name}`: the place that holds it \
                     is assigned a new value here, so the old value's destructors run",
                    value.ty
                ),
            };
            let does = format!("drops a value of type `{}`", value.ty);
            self.check_drop_glue(cx, &site, value.ty, &does, &why);
        }
    }

    /// Checks what dropping a value of type `ty` runs, at `site`, where it is
    /// dropped (or may be): `does` says what the function does ("drops a
    /// value of type `Guard`"), `why` how it comes to.
    ///
    /// Each destructor the drop glue runs that does more than the table's
    /// `pure, deterministic` for `Drop::drop` (see [`Self::drop_parts`]) is
    /// charged like a call: the known ones together, in one diagnostic per
    /// problem, named after the first; each unknown one on its own. A
    /// destructor already reported for this function is not reported again.
    fn check_drop_glue<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        ty: Ty<'tcx>,
        does: &str,
        why: &str,
    ) {
        let (parts, vouched) = self.drop_parts_and_vouched(cx, site.caller, ty);
        for vouch in &vouched {
            let via = vouch.via(does);
            self.note_vouched(cx, site, vouch.vouch.impl_fn, &vouch.vouch.used, via);
        }
        self.edges
            .borrow_mut()
            .extend(parts.iter().filter_map(|part| {
                part.callee
                    .as_ref()
                    .map(|callee| (site.caller, callee.def_id))
            }));
        let parts: Vec<DropPart<'_, '_>> = {
            let mut reported = self.drops_reported.borrow_mut();
            parts
                .into_iter()
                .filter(|part| {
                    let key = (site.caller, part.name().to_owned());
                    if reported.contains(&key) {
                        false
                    } else {
                        reported.push(key);
                        true
                    }
                })
                .collect()
        };
        if parts.is_empty() {
            return;
        }
        let calls = format!("{does}, running");
        let help = format!(
            "if `{}` may do what dropping the value does, its claim must allow it; otherwise \
             return the value, or hand it to code that keeps it, instead of dropping it here",
            site.caller_name
        );
        let site = Site {
            calls: &calls,
            implicit: Some(why),
            help: Some(&help),
            secondary: true,
            ..*site
        };

        // The known destructors, as one callee whose claims they all keep.
        let known: Vec<&DropPart<'_, '_>> = parts
            .iter()
            .filter(|part| part.claims().is_some())
            .collect();
        if let Some(first) = known.first() {
            let mut glue = Context::default();
            let mut claims: Option<Claims> = None;
            for part in &known {
                let part_claims = part.claims().expect("filtered above");
                claims = Some(match claims {
                    None => part_claims.clone(),
                    Some(so_far) => so_far.meet(part_claims),
                });
                let owner = part.owner;
                match (&part.callee, &part.reached) {
                    (Some(callee), _) => {
                        if owner != ty {
                            glue.notes.push(format!(
                                "dropping a `{ty}` drops the `{owner}` in it, which runs `{}`",
                                callee.name
                            ));
                        }
                        if let Some((callee_claims, source)) = &callee.claims {
                            source_notes(cx, callee, callee_claims, source, &mut glue);
                        }
                    }
                    (None, Some(reached)) => {
                        if matches!(reached.kind, ReachedKind::Declared) {
                            glue.span_notes.push((
                                report_span(cx, cx.tcx.def_span(reached.impl_fn)),
                                format!("`{}` is declared here", reached.name),
                            ));
                        }
                        glue.notes.push(format!(
                            "the destructor of `{owner}` is given `{}`, and may call `{}`, which \
                             {}",
                            reached.ty,
                            reached.name,
                            reached_has(cx, reached)
                        ));
                        if !glue.notes.contains(&reached.table_note) {
                            glue.notes.push(reached.table_note.clone());
                        }
                    }
                    (None, None) => {}
                }
            }
            if known.len() > 1 {
                glue.notes.push(format!(
                    "dropping it also runs {}",
                    join_names(known[1..].iter().map(|part| part.name()))
                ));
            }
            let callee = Callee {
                def_id: first.callee.as_ref().map_or_else(
                    || first.reached.as_ref().expect("a part").impl_fn,
                    |c| c.def_id,
                ),
                name: first.name().to_owned(),
                claims: Some((
                    Cow::Owned(claims.expect("one part at least")),
                    Source::Glue(glue),
                )),
                keys: Vec::new(),
                impl_fn: None,
                exceeds_default: None,
                hand_written_entry: None,
                unlisted_stream: None,
                withheld: None,
            };
            self.check_callee(cx, &site, &callee, None);
        }
        // The unknown ones, each on its own: each needs its own claim.
        for part in parts.iter().filter(|part| part.claims().is_none()) {
            match (&part.callee, &part.reached) {
                (Some(callee), _) => {
                    self.check_callee(cx, &site, callee, None);
                }
                (None, Some(reached)) => {
                    let baseline = reached.table_claims.clone();
                    let via = format!("<{} as std::ops::Drop>::drop", part.owner);
                    check_reached(
                        cx,
                        &site,
                        &Through::Call(site.calls, &via),
                        &baseline,
                        std::slice::from_ref(reached),
                    );
                }
                (None, None) => {}
            }
        }
    }

    /// The destructors dropping a value of type `ty` runs, in the body of
    /// `caller`, that do more than the table's entry for `Drop::drop`
    /// (`pure, deterministic`), in the order found. The drop glue is walked
    /// through the types it drops, as rustc builds it, with the generic
    /// arguments instantiated (`Vec<Guard>`, `Option<Guard>`, tuples,
    /// arrays, `Box<Guard>`, a closure's captures):
    ///
    /// - a type from another crate with an exact `"<type>::drop"` entry in
    ///   the claims table (`std::fs::File::drop`) has those claims, and the
    ///   entry decides alone: what is inside is not walked;
    /// - one with no entry but an exact reason in `[warrant_lint.withheld]`
    ///   (`std::os::fd::OwnedFd::drop`, a handle of no stated kind) is
    ///   unknown, and is not walked either (#64);
    /// - an ADT with a `Drop` impl runs it, with the impl's own claims, a
    ///   default's, or, for an unannotated local one, #16's (the entry, the
    ///   entry less a property, or unknown); a `Drop` impl in another crate
    ///   with no marker is vouched for by the entry, as any trait impl is,
    ///   except for what its bounds reach (rule 4: `BufWriter<File>`'s
    ///   `Drop` flushes through `File`'s `Write` impl);
    /// - then its fields are dropped, and, for a type from another crate,
    ///   whose fields are private and may hold its generic arguments behind
    ///   a pointer (`Vec<T>`, `Rc<T>`), its generic arguments too (std's
    ///   fields are not walked, except a `LineWriter`'s `BufWriter`);
    /// - a type parameter, a `dyn Trait` and anything with no drop glue run
    ///   nothing the lint can name here.
    fn drop_parts<'a, 'tcx>(
        &'a self,
        cx: &LateContext<'tcx>,
        caller: DefId,
        ty: Ty<'tcx>,
    ) -> Vec<DropPart<'a, 'tcx>> {
        self.drop_parts_and_vouched(cx, caller, ty).0
    }

    /// [`Self::drop_parts`], and the destructors it runs that are taken at
    /// the table's word (see [`DropVouch`]).
    fn drop_parts_and_vouched<'a, 'tcx>(
        &'a self,
        cx: &LateContext<'tcx>,
        caller: DefId,
        ty: Ty<'tcx>,
    ) -> (Vec<DropPart<'a, 'tcx>>, Vec<DropVouch<'tcx>>) {
        /// How many types deep to follow drop glue.
        const DEPTH: usize = 8;
        let tcx = cx.tcx;
        let Some(drop_fn) = tcx
            .lang_items()
            .drop_trait()
            .and_then(|drop| tcx.associated_item_def_ids(drop).first().copied())
        else {
            return (Vec::new(), Vec::new());
        };
        let typing_env = ty::TypingEnv::post_analysis(tcx, caller);
        let entry = self.resolve(cx, drop_fn, None, None);
        let Some((entry_claims, _)) = &entry.claims else {
            return (Vec::new(), Vec::new());
        };
        let mut parts = Vec::new();
        let mut vouched = Vec::new();
        let mut seen: Vec<Ty<'tcx>> = Vec::new();
        let mut work: Vec<(Ty<'tcx>, usize)> = vec![(ty, 0)];
        while let Some((ty, depth)) = work.pop() {
            let Ok(ty) =
                tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(ty))
            else {
                continue;
            };
            let ty = reveal(tcx, typing_env, ty);
            if depth > DEPTH || seen.contains(&ty) || !ty.needs_drop(tcx, typing_env) {
                continue;
            }
            seen.push(ty);
            let mut inner: Vec<Ty<'tcx>> = Vec::new();
            match *ty.kind() {
                ty::Adt(adt, args) => {
                    let foreign = !adt.did().is_local();
                    let path = foreign.then(|| paths::type_path(tcx, ty)).flatten();
                    let key = path.as_ref().map(|path| format!("{path}::drop"));
                    if let Some(key) = &key
                        && let Some(exact) = self
                            .table(tcx)
                            .lookup(key)
                            .filter(|exact| !exact.pattern.is_prefix())
                    {
                        if !exact.claims.excess_over(entry_claims).is_empty() {
                            parts.push(DropPart {
                                owner: ty,
                                callee: Some(Callee {
                                    def_id: drop_fn,
                                    name: key.clone(),
                                    claims: Some((
                                        Cow::Borrowed(&exact.claims),
                                        Source::Table(vec![exact]),
                                    )),
                                    keys: Vec::new(),
                                    impl_fn: None,
                                    exceeds_default: None,
                                    hand_written_entry: None,
                                    unlisted_stream: None,
                                    withheld: None,
                                }),
                                reached: None,
                            });
                        }
                        continue;
                    }
                    // A handle whose kind the type doesn't say (`OwnedFd`, a
                    // pipe's end): the built-in table leaves its `drop` out
                    // on purpose, with a reason in `[warrant_lint.withheld]`,
                    // and it is unknown, not vouched for by the trait's
                    // entry (#64). Only an exact `::drop` entry (above)
                    // says what it does: a prefix entry for the type
                    // (`"std::io::PipeWriter::*"`) does not, since std's
                    // fields aren't walked and nothing else would charge it.
                    if let Some(key) = &key
                        && let Some((reason, true)) = self.config.withheld(key)
                    {
                        parts.push(DropPart {
                            owner: ty,
                            callee: Some(Callee {
                                def_id: drop_fn,
                                name: key.clone(),
                                claims: None,
                                keys: vec![key.clone()],
                                impl_fn: None,
                                exceeds_default: None,
                                hand_written_entry: None,
                                unlisted_stream: None,
                                withheld: Some(reason),
                            }),
                            reached: None,
                        });
                        continue;
                    }
                    if adt.destructor(tcx).is_some() {
                        let drop_args = tcx.mk_args(&[ty.into()]);
                        let callee = self.resolve(cx, drop_fn, Some(drop_args), None);
                        if let Some((impl_fn, used)) = self.vouched_callee(cx, &callee) {
                            vouched.push(DropVouch {
                                owner: ty,
                                vouch: Vouch {
                                    impl_fn,
                                    name: fn_name(tcx, impl_fn),
                                    used,
                                },
                                through: None,
                            });
                        }
                        let reached = match &callee.claims {
                            Some(_) => {
                                let reach = self.reached_by_call(
                                    cx, caller, drop_fn, drop_args, &callee, false,
                                );
                                vouched.extend(reach.vouched.into_iter().map(|vouch| DropVouch {
                                    owner: ty,
                                    vouch,
                                    through: Some(format!("<{ty} as std::ops::Drop>::drop")),
                                }));
                                reach.found
                            }
                            None => Vec::new(),
                        };
                        let exceeds = match &callee.claims {
                            Some((claims, _)) => !claims.excess_over(entry_claims).is_empty(),
                            None => true,
                        };
                        if exceeds {
                            parts.push(DropPart {
                                owner: ty,
                                callee: Some(callee),
                                reached: None,
                            });
                        }
                        for reached in reached {
                            parts.push(DropPart {
                                owner: ty,
                                callee: None,
                                reached: Some(reached),
                            });
                        }
                    }
                    // Std's fields are private machinery (a `StdoutLock`
                    // holds a `BufWriter` of a private raw stream); what a
                    // std type holds of the program's is its generic
                    // arguments (`Vec<T>`, `Rc<T>`, `BufWriter<W>`). Except
                    // a `LineWriter<W>`, which has no `Drop` impl of its own
                    // and flushes through the `BufWriter<W>` it holds (#64).
                    if !paths::is_std(tcx, adt.did())
                        || path.as_deref() == Some("std::io::LineWriter")
                    {
                        for variant in adt.variants() {
                            for field in &variant.fields {
                                inner.push(field.ty(tcx, args).skip_normalization());
                            }
                        }
                    }
                    if foreign || adt.is_box() {
                        inner.extend(args.types());
                    }
                }
                ty::Tuple(types) => inner.extend(types.iter()),
                ty::Array(element, _) | ty::Slice(element) | ty::Pat(element, _) => {
                    inner.push(element)
                }
                ty::Closure(_, args) => inner.extend(args.as_closure().upvar_tys()),
                ty::CoroutineClosure(_, args) => {
                    inner.extend(args.as_coroutine_closure().upvar_tys())
                }
                ty::Coroutine(_, args) => inner.extend(args.as_coroutine().upvar_tys()),
                _ => {}
            }
            for inner in inner.into_iter().rev() {
                work.push((inner, depth + 1));
            }
        }
        (parts, vouched)
    }

    /// Checks a call made at `site` to `def_id` with generic arguments
    /// `args`, whose callee has claims, for values it is handed by value and
    /// may drop: an argument whose type, as the callee is instantiated
    /// here, has drop glue the callee's own signature does not name
    /// (`std::mem::drop::<Guard>`, a generic function of the crate's), and
    /// that the callee neither returns (its return type does not contain
    /// the type) nor stores (no `&mut` among its arguments leads to the
    /// type). The callee's claims are about the types it names, so the
    /// destructors of the types it is given are the caller's to answer for,
    /// like a callback. `std::mem::forget` drops nothing.
    fn check_moved_into<'tcx>(
        &self,
        cx: &LateContext<'tcx>,
        site: &Site<'_>,
        def_id: DefId,
        args: GenericArgsRef<'tcx>,
        callee: &Callee<'_>,
    ) {
        let tcx = cx.tcx;
        if tcx.is_diagnostic_item(rustc_span::sym::mem_forget, def_id)
            || args.has_escaping_bound_vars()
            || args.len() != tcx.generics_of(def_id).count()
            || !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)
        {
            return;
        }
        let typing_env = ty::TypingEnv::post_analysis(tcx, site.caller);
        let Ok(args) =
            tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(args))
        else {
            return;
        };
        let (def_id, args) = match ty::Instance::try_resolve(tcx, typing_env, def_id, args) {
            Ok(Some(instance)) => match instance.def {
                ty::InstanceKind::Item(item) => (item, instance.args),
                _ => (def_id, args),
            },
            _ => (def_id, args),
        };
        let sig = tcx.fn_sig(def_id);
        let declared = tcx
            .instantiate_bound_regions_with_erased(sig.instantiate_identity().skip_normalization());
        let given = tcx
            .instantiate_bound_regions_with_erased(sig.instantiate(tcx, args).skip_normalization());
        let Ok(given) =
            tcx.try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(given))
        else {
            return;
        };
        // What the callee returns or may store keeps the value alive.
        let mut kept: Vec<Ty<'tcx>> = given.output().walk().filter_map(|a| a.as_type()).collect();
        for input in given.inputs() {
            for inner in input.walk().filter_map(|a| a.as_type()) {
                if let ty::Ref(_, pointee, Mutability::Mut) = *inner.kind() {
                    kept.extend(pointee.walk().filter_map(|a| a.as_type()));
                }
            }
        }
        let callee_typing_env = ty::TypingEnv::post_analysis(tcx, def_id);
        for (declared_ty, given_ty) in declared.inputs().iter().zip(given.inputs()) {
            if !declared_ty.has_param() || matches!(given_ty.kind(), ty::Ref(..) | ty::RawPtr(..)) {
                continue;
            }
            // What the callee's own signature names, its claims cover.
            let named: Vec<String> = if declared_ty.needs_drop(tcx, callee_typing_env) {
                self.drop_parts(cx, def_id, *declared_ty)
                    .iter()
                    .map(|part| part.name().to_owned())
                    .collect()
            } else {
                Vec::new()
            };
            let (parts, vouched) = self.drop_parts_and_vouched(cx, site.caller, *given_ty);
            let does = format!(
                "passes a value of type `{given_ty}` to `{}`, which may drop it",
                callee.name
            );
            for vouch in &vouched {
                if !kept.contains(&vouch.owner) && !named.iter().any(|n| *n == vouch.vouch.name) {
                    let via = vouch.via(&does);
                    self.note_vouched(cx, site, vouch.vouch.impl_fn, &vouch.vouch.used, via);
                }
            }
            // Checked whole if any part is neither kept nor named: the
            // others are the same value's, dropped with it.
            if !parts
                .iter()
                .any(|part| !kept.contains(&part.owner) && !named.iter().any(|n| n == part.name()))
            {
                continue;
            }
            let why = format!(
                "a value of type `{given_ty}` is passed by value to `{}`, which neither returns \
                 nor stores it, so it may drop it; `{}`'s claims cover what it does, not the \
                 destructors of the types it is given",
                callee.name, callee.name
            );
            self.check_drop_glue(cx, site, *given_ty, &does, &why);
        }
    }
}

impl Warrant {
    /// Charges the run-time checks rustc builds into the body of `caller`
    /// (and the closures and `async` blocks in it) for built-in operators,
    /// where `implicit_panics` selects their kind (#70; see [`asserts`]):
    /// each one that may fail panics, so it is `may_panic`, at the
    /// operator, against `governing`, its claims. In a helper a check
    /// follows into (#54, #66), what is found here is reported at the call,
    /// with the chain, like anything else the helper does.
    fn check_asserts(
        &self,
        cx: &LateContext<'_>,
        caller: DefId,
        governing: &Governing<'_>,
        sink: &Sink,
    ) {
        let tcx = cx.tcx;
        let (key, implicit) = self.implicit_of(tcx, caller);
        let implicit = &implicit;
        if ![PanicKind::Bounds, PanicKind::Division, PanicKind::Overflow]
            .into_iter()
            .any(|kind| implicit.charges(kind))
        {
            return;
        }
        let _scope = self.enter(caller);
        let Some(local) = caller.as_local() else {
            return;
        };
        if implicit_panic_claims()
            .excess_in_body_of(&governing.claims)
            .effects
            .is_empty()
        {
            return;
        }
        let mut found = Vec::new();
        for body in tcx.nested_bodies_within(local).iter().chain([local]) {
            found.extend(asserts::asserts_in(tcx, body, implicit));
        }
        if found.is_empty() {
            return;
        }
        found.sort_by_key(|assert| (assert.span.lo(), assert.span.hi()));
        // One diagnostic per operator: `/` on a signed type checks both
        // that its divisor is not zero and that it is not `MIN / -1`.
        let mut operators: Vec<(asserts::Assert<'_>, Vec<asserts::Check<'_>>)> = Vec::new();
        for assert in found {
            match operators.last_mut() {
                Some((first, checks)) if first.span == assert.span => checks.push(assert.check),
                _ => operators.push((assert, vec![assert.check])),
            }
        }
        let bases = index_bases(tcx, local);
        let quote = self.config.implicit.quote(key.as_deref());
        let charged_by = if self.config.implicit.table {
            format!(" in `{}`: {quote}", module_path(tcx, caller))
        } else {
            format!(": {quote}")
        };
        let caller_name = fn_name(tcx, caller);
        for (assert, checks) in operators {
            let site = Site {
                caller,
                caller_name: &caller_name,
                caller_claims: &governing.claims,
                inherited: governing.inherited.as_ref(),
                default: governing.default,
                proof: governing.proof,
                span: report_span(cx, assert.span),
                hir_id: assert.hir_id,
                macro_call: bang_macro_call(assert.span),
                choice: None,
                sink,
                calls: "calls",
                implicit: None,
                help: None,
                secondary: false,
            };
            report_assert(cx, &site, &assert, &checks, &bases, &charged_by);
        }
    }
}

/// `claims` with `may_panic` added: `pure` gives way to `idempotent`,
/// which allows it, and every other claim stays (M3c, see
/// [`Warrant::requires`]).
fn with_may_panic(claims: &Claims) -> Claims {
    let mut claims = claims.clone();
    if claims.properties.remove(&Property::Pure) {
        claims.properties.insert(Property::Idempotent);
    }
    claims.effects.insert(Effect::MayPanic);
    claims
}

/// The claims a run-time check that may fail has: it panics, and does
/// nothing else.
fn implicit_panic_claims() -> Claims {
    Claims::parse("deterministic, effects(may_panic)").expect("valid claims")
}

/// The built-in index expressions in the body of `def` and the closures in
/// it, each with the expression indexed (`ARRAY` in `ARRAY[i]`), so that a
/// bounds check can name what it indexes.
fn index_bases(tcx: TyCtxt<'_>, def: rustc_hir::def_id::LocalDefId) -> Vec<(Span, Span)> {
    let mut bases = Vec::new();
    let Some(body) = tcx.hir_maybe_body_owned_by(def) else {
        return bases;
    };
    let mut walker = BodyWalker {
        tcx,
        visit: |expr: &Expr<'_>| {
            if let ExprKind::Index(base, ..) = expr.kind {
                bases.push((expr.span, base.span));
            }
        },
    };
    walker.visit_body(body);
    bases
}

/// Reports the operator at `site`, whose run-time `checks` may fail, if
/// the claims there do not allow `may_panic`: under `warrant_effects`, in
/// the words of a call that has effect `may_panic`, saying what may panic
/// and why, that `implicit_panics` charges it, and the rewrite that can't
/// panic.
fn report_assert(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    assert: &asserts::Assert<'_>,
    checks: &[asserts::Check<'_>],
    bases: &[(Span, Span)],
    charged_by: &str,
) {
    use asserts::Check;
    let span = assert.span;
    let panics = Panics::of(checks[0].kind());
    let undeclared = site.excess(&implicit_panic_claims(), panics).effects;
    if undeclared.is_empty() {
        return;
    }
    let first = checks[0];
    let kind = first.kind();
    let (phrase, checked, help) = match first {
        Check::Bounds => {
            let snippet = bases
                .iter()
                .find(|(index, _)| *index == span)
                .and_then(|(_, base)| cx.sess().source_map().span_to_snippet(*base).ok())
                .filter(|text| text.len() <= 40 && !text.contains('\n'));
            let what = snippet.map_or_else(|| "an array or slice".to_owned(), |s| format!("`{s}`"));
            let mut help = "if the index can be out of bounds, look it up with `get` (or \
                            `get_mut`), which returns `None` instead of panicking"
                .to_owned();
            // `get` is not a stable `const fn`; `split_at_checked` is, and
            // a slice pattern checks the length without an assert (#76).
            if cx.tcx.is_const_fn(site.caller) {
                help = format!(
                    "{help}; `{}` is a `const fn`, and `get` is not a stable `const fn`, so \
                     split at the index and match on the rest: `match xs.split_at_checked(i) {{ \
                     Some((_, [x, ..])) => *x, _ => .. }}`",
                    site.caller_name
                );
            }
            (
                format!("indexes {what} with an index not known to be in bounds"),
                "rustc checks the index against the length when this runs, and panics if it is \
                 out of bounds; an index known to be in bounds (a constant below an array's \
                 length, or `i % N` or `i & M` that is) leaves no check to charge"
                    .to_owned(),
                help,
            )
        }
        Check::NonZero { rem, ty } | Check::NotMinByMinusOne { rem, ty } => {
            let zero = checks
                .iter()
                .any(|check| matches!(check, Check::NonZero { .. }));
            let min = checks
                .iter()
                .any(|check| matches!(check, Check::NotMinByMinusOne { .. }));
            let (divides, op, method) = if rem {
                ("takes a remainder by", "%", "checked_rem")
            } else {
                ("divides by", "/", "checked_div")
            };
            let phrase = match (zero, min) {
                (true, true) => format!(
                    "{divides} a value not known to be non-zero (or `{ty}::MIN` by `-1`, an \
                     overflow)"
                ),
                (true, false) => format!("{divides} a value not known to be non-zero"),
                _ => format!("may compute `{ty}::MIN {op} -1` (an overflow)"),
            };
            let help = if ty.is_signed() {
                format!(
                    "use `{method}`, which returns `None` for a zero divisor and for \
                     `{ty}::MIN {op} -1` instead of panicking"
                )
            } else {
                format!(
                    "use `{method}`, which returns `None` for a zero divisor instead of \
                     panicking, or make the divisor a `NonZero<{ty}>`: `{ty} {op} \
                     NonZero<{ty}>` can't panic"
                )
            };
            let help = in_const_fn(cx.tcx, site, help, method, false);
            (
                phrase,
                format!(
                    "rustc checks the divisor when this runs, and panics if it is zero{}, in \
                     every build",
                    if ty.is_signed() {
                        format!(" or the division is `{ty}::MIN {op} -1`")
                    } else {
                        String::new()
                    }
                ),
                help,
            )
        }
        Check::NoOverflow { op, ty } => {
            let (symbol, name, saturates) = match op {
                mir::BinOp::Add => ("+", "add", true),
                mir::BinOp::Sub => ("-", "sub", true),
                mir::BinOp::Mul => ("*", "mul", true),
                mir::BinOp::Shl => ("<<", "shl", false),
                _ => (">>", "shr", false),
            };
            let phrase = if saturates {
                format!("may overflow `{ty}` in `{symbol}`")
            } else {
                let article = if ty.to_string().starts_with('i') {
                    "an"
                } else {
                    "a"
                };
                format!("may shift {article} `{ty}` by its width or more in `{symbol}`")
            };
            let help = overflow_help(name, saturates);
            let help = in_const_fn(cx.tcx, site, help, &format!("checked_{name}"), false);
            (phrase, overflow_checked(), help)
        }
        Check::NoNegOverflow { ty } => (
            format!("may negate `{ty}::MIN` (an overflow)"),
            overflow_checked(),
            in_const_fn(
                cx.tcx,
                site,
                overflow_help("neg", true),
                "checked_neg",
                true,
            ),
        ),
    };
    let effects = list_effects(&undeclared);
    let strict = strict_property(site.caller_claims, &undeclared);
    let mut context = inherited_context(cx, site);
    context.notes.push(checked);
    if let Some(note) = assert
        .ranges
        .and_then(|ranges| ranges_note(cx, &ranges, first))
    {
        context.notes.push(note);
    }
    context.notes.push(format!(
        "it is charged as `may_panic` because `implicit_panics` in `dylint.toml` selects \
         `{kind}`{charged_by}"
    ));
    if strict == Some(Property::Deterministic) {
        context.notes.push(DETERMINISTIC_ALLOWS_NO_EFFECTS.into());
    }
    let headline_kind = strict.map_or(Headline::Lacks, Headline::Breaks);
    let does = format!("{phrase}, which has {effects}");
    emit(
        cx,
        site,
        WARRANT_EFFECTS,
        site.span,
        ClaimDiag {
            message: headline(site, headline_kind, &does),
            span_notes: context.span_notes,
            notes: context.notes,
            helps: vec![help],
        },
        does,
        Grouping {
            problem: Some(effects),
            ..Grouping::default()
        },
        headline_kind,
    );
}

/// The note on an overflow check that may fail, of `+`, `-`, `*` or
/// negation, saying what its operands were found to hold (#82): only if
/// something narrower than an operand's type was found, so that a reader
/// sees why that was not enough. `None` otherwise.
fn ranges_note(
    cx: &LateContext<'_>,
    ranges: &asserts::Ranges,
    check: asserts::Check<'_>,
) -> Option<String> {
    let ty = match check {
        asserts::Check::NoOverflow { ty, .. } | asserts::Check::NoNegOverflow { ty } => ty,
        _ => return None,
    };
    let negation = matches!(check, asserts::Check::NoNegOverflow { .. });
    let sides = ["the left operand", "the right operand"];
    let mut found = Vec::new();
    let mut any = Vec::new();
    for (bound, side) in ranges.operands.iter().zip(sides) {
        let Some(bound) = bound else { continue };
        if bound.constant {
            continue;
        }
        let quoted = bound
            .name
            .map(|name| format!("`{name}`"))
            .or_else(|| {
                let span = bound.span.filter(|span| !span.from_expansion())?;
                let text = cx.sess().source_map().span_to_snippet(span).ok()?;
                (text.len() <= 40 && !text.contains('\n')).then(|| format!("`{text}`"))
            })
            .unwrap_or_else(|| {
                if negation {
                    "the operand".to_owned()
                } else {
                    side.to_owned()
                }
            });
        let asserts::Range { lo, hi } = bound.range;
        if bound.any {
            let why = bound
                .unknown
                .map(|unknown| format!(" ({})", unknown_phrase(unknown)))
                .unwrap_or_default();
            any.push(format!("{quoted} can be any `{ty}`{why}"));
        } else if lo == hi {
            found.push(format!("{quoted} is `{lo}`"));
        } else {
            found.push(format!("{quoted} is in `[{lo}, {hi}]`"));
        }
    }
    if found.is_empty() {
        return None;
    }
    let mut note = format!("as far as the expression shows, {}", found.join(" and "));
    if negation {
        note.push_str(&format!(
            ", which includes `{ty}::MIN`; a negation whose operand's range leaves out \
             `{ty}::MIN` is not charged"
        ));
        return Some(note);
    }
    if any.is_empty() {
        let full = ranges.full;
        let result = match ranges.result {
            Some(result) if result.hi > full.hi => {
                format!(
                    "the result can be as large as `{}`, past `{ty}::MAX`",
                    result.hi
                )
            }
            Some(result) if result.lo < full.lo => {
                format!(
                    "the result can be as small as `{}`, below `{ty}::MIN`",
                    result.lo
                )
            }
            _ => format!("the result may not fit `{ty}`"),
        };
        note.push_str(&format!(", so {result}"));
    } else {
        note.push_str(&format!(", but {}", any.join(" and ")));
    }
    note.push_str(&format!(
        "; an operator whose operands' ranges keep the result within `{ty}` is not charged"
    ));
    Some(note)
}

/// Why nothing narrower than its type was found for an operand, in the
/// words of [`ranges_note`] (#86): what the value is, never a parameter
/// unless it is one.
fn unknown_phrase(unknown: asserts::Unknown) -> String {
    use asserts::{Part, Source};
    let Some(part) = unknown.part else {
        return match unknown.source {
            Source::Parameter => "a parameter",
            Source::Reassigned => "assigned in more than one place",
            Source::Borrowed => "borrowed",
            Source::Returned => "what a call returns",
            Source::Referenced => "read through a reference",
            Source::NotBuilt => "not followed",
        }
        .to_owned();
    };
    let part = match part {
        Part::Field => "a field",
        Part::Element => "an element",
    };
    let of = match unknown.source {
        Source::Parameter => "a parameter",
        Source::Reassigned => "a local assigned in more than one place",
        Source::Borrowed => "a local that is borrowed",
        Source::Returned => "what a call returns",
        Source::Referenced => "a value read through a reference",
        Source::NotBuilt => "a value not built here as a tuple, struct or array",
    };
    format!("{part} of {of}")
}

/// The note on an overflow check: what it is, and when it exists.
fn overflow_checked() -> String {
    "rustc checks this for overflow when it runs, because overflow checks are on in this build \
     (the dev profile's default, which `cargo check` uses); with `overflow-checks = false` it \
     wraps instead, there is no check, and nothing is charged"
        .to_owned()
}

/// The help on an overflow check of the operator whose methods are named
/// after `name` (`add`): the methods that say what overflow does.
fn overflow_help(name: &str, saturates: bool) -> String {
    if saturates {
        format!(
            "say what overflow does here: `checked_{name}` returns `None`, `wrapping_{name}` \
             wraps, `saturating_{name}` stops at the bound"
        )
    } else {
        format!(
            "say what too far a shift does here: `checked_{name}` returns `None`, \
             `wrapping_{name}` masks the amount"
        )
    }
}

/// `help`, a rewrite that names `checked`, a `checked_*` method, with the
/// form it takes in a `const fn` added when the function at `site` is one
/// (#76): `Option::unwrap_or` and the like are not stable `const fn`s, so
/// the result is matched on. `unary` for a method with no argument besides
/// `self` (`checked_neg`).
fn in_const_fn(
    tcx: TyCtxt<'_>,
    site: &Site<'_>,
    help: String,
    checked: &str,
    unary: bool,
) -> String {
    if !tcx.is_const_fn(site.caller) {
        return help;
    }
    let call = if unary {
        format!("a.{checked}()")
    } else {
        format!("a.{checked}(b)")
    };
    format!(
        "{help}; `{}` is a `const fn`, and `Option::unwrap_or` is not a stable `const fn`, so \
         match on the result: `match {call} {{ Some(r) => r, None => .. }}`",
        site.caller_name
    )
}

/// The integer types, as table keys name them.
const INTEGERS: [&str; 12] = [
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
];

/// For a call charged `may_panic` by an entry of `std.toml` that
/// `[warrant_lint.index]` or `[warrant_lint.range]` marks (#83), with an
/// argument whose shape did not rule the panic out, a rewrite that can't
/// panic, where there is one the table accepts: a one-sided `range` with
/// `take_while` for a `BTreeMap` or `BTreeSet`, which keeps the ordered
/// lookup, and `split_at_checked` for `slice::split_at`. `None` otherwise:
/// the note says which arguments are accepted.
fn shape_rewrite(callee: &Callee<'_>, config: &Config) -> Option<String> {
    let key = sole_entry(callee, Origin::Builtin)?;
    if config.ranges.get(key) == Some(&RangePanic::OutOfOrder) {
        let method = key.rsplit_once("::").map_or(key, |(_, method)| method);
        return Some(format!(
            "a range with one bound can't panic: for the keys from `a` to `b`, write \
             `{method}(a..)` and stop with `take_while`, which keeps the ordered lookup"
        ));
    }
    (key == "slice::split_at")
        .then(|| "use `split_at_checked`, which returns `None` instead of panicking".to_owned())
}

/// For a call charged `may_panic` by an entry of `implicit_panics.toml`, the
/// rewrite that can't panic, which the help leads with (#74): `get` for an
/// index, `checked_*` for a division or an overflow (and a `NonZero`
/// divisor for an unsigned `/` or `%`), `wrapping_*` and `saturating_*`
/// where they say what overflow does. In a `const fn`, in the form that
/// compiles there (see [`in_const_fn`]). `None` for any other call.
fn implicit_rewrite(
    tcx: TyCtxt<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    divisors: &BTreeMap<String, Divisor>,
) -> Option<String> {
    let Some((_, Source::Table(entries))) = &callee.claims else {
        return None;
    };
    let entry = entries.iter().find(|entry| {
        entry.source == Origin::ImplicitPanics && entry.claims.effects.contains(&Effect::MayPanic)
    })?;
    let key = entry.pattern.as_str();
    let (owner, method) = key.rsplit_once("::")?;
    let base = method.strip_suffix("_assign").unwrap_or(method);
    let integer = INTEGERS.contains(&owner);
    let signed = owner.starts_with('i');
    let checked_help =
        |checked: String, help: String, unary: bool| in_const_fn(tcx, site, help, &checked, unary);
    if base == "index" || base == "index_mut" {
        return Some(
            "if the index can be out of range (or the key missing), look it up with `get` (or \
             `get_mut`), which returns `None` instead of panicking"
                .to_owned(),
        );
    }
    if let Some(&divisor) = divisors.get(key) {
        let root = ["wrapping_", "overflowing_", "saturating_", "strict_"]
            .iter()
            .find_map(|prefix| base.strip_prefix(prefix))
            .unwrap_or(base);
        if !integer {
            // `Wrapping` and `Saturating`: divide what they wrap.
            let checked = format!("checked_{root}");
            let help = format!(
                "if the divisor can be zero, use `{checked}` on the values inside \
                 (`a.0.{checked}(b.0)`), which returns `None` instead of panicking"
            );
            return Some(checked_help(checked, help, false));
        }
        let can_be = if divisor == Divisor::ZeroOrMinusOne && signed {
            "zero or `-1`"
        } else {
            "zero"
        };
        if !["div", "rem", "div_euclid", "rem_euclid", "div_exact"].contains(&root) {
            return Some(format!(
                "`{method}` has no `checked_` form: if the divisor can be {can_be}, find the \
                 result with `checked_div` and `checked_rem`, which return `None` instead of \
                 panicking"
            ));
        }
        let checked = format!("checked_{root}");
        let nonzero = if !signed && (root == "div" || root == "rem") {
            let op = if root == "div" { "/" } else { "%" };
            format!(
                ", or make the divisor a `NonZero<{owner}>`: `{owner} {op} NonZero<{owner}>` \
                 can't panic"
            )
        } else {
            String::new()
        };
        let help = format!(
            "if the divisor can be {can_be}, use `{checked}`, which returns `None` instead of \
             panicking{nonzero}"
        );
        return Some(checked_help(checked, help, false));
    }
    if integer {
        let root = base.strip_prefix("strict_").unwrap_or(base);
        if let Some((step, product)) = match root {
            "sum" => Some(("add", false)),
            "product" => Some(("mul", true)),
            _ => None,
        } {
            let what = if product { "multiply" } else { "add up" };
            return Some(format!(
                "{what} the items with `checked_{step}` in `try_fold`, which returns `None` on \
                 overflow instead of panicking, or say what overflow does with `wrapping_{step}` \
                 or `saturating_{step}` in `fold`"
            ));
        }
        let unary = ["abs", "neg", "next_power_of_two"].contains(&root);
        let and_then = match root {
            "add" | "sub" | "mul" | "pow" | "abs" => {
                format!(
                    ", or say what overflow does: `wrapping_{root}` wraps, `saturating_{root}` \
                     stops at the bound"
                )
            }
            "neg" if signed => ", or say what overflow does: `wrapping_neg` wraps, \
                                `saturating_neg` stops at the bound"
                .to_owned(),
            "shl" | "shr" => format!(", or `wrapping_{root}`, which masks the amount"),
            "next_multiple_of" | "next_power_of_two" | "add_signed" | "add_unsigned"
            | "sub_unsigned" | "neg" => String::new(),
            _ => {
                return Some(
                    "use a `checked_*` form, which returns `None` instead of panicking, or a \
                     `wrapping_*` or `saturating_*` one, which says what overflow does"
                        .to_owned(),
                );
            }
        };
        let checked = format!("checked_{root}");
        let help = format!("use `{checked}`, which returns `None` instead of panicking{and_then}");
        return Some(checked_help(checked, help, unary));
    }
    let help = match (owner, base) {
        ("std::time::Duration", "sum") => "add up the items with `checked_add` in `try_fold`, \
                                           which returns `None` on overflow instead of \
                                           panicking"
            .to_owned(),
        ("std::time::Duration", "add" | "sub" | "mul") => format!(
            "use `checked_{base}`, which returns `None` instead of panicking, or \
             `saturating_{base}`, which stops at the bound"
        ),
        ("std::time::Duration", "from_mins" | "from_hours" | "from_days" | "from_weeks") => {
            "count the seconds with `checked_mul`, which returns `None` on overflow instead of \
              panicking, and pass them to `Duration::from_secs`"
                .to_owned()
        }
        ("std::time::Instant", "sub") => "use `checked_sub`, which returns `None` instead of \
                                          panicking; for `Instant - Instant`, \
                                          `saturating_duration_since` can't panic"
            .to_owned(),
        (
            "std::time::Duration" | "std::time::Instant" | "std::time::SystemTime",
            "add" | "sub" | "div",
        ) => format!("use `checked_{base}`, which returns `None` instead of panicking"),
        ("std::ops::RangeFrom", _) => "give the range an end (`start..=u8::MAX`), which stops at \
                                       the type's maximum instead of stepping past it"
            .to_owned(),
        _ => "use a `checked_*` form, which returns `None` instead of panicking, or a \
              `wrapping_*` or `saturating_*` one, which says what overflow does"
            .to_owned(),
    };
    Some(help)
}

/// The values the body `def` drops, on paths that do not unwind, in the
/// order of its MIR (see [`Warrant::check_drops`]).
fn dropped_in<'tcx>(tcx: TyCtxt<'tcx>, def: rustc_hir::def_id::LocalDefId) -> Vec<Dropped<'tcx>> {
    let mut out = Vec::new();
    if !tcx.def_kind(def).is_fn_like() {
        return out;
    }
    let typing_env = ty::TypingEnv::post_analysis(tcx, def.to_def_id());
    let (promoted, _) = tcx.mir_promoted(def);
    if !promoted.is_stolen() {
        let body = promoted.borrow();
        if body.tainted_by_errors.is_some() {
            return out;
        }
        let move_data = MoveData::gather_moves(&body, tcx, |ty| ty.needs_drop(tcx, typing_env));
        let mut inits = MaybeInitializedPlaces::new(tcx, &body, &move_data)
            .iterate_to_fixpoint(tcx, &body, None)
            .into_results_cursor(&body);
        for (bb, data) in body.basic_blocks.iter_enumerated() {
            if data.is_cleanup {
                continue;
            }
            let terminator = data.terminator();
            let TerminatorKind::Drop { place, replace, .. } = terminator.kind else {
                continue;
            };
            inits.seek_before_primary_effect(body.terminator_loc(bb));
            let state = inits.get();
            let live = match move_data.rev_lookup.find(place.as_ref()) {
                LookupResult::Exact(path) => {
                    let mut live = Vec::new();
                    live_parts(
                        tcx,
                        &body,
                        &move_data,
                        &|p| state.contains(p),
                        path,
                        &mut live,
                    );
                    live
                }
                // Behind a reference, or not tracked: never moved out.
                LookupResult::Parent(_) => vec![place.ty(&body.local_decls, tcx).ty],
            };
            for ty in live {
                out.extend(dropped(&body, terminator, ty, place, replace));
            }
        }
        return out;
    }
    let elaborated = tcx.mir_drops_elaborated_and_const_checked(def);
    if elaborated.is_stolen() {
        return out;
    }
    let body = elaborated.borrow();
    if body.tainted_by_errors.is_some() {
        return out;
    }
    for data in body.basic_blocks.iter() {
        if data.is_cleanup {
            continue;
        }
        let terminator = data.terminator();
        if let TerminatorKind::Drop { place, replace, .. } = terminator.kind {
            let ty = place.ty(&body.local_decls, tcx).ty;
            out.extend(dropped(&body, terminator, ty, place, replace));
        }
    }
    out
}

/// The types of the parts of the value at move path `path` that may still
/// be initialized where `init` says so: the whole value if nothing was
/// moved out of it, otherwise the parts left (a closure whose body moved
/// its only capture out drops nothing; a struct with one field moved out
/// drops the others). A part rustc tracks no move path for is initialized
/// with its parent. An enum's variants, or anything else whose parts can't
/// be told apart, count whole.
fn live_parts<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &mir::Body<'tcx>,
    move_data: &MoveData<'tcx>,
    init: &dyn Fn(rustc_mir_dataflow::move_paths::MovePathIndex) -> bool,
    path: rustc_mir_dataflow::move_paths::MovePathIndex,
    out: &mut Vec<Ty<'tcx>>,
) {
    let paths = &move_data.move_paths;
    let ty = paths[path].place.ty(&body.local_decls, tcx).ty;
    let mut all = true;
    let mut any = false;
    on_all_children_bits(move_data, path, |child| {
        let set = init(child);
        all &= set;
        any |= set;
    });
    if all {
        out.push(ty);
        return;
    }
    if !any {
        return;
    }
    let children: Vec<_> = paths[path]
        .children(paths)
        .map(|(child, _)| child)
        .collect();
    let fields: Option<Vec<Ty<'tcx>>> = match *ty.kind() {
        ty::Adt(adt, args) if adt.is_struct() && adt.destructor(tcx).is_none() => Some(
            adt.non_enum_variant()
                .fields
                .iter()
                .map(|field| field.ty(tcx, args).skip_normalization())
                .collect(),
        ),
        ty::Tuple(types) => Some(types.to_vec()),
        ty::Closure(_, args) => Some(args.as_closure().upvar_tys().to_vec()),
        _ => None,
    };
    let Some(fields) = fields else {
        out.push(ty);
        return;
    };
    let mut tracked = Vec::new();
    for &child in &children {
        match paths[child].place.projection.last() {
            Some(mir::ProjectionElem::Field(field, _)) => tracked.push(field.index()),
            _ => {
                out.push(ty);
                return;
            }
        }
        live_parts(tcx, body, move_data, init, child, out);
    }
    if init(path) {
        for (index, field) in fields.into_iter().enumerate() {
            if !tracked.contains(&index) {
                out.push(field);
            }
        }
    }
}

/// The value of type `ty` (all or part of `place`) that `terminator`, a
/// `Drop` of `place` in `body`, drops.
fn dropped<'tcx>(
    body: &mir::Body<'tcx>,
    terminator: &mir::Terminator<'tcx>,
    ty: Ty<'tcx>,
    place: mir::Place<'tcx>,
    replace: bool,
) -> Option<Dropped<'tcx>> {
    let hir_id = match &body.source_scopes[terminator.source_info.scope].local_data {
        ClearCrossCrate::Set(data) => data.lint_root,
        ClearCrossCrate::Clear => return None,
    };
    let (span, kind) = if replace {
        (terminator.source_info.span, DropKind::Overwritten)
    } else {
        (
            body.local_decls[place.local].source_info.span,
            DropKind::ScopeEnd,
        )
    };
    Some(Dropped {
        ty,
        span,
        hir_id,
        kind,
    })
}

impl Warrant {
    /// Reports the keys of `[warrant_lint.default]` and
    /// `[warrant_lint.implicit_panics]` (#119) that name nothing (see
    /// [`WARRANT_UNMATCHED_DEFAULT`]): at the end of the crate's build, the
    /// first table's in key order, then the second's. Not in a test harness
    /// build (`--tests`), whose modules are
    /// the crate's plus its tests, which the crate's own build reports for.
    fn check_default_keys(&self, cx: &LateContext<'_>) {
        let tcx = cx.tcx;
        // Each key, how a warning names its entry, and what comes of a key
        // that names nothing.
        let keys: Vec<(&str, String, &str)> = self
            .config
            .defaults
            .entries()
            .map(|entry| {
                (
                    entry.pattern.as_str(),
                    format!("the default `{entry}` in `dylint.toml`"),
                    "so it covers nothing",
                )
            })
            .chain(self.config.implicit.modules.entries().map(|(key, value)| {
                (
                    key,
                    format!(
                        "the key `\"{key}\" = {value}` in `[warrant_lint.implicit_panics]` in \
                         `dylint.toml`"
                    ),
                    "so it charges nothing",
                )
            }))
            .collect();
        if keys.is_empty() || tcx.sess.opts.test {
            return;
        }
        let krate = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).to_string();
        if krate == "build_script_build" {
            return;
        }
        // A binary has an entry point; a library does not.
        let kind_rank = if tcx.entry_fn(()).is_some() { 1 } else { 0 };
        let workspace = || self.workspace();
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").ok();
        let mut unmatched: Vec<(String, String, String)> = Vec::new();

        // Module paths in this crate.
        let own: Vec<_> = keys
            .iter()
            .filter(|(key, ..)| {
                key.strip_prefix(krate.as_str())
                    .is_some_and(|rest| rest.starts_with("::"))
            })
            .collect();
        // A library leaves its keys to a binary of the same crate name,
        // which sees the library's modules as well as its own.
        let deferred = kind_rank == 0
            && !own.is_empty()
            && workspace().is_none_or(|ws| {
                ws.targets.iter().any(|target| {
                    target.crate_name == krate
                        && target.kinds.iter().any(|kind| kind == "bin")
                        && manifest_dir.as_deref() == Some(target.package_dir.as_str())
                })
            });
        if !own.is_empty() && !deferred {
            let modules = crate_modules(tcx, &krate, kind_rank == 1);
            for &&(key, ref entry, so) in &own {
                if modules.iter().any(|module| module == key) {
                    continue;
                }
                let (parent, _) = key.rsplit_once("::").expect("a module path has a crate");
                let mut parent = parent;
                while !modules.iter().any(|module| module == parent) {
                    parent = match parent.rsplit_once("::") {
                        Some((up, _)) => up,
                        None => break,
                    };
                }
                let children: Vec<String> = modules
                    .iter()
                    .filter_map(|module| module.strip_prefix(parent)?.strip_prefix("::"))
                    .filter(|rest| !rest.contains("::"))
                    .map(|name| format!("`{parent}::{name}`"))
                    .collect();
                let help = if children.is_empty() {
                    format!("`{parent}` has no modules; a key for it is `\"{parent}\"`")
                } else {
                    format!("the modules in `{parent}` are {}", join_list(children))
                };
                unmatched.push((
                    format!("{entry} names no module of crate `{krate}`, {so}"),
                    help,
                    "a module compiled out by `cfg` in this build is not seen; if that is why, \
                     allow `warrant_unmatched_default` in this crate's root"
                        .into(),
                ));
            }
        }

        // Crate names, in the build of the workspace's first library (or
        // binary) by name.
        if let Some(ws) = workspace() {
            let first = ws
                .targets
                .iter()
                .filter_map(|target| {
                    let rank = if target.kinds.iter().any(|k| k == "lib" || k == "proc-macro") {
                        0
                    } else if target.kinds.iter().any(|k| k == "bin") {
                        1
                    } else {
                        return None;
                    };
                    Some((
                        target.crate_name.as_str(),
                        rank,
                        target.package_dir.as_str(),
                    ))
                })
                .min();
            let reporter = first.is_some_and(|(name, rank, dir)| {
                name == krate && rank == kind_rank && manifest_dir.as_deref() == Some(dir)
            });
            if reporter {
                for &(key, ref entry, so) in &keys {
                    let name = key.split("::").next().unwrap_or(key);
                    if ws.has_target(name) || ws.crates.binary_search(&name.to_owned()).is_ok() {
                        continue;
                    }
                    let mut names: Vec<String> = ws
                        .targets
                        .iter()
                        .filter(|t| {
                            t.kinds
                                .iter()
                                .any(|k| matches!(k.as_str(), "lib" | "bin" | "proc-macro"))
                        })
                        .map(|t| format!("`{}`", t.crate_name))
                        .collect();
                    names.sort();
                    names.dedup();
                    unmatched.push((
                        format!(
                            "{entry} names crate `{name}`, which is not in the workspace or among \
                             its dependencies, {so}"
                        ),
                        format!(
                            "a key starts with a crate's name as rustc spells it, with `_` for \
                             `-`; the workspace's crates are {}",
                            join_list(names)
                        ),
                        format!("checked once for the workspace, in the build of `{krate}`"),
                    ));
                }
            }
        }

        for (message, help, note) in unmatched {
            tcx.emit_node_span_lint(
                WARRANT_UNMATCHED_DEFAULT,
                rustc_hir::CRATE_HIR_ID,
                rustc_errors::MultiSpan::new(),
                ClaimDiag {
                    message,
                    span_notes: Vec::new(),
                    notes: vec![note],
                    helps: vec![help],
                },
            );
        }
    }
}

/// The module paths of the crate being built, crate name first
/// (`sim::world`), as [`module_path`] spells them; for a binary, with
/// those of the library of the same crate name, if it depends on one.
fn crate_modules(tcx: TyCtxt<'_>, krate: &str, bin: bool) -> Vec<String> {
    let mut modules = vec![krate.to_owned()];
    for def in tcx.hir_crate_items(()).definitions() {
        if tcx.def_kind(def) == DefKind::Mod {
            modules.push(module_path(tcx, def.to_def_id()));
        }
    }
    if bin
        && let Some(&lib) = tcx
            .crates(())
            .iter()
            .find(|&&cnum| tcx.crate_name(cnum).as_str() == krate)
    {
        let mut work = vec![lib.as_def_id()];
        while let Some(module) = work.pop() {
            for child in tcx.module_children(module) {
                if let Res::Def(DefKind::Mod, id) = child.res
                    && id.krate == lib
                    && tcx.parent(id) == module
                {
                    modules.push(module_path(tcx, id));
                    work.push(id);
                }
            }
        }
    }
    modules.sort();
    modules.dedup();
    modules
}

/// The "precondition known to hold" hook (#22 gaps follow-up, #27, #28,
/// provisional): std functions whose only panic is a precondition on their
/// arguments, called with constant arguments that rule it out. The call
/// then can't panic, so `may_panic` is taken from `callee`'s claims. The
/// arguments are evaluated by rustc's const evaluator (see [`eval`]), so
/// `ONE / 2` and `i32::MIN as i64` count, not only a literal or a `const`
/// item.
///
/// - `f32::clamp` and `f64::clamp` panic only if `min > max` or a bound is
///   NaN, and `Ord::clamp` only if `min > max`. Only `Ord::clamp` on
///   integers is covered, whose `Ord` is std's. A float `clamp` is also
///   `deterministic` when neither bound is zero: std says its only
///   nondeterminism is the sign of a zero result when the inputs hold zeros
///   of both signs, which takes a zero bound; the payload of a NaN it
///   returns is the known hole every float operation has.
/// - `slice::swap` panics only if an index is out of range. On an array
///   (`[T; N]` with `N` known, reached by auto-ref and unsizing), indices
///   that are constants below `N` rule that out (#28), and so do `x % M`
///   with a constant `M` from 1 to `N` and `x & M` with a constant `M`
///   below `N`, on `usize` (#32).
/// - `slice::copy_from_slice` and `slice::clone_from_slice` panic only if
///   the two lengths differ, which two arrays of one known length rule out
///   (#30). `clone_from_slice` also runs `T::clone_from`, reached through
///   its `T: Clone` bound and charged as for any call (#16's rule 4).
///
/// Not one of those, and not on #47's closed list: a call whose claims come
/// from an entry of `implicit_panics.toml` that `[warrant_lint.divisor]`
/// marks, whose only implicit panic is its divisor (#74), by a divisor
/// that folds to a constant it can't panic on, as #70 folds the divisor of
/// built-in `/` (see [`divisor_known`]). Nor, on the same footing (#83), a
/// call whose claims come from an entry of `std.toml` that
/// `[warrant_lint.index]` marks, whose only panic is its index past the end
/// or off a char boundary, by an index that folds to `0` (see
/// [`index_known`]); or one that `[warrant_lint.range]` marks, whose only
/// panic is its range, by a range whose type has no pair of bounds to be
/// out of order (see [`range_known`]).
///
/// Returns a note for diagnostics about the call: that the precondition
/// holds, or, when the call keeps `may_panic`, which arguments would have
/// been accepted and why these were not.
fn precondition_holds<'tcx>(
    cx: &LateContext<'tcx>,
    call: &Call<'tcx>,
    expr: &Expr<'tcx>,
    callee: &mut Callee<'_>,
    config: &Config,
) -> Option<String> {
    let family = divisor_known(cx, call, expr, callee, &config.divisors)
        .or_else(|| index_known(cx, call, expr, callee, &config.indices))
        .or_else(|| range_known(cx, call, callee, &config.ranges));
    let checked = match family {
        Some(checked) => checked,
        None => match paths::function_path(cx.tcx, call.def_id).as_deref() {
            Some("slice::swap") => swap_in_bounds(cx, call, &callee.name)?,
            Some("slice::copy_from_slice" | "slice::clone_from_slice") => {
                lengths_equal(cx, call, &callee.name)?
            }
            _ => clamp_in_order(cx, call, &callee.name)?,
        },
    };
    let (claims, _) = callee.claims.as_mut()?;
    if !claims.effects.contains(&Effect::MayPanic) {
        return None;
    }
    let (note, deterministic) = match checked {
        Checked::Holds {
            note,
            deterministic,
        } => (note, deterministic),
        Checked::Fails(note) => return Some(note),
    };
    let claims = claims.to_mut();
    claims.effects.remove(&Effect::MayPanic);
    if claims.effects.is_empty() {
        claims.properties.insert(Property::Pure);
    }
    if deterministic {
        claims.properties.insert(Property::Deterministic);
    }
    Some(note)
}

/// What the constant arguments of a call show about its precondition.
enum Checked {
    /// It holds: a note saying so, and whether the call is also
    /// `deterministic`.
    Holds { note: String, deterministic: bool },
    /// It is not known to hold: a note saying which arguments are
    /// accepted, and why these are not.
    Fails(String),
}

/// For a call whose claims come from an entry of `implicit_panics.toml`
/// that `[warrant_lint.divisor]` marks (#74), whether its divisor, the
/// argument after `self`, folds to a constant it can't panic on: not zero
/// and, where the entry says `-1` panics too and the type is signed, not
/// `-1`. The divisor is folded in the MIR of the body the call is in, as
/// #70 folds built-in `/` ([`asserts::constant_argument`]), so a literal, a
/// `const` item and a local assigned once from them count. `None` for any
/// other call.
fn divisor_known<'tcx>(
    cx: &LateContext<'tcx>,
    call: &Call<'tcx>,
    expr: &Expr<'tcx>,
    callee: &Callee<'_>,
    divisors: &BTreeMap<String, Divisor>,
) -> Option<Checked> {
    let tcx = cx.tcx;
    let divisor = *divisors.get(sole_entry(callee, Origin::ImplicitPanics)?)?;
    let ty = cx
        .typeck_results()
        .expr_ty(call.arg_exprs.get(1)?)
        .peel_refs();
    let int = if ty.is_integral() {
        ty
    } else {
        asserts::transparent_int(tcx, ty)?
    };
    let name = &callee.name;
    let minus_one = divisor == Divisor::ZeroOrMinusOne && int.is_signed();
    let accepted = if minus_one {
        format!(
            "`{name}` panics only if its divisor is zero, or `-1` with `{int}::MIN` (an \
             overflow), so a divisor that is a constant other than those is accepted"
        )
    } else {
        format!(
            "`{name}` panics only if its divisor is zero, so a divisor that is a constant other \
             than zero is accepted"
        )
    };
    let accepted =
        format!("{accepted} (a literal, a `const` item, or a local assigned once from them)");
    let owner = tcx.hir_enclosing_body_owner(expr.hir_id);
    let Some(constant) = asserts::constant_argument(tcx, owner, expr.span, call.def_id, 1) else {
        return Some(Checked::Fails(format!(
            "{accepted}; this divisor was not recognised as constant"
        )));
    };
    if constant.is_zero() || (minus_one && constant.is_minus_one()) {
        return Some(Checked::Fails(format!(
            "{accepted}; this divisor is the constant `{}`",
            constant.value()
        )));
    }
    Some(Checked::Holds {
        note: format!(
            "`{name}` is called with a constant divisor, `{}`, so it can't panic",
            constant.value()
        ),
        deterministic: true,
    })
}

/// The key of the one table entry `callee`'s claims come from, if they
/// come from one entry and it is from `origin`: an entry a project's
/// `dylint.toml` replaces is the project's word, and is taken as given.
fn sole_entry<'a>(callee: &'a Callee<'_>, origin: Origin) -> Option<&'a str> {
    let Some((_, Source::Table(entries))) = &callee.claims else {
        return None;
    };
    let [entry] = entries[..] else {
        return None;
    };
    (entry.source == origin).then_some(entry.pattern.as_str())
}

/// For a call whose claims come from an entry of `std.toml` that
/// `[warrant_lint.index]` marks (#83), whose only documented panic is its
/// index, the argument after `self`, past the end or off a char boundary:
/// whether that index folds to `0`, which is neither (no length is below
/// it, and it is always a char boundary). Folded as a divisor is for #74
/// ([`asserts::constant_argument`]): a literal, a `const` item and a local
/// assigned once from them count. `None` for any other call.
fn index_known<'tcx>(
    cx: &LateContext<'tcx>,
    call: &Call<'tcx>,
    expr: &Expr<'tcx>,
    callee: &Callee<'_>,
    indices: &BTreeMap<String, IndexPanic>,
) -> Option<Checked> {
    let tcx = cx.tcx;
    let panic = *indices.get(sole_entry(callee, Origin::Builtin)?)?;
    call.arg_exprs.get(1)?;
    let name = &callee.name;
    let when = panic.spelling();
    let accepted = format!(
        "`{name}` panics only if its index is {when}, so an index of `0` is accepted (a literal, \
         a `const` item, or a local assigned once from them)"
    );
    let owner = tcx.hir_enclosing_body_owner(expr.hir_id);
    let Some(constant) = asserts::constant_argument(tcx, owner, expr.span, call.def_id, 1) else {
        return Some(Checked::Fails(format!(
            "{accepted}; this index was not recognised as constant"
        )));
    };
    if !constant.is_zero() {
        return Some(Checked::Fails(format!(
            "{accepted}; this index is the constant `{}`",
            constant.value()
        )));
    }
    Some(Checked::Holds {
        note: format!("`{name}` is called with the index `0`, so it can't panic"),
        deterministic: true,
    })
}

/// For a call whose claims come from an entry of `std.toml` that
/// `[warrant_lint.range]` marks (#83), whose only documented panic is its
/// range, the argument after `self`: whether the range's type rules the
/// panic out, as a `NonZero` divisor's type does (#70). With bounds that
/// can only be out of order, a range with one bound or none can't panic
/// (`RangeFrom`, `RangeTo`, `RangeToInclusive`, `RangeFull`, and
/// `std::range`'s `RangeFrom` and `RangeToInclusive`); with bounds that can
/// also be past the end, only `RangeFull`. The type is the generic argument
/// the call is instantiated with (`R: RangeBounds<_>`), read from the
/// callee's signature, and recognised by its lang item, which no project's
/// type can be. `None` for any other call.
fn range_known<'tcx>(
    cx: &LateContext<'tcx>,
    call: &Call<'tcx>,
    callee: &Callee<'_>,
    ranges: &BTreeMap<String, RangePanic>,
) -> Option<Checked> {
    let tcx = cx.tcx;
    let panic = *ranges.get(sole_entry(callee, Origin::Builtin)?)?;
    if call.args.len() != tcx.generics_of(call.def_id).count() {
        return None;
    }
    let sig = tcx.instantiate_bound_regions_with_erased(
        tcx.fn_sig(call.def_id)
            .instantiate(tcx, call.args)
            .skip_normalization(),
    );
    let ty = *sig.inputs().get(1)?;
    let lang = match *ty.kind() {
        ty::Adt(adt, _) => tcx.as_lang_item(adt.did()),
        _ => None,
    };
    let full = lang == Some(LangItem::RangeFull);
    let one_bound = matches!(
        lang,
        Some(
            LangItem::RangeFrom
                | LangItem::RangeTo
                | LangItem::RangeToInclusive
                | LangItem::RangeFromCopy
                | LangItem::RangeToInclusiveCopy
        )
    );
    let name = &callee.name;
    let when = panic.spelling();
    if full {
        return Some(Checked::Holds {
            note: format!("`{name}` is called with `..`, which has no bounds, so it can't panic"),
            deterministic: true,
        });
    }
    if panic.one_bound_accepted() {
        if one_bound {
            return Some(Checked::Holds {
                note: format!(
                    "`{name}` is called with a range with one bound, `{ty}`, so it can't panic"
                ),
                deterministic: true,
            });
        }
        return Some(Checked::Fails(format!(
            "`{name}` panics only if its range's bounds are {when}, so a range with one bound or \
             none is accepted (`a..`, `..b`, `..=b` or `..`); this range is a `{ty}`"
        )));
    }
    Some(Checked::Fails(format!(
        "`{name}` panics only if its range's bounds are {when}, so `..`, the whole range, is \
         accepted; this range is a `{ty}`"
    )))
}

/// For a `clamp` covered by [`precondition_holds`], whether its bounds are
/// constants in order; `None` for any other call.
fn clamp_in_order<'tcx>(cx: &LateContext<'tcx>, call: &Call<'tcx>, name: &str) -> Option<Checked> {
    let tcx = cx.tcx;
    let [_, min, max] = call.arg_exprs[..] else {
        return None;
    };
    let float = if paths::function_path(tcx, call.def_id)
        .is_some_and(|path| path == "f32::clamp" || path == "f64::clamp")
    {
        true
    } else if tcx.def_path_str(call.def_id) == "std::cmp::Ord::clamp"
        && matches!(call.args.type_at(0).kind(), ty::Int(_) | ty::Uint(_))
    {
        false
    } else {
        return None;
    };
    let (panics, out_of_order) = if float {
        ("`min > max` or a bound is NaN", "`min > max` or one is NaN")
    } else {
        ("`min > max`", "`min > max`")
    };
    let accepted = format!(
        "`{name}` panics only if {panics}, so bounds that are constants with `min <= max` are \
         accepted"
    );
    let eval = eval::Evaluator::new(cx);
    let (Some(min), Some(max)) = (eval.eval(min), eval.eval(max)) else {
        let missing: Vec<(&str, bool)> = [("`min`", min), ("`max`", max)]
            .into_iter()
            .filter(|(_, expr)| eval.eval(expr).is_none())
            .map(|(label, expr)| (label, eval.unfollowed_call(expr)))
            .collect();
        return Some(Checked::Fails(format!(
            "{accepted}; {}",
            not_constant(&missing)
        )));
    };
    if eval.le(&min, &max) != Some(true) {
        return Some(Checked::Fails(format!(
            "{accepted}; these bounds are constant, but {out_of_order}"
        )));
    }
    let nonzero = float && !eval::is_zero_float(&min) && !eval::is_zero_float(&max);
    let note = if nonzero {
        format!(
            "`{name}` is called with constant bounds that are in order, not NaN and not zero, so \
             it can't panic, and its result is the same on every run"
        )
    } else if float {
        format!(
            "`{name}` is called with constant bounds that are in order and not NaN, so it can't \
             panic; with a zero bound, the sign of a zero result may differ between runs"
        )
    } else {
        format!("`{name}` is called with constant bounds that are in order, so it can't panic")
    };
    Some(Checked::Holds {
        note,
        deterministic: nonzero,
    })
}

/// Why the arguments `missing`, named by their labels, were not recognised
/// as constant, and whether each is a call: "`max` was not recognised as
/// constant: it is a call, ...".
fn not_constant(missing: &[(&str, bool)]) -> String {
    let calls: Vec<&str> = missing
        .iter()
        .filter(|(_, call)| *call)
        .map(|(label, _)| *label)
        .collect();
    let (subject, it) = match missing {
        [(one, _)] => (format!("{one} was not"), "it is a call".to_owned()),
        [(a, _), (b, _)] => (
            format!("neither {a} nor {b} was"),
            if calls.len() == 2 {
                "both are calls".to_owned()
            } else {
                calls.concat() + " is a call"
            },
        ),
        _ => return String::new(),
    };
    let mut why = format!("{subject} recognised as constant");
    if !calls.is_empty() {
        why.push_str(&format!(
            ": {it}, and calls are not followed, apart from `From` and `Into` between integer \
             types"
        ));
    }
    why
}

/// The length of `ty`, if it is an array of known length behind any
/// references (`[T; 4]`, `&mut [T; 4]`).
fn array_length<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> Option<u64> {
    let ty::Array(_, len) = *ty.peel_refs().kind() else {
        return None;
    };
    rustc_middle::ty::consts::ConstExt::try_to_target_usize(len, cx.tcx)
}

/// For `slice::swap` called on an array of known length, whether both
/// indices are in range: constants below it, or `usize` operations whose
/// result is (`x % N`, `x & M`); `None` for any other call, and for a
/// slice, a `Vec` or an array whose length is generic.
fn swap_in_bounds<'tcx>(cx: &LateContext<'tcx>, call: &Call<'tcx>, name: &str) -> Option<Checked> {
    let [receiver, a, b] = call.arg_exprs[..] else {
        return None;
    };
    // `a.swap(1, 2)` on `[T; N]` borrows `a` and unsizes it to `[T]`; the
    // type before those adjustments is the array, behind any references.
    let len = array_length(cx, cx.typeck_results().expr_ty(receiver))?;
    let accepted = format!(
        "`{name}` panics only if an index is out of range, so on an array, an index that is a \
         constant below its length ({len}), `x % N` with a constant `N` from 1 to {len}, or \
         `x & M` with a constant `M` below {len} is accepted"
    );
    let eval = eval::Evaluator::new(cx);
    let why: Vec<String> = [("the first index", a), ("the second index", b)]
        .into_iter()
        .filter_map(|(label, index)| {
            let why = index_out_of_range(cx, &eval, index, len)?;
            Some(format!("{label} {why}"))
        })
        .collect();
    if !why.is_empty() {
        return Some(Checked::Fails(format!("{accepted}; {}", why.join("; "))));
    }
    Some(Checked::Holds {
        note: format!(
            "`{name}` is called on an array of length {len} with indices that are below it, so \
             it can't panic"
        ),
        deterministic: false,
    })
}

/// For an index passed to `swap` on an array of length `len`: `None` if it
/// is below `len` whatever its operands (see [`swap_in_bounds`]), or why it
/// is not known to be, completing "the first index ...".
fn index_out_of_range<'tcx>(
    cx: &LateContext<'tcx>,
    eval: &eval::Evaluator<'_, 'tcx>,
    index: &Expr<'tcx>,
    len: u64,
) -> Option<String> {
    let len128 = u128::from(len);
    if let Some(value) = eval.eval(index) {
        return (!eval::below(&value, len)).then(|| format!("is a constant, but not below {len}"));
    }
    // A `%` or `&` rustc builds in, on `usize`: the left operand of `%`, and
    // the other operand of `&`, can be anything.
    let typeck = cx.typeck_results();
    let usize_ty = cx.tcx.types.usize;
    if let ExprKind::Binary(op, left, right) = index.kind
        && !typeck.is_method_call(index)
        && typeck.expr_ty(index) == usize_ty
        && typeck.expr_ty(left) == usize_ty
        && typeck.expr_ty(right) == usize_ty
    {
        let constant = |expr| eval.eval(expr).and_then(|value| eval::unsigned(&value));
        match op.node {
            BinOpKind::Rem => {
                if let Some(n) = constant(right) {
                    return (n == 0 || n > len128)
                        .then(|| format!("is `% {n}`, and {n} is not from 1 to {len}"));
                }
            }
            BinOpKind::BitAnd => {
                let masks: Vec<u128> = [left, right].into_iter().filter_map(constant).collect();
                if masks.iter().any(|&m| m < len128) {
                    return None;
                }
                if let Some(m) = masks.iter().min() {
                    return Some(format!("is `& {m}`, and {m} is not below {len}"));
                }
            }
            _ => {}
        }
    }
    Some(if eval.unfollowed_call(index) {
        "is a call, and calls are not followed, apart from `From` and `Into` between integer \
         types"
            .to_owned()
    } else {
        "was not recognised as any of these".to_owned()
    })
}

/// For `copy_from_slice` or `clone_from_slice`, whether the receiver and
/// the argument are arrays of one known length; `None` for any other call.
fn lengths_equal<'tcx>(cx: &LateContext<'tcx>, call: &Call<'tcx>, name: &str) -> Option<Checked> {
    let [receiver, source] = call.arg_exprs[..] else {
        return None;
    };
    let accepted = format!(
        "`{name}` panics only if the two lengths differ, so between arrays of the same known \
         length it is accepted"
    );
    // As for `swap`: the types before the call borrows and unsizes them.
    let typeck = cx.typeck_results();
    let (receiver, source) = (typeck.expr_ty(receiver), typeck.expr_ty(source));
    let why = match (array_length(cx, receiver), array_length(cx, source)) {
        (Some(a), Some(b)) if a == b => {
            return Some(Checked::Holds {
                note: format!(
                    "`{name}` is called between two arrays of length {a}, so it can't panic"
                ),
                deterministic: false,
            });
        }
        (Some(a), Some(b)) => format!("these are arrays of lengths {a} and {b}"),
        (None, Some(_)) => {
            format!("the destination, of type `{receiver}`, is not an array of known length")
        }
        (Some(_), None) => {
            format!("the source, of type `{source}`, is not an array of known length")
        }
        (None, None) => format!(
            "the destination and the source, of types `{receiver}` and `{source}`, are not \
             arrays of known length"
        ),
    };
    Some(Checked::Fails(format!("{accepted}; {why}")))
}

/// The claims a function's body is checked against.
struct Governing<'a> {
    claims: Claims,
    /// For a trait impl method with no `#[warrant]` of its own, the trait
    /// method whose claims it is held to.
    inherited: Option<Callee<'a>>,
    /// For a function with no `#[warrant]` of its own that a default covers,
    /// that default; `claims` are its claims.
    default: Option<&'a Entry<Origin>>,
    /// What a verifier's proof says of the body (M3c).
    proof: Proof<'a>,
}

/// What a verifier's proof, in the crate's proofs file, says of the body
/// being checked (M3c, see [`proofs`]).
#[derive(Clone, Copy, Default)]
enum Proof<'a> {
    /// No proof is honoured.
    #[default]
    None,
    /// A fresh proof: the `may_panic` charges in the body are discharged
    /// (see [`Site::excess`]), and their kinds kept here.
    Fresh(&'a Cell<Panics>),
    /// A stale entry: nothing is discharged, and what it would have
    /// discharged carries this note.
    Stale(&'a str),
}

impl Proof<'_> {
    /// Records that charges of these kinds were discharged, under a fresh
    /// proof.
    fn discharge(self, panics: Panics) {
        if let Proof::Fresh(discharged) = self {
            discharged.set(discharged.get() | panics);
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
    /// Set when `caller_claims` are inherited from this trait method.
    inherited: Option<&'a Callee<'a>>,
    /// Set when `caller_claims` are this default's, the caller having no
    /// `#[warrant]` of its own.
    default: Option<&'a Entry<Origin>>,
    /// Where to report: the call, or the outermost macro call it came from.
    span: Span,
    /// The expression checked, for its lint levels.
    hir_id: HirId,
    /// The macro call in the user's code the call is part of, if any:
    /// produced by it (`write_fmt` in `writeln!`) or written as one of its
    /// arguments (`stderr()` in `writeln!(stderr(), ..)`).
    macro_call: Option<Span>,
    /// For a call through a function value that may be one of several named
    /// functions, the call: diagnostics about different candidates with the
    /// same problem are merged into one there, with a note beginning with
    /// the phrase given ("this call may also run"). Likewise for the
    /// implicit `Deref` calls of one expression.
    choice: Option<(Span, &'static str)>,
    /// Where what is found goes.
    sink: &'a Sink,
    /// How diagnostics say the function runs the callee, completing "`f`
    /// ... `g`": "calls", or, for a call rustc inserts with no call
    /// expression, what the function does that makes it ("implicitly
    /// calls", "drops a value of type `Guard`, running").
    calls: &'a str,
    /// For such an implicit call, a note on where it comes from.
    implicit: Option<&'a str>,
    /// For such an implicit call, a help on how to avoid it, added to
    /// every diagnostic about it.
    help: Option<&'a str>,
    /// Set for a value dropped: its `warrant_effects` and
    /// `warrant_idempotent` diagnostics are left out where another in the
    /// same function reports the same missing effects (the function that
    /// opens a file and drops it is told once, at the open), since one
    /// change to the claim fixes both (see [`Warrant::flush`]).
    secondary: bool,
    /// What a verifier's proof says of the calling function's body (M3c).
    proof: Proof<'a>,
}

impl Site<'_> {
    /// What claims `callee` allow beyond the claims at this site (see
    /// [`Claims::excess_in_body_of`]), less `may_panic` when a fresh proof
    /// discharges it, which it notes, with `panics`, the kinds of panic
    /// behind it (M3c, #120).
    fn excess(&self, callee: &Claims, panics: Panics) -> warrant_core::Excess {
        let mut excess = callee.excess_in_body_of(self.caller_claims);
        if let Proof::Fresh(_) = self.proof
            && excess.effects.contains(&Effect::MayPanic)
        {
            excess.effects.retain(|effect| *effect != Effect::MayPanic);
            self.proof.discharge(panics);
        }
        excess
    }
}

/// What becomes of what a check finds.
enum Sink {
    /// Reported as diagnostics, once the calling function's body has been
    /// seen whole (see [`flush`]).
    Emit(RefCell<Vec<Pending>>),
    /// Collected, unreported: the quiet check of an impl against a table
    /// entry, which only needs to know whether, and where, it does more.
    Collect(RefCell<Quiet>),
}

/// One thing a quiet check found.
#[derive(Clone)]
struct Finding {
    span: Span,
    /// What the function does there, completing "it ...": "calls `send`,
    /// which has effect `network`".
    short: String,
    /// The lint it would be reported under, were the body checked aloud.
    lint: &'static Lint,
    /// The property the function does not keep there, if that is all;
    /// `None` for an effect or a call with unknown claims.
    property: Option<Property>,
    /// For a call with unknown claims, what it calls, as a warning names it
    /// ("`ext::send`", "a function value of type `fn()`"); `None` for an
    /// effect or a property.
    unknown: Option<String>,
    /// For a finding in a helper a quiet check followed a call into (see
    /// [`Warrant::follow`]), the helper called from the body checked.
    through: Option<String>,
    /// What kind of finding it is: its lint, and the effects it says are
    /// missing or unsafe to repeat. Findings followed from a helper are kept
    /// one per kind (see [`Warrant::follow`]).
    class: String,
    /// The effects it says are missing or unsafe to repeat, as the
    /// diagnostic lists them, if any (see [`Grouping::problem`]).
    problem: Option<String>,
    /// How the diagnostic's message is built from what the function does,
    /// so that a function with claims that calls the helper it was found in
    /// is told it in the same words (#66).
    headline: Headline,
    /// The rest of the diagnostic, as it would be reported where it was
    /// found: what it says about the callee. What it would say about the
    /// function whose body is checked (the way to assert or weaken its
    /// claims, the default it has) is added where it is reported.
    detail: ClaimDiag,
    /// For a call to a named callee with unknown claims, the callee and the
    /// `dylint.toml` key the diagnostic suggests, if any (see [`Repeat`]).
    named: Option<(String, Option<String>)>,
    /// Where it happens, however many helpers deep, and what the function
    /// there does, completing "here ...": "`write_frame` calls
    /// `std::net::TcpStream::shutdown`, which has effect `network`".
    origin: (Span, String),
}

/// How a diagnostic's message says what is wrong with what the function at
/// a [`Site`] does (see [`headline`]).
#[derive(Clone, Copy)]
enum Headline {
    /// It breaks this property of its claims: "`f` is declared `pure` but
    /// ...".
    Breaks(Property),
    /// It has effects its claims do not include: "`f` ... that `f` does not
    /// declare".
    Lacks,
    /// It makes a call whose claims are unknown: "`f` ..., so the claim
    /// `effects(fs)` on `f` is not fully checked", or under a checked
    /// property "`f` is declared `pure` but ...".
    Unknown,
}

/// The message of a diagnostic about the function at `site`, which `does`
/// something (completing "`f` ...") that `headline` says is wrong.
fn headline(site: &Site<'_>, headline: Headline, does: &str) -> String {
    let caller = site.caller_name;
    match headline {
        Headline::Breaks(property) => {
            format!("`{caller}` {} but {does}", caller_is(site, property.name()))
        }
        Headline::Lacks => match site.inherited {
            None => format!("`{caller}` {does} that {}", caller_lacks(site)),
            Some(trait_fn) => format!(
                "`{caller}` {does} that `{}`, the trait method it implements, does not declare",
                trait_fn.name
            ),
        },
        Headline::Unknown => {
            let checked = site.caller_claims.checked_properties();
            if !checked.is_empty() {
                let names = checked
                    .iter()
                    .map(|property| format!("`{property}`"))
                    .collect::<Vec<_>>()
                    .join(" and ");
                return format!("`{caller}` {} but {does}", caller_is_all(site, &names));
            }
            match site.inherited {
                None if site.default.is_some() => format!(
                    "`{caller}` {does}, so the claim `{}` it has by default is not fully checked",
                    site.caller_claims
                ),
                None => format!(
                    "`{caller}` {does}, so the claim `{}` on `{caller}` is not fully checked",
                    site.caller_claims
                ),
                Some(trait_fn) => format!(
                    "`{caller}` {does}, so the claim `{}` it inherits from `{}` is not fully \
                     checked",
                    site.caller_claims, trait_fn.name
                ),
            }
        }
    }
}

/// A diagnostic about a call, waiting for the end of the calling function's
/// body.
struct Pending {
    caller: DefId,
    lint: &'static Lint,
    hir_id: HirId,
    span: Span,
    diag: ClaimDiag,
    grouping: Grouping,
    /// About a value dropped, not a call (see [`Site::secondary`]).
    secondary: bool,
}

/// What lets [`flush`] tell that diagnostics repeat one another.
#[derive(Default)]
struct Grouping {
    /// Set for a diagnostic about a call in a macro call that others from
    /// the same macro call may share.
    merge: Option<Merge>,
    /// Set for a call to a named callee with unknown claims.
    repeat: Option<Repeat>,
    /// For a `warrant_effects` or `warrant_idempotent` diagnostic, the
    /// effects it says are missing or unsafe to repeat: a diagnostic about a
    /// value dropped (see [`Site::secondary`]) is left out when another in
    /// the same function says the same, since the same change to the claim
    /// fixes both.
    problem: Option<String>,
    /// For a call with unknown claims, what it calls, as a warning about an
    /// impl that makes it names it (see [`Finding::unknown`]).
    unknown: Option<String>,
    /// For a `warrant_deterministic` diagnostic about a call to a function
    /// that is not `deterministic`, the function: the impl method the call
    /// resolves to, or the callee.
    subject: Option<DefId>,
    /// For a `warrant_deterministic` diagnostic about the trait impl
    /// methods a call reaches through the types it is given (see
    /// [`check_reached`]), those it names: it is left out when the same
    /// function calls each of them directly, which is reported (#73). Not
    /// being `deterministic` is a fact about the callee, not something done
    /// at each call, so that diagnostic names the cause, and the same change
    /// fixes both. Effects are done at each call that reaches them, and are
    /// reported at each.
    reached: Vec<DefId>,
}

/// A call in a macro call whose diagnostic says what others from the same
/// macro call may say too: the same lint, for the same missing claims.
struct Merge {
    /// The macro call in the user's code, or, with `choice`, the call
    /// through a function value that may be one of several functions (or
    /// the expression whose implicit calls these are).
    macro_call: Span,
    /// If the others are other functions the call may run, rather than
    /// other calls the macro call makes, how the note naming them begins.
    choice: Option<&'static str>,
    /// What the call breaks: one diagnostic per macro call and value.
    key: String,
    /// The callee, for the note on the diagnostic the others merge into.
    callee: String,
    /// How the note ends, for one other callee and for several: "has effect
    /// `console` too", "have effect `console` too".
    same: [String; 2],
}

/// A call to a named callee with unknown claims, for which one long
/// diagnostic per function is enough.
struct Repeat {
    /// The callee as the diagnostic names it.
    callee: String,
    /// The diagnostic to report in place of the long one at later calls in
    /// the same function, but for the note pointing back.
    brief: ClaimDiag,
    /// For a callee that a `dylint.toml` entry can cover, the most specific
    /// key the diagnostic suggests.
    key: Option<String>,
}

/// Reports `diag` under `lint`, or, in a quiet check, records `short`,
/// unless the lint is allowed where the expression is: an `allow` in an
/// impl's body accepts what it covers, as it would if the body were checked
/// aloud.
///
/// `diag` says what is wrong (`headline`) and about the callee; what is
/// said about the function at `site` (how to assert a property it can't
/// show, or weaken a claim a call leaves unverified, and the default it has)
/// is added here, only when the diagnostic is reported, since a quiet check
/// of a helper is reported, if at all, at the calls into it (#66).
#[allow(clippy::too_many_arguments)]
fn emit(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    lint: &'static Lint,
    span: Span,
    mut diag: ClaimDiag,
    short: String,
    grouping: Grouping,
    headline: Headline,
) {
    match site.sink {
        Sink::Emit(pending) => {
            // Idempotency or determinism has to be asserted somewhere, and an
            // unknown call that leaves a property unverified has a way out
            // besides giving the callee claims; say which.
            if lint.name == WARRANT_IDEMPOTENT.name {
                diag.helps.push(assert_help(site, Property::Idempotent));
            } else if lint.name == WARRANT_DETERMINISTIC.name {
                diag.helps.push(assert_help(site, Property::Deterministic));
            } else if lint.name == WARRANT_UNVERIFIED.name {
                let checked = site.caller_claims.checked_properties();
                diag.helps.push(weaken_help(site, &checked));
            }
            diag.helps.extend(site.help.map(str::to_owned));
            // A panic a stale proof would have discharged says so (M3c).
            if let Proof::Stale(note) = site.proof
                && grouping
                    .problem
                    .as_deref()
                    .is_some_and(|problem| problem.contains("`may_panic`"))
            {
                diag.notes.push(note.to_owned());
            }
            // A caller whose claims come from a default says so, first, and
            // how to make it an exception, last.
            if let Some((note, help)) = default_context(site) {
                diag.notes.insert(0, note);
                diag.helps.push(help);
            }
            pending.borrow_mut().push(Pending {
                caller: site.caller,
                lint,
                hir_id: site.hir_id,
                span,
                diag,
                grouping,
                secondary: site.secondary,
            });
        }
        Sink::Collect(quiet) => {
            diag.helps.extend(site.help.map(str::to_owned));
            if cx.tcx.lint_level_spec_at_node(lint, site.hir_id).is_allow() {
                return;
            }
            let property = if lint.name == WARRANT_DETERMINISTIC.name {
                Some(Property::Deterministic)
            } else if lint.name == WARRANT_IDEMPOTENT.name {
                Some(Property::Idempotent)
            } else {
                None
            };
            let class = format!(
                "{}: {}",
                lint.name,
                grouping.problem.as_deref().unwrap_or_default()
            );
            // The only closure walked as a body of its own is a lazy
            // static's initialiser (#85).
            let subject = if cx.tcx.def_kind(site.caller) == DefKind::Closure {
                let item = cx.tcx.typeck_root_def_id(site.caller);
                format!("`{}`'s initialiser", fn_name(cx.tcx, item))
            } else {
                format!("`{}`", site.caller_name)
            };
            let origin = (span, format!("{subject} {short}"));
            quiet.borrow_mut().findings.push(Finding {
                span,
                short,
                lint,
                property,
                unknown: grouping.unknown,
                through: None,
                class,
                problem: grouping.problem,
                headline,
                detail: diag,
                named: grouping.repeat.map(|repeat| (repeat.callee, repeat.key)),
                origin,
            });
        }
    }
}

/// A local body with no claims of its own that a check follows into, and
/// how diagnostics say so (see [`Warrant::follow_into`]).
struct Followed<'a> {
    /// The function or closure whose body is walked.
    target: DefId,
    /// How a warning about an impl that reaches it names it ("(through
    /// `fire`)").
    name: &'a str,
    /// What the function at the site does, completing "`f` ..." before what
    /// the body does: "calls `persist`, which", "forces `CONFIG`, whose
    /// initialiser".
    does: String,
    /// Notes about the call: why the body counts as run here, if it is not
    /// called by name.
    notes: &'a [String],
    /// The note saying why the body is checked against the caller's claims.
    why: String,
}

/// Reports at `site`, a call from a function with claims to a local body
/// with none that was followed into (#66: a helper; #85: a lazy static's
/// initialiser, see [`Followed`]), `finding`, something it (or a function
/// it calls in turn) does beyond the caller's claims: under the lint it was
/// found under, in the words a call made here would get, with the chain
/// ("`connect` calls `write_frame`, which calls `std::time::Instant::now`,
/// which has effect `clock` that `connect` does not declare"), a note at
/// the place it happens, what the diagnostic there would say about the
/// callee, and what it says about the caller.
fn report_through(cx: &LateContext<'_>, site: &Site<'_>, into: &Followed<'_>, finding: &Finding) {
    let notes = into.notes;
    let does = format!("{} {}", into.does, finding.short);
    let message = headline(site, finding.headline, &does);
    let mut context = inherited_context(cx, site);
    context.notes.extend(notes.iter().cloned());
    let (origin, there) = &finding.origin;
    context.span_notes.push((*origin, format!("here {there}")));
    context
        .span_notes
        .extend(finding.detail.span_notes.iter().cloned());
    context.notes.push(into.why.clone());
    context.notes.extend(finding.detail.notes.iter().cloned());
    let repeat = finding.named.as_ref().map(|(callee, key)| Repeat {
        callee: callee.clone(),
        brief: ClaimDiag {
            message: message.clone(),
            span_notes: Vec::new(),
            notes: notes.to_vec(),
            helps: Vec::new(),
        },
        key: key.clone(),
    });
    emit(
        cx,
        site,
        finding.lint,
        site.span,
        ClaimDiag {
            message,
            span_notes: context.span_notes,
            notes: context.notes,
            helps: finding.detail.helps.clone(),
        },
        does,
        Grouping {
            merge: None,
            repeat,
            problem: finding.problem.clone(),
            unknown: finding.unknown.clone(),
            ..Grouping::default()
        },
        finding.headline,
    );
}

/// How the function at `site` holds its claims, for a `vouched` record in
/// the facts file.
fn held_at(site: &Site<'_>) -> warrant_core::facts::Held {
    use warrant_core::facts::Held;
    match (site.sink, site.inherited, site.default) {
        (Sink::Collect(_), Some(trait_fn), _) => Held::Quiet(trait_fn.name.clone()),
        (_, Some(trait_fn), _) => Held::Trait(trait_fn.name.clone()),
        (_, None, Some(_)) => Held::Default,
        _ => Held::Declared,
    }
}

/// For a check of `site`'s call that may be merged with others from the
/// same macro call: `key` says what is wrong, `same` how a note ends that
/// names the others (see [`Merge::same`]).
fn merge(site: &Site<'_>, key: String, callee: &str, same: [String; 2]) -> Grouping {
    let (span, choice) = match (site.choice, site.macro_call) {
        (Some((call, also)), _) => (Some(call), Some(also)),
        (None, macro_call) => (macro_call, None),
    };
    Grouping {
        problem: (!key.is_empty()).then(|| key.clone()),
        merge: span.map(|macro_call| Merge {
            macro_call,
            choice,
            key,
            callee: callee.to_owned(),
            same,
        }),
        repeat: None,
        unknown: None,
        subject: None,
        reached: Vec::new(),
    }
}

impl Warrant {
    /// Reports the diagnostics held for `caller`'s body, or for every
    /// function if `None`, in the order they were found, after two rules
    /// that keep one cause from filling the screen:
    ///
    /// - *One macro call, one diagnostic per problem.* Diagnostics under the
    ///   same lint about calls in the same macro call in the user's code
    ///   (`writeln!(stderr(), ..)` calls `stderr` and `Stderr::write_fmt`)
    ///   that miss the same claims (the same undeclared effects, say) become
    ///   the first of them, reported at the whole macro call, with a note
    ///   naming the other callees. Calls with unknown claims are not merged:
    ///   each needs its own claim.
    /// - *One long explanation per unknown callee.* The second and later calls
    ///   to the same unknown callee in one function are each still reported,
    ///   at their own span, but briefly, pointing back to the first. The
    ///   first report of a callee a `dylint.toml` entry can cover also says,
    ///   when other unknown callees in the function share its parent path
    ///   (`ext::Hasher::new`, `ext::Hasher::update`), that one prefix entry
    ///   covers them all.
    ///
    /// Before both, a `warrant_deterministic` diagnostic about the impl
    /// methods a call reaches through the types it is given
    /// (`name.hash(&mut hasher)` may call `DefaultHasher`'s `finish`) is left
    /// out when the function also calls each of them directly and that call
    /// is reported (`hasher.finish()`): one cause, reported once, where it
    /// is plainest (#73). See [`Grouping::reached`].
    ///
    /// Diagnostics the lint is allowed or expected at are reported as they
    /// are, so `allow` and `expect` behave as before, and take no part in
    /// these rules.
    fn flush(&self, cx: &LateContext<'_>, caller: Option<DefId>) {
        let Sink::Emit(pending) = &self.out else {
            unreachable!("the lint pass reports what it finds");
        };
        let (mine, rest): (Vec<Pending>, Vec<Pending>) = pending
            .take()
            .into_iter()
            .partition(|p| caller.is_none_or(|caller| p.caller == caller));
        *pending.borrow_mut() = rest;
        let tcx = cx.tcx;
        let quiet = |p: &Pending| {
            let level = tcx.lint_level_spec_at_node(p.lint, p.hir_id);
            level.is_allow() || level.is_expect()
        };
        // Whatever the rules below make of them, findings the lint is
        // allowed or expected at, or reports as warnings, go on their
        // function's line.
        for p in &mine {
            self.note_silenced(tcx, p.caller, p.lint, p.hir_id);
        }

        // A dropped value's effect that a call in the same function is
        // already reported for is fixed with it.
        let primary: Vec<(DefId, &str, String)> = mine
            .iter()
            .filter(|p| !p.secondary && !quiet(p))
            .filter_map(|p| Some((p.caller, p.lint.name, p.grouping.problem.clone()?)))
            .collect();
        let mine: Vec<Pending> = mine
            .into_iter()
            .filter(|p| {
                !p.secondary
                    || p.grouping.problem.as_ref().is_none_or(|problem| {
                        !primary.iter().any(|(caller, lint, other)| {
                            *caller == p.caller && *lint == p.lint.name && other == problem
                        })
                    })
            })
            .collect();

        // An impl that is not `deterministic`, reached through generic code
        // and also called directly, reported there, is told once, at the
        // direct call.
        let direct: Vec<(DefId, &str, DefId)> = mine
            .iter()
            .filter(|p| !quiet(p))
            .filter_map(|p| Some((p.caller, p.lint.name, p.grouping.subject?)))
            .collect();
        let mine: Vec<Pending> = mine
            .into_iter()
            .filter(|p| {
                p.grouping.reached.is_empty()
                    || !p.grouping.reached.iter().all(|impl_fn| {
                        direct.iter().any(|(caller, lint, subject)| {
                            *caller == p.caller && *lint == p.lint.name && subject == impl_fn
                        })
                    })
            })
            .collect();

        // Merge diagnostics from one macro call. `merged[i]` lists the
        // callees merged into `kept[i]`, in order.
        let mut kept: Vec<Pending> = Vec::new();
        let mut merged: Vec<Vec<String>> = Vec::new();
        for p in mine {
            let into = match &p.grouping.merge {
                Some(m) if !quiet(&p) => kept.iter().position(|k| {
                    k.caller == p.caller
                        && k.lint.name == p.lint.name
                        && !quiet(k)
                        && k.grouping.merge.as_ref().is_some_and(|km| {
                            km.macro_call == m.macro_call
                                && km.choice == m.choice
                                && km.key == m.key
                        })
                }),
                _ => None,
            };
            match into {
                Some(i) => merged[i].push(p.grouping.merge.expect("checked above").callee),
                None => {
                    kept.push(p);
                    merged.push(Vec::new());
                }
            }
        }
        for (p, others) in kept.iter_mut().zip(&merged) {
            let (Some(m), false) = (&p.grouping.merge, others.is_empty()) else {
                continue;
            };
            p.span = m.macro_call;
            let same = &m.same[usize::from(others.len() > 1)];
            let also = m.choice.unwrap_or("this macro call also calls");
            p.diag.notes.push(format!(
                "{also} {}, which {same}",
                join_list(count_names(others))
            ));
        }

        // Shorten repeated reports of the same unknown callee; note where a
        // prefix entry would cover several.
        let mut firsts: Vec<(DefId, String, usize)> = Vec::new();
        for i in 0..kept.len() {
            if quiet(&kept[i]) {
                continue;
            }
            let Some(repeat) = &kept[i].grouping.repeat else {
                continue;
            };
            let caller = kept[i].caller;
            if firsts
                .iter()
                .any(|(c, callee, _)| *c == caller && *callee == repeat.callee)
            {
                let mut brief = repeat.brief.clone();
                brief.notes.push(format!(
                    "see the first report of `{}` in `{}` for how to declare it",
                    repeat.callee,
                    fn_name(tcx, caller)
                ));
                kept[i].diag = brief;
            } else {
                firsts.push((caller, repeat.callee.clone(), i));
            }
        }
        let mut covered: Vec<usize> = Vec::new();
        for (n, &(caller, _, i)) in firsts.iter().enumerate() {
            if covered.contains(&n) {
                continue;
            }
            let Some(parent) = prefix_of(&kept[i]) else {
                continue;
            };
            let others: Vec<usize> = (n + 1..firsts.len())
                .filter(|&m| firsts[m].0 == caller && prefix_of(&kept[firsts[m].2]) == Some(parent))
                .collect();
            if others.is_empty() {
                continue;
            }
            covered.extend(&others);
            let keys = join_names(others.iter().filter_map(|&m| key_of(&kept[firsts[m].2])));
            let help = format!(
                "`{}` also calls {keys} with no claims; if one claim fits all of them, one entry \
                 covers everything under `{parent}`:\n[warrant_lint.claims]\n\
                 \"{parent}::*\" = \"...\"",
                fn_name(tcx, caller)
            );
            let helps = &mut kept[i].diag.helps;
            helps.insert(1.min(helps.len()), help);
        }

        for p in kept {
            tcx.emit_node_span_lint(p.lint, p.hir_id, p.span, p.diag);
        }
    }
}

impl Warrant {
    /// Notes, for the line of `site`'s caller in the claims snapshot, that
    /// its claims hold apart from `params`, its own parameters (#36). Not in
    /// a quiet check, whose function has no line.
    fn note_apart_from(&self, site: &Site<'_>, params: &[OwnParam<'_>]) {
        if params.is_empty() || !matches!(site.sink, Sink::Emit(_)) {
            return;
        }
        let mut noted = self.noted.borrow_mut();
        let noted = noted.entry(site.caller).or_default();
        for param in params {
            noted.apart_from.insert(param.index, param.name.to_string());
        }
    }

    /// Notes, for the line of `caller` in the claims snapshot, a finding of
    /// `lint` against its claims at `hir_id` that passes the build: one not
    /// reported because the lint is allowed or expected there (#41), or
    /// reported as a warning (warn or force-warn, #61), by an attribute on
    /// the function, on anything around `hir_id` in it, on its module or
    /// crate, by the command line, or by the lint's default level
    /// (`warrant_unknown_callee`'s is warn). The level is rustc's at that
    /// node, after `warnings` and `--cap-lints`, so `-D warnings` makes it
    /// deny, which fails the build and needs no mark; and the note does not
    /// depend on the order findings are made in.
    fn note_silenced(&self, tcx: TyCtxt<'_>, caller: DefId, lint: &'static Lint, hir_id: HirId) {
        let level = tcx.lint_level_spec_at_node(lint, hir_id).level();
        let mut noted = self.noted.borrow_mut();
        let list = match level {
            rustc_lint::Level::Allow => &mut noted.entry(caller).or_default().allowed,
            rustc_lint::Level::Expect => &mut noted.entry(caller).or_default().expected,
            rustc_lint::Level::Warn | rustc_lint::Level::ForceWarn => {
                &mut noted.entry(caller).or_default().warned
            }
            rustc_lint::Level::Deny | rustc_lint::Level::Forbid => return,
        };
        list.insert(lint.name_lower());
    }
}

/// The most specific `dylint.toml` key for `p`'s unknown callee, if an
/// entry can cover it.
fn key_of(p: &Pending) -> Option<&str> {
    p.grouping.repeat.as_ref()?.key.as_deref()
}

/// The path a prefix entry for `p`'s unknown callee would cover: its key's
/// parent (`ext::Hasher` for `ext::Hasher::update`).
fn prefix_of(p: &Pending) -> Option<&str> {
    Some(key_of(p)?.rsplit_once("::")?.0)
}

/// `names` quoted, without repeats, in order, each repeated one with how
/// many times it occurs: "`save` (2 calls)".
fn count_names(names: &[String]) -> Vec<String> {
    let mut counted: Vec<(&str, usize)> = Vec::new();
    for name in names {
        match counted.iter_mut().find(|(n, _)| n == name) {
            Some((_, count)) => *count += 1,
            None => counted.push((name, 1)),
        }
    }
    counted
        .into_iter()
        .map(|(name, count)| match count {
            1 => format!("`{name}`"),
            _ => format!("`{name}` ({count} calls)"),
        })
        .collect()
}

/// Visits every expression in a body, closures, `async` blocks and inline
/// `const { }` blocks included: the bodies rustc type-checks together with
/// it, whose types are in the same typeck results.
///
/// The other bodies nested in it are left out (#24): an anonymous constant
/// (an array length, `[u8; 2]` in a type or `[x; 4]` in a repeat
/// expression, a const generic argument, an enum discriminant) is
/// type-checked on its own, so looking up its expressions' types in the
/// enclosing function's results finds nothing and rustc panics; nested
/// items are not visited at all. They are evaluated at compile time, and
/// the lint pass visits them with their own results, as bodies of their
/// own that no claim governs.
struct BodyWalker<'tcx, F> {
    tcx: TyCtxt<'tcx>,
    visit: F,
}

impl<'tcx, F: FnMut(&'tcx Expr<'tcx>)> Visitor<'tcx> for BodyWalker<'tcx, F> {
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

/// The walk [`Warrant::note_crate`] makes before any body is checked: every
/// path and every expression of the crate, nested items and bodies
/// included, as the lint pass visits them, with the type information and
/// parameter environment of the body each is in.
struct Noter<'a, 'tcx> {
    warrant: &'a Warrant,
    base: &'a LateContext<'tcx>,
    /// The body being walked, if any, as the lint pass would see it.
    body: Option<LateContext<'tcx>>,
}

impl<'tcx> Visitor<'tcx> for Noter<'_, 'tcx> {
    type NestedFilter = rustc_middle::hir::nested_filter::All;

    fn maybe_tcx(&mut self) -> TyCtxt<'tcx> {
        self.base.tcx
    }

    fn visit_nested_body(&mut self, id: rustc_hir::BodyId) {
        let tcx = self.base.tcx;
        let owner = tcx.hir_body_owner_def_id(id);
        let hir_id = tcx.local_def_id_to_hir_id(owner);
        // The lint pass's parameter environment is its item's: a closure
        // or a constant in it is no item of its own.
        let item = hir_id.owner.def_id;
        let inner = LateContext {
            tcx,
            enclosing_body: Some(id),
            typeck_results: Some(tcx.typeck_body(id)),
            param_env: tcx.param_env(item),
            effective_visibilities: self.base.effective_visibilities,
            last_node_with_lint_attrs: hir_id,
            generics: None,
            only_module: false,
        };
        let outer = self.body.replace(inner);
        intravisit::walk_body(self, tcx.hir_body(id));
        self.body = outer;
    }

    fn visit_path(&mut self, path: &rustc_hir::Path<'tcx>, hir_id: HirId) {
        let cx = self.body.as_ref().unwrap_or(self.base);
        self.warrant.reach.note_path(cx, path, hir_id);
        intravisit::walk_path(self, path);
    }

    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        if let Some(cx) = &self.body
            && let Some(body) = cx.enclosing_body
        {
            let tcx = cx.tcx;
            let owner = tcx.hir_body_owner_def_id(body).to_def_id();
            let caller = tcx.typeck_root_def_id(owner);
            self.warrant.note_edges(cx, expr, caller);
            self.warrant.reach.note_expr(cx, expr, caller, &|def_id| {
                self.warrant.in_workspace(cx, def_id)
            });
        }
        intravisit::walk_expr(self, expr);
    }
}

/// A called function and what is known about it.
#[derive(Clone)]
struct Callee<'a> {
    /// The function whose claims these are: the function called, or the impl
    /// method a trait method call resolves to if that has claims of its own,
    /// or does more than a table entry for the trait method assumes.
    def_id: DefId,
    /// How diagnostics name it: its path, or the table key that matched.
    name: String,
    claims: Option<(Cow<'a, Claims>, Source<'a>)>,
    /// For an unknown foreign function, the table keys that would cover it.
    keys: Vec<String>,
    /// For a trait method call whose impl is known here, that impl method,
    /// when its claims were not used.
    impl_fn: Option<DefId>,
    /// For a local impl method without a `#[warrant]` that does more than
    /// the table's entry for its trait method assumes, so its claims are
    /// unknown: that trait method, with the entry, and whether everything
    /// the impl was found to do beyond it is a call whose claims are
    /// unknown, so that it only may do more (#54).
    exceeds_default: Option<(Box<Callee<'a>>, bool)>,
    /// For a hand-written local function with no `#[warrant]`, a table
    /// entry that matches its path but does not apply to it: table entries
    /// cover code the user can't annotate.
    hand_written_entry: Option<&'a Entry<Origin>>,
    /// For a call of an I/O trait method on a concrete type from another
    /// crate that has no table entry and wraps no other stream: the trait
    /// method's entry, which describes it apart from the stream.
    unlisted_stream: Option<&'a Entry<Origin>>,
    /// The built-in table's reason for leaving out on purpose what the
    /// diagnostic would otherwise offer a `dylint.toml` line for (#71): for
    /// a callee with a table entry, the `deterministic` it lacks; for one
    /// with none, the entry itself. See [`Config::withheld`].
    withheld: Option<&'a str>,
}

/// Where a callee's claims come from.
#[derive(Clone)]
enum Source<'a> {
    /// Its own `#[warrant(...)]` attribute.
    Marker,
    /// No `#[warrant]` of its own, but a default from `[warrant_lint.default]`
    /// covers it, and it is treated as declaring that (#23).
    Covered(&'a Entry<Origin>),
    /// A claims-table entry, or, for a trait method on a type that neither
    /// key names exactly, the type's entry and the trait's, combined
    /// (`Table::lookup_method`).
    Table(Vec<&'a Entry<Origin>>),
    /// For a local impl method with no `#[warrant]` that keeps to every
    /// claim the table gives this trait method except a property
    /// (`deterministic`, say): the table's claims less that property.
    /// The second field says why (it gets no warning when all it misses is
    /// a property), completing "it ...".
    Default(Box<Callee<'a>>, Option<String>),
    /// The destructors a dropped value's drop glue runs, combined: the notes
    /// say where each one's claims come from (see
    /// [`Warrant::check_drop_glue`]).
    Glue(Context),
}

impl Callee<'_> {
    /// The kinds of panic behind a `may_panic` in its claims (#120): those
    /// of the implicit panics' table for an entry of it, and otherwise one
    /// that is always charged. None if they don't have the effect.
    fn panics(&self) -> Panics {
        match &self.claims {
            Some((claims, _)) if !claims.effects.contains(&Effect::MayPanic) => Panics::NONE,
            Some((_, Source::Table(entries))) => entry_panics(entries),
            Some((_, Source::Default(trait_fn, _))) => trait_fn.panics(),
            _ => Panics::ALWAYS,
        }
    }
}

/// The kinds of panic behind the `may_panic` in the claims `entries` combine
/// to (see [`Callee::panics`]).
fn entry_panics(entries: &[&Entry<Origin>]) -> Panics {
    entries
        .iter()
        .filter(|entry| entry.claims.effects.contains(&Effect::MayPanic))
        .map(|entry| match entry.source {
            Origin::ImplicitPanics => Panics::of_entry(entry.pattern.as_str()),
            _ => Panics::ALWAYS,
        })
        .fold(Panics::NONE, |all, panics| all | panics)
}

/// What a call to a function proven only under its `requires` is charged
/// (see [`Warrant::requires`]).
struct RequiresCallee {
    /// The kinds of panic charged, of those its proof discharged.
    charged: Panics,
    /// The note that says so.
    note: String,
}

/// What the quiet check of a local impl method with no `#[warrant]` against
/// the table's entry for its trait method found.
struct TableDefault<'a> {
    /// The trait method, with the table's claims.
    trait_fn: Callee<'a>,
    /// What the impl's body does beyond them; no findings if it keeps to
    /// them.
    quiet: Rc<Quiet>,
}

impl TableDefault<'_> {
    /// Whether the impl keeps to the table's claims.
    fn keeps(&self) -> bool {
        self.quiet.findings.is_empty()
    }

    /// Whether everything the impl's body does beyond the table's claims is
    /// a call whose claims are unknown, so that it may yet keep to them
    /// (#54).
    fn may_keep(&self) -> bool {
        !self.keeps() && self.quiet.findings.iter().all(|f| f.unknown.is_some())
    }

    /// For an impl that misses only a property, and so has no warning on
    /// it, what its first call that misses it does, completing "it ...".
    fn shortfall(&self) -> Option<String> {
        self.claims()?;
        self.quiet
            .findings
            .first()
            .map(|finding| finding.short.clone())
    }

    /// The claims calls that resolve to the impl are checked against: the
    /// table's, less every property the body does not keep (`deterministic`
    /// when it calls something that is not). `None`, unknown, if it has an
    /// effect the table's claims don't, or calls something unknown.
    fn claims(&self) -> Option<Claims> {
        let (table, _) = self.trait_fn.claims.as_ref()?;
        let mut claims = table.without_assertions();
        for finding in &self.quiet.findings {
            claims.properties.remove(&finding.property?);
        }
        Some(claims)
    }
}

/// What the calls with unknown claims among `findings` call, for a warning
/// that names them: "`ext::send`", "`ext::send` (through `halt`)", the
/// first three, then "and others".
fn unknown_callees(findings: &[Finding]) -> String {
    const SHOWN: usize = 3;
    let mut names: Vec<String> = Vec::new();
    for finding in findings {
        let Some(unknown) = &finding.unknown else {
            continue;
        };
        let name = match &finding.through {
            Some(helper) => format!("{unknown} (through `{helper}`)"),
            None => unknown.clone(),
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.len() > SHOWN {
        names.truncate(SHOWN);
        names.push("others".into());
    }
    join_list(names)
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

/// A trait impl method a call or conversion may reach through a type it is
/// given, which claims more than the table's entry for its trait method.
#[derive(Clone)]
struct Reached {
    impl_fn: DefId,
    /// The impl method's path.
    name: String,
    /// The type whose impl it is, as given to the callee.
    ty: String,
    /// The trait method it implements, as the table names it.
    trait_fn: String,
    /// The table's claims for the trait method, and the note citing them.
    table_claims: Claims,
    table_note: String,
    /// The impl method's claims: its own, or, for one with none that only
    /// misses a property of the table's, the table's less that property.
    /// `None` if it has none and does more than the table's, so what it
    /// does is unknown.
    claims: Option<Claims>,
    /// The kinds of panic behind a `may_panic` in `claims` (#120).
    panics: Panics,
    /// Where `claims` come from.
    kind: ReachedKind,
}

/// Where the claims of a trait impl method a call reaches come from.
#[derive(Clone)]
enum ReachedKind {
    /// Its own `#[warrant]`.
    Declared,
    /// A default from `[warrant_lint.default]` that covers it.
    Covered,
    /// None: it is local, and was checked quietly against the table's entry
    /// for its trait method.
    /// `why`, for an impl that falls short only of a property (and so has
    /// no warning on it), says why, completing "it ..."; others have a
    /// warning on them that says so. `may` is set when everything it was
    /// found to do beyond the entry is a call whose claims are unknown, so
    /// that it only may do more (#54).
    Quiet { why: Option<String>, may: bool },
    /// None: it is in another crate, and the table has entries for its type
    /// under this key (`std::fs::File::read`), combined with the trait's.
    /// `withheld` is the built-in table's reason for leaving out the
    /// `deterministic` it lacks on purpose, if it gives one (#71).
    Table {
        key: String,
        withheld: Option<String>,
    },
    /// None: it is an I/O impl in another crate that is not a wrapper, and
    /// the table has no entry for its type under this key, so what it does
    /// with the stream is unknown.
    Unlisted { key: String },
    /// None: it is in another crate, and the built-in table leaves it out
    /// on purpose under this key, for this reason (#78: an impl key such as
    /// `<std::process::Stdio as std::convert::From<std::io::PipeWriter>>::from`,
    /// or a pipe's end as a stream), so what it does is unknown.
    Withheld { key: String, reason: String },
}

/// How a function reaches trait impls it does not call by name.
enum Through<'a> {
    /// It calls this generic function with a type that has them; the first
    /// field says how ("calls", or for an implicit call, `Site::calls`).
    Call(&'a str, &'a str),
    /// It converts `source` to `target`, a `dyn Trait`, whose methods run
    /// them.
    Dyn { source: String, target: String },
}

impl Through<'_> {
    /// What the function does, completing "`f` ...": "calls `count`, which
    /// may call `<Stream as Iterator>::next`".
    fn phrase(&self, reached: &[&Reached]) -> String {
        self.phrase_names(&join_names(
            reached.iter().map(|reached| reached.name.as_str()),
        ))
    }

    /// [`Self::phrase`] for impls already named and joined.
    fn phrase_names(&self, names: &str) -> String {
        match self {
            Through::Call(calls, via) => format!("{calls} `{via}`, which may call {names}"),
            Through::Dyn { source, target } => {
                format!("converts `{source}` to `{target}`, so calls through it may run {names}")
            }
        }
    }

    /// Why `reached` counts against this call or conversion.
    fn note(&self, reached: &Reached, has: &str) -> String {
        let Reached {
            name, ty, trait_fn, ..
        } = reached;
        match self {
            Through::Call(_, via) => format!(
                "`{ty}` is passed to `{via}`, whose claims hold for implementations of \
                 `{trait_fn}` that keep to the table's; `{name}` {has}"
            ),
            Through::Dyn { target, .. } => format!(
                "calls through `{target}` are checked against the table's claims for \
                 `{trait_fn}`; `{name}` {has}"
            ),
        }
    }
}

/// "`a`", "`a` and `b`", "`a`, `b` and `c`".
fn join_names<'s>(names: impl Iterator<Item = &'s str>) -> String {
    join_list(names.map(|name| format!("`{name}`")).collect())
}

/// "a", "a and b", "a, b and c".
fn join_list(names: Vec<String>) -> String {
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => names.concat(),
    }
}

/// Reports what a call or conversion `through` brings in from trait impls
/// it reaches beyond `baseline`, the claims it was already checked against:
/// the callee's, or for a conversion to `dyn`, the table's for the trait
/// methods. Each kind of problem is one diagnostic, naming every impl that
/// causes it. An impl with no claim that does more than the table makes the
/// call unknown.
fn check_reached(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    through: &Through<'_>,
    baseline: &Claims,
    reached: &[Reached],
) {
    if reached.is_empty() {
        return;
    }
    let caller = site.caller_name;
    let known: Vec<(&Reached, &Claims)> = reached
        .iter()
        .filter_map(|reached| Some((reached, reached.claims.as_ref()?)))
        .collect();
    let combined = known
        .iter()
        .fold(baseline.clone(), |claims, (_, more)| claims.meet(more));
    // A panic in the callee's own claims was discharged at the call, and one
    // in a trait method's, for a conversion, is charged where it is called:
    // here only what the impls add counts.
    let panics = if baseline.effects.contains(&Effect::MayPanic) {
        Panics::NONE
    } else {
        known
            .iter()
            .fold(Panics::NONE, |panics, (reached, _)| panics | reached.panics)
    };
    let before = site.excess(baseline, Panics::NONE);
    let after = site.excess(&combined, panics);
    let effects: Vec<Effect> = after
        .effects
        .iter()
        .copied()
        .filter(|effect| !before.effects.contains(effect))
        .collect();
    let hazards: Vec<Effect> = after
        .retry_hazards
        .iter()
        .copied()
        .filter(|effect| !before.retry_hazards.contains(effect))
        .collect();
    let nondeterministic = after.nondeterministic && !before.nondeterministic;

    // The notes common to one diagnostic about the impls `by`.
    let context_for = |by: &[&Reached]| {
        let mut context = inherited_context(cx, site);
        for reached in by {
            let has = reached_has(cx, reached);
            if matches!(reached.kind, ReachedKind::Declared) {
                context.span_notes.push((
                    report_span(cx, cx.tcx.def_span(reached.impl_fn)),
                    format!("`{}` is declared here", reached.name),
                ));
            }
            context.notes.push(through.note(reached, &has));
            if !context.notes.contains(&reached.table_note) {
                context.notes.push(reached.table_note.clone());
            }
        }
        context
    };
    let has = |by: &[&Reached]| if by.len() == 1 { "has" } else { "have" };
    let is = |by: &[&Reached]| if by.len() == 1 { "is" } else { "are" };

    if !effects.is_empty() {
        let by: Vec<&Reached> = known
            .iter()
            .filter(|(_, claims)| effects.iter().any(|e| claims.effects.contains(e)))
            .map(|(reached, _)| *reached)
            .collect();
        let context = context_for(&by);
        let phrase = through.phrase(&by);
        let list = list_effects(&effects);
        let has = has(&by);
        let strict = strict_property(site.caller_claims, &effects);
        let mut notes = context.notes;
        if strict == Some(Property::Deterministic) {
            notes.push(DETERMINISTIC_ALLOWS_NO_EFFECTS.into());
        }
        let kind = strict.map_or(Headline::Lacks, Headline::Breaks);
        let does = format!("{phrase}, which {has} {list}");
        emit(
            cx,
            site,
            WARRANT_EFFECTS,
            site.span,
            ClaimDiag {
                message: headline(site, kind, &does),
                span_notes: context.span_notes,
                notes,
                helps: Vec::new(),
            },
            does,
            Grouping {
                problem: Some(list.clone()),
                ..Grouping::default()
            },
            kind,
        );
    }
    if !hazards.is_empty() {
        let by: Vec<&Reached> = known
            .iter()
            .filter(|(_, claims)| claims.retry_hazards().iter().any(|e| hazards.contains(e)))
            .map(|(reached, _)| *reached)
            .collect();
        let context = context_for(&by);
        let phrase = through.phrase(&by);
        let is = is(&by);
        let mut notes = context.notes;
        for (reached, claims) in known
            .iter()
            .filter(|(r, _)| by.iter().any(|b| b.impl_fn == r.impl_fn))
        {
            let hazards = claims.retry_hazards();
            notes.push(format!(
                "`{}` has {} and is not declared `idempotent`, so a retry may repeat {}",
                reached.name,
                list_effects(&hazards),
                pronoun(&hazards)
            ));
        }
        emit(
            cx,
            site,
            WARRANT_IDEMPOTENT,
            site.span,
            ClaimDiag {
                message: format!(
                    "`{caller}` {} but {phrase}, which {is} not",
                    caller_is(site, "idempotent")
                ),
                span_notes: context.span_notes,
                notes,
                helps: Vec::new(),
            },
            format!("{phrase}, which {is} not `idempotent`"),
            Grouping {
                problem: Some(list_effects(&hazards)),
                ..Grouping::default()
            },
            Headline::Breaks(Property::Idempotent),
        );
    }
    if nondeterministic {
        let by: Vec<&Reached> = known
            .iter()
            .filter(|(_, claims)| !claims.is_deterministic())
            .map(|(reached, _)| *reached)
            .collect();
        let context = context_for(&by);
        let phrase = through.phrase(&by);
        let is = is(&by);
        let mut notes = context.notes;
        for reached in &by {
            notes.push(format!(
                "`{}` is not declared `deterministic`, so it may give different results on \
                 different runs or machines",
                reached.name
            ));
        }
        let helps: Vec<String> = by
            .iter()
            .map(|reached| {
                let name = &reached.name;
                if let ReachedKind::Table {
                    key,
                    withheld: Some(reason),
                } = &reached.kind
                {
                    withheld_help(key, reason)
                } else if let ReachedKind::Table { key, .. } = &reached.kind {
                    let mut claims = reached.claims.clone().unwrap_or_default();
                    claims.properties.insert(Property::Deterministic);
                    format!(
                        "if `{key}` really is deterministic, say so in `dylint.toml`:\n\
                         [warrant_lint.claims]\n\"{key}\" = \"{claims}\""
                    )
                } else if matches!(reached.kind, ReachedKind::Covered) {
                    format!(
                        "if `{name}` always gives the same result for the same arguments, give it \
                         its own `#[warrant(...)]` claim that says `deterministic`"
                    )
                } else if matches!(reached.kind, ReachedKind::Declared) {
                    format!(
                        "if `{name}` always gives the same result for the same arguments, \
                         declare it `deterministic` (or `assert(deterministic)` if what it calls \
                         can't show it)"
                    )
                } else if is_derived(cx.tcx, reached.impl_fn) {
                    format!(
                        "`{name}` is derived, so it can't carry a claim; if it should be \
                         deterministic, implement the trait by hand with a `#[warrant(...)]` \
                         claim saying so"
                    )
                } else {
                    format!(
                        "if `{name}` always gives the same result for the same arguments, give it \
                         a `#[warrant(...)]` claim that says `deterministic`"
                    )
                }
            })
            .collect();
        emit(
            cx,
            site,
            WARRANT_DETERMINISTIC,
            site.span,
            ClaimDiag {
                message: format!(
                    "`{caller}` {} but {phrase}, which {is} not",
                    caller_is(site, "deterministic")
                ),
                span_notes: context.span_notes,
                notes,
                helps,
            },
            format!("{phrase}, which {is} not `deterministic`"),
            Grouping {
                reached: by.iter().map(|reached| reached.impl_fn).collect(),
                ..Grouping::default()
            },
            Headline::Breaks(Property::Deterministic),
        );
    }

    let unlisted: Vec<(&Reached, &str)> = reached
        .iter()
        .filter_map(|r| match &r.kind {
            ReachedKind::Unlisted { key } if r.claims.is_none() => Some((r, key.as_str())),
            _ => None,
        })
        .collect();
    if !unlisted.is_empty() {
        let by: Vec<&Reached> = unlisted.iter().map(|(reached, _)| *reached).collect();
        let context = context_for(&by);
        let mut help = String::from(
            "if you know what it does with the stream, declare it in `dylint.toml`, written as in \
             `#[warrant(...)]`:\n[warrant_lint.claims]",
        );
        for (_, key) in &unlisted {
            let prefix = key.rsplit_once("::").map_or(*key, |(ty, _)| ty);
            help.push_str(&format!("\n\"{prefix}::*\" = \"...\""));
        }
        report_unknown_call(
            cx,
            site,
            site.span,
            context,
            UnknownCall {
                what: format!(
                    "{}, which {} no table entry for {} type, so what {} with the stream is unknown",
                    through.phrase(&by),
                    has(&by),
                    if by.len() == 1 { "its" } else { "their" },
                    if by.len() == 1 { "it does" } else { "they do" },
                ),
                notes: vec![
                    "the table's entries for `std::io::Read`, `Write`, `BufRead` and `Seek` \
                     describe each method apart from the stream; a type that reads or writes \
                     something itself needs an entry saying what"
                        .into(),
                ],
                help,
                callee: join_names(by.iter().map(|reached| reached.name.as_str())),
            },
            None,
        );
    }

    // Left out of the built-in table on purpose (#78): the reason, and no
    // line to add.
    let withheld: Vec<(&Reached, &str, &str)> = reached
        .iter()
        .filter_map(|r| match &r.kind {
            ReachedKind::Withheld { key, reason } if r.claims.is_none() => {
                Some((r, key.as_str(), reason.as_str()))
            }
            _ => None,
        })
        .collect();
    if !withheld.is_empty() {
        let by: Vec<&Reached> = withheld.iter().map(|(reached, _, _)| *reached).collect();
        let context = context_for(&by);
        let help = withheld
            .iter()
            .map(|(_, key, reason)| {
                format!(
                    "the built-in table leaves `{key}` out on purpose, so its claims stay \
                     unknown: {reason}"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        report_unknown_call(
            cx,
            site,
            site.span,
            context,
            UnknownCall {
                what: format!(
                    "{}, which the built-in table leaves out on purpose, so what {} is unknown",
                    through.phrase(&by),
                    if by.len() == 1 { "it does" } else { "they do" },
                ),
                notes: Vec::new(),
                help,
                callee: join_names(by.iter().map(|reached| reached.name.as_str())),
            },
            None,
        );
    }

    let unknown: Vec<&Reached> = reached
        .iter()
        .filter(|r| {
            r.claims.is_none()
                && !matches!(
                    r.kind,
                    ReachedKind::Unlisted { .. } | ReachedKind::Withheld { .. }
                )
        })
        .collect();
    if let Some(first) = unknown.first() {
        let context = context_for(&unknown);
        let may = unknown
            .iter()
            .all(|reached| matches!(reached.kind, ReachedKind::Quiet { may: true, .. }));
        let does = match (may, unknown.len() == 1) {
            (true, _) => "may do",
            (false, true) => "does",
            (false, false) => "do",
        };
        let trait_fns = join_names(unknown.iter().map(|reached| reached.trait_fn.as_str()));
        let help = if unknown.len() == 1 {
            impl_claim_help(cx, site, first.impl_fn, &first.name)
        } else {
            format!(
                "add a `#[warrant(...)]` claim saying what it does to each of {}, or implement \
                 the derived ones by hand with one",
                join_names(unknown.iter().map(|reached| reached.name.as_str()))
            )
        };
        report_unknown_call(
            cx,
            site,
            site.span,
            context,
            UnknownCall {
                what: format!(
                    "{}, which {} no `#[warrant]` claim and {does} more than the claims the \
                     table gives {trait_fns}",
                    through.phrase(&unknown),
                    has(&unknown)
                ),
                notes: Vec::new(),
                help,
                callee: join_names(unknown.iter().map(|reached| reached.name.as_str())),
            },
            None,
        );
    }
}

/// What `reached` is, completing "`name` ...": "declares `effects(fs)`".
fn reached_has(cx: &LateContext<'_>, reached: &Reached) -> String {
    match (&reached.claims, &reached.kind) {
        (Some(claims), ReachedKind::Covered) => {
            format!("has `{claims}` from a default, with no `#[warrant]` of its own")
        }
        (Some(claims), ReachedKind::Declared) => format!("declares `{claims}`"),
        (Some(claims), ReachedKind::Table { key, .. }) if *key == reached.name => {
            format!("has `{claims}` from the table")
        }
        (Some(claims), ReachedKind::Table { key, .. }) => {
            format!("has `{claims}` from the table, under `{key}`")
        }
        (Some(claims), ReachedKind::Quiet { why: Some(why), .. }) => {
            if is_derived(cx.tcx, reached.impl_fn) {
                format!("is derived and keeps only to `{claims}` (it {why})")
            } else {
                format!("has no `#[warrant]` claim and keeps only to `{claims}` (it {why})")
            }
        }
        (Some(claims), _) => format!(
            "has no `#[warrant]` claim and keeps only to `{claims}` (see the warning on it)"
        ),
        (None, ReachedKind::Unlisted { key }) => format!(
            "has no table entry for its type (`{key}`), so what it does with the stream is \
             unknown"
        ),
        (None, ReachedKind::Withheld { key, .. }) if *key == reached.name => {
            "is left out of the built-in table on purpose, so what it does is unknown".into()
        }
        (None, ReachedKind::Withheld { key, .. }) => format!(
            "is left out of the built-in table on purpose (`{key}`), so what it does is unknown"
        ),
        (None, ReachedKind::Quiet { may: true, .. }) => {
            "has no `#[warrant]` claim and may do more (see the warning on it)".into()
        }
        (None, _) => "has no `#[warrant]` claim and does more (see the warning on it)".into(),
    }
}

/// The table keys of the methods that force a lazy value (#85): the first
/// force runs its initialiser, and once that has panicked every later force
/// panics too. None has an entry; where the lint sees the initialiser, it
/// checks that instead (see [`lazy_static`]), and elsewhere each is unknown,
/// with a reason in `[warrant_lint.withheld]`.
const LAZY_FORCES: [&str; 8] = [
    "std::cell::LazyCell::deref",
    "std::cell::LazyCell::deref_mut",
    "std::cell::LazyCell::force",
    "std::cell::LazyCell::force_mut",
    "std::sync::LazyLock::deref",
    "std::sync::LazyLock::deref_mut",
    "std::sync::LazyLock::force",
    "std::sync::LazyLock::force_mut",
];

/// A lazy value whose initialiser the lint sees (#85): a `static` or
/// `const` item of this crate whose value is written `LazyLock::new(f)` or
/// `LazyCell::new(f)`, with `f` a closure or a function named by path.
struct LazyStatic<'tcx> {
    /// The `static` or `const` item.
    item: DefId,
    /// The constructor's path, `std::sync::LazyLock::new` or
    /// `std::cell::LazyCell::new`.
    new: String,
    init: Initialiser<'tcx>,
}

/// What a lazy static is initialised with.
enum Initialiser<'tcx> {
    /// A closure, written in the item's value.
    Closure(DefId),
    /// A function, named by path, with the generic arguments it is named
    /// with.
    Fn(DefId, GenericArgsRef<'tcx>),
}

/// For a call keyed `key` (a callee's name) that forces a lazy value (see
/// [`LAZY_FORCES`]),
/// where `forced` is the expression for that value (or a reference to it),
/// the lazy static it names, if the lint sees its initialiser (see
/// [`LazyStatic`]). `ty`, for an implicit `Deref`, is the type
/// dereferenced, which must be the static's own (not a pointer it holds).
/// `None` for anything else: a lazy value passed by reference, a field, a
/// local variable, another crate's static, or one made some other way,
/// which stay unknown.
fn lazy_static<'tcx>(
    cx: &LateContext<'tcx>,
    key: &str,
    forced: &'tcx Expr<'tcx>,
    ty: Option<Ty<'tcx>>,
) -> Option<LazyStatic<'tcx>> {
    if !LAZY_FORCES.contains(&key) {
        return None;
    }
    let mut inner = forced;
    while let ExprKind::AddrOf(_, _, operand) = inner.kind {
        inner = operand;
    }
    let ExprKind::Path(ref qpath) = inner.kind else {
        return None;
    };
    let Res::Def(DefKind::Static { .. } | DefKind::Const, item) = cx.qpath_res(qpath, inner.hir_id)
    else {
        return None;
    };
    let local = item.as_local()?;
    if ty.is_some_and(|ty| cx.typeck_results().expr_ty(inner) != ty) {
        return None;
    }
    let (new, init) = lazy_initialiser(cx.tcx, local)?;
    Some(LazyStatic { item, new, init })
}

/// The table key [`Warrant::resolve`] gives a call of `def_id` on
/// `self_ty`, as far as [`lazy_static`] needs it: the type's path and the
/// method's name for a trait method on a foreign type, otherwise the
/// function's path. Only looked at by name, so the cheap half of a check
/// (the facts' edges) can tell a force without resolving the call.
fn lazy_key<'tcx>(cx: &LateContext<'tcx>, def_id: DefId, self_ty: Option<Ty<'tcx>>) -> String {
    let tcx = cx.tcx;
    if is_trait_method(cx, def_id)
        && let Some(ty) = self_ty
            .map(Ty::peel_refs)
            .filter(|ty| paths::is_foreign_type(*ty))
        && let Some(path) = paths::type_path(tcx, ty)
    {
        return format!("{path}::{}", tcx.item_name(def_id));
    }
    paths::function_path(tcx, def_id).unwrap_or_default()
}

/// For `item`, a local `static` or `const`, the constructor and initialiser
/// of its value, if it is written `LazyLock::new(f)` or `LazyCell::new(f)`
/// with `f` a closure or a function named by path.
fn lazy_initialiser(
    tcx: TyCtxt<'_>,
    item: rustc_hir::def_id::LocalDefId,
) -> Option<(String, Initialiser<'_>)> {
    let body = tcx.hir_maybe_body_owned_by(item)?;
    let typeck = tcx.typeck(item);
    let ExprKind::Call(constructor, [arg]) = body.value.kind else {
        return None;
    };
    let ExprKind::Path(ref qpath) = constructor.kind else {
        return None;
    };
    let Res::Def(DefKind::AssocFn, new) = typeck.qpath_res(qpath, constructor.hir_id) else {
        return None;
    };
    let new = paths::function_path(tcx, new).filter(|path| {
        ["std::sync::LazyLock::new", "std::cell::LazyCell::new"].contains(&path.as_str())
    })?;
    let init = match arg.kind {
        ExprKind::Closure(closure) => Initialiser::Closure(closure.def_id.to_def_id()),
        ExprKind::Path(ref qpath) => match typeck.qpath_res(qpath, arg.hir_id) {
            Res::Def(DefKind::Fn | DefKind::AssocFn, init) => {
                Initialiser::Fn(init, typeck.node_args(arg.hir_id))
            }
            _ => return None,
        },
        _ => return None,
    };
    Some((new, init))
}

/// The overloaded dereferences rustc applies to `expr` (see
/// [`Warrant::check_derefs`]), in order: for each, the type dereferenced and
/// `Deref::deref` or `DerefMut::deref_mut`. Built-in ones (references, `Box`)
/// are not calls.
fn overloaded_derefs<'tcx>(cx: &LateContext<'tcx>, expr: &Expr<'tcx>) -> Vec<(Ty<'tcx>, DefId)> {
    let typeck = cx.typeck_results();
    let mut before = typeck.expr_ty(expr);
    let mut derefs = Vec::new();
    for adjustment in typeck.expr_adjustments(expr) {
        if let Adjust::Deref(DerefAdjustKind::Overloaded(deref)) = adjustment.kind {
            derefs.push((before, deref.method_call(cx.tcx)));
        }
        before = adjustment.target;
    }
    derefs
}

/// For an expression converted to `dyn Trait` (`Box<Stream>` to
/// `Box<dyn Iterator>`, `&mut file` to `&mut dyn Write`), the type converted
/// and the `dyn` type it becomes, and whether the conversion is inside an
/// owning pointer (`Box`, `Rc`) rather than a reference.
fn unsize_coercion<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &Expr<'tcx>,
) -> Option<(Ty<'tcx>, Ty<'tcx>, bool)> {
    let typeck = cx.typeck_results();
    let mut before = typeck.expr_ty(expr);
    for adjustment in typeck.expr_adjustments(expr) {
        if let Adjust::Pointer(PointerCoercion::Unsize) = adjustment.kind {
            let owned = !matches!(before.kind(), ty::Ref(..) | ty::RawPtr(..));
            return unsized_pair(before, adjustment.target)
                .map(|(source, target)| (source, target, owned));
        }
        before = adjustment.target;
    }
    None
}

/// Where `target` is `source` with one type in it replaced by a `dyn
/// Trait`, that type and the `dyn` type.
fn unsized_pair<'tcx>(source: Ty<'tcx>, target: Ty<'tcx>) -> Option<(Ty<'tcx>, Ty<'tcx>)> {
    match (*source.kind(), *target.kind()) {
        (ty::Dynamic(..), _) => None,
        (_, ty::Dynamic(..)) => Some((source, target)),
        (ty::Ref(_, a, _) | ty::RawPtr(a, _), ty::Ref(_, b, _) | ty::RawPtr(b, _)) => {
            unsized_pair(a, b)
        }
        (ty::Adt(a, a_args), ty::Adt(b, b_args)) if a.did() == b.did() => a_args
            .types()
            .zip(b_args.types())
            .filter(|(a, b)| a != b)
            .find_map(|(a, b)| unsized_pair(a, b)),
        _ => None,
    }
}

/// Runs every check on one call. `why` is a note on how the callee comes
/// to be checked here, when it is not simply called: it is handed to a
/// function that may call it, or is one of several a function value may be.
fn check_call(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    callee: &Callee<'_>,
    why: Option<&str>,
    requires: Option<&RequiresCallee>,
    config: &Config,
) {
    let Some((callee_claims, source)) = &callee.claims else {
        report_unknown(cx, site, callee, why);
        return;
    };
    let mut context = inherited_context(cx, site);
    context.notes.extend(why.map(str::to_owned));
    source_notes(cx, callee, callee_claims, source, &mut context);

    // The checks are independent, so one call can fail more than one. Each
    // is reported under its own lint, so any can be allowed on its own. A
    // caller that asserts `idempotent` or `deterministic` is not checked for
    // it. A callee with an effect a `deterministic` caller can't have is
    // reported for the effect only (see `Claims::excess_over`).
    let panics = match requires {
        // Its proof discharged them, so its claims have no other.
        Some(requires) => requires.charged,
        None => callee.panics(),
    };
    let excess = site.excess(callee_claims, panics);
    // A `may_panic` from the implicit panics' table has a rewrite that
    // can't panic, which the help leads with (#74), and so do some calls
    // whose only panic an argument's shape rules out (#83).
    let mut effects_context = context.clone();
    if excess.effects.contains(&Effect::MayPanic) {
        effects_context
            .helps
            .extend(implicit_rewrite(cx.tcx, site, callee, &config.divisors));
        effects_context.helps.extend(shape_rewrite(callee, config));
        effects_context
            .notes
            .extend(requires.map(|requires| requires.note.clone()));
    }
    check_effects(cx, site, callee, &excess.effects, &effects_context);
    check_idempotent(cx, site, callee, &excess.retry_hazards, &context);
    if excess.nondeterministic {
        check_deterministic(cx, site, callee, callee_claims, &context);
    }
}

/// Adds to `context` the notes saying where `callee`'s claims, `claims`,
/// come from (`source`).
fn source_notes(
    cx: &LateContext<'_>,
    callee: &Callee<'_>,
    claims: &Claims,
    source: &Source<'_>,
    context: &mut Context,
) {
    match source {
        Source::Marker => context.span_notes.push((
            cx.tcx.def_span(callee.def_id),
            format!("`{}` is declared here", callee.name),
        )),
        Source::Table(entries) => context.notes.push(table_note(&callee.name, entries)),
        Source::Covered(entry) => context.notes.push(covered_note(&callee.name, entry)),
        Source::Default(trait_fn, why) => {
            if let Some((_, Source::Table(entries))) = &trait_fn.claims {
                context.notes.push(table_note(&trait_fn.name, entries));
            }
            let why = match why {
                Some(why) if is_derived(cx.tcx, callee.def_id) => {
                    format!("it is derived, and {why}")
                }
                Some(why) => format!("it {why}"),
                None => "see the warning on it".into(),
            };
            context.notes.push(format!(
                "`{}` has no `#[warrant]` claim and does not keep to every claim the table gives \
                 `{}` ({why}), so it is held to those it keeps: `{claims}`",
                callee.name, trait_fn.name
            ));
        }
        Source::Glue(glue) => {
            context.span_notes.extend(glue.span_notes.iter().cloned());
            context.notes.extend(glue.notes.iter().cloned());
        }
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

/// The help for a callee the built-in table leaves without `deterministic`
/// on purpose, for `reason` (#71): the reason and what to do instead, and no
/// `dylint.toml` line, which would override a decision rather than fill a
/// gap.
fn withheld_help(name: &str, reason: &str) -> String {
    format!("the built-in table leaves `{name}` without `deterministic` on purpose: {reason}")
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
        Some((_, Source::Table(_))) if callee.withheld.is_some() => {
            helps.push(withheld_help(name, callee.withheld.unwrap_or_default()));
        }
        Some((_, Source::Table(entries))) => {
            // The matched entry is cited above; an exact entry for this one
            // function overrides it, whichever layer it came from. It is
            // built from the entries, not from what this call was given:
            // a `clamp` whose precondition holds here lost its `may_panic`
            // (see [`precondition_holds`]), which other calls still need.
            let mut claims = entries
                .iter()
                .map(|entry| entry.claims.clone())
                .reduce(|so_far, next| so_far.meet(&next))
                .unwrap_or_else(|| callee_claims.clone());
            claims.properties.insert(Property::Deterministic);
            helps.push(format!(
                "if `{name}` really is deterministic, say so in `dylint.toml`:\n\
                 [warrant_lint.claims]\n\"{name}\" = \"{claims}\""
            ));
        }
        Some((_, Source::Covered(_))) => helps.push(format!(
            "if `{name}` always gives the same result for the same arguments, give it its own \
             `#[warrant(...)]` claim that says `deterministic`"
        )),
        Some((_, Source::Default(..))) if is_derived(cx.tcx, callee.def_id) => helps.push(format!(
            "`{name}` is derived, so it can't carry a claim; if it should be deterministic, \
             implement the trait by hand with a `#[warrant(...)]` claim saying so"
        )),
        _ => helps.push(format!(
            "if `{name}` always gives the same result for the same arguments, declare it \
             `deterministic` (or `assert(deterministic)` if what it calls can't show it)"
        )),
    }
    emit(
        cx,
        site,
        WARRANT_DETERMINISTIC,
        site.span,
        ClaimDiag {
            message: format!(
                "`{caller}` {} but {} `{name}`, which is not",
                caller_is(site, "deterministic"),
                site.calls
            ),
            span_notes: context.span_notes.clone(),
            notes,
            helps,
        },
        format!("{} `{name}`, which is not `deterministic`", site.calls),
        Grouping {
            subject: Some(callee.impl_fn.unwrap_or(callee.def_id)),
            ..merge(
                site,
                String::new(),
                name,
                [
                    "is not `deterministic` either".into(),
                    "are not `deterministic` either".into(),
                ],
            )
        },
        Headline::Breaks(Property::Deterministic),
    );
}

/// Reports `expr`, an `as` cast of `inner`, made where `deterministic` is
/// checked, if it can give a value that exists at every pointer width
/// `widths` lists a different result at two of them (#72; the rule is
/// `warrant_core::widths`): to `usize` or `isize` from a type that does not
/// fit it at the narrowest width, and between them. A cast from them to a
/// fixed-width type is defined on the value, and is not reported (#80). A
/// cast of a constant that fits the target type at every width is not
/// reported. Code evaluated at compile time (an inline `const { }` block,
/// an array length) is not a function body, and is not read (#24). Where
/// `implicit` charges `division` against the caller's claims, the help
/// leads with a reduction that has no check to charge (#79).
fn check_cast<'tcx>(
    cx: &LateContext<'tcx>,
    site: &Site<'_>,
    expr: &'tcx Expr<'tcx>,
    inner: &'tcx Expr<'tcx>,
    widths: &PointerWidths,
    implicit: &ImplicitPanics,
) {
    let claims = site.caller_claims;
    if !claims.is_deterministic() || claims.is_asserted(Property::Deterministic) {
        return;
    }
    let tcx = cx.tcx;
    let owner = tcx.hir_enclosing_body_owner(expr.hir_id);
    if !tcx.def_kind(owner).is_fn_like() {
        return;
    }
    let typeck = cx.typeck_results();
    let Some(to) = int_type(typeck.expr_ty(expr)) else {
        return;
    };
    let Some(from) = cast_source(typeck.expr_ty_adjusted(inner)) else {
        return;
    };
    let Some(differs) = widths.cast(from, to) else {
        return;
    };
    if fits_every_width(cx, &eval::Evaluator::new(cx), inner, to, widths, 0) {
        return;
    }
    let snippet = |span: Span| {
        (!span.from_expansion())
            .then(|| cx.sess().source_map().span_to_snippet(span).ok())
            .flatten()
            .filter(|text| text.len() <= 60 && !text.contains('\n'))
    };
    let to_name = to.name();
    let how = &differs.how;
    // Over several lines, longer than a snippet, or from a macro: the
    // types instead, so that it still reads as the same finding (#80).
    let does = match snippet(expr.span) {
        Some(text) => format!("casts `{text}`, which {how}"),
        None => format!(
            "casts {} to `{to_name}` with `as`, which {how}",
            from.name()
        ),
    };
    let operand = snippet(inner.span).map(|text| without_parens(&text).to_owned());
    let try_from = match &operand {
        Some(operand) => format!("`{to_name}::try_from({operand})`"),
        None => format!("`{to_name}::try_from`"),
    };
    // Whether the value is cut to the narrowest width, rather than read
    // with the other sign.
    let truncated = match from {
        widths::Source::Int(widths::Int {
            bits: Some(bits), ..
        }) => bits > differs.narrow,
        widths::Source::Char => 21 > differs.narrow,
        _ => false,
    };
    let help = match from {
        widths::Source::Float(bits) => format!(
            "cast to a fixed-width integer first, which saturates at the same bounds on every \
             target (`{} as {}{bits}`), then convert that with `{to_name}::try_from`",
            operand.as_deref().unwrap_or(".."),
            if to.signed { 'i' } else { 'u' }
        ),
        _ if truncated => {
            // Under `implicit_panics`, `%` by a value not known to be
            // non-zero is charged `may_panic`: lead with the remainder
            // that is not (#79).
            let division = implicit.charges(PanicKind::Division)
                && !implicit_panic_claims()
                    .excess_in_body_of(claims)
                    .effects
                    .is_empty();
            let reduce = if division {
                "reduce the value before the cast with a remainder that can't panic, so that \
                 every width listed holds it, as in `hash.checked_rem(len as u64).unwrap_or(0) \
                 as usize`"
            } else {
                "reduce the value before the cast, so that every width listed holds it, as in \
                 `(hash % len as u64) as usize`"
            };
            format!(
                "{reduce}; or convert it with {try_from}, which returns an error where it does \
                 not fit instead of a value that depends on the width; or keep it in a \
                 fixed-width type"
            )
        }
        _ => format!(
            "convert it with {try_from}, which returns an error where the value does not fit \
             instead of changing its sign on some widths; or keep it in a fixed-width type"
        ),
    };
    let mut context = inherited_context(cx, site);
    context.notes.push(format!(
        "`pointer_widths = {widths}` in `dylint.toml` says `deterministic` code gives the same \
         results on {} targets, and `usize` and `isize` are as wide as a pointer, so a cast to \
         them can depend on the target",
        widths.phrase()
    ));
    let headline_kind = Headline::Breaks(Property::Deterministic);
    emit(
        cx,
        site,
        WARRANT_DETERMINISTIC,
        site.span,
        ClaimDiag {
            message: headline(site, headline_kind, &does),
            span_notes: context.span_notes,
            notes: context.notes,
            helps: vec![help],
        },
        does,
        Grouping::default(),
        headline_kind,
    );
}

/// `ty` as `warrant_core::widths` names an integer type, if it is one.
fn int_type(ty: Ty<'_>) -> Option<widths::Int> {
    match *ty.kind() {
        ty::Int(int) => Some(widths::Int {
            bits: int.bit_width().map(|bits| bits as u32),
            signed: true,
        }),
        ty::Uint(uint) => Some(widths::Int {
            bits: uint.bit_width().map(|bits| bits as u32),
            signed: false,
        }),
        _ => None,
    }
}

/// What an `as` cast from a value of type `ty` casts from, if it can be
/// cast to an integer type: an integer, a `char`, a `bool`, a float, or a
/// pointer or function, whose address it casts.
fn cast_source(ty: Ty<'_>) -> Option<widths::Source> {
    Some(match *ty.kind() {
        ty::Int(_) | ty::Uint(_) => widths::Source::Int(int_type(ty)?),
        ty::Char => widths::Source::Char,
        ty::Bool => widths::Source::Bool,
        ty::Float(float) => widths::Source::Float(float.bit_width() as u32),
        ty::RawPtr(..) | ty::FnPtr(..) | ty::FnDef(..) => widths::Source::Address,
        _ => return None,
    })
}

/// Whether the value of `expr` is known to fit integer type `to` at every
/// width `widths` lists, so that a cast of it to `to` gives the same result
/// on each (#72), from the expression alone: its type's every value does
/// (`u16`, a `usize` for a `usize`); it is a constant that does (rustc's
/// constant evaluation, [`eval::Evaluator`]); it is a cast that keeps every
/// value (`len as u64` from a `usize`) of an expression that fits; or, on
/// an unsigned type, `a % b` where `b` fits (or `b - 1` does, for a
/// constant `b`), the reduction before a cast (`(hash % len as u64) as
/// usize`), `a & m` where either side fits, and `a / b` or `a >> b` where
/// `a` fits. The forms with no run-time check to charge under
/// `implicit_panics` (#79) count the same: `a.checked_rem(b)`,
/// `a.checked_div(b)` and `a.checked_shr(b)` followed by `.unwrap_or(c)`
/// where `c` fits too (or by `.unwrap_or_default()`), and `a % b` or `a /
/// b` by a `b: NonZero` (see [`non_zero_fits`]).
fn fits_every_width<'tcx>(
    cx: &LateContext<'tcx>,
    evaluator: &eval::Evaluator<'_, 'tcx>,
    expr: &'tcx Expr<'tcx>,
    to: widths::Int,
    widths: &PointerWidths,
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    let typeck = cx.typeck_results();
    let ty = typeck.expr_ty_adjusted(expr);
    if cast_source(ty).is_some_and(|from| widths.keeps_every_value(from, to)) {
        return true;
    }
    let constant = |expr: &'tcx Expr<'tcx>| {
        evaluator
            .eval(expr)
            .and_then(|value| eval::integer_value(&value))
    };
    if let Some((negative, magnitude)) = constant(expr) {
        return widths.fits(negative, magnitude, to);
    }
    let fits =
        |expr: &'tcx Expr<'tcx>| fits_every_width(cx, evaluator, expr, to, widths, depth + 1);
    let unsigned = matches!(ty.kind(), ty::Uint(_));
    // What a remainder by `divisor` is below: a divisor that fits, or a
    // constant one whose `divisor - 1` does.
    let below = |divisor: &'tcx Expr<'tcx>| match constant(divisor) {
        Some((false, divisor)) if divisor > 0 => widths.fits(false, divisor - 1, to),
        Some(_) => false,
        None => fits(divisor),
    };
    if unsigned && let Some((method, value, arg, fallback)) = checked_or(cx, expr) {
        return fallback.is_none_or(|fallback| fits(fallback))
            && if method == "checked_rem" {
                below(arg)
            } else {
                fits(value)
            };
    }
    match expr.kind {
        ExprKind::Cast(inner, _) => {
            cast_source(typeck.expr_ty_adjusted(inner)).is_some_and(|from| {
                int_type(ty).is_some_and(|ty| widths.keeps_every_value(from, ty))
            }) && fits(inner)
        }
        ExprKind::Binary(op, left, right) if unsigned && !typeck.is_method_call(expr) => {
            match op.node {
                BinOpKind::Rem => below(right),
                BinOpKind::BitAnd => fits(left) || fits(right),
                BinOpKind::Div | BinOpKind::Shr => fits(left),
                _ => false,
            }
        }
        // `hash % buckets` with `buckets: NonZero<u64>`, std's impl (#79).
        ExprKind::Binary(op, left, right) if unsigned && by_non_zero(cx, expr) => match op.node {
            BinOpKind::Rem => non_zero_fits(cx, evaluator, right, to, widths, depth + 1),
            BinOpKind::Div => fits(left),
            _ => false,
        },
        ExprKind::Block(block, None) if block.stmts.is_empty() => {
            block.expr.is_some_and(|inner| fits(inner))
        }
        // `u64::from(small)`, `small.into()`: std's integer conversions
        // keep every value.
        ExprKind::Call(_, [arg]) | ExprKind::MethodCall(_, arg, [], _)
            if !evaluator.unfollowed_call(expr) =>
        {
            fits(arg)
        }
        _ => false,
    }
}

/// For `value.checked_rem(arg).unwrap_or(fallback)` on an unsigned
/// integer, or the same with `checked_div` or `checked_shr`, or with
/// `.unwrap_or_default()` (whose 0 fits every type, so `fallback` is
/// `None`): the `checked_` method's name, `value`, `arg` and `fallback`
/// (#79). Both methods are matched as they resolve, to std's inherent
/// methods of an unsigned integer and of `Option`, not by name: a trait
/// method of the same name is not one of them.
fn checked_or<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx Expr<'tcx>,
) -> Option<(
    &'static str,
    &'tcx Expr<'tcx>,
    &'tcx Expr<'tcx>,
    Option<&'tcx Expr<'tcx>>,
)> {
    let tcx = cx.tcx;
    let typeck = cx.typeck_results();
    let ExprKind::MethodCall(_, option, args, _) = expr.kind else {
        return None;
    };
    let unwrap = std_inherent_method(
        tcx,
        typeck.type_dependent_def_id(expr.hir_id)?,
        |ty| matches!(ty.kind(), ty::Adt(adt, _) if tcx.is_diagnostic_item(sym::Option, adt.did())),
    )?;
    let fallback = match (unwrap.as_str(), args) {
        ("unwrap_or", [fallback]) => Some(fallback),
        ("unwrap_or_default", []) => None,
        _ => return None,
    };
    let ExprKind::MethodCall(_, value, [arg], _) = option.kind else {
        return None;
    };
    let checked = std_inherent_method(tcx, typeck.type_dependent_def_id(option.hir_id)?, |ty| {
        matches!(ty.kind(), ty::Uint(_))
    })?;
    ["checked_rem", "checked_div", "checked_shr"]
        .into_iter()
        .find(|name| checked.as_str() == *name)
        .map(|name| (name, value, arg, fallback))
}

/// The name of method `def_id`, if it is a method of an inherent impl in
/// another crate (std, for the types asked about: no other crate can add
/// inherent methods to them) whose self type `self_ty` accepts.
fn std_inherent_method(
    tcx: TyCtxt<'_>,
    def_id: DefId,
    self_ty: impl Fn(Ty<'_>) -> bool,
) -> Option<rustc_span::Symbol> {
    if def_id.is_local() || tcx.def_kind(def_id) != DefKind::AssocFn {
        return None;
    }
    let parent = tcx.parent(def_id);
    if tcx.def_kind(parent) != (DefKind::Impl { of_trait: false }) {
        return None;
    }
    self_ty(
        tcx.type_of(parent)
            .instantiate_identity()
            .skip_normalization(),
    )
    .then(|| tcx.item_name(def_id))
}

/// Whether `expr`, a binary operator, is `%` or `/` of an unsigned integer
/// by a `NonZero` (`hash % buckets` with `buckets: NonZero<u64>`), as it
/// resolves (#79): with both types std's, coherence leaves std's impl as
/// the only one, and a project's own `Rem` impl (`u64 % Modulus`) is not
/// one of these.
fn by_non_zero<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> bool {
    let typeck = cx.typeck_results();
    let Some(def_id) = typeck.type_dependent_def_id(expr.hir_id) else {
        return false;
    };
    let args = typeck.node_args(expr.hir_id);
    divides_by_non_zero(cx.tcx, def_id, args) && matches!(args.type_at(0).kind(), ty::Uint(_))
}

/// Whether the value of `expr`, a `NonZero` divisor, fits integer type
/// `to` at every width `widths` lists, so that a remainder by it, which is
/// below it, does too (#79): the integer it holds fits by its type
/// (`NonZero<u32>` into `usize`), it is a constant whose value less one
/// fits (`const BUCKETS: NonZero<u64>`), or it is std's lossless
/// conversion between `NonZero` types (`NonZero::<u64>::from(n)` with `n:
/// NonZero<u32>`) of one that fits. A `NonZero<u64>` that comes in as a
/// parameter or a field does not fit, nor does one built in the body from
/// a value that would (`NonZero::new(len as u64)`), which can only reach
/// the `%` through a binding or a fallible unwrap these rules don't
/// follow.
fn non_zero_fits<'tcx>(
    cx: &LateContext<'tcx>,
    evaluator: &eval::Evaluator<'_, 'tcx>,
    expr: &'tcx Expr<'tcx>,
    to: widths::Int,
    widths: &PointerWidths,
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    let tcx = cx.tcx;
    let typeck = cx.typeck_results();
    let non_zero = |ty: Ty<'tcx>| match ty.kind() {
        ty::Adt(adt, args) if tcx.is_diagnostic_item(sym::NonZero, adt.did()) => {
            Some(args.type_at(0))
        }
        _ => None,
    };
    let Some(inner) = non_zero(typeck.expr_ty_adjusted(expr)) else {
        return false;
    };
    if cast_source(inner).is_some_and(|from| widths.keeps_every_value(from, to)) {
        return true;
    }
    if let Some(value) = evaluator.non_zero_constant(expr) {
        return widths.fits(false, value.saturating_sub(1), to);
    }
    // `From::from` or `Into::into` from one `NonZero` to another: with
    // both types std's, coherence leaves std's impls, which only widen.
    let conversion = |def_id: Option<DefId>, arg: &'tcx Expr<'tcx>| {
        def_id
            .and_then(|def_id| tcx.trait_of_assoc(def_id))
            .is_some_and(|trait_id| {
                tcx.is_diagnostic_item(sym::From, trait_id)
                    || tcx.is_diagnostic_item(sym::Into, trait_id)
            })
            && non_zero(typeck.expr_ty(arg)).is_some()
            && non_zero_fits(cx, evaluator, arg, to, widths, depth + 1)
    };
    match expr.kind {
        ExprKind::Call(callee, [arg]) => {
            let def_id = match callee.kind {
                ExprKind::Path(ref qpath) => match cx.qpath_res(qpath, callee.hir_id) {
                    Res::Def(DefKind::AssocFn, def_id) => Some(def_id),
                    _ => None,
                },
                _ => None,
            };
            conversion(def_id, arg)
        }
        ExprKind::MethodCall(_, arg, [], _) => {
            conversion(typeck.type_dependent_def_id(expr.hir_id), arg)
        }
        ExprKind::Block(block, None) if block.stmts.is_empty() => block
            .expr
            .is_some_and(|inner| non_zero_fits(cx, evaluator, inner, to, widths, depth + 1)),
        _ => false,
    }
}

/// `text` without the parentheses around all of it, if it has them:
/// `(a / 3)` is `a / 3`, `(a) + (b)` is itself.
fn without_parens(text: &str) -> &str {
    let Some(inner) = text
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return text;
    };
    let mut depth = 0_i32;
    for c in inner.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return text;
        }
    }
    if depth == 0 { inner } else { text }
}

/// What every diagnostic about one call says about where the claims involved
/// came from.
#[derive(Clone, Default)]
struct Context {
    span_notes: Vec<(Span, String)>,
    notes: Vec<String>,
    /// Helps that come before any `emit` adds (the way out of a default
    /// last): for now only the rewrite of an implicit panic (#74).
    helps: Vec<String>,
}

/// For a caller held to its trait method's claims, says so and where those
/// claims come from.
fn inherited_context(cx: &LateContext<'_>, site: &Site<'_>) -> Context {
    let mut context = Context::default();
    context.notes.extend(site.implicit.map(str::to_owned));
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
        Some((_, Source::Covered(entry))) => {
            context.notes.push(why);
            context.notes.push(covered_note(name, entry));
        }
        Some((_, Source::Default(..) | Source::Glue(_))) | None => {}
    }
    context
}

/// The note saying a callee's claims come from a default (#23).
fn covered_note(name: &str, entry: &Entry<Origin>) -> String {
    format!(
        "the claims on `{name}` come from the default for `{}` in {}: `{}`; it has no \
         `#[warrant]` of its own",
        entry.pattern, entry.source, entry.text
    )
}

/// The note saying the caller at `site` is checked against a default, and
/// the help saying how to make an exception, if it is (#23).
fn default_context(site: &Site<'_>) -> Option<(String, String)> {
    let entry = site.default?;
    let caller = site.caller_name;
    Some((
        format!(
            "`{caller}` has no `#[warrant]`, so it is checked against the default for `{}` in \
             {}: `{}`",
            entry.pattern, entry.source, entry.text
        ),
        format!("to make an exception, give `{caller}` its own `#[warrant(...)]`"),
    ))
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
    match (site.inherited, site.default) {
        (None, None) => format!("is declared {properties}"),
        (None, Some(_)) => format!("is held to {properties} by default"),
        (Some(trait_fn), _) => format!("implements `{}`, which is {properties},", trait_fn.name),
    }
}

/// How diagnostics say a caller that is not held to a property lacks an
/// effect, completing "has effect `fs` that ...".
fn caller_lacks(site: &Site<'_>) -> String {
    match site.default {
        None => format!("`{}` does not declare", site.caller_name),
        Some(_) => format!(
            "the default claim on `{}` does not include",
            site.caller_name
        ),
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
    let callee = &callee.name;
    let effects = list_effects(undeclared);
    let strict = strict_property(site.caller_claims, undeclared);
    let mut notes = context.notes.clone();
    if strict == Some(Property::Deterministic) {
        notes.push(DETERMINISTIC_ALLOWS_NO_EFFECTS.into());
    }
    let kind = strict.map_or(Headline::Lacks, Headline::Breaks);
    let does = format!("{} `{callee}`, which has {effects}", site.calls);
    emit(
        cx,
        site,
        WARRANT_EFFECTS,
        site.span,
        ClaimDiag {
            message: headline(site, kind, &does),
            span_notes: context.span_notes.clone(),
            notes,
            helps: context.helps.clone(),
        },
        does,
        merge(
            site,
            effects.clone(),
            callee,
            [format!("has {effects} too"), format!("have {effects} too")],
        ),
        kind,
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
    emit(
        cx,
        site,
        WARRANT_IDEMPOTENT,
        site.span,
        ClaimDiag {
            message: format!(
                "`{caller}` {} but {} `{callee}`, which is not",
                caller_is(site, "idempotent"),
                site.calls
            ),
            span_notes: context.span_notes.clone(),
            notes,
            // How to assert it is added where it is reported (see `emit`).
            helps: Vec::new(),
        },
        format!("{} `{callee}`, which is not `idempotent`", site.calls),
        merge(
            site,
            list_effects(hazards),
            callee,
            [
                "is not `idempotent` either".into(),
                "are not `idempotent` either".into(),
            ],
        ),
        Headline::Breaks(Property::Idempotent),
    );
}

/// How the caller at `site` can assert `property` (`idempotent` or
/// `deterministic`) when what it calls can't show it.
fn assert_help(site: &Site<'_>, property: Property) -> String {
    let caller = site.caller_name;
    let really = match property {
        Property::Idempotent => "safe to retry",
        _ => "deterministic",
    };
    match (site.inherited, site.default) {
        (None, None) => format!(
            "if `{caller}` really is {really}, write `assert({property})` instead of \
             `{property}`; nothing will check it"
        ),
        _ => format!(
            "if `{caller}` really is {really}, give it its own \
             `#[warrant(assert({property}), ...)]`; nothing will check it"
        ),
    }
}

/// Reports a call to a function with no claims, saying how to give it some.
fn report_unknown(cx: &LateContext<'_>, site: &Site<'_>, callee: &Callee<'_>, why: Option<&str>) {
    let name = &callee.name;
    let mut context = inherited_context(cx, site);
    let passed = why.map(str::to_owned);
    context.notes.extend(passed.clone());
    let named = |callee: &str, key: Option<&String>| {
        Some(Named {
            callee: callee.to_owned(),
            key: key.cloned(),
            passed: passed.clone(),
        })
    };
    let local_impl = callee.impl_fn.filter(|impl_fn| impl_fn.is_local());
    if let Some((trait_fn, may)) = &callee.exceeds_default {
        // A local impl with no claim that does more than the table assumes,
        // or, calling something whose claims are unknown, may.
        let mut notes = Vec::new();
        if let Some((_, Source::Table(entries))) = &trait_fn.claims {
            notes.push(table_note(&trait_fn.name, entries));
        }
        let (does, does_not) = if *may {
            ("may do", "may not")
        } else {
            ("does", "does not")
        };
        notes.push(format!(
            "those claims hold for implementations that keep to them; `{name}` {does_not} (see \
             the warning on it), so what it does is unknown"
        ));
        let help = impl_claim_help(cx, site, callee.def_id, name);
        report_unknown_call(
            cx,
            site,
            site.span,
            context,
            UnknownCall {
                what: format!(
                    "{} `{name}`, which has no `#[warrant]` claim and {does} more than the \
                     claims the table gives `{}`",
                    site.calls, trait_fn.name
                ),
                notes,
                help,
                callee: format!("`{name}`"),
            },
            named(name, None),
        );
        return;
    }
    if let Some(entry) = callee.unlisted_stream {
        let ty = name.rsplit_once("::").map_or(name.as_str(), |(ty, _)| ty);
        context.notes.push(format!(
            "the entry `{entry}` in {} describes the method apart from the stream it is called \
             on; `{ty}` reads or writes something itself (it wraps no other stream), and the \
             table has no entry saying what",
            entry.source
        ));
        let mut help = String::from(
            "if you know what it does, declare it in `dylint.toml`, written as in \
             `#[warrant(...)]`:\n[warrant_lint.claims]",
        );
        for key in &callee.keys {
            help.push_str(&format!("\n\"{key}\" = \"...\""));
        }
        help.push_str(
            "\n(the first line covers every method on the type; the second only this one)",
        );
        report_unknown_call(
            cx,
            site,
            site.span,
            context,
            UnknownCall {
                what: format!(
                    "{} `{name}`, which has no table entry for its type",
                    site.calls
                ),
                notes: Vec::new(),
                help,
                callee: format!("`{name}`"),
            },
            named(name, callee.keys.last()),
        );
        return;
    }
    context.notes.extend(hand_written_note(callee));
    let generated = callee.def_id.is_local() && generated_elsewhere(cx.tcx, callee.def_id);
    let (what, help, named) = if callee.def_id.is_local() && !generated {
        let help = match local_impl {
            Some(impl_fn) => format!(
                "add a `#[warrant(...)]` claim to `{name}`, which every implementation must then \
                 keep to, or to `{}`",
                fn_name(cx.tcx, impl_fn)
            ),
            None => format!("add a `#[warrant(...)]` claim to `{name}`"),
        };
        (
            format!("{} `{name}`, which has no `#[warrant]` claim", site.calls),
            help,
            named(name, None),
        )
    } else if let Some(impl_fn) = local_impl {
        // A trait from elsewhere with no claims, implemented here: the impl
        // is what the user can annotate.
        let impl_name = fn_name(cx.tcx, impl_fn);
        (
            format!(
                "{} `{impl_name}`, which has no `#[warrant]` claim, and `{name}`, the trait \
                 method it implements, has no table entry",
                site.calls
            ),
            format!("add a `#[warrant(...)]` claim to `{impl_name}`"),
            named(&impl_name, None),
        )
    } else if let Some(reason) = callee.withheld {
        // Left out of the built-in table on purpose (#71): a line would
        // override that decision, so the help says why, and no key is
        // suggested for its repeats either.
        (
            format!(
                "{} `{name}`, which has no `#[warrant]` claim or table entry",
                site.calls
            ),
            format!(
                "the built-in table leaves `{name}` out on purpose, so its claims stay unknown: \
                 {reason}"
            ),
            named(name, None),
        )
    } else {
        let mut help = if paths::is_std(cx.tcx, callee.def_id) {
            String::from("declare its claims in `dylint.toml`")
        } else if generated {
            format!(
                "`{name}` was generated by a macro from another crate, so it can't carry a \
                 `#[warrant]`; declare its claims in `dylint.toml` (nothing checks such an entry \
                 against the generated code)"
            )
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
            format!(
                "{} `{name}`, which has no `#[warrant]` claim or table entry",
                site.calls
            ),
            help,
            named(name, callee.keys.last()),
        )
    };
    let unknown = named.as_ref().map_or_else(
        || format!("`{name}`"),
        |named| format!("`{}`", named.callee),
    );
    report_unknown_call(
        cx,
        site,
        site.span,
        context,
        UnknownCall {
            what,
            notes: Vec::new(),
            help,
            callee: unknown,
        },
        named,
    );
}

/// For a hand-written local `callee` that a table entry matches, the note
/// saying the entry does not apply to it.
fn hand_written_note(callee: &Callee<'_>) -> Option<String> {
    let entry = callee.hand_written_entry?;
    Some(format!(
        "the entry `{entry}` in {} matches `{}`, but table entries don't apply to functions \
         written in the crate being checked: they are for code you can't annotate (other \
         crates, and functions a macro from another crate generates here)",
        entry.source, callee.name
    ))
}

/// A named callee with unknown claims, for [`report_unknown_call`].
struct Named {
    /// The callee as the diagnostic names it.
    callee: String,
    /// The most specific `dylint.toml` key the diagnostic suggests, if an
    /// entry can cover the callee.
    key: Option<String>,
    /// The note saying the callee is passed to a function that may call
    /// it, if it is.
    passed: Option<String>,
}

/// How to give a local impl method that does more than a table entry
/// assumes a claim of its own, for a call that reaches it from `site`.
fn impl_claim_help(cx: &LateContext<'_>, site: &Site<'_>, impl_fn: DefId, name: &str) -> String {
    if is_derived(cx.tcx, impl_fn) {
        let lint = unknown_call_lint(site).name_lower();
        format!(
            "`{name}` is derived, so it can't carry a claim: implement the trait by hand with a \
             `#[warrant(...)]` claim, or, once you have checked what it does, allow `{lint}` here"
        )
    } else {
        format!("add a `#[warrant(...)]` claim to `{name}` saying what it does")
    }
}

/// `trait_ref` with its self type, if that is an `impl Trait` a function
/// returns (`fn lines() -> impl Iterator`), replaced by the type the
/// function really returns, so the impl that runs can be found.
fn reveal_self<'tcx>(
    tcx: TyCtxt<'tcx>,
    typing_env: ty::TypingEnv<'tcx>,
    trait_ref: ty::TraitRef<'tcx>,
) -> ty::TraitRef<'tcx> {
    let hidden = reveal(tcx, typing_env, trait_ref.self_ty());
    if hidden == trait_ref.self_ty() {
        trait_ref
    } else {
        trait_ref.with_replaced_self_ty(tcx, hidden)
    }
}

/// `ty`, if it is an `impl Trait` a function returns, replaced by the type
/// the function really returns.
fn reveal<'tcx>(tcx: TyCtxt<'tcx>, typing_env: ty::TypingEnv<'tcx>, mut ty: Ty<'tcx>) -> Ty<'tcx> {
    // An opaque type can hide another; stop at a few, and at a cycle.
    for _ in 0..4 {
        let ty::Alias(
            _,
            ty::AliasTy {
                kind: ty::AliasTyKind::Opaque { def_id },
                args,
                ..
            },
        ) = *ty.kind()
        else {
            break;
        };
        let hidden = tcx.type_of(def_id).instantiate(tcx, args);
        let Ok(hidden) = tcx.try_normalize_erasing_regions(typing_env, hidden) else {
            break;
        };
        if hidden == ty || hidden.references_error() {
            break;
        }
        ty = hidden;
    }
    ty
}

/// Whether `trait_id` is a trait whose std adapters do nothing until a
/// method of the trait is called on the value they return: `Iterator`,
/// `DoubleEndedIterator` and `IntoIterator` ("iterators are lazy"), and the
/// I/O traits (`BufReader::new`, `lines`, `take`, `chain`, `by_ref` read
/// nothing; `BufWriter::new` writes nothing, and what a `BufWriter` flushes
/// later, on `into_inner` or when dropped, came in through `write` calls,
/// each charged where it is made).
fn is_lazy_trait(tcx: TyCtxt<'_>, trait_id: DefId) -> bool {
    matches!(
        tcx.get_diagnostic_name(trait_id)
            .as_ref()
            .map(|name| name.as_str()),
        Some("Iterator" | "DoubleEndedIterator" | "IntoIterator")
    ) || is_io_trait(tcx, trait_id)
}

/// Whether `def_id` with generic arguments `args` is `Div::div`, `Rem::rem`,
/// `DivAssign::div_assign` or `RemAssign::rem_assign` with a `NonZero`
/// right-hand side (`u32 / NonZero<u32>`), which can't divide by zero and,
/// std implementing it only for unsigned integers, can't overflow either.
fn divides_by_non_zero<'tcx>(tcx: TyCtxt<'tcx>, def_id: DefId, args: GenericArgsRef<'tcx>) -> bool {
    let Some(trait_id) = tcx.trait_of_assoc(def_id) else {
        return false;
    };
    let items = tcx.lang_items();
    let division = [
        items.div_trait(),
        items.rem_trait(),
        items.div_assign_trait(),
        items.rem_assign_trait(),
    ];
    if !division.contains(&Some(trait_id)) || args.len() < 2 {
        return false;
    }
    args.type_at(1)
        .ty_adt_def()
        .is_some_and(|adt| tcx.is_diagnostic_item(rustc_span::sym::NonZero, adt.did()))
}

/// Whether `trait_id` is `std::io::Read`, `Write`, `BufRead` or `Seek`, whose
/// table entries describe each method apart from the stream it is called
/// on: what the stream does comes from its type.
fn is_io_trait(tcx: TyCtxt<'_>, trait_id: DefId) -> bool {
    matches!(
        tcx.get_diagnostic_name(trait_id)
            .as_ref()
            .map(|name| name.as_str()),
        Some("IoRead" | "IoWrite" | "IoBufRead" | "IoSeek")
    )
}

/// Whether trait impl `impl_id` wraps another stream: one of its own type
/// parameters is bound by an I/O trait (`impl<R: Read> BufRead for
/// BufReader<R>`, `impl<W: Write> Write for Box<W>`). What such an impl does
/// with the stream is what the inner one does, which generic code is
/// charged with through the bound (#16's rule 4); an impl with no such bound
/// reads or writes something itself.
fn is_stream_wrapper(tcx: TyCtxt<'_>, impl_id: DefId) -> bool {
    tcx.clauses_of(impl_id)
        .clauses
        .iter()
        .filter_map(|(clause, _)| clause.as_trait_clause())
        .any(|predicate| {
            let predicate = predicate.skip_binder();
            matches!(predicate.self_ty().kind(), ty::Param(_))
                && is_io_trait(tcx, predicate.def_id())
        })
}

/// Who wrote a function's definition, as far as claims tables and defaults
/// care. Read from the expansion its definition's span comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Written {
    /// The user, in the source: not from a macro expansion, or passed
    /// through one with the user's own tokens (an attribute macro that
    /// re-emits the function it is put on).
    ByHand,
    /// A macro expansion of this kind, from a macro defined in the
    /// function's own crate (`Some(true)`, a `macro_rules!`), in another crate
    /// (`Some(false)`: a proc macro, attribute or derive, or another
    /// crate's `macro_rules!`), or one rustc does not name (`None`).
    ByMacro {
        kind: MacroKind,
        local: Option<bool>,
    },
    /// The compiler: a desugaring or one of its own passes.
    ByCompiler,
}

impl Written {
    fn of(tcx: TyCtxt<'_>, def_id: DefId) -> Written {
        let span = tcx.def_span(def_id);
        if !span.from_expansion() {
            return Written::ByHand;
        }
        let data = span.ctxt().outer_expn_data();
        match data.kind {
            // "Local" is the function's own crate, so a function in another
            // crate of the workspace is judged as its own crate's build judges
            // it.
            ExpnKind::Macro(kind, _) => Written::ByMacro {
                kind,
                local: data.macro_def_id.map(|id| id.krate == def_id.krate),
            },
            _ => Written::ByCompiler,
        }
    }

    /// Whether a claims-table entry may give claims to a local function
    /// written so (#22, provisional): only one a macro from another crate
    /// generated, which the user can't annotate. A function written by hand
    /// should carry a `#[warrant]`, and one from the crate's own
    /// `macro_rules!` can be given one in the macro.
    fn table_may_cover(self) -> bool {
        matches!(
            self,
            Written::ByMacro {
                local: Some(false),
                ..
            }
        )
    }
}

/// Whether local function `def_id` was generated by a macro from another
/// crate, so that a claims-table entry may cover it (see [`Written`]).
fn generated_elsewhere(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    def_id.is_local() && Written::of(tcx, def_id).table_may_cover()
}

/// The path of the module `def_id` is defined in, its crate's name first
/// (`sim::world`), for looking up defaults. Built from the definition's own
/// path, not a visible path, so it is the same from every crate and does not
/// change when something re-exports the function. A function nested in
/// another, or in a `const _` block, is in the module around them.
fn module_path(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    let mut module = def_id;
    while tcx.def_kind(module) != DefKind::Mod {
        module = tcx.parent(module);
    }
    let mut path = tcx.crate_name(def_id.krate).to_string();
    for segment in tcx.def_path(module).data {
        if let Some(name) = segment.data.get_opt_name() {
            path.push_str("::");
            path.push_str(name.as_str());
        }
    }
    path
}

/// Whether `impl_fn` is a method of an impl a `#[derive]` generated.
fn is_derived(tcx: TyCtxt<'_>, impl_fn: DefId) -> bool {
    tcx.is_automatically_derived(tcx.parent(impl_fn))
}

/// Where a function value written as `expr` comes from, as far as the
/// lint follows it in the body of `caller`.
enum ValueOrigin<'tcx> {
    /// One of `caller`'s own parameters, handed to it by its caller.
    Parameter(OwnParam<'tcx>),
    /// This expression, which is not a borrow, a dereference or a local
    /// the lint follows: a named function, an `if`, a field, a call.
    Other(&'tcx Expr<'tcx>),
}

/// One of a function's own parameters, bound by a plain name (one bound by
/// a pattern is never followed, see [`value_origin`]).
#[derive(Clone, Copy)]
struct OwnParam<'tcx> {
    /// Its position among the function's parameters, `self` first.
    index: usize,
    name: rustc_span::Symbol,
    ty: Ty<'tcx>,
    /// Declared `mut` with a type that is not a generic parameter, so it
    /// may hold something else by the time it is used.
    reassignable: bool,
}

/// Follows `expr` back through borrows and dereferences (`&f`, `*f`) and
/// locals bound once to a value (`let g = f;`) to where its value comes
/// from. `None` for a local that may hold something else by the time it is
/// used: one bound by a pattern other than a plain name or initialised
/// later (`let g; g = f;`), or one declared `mut`, unless its type is a
/// generic parameter (`mut f: F`, which `FnMut` needs), whose values can
/// only come from the caller. A `mut` parameter of another type is a
/// [`ValueOrigin::Parameter`] marked `reassignable`.
fn value_origin<'tcx>(
    cx: &LateContext<'tcx>,
    mut expr: &'tcx Expr<'tcx>,
    caller: DefId,
) -> Option<ValueOrigin<'tcx>> {
    /// How many borrows and locals to follow, so a long chain can't loop.
    const STEPS: usize = 16;
    let tcx = cx.tcx;
    for _ in 0..STEPS {
        match expr.kind {
            ExprKind::AddrOf(_, _, inner)
            | ExprKind::Unary(UnOp::Deref, inner)
            | ExprKind::DropTemps(inner) => expr = inner,
            ExprKind::Path(ref qpath) => {
                let Res::Local(binding) = cx.qpath_res(qpath, expr.hir_id) else {
                    return Some(ValueOrigin::Other(expr));
                };
                let Node::Pat(pat) = tcx.hir_node(binding) else {
                    return None;
                };
                let PatKind::Binding(BindingMode(_, mutability), _, ident, None) = pat.kind else {
                    return None;
                };
                let ty = cx.typeck_results().node_type_opt(binding)?;
                let generic = matches!(ty.peel_refs().kind(), ty::Param(_));
                let reassignable = mutability == Mutability::Mut && !generic;
                match tcx.parent_hir_node(binding) {
                    Node::Param(_) => {
                        let index = caller
                            .as_local()
                            .and_then(|caller| tcx.hir_maybe_body_owned_by(caller))
                            .and_then(|body| {
                                body.params.iter().position(|p| p.pat.hir_id == binding)
                            })?;
                        return Some(ValueOrigin::Parameter(OwnParam {
                            index,
                            name: ident.name,
                            ty,
                            reassignable,
                        }));
                    }
                    Node::LetStmt(local) if local.pat.hir_id == binding && !reassignable => {
                        expr = local.init?;
                    }
                    _ => return None,
                }
            }
            _ => return Some(ValueOrigin::Other(expr)),
        }
    }
    None
}

/// The named functions the function value `expr`, in the body of `caller`,
/// can be, in the order written, or `None` if the lint can't tell.
///
/// `expr` is followed through borrows, dereferences and locals bound once
/// (see [`value_origin`]), then through `if`/`else`, `match` and blocks to
/// the value of every branch (a branch that diverges, `panic!()` say, gives
/// none) and through `as` casts. Each must be a path to a function or
/// method, or one of `caller`'s own parameters: a callback, which needs no
/// check here, since `caller`'s callers answer for it where they pass it
/// (see [`Warrant::check_function_value`]); parameters of closures written
/// in `caller` are not `caller`'s. Anything else (a field, a call's
/// result, a closure's parameter) makes the whole value unknown.
fn function_value_targets<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx Expr<'tcx>,
    caller: DefId,
) -> Option<Targets<'tcx>> {
    let mut targets = Targets {
        named: Vec::new(),
        params: Vec::new(),
    };
    collect_targets(cx, expr, caller, &mut targets, 0).then_some(targets)
}

/// What a function value can be, in the order written (see
/// [`function_value_targets`]).
struct Targets<'tcx> {
    /// Paths to named functions.
    named: Vec<&'tcx Expr<'tcx>>,
    /// The caller's own parameters, which its callers answer for.
    params: Vec<OwnParam<'tcx>>,
}

/// Adds what `expr` can be to `targets`; `false` if it can be something
/// the lint can't name. See [`function_value_targets`].
fn collect_targets<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx Expr<'tcx>,
    caller: DefId,
    targets: &mut Targets<'tcx>,
    depth: usize,
) -> bool {
    /// How deeply to follow nested branches, so a long chain can't loop.
    const DEPTH: usize = 16;
    if depth > DEPTH {
        return false;
    }
    let expr = match value_origin(cx, expr, caller) {
        Some(ValueOrigin::Parameter(param)) if !param.reassignable => {
            targets.params.push(param);
            return true;
        }
        Some(ValueOrigin::Other(expr)) => expr,
        Some(ValueOrigin::Parameter(_)) | None => return false,
    };
    let typeck = cx.typeck_results();
    let ty = typeck.expr_ty(expr);
    if ty.is_never() {
        return true;
    }
    let mut follow = |expr| collect_targets(cx, expr, caller, targets, depth + 1);
    match expr.kind {
        ExprKind::Path(_) => match *ty.kind() {
            ty::FnDef(def_id, _)
                if matches!(cx.tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn) =>
            {
                targets.named.push(expr);
                true
            }
            _ => false,
        },
        ExprKind::Block(block, _) => block.expr.is_some_and(follow),
        ExprKind::If(_, then, Some(otherwise)) => follow(then) && follow(otherwise),
        ExprKind::Match(_, arms, _) => arms.iter().all(|arm| follow(arm.body)),
        ExprKind::Cast(inner, _) => follow(inner),
        _ => false,
    }
}

/// `ty` without references and the smart pointers a callback is commonly
/// held in (`Box`, `Rc`, `Arc`), which are called just like what they hold.
fn peel_smart_pointers<'tcx>(cx: &LateContext<'tcx>, mut ty: Ty<'tcx>) -> Ty<'tcx> {
    loop {
        ty = ty.peel_refs();
        match *ty.kind() {
            ty::Adt(adt, args)
                if adt.is_box()
                    || matches!(
                        cx.tcx
                            .get_diagnostic_name(adt.did())
                            .as_ref()
                            .map(|name| name.as_str()),
                        Some("Rc" | "Arc")
                    ) =>
            {
                ty = args.type_at(0);
            }
            _ => return ty,
        }
    }
}

/// Whether a value of type `ty` (with references and smart pointers peeled,
/// see [`peel_smart_pointers`]) is a function value whose target its type
/// does not name: a `fn` pointer, a `dyn Fn*`, or a generic parameter or
/// `impl Trait` bounded by `Fn*`. Called through one of the function's own
/// parameters, it is a callback (#22).
fn is_callback_type<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
    let tcx = cx.tcx;
    let ty = peel_smart_pointers(cx, ty);
    matches!(ty.kind(), ty::FnPtr(..)) || bounded_by(cx, ty, |trait_id| tcx.is_fn_trait(trait_id))
}

/// Whether a value of type `ty`, with references and smart pointers
/// peeled, is a stream whose type the function does not know: a `dyn` or a
/// generic parameter (`impl Trait` in argument position included) bounded
/// by `std::io::Read`, `Write`, `BufRead` or `Seek` (see [`is_io_trait`]).
/// Called through, or handed on, it is checked against the trait's entries,
/// and the caller is charged where it supplies a concrete one (*A stream the
/// function is handed*). `fmt::Write`, `fmt::Formatter` and `Hasher` are
/// not I/O traits, so not streams here.
fn is_stream_type<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
    let ty = peel_smart_pointers(cx, ty);
    bounded_by(cx, ty, |trait_id| is_io_trait(cx.tcx, trait_id))
}

/// Whether `ty` is a `dyn` whose principal trait, or a generic parameter or
/// opaque type with a bound on a trait, that `is_trait` accepts.
fn bounded_by<'tcx>(
    cx: &LateContext<'tcx>,
    ty: Ty<'tcx>,
    is_trait: impl Fn(DefId) -> bool,
) -> bool {
    let tcx = cx.tcx;
    match *ty.kind() {
        ty::Dynamic(predicates, ..) => predicates.principal_def_id().is_some_and(is_trait),
        ty::Param(_) => cx.param_env.caller_bounds().any(|clause| {
            clause.as_trait_clause().is_some_and(|bound| {
                let bound = bound.skip_binder();
                bound.self_ty() == ty && is_trait(bound.def_id())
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
                .is_some_and(|bound| is_trait(bound.skip_binder().def_id()))
        }),
        _ => false,
    }
}

/// Reports a call through a function value: a function pointer, a `dyn Fn`,
/// a generic `F: Fn`, or a closure made somewhere else. Which function runs
/// is decided at run time, so its effects are unknown.
fn report_value_call<'tcx>(
    cx: &LateContext<'tcx>,
    site: &Site<'_>,
    ty: Ty<'tcx>,
    callee: &'tcx Expr<'tcx>,
) {
    let lint = unknown_call_lint(site).name_lower();
    let mut notes = vec![
        "only calls to a named function or method, to a closure written in the same function, or \
         to one of the function's own parameters (a callback, which its callers answer for where \
         they pass it) can be checked; a function value read from a field, returned by a call or \
         bound by a pattern could be any function"
            .to_owned(),
    ];
    let mut help = format!(
        "call a function with a `#[warrant(...)]` claim by name instead, or take the function \
         value as a parameter so that callers answer for it, or, once you have checked every \
         function this can be, allow `{lint}` here"
    );
    // A table of functions in a `const` or `static` (#73): the lint does not
    // look into it, whatever its entries claim (*Known limits: function
    // values*), so say what to do instead.
    if let Some((kind, table)) = table_item(cx, callee, site.caller) {
        notes.push(format!(
            "the function value is read from the {kind} `{table}`, a table the lint does not \
             look into: a call through it is unknown even when every function in it has claims"
        ));
        help = format!(
            "to have each function checked, call it by name in a `match` instead of through \
             `{table}` (`match i {{ 0 => linear(x), _ => quadratic(x) }}`), or have a `match` \
             pick the function (`let f = match i {{ 0 => linear, _ => quadratic }};`); \
             otherwise give every function in `{table}` a `#[warrant(...)]` claim that keeps to \
             this function's, and, once you have checked them, allow `{lint}` here"
        );
    }
    report_unknown_call(
        cx,
        site,
        site.span,
        inherited_context(cx, site),
        UnknownCall {
            what: format!("calls a function value of type `{ty}`, whose effects are unknown"),
            notes,
            help,
            callee: format!("a function value of type `{ty}`"),
        },
        None,
    );
}

/// The `const` or `static` item a function value `expr`, in the body of
/// `caller`, is read from, if it is plainly one (#73): followed back as
/// [`value_origin`] does, then through indexing, fields, borrows and
/// dereferences to a path to the item (`CURVES[i]`, `&TABLE.hooks[0]`).
/// With the word for its kind, and its path.
fn table_item<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx Expr<'tcx>,
    caller: DefId,
) -> Option<(&'static str, String)> {
    /// How many projections to follow, so a long chain can't loop.
    const STEPS: usize = 16;
    let ValueOrigin::Other(mut expr) = value_origin(cx, expr, caller)? else {
        return None;
    };
    for _ in 0..STEPS {
        match expr.kind {
            ExprKind::Index(base, ..)
            | ExprKind::Field(base, _)
            | ExprKind::AddrOf(_, _, base)
            | ExprKind::Unary(UnOp::Deref, base)
            | ExprKind::DropTemps(base) => expr = base,
            ExprKind::Path(ref qpath) => {
                let kind = match cx.qpath_res(qpath, expr.hir_id) {
                    Res::Def(DefKind::Const | DefKind::AssocConst, def_id) => ("`const`", def_id),
                    Res::Def(DefKind::Static { .. }, def_id) => ("`static`", def_id),
                    _ => return None,
                };
                let path = with_no_trimmed_paths!(cx.tcx.def_path_str(kind.1));
                return Some((kind.0, path));
            }
            _ => return None,
        }
    }
    None
}

/// The trait method a future's `poll` is, as table keys name it.
const FUTURE_POLL: &str = "std::future::Future::poll";

/// The table key for polling a future of type `ty`, `"<type>::poll"`, if
/// it is a named type from another crate that polls on its own: not a
/// `Pin` or `Box`, which poll the future they hold.
fn named_future_key(tcx: TyCtxt<'_>, ty: Ty<'_>) -> Option<String> {
    let ty = ty.peel_refs();
    let ty::Adt(adt, _) = ty.kind() else {
        return None;
    };
    if adt.did().is_local() || adt.is_box() || adt.is_pin() {
        return None;
    }
    Some(format!("{}::poll", paths::type_path(tcx, ty)?))
}

/// The expression that made the future `awaited`: `awaited` itself, or,
/// for a local bound once by `let` to a value, that value (#65).
fn made_from<'a, 'tcx>(cx: &LateContext<'tcx>, awaited: &'a Expr<'tcx>) -> &'a Expr<'tcx> {
    if let ExprKind::Path(ref qpath) = awaited.kind
        && let Res::Local(binding) = cx.qpath_res(qpath, awaited.hir_id)
        && let Node::Pat(pat) = cx.tcx.hir_node(binding)
        && let PatKind::Binding(BindingMode(_, Mutability::Not), _, _, None) = pat.kind
        && let Node::LetStmt(local) = cx.tcx.parent_hir_node(binding)
        && local.pat.hir_id == binding
        && let Some(init) = local.init
        && !init.span.from_expansion()
    {
        return init;
    }
    awaited
}

/// Whether `awaited` builds its value in place: a struct literal or a call
/// to a tuple struct's constructor, not a function that returns a future.
fn built_here(cx: &LateContext<'_>, awaited: &Expr<'_>) -> bool {
    match awaited.kind {
        ExprKind::Struct(..) => true,
        ExprKind::Call(callee, _) => matches!(
            *cx.typeck_results().expr_ty(callee).kind(),
            ty::FnDef(def_id, _) if matches!(cx.tcx.def_kind(def_id), DefKind::Ctor(..))
        ),
        _ => false,
    }
}

/// The call that made a future, when it is a call (#65).
enum MadeBy {
    /// A call to the named function.
    Call(String),
    /// A call through a function value.
    Value,
}

/// The call `awaited` is, if it is one that returns the future rather than
/// a constructor that builds it ([`built_here`]).
fn made_by_call(cx: &LateContext<'_>, awaited: &Expr<'_>) -> Option<MadeBy> {
    let tcx = cx.tcx;
    if built_here(cx, awaited) {
        return None;
    }
    let def_id = match awaited.kind {
        ExprKind::MethodCall(..) => cx.typeck_results().type_dependent_def_id(awaited.hir_id),
        ExprKind::Call(callee, _) => match *cx.typeck_results().expr_ty(callee).kind() {
            ty::FnDef(def_id, _) => Some(def_id),
            _ => return Some(MadeBy::Value),
        },
        _ => return None,
    }?;
    let name = if def_id.is_local() {
        fn_name(tcx, def_id)
    } else {
        paths::function_path(tcx, def_id).unwrap_or_else(|| fn_name(tcx, def_id))
    };
    Some(MadeBy::Call(name))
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
    /// What it calls whose claims are unknown, as the warning about an impl
    /// whose quiet check finds the call names it: "`ext::send`".
    callee: String,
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

/// Reports a call whose effects are unknown under the lint
/// [`unknown_call_lint`] picks, saying which claim it leaves unchecked.
/// `named` is set for a call to a named callee, so that later calls to it
/// in the same function can be reported briefly (see [`Warrant::flush`]).
fn report_unknown_call(
    cx: &LateContext<'_>,
    site: &Site<'_>,
    span: Span,
    context: Context,
    call: UnknownCall,
    named: Option<Named>,
) {
    let what = call.what;
    let mut notes = context.notes;
    notes.extend(call.notes);
    let checked = site.caller_claims.checked_properties();
    if !checked.is_empty() {
        // One diagnostic per call, naming every claim it leaves unverified,
        // with one way to weaken them all (added in `emit`), offered only as
        // the alternative to giving the call claims.
        let names = checked
            .iter()
            .map(|property| format!("`{property}`"))
            .collect::<Vec<_>>()
            .join(" and ");
        let (verb, pronoun) = if checked.len() == 1 {
            ("is", "it")
        } else {
            ("are", "them")
        };
        let unknown = if checked.contains(&Property::Deterministic) {
            "claims"
        } else {
            "effects"
        };
        notes.push(format!(
            "{names} {verb} checked against every call in the body, so a call with unknown \
             {unknown} leaves {pronoun} unverified"
        ));
    }
    let message = headline(site, Headline::Unknown, &what);
    let repeat = named.map(|named| Repeat {
        callee: named.callee,
        brief: ClaimDiag {
            message: message.clone(),
            span_notes: Vec::new(),
            notes: named.passed.into_iter().collect(),
            helps: Vec::new(),
        },
        key: named.key,
    });
    emit(
        cx,
        site,
        unknown_call_lint(site),
        span,
        ClaimDiag {
            message,
            span_notes: context.span_notes,
            notes,
            helps: vec![call.help],
        },
        what,
        Grouping {
            merge: None,
            repeat,
            problem: None,
            unknown: Some(call.callee),
            ..Grouping::default()
        },
        Headline::Unknown,
    );
}

/// For an unknown call that leaves `properties` unverified, the way out
/// that does not give the call claims, in one sentence: weaker claims, under
/// which the call is only a warning, since the call is an error while any
/// property is still checked.
fn weaken_help(site: &Site<'_>, properties: &[Property]) -> String {
    let caller = site.caller_name;
    let ways = match site.inherited {
        None => weaken_ways(site.caller_claims).0,
        Some(trait_fn) => properties
            .iter()
            .map(|&property| match property {
                Property::Pure => format!(
                    "move this call out of `{caller}`, or weaken `pure` on `{}`",
                    trait_fn.name
                ),
                property => format!(
                    "give `{caller}` its own `#[warrant(assert({property}), ...)]` if it is {} \
                     all the same (nothing will check it)",
                    really(property)
                ),
            })
            .collect::<Vec<_>>()
            .join("; and "),
    };
    let (claims, them) = if properties.len() == 1 {
        ("the claim", "it")
    } else {
        ("these claims", "them")
    };
    if site.default.is_some() && site.inherited.is_none() {
        return format!(
            "otherwise, if `{caller}` can't keep {claims}, give it its own `#[warrant(...)]` with \
             weaker claims: {ways}"
        );
    }
    format!("otherwise, if `{caller}` can't keep {claims}, weaken {them}: {ways}")
}

/// How to weaken `claims`, declared on a function, so that an unknown call
/// in its body is only a warning: one sentence, and the claims it suggests
/// writing instead, as text (`effects(...)` where the reader fills in the
/// effects; empty for no `#[warrant]` at all).
///
/// Every suggestion must be valid claims that check no property against
/// the body. `deterministic`, asserted or not, allows no effect but
/// `may_panic`, so a function that keeps it can't declare others, and one
/// that also says `idempotent` (implied) or `pure` must drop them: a
/// `pure` or checked `idempotent` left beside `assert(deterministic)` would
/// still be checked. The unit test `weaken_suggests_valid_claims` parses
/// every suggestion for every combination of claims.
fn weaken_ways(claims: &Claims) -> (String, Vec<String>) {
    let checked = claims.checked_properties();
    let deterministic = claims.is_deterministic();
    let idempotent = claims.properties.contains(&Property::Idempotent)
        && !claims.is_asserted(Property::Idempotent);
    let pure = claims.is_pure();
    let with = |change: &dyn Fn(&mut Claims)| {
        let mut claims = claims.clone();
        change(&mut claims);
        claims.to_string()
    };
    let placeholder = "effects(...)".to_owned();
    let retry_form = "assert(idempotent), effects(...)".to_owned();

    if !deterministic {
        return match (pure, idempotent) {
            (true, false) => (
                "declare the `effects(...)` it has instead of `pure`".to_owned(),
                vec![placeholder],
            ),
            (true, true) => (
                format!(
                    "declare the `effects(...)` it has instead of `pure`, and drop `idempotent`, \
                     or write `#[warrant({retry_form})]` if it is safe to retry all the same \
                     (nothing will check it)"
                ),
                vec![placeholder, retry_form],
            ),
            _ => {
                // `idempotent` alone is checked.
                let asserted = with(&|c| {
                    c.asserted.insert(Property::Idempotent);
                });
                let dropped = with(&|c| {
                    c.properties.remove(&Property::Idempotent);
                });
                (
                    "write `assert(idempotent)` instead of `idempotent` if it is safe to retry \
                     all the same (nothing will check it), or drop `idempotent`"
                        .to_owned(),
                    vec![asserted, dropped],
                )
            }
        };
    }
    if checked == [Property::Deterministic] && !idempotent {
        let asserted = with(&|c| {
            c.asserted.insert(Property::Deterministic);
        });
        let dropped = with(&|c| {
            c.properties.remove(&Property::Deterministic);
        });
        return (
            "write `assert(deterministic)` instead of `deterministic` if it is deterministic all \
             the same (nothing will check it), or drop `deterministic`"
                .to_owned(),
            vec![asserted, dropped],
        );
    }
    // `deterministic` with `pure` or `idempotent`, checked or asserted.
    let kept = Claims {
        effects: claims.effects.clone(),
        properties: [Property::Deterministic].into(),
        asserted: [Property::Deterministic].into(),
    }
    .to_string();
    let mut dropped = vec![if claims.is_asserted(Property::Deterministic) {
        "`assert(deterministic)`"
    } else {
        "`deterministic`"
    }];
    if pure {
        dropped.push("`pure`");
    }
    if idempotent {
        dropped.push("`idempotent`");
    }
    let implied = if idempotent {
        ", and it implies `idempotent`"
    } else {
        ""
    };
    let mut sentence = format!(
        "if it is deterministic all the same (so it has no effect but `may_panic`), write \
         `#[warrant({kept})]` instead (nothing will check it{implied}); otherwise drop {} and \
         declare the `effects(...)` it has",
        join_list(dropped.iter().map(|name| (*name).to_owned()).collect())
    );
    let mut forms = vec![kept, placeholder];
    if idempotent {
        sentence.push_str(&format!(
            ", as `#[warrant({retry_form})]` if it is safe to retry all the same"
        ));
        forms.push(retry_form);
    }
    (sentence, forms)
}

/// What a function that keeps `property` is, completing "it is ...".
fn really(property: Property) -> &'static str {
    match property {
        Property::Idempotent => "safe to retry",
        Property::Deterministic => "deterministic",
        Property::Pure => "pure",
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
#[derive(Clone)]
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
    /// A call through a function value of this type, written as this
    /// callee expression: which function runs is not known from the type.
    Value(Ty<'tcx>, &'tcx Expr<'tcx>),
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
                        // The calls a `for` loop or `?` desugars to record
                        // their generic arguments only in the callee's type.
                        let mut args = typeck.node_args(callee.hir_id);
                        if args.len() != cx.tcx.generics_of(def_id).count()
                            && let ty::FnDef(fn_id, fn_args) = *typeck.expr_ty(callee).kind()
                            && fn_id == def_id
                        {
                            args = fn_args.skip_binder();
                        }
                        return call(def_id, args, arg_exprs);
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
                    if cx.tcx.typeck_root_def_id(def_id) == cx.tcx.typeck_root_def_id(caller) =>
                {
                    None
                }
                _ => Some(CallKind::Value(ty, callee)),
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
        // A call whose generic arguments could not be read (`call_of` takes
        // them from the callee's type when typeck records none, as for a
        // `for` loop's): its first argument is the receiver, so its type is
        // the type called on.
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
    // Without all its generic arguments (`call_of` could not read them), or
    // with ones still under a binder, the impl can't be selected.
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

/// For a call to trait method `def_id` with generic arguments `args`, the
/// impl key of the method that runs (#78, [`paths::impl_key`]), if the
/// trait has generic arguments and they are known here.
fn impl_key_of_call<'tcx>(
    cx: &LateContext<'tcx>,
    def_id: DefId,
    args: GenericArgsRef<'tcx>,
) -> Option<String> {
    let tcx = cx.tcx;
    if !is_trait_method(cx, def_id)
        || args.len() != tcx.generics_of(def_id).count()
        || args.has_escaping_bound_vars()
    {
        return None;
    }
    let trait_id = tcx.parent(def_id);
    if tcx.generics_of(trait_id).count() < 2 {
        return None;
    }
    let typing_env = cx.typing_env().with_post_analysis_normalized(tcx);
    let args = tcx
        .try_normalize_erasing_regions(typing_env, ty::Unnormalized::new_wip(args))
        .ok()?;
    let trait_ref = ty::TraitRef::from_assoc(tcx, trait_id, args);
    if trait_ref.has_param() {
        return None;
    }
    let trait_ref = reveal_self(tcx, typing_env, trait_ref);
    // `file.into()` runs std's blanket `impl<T, U: From<T>> Into<U> for T`,
    // which is `U::from(file)`: its key is the `From` impl's, so the type's
    // own prefix entry (`std::fs::*`) does not decide what the conversion
    // does.
    if tcx.is_diagnostic_item(sym::Into, trait_id)
        && let Some(from) = tcx.get_diagnostic_item(sym::From)
        && let Ok(Some(instance)) = ty::Instance::try_resolve(tcx, typing_env, def_id, args)
        && let ty::InstanceKind::Item(item) = instance.def
        && let Some(impl_id) = tcx.impl_of_assoc(item)
        && matches!(tcx.type_of(impl_id).skip_binder().kind(), ty::Param(_))
    {
        let [this, target] = trait_ref.args.as_slice() else {
            return None;
        };
        let from = ty::TraitRef::new(tcx, from, [*target, *this]);
        return paths::impl_key(tcx, from, "from");
    }
    paths::impl_key(tcx, trait_ref, tcx.item_name(def_id).as_str())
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

/// The macro call in the user's code that `expr` is part of, if any: the
/// outermost `name!(..)` call its span comes from, or, for an expression
/// written as a macro argument, the one an enclosing expression in the
/// same item comes from. Desugarings (`?`, `for`, `.await`) and attribute
/// and derive macros are not macro calls here.
fn macro_call(tcx: TyCtxt<'_>, expr: &Expr<'_>) -> Option<Span> {
    if let Some(call) = bang_macro_call(expr.span) {
        return Some(call);
    }
    for (_, node) in tcx.hir_parent_iter(expr.hir_id) {
        match node {
            Node::Expr(parent) => {
                if let Some(call) = bang_macro_call(parent.span) {
                    return Some(call);
                }
            }
            Node::Item(_) | Node::ImplItem(_) | Node::TraitItem(_) | Node::ForeignItem(_) => {
                break;
            }
            _ => {}
        }
    }
    None
}

/// The outermost `name!(..)` call `span` was expanded from, if any.
fn bang_macro_call(mut span: Span) -> Option<Span> {
    let mut call = None;
    while span.from_expansion() {
        let data = span.ctxt().outer_expn_data();
        if let ExpnKind::Macro(MacroKind::Bang, _) = data.kind {
            call = Some(data.call_site);
        }
        span = data.call_site;
    }
    call
}

/// How a diagnostic names a function. One outside std (the crate being
/// checked, the rest of the workspace, other dependencies) is named by its
/// path in the claims snapshot, `snapshot::snapshot_path` (#29): no
/// lifetimes, and an impl's generic arguments only where they tell impls
/// apart (`Reader::first` for a method in `impl<'a> Reader<'a>`, not
/// rustc's `Reader::<'a>::first`), so a name copied from an error can be
/// searched for in the snapshot. One in another crate starts with that
/// crate's name (`store::db::save`), as in the table keys a user writes for
/// it; the crate's own snapshot file leaves it out. A std function is named
/// as rustc prints it; a std callee with a table entry is named by its key
/// instead, where it is resolved.
fn fn_name(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    if paths::is_std(tcx, def_id) {
        tcx.def_path_str(def_id)
    } else {
        snapshot::snapshot_path(tcx, def_id)
    }
}

/// The claims declared on `def_id`, read from the marker `warrant-macros`
/// leaves behind: the doc attribute that ends with `<!-- warrant/2 -->`,
/// wherever it is among the item's attributes. The first doc attribute with
/// such a tag decides; if it is not exactly what the macro writes (another
/// version, a hand-written look-alike), the function has no claims and its
/// callers report it as unknown, as for an old `@warrant/1` marker, which
/// has no tag.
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
            // Calls whose only panic an argument's shape rules out (#83).
            "std_shape_pass",
            "std_shape_fail",
            "traits_pass",
            "traits_fail",
            "traits_table_pass",
            "traits_table_fail",
            // A crate with no claims at all (#34).
            "traits_table_unclaimed",
            "calls_pass",
            "calls_fail",
            "callbacks_pass",
            "callbacks_fail",
            "det_pass",
            "det_fail",
            "io_pass",
            "io_fail",
            "fmt_pass",
            "fmt_fail",
            "drop_pass",
            "drop_fail",
            // `Stdio` made from a handle, charged at the conversion (#78).
            "stdio_pass",
            "stdio_fail",
            // Local helpers with no claims, followed from functions with
            // claims (#66).
            "helpers_pass",
            "helpers_fail",
            // Lazy statics, forced where the lint sees their initialiser,
            // and elsewhere (#85).
            "lazy_pass",
            "lazy_fail",
            // `wire(version = PATH)` claims (M4a).
            "wire_pass",
            "wire_fail",
            // `roundtrip(PATH)` and `canonical(PATH)` claims (M4b).
            "codec_pass",
            "codec_fail",
        ] {
            Test::example(NAME, example).run();
        }
    }

    /// Fixtures built as test harnesses (`--test`): the evidence for codec
    /// claims in tests (M4b) and golden bytes for wire groups (M4c), seen
    /// through `warrant_tested`.
    #[test]
    fn ui_tests() {
        for example in ["tested_evidence", "tested_one_side", "tested_golden"] {
            Test::example(NAME, example).rustc_flags(["--test"]).run();
        }
    }

    /// Which local functions a claims-table entry may cover (#22): only
    /// those a macro from another crate generated, of any kind.
    #[test]
    fn table_covers_only_functions_generated_elsewhere() {
        use super::Written;
        use rustc_span::MacroKind;

        assert!(!Written::ByHand.table_may_cover());
        assert!(!Written::ByCompiler.table_may_cover());
        for kind in [MacroKind::Bang, MacroKind::Attr, MacroKind::Derive] {
            let by = |local| Written::ByMacro { kind, local };
            assert!(
                by(Some(false)).table_may_cover(),
                "{kind:?} from another crate"
            );
            assert!(
                !by(Some(true)).table_may_cover(),
                "{kind:?} from this crate"
            );
            assert!(
                !by(None).table_may_cover(),
                "{kind:?} from an unknown macro"
            );
        }
    }

    /// Every claim form the weaken help suggests, for every combination of
    /// claims that leaves a property checked, is valid and checks nothing
    /// against the body, so the unknown call becomes a warning (#22).
    #[test]
    fn weaken_suggests_valid_claims() {
        use super::weaken_ways;
        use warrant_core::Claims;

        let parts = [
            "pure",
            "idempotent",
            "deterministic",
            "assert(idempotent)",
            "assert(deterministic)",
            "effects(may_panic)",
            "effects(fs)",
        ];
        let mut tried = 0;
        for mask in 1u32..(1 << parts.len()) {
            let text: Vec<&str> = (0..parts.len())
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| parts[i])
                .collect();
            let Ok(claims) = Claims::parse(&text.join(", ")) else {
                continue;
            };
            if claims.checked_properties().is_empty() {
                continue;
            }
            tried += 1;
            let (sentence, forms) = weaken_ways(&claims);
            assert!(!forms.is_empty(), "{claims}: no way out");
            for form in &forms {
                // No `#[warrant]` at all is a way out too.
                if form.is_empty() {
                    continue;
                }
                let form = form.replace("effects(...)", "effects(fs)");
                let weakened = Claims::parse(&form)
                    .unwrap_or_else(|e| panic!("{claims}: suggests invalid `{form}`: {e}"));
                assert!(
                    weakened.checked_properties().is_empty(),
                    "{claims}: suggests `{form}`, which still checks {:?}",
                    weakened.checked_properties()
                );
            }
            // Every form printed whole is one of those checked above.
            for printed in sentence.split("#[warrant(").skip(1) {
                let printed = printed.split(")]").next().expect("closed");
                assert!(
                    forms.iter().any(|form| form == printed),
                    "{claims}: prints `{printed}`, not among {forms:?}"
                );
            }
        }
        assert!(tried >= 10, "only {tried} combinations tried");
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
        // Default claims for a module or a whole crate (#23).
        Test::example(NAME, "default_pass")
            .dylint_toml(include_str!("../ui/default_pass.dylint.toml"))
            .run();
        Test::example(NAME, "default_fail")
            .dylint_toml(include_str!("../ui/default_fail.dylint.toml"))
            .run();
        // Anonymous constants in bodies and derived impls (#24).
        Test::example(NAME, "consts_pass")
            .dylint_toml(include_str!("../ui/consts_pass.dylint.toml"))
            .run();
        // The standard library's implicit panics, charged (#57).
        Test::example(NAME, "implicit_pass")
            .dylint_toml(include_str!("../ui/implicit_pass.dylint.toml"))
            .run();
        Test::example(NAME, "implicit_fail")
            .dylint_toml(include_str!("../ui/implicit_fail.dylint.toml"))
            .run();
        // The run-time checks of built-in operators, charged (#70).
        Test::example(NAME, "implicit_ops_pass")
            .dylint_toml(include_str!("../ui/implicit_ops_pass.dylint.toml"))
            .run();
        Test::example(NAME, "implicit_ops_fail")
            .dylint_toml(include_str!("../ui/implicit_ops_fail.dylint.toml"))
            .run();
        // Operators whose operands' ranges, worked out from the expression
        // alone, rule the panic out (#82).
        Test::example(NAME, "implicit_range_pass")
            .dylint_toml(include_str!("../ui/implicit_range_pass.dylint.toml"))
            .run();
        Test::example(NAME, "implicit_range_fail")
            .dylint_toml(include_str!("../ui/implicit_range_fail.dylint.toml"))
            .run();
        // `const fn`s that only ever run at compile time, not read (#76).
        Test::example(NAME, "implicit_const_pass")
            .dylint_toml(include_str!("../ui/implicit_const_pass.dylint.toml"))
            .run();
        Test::example(NAME, "implicit_const_fail")
            .dylint_toml(include_str!("../ui/implicit_const_fail.dylint.toml"))
            .run();
        // With overflow checks off, `overflow` has nothing to charge.
        Test::example(NAME, "implicit_wrap_pass")
            .dylint_toml(include_str!("../ui/implicit_wrap_pass.dylint.toml"))
            .rustc_flags(["-C", "overflow-checks=off"])
            .run();
        // `implicit_panics` per module (#113): each function charged by
        // its own module's value, the longest key deciding.
        Test::example(NAME, "implicit_modules_fail")
            .dylint_toml(include_str!("../ui/implicit_modules_fail.dylint.toml"))
            .run();
        // Both forms at once: not valid TOML, so nothing is read.
        Test::example(NAME, "implicit_both_config")
            .dylint_toml(include_str!("../ui/implicit_both_config.dylint.toml"))
            .run();
        // Casts whose result depends on the pointer width (#72).
        Test::example(NAME, "det_width_pass")
            .dylint_toml(include_str!("../ui/det_width_pass.dylint.toml"))
            .run();
        Test::example(NAME, "det_width_fail")
            .dylint_toml(include_str!("../ui/det_width_fail.dylint.toml"))
            .run();
        // With implicit panics charged too: forms that pass both (#79).
        Test::example(NAME, "det_width_panics_pass")
            .dylint_toml(include_str!("../ui/det_width_panics_pass.dylint.toml"))
            .run();
        Test::example(NAME, "det_width_panics_fail")
            .dylint_toml(include_str!("../ui/det_width_panics_fail.dylint.toml"))
            .run();
        // Under `--cap-lints`, as `cargo warrant prove` builds a crate
        // whose denied findings would stop cargo (#110), findings are
        // warnings and no snapshot is written.
        let capped = format!("{}/ui/capped", env!("CARGO_MANIFEST_DIR"));
        Test::example(NAME, "capped_fail")
            .dylint_toml(include_str!("../ui/capped_fail.dylint.toml"))
            .rustc_flags(["--cap-lints=warn"])
            .run();
        assert!(
            !std::path::Path::new(&capped).exists(),
            "the lint wrote a claims snapshot to `ui/capped` under `--cap-lints`"
        );
        // Proofs by a verifier, read from `ui/proofs` (M3c): fresh ones
        // discharge the panics charged in their functions' bodies; stale
        // ones, `requires`, entries for no function and files whose header
        // is not what `prove` writes now do not.
        // The snapshots they write carry the `by(..)` marks: each must be
        // the committed file, byte for byte.
        let committed = proofs_snapshots();
        Test::example(NAME, "proofs_pass")
            .dylint_toml(include_str!("../ui/proofs_pass.dylint.toml"))
            .run();
        Test::example(NAME, "proofs_fail")
            .dylint_toml(include_str!("../ui/proofs_fail.dylint.toml"))
            .run();
        // A `requires` callee charges a caller only where the caller's own
        // module selects the kind of a panic its proof discharges (#113).
        Test::example(NAME, "implicit_requires_fail")
            .dylint_toml(include_str!("../ui/implicit_requires_fail.dylint.toml"))
            .run();
        // A file whose header is not what `cargo warrant prove` writes now
        // (#102) honours nothing.
        Test::example(NAME, "proofs_header_fail")
            .dylint_toml(include_str!("../ui/proofs_header_fail.dylint.toml"))
            .run();
        assert_eq!(
            proofs_snapshots(),
            committed,
            "the proofs fixtures' snapshots in `ui/proofs` changed; the new files are in place: review them with `git diff`, and commit them if they are right"
        );
    }

    /// The claims snapshots of the proofs fixtures, as they are on disk.
    fn proofs_snapshots() -> Vec<String> {
        [
            "proofs_pass",
            "proofs_fail",
            "proofs_header_fail",
            "implicit_requires_fail",
        ]
        .iter()
        .map(|name| {
            let path = format!("{}/ui/proofs/{name}.bin.claims", env!("CARGO_MANIFEST_DIR"));
            std::fs::read_to_string(&path).unwrap_or_default()
        })
        .collect()
    }
}
