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
//!
//! Golden bytes (M4c): each call to `warrant_testing::golden(path, values,
//! encode)` in a test's code is evidence for the wire group of each root
//! its encode argument reaches, read as above: a root of this crate (a
//! function with a `wire(...)` claim), or any function of the workspace of
//! another crate, which `cargo-warrant` matches against the roots' keys in
//! that crate's `wire` records. `path` must be a string literal: the file
//! is recorded by its path from the workspace root (`CARGO_MANIFEST_DIR`,
//! the package's directory, joined with the literal), as `golden` records
//! (facts v17). Any other path is evidence for nothing.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use rustc_ast::LitKind;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{Expr, ExprKind, HirId};
use rustc_lint::LateContext;
use rustc_middle::hir::nested_filter::OnlyBodies;
use rustc_middle::ty::{self, GenericArgsRef, TyCtxt, TypeVisitableExt, TypeckResults};
use rustc_span::Span;
use warrant_core::facts::{CodecProperty, Golden, Tested};

use crate::codec::{self, Claim};
use crate::{ClaimDiag, WARRANT_TESTED, snapshot};

/// The crate whose functions are the checks.
const CHECKS_CRATE: &str = "warrant_testing";

/// The test unit's `tested` and `golden` records, sorted, reporting
/// `warrant_tested` at each check. `in_workspace` says whether a function
/// is the workspace's; `claimed` whether a local function has claims of
/// its own (a marker).
pub fn records(
    cx: &LateContext<'_>,
    in_workspace: &dyn Fn(DefId) -> bool,
    claimed: &dyn Fn(DefId) -> bool,
) -> (Vec<Tested>, Vec<Golden>) {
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
        roots: crate::wire::root_functions(tcx),
    };
    let mut records = BTreeSet::new();
    let mut golden = BTreeSet::new();
    for (test, name) in tests(tcx) {
        for check in finder.checks(test) {
            match &check.kind {
                Kind::Codec(property) => {
                    let pairs = finder.pairs(&check);
                    report(cx, &finder, &name, &check, *property, &pairs);
                    for (encoder, decoder) in pairs {
                        records.insert(Tested {
                            test: name.clone(),
                            property: *property,
                            encoder: codec::keyed(tcx, encoder),
                            decoder: codec::keyed(tcx, decoder),
                        });
                    }
                }
                Kind::Golden(path) => {
                    let roots = finder.roots(&check);
                    report_golden(cx, &finder, &name, &check, path, &roots);
                    let Ok(path) = path else {
                        continue;
                    };
                    for root in roots {
                        golden.insert(Golden {
                            test: name.clone(),
                            root: codec::keyed(tcx, root),
                            path: path.clone(),
                        });
                    }
                }
            }
        }
    }
    (records.into_iter().collect(), golden.into_iter().collect())
}

/// Where the golden file a `golden` call names with the string literal
/// `literal` is, as its path from the workspace root with `/` between its
/// parts; or why the lint can't record it.
fn golden_path(literal: &str) -> Result<String, String> {
    use std::path::{Component, Path, PathBuf};
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR").ok_or_else(|| {
        "the lint can't tell which package the test is in: `CARGO_MANIFEST_DIR` is not set"
            .to_owned()
    })?;
    let root = snapshot::workspace_root()
        .map_err(|error| format!("the lint can't find the workspace's root: {error}"))?;
    // `.` and `..` resolved by name, as the file may not exist yet.
    let lexical = |path: &Path| -> PathBuf {
        let mut out = PathBuf::new();
        for part in path.components() {
            match part {
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                part => out.push(part),
            }
        }
        out
    };
    let relative = |manifest_dir: &Path, root: &Path| -> Option<Vec<String>> {
        let file = lexical(&manifest_dir.join(literal));
        let parts = file.strip_prefix(lexical(root)).ok()?;
        parts
            .components()
            .map(|part| match part {
                Component::Normal(part) => part.to_str().map(str::to_owned),
                _ => None,
            })
            .collect()
    };
    let manifest_dir = Path::new(&manifest_dir);
    let parts = relative(manifest_dir, &root)
        .or_else(|| {
            // A root or package reached through a symbolic link.
            relative(
                &manifest_dir.canonicalize().ok()?,
                &root.canonicalize().ok()?,
            )
        })
        .ok_or_else(|| format!("`{literal}` is not a file in the workspace"))?;
    let path = parts.join("/");
    if !warrant_core::wire::is_golden_path(&path) {
        return Err(format!(
            "`{literal}` can't be recorded in a wire file: name a file of the workspace whose \
             path has no backquote"
        ));
    }
    Ok(path)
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
    kind: Kind,
    /// The call.
    span: Span,
    hir_id: HirId,
    /// What its encode and decode arguments reach; `None` for an argument
    /// the lint can't follow, and for the decode argument a `golden` call
    /// does not have.
    encode: Option<HashSet<DefId>>,
    decode: Option<HashSet<DefId>>,
    /// Where the encode argument is, and the decode argument (a `golden`
    /// call's path), for the report.
    spans: (Span, Span),
}

/// Which check a call runs.
enum Kind {
    /// `roundtrip` or `canonical` (M4b).
    Codec(CodecProperty),
    /// `golden` (M4c), with the golden file's path from the workspace
    /// root, or why the lint can't record it.
    Golden(Result<String, String>),
}

/// Finds the checks a test runs and what they reach.
struct Finder<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    claims: &'a [Claim],
    helper: &'a dyn Fn(DefId) -> bool,
    in_workspace: &'a dyn Fn(DefId) -> bool,
    /// The crate's wire roots (M4c).
    roots: HashSet<LocalDefId>,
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
            "golden" => {
                let (path, encode) = (args.first()?, args.get(2)?);
                let file = match path.kind {
                    ExprKind::Lit(lit) => match lit.node {
                        LitKind::Str(literal, _) => golden_path(literal.as_str()),
                        _ => Err(NOT_A_LITERAL.to_owned()),
                    },
                    _ => Err(NOT_A_LITERAL.to_owned()),
                };
                return Some(Check {
                    kind: Kind::Golden(file),
                    span: expr.span,
                    hir_id: expr.hir_id,
                    encode: self.reach(function, typeck, encode),
                    decode: None,
                    spans: (encode.span, path.span),
                });
            }
            _ => return None,
        };
        Some(Check {
            kind: Kind::Codec(property),
            span: expr.span,
            hir_id: expr.hir_id,
            encode: self.reach(function, typeck, encode),
            decode: self.reach(function, typeck, decode),
            spans: (encode.span, decode.span),
        })
    }

    /// The functions a `golden` check's encode argument reaches that may
    /// be wire roots, sorted by key: a root of this crate, or any function
    /// of the workspace of another crate.
    fn roots(&self, check: &Check) -> Vec<DefId> {
        let Some(encode) = &check.encode else {
            return Vec::new();
        };
        let roots: BTreeMap<String, DefId> = encode
            .iter()
            .filter(|def_id| self.candidate(**def_id))
            .filter(|def_id| {
                def_id
                    .as_local()
                    .is_none_or(|local| self.roots.contains(&local))
            })
            .map(|def_id| (codec::key(self.tcx, *def_id), *def_id))
            .collect();
        roots.into_values().collect()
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
        let Kind::Codec(property) = check.kind else {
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
                            && claim.property == property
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
    property: CodecProperty,
    pairs: &[(DefId, DefId)],
) {
    let tcx = cx.tcx;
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

/// Why a `golden` call's path is not recorded, when it is not a string
/// literal.
const NOT_A_LITERAL: &str = "the lint reads the golden file's path only from a string literal";

/// Reports `warrant_tested` at the `golden` check `check` in the test
/// `test` (M4c): the wire groups it is evidence for, with its file, or,
/// when none, what its encode argument reaches and why its path is not
/// recorded.
fn report_golden(
    cx: &LateContext<'_>,
    finder: &Finder<'_, '_>,
    test: &str,
    check: &Check,
    path: &Result<String, String>,
    roots: &[DefId],
) {
    let tcx = cx.tcx;
    let names = |def_ids: &mut dyn Iterator<Item = DefId>| -> Vec<String> {
        let mut names: Vec<String> = def_ids
            .map(|def_id| format!("`{}`", codec::key(tcx, def_id)))
            .collect();
        names.sort();
        names.dedup();
        names
    };
    let (message, span_notes, notes, helps) = match path {
        Ok(path) if !roots.is_empty() => (
            format!(
                "this `golden` check in `{test}` is evidence, with `{path}`, for the wire group of \
                 {}",
                names(&mut roots.iter().copied()).join(", ")
            ),
            Vec::new(),
            if roots.iter().any(|root| !root.is_local()) {
                vec![
                    "a function of another crate counts for the wire group it is a root of"
                        .to_owned(),
                ]
            } else {
                Vec::new()
            },
            Vec::new(),
        ),
        _ => {
            let encode = match &check.encode {
                None => "the lint can't follow this encode argument: write a closure, or name \
                         the function"
                    .to_owned(),
                Some(reached) => {
                    let reached =
                        names(&mut reached.iter().copied().filter(|d| finder.candidate(*d)));
                    if !roots.is_empty() {
                        format!(
                            "this encode argument reaches {}, {}",
                            names(&mut roots.iter().copied()).join(", "),
                            if roots.iter().all(|root| root.is_local()) {
                                "with a `wire(...)` claim"
                            } else {
                                "which may be the root of a wire group"
                            }
                        )
                    } else if reached.is_empty() {
                        "this encode argument reaches no function of the workspace".to_owned()
                    } else {
                        format!(
                            "this encode argument reaches {}, and no root of a wire group (a \
                             function with a `wire(...)` claim)",
                            reached.join(", ")
                        )
                    }
                }
            };
            let mut span_notes = vec![(check.spans.0, encode)];
            if let Err(why) = path {
                span_notes.push((check.spans.1, why.clone()));
            }
            (
                format!("this `golden` check in `{test}` is evidence for no wire group"),
                span_notes,
                Vec::new(),
                vec![
                    "a `golden` check backs the wire group of each root its encode argument \
                     reaches, its file named by a string literal"
                        .to_owned(),
                ],
            )
        }
    };
    tcx.emit_node_span_lint(
        WARRANT_TESTED,
        check.hir_id,
        check.span,
        ClaimDiag {
            message,
            span_notes,
            notes,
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
