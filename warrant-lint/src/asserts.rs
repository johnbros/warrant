//! The run-time checks rustc builds into a body for built-in operators
//! (#70): MIR `Assert` terminators, which panic when their condition fails.
//!
//! Each is one of rustc's [`mir::AssertKind`]s, and `implicit_panics` in
//! `dylint.toml` selects which are charged (`warrant_core::implicit`):
//!
//! - `BoundsCheck`, built-in indexing of an array or a slice: `bounds`.
//! - `DivisionByZero`, `RemainderByZero`, and the `Overflow` of `/` and `%`
//!   (`MIN / -1`): `division`. MIR building emits them in every build.
//! - `Overflow` of `+`, `-`, `*`, `<<` and `>>`, and `OverflowNeg`:
//!   `overflow`. MIR building emits them only where overflow checks are on
//!   (`-C overflow-checks`, which follows `debug-assertions`: on in the dev
//!   profile that `cargo check`, and so `cargo dylint`, builds with). With
//!   `overflow-checks = false` the operators wrap, there is no assert, and
//!   nothing is charged: that build can't panic there.
//! - Never charged: `MisalignedPointerDereference`,
//!   `NullPointerDereference`, `NullReferenceConstructed` and
//!   `InvalidEnumConstruction` are inserted later, for code generation, and
//!   only fire on undefined behaviour in `unsafe` code, which Warrant does
//!   not model; `ResumedAfterReturn`, `ResumedAfterPanic` and
//!   `ResumedAfterDrop` are inserted later too, into a coroutine's state
//!   machine, and fire when a future is polled again after it finished,
//!   which `Future::poll`'s contract forbids its caller (an executor), not
//!   something the body does. None of them is in the MIR read here anyway.
//!
//! The MIR read is the one rustc built for borrow checking
//! (`mir_promoted`), as for drops, before any optimisation: an assert whose
//! condition rustc's constant folding would remove later is still there. So
//! the condition is folded here, with what is known in the body without
//! any flow analysis ([`Fold`]): constants, locals assigned once from them
//! (and the parts of a tuple, a struct or an array assigned once, #86),
//! and the values an operand may hold as far as its expression shows
//! (#82): the shapes #32 accepts as indices of an array (`i % N`, `i & M`),
//! `>>` by a constant, casts that keep every value, `clamp`, and the
//! operators between them. An assert that can't fail is left out: a
//! constant index below an array's length, a constant non-zero divisor
//! (and, for a signed one, not `-1`), a constant shift below the width,
//! arithmetic whose operands' ranges keep the result in its type. One that
//! always fails is a compile error already (`unconditional_panic`), and is
//! charged.
//!
//! The same folding decides the divisor of a call whose only implicit
//! panic is its divisor (#74; [`constant_argument`]): `x.div_euclid(CELL)`
//! can't panic for the reason `x / CELL` can't. And the index of a call
//! whose only panic is its index past the end (#83): `v.insert(0, x)`
//! can't panic, as no length is below `0`.
//!
//! And it decides which shifts `cargo warrant prove` records no proof of
//! (#118; [`Shifts`]): Flux checks no shift's amount, so a proof stands
//! only where the amount is bounded here.
//!
//! Constants, statics, array lengths, repeat counts, const generic
//! arguments, enum discriminants and inline `const { }` blocks are evaluated
//! at compile time, where a failing check is a compile error, not a panic:
//! they are not function bodies, and are never read here (#24).

use std::cell::RefCell;

use rustc_hir::HirId;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::mir::{
    self, AssertKind, BinOp, ClearCrossCrate, Local, Operand, ProjectionElem, Rvalue,
    StatementKind, TerminatorKind, UnOp,
};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::{Span, Spanned, Symbol, sym};
use warrant_core::implicit::{ImplicitPanics, PanicKind};

/// What an assert checks, by what it says panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check<'tcx> {
    /// An index below the length.
    Bounds,
    /// A divisor (`rem`: of `%`) that is not zero.
    NonZero { rem: bool, ty: Ty<'tcx> },
    /// Not `MIN / -1` (`rem`: `MIN % -1`) on signed `ty`.
    NotMinByMinusOne { rem: bool, ty: Ty<'tcx> },
    /// `op` (`Add`, `Sub`, `Mul`, `Shl`, `Shr`) does not overflow `ty`.
    NoOverflow {
        op: BinOp,
        ty: Ty<'tcx>,
        /// The type of the right operand: for a shift, the amount's.
        rhs: Ty<'tcx>,
    },
    /// Negation does not overflow `ty` (it is not `MIN`).
    NoNegOverflow { ty: Ty<'tcx> },
}

impl Check<'_> {
    /// The kind of implicit panic it is.
    pub fn kind(self) -> PanicKind {
        match self {
            Check::Bounds => PanicKind::Bounds,
            Check::NonZero { .. } | Check::NotMinByMinusOne { .. } => PanicKind::Division,
            Check::NoOverflow { .. } | Check::NoNegOverflow { .. } => PanicKind::Overflow,
        }
    }
}

/// An assert left in a body that may fail.
#[derive(Clone, Copy, Debug)]
pub struct Assert<'tcx> {
    pub check: Check<'tcx>,
    /// The operator's expression.
    pub span: Span,
    /// Where lint levels are read for it.
    pub hir_id: HirId,
    /// For an overflow check of `+`, `-`, `*` or negation, what its
    /// operands were found to hold (#82).
    pub ranges: Option<Ranges>,
}

/// The asserts in the body of `def` (a function, closure or coroutine)
/// whose kind `implicit` selects and that may fail, in MIR order. Nothing
/// for any other body.
pub fn asserts_in<'tcx>(
    tcx: TyCtxt<'tcx>,
    def: LocalDefId,
    implicit: &ImplicitPanics,
) -> Vec<Assert<'tcx>> {
    with_mir(tcx, def, |body| asserts_of(tcx, def, body, implicit)).unwrap_or_default()
}

/// Runs `f` on the MIR of `def` read here: the one built for borrow
/// checking, before optimisation. `None` for anything but a function,
/// closure or coroutine, or if it is gone.
pub fn with_mir<'tcx, R>(
    tcx: TyCtxt<'tcx>,
    def: LocalDefId,
    f: impl FnOnce(&mir::Body<'tcx>) -> R,
) -> Option<R> {
    if !tcx.def_kind(def).is_fn_like() {
        return None;
    }
    let (promoted, _) = tcx.mir_promoted(def);
    if !promoted.is_stolen() {
        return Some(f(&promoted.borrow()));
    }
    // A `const fn`'s MIR was elaborated for const checking first; its
    // asserts and calls are still there.
    let elaborated = tcx.mir_drops_elaborated_and_const_checked(def);
    if elaborated.is_stolen() {
        return None;
    }
    Some(f(&elaborated.borrow()))
}

/// An integer argument [`constant_argument`] folded: its bits, truncated
/// to its integer type, and that type's size in bits and signedness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstArg {
    bits: u128,
    size: u64,
    signed: bool,
}

impl ConstArg {
    pub fn is_zero(self) -> bool {
        self.bits == 0
    }

    /// Whether it is `-1` of a signed type.
    pub fn is_minus_one(self) -> bool {
        self.signed && sign_extend(self.bits, self.size) == -1
    }

    /// Its value, as written in Rust.
    pub fn value(self) -> String {
        if self.signed {
            sign_extend(self.bits, self.size).to_string()
        } else {
            self.bits.to_string()
        }
    }
}

/// The integer argument at `index` of the call of `callee` at `span` in
/// the body of `def` (a function, closure or coroutine), a divisor (#74)
/// or an index (#83), if it folds to a constant with what [`Fold`] knows: a
/// literal, a `const` item, a local assigned once from them, through the
/// operators between them; a `#[repr(transparent)]` wrapper of one integer
/// (`Wrapping(3)`, `Saturating(N)`) gives the integer. `None` if it does
/// not, if no such call is in the MIR, or if more than one is and they
/// differ.
pub fn constant_argument(
    tcx: TyCtxt<'_>,
    def: LocalDefId,
    span: Span,
    callee: DefId,
    index: usize,
) -> Option<ConstArg> {
    with_mir(tcx, def, |body| {
        if body.tainted_by_errors.is_some() {
            return None;
        }
        let fold = Fold::new(tcx, def, body);
        let mut found = None;
        for data in body.basic_blocks.iter() {
            if data.is_cleanup {
                continue;
            }
            let terminator = data.terminator();
            let TerminatorKind::Call { func, args, .. } = &terminator.kind else {
                continue;
            };
            if terminator.source_info.span != span {
                continue;
            }
            let ty::FnDef(called, _) = *func.ty(&body.local_decls, tcx).kind() else {
                continue;
            };
            if called != callee {
                continue;
            }
            let constant = fold.int_argument(&args.get(index)?.node)?;
            if found.is_some_and(|other| other != constant) {
                return None;
            }
            found = Some(constant);
        }
        found
    })
    .flatten()
}

/// What `&` bounds a shift's amount with, so that the shift can't panic and
/// is what `wrapping_shl` or `wrapping_shr` does (#127), as a program writes
/// it after `n & `: `63` for a 64-bit integer, and for `usize`, whose width
/// is the target's, `(usize::BITS - 1)`, with a cast if the amount's type,
/// `amount`, is not the `u32` that `BITS` is. `ty` is the type shifted.
pub fn shift_mask(ty: Ty<'_>, amount: Option<Ty<'_>>, bits: u64) -> String {
    if !ty.is_ptr_sized_integral() {
        return (bits - 1).to_string();
    }
    match amount.map(|amount| amount.to_string()) {
        Some(amount) if amount != "u32" => format!("({ty}::BITS as {amount} - 1)"),
        _ => format!("({ty}::BITS - 1)"),
    }
}

/// The shifts of one body whose amount can't be bounded (#118): Flux does
/// not check a shift's amount, so its verdict on a function with one does
/// not say the shift can't panic.
pub struct Shifts<'a, 'tcx> {
    /// The body as each pointer width the project builds for reads it, in
    /// bits, narrowest first.
    folds: Vec<(u64, Fold<'a, 'tcx>)>,
}

/// A shift [`Shifts`] can't bound the amount of.
pub struct Unbounded {
    /// The number of bits the amount must be below.
    pub bits: u64,
    /// The mask that would bound it ([`shift_mask`]).
    pub mask: String,
}

impl<'a, 'tcx> Shifts<'a, 'tcx> {
    /// Those of `body`, of `def`, where the project builds for pointers of
    /// `widths` bits, narrowest first.
    pub fn new(
        tcx: TyCtxt<'tcx>,
        def: LocalDefId,
        body: &'a mir::Body<'tcx>,
        widths: &[u64],
    ) -> Self {
        Shifts {
            folds: widths
                .iter()
                .map(|&width| {
                    let mut fold = Fold::new(tcx, def, body);
                    fold.pointer = Some(width);
                    (width, fold)
                })
                .collect(),
        }
    }

    /// For `value << amount` or `value >> amount` on integers, `None` if
    /// `amount` is known to be a shift `value`'s type allows at every
    /// pointer width the project builds for: a constant, or a value whose
    /// range says so (`n & 63`, `n % 64`, and for `usize`, `n & (usize::BITS
    /// - 1)`, #127). Otherwise the bits it must be below, at the first
    /// width where it may not be: the type's, and for `usize` and `isize`
    /// the pointer's.
    pub fn unbounded(&self, value: &Operand<'tcx>, amount: &Operand<'tcx>) -> Option<Unbounded> {
        self.folds.iter().find_map(|(width, fold)| {
            let decls = &fold.body.local_decls;
            let ty = value.ty(decls, fold.tcx);
            let (size, _) = fold.int(ty)?;
            let bits = if ty.is_ptr_sized_integral() {
                size.min(*width)
            } else {
                size
            };
            let amount_ty = amount.ty(decls, fold.tcx);
            let range = match fold.operand(amount, 0) {
                Some(Val::Int(value)) => {
                    let (size, signed) = fold.int(amount_ty)?;
                    if signed {
                        Some(Range::point(sign_extend(value, size)))
                    } else {
                        i128::try_from(value).ok().map(Range::point)
                    }
                }
                _ => fold.range(amount, 0),
            };
            let allowed = Range {
                lo: 0,
                hi: i128::from(bits) - 1,
            };
            if range.is_some_and(|range| range.within(allowed)) {
                return None;
            }
            Some(Unbounded {
                bits,
                mask: shift_mask(ty, Some(amount_ty), bits),
            })
        })
    }
}

fn asserts_of<'tcx>(
    tcx: TyCtxt<'tcx>,
    def: LocalDefId,
    body: &mir::Body<'tcx>,
    implicit: &ImplicitPanics,
) -> Vec<Assert<'tcx>> {
    let mut out = Vec::new();
    if body.tainted_by_errors.is_some() {
        return out;
    }
    let fold = Fold::new(tcx, def, body);
    for data in body.basic_blocks.iter() {
        if data.is_cleanup {
            continue;
        }
        let terminator = data.terminator();
        let TerminatorKind::Assert {
            cond,
            expected,
            msg,
            ..
        } = &terminator.kind
        else {
            continue;
        };
        let operand_ty = |operand: &Operand<'tcx>| operand.ty(&body.local_decls, tcx);
        let check = match &**msg {
            AssertKind::BoundsCheck { .. } => Check::Bounds,
            AssertKind::DivisionByZero(lhs) => Check::NonZero {
                rem: false,
                ty: operand_ty(lhs),
            },
            AssertKind::RemainderByZero(lhs) => Check::NonZero {
                rem: true,
                ty: operand_ty(lhs),
            },
            AssertKind::Overflow(op @ (BinOp::Div | BinOp::Rem), lhs, _) => {
                Check::NotMinByMinusOne {
                    rem: *op == BinOp::Rem,
                    ty: operand_ty(lhs),
                }
            }
            AssertKind::Overflow(op, lhs, rhs) => Check::NoOverflow {
                op: *op,
                ty: operand_ty(lhs),
                rhs: operand_ty(rhs),
            },
            AssertKind::OverflowNeg(operand) => Check::NoNegOverflow {
                ty: operand_ty(operand),
            },
            // Inserted after this MIR is built, for undefined behaviour or
            // a misused coroutine (see the module's docs).
            _ => continue,
        };
        if !implicit.charges(check.kind()) {
            continue;
        }
        if fold.operand(cond, 0) == Some(Val::Bool(*expected)) {
            continue;
        }
        let ClearCrossCrate::Set(scope) =
            &body.source_scopes[terminator.source_info.scope].local_data
        else {
            continue;
        };
        let ranges = match &**msg {
            AssertKind::Overflow(op @ (BinOp::Add | BinOp::Sub | BinOp::Mul), lhs, rhs) => {
                fold.ranges(Some(*op), lhs, Some(rhs))
            }
            AssertKind::OverflowNeg(operand) => fold.ranges(None, operand, None),
            _ => None,
        };
        out.push(Assert {
            check,
            span: terminator.source_info.span,
            hir_id: scope.lint_root,
            ranges,
        });
    }
    out
}

/// A value [`Fold`] knows: a boolean, or an integer's bits (truncated to
/// its size).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val {
    Bool(bool),
    Int(u128),
}

/// The values an integer may hold, as numbers rather than bits: from `lo`
/// to `hi`, both included (#82). Only for types narrower than 128 bits, so
/// that every bound fits an `i128`, and the exact result of `+`, `-` or
/// `*` of two of them does too, or is found not to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub lo: i128,
    pub hi: i128,
}

impl Range {
    fn point(value: i128) -> Self {
        Range {
            lo: value,
            hi: value,
        }
    }

    fn as_point(self) -> Option<i128> {
        (self.lo == self.hi).then_some(self.lo)
    }

    pub fn within(self, outer: Range) -> bool {
        outer.lo <= self.lo && self.hi <= outer.hi
    }
}

/// What [`Fold`] found an operand of an overflow check that may fail can
/// hold, for the diagnostic to say why the check was not left out (#82).
#[derive(Clone, Copy, Debug)]
pub struct Bound {
    /// The values it may hold, as far as the expression shows.
    pub range: Range,
    /// Whether that is every value of its type: nothing narrower was found.
    pub any: bool,
    /// Whether its range is one value: a literal, a `const` item, a
    /// constant expression (`1237 << 16`), a local assigned once from one,
    /// and the like, whose value the source shows (#86).
    pub constant: bool,
    /// The variable it is, if it is one.
    pub name: Option<Symbol>,
    /// The expression it is.
    pub span: Option<Span>,
    /// If its range is every value of its type, why nothing narrower could
    /// be found, when that is one of [`Unknown`]'s reasons (#86).
    pub unknown: Option<Unknown>,
}

/// Why nothing is known of a value beyond its type (#86): the value is a
/// `source` that [`Fold`] doesn't follow, or a `part` of one (a field or an
/// element). A part is followed only into a tuple, a struct or an array
/// built in the body and assigned once (`let (p, q) = (a, b)`); a local
/// bound by a pattern from anything else is a part of something not
/// followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unknown {
    pub part: Option<Part>,
    pub source: Source,
}

/// A part of a value: [`Unknown::part`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// A field, of a tuple, a struct, an enum's variant or a union.
    Field,
    /// An element of an array or a slice.
    Element,
}

/// What a value not followed is: [`Unknown::source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A parameter, whatever its callers pass (#47).
    Parameter,
    /// A local assigned in more than one place in MIR: reassigned, or the
    /// value of an `if` or a `match`, which each arm assigns.
    Reassigned,
    /// A local that is borrowed.
    Borrowed,
    /// What a call returns, but for the calls [`Fold::range`] follows.
    Returned,
    /// A value read through a reference or a pointer.
    Referenced,
    /// Anything else whose part is read: an enum's variant, a union, an
    /// array repeated (`[x; 4]`) or indexed by a value, and so on.
    NotBuilt,
}

/// The operands of an overflow check that may fail (one, for a negation),
/// what each was found to hold, and for `+`, `-` and `*` the result's
/// range, if it fits an `i128` (#82).
#[derive(Clone, Copy, Debug)]
pub struct Ranges {
    pub operands: [Option<Bound>; 2],
    pub result: Option<Range>,
    /// Every value of the operator's type.
    pub full: Range,
}

/// `a op b` for every value of `a` and `b`, for `+`, `-` and `*` (their
/// unchecked and `WithOverflow` forms too): the exact result's range, or
/// `None` if a bound does not fit an `i128`.
fn arith(op: BinOp, a: Range, b: Range) -> Option<Range> {
    match op {
        BinOp::Add | BinOp::AddUnchecked | BinOp::AddWithOverflow => Some(Range {
            lo: a.lo.checked_add(b.lo)?,
            hi: a.hi.checked_add(b.hi)?,
        }),
        BinOp::Sub | BinOp::SubUnchecked | BinOp::SubWithOverflow => Some(Range {
            lo: a.lo.checked_sub(b.hi)?,
            hi: a.hi.checked_sub(b.lo)?,
        }),
        BinOp::Mul | BinOp::MulUnchecked | BinOp::MulWithOverflow => {
            let corners = [
                a.lo.checked_mul(b.lo)?,
                a.lo.checked_mul(b.hi)?,
                a.hi.checked_mul(b.lo)?,
                a.hi.checked_mul(b.hi)?,
            ];
            Some(Range {
                lo: corners.into_iter().min()?,
                hi: corners.into_iter().max()?,
            })
        }
        _ => None,
    }
}

/// `x op y` for every value of `x` and `y`, if that is known.
fn compare_ranges(op: BinOp, x: Range, y: Range) -> Option<bool> {
    let disjoint = x.hi < y.lo || y.hi < x.lo;
    let equal = x.as_point().is_some() && x == y;
    match op {
        BinOp::Lt if x.hi < y.lo => Some(true),
        BinOp::Lt if x.lo >= y.hi => Some(false),
        BinOp::Le if x.hi <= y.lo => Some(true),
        BinOp::Le if x.lo > y.hi => Some(false),
        BinOp::Gt if x.lo > y.hi => Some(true),
        BinOp::Gt if x.hi <= y.lo => Some(false),
        BinOp::Ge if x.lo >= y.hi => Some(true),
        BinOp::Ge if x.hi < y.lo => Some(false),
        BinOp::Eq | BinOp::Ne if disjoint || equal => Some(equal == (op == BinOp::Eq)),
        _ => None,
    }
}

/// How deep [`Fold`] follows locals' definitions.
const DEPTH: usize = 32;

/// A local's one definition.
#[derive(Clone, Copy)]
enum Def<'a, 'tcx> {
    Rvalue(&'a Rvalue<'tcx>),
    /// The value a call returns: the function and its arguments.
    Call(&'a Operand<'tcx>, &'a [Spanned<Operand<'tcx>>]),
}

/// Folds an assert's condition with what the body says without flow
/// analysis: constants (evaluated as rustc evaluates them), and locals
/// assigned exactly once, never borrowed and not parameters (and the parts
/// of such a local assigned a tuple, a struct or an array, #86), through the
/// operators MIR building puts between them and the assert (comparisons,
/// `!`, `&` and `|` on booleans, integer casts, arithmetic on constants and
/// its overflow flag). Where a comparison or an overflow flag is not
/// constant, the values each side may hold decide it when they can
/// ([`Fold::range`], #82): `x % N` is below `N` and `x & M` at most `M`
/// whatever `x` is (#32's index shapes), and `+`, `-` and `*` of operands
/// whose ranges keep the result in its type can't overflow. Anything else
/// is unknown, and an assert whose condition is unknown may fail.
struct Fold<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    typing_env: ty::TypingEnv<'tcx>,
    body: &'a mir::Body<'tcx>,
    /// Each local's one definition, if it has exactly one and is a plain
    /// local that is never borrowed.
    defs: Vec<Option<Def<'a, 'tcx>>>,
    /// For a local with no definition in `defs`, why, for the diagnostic.
    why: Vec<Option<Source>>,
    /// The pointer width to answer for (#118), in bits, where it is not the
    /// target's: a cast to `usize` or `isize` then keeps a range only if
    /// that pointer holds all of it, and `usize::BITS` is that width (#127).
    pointer: Option<u64>,
    /// The range found for each local's definition, once worked out.
    found: RefCell<Vec<Option<Option<Range>>>>,
}

impl<'a, 'tcx> Fold<'a, 'tcx> {
    fn new(tcx: TyCtxt<'tcx>, def: LocalDefId, body: &'a mir::Body<'tcx>) -> Self {
        let n = body.local_decls.len();
        let mut count = vec![0_u32; n];
        let mut defs: Vec<Option<Def<'a, 'tcx>>> = vec![None; n];
        let mut borrowed = vec![false; n];
        let fold = |defs, why| Fold {
            tcx,
            typing_env: ty::TypingEnv::post_analysis(tcx, def.to_def_id()),
            body,
            defs,
            why,
            pointer: None,
            found: RefCell::new(vec![None; n]),
        };
        for data in body.basic_blocks.iter() {
            for statement in &data.statements {
                let StatementKind::Assign(assign) = &statement.kind else {
                    if let StatementKind::SetDiscriminant { place, .. } = &statement.kind {
                        count[place.local.as_usize()] += 2;
                    }
                    continue;
                };
                let (place, rvalue) = &**assign;
                if place.projection.is_empty() {
                    count[place.local.as_usize()] += 1;
                    defs[place.local.as_usize()] = Some(Def::Rvalue(rvalue));
                } else {
                    count[place.local.as_usize()] += 2;
                }
                if let Rvalue::Ref(_, _, borrowed_place) | Rvalue::RawPtr(_, borrowed_place) =
                    rvalue
                {
                    borrowed[borrowed_place.local.as_usize()] = true;
                }
            }
            match &data.terminator().kind {
                TerminatorKind::Call {
                    func,
                    args,
                    destination,
                    ..
                } => {
                    if destination.projection.is_empty() {
                        count[destination.local.as_usize()] += 1;
                        defs[destination.local.as_usize()] = Some(Def::Call(func, args));
                    } else {
                        count[destination.local.as_usize()] += 2;
                    }
                }
                // Written again at each resume.
                TerminatorKind::Yield { resume_arg, .. } => {
                    count[resume_arg.local.as_usize()] += 2;
                }
                TerminatorKind::InlineAsm { .. } => {
                    // Its outputs are not followed: give up on the body.
                    return fold(vec![None; n], vec![None; n]);
                }
                _ => {}
            }
        }
        let mut why = vec![None; n];
        for (i, def) in defs.iter_mut().enumerate() {
            let parameter = (1..=body.arg_count).contains(&i);
            why[i] = if parameter {
                Some(Source::Parameter)
            } else if count[i] > 1 {
                Some(Source::Reassigned)
            } else if borrowed[i] {
                Some(Source::Borrowed)
            } else {
                None
            };
            if count[i] != 1 || borrowed[i] || parameter {
                *def = None;
            }
        }
        fold(defs, why)
    }

    /// The one definition of `local`, if it is an assignment.
    fn rvalue(&self, local: Local) -> Option<&'a Rvalue<'tcx>> {
        match self.defs[local.as_usize()]? {
            Def::Rvalue(rvalue) => Some(rvalue),
            Def::Call(..) => None,
        }
    }

    /// The operand that the part `elem` of `local` is, if `local` is
    /// assigned once from a tuple, a struct or an array built in the body
    /// (#86): `(a, b).1` is `b`, `P { x: a, .. }.x` is `a`, `[a, b][0]` is
    /// `a`. That is how MIR building binds a pattern on such an expression:
    /// `let (p, q) = (a, b)` is a tuple, then `p = tmp.0`. Nothing else
    /// about a part is followed (no flow analysis, #47).
    fn element(&self, local: Local, elem: mir::PlaceElem<'tcx>) -> Option<&'a Operand<'tcx>> {
        let Rvalue::Aggregate(kind, fields) = self.rvalue(local)? else {
            return None;
        };
        let index = match (&**kind, elem) {
            (mir::AggregateKind::Tuple, ProjectionElem::Field(field, _)) => field.as_usize(),
            (mir::AggregateKind::Adt(def, _, _, _, None), ProjectionElem::Field(field, _))
                if self.tcx.adt_def(*def).is_struct() =>
            {
                field.as_usize()
            }
            (
                mir::AggregateKind::Array(_),
                ProjectionElem::ConstantIndex {
                    offset, from_end, ..
                },
            ) => {
                let offset = usize::try_from(offset).ok()?;
                if from_end {
                    fields.len().checked_sub(offset)?
                } else {
                    offset
                }
            }
            _ => return None,
        };
        fields.iter().nth(index)
    }

    /// The operand that `local` projected by `projection` is, part by part
    /// as [`Fold::element`] follows them: `((a, b), c).0.1` is `b` (an
    /// inner tuple is a local of its own, assigned once).
    fn projected(
        &self,
        local: Local,
        projection: &[mir::PlaceElem<'tcx>],
    ) -> Option<&'a Operand<'tcx>> {
        let (first, rest) = projection.split_first()?;
        let operand = self.element(local, *first)?;
        if rest.is_empty() {
            return Some(operand);
        }
        match operand {
            Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                self.projected(place.local, rest)
            }
            _ => None,
        }
    }

    /// The size in bits and signedness of integer type `ty`, if it is one.
    fn int(&self, ty: Ty<'tcx>) -> Option<(u64, bool)> {
        if !ty.is_integral() {
            return None;
        }
        let (size, signed) = ty.int_size_and_signed(self.tcx);
        Some((size.bits(), signed))
    }

    /// Every value of `ty`, an integer type narrower than 128 bits, or
    /// `bool` (`0` and `1`, as `as` casts it); `None` for any other type.
    fn full(&self, ty: Ty<'tcx>) -> Option<Range> {
        if ty.is_bool() {
            return Some(Range { lo: 0, hi: 1 });
        }
        let (bits, signed) = self.int(ty)?;
        if bits >= 128 {
            return None;
        }
        Some(if signed {
            Range {
                lo: -(1_i128 << (bits - 1)),
                hi: (1_i128 << (bits - 1)) - 1,
            }
        } else {
            Range {
                lo: 0,
                hi: (1_i128 << bits) - 1,
            }
        })
    }

    /// The values `operand` may hold, as far as the expression it comes
    /// from shows (#82): its type's range, narrowed by what its definition
    /// says, followed through locals assigned once as [`Fold`] follows
    /// them, and through the parts of a tuple, a struct or an array built
    /// in the body ([`Fold::element`], #86). Nothing about a parameter, any
    /// other field or what a call returns is known, but for the calls
    /// below. The sources:
    ///
    /// - a constant;
    /// - `x & y` where either is never negative (a constant mask `M >= 0`):
    ///   at most it, and not negative;
    /// - `x >> K` by a constant: `x`'s range shifted; by a value: between
    ///   `x`'s range and zero;
    /// - `x << K` by a constant, `x`'s range times `2^K`, if that fits;
    /// - `x % N` by a constant other than zero: below `|N|` in size, with
    ///   `x`'s sign;
    /// - `x / D` by a constant other than zero: `x`'s range divided;
    /// - an integer cast (`x as T`) keeps `x`'s range if `T` holds all of
    ///   it, as a widening cast always does;
    /// - `From::from` and `Into::into` between integer types (or from
    ///   `bool`), which std implements only where every value fits;
    /// - `Ord::clamp`, `min` and `max` on integers, from their arguments'
    ///   ranges: `x.clamp(LO, HI)` is in `[LO, HI]`;
    /// - `+`, `-`, `*` and negation of ranges, when the result fits the
    ///   type: the result of a previous operator in the same expression.
    ///
    /// `None` only for a type [`Fold::full`] has no range for: anything not
    /// an integer, and a `u128` or `i128` its expression says nothing about
    /// (`n & 127` and `n % 128` do, #118).
    fn range(&self, operand: &Operand<'tcx>, depth: usize) -> Option<Range> {
        let ty = operand.ty(&self.body.local_decls, self.tcx);
        let found = if depth > DEPTH {
            None
        } else {
            self.found(operand, depth)
        };
        let Some(full) = self.full(ty) else {
            let (_, signed) = self.int(ty)?;
            return found.filter(|range| signed || range.lo >= 0);
        };
        Some(found.filter(|range| range.within(full)).unwrap_or(full))
    }

    /// The range [`Fold::range`] finds for `operand` beyond its type's, or
    /// one that may not fit its type (which then says nothing).
    fn found(&self, operand: &Operand<'tcx>, depth: usize) -> Option<Range> {
        match operand {
            Operand::Constant(constant) => {
                let ty = constant.const_.ty();
                match self.operand(operand, depth)? {
                    Val::Bool(b) => Some(Range::point(i128::from(b))),
                    Val::Int(bits) => {
                        let (size, signed) = self.int(ty)?;
                        Some(Range::point(if signed {
                            sign_extend(bits, size)
                        } else {
                            i128::try_from(bits).ok()?
                        }))
                    }
                }
            }
            Operand::Copy(place) | Operand::Move(place) => match place.projection.as_slice() {
                [] => {
                    let index = place.local.as_usize();
                    if let Some(found) = self.found.borrow()[index] {
                        return found;
                    }
                    let found = self.local_range(place.local, depth + 1);
                    self.found.borrow_mut()[index] = Some(found);
                    found
                }
                // The value of arithmetic with overflow checks
                // (`(_5.0: i64)`).
                [ProjectionElem::Field(field, _)]
                    if field.as_usize() == 0
                        && matches!(self.rvalue(place.local), Some(Rvalue::BinaryOp(..))) =>
                {
                    let Rvalue::BinaryOp(op, operands) = self.rvalue(place.local)? else {
                        return None;
                    };
                    let (lhs, rhs) = &**operands;
                    arith(
                        *op,
                        self.range(lhs, depth + 1)?,
                        self.range(rhs, depth + 1)?,
                    )
                }
                // A part of a tuple, a struct or an array built here (#86).
                projection => {
                    Some(self.range(self.projected(place.local, projection)?, depth + 1)?)
                }
            },
            _ => None,
        }
    }

    /// Whether a value in `range`, cast to `to`, is the same at the pointer
    /// width answered for (`pointer`): always, unless `to` is `usize` or
    /// `isize` and that width can't hold it.
    fn fits_pointer(&self, to: Ty<'tcx>, range: Range) -> bool {
        match self.pointer {
            Some(bits) if to.is_ptr_sized_integral() && bits < 128 => {
                let (lo, hi) = if to.is_signed() {
                    (-(1_i128 << (bits - 1)), (1_i128 << (bits - 1)) - 1)
                } else {
                    (0, (1_i128 << bits) - 1)
                };
                range.within(Range { lo, hi })
            }
            _ => true,
        }
    }

    fn local_range(&self, local: Local, depth: usize) -> Option<Range> {
        match self.defs[local.as_usize()]? {
            Def::Rvalue(rvalue) => match rvalue {
                Rvalue::Use(operand, ..) => self.range(operand, depth),
                Rvalue::Cast(mir::CastKind::IntToInt, operand, to) => self
                    .range(operand, depth)
                    .filter(|range| self.fits_pointer(*to, *range)),
                Rvalue::UnaryOp(UnOp::Neg, operand) => {
                    let range = self.range(operand, depth)?;
                    Some(Range {
                        lo: range.hi.checked_neg()?,
                        hi: range.lo.checked_neg()?,
                    })
                }
                Rvalue::BinaryOp(op, operands) => {
                    let (lhs, rhs) = &**operands;
                    self.binary_range(*op, lhs, rhs, depth)
                }
                _ => None,
            },
            Def::Call(func, args) => self.call_range(func, args, depth),
        }
    }

    fn binary_range(
        &self,
        op: BinOp,
        lhs: &Operand<'tcx>,
        rhs: &Operand<'tcx>,
        depth: usize,
    ) -> Option<Range> {
        let (bits, signed) = self.int(lhs.ty(&self.body.local_decls, self.tcx))?;
        let (a, b) = match (self.range(lhs, depth), self.range(rhs, depth)) {
            (Some(a), Some(b)) => (a, b),
            // A `u128` or `i128` nothing is known about: `&` with a value
            // that is never negative and `%` by a constant bound it.
            (Some(known), None) | (None, Some(known)) if op == BinOp::BitAnd && known.lo >= 0 => {
                return Some(Range {
                    lo: 0,
                    hi: known.hi,
                });
            }
            (None, Some(n)) if op == BinOp::Rem => {
                let m = n.as_point().filter(|n| *n != 0)?.checked_abs()? - 1;
                return Some(Range {
                    lo: if signed { -m } else { 0 },
                    hi: m,
                });
            }
            _ => return None,
        };
        // A shift's amount, if it is a constant below the width.
        let amount = || {
            b.as_point()
                .filter(|k| (0..i128::from(bits)).contains(k))
                .and_then(|k| u32::try_from(k).ok())
        };
        match op {
            BinOp::Add | BinOp::AddUnchecked | BinOp::Sub | BinOp::SubUnchecked => arith(op, a, b),
            BinOp::Mul | BinOp::MulUnchecked => arith(op, a, b),
            BinOp::Div => {
                let d = b.as_point().filter(|d| *d != 0)?;
                // Division that truncates is monotonic in `x`.
                let (lo, hi) = (a.lo.checked_div(d)?, a.hi.checked_div(d)?);
                Some(Range {
                    lo: lo.min(hi),
                    hi: lo.max(hi),
                })
            }
            BinOp::Rem => {
                let n = b.as_point().filter(|n| *n != 0)?;
                if let Some(x) = a.as_point() {
                    return Some(Range::point(x.checked_rem(n)?));
                }
                // `x % n` has `x`'s sign and is below `|n|` in size.
                let m = n.checked_abs()? - 1;
                Some(if a.lo >= 0 {
                    Range {
                        lo: 0,
                        hi: a.hi.min(m),
                    }
                } else if a.hi <= 0 {
                    Range {
                        lo: a.lo.max(-m),
                        hi: 0,
                    }
                } else {
                    Range { lo: -m, hi: m }
                })
            }
            BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor
                if a.as_point().is_some() && b.as_point().is_some() =>
            {
                let (x, y) = (a.lo, b.lo);
                Some(Range::point(match op {
                    BinOp::BitAnd => x & y,
                    BinOp::BitOr => x | y,
                    _ => x ^ y,
                }))
            }
            // A value that is never negative has its sign bit clear, and
            // `&` keeps only bits it has.
            BinOp::BitAnd => match (a.lo >= 0, b.lo >= 0) {
                (true, true) => Some(Range {
                    lo: 0,
                    hi: a.hi.min(b.hi),
                }),
                (true, false) => Some(Range { lo: 0, hi: a.hi }),
                (false, true) => Some(Range { lo: 0, hi: b.hi }),
                (false, false) => None,
            },
            BinOp::Shl | BinOp::ShlUnchecked => {
                let factor = 1_i128 << amount()?;
                Some(Range {
                    lo: a.lo.checked_mul(factor)?,
                    hi: a.hi.checked_mul(factor)?,
                })
            }
            // `>>` on an `i128` is arithmetic, as on a signed type, and the
            // same as logical on a value that is never negative.
            BinOp::Shr | BinOp::ShrUnchecked => Some(match amount() {
                Some(k) => Range {
                    lo: a.lo >> k,
                    hi: a.hi >> k,
                },
                None => Range {
                    lo: a.lo.min(0),
                    hi: a.hi.max(0),
                },
            }),
            _ => None,
        }
    }

    /// The range of what a call returns: `clamp`, `min` and `max` of
    /// `Ord`, and `From::from` and `Into::into`, on integers (or from
    /// `bool`). Both the trait and the types are std's, so coherence
    /// leaves std's impls as the only ones that can run.
    fn call_range(
        &self,
        func: &Operand<'tcx>,
        args: &[Spanned<Operand<'tcx>>],
        depth: usize,
    ) -> Option<Range> {
        let ty::FnDef(def_id, _) = *func.ty(&self.body.local_decls, self.tcx).kind() else {
            return None;
        };
        let trait_id = self.tcx.trait_of_assoc(def_id)?;
        let name = self.tcx.item_name(def_id);
        let arg = |i: usize| self.range(&args.get(i)?.node, depth);
        if self.tcx.is_diagnostic_item(sym::Ord, trait_id) {
            let x = arg(0)?;
            let min = |a: Range, b: Range| Range {
                lo: a.lo.min(b.lo),
                hi: a.hi.min(b.hi),
            };
            let max = |a: Range, b: Range| Range {
                lo: a.lo.max(b.lo),
                hi: a.hi.max(b.hi),
            };
            return match name.as_str() {
                // It panics unless `lo <= hi`, and then is `min(max(x,
                // lo), hi)`.
                "clamp" => Some(min(max(x, arg(1)?), arg(2)?)),
                "min" => Some(min(x, arg(1)?)),
                "max" => Some(max(x, arg(1)?)),
                _ => None,
            };
        }
        let conversion = (self.tcx.is_diagnostic_item(sym::From, trait_id)
            && name.as_str() == "from")
            || (self.tcx.is_diagnostic_item(sym::Into, trait_id) && name.as_str() == "into");
        if conversion { arg(0) } else { None }
    }

    /// What an operand of an overflow check holds, for its diagnostic.
    fn bound(&self, operand: &Operand<'tcx>) -> Option<Bound> {
        let full = self.full(operand.ty(&self.body.local_decls, self.tcx))?;
        let range = self.range(operand, 0)?;
        // One value: a constant, or what folds to one (#86).
        let constant = range.as_point().is_some();
        let (name, span) = match operand {
            Operand::Constant(constant) => (None, Some(constant.span)),
            Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                let local = place.local;
                let name = self
                    .body
                    .var_debug_info
                    .iter()
                    .find_map(|info| match &info.value {
                        mir::VarDebugInfoContents::Place(place)
                            if place.local == local && place.projection.is_empty() =>
                        {
                            Some(info.name)
                        }
                        _ => None,
                    });
                (name, Some(self.body.local_decls[local].source_info.span))
            }
            _ => (None, None),
        };
        let any = range == full;
        Some(Bound {
            range,
            any,
            constant,
            name,
            span,
            unknown: if any {
                self.unknown(operand, false, 0)
            } else {
                None
            },
        })
    }

    /// Whether `local` is a variable in the source.
    fn named(&self, local: Local) -> bool {
        self.body.var_debug_info.iter().any(|info| {
            matches!(&info.value, mir::VarDebugInfoContents::Place(place)
                if place.local == local && place.projection.is_empty())
        })
    }

    /// Why nothing narrower than its type was found for `operand`, if that
    /// is one of [`Unknown`]'s reasons, following copies as [`Fold`] does:
    /// through temporaries and the one variable the operand is (`named`
    /// once that one is passed), not from one variable to another, which
    /// would describe the other.
    fn unknown(&self, operand: &Operand<'tcx>, named: bool, depth: usize) -> Option<Unknown> {
        if depth > DEPTH {
            return None;
        }
        let place = operand.place()?;
        let local = place.local;
        if place.projection.is_empty() {
            let named = match (named, self.named(local)) {
                (true, true) => return None,
                (named, this) => named || this,
            };
            if let Some(source) = self.why[local.as_usize()] {
                return Some(Unknown { part: None, source });
            }
            return match self.defs[local.as_usize()]? {
                Def::Rvalue(Rvalue::Use(operand, ..)) => self.unknown(operand, named, depth + 1),
                Def::Call(func, args) if self.call_range(func, args, depth).is_none() => {
                    Some(Unknown {
                        part: None,
                        source: Source::Returned,
                    })
                }
                _ => None,
            };
        }
        if let Some(operand) = self.projected(local, &place.projection) {
            return self.unknown(operand, true, depth + 1);
        }
        // The value of arithmetic with overflow checks, whose range is
        // its operands'.
        if let Some(Rvalue::BinaryOp(..)) = self.rvalue(local) {
            return None;
        }
        if place
            .projection
            .iter()
            .any(|elem| matches!(elem, ProjectionElem::Deref))
        {
            return Some(Unknown {
                part: None,
                source: Source::Referenced,
            });
        }
        let part = match place.projection.last()? {
            ProjectionElem::Field(..) => Part::Field,
            ProjectionElem::Index(_)
            | ProjectionElem::ConstantIndex { .. }
            | ProjectionElem::Subslice { .. } => Part::Element,
            _ => return None,
        };
        Some(Unknown {
            part: Some(part),
            source: self.source(local, depth),
        })
    }

    /// What `local`, whose part was read and not followed, is: following
    /// copies of a whole value, so that a part of a copy of a parameter is
    /// a part of a parameter.
    fn source(&self, local: Local, depth: usize) -> Source {
        if let Some(source) = self.why[local.as_usize()] {
            return source;
        }
        match self.defs[local.as_usize()] {
            Some(Def::Call(..)) => Source::Returned,
            Some(Def::Rvalue(Rvalue::Use(Operand::Copy(place) | Operand::Move(place), ..)))
                if place.projection.is_empty() && depth <= DEPTH =>
            {
                self.source(place.local, depth + 1)
            }
            _ => Source::NotBuilt,
        }
    }

    /// What the operands of an overflow check that may fail hold, for its
    /// diagnostic: `lhs op rhs`, or `-lhs` for `op` `None`.
    fn ranges(
        &self,
        op: Option<BinOp>,
        lhs: &Operand<'tcx>,
        rhs: Option<&Operand<'tcx>>,
    ) -> Option<Ranges> {
        let full = self.full(lhs.ty(&self.body.local_decls, self.tcx))?;
        let a = self.bound(lhs)?;
        let b = rhs.and_then(|rhs| self.bound(rhs));
        let result = match (op, b) {
            (Some(op), Some(b)) => arith(op, a.range, b.range),
            _ => None,
        };
        Some(Ranges {
            operands: [Some(a), b],
            result,
            full,
        })
    }

    /// Whether `lhs op rhs` (`+`, `-`, `*`) fits its type for every value
    /// its operands may hold.
    fn fits(&self, op: BinOp, lhs: &Operand<'tcx>, rhs: &Operand<'tcx>, depth: usize) -> bool {
        let Some(full) = self.full(lhs.ty(&self.body.local_decls, self.tcx)) else {
            return false;
        };
        let (Some(a), Some(b)) = (self.range(lhs, depth), self.range(rhs, depth)) else {
            return false;
        };
        arith(op, a, b).is_some_and(|result| result.within(full))
    }

    /// `operand`, a call's argument, if it folds to a constant integer, or
    /// to a `#[repr(transparent)]` struct of one (`Wrapping(3)`), built
    /// here or a constant.
    fn int_argument(&self, operand: &Operand<'tcx>) -> Option<ConstArg> {
        let ty = operand.ty(&self.body.local_decls, self.tcx);
        if let Some((size, signed)) = self.int(ty) {
            let Val::Int(bits) = self.operand(operand, 0)? else {
                return None;
            };
            return Some(ConstArg { bits, size, signed });
        }
        let inner = transparent_int(self.tcx, ty)?;
        let (size, signed) = self.int(inner)?;
        let bits = self.wrapped(operand, 0)?;
        Some(ConstArg {
            bits: truncate(bits, size),
            size,
            signed,
        })
    }

    /// The integer inside `operand`, of a `#[repr(transparent)]` struct of
    /// one integer: a constant (its one scalar), or a local assigned once
    /// from one or from the struct built of a value that folds.
    fn wrapped(&self, operand: &Operand<'tcx>, depth: usize) -> Option<u128> {
        if depth > DEPTH {
            return None;
        }
        match operand {
            Operand::Constant(constant) => constant.const_.try_eval_bits(self.tcx, self.typing_env),
            Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                match self.rvalue(place.local)? {
                    Rvalue::Use(operand, ..) => self.wrapped(operand, depth + 1),
                    Rvalue::Aggregate(kind, fields)
                        if matches!(**kind, mir::AggregateKind::Adt(..)) && fields.len() == 1 =>
                    {
                        let field = fields.iter().next()?;
                        match self.operand(field, depth + 1)? {
                            Val::Int(bits) => Some(bits),
                            Val::Bool(_) => None,
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Whether `constant` is `usize::BITS` or `isize::BITS` itself. A
    /// constant of the program's own computed from one (`const TOP: u32 =
    /// usize::BITS - 1`) is not: its value is the target's.
    fn pointer_bits(&self, constant: &mir::ConstOperand<'tcx>) -> bool {
        let mir::Const::Unevaluated(value, _) = constant.const_ else {
            return false;
        };
        let (tcx, def) = (self.tcx, value.def);
        tcx.crate_name(def.krate) == sym::core
            && tcx
                .opt_item_name(def)
                .is_some_and(|name| name.as_str() == "BITS")
            && tcx.opt_parent(def).is_some_and(|parent| {
                tcx.def_kind(parent) == (DefKind::Impl { of_trait: false })
                    && tcx
                        .type_of(parent)
                        .instantiate_identity()
                        .skip_norm_wip()
                        .is_ptr_sized_integral()
            })
    }

    fn operand(&self, operand: &Operand<'tcx>, depth: usize) -> Option<Val> {
        if depth > DEPTH {
            return None;
        }
        match operand {
            Operand::Constant(constant) => {
                let ty = constant.const_.ty();
                if ty.is_bool() {
                    return constant
                        .const_
                        .try_eval_bool(self.tcx, self.typing_env)
                        .map(Val::Bool);
                }
                self.int(ty)?;
                if let Some(width) = self.pointer
                    && self.pointer_bits(constant)
                {
                    return Some(Val::Int(u128::from(width)));
                }
                constant
                    .const_
                    .try_eval_bits(self.tcx, self.typing_env)
                    .map(Val::Int)
            }
            Operand::Copy(place) | Operand::Move(place) => match place.projection.as_slice() {
                [] => self.local(place.local, depth + 1),
                // The value or overflow flag of arithmetic with overflow
                // checks (`(_5.1: bool)`).
                [ProjectionElem::Field(field, _)]
                    if matches!(self.rvalue(place.local), Some(Rvalue::BinaryOp(..))) =>
                {
                    let Rvalue::BinaryOp(op, operands) = self.rvalue(place.local)? else {
                        return None;
                    };
                    let (lhs, rhs) = &**operands;
                    let constant = self.overflowing(*op, lhs, rhs, depth + 1);
                    match (field.as_usize(), constant) {
                        (0, Some((value, _))) => Some(Val::Int(value)),
                        (1, Some((_, overflowed))) => Some(Val::Bool(overflowed)),
                        // Operands whose ranges keep the result in its
                        // type (#82).
                        (1, None) => self
                            .fits(*op, lhs, rhs, depth + 1)
                            .then_some(Val::Bool(false)),
                        _ => None,
                    }
                }
                // A part of a tuple, a struct or an array built here (#86).
                projection => self.operand(self.projected(place.local, projection)?, depth + 1),
            },
            _ => None,
        }
    }

    fn local(&self, local: Local, depth: usize) -> Option<Val> {
        let rvalue = self.rvalue(local)?;
        match rvalue {
            Rvalue::Use(operand, ..) => self.operand(operand, depth),
            Rvalue::UnaryOp(UnOp::Not, operand) => match self.operand(operand, depth)? {
                Val::Bool(b) => Some(Val::Bool(!b)),
                Val::Int(_) => None,
            },
            Rvalue::Cast(mir::CastKind::IntToInt, operand, to) => {
                let Val::Int(bits) = self.operand(operand, depth)? else {
                    return None;
                };
                let (from_bits, from_signed) =
                    self.int(operand.ty(&self.body.local_decls, self.tcx))?;
                let (to_bits, _) = self.int(*to)?;
                let value = if from_signed {
                    sign_extend(bits, from_bits) as u128
                } else {
                    bits
                };
                if self.pointer.is_some()
                    && !i128::try_from(value)
                        .is_ok_and(|value| self.fits_pointer(*to, Range::point(value)))
                {
                    return None;
                }
                Some(Val::Int(truncate(value, to_bits)))
            }
            Rvalue::BinaryOp(op, operands) => {
                let (lhs, rhs) = &**operands;
                self.binary(*op, lhs, rhs, depth)
            }
            _ => None,
        }
    }

    fn binary(
        &self,
        op: BinOp,
        lhs: &Operand<'tcx>,
        rhs: &Operand<'tcx>,
        depth: usize,
    ) -> Option<Val> {
        let ty = lhs.ty(&self.body.local_decls, self.tcx);
        let (a, b) = (self.operand(lhs, depth), self.operand(rhs, depth));
        match op {
            // Three-valued: `false & unknown` is `false`.
            BinOp::BitAnd | BinOp::BitOr if ty.is_bool() => {
                let short = op == BinOp::BitOr;
                match (a, b) {
                    (Some(Val::Bool(x)), _) | (_, Some(Val::Bool(x))) if x == short => {
                        Some(Val::Bool(short))
                    }
                    (Some(Val::Bool(x)), Some(Val::Bool(y))) => {
                        Some(Val::Bool(if short { x || y } else { x && y }))
                    }
                    _ => None,
                }
            }
            BinOp::Eq | BinOp::Ne if ty.is_bool() => match (a?, b?) {
                (Val::Bool(x), Val::Bool(y)) => Some(Val::Bool((x == y) == (op == BinOp::Eq))),
                _ => None,
            },
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let (bits, signed) = self.int(ty)?;
                if let (Some(Val::Int(x)), Some(Val::Int(y))) = (a, b) {
                    return compare(op, x, y, bits, signed).map(Val::Bool);
                }
                // What each side may hold, if that decides it: `i % N`
                // below `N`, `i & M` at most `M` (#32), and so on (#82).
                let (x, y) = (self.range(lhs, depth)?, self.range(rhs, depth)?);
                compare_ranges(op, x, y).map(Val::Bool)
            }
            BinOp::Rem => {
                let (bits, signed) = self.int(ty)?;
                let (Val::Int(x), Val::Int(n)) = (a?, b?) else {
                    return None;
                };
                if n == 0 {
                    return None;
                }
                if signed {
                    let (x, n) = (sign_extend(x, bits), sign_extend(n, bits));
                    Some(Val::Int(truncate(x.checked_rem(n)? as u128, bits)))
                } else {
                    Some(Val::Int(x % n))
                }
            }
            BinOp::BitAnd => match (a?, b?) {
                (Val::Int(x), Val::Int(y)) => Some(Val::Int(x & y)),
                _ => None,
            },
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                let (value, _) = self.overflowing(op, lhs, rhs, depth)?;
                Some(Val::Int(value))
            }
            _ => None,
        }
    }

    /// `lhs op rhs` on constants, wrapped to the type, and whether it
    /// overflowed: for `Add`, `Sub`, `Mul` (and their `WithOverflow`
    /// forms) and `Div`.
    fn overflowing(
        &self,
        op: BinOp,
        lhs: &Operand<'tcx>,
        rhs: &Operand<'tcx>,
        depth: usize,
    ) -> Option<(u128, bool)> {
        let ty = lhs.ty(&self.body.local_decls, self.tcx);
        let (bits, signed) = self.int(ty)?;
        let (Val::Int(x), Val::Int(y)) = (self.operand(lhs, depth)?, self.operand(rhs, depth)?)
        else {
            return None;
        };
        // In `i128`/`u128` with room to spare only below 128 bits.
        if bits >= 128 {
            return None;
        }
        let exact: i128 = if signed {
            let (x, y) = (sign_extend(x, bits), sign_extend(y, bits));
            match op {
                BinOp::Add | BinOp::AddWithOverflow => x.checked_add(y)?,
                BinOp::Sub | BinOp::SubWithOverflow => x.checked_sub(y)?,
                BinOp::Mul | BinOp::MulWithOverflow => x.checked_mul(y)?,
                BinOp::Div if y != 0 => x.checked_div(y)?,
                _ => return None,
            }
        } else {
            let (x, y) = (i128::try_from(x).ok()?, i128::try_from(y).ok()?);
            match op {
                BinOp::Add | BinOp::AddWithOverflow => x.checked_add(y)?,
                BinOp::Sub | BinOp::SubWithOverflow => x.checked_sub(y)?,
                BinOp::Mul | BinOp::MulWithOverflow => x.checked_mul(y)?,
                BinOp::Div if y != 0 => x / y,
                _ => return None,
            }
        };
        let (min, max) = if signed {
            (-(1_i128 << (bits - 1)), (1_i128 << (bits - 1)) - 1)
        } else {
            (0, (1_i128 << bits) - 1)
        };
        let overflowed = exact < min || exact > max;
        Some((truncate(exact as u128, bits), overflowed))
    }
}

/// The integer type `ty` wraps, if it is a `#[repr(transparent)]` struct
/// whose one field is an integer (`Wrapping<u32>`, `Saturating<i64>`).
pub fn transparent_int<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    let ty::Adt(adt, args) = *ty.kind() else {
        return None;
    };
    if !adt.is_struct() || !adt.repr().transparent() {
        return None;
    }
    let mut fields = adt.all_fields();
    let field = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let inner = field.ty(tcx, args).skip_normalization();
    inner.is_integral().then_some(inner)
}

/// `x op y` for integers of `bits` bits.
fn compare(op: BinOp, x: u128, y: u128, bits: u64, signed: bool) -> Option<bool> {
    use std::cmp::Ordering;
    let order = if signed {
        sign_extend(x, bits).cmp(&sign_extend(y, bits))
    } else {
        x.cmp(&y)
    };
    Some(match op {
        BinOp::Eq => order == Ordering::Equal,
        BinOp::Ne => order != Ordering::Equal,
        BinOp::Lt => order == Ordering::Less,
        BinOp::Le => order != Ordering::Greater,
        BinOp::Gt => order == Ordering::Greater,
        BinOp::Ge => order != Ordering::Less,
        _ => return None,
    })
}

/// `value`'s low `bits` bits.
fn truncate(value: u128, bits: u64) -> u128 {
    if bits >= 128 {
        value
    } else {
        value & ((1_u128 << bits) - 1)
    }
}

/// `value`'s low `bits` bits read as a signed integer.
fn sign_extend(value: u128, bits: u64) -> i128 {
    if bits == 0 || bits >= 128 {
        return value as i128;
    }
    let shift = 128 - bits;
    ((value << shift) as i128) >> shift
}

#[cfg(test)]
mod tests {
    use super::{BinOp, Range, arith, compare_ranges};

    fn r(lo: i128, hi: i128) -> Range {
        Range { lo, hi }
    }

    #[test]
    fn arith_is_exact_or_unknown() {
        // Subtraction pairs the left's minimum with the right's maximum.
        assert_eq!(arith(BinOp::Sub, r(0, 255), r(0, 15)), Some(r(-15, 255)));
        assert_eq!(
            arith(BinOp::Sub, r(1000, 1000), r(0, 255)),
            Some(r(745, 1000))
        );
        // Products take the extreme corners, signs included.
        assert_eq!(arith(BinOp::Mul, r(-3, 2), r(-5, 4)), Some(r(-12, 15)));
        assert_eq!(
            arith(
                BinOp::MulWithOverflow,
                r(i128::from(i32::MIN), i128::from(i32::MAX)),
                r(i128::from(i32::MIN), i128::from(i32::MAX))
            ),
            Some(r(i128::from(i32::MIN) * i128::from(i32::MAX), 1 << 62))
        );
        // A bound past `i128` is unknown, never wrapped.
        let u64_full = r(0, i128::from(u64::MAX));
        assert_eq!(arith(BinOp::Mul, u64_full, u64_full), None);
        assert_eq!(arith(BinOp::Add, r(i128::MAX, i128::MAX), r(1, 1)), None);
        // Only `+`, `-` and `*`.
        assert_eq!(arith(BinOp::Div, r(0, 4), r(2, 2)), None);
    }

    #[test]
    fn comparisons_are_decided_only_when_every_value_agrees() {
        assert_eq!(compare_ranges(BinOp::Lt, r(0, 3), r(4, 4)), Some(true));
        assert_eq!(compare_ranges(BinOp::Lt, r(0, 4), r(4, 4)), None);
        assert_eq!(compare_ranges(BinOp::Ge, r(4, 9), r(0, 4)), Some(true));
        assert_eq!(compare_ranges(BinOp::Gt, r(0, 4), r(4, 9)), Some(false));
        // `x == i64::MIN`, the check before a negation.
        let min = i128::from(i64::MIN);
        assert_eq!(
            compare_ranges(BinOp::Eq, r(min / 2, 0), r(min, min)),
            Some(false)
        );
        assert_eq!(compare_ranges(BinOp::Eq, r(min, 0), r(min, min)), None);
        assert_eq!(compare_ranges(BinOp::Ne, r(3, 3), r(3, 3)), Some(false));
    }
}
