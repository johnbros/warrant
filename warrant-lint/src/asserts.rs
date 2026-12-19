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
//! any flow analysis ([`Fold`]): constants, locals assigned once from them,
//! and the shapes #32 accepts as indices of an array (`i % N`, `i & M`). An
//! assert that can't fail is left out: a constant index below an array's
//! length, a constant non-zero divisor (and, for a signed one, not `-1`), a
//! constant shift below the width, arithmetic on constants that does not
//! overflow. One that always fails is a compile error already
//! (`unconditional_panic`), and is charged.
//!
//! The same folding decides the divisor of a call whose only implicit
//! panic is its divisor (#74; [`constant_argument`]): `x.div_euclid(CELL)`
//! can't panic for the reason `x / CELL` can't. And the index of a call
//! whose only panic is its index past the end (#83): `v.insert(0, x)`
//! can't panic, as no length is below `0`.
//!
//! Constants, statics, array lengths, repeat counts, const generic
//! arguments, enum discriminants and inline `const { }` blocks are evaluated
//! at compile time, where a failing check is a compile error, not a panic:
//! they are not function bodies, and are never read here (#24).

use rustc_hir::HirId;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::mir::{
    self, AssertKind, BinOp, ClearCrossCrate, Local, Operand, ProjectionElem, Rvalue,
    StatementKind, TerminatorKind, UnOp,
};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::Span;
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
    NoOverflow { op: BinOp, ty: Ty<'tcx> },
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
fn with_mir<'tcx, R>(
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
            AssertKind::Overflow(op, lhs, _) => Check::NoOverflow {
                op: *op,
                ty: operand_ty(lhs),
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
        out.push(Assert {
            check,
            span: terminator.source_info.span,
            hir_id: scope.lint_root,
        });
    }
    out
}

/// A value [`Fold`] knows: a boolean, an integer's bits (truncated to its
/// size), or an unsigned integer at most this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val {
    Bool(bool),
    Int(u128),
    AtMost(u128),
}

/// How deep [`Fold`] follows locals' definitions.
const DEPTH: usize = 32;

/// Folds an assert's condition with what the body says without flow
/// analysis: constants (evaluated as rustc evaluates them), and locals
/// assigned exactly once, never borrowed and not parameters, through the
/// operators MIR building puts between them and the assert (comparisons,
/// `!`, `&` and `|` on booleans, integer casts, arithmetic on constants and
/// its overflow flag), plus what an index's range can be shown with: `x %
/// N` and `x & M` on an unsigned `x` (#32's shapes) are at most `N - 1` and
/// `M`, whatever `x` is. Anything else is unknown, and an assert whose
/// condition is unknown may fail.
struct Fold<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    typing_env: ty::TypingEnv<'tcx>,
    body: &'a mir::Body<'tcx>,
    /// Each local's one definition, if it has exactly one and is a plain
    /// local that is never borrowed.
    defs: Vec<Option<&'a Rvalue<'tcx>>>,
}

impl<'a, 'tcx> Fold<'a, 'tcx> {
    fn new(tcx: TyCtxt<'tcx>, def: LocalDefId, body: &'a mir::Body<'tcx>) -> Self {
        let n = body.local_decls.len();
        let mut count = vec![0_u32; n];
        let mut defs: Vec<Option<&'a Rvalue<'tcx>>> = vec![None; n];
        let mut borrowed = vec![false; n];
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
                    defs[place.local.as_usize()] = Some(rvalue);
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
                TerminatorKind::Call { destination, .. } => {
                    count[destination.local.as_usize()] += 2;
                }
                TerminatorKind::InlineAsm { .. } => {
                    // Its outputs are not followed: give up on the body.
                    return Fold {
                        tcx,
                        typing_env: ty::TypingEnv::post_analysis(tcx, def.to_def_id()),
                        body,
                        defs: vec![None; n],
                    };
                }
                _ => {}
            }
        }
        for (i, def) in defs.iter_mut().enumerate() {
            let parameter = (1..=body.arg_count).contains(&i);
            if count[i] != 1 || borrowed[i] || parameter {
                *def = None;
            }
        }
        Fold {
            tcx,
            typing_env: ty::TypingEnv::post_analysis(tcx, def.to_def_id()),
            body,
            defs,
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
                match self.defs[place.local.as_usize()]? {
                    Rvalue::Use(operand, ..) => self.wrapped(operand, depth + 1),
                    Rvalue::Aggregate(kind, fields)
                        if matches!(**kind, mir::AggregateKind::Adt(..)) && fields.len() == 1 =>
                    {
                        let field = fields.iter().next()?;
                        match self.operand(field, depth + 1)? {
                            Val::Int(bits) => Some(bits),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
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
                constant
                    .const_
                    .try_eval_bits(self.tcx, self.typing_env)
                    .map(Val::Int)
            }
            Operand::Copy(place) | Operand::Move(place) => match place.projection.as_slice() {
                [] => self.local(place.local, depth + 1),
                // The value or overflow flag of arithmetic with overflow
                // checks (`(_5.1: bool)`).
                [ProjectionElem::Field(field, _)] => {
                    let Some(Rvalue::BinaryOp(op, operands)) = self.defs[place.local.as_usize()]
                    else {
                        return None;
                    };
                    let (lhs, rhs) = &**operands;
                    let (value, overflowed) = self.overflowing(*op, lhs, rhs, depth + 1)?;
                    match field.as_usize() {
                        0 => Some(Val::Int(value)),
                        1 => Some(Val::Bool(overflowed)),
                        _ => None,
                    }
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn local(&self, local: Local, depth: usize) -> Option<Val> {
        let rvalue = self.defs[local.as_usize()]?;
        match rvalue {
            Rvalue::Use(operand, ..) => self.operand(operand, depth),
            Rvalue::UnaryOp(UnOp::Not, operand) => match self.operand(operand, depth)? {
                Val::Bool(b) => Some(Val::Bool(!b)),
                _ => None,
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
                compare(op, a?, b?, bits, signed).map(Val::Bool)
            }
            // `x % N` on an unsigned type is below `N`, whatever `x` is.
            BinOp::Rem => {
                let (bits, signed) = self.int(ty)?;
                match (a, b?) {
                    (Some(Val::Int(x)), Val::Int(n)) if n != 0 => {
                        if signed {
                            let (x, n) = (sign_extend(x, bits), sign_extend(n, bits));
                            Some(Val::Int(truncate(x.checked_rem(n)? as u128, bits)))
                        } else {
                            Some(Val::Int(x % n))
                        }
                    }
                    (_, Val::Int(n)) if n != 0 && !signed => Some(Val::AtMost(n - 1)),
                    _ => None,
                }
            }
            // `x & M` on an unsigned type is at most `M`.
            BinOp::BitAnd => {
                let (_, signed) = self.int(ty)?;
                match (a, b) {
                    (Some(Val::Int(x)), Some(Val::Int(y))) => Some(Val::Int(x & y)),
                    (Some(Val::Int(m)), _) | (_, Some(Val::Int(m))) if !signed => {
                        Some(Val::AtMost(m))
                    }
                    _ => None,
                }
            }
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

/// `a op b` for integers of `bits` bits, if it is known.
fn compare(op: BinOp, a: Val, b: Val, bits: u64, signed: bool) -> Option<bool> {
    use std::cmp::Ordering;
    let order = match (a, b) {
        (Val::Int(x), Val::Int(y)) if signed => sign_extend(x, bits).cmp(&sign_extend(y, bits)),
        (Val::Int(x), Val::Int(y)) => x.cmp(&y),
        // An unsigned value at most `m`, against a constant: known when it
        // is below it, or `m` is.
        (Val::AtMost(m), Val::Int(y)) if !signed => {
            return match op {
                BinOp::Lt if m < y => Some(true),
                BinOp::Le if m <= y => Some(true),
                BinOp::Ge if m < y => Some(false),
                BinOp::Gt if m <= y => Some(false),
                BinOp::Eq | BinOp::Ne if m < y => Some(op == BinOp::Ne),
                _ => None,
            };
        }
        _ => return None,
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
