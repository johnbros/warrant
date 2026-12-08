//! Constant expressions written in a body, evaluated by rustc's own const
//! evaluator.
//!
//! A bound passed to `clamp` or an index passed to `swap` is an ordinary
//! expression in the caller's body, not a constant item, so rustc has no
//! query that evaluates it. [`Evaluator`] walks the expression and hands
//! each step to rustc: literals to `lit_to_const` (as rustc lowers them),
//! `const` items and associated constants to `const_eval_poly`, and every
//! operator and cast to the interpreter that runs `const` items. So
//! `ONE / 2`, `-4 * ONE`, `END << 16` and `i32::MIN as i64` give the value
//! rustc would give them.
//!
//! Anything else is not a constant here: a local, a field, a call, a
//! generic constant, an operator a type overloads. An operation that fails
//! in a `const` item fails here too, so an overflow, a division by zero or
//! a shift by the type's width or more gives no value, never a wrapped one.

use rustc_const_eval::const_eval::DummyMachine;
use rustc_const_eval::interpret::{ImmTy, InterpCx};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::{BinOpKind, BlockCheckMode, Expr, ExprKind, UnOp};
use rustc_lint::LateContext;
use rustc_middle::mir::{self, BinOp};
use rustc_middle::ty::{self, LitToConstInput, Ty};
use rustc_span::DUMMY_SP;

/// Evaluates number-valued constant expressions in the body `cx` is in.
pub struct Evaluator<'a, 'tcx> {
    cx: &'a LateContext<'tcx>,
    ecx: InterpCx<'tcx, DummyMachine>,
}

/// A value of a primitive integer or float type.
pub type Value<'tcx> = ImmTy<'tcx>;

impl<'a, 'tcx> Evaluator<'a, 'tcx> {
    pub fn new(cx: &'a LateContext<'tcx>) -> Self {
        // Only primitive number types are evaluated, which mean the same in
        // every typing environment.
        let typing_env = ty::TypingEnv::fully_monomorphized();
        Self {
            cx,
            ecx: InterpCx::new(cx.tcx, DUMMY_SP, typing_env, DummyMachine),
        }
    }

    /// The value of `expr`, if it is a constant expression of a primitive
    /// integer or float type; `None` for anything else.
    pub fn eval(&self, expr: &Expr<'tcx>) -> Option<Value<'tcx>> {
        let typeck = self.cx.typeck_results();
        let ty = typeck.expr_ty(expr);
        if !is_number(ty) || !typeck.expr_adjustments(expr).is_empty() {
            return None;
        }
        match expr.kind {
            ExprKind::Lit(lit) => self.literal(lit.node, ty, false),
            ExprKind::Unary(op, inner) => {
                if typeck.is_method_call(expr) || typeck.expr_ty(inner) != ty {
                    return None;
                }
                match (op, inner.kind) {
                    // `-128i8` is one literal to rustc, not `128i8` negated.
                    (UnOp::Neg, ExprKind::Lit(lit)) => self.literal(lit.node, ty, true),
                    (UnOp::Neg, _) => {
                        let value = self.eval(inner)?;
                        if ty.is_floating_point() {
                            self.ecx.unary_op(mir::UnOp::Neg, &value).discard_err()
                        } else if ty.is_signed() {
                            // As rustc checks it: `0 - x`, which fails for
                            // the type's minimum.
                            let zero = ImmTy::from_int(0, value.layout);
                            self.ecx
                                .binary_op(BinOp::SubUnchecked, &zero, &value)
                                .discard_err()
                        } else {
                            None
                        }
                    }
                    (UnOp::Not, _) if ty.is_integral() => {
                        let value = self.eval(inner)?;
                        self.ecx.unary_op(mir::UnOp::Not, &value).discard_err()
                    }
                    _ => None,
                }
            }
            ExprKind::Binary(op, left, right) => {
                if typeck.is_method_call(expr) {
                    return None;
                }
                let shift = matches!(op.node, BinOpKind::Shl | BinOpKind::Shr);
                let (left_ty, right_ty) = (typeck.expr_ty(left), typeck.expr_ty(right));
                let types_fit = if shift {
                    ty.is_integral() && left_ty == ty && right_ty.is_integral()
                } else {
                    left_ty == ty && right_ty == ty
                };
                if !types_fit {
                    return None;
                }
                let op = binary_op(op.node, ty)?;
                let (left, right) = (self.eval(left)?, self.eval(right)?);
                self.ecx.binary_op(op, &left, &right).discard_err()
            }
            ExprKind::Cast(inner, _) => {
                let from = typeck.expr_ty(inner);
                if !is_number(from) {
                    return None;
                }
                let value = self.eval(inner)?;
                let layout = self.ecx.layout_of(ty).ok()?;
                if from.is_floating_point() {
                    self.ecx.float_to_float_or_int(&value, layout).discard_err()
                } else {
                    self.ecx.int_to_int_or_float(&value, layout).discard_err()
                }
            }
            ExprKind::Path(ref qpath) => {
                let Res::Def(DefKind::Const | DefKind::AssocConst, def_id) =
                    self.cx.qpath_res(qpath, expr.hir_id)
                else {
                    return None;
                };
                // A constant that depends on a generic parameter has no one
                // value.
                if self.cx.tcx.generics_of(def_id).count() != 0 {
                    return None;
                }
                let mir::ConstValue::Scalar(mir::interpret::Scalar::Int(int)) =
                    self.cx.tcx.const_eval_poly(def_id).ok()?
                else {
                    return None;
                };
                self.scalar(int, ty)
            }
            // `{ ONE }`
            ExprKind::Block(block, None)
                if block.stmts.is_empty()
                    && matches!(block.rules, BlockCheckMode::DefaultBlock) =>
            {
                self.eval(block.expr?)
            }
            _ => None,
        }
    }

    /// The literal `lit` of type `ty`, negated if `neg`, as rustc lowers it.
    fn literal(&self, lit: rustc_ast::LitKind, ty: Ty<'tcx>, neg: bool) -> Option<Value<'tcx>> {
        let value = self.cx.tcx.lit_to_const(LitToConstInput {
            lit,
            ty: Some(ty),
            neg,
        })?;
        if value.ty != ty {
            return None;
        }
        self.scalar(value.try_to_leaf()?, ty)
    }

    /// `int` as a value of type `ty`, if it has that type's size.
    fn scalar(&self, int: ty::ScalarInt, ty: Ty<'tcx>) -> Option<Value<'tcx>> {
        let layout = self.ecx.layout_of(ty).ok()?;
        (int.size() == layout.size).then(|| ImmTy::from_scalar_int(int, layout))
    }

    /// Whether `left <= right`, both of one type; for floats, false if
    /// either is NaN.
    pub fn le(&self, left: &Value<'tcx>, right: &Value<'tcx>) -> Option<bool> {
        if left.layout.ty != right.layout.ty {
            return None;
        }
        self.ecx
            .binary_op(BinOp::Le, left, right)
            .discard_err()?
            .to_scalar()
            .to_bool()
            .discard_err()
    }
}

/// Whether `value`, an integer, is less than `bound`.
pub fn below(value: &Value<'_>, bound: u64) -> bool {
    let int = value.to_scalar_int().discard_err();
    match int {
        Some(int) if value.layout.ty.is_signed() => {
            let n = int.to_int(int.size());
            n >= 0 && n < i128::from(bound)
        }
        Some(int) if value.layout.ty.is_integral() => int.to_uint(int.size()) < u128::from(bound),
        _ => false,
    }
}

/// Whether `value`, a float, is zero of either sign.
pub fn is_zero_float(value: &Value<'_>) -> bool {
    value.to_scalar_int().discard_err().is_some_and(|int| {
        let bits = int.to_uint(int.size());
        let sign = 1u128 << (int.size().bits() - 1);
        bits & !sign == 0
    })
}

fn is_number(ty: Ty<'_>) -> bool {
    matches!(ty.kind(), ty::Int(_) | ty::Uint(_) | ty::Float(_))
}

/// The interpreter's operation for `op` on values of type `ty`: the
/// variants that fail on overflow, as arithmetic in a `const` item does.
fn binary_op(op: BinOpKind, ty: Ty<'_>) -> Option<BinOp> {
    let float = ty.is_floating_point();
    Some(match op {
        BinOpKind::Add if float => BinOp::Add,
        BinOpKind::Sub if float => BinOp::Sub,
        BinOpKind::Mul if float => BinOp::Mul,
        BinOpKind::Div => BinOp::Div,
        BinOpKind::Rem => BinOp::Rem,
        _ if float => return None,
        BinOpKind::Add => BinOp::AddUnchecked,
        BinOpKind::Sub => BinOp::SubUnchecked,
        BinOpKind::Mul => BinOp::MulUnchecked,
        BinOpKind::BitAnd => BinOp::BitAnd,
        BinOpKind::BitOr => BinOp::BitOr,
        BinOpKind::BitXor => BinOp::BitXor,
        BinOpKind::Shl => BinOp::ShlUnchecked,
        BinOpKind::Shr => BinOp::ShrUnchecked,
        _ => return None,
    })
}
