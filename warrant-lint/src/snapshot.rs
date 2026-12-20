//! Writes the claims snapshot (#13, provisional): every claim declared in
//! the crate being checked, one sorted line per function, in a file
//! committed with the code, after the defaults that cover the crate's
//! modules (#23). A function a default covers has a line too, marked with
//! that default (#26). A line also notes findings against its claims that
//! were silenced (#41), and the parameters its claims hold apart from (#36).
//! A trait impl method held to its trait method's declared contract has a
//! line only when it has such a silenced finding, with the claims it is
//! held to (#45). A trait method's declaration is marked `trait` (#48). A
//! function whose claims come from a claims-table entry that names it, with
//! no `#[warrant]` and no default, has a line marked `table` (#52).
//! What the file says is `warrant-core`'s [`Snapshot`]; this module collects
//! the entries and writes the file.
//!
//! Off unless `dylint.toml` sets `[warrant_lint] snapshot = "dir"`. Each
//! crate gets its own file, `<dir>/<crate>.<lib|bin>.claims`, written whole
//! by the one rustc process that checks that crate, so crates checked in
//! parallel never touch the same file. It is written atomically, and only
//! when its text changes; a crate that declares nothing has its file removed.

use std::path::{Path, PathBuf};
use std::process::Command;

use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_lint::LateContext;
use rustc_middle::ty::print::with_no_trimmed_paths;
use rustc_middle::ty::{
    self, GenericArg, GenericArgKind, Ty, TyCtxt, TypeFoldable, TypeFolder, TypeSuperFoldable,
};
use rustc_structures::CrateType;
use warrant_core::{Claims, Defaults, Entry, Marks, Snapshot};

use crate::claims_of;
use crate::config::Origin;

/// The crate being checked, as its snapshot and its facts see it.
pub struct Collected {
    /// The crate's name.
    pub crate_name: String,
    /// `lib` or `bin`.
    pub kind: &'static str,
    /// Every function of the crate: its path and, if it has a line in the
    /// snapshot, that line's claims and marks.
    pub functions: Vec<(DefId, String, Option<(Claims, Marks)>)>,
    /// The snapshot.
    pub snapshot: Snapshot,
}

/// Collects the snapshot and the functions of the crate being checked, or
/// `None` for a test harness build or a build script, which get neither.
/// `covered` gives the default that covers a function with no `#[warrant]`
/// of its own, if one does; `tabled` the claims a claims-table entry gives
/// a function with neither, where calls to it see them; `held_to` the
/// claims a trait impl method with none of these is held to, if its trait
/// method has a declared contract; `noted` adds the rest of a function's
/// marks.
pub fn collect<'a>(
    cx: &LateContext<'_>,
    defaults: &Defaults<Origin>,
    covered: impl Fn(DefId) -> Option<&'a Entry<Origin>>,
    tabled: impl Fn(DefId) -> Option<Claims>,
    held_to: impl Fn(DefId) -> Option<Claims>,
    noted: impl Fn(DefId, &mut Marks),
) -> Option<Collected> {
    let tcx = cx.tcx;
    let sess = tcx.sess;
    let crate_name = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE);
    let crate_name = crate_name.as_str();
    // A test harness build (`cargo check --tests`) is the same crate again
    // with its tests added, and a build script is not part of the crate's
    // contract. Neither gets a file, so neither overwrites the real one.
    if sess.opts.test || crate_name.starts_with("build_script_") {
        return None;
    }
    let kind = if tcx.crate_types().contains(&CrateType::Executable) {
        "bin"
    } else {
        "lib"
    };

    let mut snapshot = Snapshot::new();
    for entry in defaults.for_crate(crate_name) {
        snapshot.add_default(entry.pattern.as_str(), &entry.claims);
    }
    let mut functions = Vec::new();
    for def_id in tcx.hir_crate_items(()).definitions() {
        let def_id = def_id.to_def_id();
        if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn) {
            continue;
        }
        let path = snapshot_path(tcx, def_id);
        let mut marks = Marks::new();
        noted(def_id, &mut marks);
        let claims = if let Some(claims) = claims_of(cx, def_id) {
            Some(claims)
        } else if let Some(entry) = covered(def_id) {
            marks.set_default(entry.pattern.as_str());
            Some(entry.claims.clone())
        } else if let Some(claims) = tabled(def_id) {
            // Callers are checked against the entry, and nothing checks the
            // function's body against it: an unchecked assertion from
            // configuration, which the mark says (v7, #52). Without a line
            // a change to the entry would show nowhere.
            marks.set_table();
            Some(claims)
        } else if marks.has_silenced() || marks.proof().is_some() {
            // An impl method held to its trait method's declared contract
            // has no line of its own: the trait method's stands for it. Not
            // when a finding against that contract in its body passed the
            // build, silenced (#45) or left at warn level (#61): then the
            // trait's line would read as holding for every impl, so this
            // one gets a line with the claims it is held to. Likewise when
            // a proof discharged panics in its body (M3c).
            held_to(def_id)
        } else {
            None
        };
        let Some(claims) = claims else {
            functions.push((def_id, path, None));
            continue;
        };
        // A trait method's declaration: its claims bind callers through
        // the trait and every impl at once, so a contract diff reads them
        // with both variances (v6, #48).
        if tcx.trait_of_assoc(def_id).is_some() {
            marks.set_trait();
        }
        snapshot.add_marked(path.clone(), &claims, marks.clone());
        functions.push((def_id, path, Some((claims, marks))));
    }
    Some(Collected {
        crate_name: crate_name.to_owned(),
        kind,
        functions,
        snapshot,
    })
}

/// Writes the snapshot `collect` gathered into `dir`, relative to the
/// workspace root. Problems are reported as errors.
pub fn write(cx: &LateContext<'_>, dir: &str, collected: &Collected) {
    let tcx = cx.tcx;
    let Collected {
        crate_name,
        kind,
        snapshot,
        ..
    } = collected;
    for path in snapshot.duplicate_paths() {
        tcx.dcx().warn(format!(
            "warrant_lint: more than one function in this crate prints as `{path}` (say, two \
             functions of that name in different blocks of one function, or two impls that \
             differ only in lifetimes), so their lines in the claims snapshot can't be told apart"
        ));
    }

    let root = match workspace_root() {
        Ok(root) => root,
        Err(error) => {
            tcx.dcx().err(format!(
                "warrant_lint: could not find the workspace root to write the claims snapshot \
                 in: {error}"
            ));
            return;
        }
    };
    let file = root.join(dir).join(format!("{crate_name}.{kind}.claims"));
    let result = if snapshot.is_empty() {
        remove(&file)
    } else {
        write_if_changed(&file, &snapshot.render(crate_name, kind))
    };
    if let Err(error) = result {
        tcx.dcx().err(format!(
            "warrant_lint: could not write the claims snapshot `{dir}/{crate_name}.{kind}.claims`: \
             {error}"
        ));
    }
}

/// The root of the workspace being checked, where `dylint.toml` is read
/// from. Cargo runs rustc with `CARGO` and `CARGO_MANIFEST_DIR` set; this
/// asks the same cargo where the workspace of that package is, which is how
/// Dylint finds `dylint.toml` too.
pub(crate) fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .ok_or("`CARGO_MANIFEST_DIR` is not set; is this run through `cargo dylint`?")?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(&manifest_dir)
        .args([
            "locate-project",
            "--workspace",
            "--message-format",
            "plain",
            "--offline",
        ])
        .output()
        .map_err(|error| format!("could not run `cargo locate-project`: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cargo locate-project` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let manifest = String::from_utf8(output.stdout)
        .map_err(|_| "`cargo locate-project` printed a path that is not UTF-8")?;
    Path::new(manifest.trim())
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("`{}` has no parent directory", manifest.trim()))
}

/// Writes `text` to `file` unless it already holds exactly that, through a
/// temporary file in the same directory renamed over it, so a reader never
/// sees half a file.
fn write_if_changed(file: &Path, text: &str) -> std::io::Result<()> {
    if std::fs::read(file).is_ok_and(|old| old == text.as_bytes()) {
        return Ok(());
    }
    let dir = file.parent().expect("the snapshot file is in a directory");
    std::fs::create_dir_all(dir)?;
    let name = file
        .file_name()
        .expect("the snapshot file has a name")
        .to_string_lossy();
    let temp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    std::fs::write(&temp, text)?;
    std::fs::rename(&temp, file).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

/// The path a function's line in the snapshot starts with (#21). It names
/// the function, and changes only when the function meant changes:
///
/// - A function that is not in an impl is printed as rustc prints its
///   definition path (`db::save_order`, `orders::Notifier::notify`).
/// - A method in an inherent impl is the type's path and the method's name,
///   `db::Stream::next`, with no generic arguments, unless one of them is a
///   concrete type (`impl W<u32>`), which tells it apart from the same
///   method in `impl W<u64>`: then `W::<u32>::get`.
/// - A method in a trait impl is `<Type as Trait>::method`, the type and the
///   trait printed the same way: bare when every argument is one of the
///   impl's own parameters (`impl<'a, T> Iterator for Stream<'a, T>` gives
///   `<db::Stream as std::iter::Iterator>::next`), otherwise with their
///   arguments (`<W<u32> as Tr>::m`, `<X as std::convert::From<A>>::from`).
///
/// Lifetimes are never printed, and an impl's parameter, where arguments are
/// printed, is `_` (`<Wrapper<std::vec::Vec<_>> as Tr>::m`), so adding,
/// removing, renaming or eliding a lifetime or renaming a parameter changes
/// no line. Two impls coherence accepts never print the same, except ones
/// that differ only in lifetimes (`impl Tr for fn(&u8)` beside
/// `impl<'a> Tr for fn(&'a u8)`) or that overlap under `specialization`;
/// [`Snapshot::duplicate_paths`] catches those, and functions of one name
/// in different blocks of one function.
///
/// Diagnostics name every function outside std by this path too (#29, see
/// `fn_name` in `lib.rs`), so an error and the snapshot agree.
pub fn snapshot_path(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    // Untrimmed, so a path does not change when an unrelated item with the
    // same name appears elsewhere in the crate graph.
    with_no_trimmed_paths!({
        let Some(impl_id) = tcx.impl_of_assoc(def_id) else {
            return tcx.def_path_str(def_id);
        };
        let name = tcx.item_name(def_id);
        let self_ty = tcx.type_of(impl_id).instantiate_identity().skip_norm_wip();
        match tcx.impl_opt_trait_ref(impl_id) {
            Some(trait_ref) => {
                let trait_ref = trait_ref.instantiate_identity().skip_norm_wip();
                let self_ty = match *self_ty.kind() {
                    ty::Adt(adt, args) => path_with_args(tcx, adt.did(), args, false),
                    _ => holes(tcx, self_ty).to_string(),
                };
                let trait_path = path_with_args(tcx, trait_ref.def_id, trait_ref.args, false);
                format!("<{self_ty} as {trait_path}>::{name}")
            }
            None => match *self_ty.kind() {
                ty::Adt(adt, args) => {
                    format!("{}::{name}", path_with_args(tcx, adt.did(), args, true))
                }
                _ => format!("<{}>::{name}", holes(tcx, self_ty)),
            },
        }
    })
}

/// `def_id`'s path (a type's or a trait's), followed by its own arguments
/// in `args` (not `Self`, nor trailing ones left at their defaults, such as
/// `Vec`'s allocator), unless each is a parameter of the impl or a lifetime,
/// which is never printed; with `::` before them when `turbofish`.
fn path_with_args<'tcx>(
    tcx: TyCtxt<'tcx>,
    def_id: DefId,
    args: &[GenericArg<'tcx>],
    turbofish: bool,
) -> String {
    let path = tcx.def_path_str(def_id);
    let shown: Vec<GenericArg<'tcx>> = tcx
        .generics_of(def_id)
        .own_args_no_defaults(tcx, args)
        .iter()
        .copied()
        .filter(|arg| !matches!(arg.kind(), GenericArgKind::Lifetime(_)))
        .collect();
    let only_parameters = shown.iter().all(|arg| match arg.kind() {
        GenericArgKind::Type(ty) => matches!(ty.kind(), ty::Param(_)),
        GenericArgKind::Const(ct) => matches!(ct.kind(), ty::ConstKind::Param(_)),
        GenericArgKind::Lifetime(_) => true,
    });
    if only_parameters {
        return path;
    }
    let shown: Vec<String> = shown
        .into_iter()
        .map(|arg| holes(tcx, arg).to_string())
        .collect();
    let colons = if turbofish { "::" } else { "" };
    format!("{path}{colons}<{}>", shown.join(", "))
}

/// `value` with its lifetimes erased, so they are not printed, and the
/// impl's parameters replaced by holes, printed as `_`.
fn holes<'tcx, T: TypeFoldable<TyCtxt<'tcx>>>(tcx: TyCtxt<'tcx>, value: T) -> T {
    struct Holes<'tcx>(TyCtxt<'tcx>);
    impl<'tcx> TypeFolder<TyCtxt<'tcx>> for Holes<'tcx> {
        fn cx(&self) -> TyCtxt<'tcx> {
            self.0
        }
        fn fold_ty(&mut self, ty: Ty<'tcx>) -> Ty<'tcx> {
            match ty.kind() {
                ty::Param(_) => Ty::new_var(self.0, ty::TyVid::from_u32(0)),
                _ => ty.super_fold_with(self),
            }
        }
        fn fold_const(&mut self, ct: ty::Const<'tcx>) -> ty::Const<'tcx> {
            match ct.kind() {
                ty::ConstKind::Param(_) => ty::Const::new(
                    self.0,
                    ty::ConstKind::Infer(ty::InferConst::Var(ty::ConstVid::from_u32(0))),
                ),
                _ => ct.super_fold_with(self),
            }
        }
        fn fold_region(&mut self, _: ty::Region<'tcx>) -> ty::Region<'tcx> {
            self.0.lifetimes.re_erased
        }
    }
    value.fold_with(&mut Holes(tcx))
}

/// Removes `file` if it exists: a crate that no longer declares any claims
/// should not keep a snapshot listing old ones.
fn remove(file: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}
