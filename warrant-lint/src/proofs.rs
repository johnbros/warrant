//! Reading a crate's proofs file (M3c, `warrant_core::proofs`): what a
//! verifier proved of its functions, each entry honoured only while the
//! function's fingerprint is the one the entry records.
//!
//! With `[warrant_lint] verifier` set, the lint reads
//! `<snapshot dir>/<crate>.<lib|bin>.proofs`, as the claims snapshot is
//! named, before any body is checked. An entry `verified` or `verified,
//! requires` whose fingerprint matches is *fresh*: the `may_panic` charges
//! in its function's body are discharged (see `Site::excess` in `lib.rs`),
//! and its snapshot line is marked `by(flux)` or `by(flux, requires)` where
//! one was. One whose fingerprint does not is *stale*: nothing is
//! discharged, and the charges it would have discharged carry a note that
//! says so. An entry for a function the crate does not have is stale too,
//! and a warning. `trusted` entries discharge nothing: they say what the
//! verifier took on trust, for `cargo warrant risk`.
//!
//! A file whose header is not what `cargo warrant prove` would write now
//! (#102, `ProofsHeader::mismatches`) is stale whole, and a warning: proven
//! with another commit than the one `verifier` pins, with other settings
//! than `prove`'s, or not at every pointer width `pointer_widths` lists
//! (the target's, when it lists none).
//!
//! The file is registered with the compilation, so cargo checks the crate
//! again when it changes (see [`track`]).

use std::cell::Cell;
use std::collections::HashMap;
use std::path::PathBuf;

use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_lint::LateContext;
use rustc_session::Session;
use rustc_structures::CrateType;
use warrant_core::Panics;
use warrant_core::fingerprint::Digest;
use warrant_core::proofs::{Expected, ProofsFile, Verdict, proofs_file_name};

use crate::config::Config;
use crate::snapshot::{snapshot_path, workspace_root};

/// What the proofs file says of one function it lists as verified.
pub struct ProofState {
    /// `verified` or `verified, requires`.
    pub verdict: Verdict,
    /// `None` while the entry is fresh; the note diagnostics about the
    /// panics it would discharge carry when it is stale.
    pub stale: Option<String>,
    /// The kinds of panic the proof discharged charges of, as the check of
    /// the function's body finds them (#120).
    pub discharged: Cell<Panics>,
}

/// The crate's proofs file, `(path from the workspace root, absolute
/// path)`, if `dylint.toml` names a verifier and a snapshot directory and
/// the compilation is one that has a claims snapshot (not a test harness or
/// a build script). `crate_name` and `bin` say which file.
fn file_for(config: &Config, crate_name: &str, bin: bool, test: bool) -> Option<(String, PathBuf)> {
    config.verifier?;
    let dir = config.snapshot.as_deref()?;
    if test || crate_name.starts_with("build_script_") {
        return None;
    }
    let name = proofs_file_name(crate_name, if bin { "bin" } else { "lib" });
    let root = workspace_root().ok()?;
    Some((format!("{dir}/{name}"), root.join(dir).join(name)))
}

/// Registers the crate's proofs file, if it has one, with the compilation,
/// before rustc writes its dependency information, so that cargo checks
/// the crate again when the file changes, as Dylint does for
/// `dylint.toml`. A file that does not exist yet is not registered: cargo
/// would take the missing file for a change on every run.
pub fn track(sess: &Session, config: &Config) {
    let Some(crate_name) = sess.opts.crate_name.as_deref() else {
        return;
    };
    let bin = sess.opts.crate_types.contains(&CrateType::Executable);
    if let Some((_, file)) = file_for(config, crate_name, bin, sess.opts.test)
        && file.is_file()
    {
        let _ = sess.source_map().load_file(&file);
    }
}

/// Reads the crate's proofs file and works out each verified entry's
/// state, by the functions' `fingerprints`. Problems are reported: a file
/// that does not read, or that names another verifier, is an error and
/// honours nothing; a header that is not what `cargo warrant prove` writes
/// now is a warning, and honours nothing; an entry for a function the crate
/// does not have is a warning.
pub fn read(
    cx: &LateContext<'_>,
    config: &Config,
    fingerprints: &HashMap<DefId, Digest>,
) -> HashMap<DefId, ProofState> {
    let tcx = cx.tcx;
    let mut states = HashMap::new();
    let crate_name = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE);
    let bin = tcx.crate_types().contains(&CrateType::Executable);
    let Some((shown, file)) = file_for(config, crate_name.as_str(), bin, tcx.sess.opts.test) else {
        return states;
    };
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return states,
        Err(error) => {
            tcx.dcx().err(format!(
                "warrant_lint: could not read the proofs file `{shown}`: {error}"
            ));
            return states;
        }
    };
    let proofs = match ProofsFile::parse(&text) {
        Ok(proofs) => proofs,
        Err(error) => {
            tcx.dcx().err(format!(
                "warrant_lint: the proofs file `{shown}` cannot be read, so no proof in it is \
                 honoured: {error}"
            ));
            return states;
        }
    };
    let verifier = config
        .verifier
        .expect("a proofs file is read only with a verifier");
    if proofs.header.verifier != verifier {
        tcx.dcx().err(format!(
            "warrant_lint: the proofs file `{shown}` is {}'s, and `dylint.toml` names {verifier}, \
             so no proof in it is honoured",
            proofs.header.verifier
        ));
        return states;
    }
    let (pointer_widths, widths_from) = match &config.pointer_widths {
        Some(widths) => {
            let widths: Vec<u32> = widths.widths().collect();
            let list = widths
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            (widths, format!("`pointer_widths = [{list}]` lists"))
        }
        None => (
            vec![u32::from(tcx.sess.target.pointer_width)],
            "is the width of the target checked".to_owned(),
        ),
    };
    let expected = Expected {
        commit: config.verifier_commit.clone(),
        settings: Some(warrant_core::prove::settings()),
        pointer_widths,
        widths_from,
    };
    let mismatches = proofs.header.mismatches(&expected);
    let whole = (!mismatches.is_empty()).then(|| {
        let reasons: Vec<String> = mismatches
            .iter()
            .map(|reason| format!("the file {reason}"))
            .collect();
        let reasons = reasons.join("; ");
        tcx.dcx().warn(format!(
            "warrant_lint: the proofs file `{shown}` is stale: {reasons}; no proof in it is \
             honoured; rerun `cargo warrant prove` under the verifier `dylint.toml` pins and \
             commit the file"
        ));
        reasons
    });
    let mut functions: HashMap<String, DefId> = HashMap::new();
    for def_id in tcx.hir_crate_items(()).definitions() {
        let def_id = def_id.to_def_id();
        if matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn) {
            functions.insert(snapshot_path(tcx, def_id), def_id);
        }
    }
    for entry in &proofs.entries {
        let Some(&def_id) = functions.get(&entry.path) else {
            tcx.dcx().warn(format!(
                "warrant_lint: the proofs file `{shown}` has an entry for `{}`, which is no \
                 function of this crate, so it is stale; rerun `cargo warrant prove` and commit \
                 the file",
                entry.path
            ));
            continue;
        };
        if entry.verdict == Verdict::Trusted {
            continue;
        }
        let now = fingerprints.get(&def_id).copied();
        let stale = if let Some(reasons) = &whole {
            Some(format!(
                "the proof of `{}` by {verifier} in `{shown}` is stale ({reasons}), so the \
                 panics it discharged are charged again; rerun `cargo warrant prove` under the \
                 verifier `dylint.toml` pins and commit the file",
                entry.path
            ))
        } else {
            (now != Some(entry.fingerprint)).then(|| {
                let now = now.map_or_else(|| "unknown".to_owned(), |digest| digest.to_string());
                format!(
                    "the proof of `{}` by {verifier} in `{shown}` is stale: its fingerprint is \
                     now {now}, and the proof is of {}, so the panics it discharged are charged \
                     again; rerun `cargo warrant prove` and commit the file",
                    entry.path, entry.fingerprint
                )
            })
        };
        states.insert(
            def_id,
            ProofState {
                verdict: entry.verdict,
                stale,
                discharged: Cell::default(),
            },
        );
    }
    states
}
