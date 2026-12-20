//! The Flux attributes on each function with a fingerprint and on every
//! item around it (#102), for `cargo warrant prove` (`warrant_core::flux`):
//! read from the source, since they are usually behind `cfg_attr(flux,
//! ...)`, which only Flux's driver sets, or written with `flux_rs`'s
//! attribute macros, which take them off the item outside Flux.
//!
//! For a function, and each item Flux walks up from it to the crate root
//! (`opt_local_parent`, as Flux's `traverse_parents`): the outer attributes
//! written before the item, and its inner ones (`#![...]`) at the start of
//! its block (a function's body, an impl's or trait's, an inline module's),
//! its file (a module in a file of its own), or the crate root's file. An
//! item whose text is not in the source, a macro's, is read as far as
//! can be told:
//!
//! - one a built-in derive generated (`#[derive(Clone)]`) has no Flux
//!   attributes: the derive writes none, and the type's are not the
//!   impl's;
//! - one a local `macro_rules!` macro generated, where neither the macro
//!   nor the invocation mentions a Flux attribute, has none but those
//!   written before the invocation;
//! - any other is `(unread: <the macro>)`, and gets no proof.

use std::collections::HashMap;
use std::sync::Arc;

use rustc_hir::def::DefKind;
use rustc_hir::def_id::{CRATE_DEF_ID, LocalDefId};
use rustc_hir::{ItemKind, Node};
use rustc_lint::LateContext;
use rustc_middle::ty::TyCtxt;
use rustc_span::{BytePos, ExpnKind, MacroKind, SourceFile, Span};
use warrant_core::facts::FluxRecord;
use warrant_core::fingerprint::Lexed;
use warrant_core::flux::{Attribute, UNREAD, attributes, mentions};

/// The toolchain's crates: their macros write no Flux attributes.
const TOOLCHAIN: [&str; 4] = ["core", "std", "alloc", "proc_macro"];

/// Where an item's text is.
enum Origin {
    /// In the source, `lo..hi`; `whole` when that is the item's own text,
    /// not a macro invocation's.
    Source {
        lo: BytePos,
        hi: BytePos,
        whole: bool,
    },
    /// A built-in derive generated it: no Flux attributes.
    Derived,
    /// A macro generated it whose Flux attributes can't be read.
    Unread(String),
}

/// The source files, each lexed once, when first needed.
struct Sources<'tcx, 'a> {
    tcx: TyCtxt<'tcx>,
    files: &'a [Arc<SourceFile>],
    lexed: HashMap<usize, Option<Lexed<'a>>>,
}

impl<'a> Sources<'_, 'a> {
    /// The lexed file `pos` is in, and `pos` as an offset into it.
    fn at(&mut self, pos: BytePos) -> Option<(&Lexed<'a>, usize)> {
        let index = self
            .files
            .partition_point(|file| file.start_pos <= pos)
            .checked_sub(1)?;
        let file: &'a SourceFile = &self.files[index];
        let offset = (pos - file.start_pos).0 as usize;
        let lexed = self
            .lexed
            .entry(index)
            .or_insert_with(|| file.src.as_deref().map(|src| Lexed::new(src.as_str())));
        lexed.as_ref().map(|lexed| (lexed, offset))
    }

    /// The tokens of `lo..hi`, empty if the text is not kept.
    fn tokens(&mut self, lo: BytePos, hi: BytePos) -> Vec<String> {
        let Some((lexed, start)) = self.at(lo) else {
            return Vec::new();
        };
        let end = start + (hi.0.saturating_sub(lo.0)) as usize;
        lexed
            .tokens_in(start, end)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Where `span`'s item's text is: see the module's docs.
    fn origin(&mut self, span: Span) -> Origin {
        let tcx = self.tcx;
        let mut span = span;
        let mut whole = true;
        while span.from_expansion() {
            let data = span.ctxt().outer_expn_data();
            match data.kind {
                ExpnKind::Macro(kind, name) => {
                    let krate = data
                        .macro_def_id
                        .map(|def_id| tcx.crate_name(def_id.krate).to_string());
                    let toolchain = krate
                        .as_deref()
                        .is_some_and(|krate| TOOLCHAIN.contains(&krate));
                    match kind {
                        MacroKind::Derive if toolchain => return Origin::Derived,
                        MacroKind::Derive => {
                            return Origin::Unread(format!("the derive macro `{name}`"));
                        }
                        MacroKind::Attr => {
                            return Origin::Unread(format!("the attribute macro `{name}`"));
                        }
                        MacroKind::Bang => {
                            let call = data.call_site;
                            let invocation = self.tokens(call.lo(), call.hi());
                            let invocation: Vec<&str> =
                                invocation.iter().map(String::as_str).collect();
                            let definition = match data.macro_def_id {
                                Some(_) if toolchain => Some(Vec::new()),
                                Some(def_id) => def_id.as_local().map(|local| {
                                    let def = tcx.hir_span(tcx.local_def_id_to_hir_id(local));
                                    self.tokens(def.lo(), def.hi())
                                }),
                                None => None,
                            };
                            let Some(definition) = definition else {
                                return Origin::Unread(format!("the macro `{name}`"));
                            };
                            let definition: Vec<&str> =
                                definition.iter().map(String::as_str).collect();
                            if mentions(&invocation) || mentions(&definition) {
                                return Origin::Unread(format!("the macro `{name}`"));
                            }
                            whole = false;
                            span = call;
                        }
                    }
                }
                ExpnKind::AstPass(_) | ExpnKind::Desugaring(_) | ExpnKind::Root => {
                    whole = false;
                    span = data.call_site;
                }
            }
        }
        Origin::Source {
            lo: span.lo(),
            hi: span.hi(),
            whole,
        }
    }

    /// The Flux attributes of the groups of tokens `groups`.
    fn read(groups: Vec<Vec<&str>>) -> Vec<String> {
        groups
            .iter()
            .flat_map(|tokens| attributes(tokens))
            .collect()
    }

    /// The Flux attributes on the item `id` (the crate root's inner ones
    /// for the crate), or why they can't be read.
    fn scope(&mut self, id: LocalDefId) -> Result<Vec<String>, String> {
        let tcx = self.tcx;
        if id == CRATE_DEF_ID {
            let inner = tcx.hir_root_module().spans.inner_span;
            return Ok(self
                .at(inner.lo())
                .map(|(lexed, at)| Self::read(lexed.inner_attributes_after(at)))
                .unwrap_or_default());
        }
        let hir_id = tcx.local_def_id_to_hir_id(id);
        let span = tcx.hir_span_with_body(hir_id);
        let (lo, hi, whole) = match self.origin(span) {
            Origin::Source { lo, hi, whole } => (lo, hi, whole),
            Origin::Derived => return Ok(Vec::new()),
            Origin::Unread(from) => return Err(from),
        };
        let mut found = self
            .at(lo)
            .map(|(lexed, at)| Self::read(lexed.outer_attributes(at)))
            .unwrap_or_default();
        if !whole {
            return Ok(found);
        }
        match tcx.def_kind(id) {
            DefKind::Mod => {
                if let Node::Item(item) = tcx.hir_node(hir_id)
                    && let ItemKind::Mod(_, module) = item.kind
                {
                    let inner = module.spans.inner_span;
                    if let Some((lexed, at)) = self.at(inner.lo()) {
                        found.extend(Self::read(lexed.inner_attributes_after(at)));
                    }
                }
            }
            DefKind::Fn | DefKind::AssocFn | DefKind::Impl { .. } | DefKind::Trait => {
                if let Some((lexed, at)) = self.at(hi) {
                    found.extend(Self::read(lexed.block_inner_attributes(at)));
                }
            }
            _ => {}
        }
        Ok(found)
    }
}

/// What a scope is, as a `flux` record writes it: `fn` for the function
/// itself (`depth` 0), `impl`, `trait`, `mod <path>`, `crate`, `fn <path>`
/// or `item <path>`.
fn scope_name(tcx: TyCtxt<'_>, id: LocalDefId, depth: u32) -> String {
    if depth == 0 {
        return "fn".to_owned();
    }
    if id == CRATE_DEF_ID {
        return "crate".to_owned();
    }
    let path = || tcx.def_path_str(id.to_def_id());
    match tcx.def_kind(id) {
        DefKind::Impl { .. } => "impl".to_owned(),
        DefKind::Trait => "trait".to_owned(),
        DefKind::Mod => format!("mod {}", path()),
        DefKind::Fn | DefKind::AssocFn => format!("fn {}", path()),
        _ => format!("item {}", path()),
    }
}

/// The `flux` records of `functions`: each one's Flux attributes and those
/// of the items around it.
pub fn records(cx: &LateContext<'_>, functions: &[LocalDefId]) -> Vec<FluxRecord> {
    let tcx = cx.tcx;
    let files: Vec<Arc<SourceFile>> = tcx.sess.source_map().files().iter().cloned().collect();
    let mut sources = Sources {
        tcx,
        files: &files,
        lexed: HashMap::new(),
    };
    let mut scopes: HashMap<LocalDefId, Result<Vec<String>, String>> = HashMap::new();
    let mut records = Vec::new();
    for &function in functions {
        let hash = crate::facts::hash(tcx, function.to_def_id());
        let mut depth = 0;
        let mut current = Some(function);
        while let Some(id) = current {
            // The function's own attributes are read for it alone; an
            // item around it, once for every function in it.
            let read = match scopes.get(&id) {
                Some(read) => read.clone(),
                None => {
                    let read = sources.scope(id);
                    scopes.insert(id, read.clone());
                    read
                }
            };
            let scope = scope_name(tcx, id, depth);
            let texts = match read {
                Ok(texts) => texts,
                Err(from) => vec![format!("{UNREAD}: {from})")],
            };
            for text in texts {
                records.push(FluxRecord {
                    function: hash,
                    attribute: Attribute {
                        depth,
                        scope: scope.clone(),
                        text,
                    },
                });
            }
            current = tcx.opt_local_parent(id);
            depth += 1;
        }
    }
    records
}
