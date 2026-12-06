//! An audit log, written to disk.

use warrant_macros::warrant;

/// Appends a line to the audit log.
#[warrant(effects(fs))]
pub fn append(entry: u32) {
    let _ = entry;
}
