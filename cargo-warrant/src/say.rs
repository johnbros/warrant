//! What this binary writes to stderr: a stderr nobody reads any more
//! (`cargo warrant check 2>&1 | head -1`) loses the text and nothing else,
//! so the command runs to its end and exits with its own status (#127).
//! `eprintln!` panics there, with status 101; `main.rs` denies it, and
//! `println!`, to clippy.

use std::io::Write as _;

/// `eprintln!`, for a stderr that may be closed.
macro_rules! say {
    ($($arg:tt)*) => {
        $crate::say::stderr(format!("{}\n", format_args!($($arg)*)).as_bytes())
    };
}
pub(crate) use say;

/// Writes `text` to stderr as it is, if it can be written.
pub(crate) fn stderr(text: &[u8]) {
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(text).and_then(|()| stderr.flush());
}
