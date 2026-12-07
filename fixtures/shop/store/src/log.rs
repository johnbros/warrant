//! The order log, read one line per step by an iterator whose `next` reads
//! a file.

use warrant_macros::warrant;

/// The lines of a log file, read again from disk on every step.
pub struct LogLines {
    path: String,
    at: usize,
}

impl LogLines {
    /// Starts reading `path`. Nothing is read until the first step.
    #[warrant(pure)]
    pub fn open(path: &str) -> LogLines {
        LogLines {
            path: path.to_owned(),
            at: 0,
        }
    }
}

impl Iterator for LogLines {
    type Item = String;

    /// Claims more than the built-in table's `pure, deterministic` for
    /// `Iterator::next`, which is no error (#16): the impl says what it
    /// does, and code that iterates a `LogLines`, in this crate or in `app`,
    /// is checked against it.
    #[warrant(effects(fs))]
    fn next(&mut self) -> Option<String> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        let line = text.lines().nth(self.at)?.to_owned();
        self.at += 1;
        Some(line)
    }
}
