//! `cargo dylint`'s stderr, forwarded as it comes, but for the error block
//! it ends with when the build fails (#75):
//!
//! ```text
//! Error: Error: Compilation failed with toolchain `nightly-2026-10-01-x86_64-unknown-linux-gnu`
//!
//! Caused by:
//!     `cargo` command failed; the full command can be found in `/tmp/.tmppDakij`
//! ```
//!
//! (The doubled prefix is `std`'s `Error: ` and cargo-dylint's own, which
//! starts with a `\r` to print over it on a terminal.) That block is held
//! back, and [`super::run`] decides on it once the run is over: when the
//! run printed error diagnostics, which explain the failure and which
//! `cargo warrant`'s summary counts, it is dropped; otherwise it is the only
//! explanation, and it is printed where it was. Either way, the command file
//! it names, which cargo-dylint leaves behind on every failed build, is
//! removed if it is plainly cargo-dylint's ([`removable_command_file`]),
//! and then the block no longer names it, so the output does not depend on
//! a random path (determinism).
//!
//! In a run whose findings are not printed (`cargo warrant prove`'s, #127),
//! cargo's summaries of the crates that failed (`error: could not compile
//! ...`) are held back too ([`Summaries`]), and printed only for a crate
//! that failed for something other than those findings.
//!
//! Everything else is forwarded line by line as it comes, so a
//! long build shows cargo's `Checking` lines as it goes. Only cargo's
//! progress bar is lost, since cargo draws it only on a terminal.

use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

/// The error block `cargo dylint`'s stderr ended with, as printed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ErrorBlock {
    /// Its lines, each with its line ending, as bytes.
    lines: Vec<Vec<u8>>,
}

/// Cargo's lines about crates that failed, as printed:
///
/// ```text
/// error: could not compile `fx` (lib) due to 2 previous errors
/// warning: build failed, waiting for other jobs to finish...
/// ```
///
/// The first, without `due to`, comes with its cause (rustc was killed, or
/// crashed) in the lines after it, and is not among them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Summaries {
    lines: Vec<Vec<u8>>,
}

impl Summaries {
    /// Whether a line shown as `shown` is one.
    fn is_one(shown: &str) -> bool {
        shown == "warning: build failed, waiting for other jobs to finish..."
            || (failed_package(shown).is_some() && shown.contains(") due to "))
    }

    /// The lines to print when the packages `explained` failed only for
    /// findings that are reported another way: those about any other
    /// package, with cargo's `build failed` if there are any.
    pub(super) fn printed(&self, explained: &BTreeSet<String>) -> Vec<u8> {
        let package = |line: &Vec<u8>| failed_package(&shown(line)).map(str::to_owned);
        let kept = |line: &Vec<u8>| package(line).is_none_or(|name| !explained.contains(&name));
        if !self
            .lines
            .iter()
            .any(|line| package(line).is_some() && kept(line))
        {
            return Vec::new();
        }
        let kept: Vec<&[u8]> = self
            .lines
            .iter()
            .filter(|line| kept(line))
            .map(Vec::as_slice)
            .collect();
        kept.concat()
    }
}

/// The package a line of cargo's says it could not compile.
fn failed_package(shown: &str) -> Option<&str> {
    let (package, _) = shown
        .strip_prefix("error: could not compile `")?
        .split_once('`')?;
    Some(package)
}

/// Copies `stderr` to `out` line by line, flushing each, but for an error
/// block at its end ([`Expect`]), which is returned instead. Lines held as
/// the start of a block are printed after all, in order, as soon as a line
/// does not fit one. With `summaries`, cargo's lines about the crates that
/// failed are left out and put there.
///
/// It reads to the end even if `out` can't be written to, so that the
/// child never blocks on a full pipe; a read error ends it.
pub(super) fn forward(
    stderr: impl Read,
    mut out: impl Write,
    mut summaries: Option<&mut Summaries>,
) -> Option<ErrorBlock> {
    let mut stderr = BufReader::new(stderr);
    let mut held: Vec<Vec<u8>> = Vec::new();
    let mut expect = Expect::Start;
    loop {
        let mut line = Vec::new();
        if !matches!(stderr.read_until(b'\n', &mut line), Ok(1..)) {
            break;
        }
        let shown = shown(&line);
        if let Some(next) = expect.next(&shown) {
            expect = next;
            held.push(line);
            continue;
        }
        for held in held.drain(..) {
            let _ = out.write_all(&held);
        }
        // The line that did not fit may start a block itself.
        match Expect::Start.next(&shown) {
            Some(next) => {
                expect = next;
                held.push(line);
            }
            None => {
                expect = Expect::Start;
                match &mut summaries {
                    Some(summaries) if Summaries::is_one(&shown) => summaries.lines.push(line),
                    _ => {
                        let _ = out.write_all(&line);
                    }
                }
            }
        }
        let _ = out.flush();
    }
    let _ = out.flush();
    (!held.is_empty()).then_some(ErrorBlock { lines: held })
}

/// Where in an error block the lines read so far stop: how `std` prints the
/// error `main` returned (`Error: {:?}`), in `anyhow`'s layout,
///
/// ```text
/// Error: <message>
///
/// Caused by:
///     <the causes, indented>
///
/// Stack backtrace:
///    <the frames, indented>
/// ```
///
/// with either section, both, or neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// No block yet: `Error: ` starts one.
    Start,
    /// After the message: a blank line.
    Blank,
    /// After a blank line: a section's heading.
    Heading,
    /// In a section: its indented lines, or a blank line.
    Body,
}

impl Expect {
    /// What to expect after `shown`, if it fits here.
    fn next(self, shown: &str) -> Option<Expect> {
        match self {
            Expect::Start => shown.starts_with("Error: ").then_some(Expect::Blank),
            Expect::Blank => shown.is_empty().then_some(Expect::Heading),
            Expect::Heading => {
                matches!(shown, "Caused by:" | "Stack backtrace:").then_some(Expect::Body)
            }
            Expect::Body if shown.is_empty() => Some(Expect::Heading),
            Expect::Body => shown.starts_with([' ', '\t']).then_some(Expect::Body),
        }
    }
}

/// What a terminal shows of `line`: the text after its last carriage return,
/// without colours or the line ending.
fn shown(line: &[u8]) -> String {
    let line = String::from_utf8_lossy(line);
    let line = line.trim_end_matches(['\n', '\r']);
    let line = line.rsplit('\r').next().unwrap_or(line);
    let mut shown = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // `ESC [ ... <letter>`: a colour or another terminal control.
            if chars.next() == Some('[') {
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            shown.push(c);
        }
    }
    shown
}

/// What precedes the command file's path, in cargo-dylint 6's words (`the
/// full command and output can be found in` when it captured the output).
const COMMAND_FILE: [&str; 2] = [
    "; the full command can be found in `",
    "; the full command and output can be found in `",
];

impl ErrorBlock {
    /// Whether it is cargo-dylint's report that the build failed: `Error:
    /// Compilation failed with toolchain ...` (`with the following
    /// toolchains` for several).
    pub(super) fn compilation_failed(&self) -> bool {
        let Some(first) = self.lines.first() else {
            return false;
        };
        let mut message = shown(first);
        while let Some(rest) = message.strip_prefix("Error: ") {
            message = rest.to_owned();
        }
        message.starts_with("Compilation failed with ")
    }

    /// The command file the block names, if it names one.
    pub(super) fn command_file(&self) -> Option<PathBuf> {
        self.lines.iter().find_map(|line| {
            let shown = shown(line);
            let (_, path) = command_file_in(&shown)?;
            Some(PathBuf::from(path))
        })
    }

    /// The block as printed, but for where it names the command file
    /// (`; the full command can be found in `...``), when `drop_file`.
    pub(super) fn printed(&self, drop_file: bool) -> Vec<u8> {
        let mut printed = Vec::new();
        for line in &self.lines {
            let words = std::str::from_utf8(line).ok().and_then(command_file_in);
            match words {
                Some((words, _)) if drop_file => {
                    printed.extend_from_slice(&line[..words.start]);
                    printed.extend_from_slice(&line[words.end..]);
                }
                _ => printed.extend_from_slice(line),
            }
        }
        printed
    }
}

/// Where in `text` the words naming the command file are, from `;` to the
/// closing backquote, and its path.
fn command_file_in(text: &str) -> Option<(Range<usize>, &str)> {
    COMMAND_FILE.iter().find_map(|words| {
        let start = text.find(words)?;
        let path_start = start + words.len();
        let path_end = path_start + text[path_start..].find('`')?;
        Some((start..path_end + 1, &text[path_start..path_end]))
    })
}

/// Whether `path`, named by cargo-dylint's error block in this run's
/// output, is plainly the command file it wrote: an absolute path directly
/// in `temp_dir` (the temporary directory it was given, which is this
/// process's: the variables are inherited), whose name has the shape the
/// `tempfile` crate gives it, `.tmp` and six letters or digits. Nothing else
/// is ever removed.
pub(super) fn removable_command_file(path: &Path, temp_dir: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let random = name.strip_prefix(".tmp").unwrap_or("");
    path.is_absolute()
        && temp_dir.is_absolute()
        && path.parent() == Some(temp_dir)
        && random.len() == 6
        && random.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Removes the command file at `path` if it is [`removable_command_file`]
/// and a plain file (not a link or a directory), and says whether it is
/// gone: removed, or already missing.
pub(super) fn remove_command_file(path: &Path, temp_dir: &Path) -> bool {
    if !removable_command_file(path, temp_dir) {
        return false;
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => std::fs::remove_file(path).is_ok(),
        Ok(_) => false,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cargo-dylint 6.4's block, as it prints it to a pipe.
    const BLOCK: &str = "Error: \rError: Compilation failed with toolchain \
                         `nightly-2026-10-01-x86_64-unknown-linux-gnu`\n\
                         \n\
                         Caused by:\n    \
                         `cargo` command failed; the full command can be found in \
                         `/tmp/.tmppDakij`\n";

    fn forwarded(stderr: &str) -> (String, Option<ErrorBlock>) {
        let mut out = Vec::new();
        let block = forward(stderr.as_bytes(), &mut out, None);
        (String::from_utf8(out).unwrap(), block)
    }

    fn block(text: &str) -> ErrorBlock {
        let (out, block) = forwarded(text);
        assert_eq!(out, "");
        block.expect("a block")
    }

    #[test]
    fn the_block_at_the_end_is_held_back() {
        let before = "Building workspace metadata entry `warrant_lint`\n    \
                      Checking engine v0.1.0 (/w/engine)\n\
                      error: could not compile `engine` (lib) due to 1 previous error\n";
        let (out, held) = forwarded(&format!("{before}{BLOCK}"));
        assert_eq!(out, before);
        let held = held.unwrap();
        assert_eq!(String::from_utf8(held.printed(false)).unwrap(), BLOCK);
        assert!(held.compilation_failed());
        assert_eq!(held.command_file(), Some(PathBuf::from("/tmp/.tmppDakij")));
    }

    #[test]
    fn summaries_are_printed_for_what_is_not_explained() {
        let fx =
            "error: could not compile `fx` (lib) due to 2 previous errors; 1 warning emitted\n";
        let failed = "warning: build failed, waiting for other jobs to finish...\n";
        let other = "\u{1b}[31merror\u{1b}[0m: could not compile `other` (bin \"o\") due to 1 \
                     previous error\n";
        // Not held: its cause is in the lines after it.
        let killed = "error: could not compile `k` (lib)\n\nCaused by:\n  process didn't exit \
                      successfully\n";
        let text = format!("    Checking fx v0.1.0\n{fx}{failed}{other}{killed}{BLOCK}");
        let run = |hold: bool| {
            let (mut out, mut summaries) = (Vec::new(), Summaries::default());
            let block = forward(text.as_bytes(), &mut out, hold.then_some(&mut summaries));
            assert_eq!(block, Some(self::block(BLOCK)));
            (String::from_utf8(out).unwrap(), summaries)
        };
        let (out, none) = run(false);
        assert_eq!(out, text.strip_suffix(BLOCK).unwrap());
        assert_eq!(none, Summaries::default());

        let (out, summaries) = run(true);
        assert_eq!(out, format!("    Checking fx v0.1.0\n{killed}"));
        let printed = |explained: &[&str]| {
            let explained = explained.iter().map(|&name| name.to_owned()).collect();
            String::from_utf8(summaries.printed(&explained)).unwrap()
        };
        assert_eq!(printed(&[]), format!("{fx}{failed}{other}"));
        assert_eq!(printed(&["fx"]), format!("{failed}{other}"));
        assert_eq!(printed(&["fx", "other"]), "");
    }

    #[test]
    fn nothing_is_held_without_a_block() {
        let text = "    Checking a v0.1.0\n    Finished `dev` profile\nno newline at the end";
        assert_eq!(forwarded(text), (text.to_owned(), None));
        assert_eq!(forwarded(""), (String::new(), None));
    }

    #[test]
    fn a_line_like_the_start_of_a_block_is_printed_in_order() {
        // `Error: ` from something else, followed by lines that do not fit
        // a block: printed where it was, with cargo's lines after it.
        for text in [
            "    Checking a v0.1.0\nError: x\n    Checking b v0.1.0\n",
            "    Checking a v0.1.0\nError: x\n\n    Checking b v0.1.0\n",
            "Error: x\n\nCaused by:\n    y\nerror: z\n",
            "Error: x\n\nCaused by:\n    y\n\n    Checking b v0.1.0\n",
        ] {
            assert_eq!(forwarded(text), (text.to_owned(), None));
        }
        // And a block after it is still held, also right after it.
        let text = "    Checking a v0.1.0\nError: x\n    Checking b v0.1.0\n";
        let (out, held) = forwarded(&format!("{text}{BLOCK}"));
        assert_eq!(out, text);
        assert_eq!(held, Some(block(BLOCK)));
        let (out, held) = forwarded(&format!("Error: x\n{BLOCK}"));
        assert_eq!(out, "Error: x\n");
        assert_eq!(held, Some(block(BLOCK)));
    }

    #[test]
    fn a_block_with_neither_section() {
        let bare = "Error: something\n";
        assert_eq!(forwarded(bare), (String::new(), Some(block(bare))));
    }

    #[test]
    fn a_coloured_block_and_one_with_a_backtrace() {
        // On a terminal, cargo-dylint colours its `Error`.
        let coloured = "Error: \r\u{1b}[1m\u{1b}[31mError\u{1b}[0m: Compilation failed with \
                        toolchain `x`\n\nCaused by:\n    `cargo` command failed; the full command \
                        can be found in `/tmp/.tmpAbC123`\n\nStack backtrace:\n   0: anyhow::x\n";
        let held = block(coloured);
        assert!(held.compilation_failed());
        assert_eq!(held.command_file(), Some(PathBuf::from("/tmp/.tmpAbC123")));
        assert_eq!(String::from_utf8(held.printed(false)).unwrap(), coloured);
    }

    #[test]
    fn the_block_in_ci_names_no_file() {
        // With `CI` set, cargo-dylint prints the command instead.
        let ci = "Error: \rError: Compilation failed with toolchain `x`\n\nCaused by:\n    \
                  `cargo` command failed\n    ::group::Full command\n    \"cargo\" \"check\"\n    \
                  ::endgroup::\n";
        let held = block(ci);
        assert!(held.compilation_failed());
        assert_eq!(held.command_file(), None);
        assert_eq!(String::from_utf8(held.printed(true)).unwrap(), ci);
    }

    #[test]
    fn another_error_is_not_a_failed_build() {
        let other = "Error: Could not find `dylint.toml`\n";
        let held = block(other);
        assert!(!held.compilation_failed());
        assert_eq!(held.command_file(), None);
    }

    #[test]
    fn the_block_without_its_file() {
        assert_eq!(
            String::from_utf8(block(BLOCK).printed(true)).unwrap(),
            "Error: \rError: Compilation failed with toolchain \
             `nightly-2026-10-01-x86_64-unknown-linux-gnu`\n\nCaused by:\n    `cargo` command \
             failed\n"
        );
        let with_output = block(
            "Error: \rError: Compilation failed with toolchain `x`\n\nCaused by:\n    `cargo` \
             command failed; the full command and output can be found in `/tmp/.tmpq1W2e3`\n",
        );
        assert_eq!(
            with_output.command_file(),
            Some(PathBuf::from("/tmp/.tmpq1W2e3"))
        );
        assert_eq!(
            String::from_utf8(with_output.printed(true)).unwrap(),
            "Error: \rError: Compilation failed with toolchain `x`\n\nCaused by:\n    `cargo` \
             command failed\n"
        );
    }

    #[test]
    fn only_a_command_file_in_the_temporary_directory_is_removable() {
        let tmp = Path::new("/tmp");
        assert!(removable_command_file(Path::new("/tmp/.tmppDakij"), tmp));
        assert!(removable_command_file(Path::new("/tmp/.tmp012345"), tmp));
        // The directory as `TMPDIR` may spell it, with a trailing slash.
        assert!(removable_command_file(
            Path::new("/tmp/.tmppDakij"),
            Path::new("/tmp/")
        ));
        for other in [
            // Not directly in it.
            "/tmp/x/.tmppDakij",
            "/var/tmp/.tmppDakij",
            "/tmp/../tmp/.tmppDakij",
            "/.tmppDakij",
            // Not its shape.
            "/tmp/.tmppDaki",
            "/tmp/.tmppDakijj",
            "/tmp/.tmppDak-j",
            "/tmp/.tmppDak/j",
            "/tmp/tmppDakij",
            "/tmp/.tmp",
            "/tmp/",
            "/tmp",
            "/",
            // Not absolute.
            "tmp/.tmppDakij",
            ".tmppDakij",
        ] {
            assert!(!removable_command_file(Path::new(other), tmp), "{other}");
        }
        // Nor anything when the temporary directory is relative.
        assert!(!removable_command_file(
            Path::new("tmp/.tmppDakij"),
            Path::new("tmp")
        ));
    }

    #[test]
    fn removing_the_command_file() {
        let dir = std::env::temp_dir().join(format!("warrant-stderr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".tmpAbC123");
        std::fs::write(&file, "\"cargo\" \"check\"\n").unwrap();
        assert!(remove_command_file(&file, &dir));
        assert!(!file.exists());
        // Gone already.
        assert!(remove_command_file(&file, &dir));
        // A directory of that shape is left.
        std::fs::create_dir(&file).unwrap();
        assert!(!remove_command_file(&file, &dir));
        assert!(file.is_dir());
        std::fs::remove_dir(&file).unwrap();
        // A file of another shape, or elsewhere, is left.
        let other = dir.join("kept.txt");
        std::fs::write(&other, "").unwrap();
        assert!(!remove_command_file(&other, &dir));
        let elsewhere = dir.join("sub");
        std::fs::create_dir(&elsewhere).unwrap();
        let nested = elsewhere.join(".tmpAbC123");
        std::fs::write(&nested, "").unwrap();
        assert!(!remove_command_file(&nested, &dir));
        assert!(other.exists() && nested.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
