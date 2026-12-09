// A `Stdio` made from a handle owns it, and closes it when the `Stdio`, or the
// `Command` it is given to, is dropped. The conversion is charged as the
// handle's kind (#78): one table key for each of std's `From` impls for
// `Stdio`, whether called as `Stdio::from`, as `.into()` or handed to
// `Command::stdout`, which takes any `T: Into<Stdio>`.

use std::process::{Command, Stdio};

use warrant_macros::warrant;

// A file: `fs`, each way the conversion is called.
#[warrant(pure)]
fn from_file(file: std::fs::File) -> Stdio {
    Stdio::from(file)
}

#[warrant(pure)]
fn into_file(file: std::fs::File) -> Stdio {
    file.into()
}

#[warrant(pure)]
fn to_file(cmd: &mut Command, file: std::fs::File) {
    cmd.stdout(file);
}

// A child's pipe: `process`.
#[warrant(pure)]
fn from_child(out: std::process::ChildStdout) -> Stdio {
    Stdio::from(out)
}

#[warrant(pure)]
fn to_child(cmd: &mut Command, err: std::process::ChildStderr) {
    cmd.stdin(err);
}

// A pipe's other end may be held by a child process or by this one, which
// the type doesn't say; a bare descriptor doesn't say what it is. The built-in
// table leaves each conversion out on purpose, with its reason: unknown, not
// `Stdio::*`'s `pure`.
#[warrant(pure)]
fn from_pipe(pipe: std::io::PipeWriter) -> Stdio {
    Stdio::from(pipe)
}

#[warrant(pure)]
fn to_pipe(cmd: &mut Command, pipe: std::io::PipeReader) {
    cmd.stdin(pipe);
}

#[cfg(unix)]
#[warrant(pure)]
fn from_fd(fd: std::os::fd::OwnedFd) -> Stdio {
    Stdio::from(fd)
}

#[cfg(unix)]
#[warrant(pure)]
unsafe fn from_raw(fd: std::os::fd::RawFd) -> Stdio {
    unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) }
}

// The console's handle holds nothing to close, so its conversion is `pure`,
// but a `Stdio` is not `deterministic`, as `Stdio::inherit()` is not.
#[warrant(pure, deterministic)]
fn from_stdout(out: std::io::Stdout) -> Stdio {
    Stdio::from(out)
}

fn main() {
    let mut cmd = Command::new("true");
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let _ = from_file(file);
    }
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let _ = into_file(file);
    }
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        to_file(&mut cmd, file);
    }
    if let Ok(mut child) = Command::new("true")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        if let Some(out) = child.stdout.take() {
            let _ = from_child(out);
        }
        if let Some(err) = child.stderr.take() {
            to_child(&mut cmd, err);
        }
    }
    if let Ok((reader, writer)) = std::io::pipe() {
        let _ = from_pipe(writer);
        to_pipe(&mut cmd, reader);
    }
    #[cfg(unix)]
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let _ = from_fd(file.into());
        let _ = unsafe { from_raw(-1) };
    }
    let _ = from_stdout(std::io::stdout());
}
