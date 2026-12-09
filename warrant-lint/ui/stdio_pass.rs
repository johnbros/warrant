// A `Stdio` that holds no handle, or one made from a handle whose effect the
// claims allow (#78).

use std::process::{Command, Stdio};

use warrant_macros::warrant;

// `piped()`, `null()` and `inherit()` hold no handle of the program's: the
// pipe or `/dev/null` is opened when the process is spawned. Handing them to
// the `Command` is `pure`.
#[warrant(pure)]
fn quiet(cmd: &mut Command) -> &mut Command {
    cmd.stdout(Stdio::piped())
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
}

// The console's handles: the `Stdio` borrows the descriptor rather than
// owning a copy, so the conversion is `pure`, as `Stdio::inherit()` is.
// Getting the handle is the console call.
#[warrant(effects(console))]
fn to_console(cmd: &mut Command) -> &mut Command {
    cmd.stdout(std::io::stdout())
        .stderr(Stdio::from(std::io::stderr()))
}

// A `Stdio` made from a `Stdio`, or turned into one, converts nothing.
#[warrant(pure)]
fn same(stdio: Stdio) -> Stdio {
    let stdio: Stdio = stdio.into();
    Stdio::from(stdio)
}

// The conversion's effect is the handle's: a file's is `fs`, a child's pipe's
// `process`. The claims allow it, by `Stdio::from`, `.into()` or handed to the
// `Command`.
#[warrant(effects(fs))]
fn to_file(cmd: &mut Command, log: std::fs::File, out: std::fs::File) -> Stdio {
    cmd.stderr(log);
    out.into()
}

#[warrant(effects(process))]
fn chain(cmd: &mut Command, child: &mut std::process::Child) {
    if let Some(out) = child.stdout.take() {
        cmd.stdin(Stdio::from(out));
    }
    if let Some(err) = child.stderr.take() {
        cmd.stdout(err);
    }
}

fn main() {
    let mut cmd = Command::new("true");
    quiet(&mut cmd);
    to_console(&mut cmd);
    let _ = same(Stdio::null());
    if let (Ok(log), Ok(out)) = (
        std::fs::File::open("Cargo.toml"),
        std::fs::File::open("Cargo.toml"),
    ) {
        let _ = to_file(&mut cmd, log, out);
    }
    if let Ok(mut child) = Command::new("true").stdout(Stdio::piped()).spawn() {
        chain(&mut cmd, &mut child);
    }
}
