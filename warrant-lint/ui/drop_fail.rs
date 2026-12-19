// Destructors (#22 gaps follow-up): `Drop::drop` runs with no call
// expression where a value is dropped, and is charged to the function that
// drops it, like a call. A value is dropped where it goes out of scope (on a
// path where it was not moved out), where its place is overwritten, where it
// is handed by value to a callee that neither returns nor stores it, and,
// for a value converted to `dyn` inside an owning pointer, where it is
// converted. Each destructor is reported once per function.

use std::any::Any;

use warrant_macros::warrant;

/// Flushes a log file when it goes out of scope.
struct Guard(u32);

impl Drop for Guard {
    #[warrant(effects(fs))]
    fn drop(&mut self) {
        let _ = std::fs::write("guard.log", self.0.to_string());
    }
}

#[warrant(pure)]
fn guard(id: u32) -> Guard {
    Guard(id)
}

// Dropped at the end of its scope.
#[warrant(pure)]
fn scope_end(id: u32) -> u32 {
    let g = guard(id);
    g.0 + 1
}

// Inside a `Vec` and an `Option`: dropping them drops the guards.
#[warrant(pure)]
fn in_vec(ids: &[u32]) -> usize {
    let all: Vec<Guard> = ids.iter().map(|id| guard(*id)).collect();
    all.len()
}

#[warrant(pure)]
fn in_option(ids: &[u32]) -> bool {
    let first: Option<Guard> = ids.first().map(|id| guard(*id));
    first.is_some()
}

// Each destructor is reported once per function: the second `Guard` here,
// and the one in the `Option`, add nothing.
#[warrant(pure)]
fn twice(id: u32) -> u32 {
    let a = guard(id);
    let b = Some(guard(id));
    a.0 + u32::from(b.is_some())
}

// Handed by value to `std::mem::drop`, which drops it.
#[warrant(pure)]
fn by_mem_drop(g: Guard) {
    std::mem::drop(g);
}

// The old value is dropped when its place is assigned a new one.
#[warrant(pure)]
fn overwrite(slot: &mut Guard, id: u32) {
    *slot = guard(id);
}

// A temporary is dropped at the end of its statement.
#[warrant(pure)]
fn temporary(id: u32) -> u32 {
    guard(id).0
}

// Moved out on one path only: dropped on the other.
#[warrant(pure)]
fn keep(g: Guard) -> Guard {
    g
}

#[warrant(pure)]
fn conditional(g: Guard, keep_it: bool) -> Option<Guard> {
    if keep_it { Some(keep(g)) } else { None }
}

// Handed by value to generic code of the crate's, which drops it: its claim
// covers what it does apart from the types it is given.
#[warrant(pure)]
fn consume<T>(value: T) -> usize {
    let _ = value;
    0
}

#[warrant(pure)]
fn into_generic(id: u32) -> usize {
    consume(guard(id))
}

// Converted to `dyn` in an owning pointer: whoever drops it can't see the
// destructor, so it is charged here.
#[warrant(pure)]
fn erase(id: u32) -> Box<dyn Any> {
    Box::new(guard(id))
}

// Moved into a closure whose body drops it: the closure is part of the
// function.
#[warrant(pure)]
fn in_closure(id: u32) -> u32 {
    let g = guard(id);
    let take = move || {
        let inner = g;
        inner.0
    };
    take()
}

// A function that receives an owned file and drops it closes it.
#[warrant(pure)]
fn closes(file: std::fs::File) -> bool {
    let _ = &file;
    true
}

// A Unix domain socket closed by dropping it, which its peer sees (#60).
#[cfg(unix)]
#[warrant(pure)]
fn closes_local(stream: std::os::unix::net::UnixStream) -> bool {
    let _ = &stream;
    true
}

// A `BufWriter` flushes through its inner stream's `write` when dropped.
#[warrant(pure)]
fn buffered(writer: std::io::BufWriter<std::io::Stdout>) -> bool {
    let _ = &writer;
    true
}

// A `LineWriter` has no `Drop` impl of its own: it flushes through the
// `BufWriter` it holds, which the lint walks into (#64).
#[warrant(pure)]
fn line_buffered(writer: std::io::LineWriter<std::io::Stdout>) -> bool {
    let _ = &writer;
    true
}

// A directory listing closes its directory when dropped, and so does the
// last entry read from it, which on Unix holds the directory open (#64).
#[warrant(pure)]
fn closes_listing(entries: std::fs::ReadDir) -> bool {
    let _ = &entries;
    true
}

#[warrant(pure)]
fn closes_entry(entry: std::fs::DirEntry) -> std::path::PathBuf {
    entry.path()
}

// A bare file descriptor doesn't say what it is, so what closing it does is
// unknown, not `pure` (#64); nor does a pipe say who holds its other end.
// Each unknown destructor is reported on its own.
#[cfg(unix)]
#[warrant(pure)]
fn closes_fd(fd: std::os::fd::OwnedFd) -> bool {
    let _ = &fd;
    true
}

#[warrant(pure)]
fn closes_pipe(reader: std::io::PipeReader, writer: std::io::PipeWriter) -> bool {
    let _ = (&reader, &writer);
    true
}

// A function that opens a file and drops it is told once, at the open: the
// same change to its claim fixes both.
#[warrant(pure)]
fn opens(path: &str) -> bool {
    std::fs::File::open(path).is_ok()
}

// A destructor that is `pure` but not `deterministic`, dropped in a
// `deterministic` function.
struct Counter(u32);

impl Drop for Counter {
    #[warrant(pure)]
    fn drop(&mut self) {
        self.0 = 0;
    }
}

#[warrant(pure, deterministic)]
fn counts(n: u32) -> u32 {
    let c = Counter(n);
    c.0
}

// An unannotated destructor that does more than the table's `pure,
// deterministic` for `Drop::drop`: a warning at the impl, and its drop is
// unknown where it is dropped.
struct Temp(String);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[warrant(pure)]
fn temp_len(path: &str) -> usize {
    let temp = Temp(path.to_owned());
    temp.0.len()
}

// One that recovers a poisoned lock through `lock`, which may panic, does
// more than the table's entry too: only `lock` is named, since recovering
// the guard from the `PoisonError` is `pure, deterministic` (#81).
struct Flush<'a>(&'a std::sync::Mutex<Vec<u32>>);

impl Drop for Flush<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

#[warrant(pure)]
fn flushed(pending: &std::sync::Mutex<Vec<u32>>) -> usize {
    let flush = Flush(pending);
    flush.0.is_poisoned() as usize
}

// A function with no claim is not checked.
fn unclaimed(id: u32) {
    let _ = guard(id);
    let _ = Temp(String::new());
}

fn main() {
    let _ = scope_end(1);
    let _ = (in_vec(&[1]), in_option(&[1]), twice(1));
    by_mem_drop(guard(1));
    overwrite(&mut guard(1), 2);
    let _ = temporary(1);
    let _ = conditional(guard(1), true);
    let _ = into_generic(1);
    let _ = erase(1);
    let _ = in_closure(1);
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let _ = closes(file);
    }
    #[cfg(unix)]
    if let Ok((stream, _)) = std::os::unix::net::UnixStream::pair() {
        let _ = closes_local(stream);
    }
    let _ = buffered(std::io::BufWriter::new(std::io::stdout()));
    let _ = line_buffered(std::io::LineWriter::new(std::io::stdout()));
    if let Ok(mut entries) = std::fs::read_dir(".") {
        if let Some(Ok(entry)) = entries.next() {
            let _ = closes_entry(entry);
        }
        let _ = closes_listing(entries);
    }
    #[cfg(unix)]
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let _ = closes_fd(file.into());
    }
    if let Ok((reader, writer)) = std::io::pipe() {
        let _ = closes_pipe(reader, writer);
    }
    let _ = opens("Cargo.toml");
    let _ = counts(1);
    let _ = temp_len("x");
    let _ = flushed(&std::sync::Mutex::new(Vec::new()));
    unclaimed(1);
}
