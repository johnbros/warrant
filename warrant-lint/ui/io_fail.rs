// I/O that breaks a claim (#22 follow-up): a stream handed to code with a
// claim brings what its type does, wherever the type is known: passed to a
// generic or `impl Trait` parameter, converted to `dyn`, wrapped, or read
// in a `for` loop. A stream type that reads or writes by itself and has no
// table entry is unknown.

use std::io::{self, BufRead, BufReader, Read, Write};

use warrant_macros::warrant;

#[warrant(pure, deterministic)]
fn dump<W: Write>(w: &mut W, xs: &[u8]) -> io::Result<()> {
    w.write_all(xs)
}

#[warrant(pure, deterministic)]
fn slurp(mut r: impl Read) -> String {
    let mut text = String::new();
    let _ = r.read_to_string(&mut text);
    text
}

#[warrant(pure, deterministic)]
fn log_to(w: &mut dyn Write, line: &[u8]) {
    let _ = w.write_all(line);
}

#[warrant(pure, deterministic)]
fn forward<W: Write>(w: &mut W) -> io::Result<()> {
    dump(w, b"forwarded")
}

// Each way of handing a file on to code that claims less.
#[warrant(pure)]
fn file_to_generic(file: &mut std::fs::File) {
    let _ = dump(file, b"x");
}

#[warrant(pure)]
fn file_to_impl_trait(file: std::fs::File) -> String {
    slurp(file)
}

#[warrant(pure)]
fn file_to_dyn(file: &mut std::fs::File) {
    log_to(file, b"x");
}

#[warrant(pure)]
fn file_to_box(file: std::fs::File) -> Box<dyn Read> {
    Box::new(file)
}

#[warrant(effects(fs))]
fn stdout_forwarded(out: &mut io::Stdout) {
    let _ = forward(out);
}

// Wrapped, and read line by line: one report, at the loop.
#[warrant(pure)]
fn file_lines(file: std::fs::File) -> usize {
    let mut n = 0;
    for line in BufReader::new(file).lines() {
        n += line.map_or(0, |l| l.len());
    }
    n
}

// `Arc<File>` reads through `Arc<R>`'s impl, a wrapper.
#[warrant(pure)]
fn reads_shared(file: &mut std::sync::Arc<std::fs::File>) -> usize {
    file.read(&mut [0u8; 4]).unwrap_or(0)
}

#[warrant(pure)]
fn copies(file: &mut std::fs::File) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = io::copy(file, &mut out);
    out
}

// A generic field's stream, charged through the impl's bound.
struct Writer<W> {
    inner: W,
}

impl<W: Write> Writer<W> {
    #[warrant(pure, deterministic)]
    fn emit(&mut self, xs: &[u8]) {
        let _ = self.inner.write_all(xs);
    }
}

#[warrant(pure)]
fn emit_to_file(file: std::fs::File) {
    let mut writer = Writer { inner: file };
    writer.emit(b"x");
}

// A `Box<dyn Write>` field: converting a file into it is charged where it
// is done.
struct Out {
    out: Box<dyn Write>,
}

#[warrant(pure)]
fn out_to_file(file: std::fs::File) -> Out {
    Out {
        out: Box::new(file),
    }
}

// The project's own stream, declared `effects(fs)`.
struct Logger {
    file: std::fs::File,
}

impl Write for Logger {
    #[warrant(effects(fs))]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    #[warrant(effects(fs))]
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[warrant(pure)]
fn log(logger: &mut Logger) {
    let _ = logger.write_all(b"x");
    let _ = dump(logger, b"y");
}

// One with no claim that writes to a file: a warning on the impl, and calls
// that reach it are unknown.
struct Unclaimed {
    file: std::fs::File,
}

impl Write for Unclaimed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[warrant(effects(fs))]
fn log_unclaimed(sink: &mut Unclaimed) {
    let _ = sink.write(b"x");
}

// A pipe's other end may be a child process or this one, so the built-in
// table leaves the pipe unknown as a whole, on purpose (#78): making one,
// reading, writing, flushing and cloning an end, called directly or handed
// to generic code. The help gives the reason, not lines to add.
#[warrant(pure)]
fn reads_a_pipe(pipe: &mut io::PipeReader) -> String {
    let mut text = String::new();
    let _ = pipe.read_to_string(&mut text);
    text + &slurp(pipe)
}

#[warrant(pure)]
fn writes_a_pipe(pipe: &mut io::PipeWriter) -> io::Result<()> {
    pipe.write_all(b"x")?;
    pipe.flush()?;
    dump(pipe, b"y")
}

#[warrant(pure)]
fn makes_a_pipe() -> io::Result<(io::PipeReader, io::PipeWriter)> {
    io::pipe()
}

#[warrant(pure)]
fn clones_a_pipe(pipe: &io::PipeWriter) -> io::Result<io::PipeWriter> {
    pipe.try_clone()
}

// A stream behind an `impl Write` a function returns is looked up as the
// type it hides.
#[warrant(pure)]
fn hide(file: std::fs::File) -> impl Write {
    file
}

#[warrant(pure)]
fn writes_hidden(file: std::fs::File) {
    let _ = hide(file).write(b"x");
}

// `write!` to a generic stream is `deterministic`, but what it prints may not
// be: a hash set prints in its order.
#[warrant(pure, deterministic)]
fn render<W: Write>(w: &mut W, seen: &std::collections::HashSet<u32>) -> io::Result<()> {
    write!(w, "{seen:?}")
}

// `BufReader::stream_position` panics if the inner reader was moved.
#[warrant(pure, deterministic)]
fn position(reader: &mut BufReader<io::Cursor<Vec<u8>>>) -> u64 {
    use std::io::Seek;
    reader.stream_position().unwrap_or(0)
}

fn main() {
    let _ = render(&mut Vec::new(), &std::collections::HashSet::new());
    let _ = position(&mut BufReader::new(io::Cursor::new(Vec::new())));
    if let Ok(mut file) = std::fs::File::open("x") {
        file_to_generic(&mut file);
        file_to_dyn(&mut file);
        let _ = copies(&mut file);
        stdout_forwarded(&mut io::stdout());
        let _ = file_to_box(file);
    }
}
