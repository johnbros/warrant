// I/O through `Read`, `Write`, `BufRead` and `Seek` (#22 follow-up). The
// traits' entries describe each method apart from the stream; what the
// stream does comes from its type, and a generic, `impl Trait` or `dyn`
// stream is its supplier's to answer for, like a callback. The lint is
// silent.

use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Write};

use warrant_macros::warrant;

// A generic stream: the claim is about what `dump` does apart from the
// stream it is handed.
#[warrant(pure, deterministic)]
fn dump<W: Write>(w: &mut W, xs: &[u8]) -> io::Result<()> {
    w.write_all(xs)?;
    w.flush()
}

// An `impl Trait` parameter is a generic one.
#[warrant(pure, deterministic)]
fn slurp(mut r: impl Read) -> String {
    let mut text = String::new();
    let _ = r.read_to_string(&mut text);
    text
}

// A `dyn` stream: the caller that converts its stream to `dyn Write` answers
// for it there.
#[warrant(pure, deterministic)]
fn log_to(w: &mut dyn Write, line: &[u8]) {
    let _ = w.write_all(line);
}

#[warrant(pure, deterministic)]
fn first_byte(mut r: Box<dyn Read>) -> Option<u8> {
    let mut byte = [0u8; 1];
    r.read_exact(&mut byte).ok().map(|()| byte[0])
}

// Forwarding a generic stream to another generic function.
#[warrant(pure, deterministic)]
fn forward<W: Write>(w: &mut W) -> io::Result<()> {
    dump(w, b"forwarded")
}

// `write!` formats, which is `deterministic` (#22 follow-up), as is what an
// integer prints.
#[warrant(pure, deterministic)]
fn render<W: Write>(w: &mut W, n: u32) -> io::Result<()> {
    write!(w, "{n}")
}

// Lines of a generic reader.
#[warrant(pure, deterministic)]
fn count_lines<R: BufRead>(r: R) -> usize {
    r.lines().count()
}

// In-memory streams are `deterministic`, so callers that supply them keep
// their claims.
#[warrant(pure, deterministic)]
fn in_memory(text: &[u8]) -> (String, usize, Option<u8>) {
    let mut out: Vec<u8> = Vec::new();
    let _ = dump(&mut out, text);
    let _ = forward(&mut out);
    log_to(&mut out, b"x");
    let mut cursor = Cursor::new(Vec::new());
    let _ = dump(&mut cursor, text);
    let first = first_byte(Box::new(Cursor::new(out.clone())));
    (slurp(text), count_lines(Cursor::new(text)), first)
}

// `for` over the lines of a `Cursor` or a byte slice.
#[warrant(pure, deterministic)]
fn line_lengths(text: &[u8]) -> Vec<usize> {
    let mut lengths = Vec::new();
    for line in Cursor::new(text).lines() {
        lengths.push(line.map_or(0, |l| l.len()));
    }
    for line in text.lines() {
        lengths.push(line.map_or(0, |l| l.len()));
    }
    lengths
}

// Wrappers over in-memory streams, and the adapters.
#[warrant(pure, deterministic)]
fn wrapped(text: &[u8]) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(text);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut rest = Vec::new();
    reader
        .by_ref()
        .take(2)
        .chain(&b"!"[..])
        .read_to_end(&mut rest)?;
    let bytes: Vec<u8> = text.bytes().filter_map(Result::ok).collect();
    let mut writer = BufWriter::new(Vec::new());
    writer.write_all(&bytes)?;
    writer.write_all(&rest)?;
    let mut out = writer.into_inner().map_err(|e| e.into_error())?;
    io::copy(&mut &text[..], &mut out)?;
    io::copy(&mut io::empty(), &mut io::sink())?;
    Ok(out)
}

// `write!` into a `String` goes through `fmt::Write`.
#[warrant(pure, deterministic)]
fn into_string(n: u32) -> String {
    let mut s = String::new();
    let _ = write!(s, "{n}");
    s
}

// A file: the caller declares `fs`, and every way of handing the file on is
// charged with it here.
#[warrant(effects(fs))]
fn to_file(path: &str) -> io::Result<usize> {
    let mut file = std::fs::File::create(path)?;
    dump(&mut file, b"a")?;
    log_to(&mut file, b"b");
    render(&mut file, 1)?;
    let mut out = Vec::new();
    io::copy(&mut std::fs::File::open(path)?, &mut out)?;
    let mut n = 0;
    for line in BufReader::new(std::fs::File::open(path)?).lines() {
        n += line?.len();
    }
    let boxed: Box<dyn Read> = Box::new(std::fs::File::open(path)?);
    let _ = first_byte(boxed);
    Ok(n + slurp(std::fs::File::open(path)?).len())
}

// The standard streams are `console`.
#[warrant(effects(console))]
fn to_console(n: u32) -> io::Result<()> {
    writeln!(io::stdout().lock(), "{n}")?;
    dump(&mut io::stderr(), b"x")
}

// A stream in a generic field: the type parameter is the impl's, and a
// caller that knows it is charged through the impl's bound.
struct Writer<W> {
    inner: W,
}

impl<W: Write> Writer<W> {
    #[warrant(pure, deterministic)]
    fn emit(&mut self, xs: &[u8]) {
        let _ = self.inner.write_all(xs);
    }
}

#[warrant(pure, deterministic)]
fn emit_to_memory(xs: &[u8]) -> Vec<u8> {
    let mut writer = Writer { inner: Vec::new() };
    writer.emit(xs);
    writer.inner
}

#[warrant(effects(fs))]
fn emit_to_file(file: std::fs::File) {
    let mut writer = Writer { inner: file };
    writer.emit(b"x");
}

// A `Box<dyn Write>` field: whoever converts a stream into it answers for
// the stream where it does; calls through it are checked against the
// trait's entries.
struct Out {
    out: Box<dyn Write>,
}

impl Out {
    #[warrant(pure, deterministic)]
    fn emit(&mut self, xs: &[u8]) {
        let _ = self.out.write_all(xs);
    }
}

#[warrant(pure, deterministic)]
fn emit_through_box(xs: &[u8]) {
    let mut out = Out {
        out: Box::new(Vec::new()),
    };
    out.emit(xs);
}

// The project's own streams follow #16: one that declares `effects(fs)` is
// charged to its users, directly and through generic code.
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

#[warrant(effects(fs))]
fn log(logger: &mut Logger) -> io::Result<()> {
    logger.write_all(b"x")?;
    dump(logger, b"y")
}

// One with no claim that keeps to the entries is used like std's.
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[warrant(pure, deterministic)]
fn count(xs: &[u8]) -> usize {
    let mut counter = Counter(0);
    let _ = dump(&mut counter, xs);
    let _ = counter.write_all(xs);
    counter.0
}

fn main() {
    let _ = in_memory(b"a\nb");
    let _ = line_lengths(b"a\nb");
    let _ = wrapped(b"a\nb");
    let _ = into_string(1);
    let _ = to_file("x");
    let _ = to_console(1);
    let _ = emit_to_memory(b"x");
    let _ = emit_through_box(b"x");
    let _ = count(b"x");
    if let Ok(file) = std::fs::File::open("x") {
        emit_to_file(file);
    }
    if let Ok(file) = std::fs::File::open("x") {
        let _ = log(&mut Logger { file });
    }
}
