// Ordinary standard-library code. Every call is covered by the built-in
// claims table, so the lint is silent.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::io::{Read, Write as _};
use std::num::ParseIntError;

use warrant_macros::warrant;

#[derive(Clone, Debug, PartialEq)]
struct Item {
    name: String,
    qty: u32,
}

// Collections, strings, iterators with inline closures.
#[warrant(pure)]
fn summary(items: &[Item]) -> String {
    let mut names: Vec<String> = items
        .iter()
        .filter(|item| item.qty > 0)
        .map(|item| item.name.trim().to_lowercase())
        .collect();
    names.sort();
    names.dedup();
    let total: u32 = items.iter().map(|item| item.qty).sum();
    let mut out = String::with_capacity(64);
    out.push_str(&names.join(", "));
    out.push(';');
    out.push_str(&total.to_string());
    out
}

// Formatting to a `String`: `format!`, and `write!` with `?`.
#[warrant(pure)]
fn label(item: &Item) -> String {
    format!(
        "{:<10}{:>4} {:?}",
        item.name,
        item.qty,
        item.name.chars().rev().collect::<String>()
    )
}

#[warrant(pure)]
fn table(items: &[Item]) -> Result<String, fmt::Error> {
    let mut out = String::new();
    for (i, item) in items.iter().enumerate() {
        writeln!(out, "{i}: {}", label(item))?;
    }
    Ok(out)
}

// Option and Result combinators, `?`, parsing.
#[warrant(pure)]
fn parse_qty(text: &str) -> Result<u32, ParseIntError> {
    let digits = text.strip_prefix('#').unwrap_or(text);
    let qty: u32 = digits.trim().parse()?;
    Ok(qty.saturating_mul(2).min(1000))
}

#[warrant(pure)]
fn first_word(text: &str) -> Option<String> {
    text.split_whitespace()
        .next()
        .filter(|word| !word.is_empty())
        .map(str::to_uppercase)
        .or_else(|| Some(String::from("?")))
}

// Maps and sets, a `for` loop, entries, `vec!`.
#[warrant(pure)]
fn counts(words: &[&str]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for word in words {
        *map.entry(word.to_string()).or_insert(0) += 1;
    }
    let seen: BTreeSet<&str> = words.iter().copied().collect();
    let mut queue = VecDeque::from(vec![seen.len()]);
    queue.push_back(map.len());
    map.insert("<distinct>".to_owned(), queue.iter().sum());
    map
}

// A function passed by name is checked like a call.
#[warrant(pure)]
fn double(n: &u32) -> u32 {
    n * 2
}

#[warrant(pure)]
fn doubled(ns: &[u32]) -> Vec<u32> {
    ns.iter().map(double).filter(|n| n % 3 != 0).collect()
}

// `may_panic` covers explicit panics: the `panic!` family and
// `unwrap`/`expect`.
#[warrant(effects(may_panic))]
fn must_parse(text: &str) -> u32 {
    assert!(!text.is_empty(), "empty input");
    debug_assert_eq!(text, text.trim());
    let qty = text.parse::<u32>().expect("a number");
    if qty == 0 {
        unreachable!("zero quantities are filtered out earlier");
    }
    let first = text.chars().next().unwrap();
    if first == '-' {
        panic!("negative: {text}");
    }
    qty
}

// Files and sockets have their effects.
#[warrant(effects(fs))]
fn load(path: &str) -> std::io::Result<String> {
    let mut text = std::fs::read_to_string(path)?;
    let mut file = std::fs::File::open(path)?;
    file.read_to_string(&mut text)?;
    for entry in std::fs::read_dir(path)? {
        text.push_str(&entry?.path().display().to_string());
    }
    Ok(text)
}

#[warrant(effects(network))]
fn ping(addr: &str) -> std::io::Result<()> {
    let mut stream = std::net::TcpStream::connect(addr)?;
    stream.write_all(b"ping")?;
    Ok(())
}

// `idempotent` may call anything `pure` from the table.
#[warrant(idempotent, effects(may_panic))]
fn normalized(items: &[Item]) -> Vec<Item> {
    let mut items = items.to_vec();
    items.sort_by(|a, b| a.name.cmp(&b.name));
    items.retain(|item| item.qty > 0);
    let _ = must_parse("1");
    items
}

// Operators on std types are calls to `std::ops` traits, which the table
// covers: indexing type by type, arithmetic on the trait.
#[warrant(pure)]
fn operators(
    v: &mut Vec<u32>,
    map: &BTreeMap<String, u32>,
    text: &String,
    queue: &VecDeque<u32>,
    shared: std::rc::Rc<u32>,
    a: &BTreeSet<u32>,
    b: &BTreeSet<u32>,
) -> (u32, std::time::Duration, String) {
    v[0] = map["a"] + queue[0] + *shared;
    let mut s = text[1..].to_owned();
    s += &text[..1];
    s = s + "!";
    let both = a | b;
    let arr = [1u32, 2, 3];
    let d = std::time::Duration::from_secs(1) + std::time::Duration::from_millis(v[0] as u64);
    (arr[1..][0] + both.len() as u32, d * 2, s)
}

// Ambient effects: the console, the clock, the environment, processes.
#[warrant(effects(console))]
fn report(items: &[Item]) -> std::io::Result<()> {
    println!("{} items", items.len());
    eprintln!("done");
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", summary(items))?;
    out.flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(())
}

#[warrant(effects(clock))]
fn timed(items: &[Item]) -> (String, std::time::Duration) {
    let start = std::time::Instant::now();
    let out = summary(items);
    std::thread::sleep(std::time::Duration::from_millis(1));
    let age = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (out, start.elapsed() + age)
}

#[warrant(effects(env))]
fn settings() -> (Option<String>, Vec<String>, Option<std::path::PathBuf>) {
    let level = std::env::var("LEVEL").ok();
    let args = std::env::args().skip(1).collect();
    (level, args, std::env::current_dir().ok())
}

#[warrant(effects(process))]
fn run(program: &str) -> std::io::Result<bool> {
    let status = std::process::Command::new(program)
        .arg("--version")
        .env("LANG", "C")
        .status()?;
    Ok(status.success())
}

// `idempotent` may print, read the clock and read the environment: doing so
// again is harmless.
#[warrant(idempotent, effects(clock, console, env))]
fn log_start() {
    let when = std::time::SystemTime::now();
    let user = std::env::var("USER").unwrap_or_default();
    println!("{user} started at {when:?}");
}

// In-process memory is not an effect: atomics, locks, channels, threads and
// cells may be used in a `pure` function.
#[warrant(pure)]
fn shared_counter(
    counter: &std::sync::atomic::AtomicUsize,
    ids: &std::sync::Mutex<Vec<u32>>,
) -> usize {
    let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if let Ok(mut ids) = ids.try_lock() {
        ids.push(n as u32);
    }
    let cell = std::cell::Cell::new(n);
    cell.set(cell.get() + 1);
    cell.get()
}

#[warrant(pure)]
fn fan_out(ns: Vec<u32>) -> u32 {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        for n in ns {
            let _ = tx.send(n * 2);
        }
    });
    let total = rx.iter().sum();
    let _ = worker.is_finished();
    total
}

// Locking and borrowing can panic when misused, so they are `may_panic`.
#[warrant(effects(may_panic))]
fn locked(
    counter: &std::sync::atomic::AtomicU64,
    ids: &std::sync::Mutex<Vec<u32>>,
    seen: &std::sync::RwLock<u32>,
    cache: &std::cell::RefCell<Vec<u32>>,
) -> u64 {
    ids.lock().unwrap().push(1);
    *seen.write().unwrap() += 1;
    cache.borrow_mut().push(*seen.read().unwrap());
    let handle = std::thread::spawn(|| 1u64);
    counter.load(std::sync::atomic::Ordering::Acquire) + handle.join().unwrap_or(0)
}

// A poisoned lock recovered (#81): `into_inner`, `get_ref` and `get_mut`
// hand back the guard the error holds, so only `lock`, `read`, `write` and
// `try_lock` are charged. A write guard downgraded keeps the lock.
#[warrant(effects(may_panic))]
fn recovered(ids: &std::sync::Mutex<Vec<u32>>, seen: &std::sync::RwLock<u32>) -> usize {
    ids.lock().unwrap_or_else(|e| e.into_inner()).push(1);
    let mut total = *seen
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut written = seen.write().unwrap_or_else(|e| e.into_inner());
    *written += 1;
    let downgraded = std::sync::RwLockWriteGuard::downgrade(written);
    total += *downgraded;
    drop(downgraded);
    let n = match ids.try_lock() {
        Ok(ids) => ids.len(),
        Err(std::sync::TryLockError::Poisoned(mut e)) => {
            e.get_mut().push(2);
            e.get_ref().len()
        }
        Err(std::sync::TryLockError::WouldBlock) => 0,
    };
    n + total as usize
}

// Through `&mut` or by value no other thread holds the lock, so recovering
// it is `deterministic` too, and so are converting and printing the errors,
// which print fixed text.
#[warrant(pure, deterministic)]
fn recovered_owned(
    mut ids: std::sync::Mutex<Vec<u32>>,
    seen: std::sync::RwLock<u32>,
    err: std::sync::PoisonError<u32>,
) -> String {
    ids.get_mut().unwrap_or_else(|e| e.into_inner()).push(1);
    let ids = ids
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let seen = seen.into_inner().unwrap_or_else(|e| e.into_inner());
    let would_block: std::sync::TryLockError<u32> = std::sync::TryLockError::WouldBlock;
    let text = format!(
        "{} {seen} {err} {err:?} {would_block} {would_block:?}",
        ids.len()
    );
    let poisoned = std::sync::TryLockError::from(err);
    format!("{text} {poisoned}")
}

// A `Once` whose closure panicked is poisoned, and `call_once` and `wait`
// then panic; either `call_once` form may panic when its closure calls it
// again.
#[warrant(effects(may_panic))]
fn once_init(once: &std::sync::Once, n: &std::sync::atomic::AtomicU32) {
    once.call_once(|| {
        n.store(1, std::sync::atomic::Ordering::Relaxed);
    });
    once.call_once_force(|state| {
        let _ = state.is_poisoned();
    });
    once.wait();
}

// `Once`, `Barrier`, `OnceLock::wait` and a `LazyLock` read without being
// forced, with no poisoning to panic on.
#[warrant(pure)]
fn once_and_barrier(
    once: &std::sync::Once,
    barrier: &std::sync::Barrier,
    cell: &std::sync::OnceLock<u32>,
    lazy: &std::sync::LazyLock<u32>,
    mut owned: std::sync::LazyLock<u32>,
) -> bool {
    once.wait_force();
    let _ = std::sync::Once::new();
    let _ = std::sync::Barrier::new(2);
    let _ = std::sync::LazyLock::get_mut(&mut owned);
    once.is_completed()
        && barrier.wait().is_leader()
        && *cell.wait() > 0
        && std::sync::LazyLock::get(lazy).is_some()
}

// Plain values from `std::io`, `std::ops` and `std::time`.
#[warrant(pure)]
fn values(
    err: &std::io::Error,
    file: &std::fs::File,
    n: u32,
    earlier: std::time::SystemTime,
    later: std::time::SystemTime,
) -> bool {
    let _reader = std::io::BufReader::new(file);
    let recent = later.duration_since(earlier).is_ok();
    err.kind() == std::io::ErrorKind::NotFound
        && (1..10).contains(&n)
        && (1..=10).contains(&n)
        && (..10).contains(&n)
        && (1..).contains(&n)
        && recent
}

// Writing a whole file again leaves the same file, but `std::fs::write` is
// `effects(fs)`, so only an assertion can say so (#11). Its effects are still
// checked against the table.
#[warrant(assert(idempotent), effects(fs))]
fn save_snapshot(path: &str, text: &str) {
    let _ = std::fs::write(path, text);
}

// A checked `idempotent` caller of the asserted leaf.
#[warrant(idempotent, effects(fs))]
fn refresh_snapshot(path: &str, items: &[Item]) {
    let text = format!("{}", items.len());
    save_snapshot(path, &text);
}

// OS strings, paths and `write!` into a `Vec<u8>` (#22): `pure`, but not
// `deterministic`, since each depends on the platform or on formatting.
#[warrant(pure)]
fn os_values(
    name: &std::ffi::OsStr,
    prefix: Option<std::path::PrefixComponent<'_>>,
    out: &mut Vec<u8>,
) -> usize {
    let _ = writeln!(out, "{}", name.as_encoded_bytes().len());
    let kind = prefix.map(|p| p.kind());
    usize::from(std::path::is_separator('/')) + usize::from(kind.is_some())
}

#[cfg(unix)]
#[warrant(effects(fs))]
fn give_to_root(file: &std::fs::File) -> std::io::Result<()> {
    std::os::unix::fs::fchown(file, Some(0), None)
}

// Unix domain sockets are `network` (#60), and `fs` too where a path is
// connected to; the stream is closed when it is dropped, also `network`.
#[cfg(unix)]
#[warrant(effects(fs, network))]
fn local_ping(path: &std::path::Path) -> std::io::Result<bool> {
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;
    stream.write_all(b"ping")?;
    Ok(stream.peer_addr()?.is_unnamed())
}

// A connected pair names no path.
#[cfg(unix)]
#[warrant(effects(network))]
fn local_pair() -> std::io::Result<u8> {
    let (mut a, mut b) = std::os::unix::net::UnixStream::pair()?;
    a.write_all(b"x")?;
    let mut byte = [0u8; 1];
    b.read_exact(&mut byte)?;
    Ok(byte[0])
}

// Their addresses are plain values.
#[cfg(unix)]
#[warrant(pure, deterministic)]
fn local_path(addr: &std::os::unix::net::SocketAddr) -> Option<&std::path::Path> {
    addr.as_pathname()
}
// `clamp` with constant bounds in order can't panic (#22 gaps follow-up):
// the one "precondition known to hold" case. On integers it is then `pure,
// deterministic`; on floats `pure`, and `deterministic` too when neither
// bound is zero (std: only a zero result among zeros of both signs may
// differ). Bounds may be any constant expression rustc can evaluate (#27):
// literals, constants, and operators and casts on them.
const PERCENT: u32 = 100;
const ONE: i64 = 1 << 16;
const END: i64 = 40;

#[warrant(pure, deterministic)]
fn clamped(x: i64, n: u32, b: u8, f: f64, g: f32) -> f64 {
    let i = x.clamp(-10, 10) + Ord::clamp(x, i64::MIN, 0);
    let p = n.clamp(0, PERCENT) + u32::from(b.clamp(1, u8::MAX));
    let r = f.clamp(-1.5, 2.0) + f64::from(g.clamp(0.5, f32::MAX)) + f.clamp(f64::MIN, 1e3);
    i as f64 + f64::from(p) + r
}

#[warrant(pure)]
fn clamped_to_zero(f: f64) -> f64 {
    f.clamp(0.0, 1.0)
}

// The cases from #27, fixed-point code's usual bounds.
#[warrant(pure, deterministic)]
fn clamped_by_expressions(v: i64, f: f64) -> f64 {
    let a = v.clamp(0, ONE / 2) + v.clamp(-4 * ONE, 4 * ONE) + v.clamp(0, END << 16);
    let b = v.clamp(i32::MIN as i64, i32::MAX as i64) + v.clamp(-ONE, !0 & ONE);
    let c = f.clamp(-(ONE as f64) / 2.0, END as f64 * 0.5);
    (a + b) as f64 + c
}

// Bounds converted with `From` or `Into` between integer types (#39), which
// std implements only where the target holds every value of the source:
// `i128::from(i64::MIN)` is `i64::MIN as i128`, as `clippy::cast_lossless`
// asks it to be written. `bool` converts to 0 or 1.
#[warrant(pure, deterministic)]
fn clamped_by_conversions(v: i128, n: u32) -> i128 {
    let a = v.clamp(i128::from(i64::MIN), i128::from(i64::MAX));
    let b = v.clamp(From::from(u8::MIN), i64::MAX.into());
    let c = v.clamp(<i64 as Into<i128>>::into(-ONE), i128::from(ONE) * 2);
    let d = n.clamp(u32::from(true), u32::from(u16::MAX)) + n.clamp(false as u32, PERCENT.into());
    a + b + c + i128::from(d)
}

// `write!` into a `&mut [u8]` or a `Cursor` (#22): `pure`, but not
// `deterministic`, since formatting is not.
#[warrant(pure)]
fn formats_in_memory(n: u32) -> Vec<u8> {
    let mut buf = [0u8; 8];
    let mut target: &mut [u8] = &mut buf;
    let _ = write!(target, "{n}");
    let mut cursor = std::io::Cursor::new(Vec::new());
    let _ = write!(cursor, "{n}");
    cursor.into_inner()
}

fn main() {
    let _ = clamped(1, 2, 3, 0.5, 0.5) + clamped_to_zero(0.5) + clamped_by_expressions(1, 0.5);
    let _ = clamped_by_conversions(1, 2);
    let _ = formats_in_memory(1);
    let items = vec![Item {
        name: " A ".into(),
        qty: 2,
    }];
    let _ = summary(&items);
    let _ = table(&items);
    let _ = parse_qty("#3");
    let _ = first_word("hi there");
    let _ = counts(&["a", "b", "a"]);
    let _ = doubled(&[1, 2, 3]);
    let _ = load("Cargo.toml");
    let _ = ping("127.0.0.1:9");
    let _ = normalized(&items);
    refresh_snapshot("snapshot.txt", &items);
    let _ = operators(
        &mut vec![1],
        &BTreeMap::from([("a".to_owned(), 1)]),
        &"ab".to_owned(),
        &VecDeque::from([1]),
        std::rc::Rc::new(1),
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    let _ = report(&items);
    let _ = timed(&items);
    let _ = settings();
    let _ = run("true");
    log_start();
    let _ = shared_counter(
        &std::sync::atomic::AtomicUsize::new(0),
        &std::sync::Mutex::new(Vec::new()),
    );
    let _ = fan_out(vec![1, 2]);
    let _ = locked(
        &std::sync::atomic::AtomicU64::new(0),
        &std::sync::Mutex::new(Vec::new()),
        &std::sync::RwLock::new(0),
        &std::cell::RefCell::new(Vec::new()),
    );
    let _ = os_values(std::ffi::OsStr::new("x"), None, &mut Vec::new());
    let _ = recovered(
        &std::sync::Mutex::new(Vec::new()),
        &std::sync::RwLock::new(0),
    );
    let _ = recovered_owned(
        std::sync::Mutex::new(Vec::new()),
        std::sync::RwLock::new(0),
        std::sync::PoisonError::new(0),
    );
    once_init(
        &std::sync::Once::new(),
        &std::sync::atomic::AtomicU32::new(0),
    );
    let _ = once_and_barrier(
        &std::sync::Once::new(),
        &std::sync::Barrier::new(1),
        &std::sync::OnceLock::from(1),
        &std::sync::LazyLock::new(|| 1),
        std::sync::LazyLock::new(|| 1),
    );
    #[cfg(unix)]
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let _ = give_to_root(&file);
    }
    #[cfg(unix)]
    if let Ok(addr) = std::os::unix::net::SocketAddr::from_pathname("x.sock") {
        let _ = local_ping(std::path::Path::new("x.sock"));
        let _ = local_pair();
        let _ = local_path(&addr);
    }
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let now = std::time::SystemTime::now();
        let _ = values(&std::io::Error::other("x"), &file, 3, now, now);
    }
}
