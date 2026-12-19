// Destructors that the claims allow, and values that are not dropped.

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

// A function whose claim allows the destructor's effect.
#[warrant(effects(fs))]
fn scope_end(id: u32) -> u32 {
    let g = guard(id);
    g.0 + 1
}

// Returned rather than dropped.
#[warrant(pure)]
fn handed_back(id: u32) -> Guard {
    let g = guard(id);
    g
}

// Kept in the caller's vector, not dropped here.
#[warrant(pure)]
fn stored(all: &mut Vec<Guard>, id: u32) {
    all.push(guard(id));
}

// Forgotten: no destructor runs.
#[warrant(pure)]
fn forgotten(g: Guard) {
    std::mem::forget(g);
}

// Borrowed, not owned: the caller drops it.
#[warrant(pure)]
fn borrowed(g: &Guard) -> u32 {
    g.0
}

// A memory-only destructor in `pure, deterministic` code, hand-written with
// no claim: it keeps to the table's `pure, deterministic` for `Drop::drop`.
struct Pool(Vec<u32>);

impl Drop for Pool {
    fn drop(&mut self) {
        self.0.clear();
    }
}

#[warrant(pure, deterministic)]
fn pooled(n: u32) -> usize {
    let pool = Pool(vec![n]);
    let boxed: Box<Pool> = Box::new(Pool(Vec::new()));
    pool.0.len() + boxed.0.len()
}

// A destructor that flushes a lock's contents recovers it from poisoning
// (#81). Through `&mut self` it needs no `lock`, which may panic: `get_mut`
// and `PoisonError::into_inner` keep to the table's `pure, deterministic`
// for `Drop::drop`, hand-written with no claim.
struct Batch {
    pending: std::sync::Mutex<Vec<u32>>,
    done: Vec<u32>,
}

impl Drop for Batch {
    fn drop(&mut self) {
        let pending = self.pending.get_mut().unwrap_or_else(|e| e.into_inner());
        self.done.append(pending);
    }
}

#[warrant(pure, deterministic)]
fn batched(n: u32) -> usize {
    let batch = Batch {
        pending: std::sync::Mutex::new(vec![n]),
        done: Vec::new(),
    };
    batch.done.len()
}

// Std's own destructors free memory: strings, collections, `Rc`, locks.
#[warrant(pure, deterministic)]
fn std_values(words: &[&str]) -> usize {
    let joined: String = words.concat();
    let list: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let shared = std::rc::Rc::new(list.clone());
    joined.len() + list.len() + shared.len()
}

// A file opened and closed in a function whose claim says `fs`.
#[warrant(effects(fs))]
fn reads(path: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

// What std's destructors do in the process is not an effect (#64): dropping
// a `JoinHandle` detaches its thread, whose closure is checked where it is
// written; dropping the standard streams or their locks releases a lock and
// flushes nothing; a `LineWriter` over memory flushes into memory.
#[warrant(pure)]
fn detaches(handle: std::thread::JoinHandle<()>) -> bool {
    let _ = &handle;
    true
}

#[warrant(pure)]
fn unlocks(out: std::io::Stdout, lock: std::io::StdoutLock<'static>) -> bool {
    let _ = (&out, &lock);
    true
}

#[warrant(pure, deterministic)]
fn in_memory(writer: std::io::LineWriter<Vec<u8>>) -> bool {
    let _ = &writer;
    true
}

// A file descriptor converted into the type it is, then dropped as that
// type, in a function whose claim says `fs`.
#[cfg(unix)]
#[warrant(effects(fs))]
fn closes_as_file(fd: std::os::fd::OwnedFd) -> bool {
    let file = std::fs::File::from(fd);
    let _ = &file;
    true
}

fn main() {
    let _ = scope_end(1);
    let _ = handed_back(1);
    let mut all = Vec::new();
    stored(&mut all, 1);
    forgotten(guard(1));
    let _ = borrowed(&guard(1));
    let _ = pooled(1);
    let _ = batched(1);
    let _ = std_values(&["a"]);
    let _ = reads("Cargo.toml");
    let _ = detaches(std::thread::spawn(|| {}));
    let _ = unlocks(std::io::stdout(), std::io::stdout().lock());
    let _ = in_memory(std::io::LineWriter::new(Vec::new()));
    #[cfg(unix)]
    if let Ok(file) = std::fs::File::open("Cargo.toml") {
        let _ = closes_as_file(file.into());
    }
}
