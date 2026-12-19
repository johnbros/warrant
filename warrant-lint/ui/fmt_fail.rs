// What formatting prints that is not `deterministic` (#22 follow-up): an
// address, a hash map's order, another thread's state, a platform's
// representation or messages, and the OS's path syntax. Each is an exact
// `::fmt` entry, charged where the type is known.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Mutex, OnceLock, RwLock};

use warrant_macros::warrant;

// Addresses: `{:p}` whatever the type, raw, `fn` and `NonNull` pointers,
// and a `Pointer` impl of the project's own. (Handing the `fn` pointer to
// `new_debug` is also reported as passing a function value to a function
// with a claim, as any callback would be; it is never called.)
#[warrant(pure, deterministic)]
fn addresses(
    rc: &std::rc::Rc<u32>,
    raw: *const u8,
    f: fn(u32) -> u32,
    non_null: std::ptr::NonNull<u8>,
    tagged: &Tagged,
) -> String {
    format!("{rc:p}")
        + &format!("{raw:?}")
        + &format!("{f:?}")
        + &format!("{non_null:?}")
        + &format!("{tagged:p}")
}

struct Tagged(u32);

impl fmt::Pointer for Tagged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Pointer::fmt(&(self as *const Self), f)
    }
}

// A hash map's or set's order, and its iterators'; also through a `Vec`,
// through `to_string`'s and a derive's bounds, and converted to `dyn Debug`.
#[warrant(pure, deterministic)]
fn hash_order(map: &HashMap<u32, u32>, set: &HashSet<u32>, sets: &Vec<HashSet<u32>>) -> String {
    format!("{map:?}") + &format!("{set:?}") + &format!("{:?}", map.keys()) + &format!("{sets:?}")
}

#[derive(Debug)]
struct Inventory {
    counts: HashMap<String, u32>,
}

#[warrant(pure, deterministic)]
fn inventory(inventory: &Inventory) -> String {
    format!("{inventory:?}")
}

#[warrant(pure, deterministic)]
fn as_dyn(map: &HashMap<u32, u32>) -> String {
    let shown: &dyn fmt::Debug = map;
    format!("{shown:?}")
}

// A hand-written `Display` that prints a hash set: a warning on the impl,
// and code that reaches it is told.
struct Tags(HashSet<String>);

impl fmt::Display for Tags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

#[warrant(pure, deterministic)]
fn tags(tags: &Tags) -> String {
    tags.to_string()
}

// Another thread's state, and a `DefaultHasher`'s keys.
#[allow(dead_code)]
#[warrant(pure, deterministic)]
fn threads(
    lock: &Mutex<u32>,
    rw: &RwLock<u32>,
    once: &OnceLock<u32>,
    id: std::thread::ThreadId,
    thread: &std::thread::Thread,
    hasher: &std::hash::DefaultHasher,
    leader: &std::sync::BarrierWaitResult,
    state: &std::sync::OnceState,
) -> String {
    format!("{lock:?}")
        + &format!("{rw:?}")
        + &format!("{once:?}")
        + &format!("{id:?}")
        + &format!("{thread:?}")
        + &format!("{hasher:?}")
        + &format!("{leader:?}")
        + &format!("{state:?}")
}

// Where the crate was built, and a backtrace.
#[warrant(pure, deterministic)]
fn build(
    ty: std::any::TypeId,
    at: &std::panic::Location<'_>,
    trace: &std::backtrace::Backtrace,
) -> String {
    format!("{ty:?}") + &format!("{at}") + &format!("{trace}")
}

// A platform's representation or messages.
#[allow(dead_code)]
#[warrant(pure, deterministic)]
fn platform(
    now: std::time::Instant,
    wall: std::time::SystemTime,
    error: &std::io::Error,
    status: std::process::ExitStatus,
    var: &std::env::VarError,
    output: &std::process::Output,
    meta: &std::fs::Metadata,
    perms: &std::fs::Permissions,
    kind: std::fs::FileType,
    code: std::process::ExitCode,
) -> String {
    format!("{now:?}")
        + &format!("{wall:?}")
        + &format!("{error}")
        + &format!("{status}")
        + &format!("{var}")
        + &format!("{output:?}")
        + &format!("{meta:?}")
        + &format!("{perms:?}")
        + &format!("{kind:?}")
        + &format!("{code:?}")
        + &status.to_string()
}

// The OS's path syntax and encoding.
#[warrant(pure, deterministic)]
fn paths(path: &std::path::Path, os: &std::ffi::OsStr) -> String {
    format!("{path:?}") + &format!("{}", path.display()) + &format!("{os:?}")
}

fn main() {
    let _ = addresses(
        &std::rc::Rc::new(1),
        std::ptr::null(),
        |x| x,
        std::ptr::NonNull::dangling(),
        &Tagged(1),
    );
    let _ = hash_order(&HashMap::new(), &HashSet::new(), &Vec::new());
    let _ = inventory(&Inventory {
        counts: HashMap::new(),
    });
    let _ = as_dyn(&HashMap::new());
    let _ = tags(&Tags(HashSet::new()));
    let _ = build(
        std::any::TypeId::of::<u32>(),
        std::panic::Location::caller(),
        &std::backtrace::Backtrace::disabled(),
    );
    let _ = paths(std::path::Path::new("a"), std::ffi::OsStr::new("a"));
}
