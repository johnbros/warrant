// Every call here stays inside what the caller declares, so the lint is silent.

use warrant_macros::warrant;

#[warrant(pure)]
fn double(x: u32) -> u32 {
    x * 2
}

#[warrant(pure)]
fn quadruple(x: u32) -> u32 {
    double(double(x))
}

#[warrant(effects(db_read))]
fn load_user(id: u32) -> u32 {
    id
}

#[warrant(idempotent, effects(db_write))]
fn save_user(id: u32) {
    let _ = id;
}

#[warrant(effects(db_read, db_write))]
fn rename_user(id: u32) {
    let user = load_user(id);
    save_user(quadruple(user));
}

struct Repo;

impl Repo {
    #[warrant(effects(db_read))]
    fn get(&self, id: u32) -> u32 {
        load_user(id)
    }
}

#[warrant(effects(db_read))]
fn via_method(repo: &Repo) -> u32 {
    repo.get(1)
}

#[warrant(effects(db_read))]
fn via_closure(ids: [u32; 2]) -> [u32; 2] {
    let load = |id| load_user(id);
    [load(ids[0]), load(ids[1])]
}

// An `idempotent` function may call anything safe to call again.

#[warrant(effects(may_panic))]
fn check_id(id: u32) -> u32 {
    assert!(id > 0);
    id
}

#[warrant(idempotent, effects(network))]
fn put_profile(id: u32) {
    let _ = id;
}

// `pure`, `idempotent` (including ones that write), and callees whose effects
// are all retry-safe (`Effect::is_retry_safe` in warrant-core).
#[warrant(idempotent, effects(db_read, db_write, may_panic, network))]
fn sync_user(id: u32) {
    let id = check_id(double(id));
    let user = load_user(id);
    save_user(user);
    put_profile(user);
}

// `pure` implies `idempotent`, so saying both is accepted.
#[warrant(pure, idempotent)]
fn triple(x: u32) -> u32 {
    double(x) + x
}

impl Repo {
    #[warrant(idempotent, effects(db_write))]
    fn upsert(&self, id: u32) {
        save_user(id);
    }
}

// Through a method and inside a closure.
#[warrant(idempotent, effects(db_read, db_write))]
fn sync_all(repo: &Repo, ids: [u32; 2]) {
    let sync = |id| repo.upsert(repo.get(id));
    sync(ids[0]);
    sync(triple(ids[1]));
}

// Functions without a claim are not checked themselves.
// An insert is not safe to repeat on its own.
#[warrant(effects(db_write))]
fn insert_user(id: u32) {
    let _ = id;
}

// Idempotency is asserted at a leaf whose callees can't show it (#11): an
// insert guarded by a lookup. The body is not checked for idempotency, only
// for effects. A caller declared `idempotent` may call the asserted leaf,
// and is checked as usual.
#[warrant(assert(idempotent), effects(db_read, db_write))]
fn ensure_user(id: u32) {
    if load_user(id) != id {
        insert_user(id);
    }
}

#[warrant(idempotent, effects(db_read, db_write))]
fn ensure_users(ids: [u32; 2]) {
    ensure_user(ids[0]);
    ensure_user(ids[1]);
}

// An unknown callee in a `pure` function is an error, but a project can
// accept one deliberately, on one function, as with any lint. `expect`
// rather than `allow`, so this fixture fails if the error goes away; behind
// the `cfg` Dylint sets, so a plain build does not warn about an unknown lint.
// (A foreign function, whose body the lint can't follow, #66.)
unsafe extern "C" {
    #[link_name = "htonl"]
    safe fn unannotated(id: u32) -> u32;
}

#[warrant(pure)]
#[cfg_attr(dylint_lib = "warrant_lint", expect(warrant_unverified))]
fn accepts_an_unknown_callee(id: u32) -> u32 {
    unannotated(id)
}

// Writing the marker by hand, exactly as the macro does, is the same as
// writing `#[warrant(pure)]`. Docs on either side of it don't matter.
/// Returns one.
#[doc = "**Warrant:** `pure` <!-- warrant/2 -->"]
/// More docs.
fn exact_marker() -> u32 {
    1
}

/// Docs written after the claim end up before the marker.
#[warrant(pure)]
/// More docs.
fn docs_after_the_claim() -> u32 {
    exact_marker()
}

fn main() {
    let _ = docs_after_the_claim();
    let _ = accepts_an_unknown_callee(1);
    rename_user(1);
    let _ = via_method(&Repo);
    let _ = via_closure([1, 2]);
    sync_user(1);
    sync_all(&Repo, [1, 2]);
    ensure_users([1, 2]);
}
