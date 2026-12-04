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

// Functions without a claim are not checked themselves.
fn main() {
    rename_user(1);
    let _ = via_method(&Repo);
    let _ = via_closure([1, 2]);
}
