// Default claims (#23), with `default_pass.dylint.toml`: everything in
// module `sim` with no `#[warrant]` of its own is `pure, deterministic`, and
// in `sim::report`, `effects(console)`. Nothing here may be reported.

use warrant_macros::warrant;

pub mod sim {
    use std::collections::BTreeMap;
    use std::ops::Add;

    use warrant_macros::warrant;

    // Integer maths: keeps to the default, unannotated.
    pub fn step(position: i64, velocity: i64) -> i64 {
        position.wrapping_add(velocity)
    }

    // Calls to covered functions see the default: `step` is `pure,
    // deterministic`, so this keeps to it too.
    pub fn twice(position: i64, velocity: i64) -> i64 {
        step(step(position, velocity), velocity)
    }

    // Exactly specified float methods are `deterministic`.
    pub fn cool(heat: f64) -> f64 {
        (heat * 0.75).sqrt().floor()
    }

    // A `const fn` is a function like any other, and is covered.
    pub const fn half(x: i64) -> i64 {
        x / 2
    }

    // An exception: its own claim wins, here a weaker one, and shows in the
    // snapshot. Only code that may print calls it (`report::show` below).
    #[warrant(effects(console))]
    pub fn log(tick: u64) {
        println!("tick {tick}");
    }

    // An exception may be stronger, too.
    #[warrant(pure, deterministic, idempotent)]
    pub fn zero() -> i64 {
        0
    }

    // A higher-order helper: its claim covers what it does apart from the
    // callbacks it is given, and its callers answer for those.
    pub fn apply<F: Fn(i64) -> i64>(f: F, x: i64) -> i64 {
        f(x)
    }

    fn inc(x: i64) -> i64 {
        x + 1
    }

    // A closure is checked as part of the function it is written in, and a
    // named function passed to a covered helper as if called there.
    pub fn bump(x: i64) -> i64 {
        let offset = half(x);
        apply(|y| y + offset, x) + apply(inc, x) + zero()
    }

    // Derived impls are not covered (nobody wrote them, and they can't
    // carry a `#[warrant]`): they keep today's rules, checked quietly
    // against the table's entries, which these keep to. So covered code may
    // clone, compare, order and default them. `Debug` and `Hash` derive too,
    // without an error at the `#[derive]`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Fixed(pub i64);

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Phase {
        #[default]
        Day,
        Night(u8),
    }

    // Hashing (#22 follow-up): a hand-written FNV-1a hasher in covered code
    // keeps to the default, and so does a derived `Hash` on integers,
    // `String`, `Vec`, `Option`, arrays, tuples, nested user types and
    // enums, used with it.
    #[derive(Default)]
    pub struct Fnv(u64);

    impl std::hash::Hasher for Fnv {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            for byte in bytes {
                self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
            }
        }
    }

    #[derive(Clone, PartialEq, Eq, Hash)]
    pub struct Label {
        pub name: String,
        pub path: Vec<u8>,
        pub tag: Option<u32>,
        pub cells: [u8; 4],
        pub pair: (u16, char),
        pub at: Fixed,
        pub phase: Phase,
    }

    pub fn fingerprint(label: &Label) -> u64 {
        use std::hash::{BuildHasher, Hash, Hasher};
        let mut fnv = Fnv(0xcbf2_9ce4_8422_2325);
        label.hash(&mut fnv);
        fnv.finish() ^ std::hash::BuildHasherDefault::<Fnv>::default().hash_one(label)
    }

    #[derive(Clone, Debug, Default, PartialEq)]
    pub struct World {
        pub tick: u64,
        pub bodies: BTreeMap<u32, Fixed>,
        pub phase: Phase,
    }

    // A derived `Debug` on a covered struct prints what its fields print,
    // so formatting it keeps to the default (#22 follow-up).
    pub fn label(world: &World) -> String {
        format!("{world:?} {}", world.tick)
    }

    pub fn tick(world: &World) -> World {
        let mut next = world.clone();
        next.tick += 1;
        if next.phase == Phase::default() && next.bodies.len() > 1 {
            next.phase = Phase::Night(1);
        }
        let first = next.bodies.values().next().copied().unwrap_or_default();
        if first < Fixed(10) {
            next.bodies.insert(0, first + Fixed(1));
        }
        next
    }

    // A hand-written impl of a std trait in covered code is covered: its
    // body is checked against the default, with errors, not the quiet
    // check against the table's entry for `Add::add`.
    impl Add for Fixed {
        type Output = Fixed;
        fn add(self, other: Fixed) -> Fixed {
            Fixed(self.0.wrapping_add(other.0))
        }
    }

    // A trait with no `#[warrant]` in covered code: its methods get the
    // default as their declared contract, and impls are held to it.
    pub trait Shape {
        fn area(&self) -> i64;
        fn double_area(&self) -> i64 {
            self.area() * 2
        }
    }

    impl Shape for Fixed {
        fn area(&self) -> i64 {
            self.0.wrapping_mul(self.0)
        }
    }

    // A trait method with a declared contract: an impl in covered code
    // without a `#[warrant]` inherits the contract, not the default, so this
    // one may print.
    pub trait Reporter {
        #[warrant(effects(console))]
        fn report(&self);
    }

    impl Reporter for World {
        fn report(&self) {
            println!("tick {}", self.tick);
        }
    }

    // A more specific default wins: this module may print.
    // A `Drop` impl that only frees memory keeps to the module's
    // default, and dropping it is too.
    pub struct Scratch(pub Vec<i64>);

    impl Drop for Scratch {
        fn drop(&mut self) {
            self.0.clear();
        }
    }

    pub fn scratch_len(n: i64) -> usize {
        let scratch = Scratch(vec![n]);
        scratch.0.len()
    }

    pub mod report {
        pub fn show(world: &super::World) {
            println!("{world:?}");
            super::log(world.tick);
        }
    }
}

// Outside `sim` nothing is covered: unannotated code is not checked.
fn banner() {
    println!("sim");
}

// Code with a claim outside `sim` sees the default on what it calls.
#[warrant(pure, deterministic)]
fn ten_ticks(world: &sim::World) -> i64 {
    let mut world = world.clone();
    for _ in 0..10 {
        world = sim::tick(&world);
    }
    sim::twice(world.tick as i64, 1) + sim::bump(1) + sim::cool(1.0) as i64
}

fn main() {
    banner();
    let world = sim::World::default();
    let _ = ten_ticks(&world);
    let _ = sim::scratch_len(1);
    sim::report::show(&world);
    let _ = sim::label(&world);
    sim::Reporter::report(&world);
    let _ = sim::Shape::double_area(&sim::Fixed(2));
    let _ = sim::fingerprint(&sim::Label {
        name: String::new(),
        path: Vec::new(),
        tag: None,
        cells: [0; 4],
        pair: (0, 'a'),
        at: sim::Fixed(1),
        phase: sim::Phase::Day,
    });
}
