//! Drawing helpers, which may use the platform's float functions: a more
//! specific default in `dylint.toml` makes this module only `pure`.

/// A sway for the camera. `f64::sin` is not `deterministic`, which `pure`
/// does not need.
pub fn sway(t: f64) -> f64 {
    t.sin() * 0.1
}
