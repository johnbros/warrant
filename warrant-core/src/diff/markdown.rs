//! The contract diff as Markdown (#77, provisional), for a CI step to post
//! on a pull request: `cargo warrant diff --format markdown`.
//!
//! The same [`Report`] as the text, rendered differently: a summary line
//! that states the verdict, then one section per [`Class`], in the text's
//! order, each grouped as the text groups it (`dylint.toml` first, then
//! each crate file by name), then how many lines each crate file kept. The
//! warnings and notes come between the summary and the sections. Paths,
//! claims and marks are code spans, and the rest of the text is escaped, so
//! a generic path (`<Vec<T> as Trait>::f`) shows as written.
//!
//! A section of more than [`COLLAPSE_OVER`] entries goes in a `<details>`
//! block (open for voided, which a reviewer must read). The whole is kept
//! under a character limit ([`MARKDOWN_LIMIT`] by default, under GitHub's
//! 65,536 for a comment): entries are added in order while they fit, and
//! the rest are counted, by class, in a note after the sections. Nothing in
//! it depends on anything but the report and the limit.

use super::{Class, Entry, FileReport, Report, Unset, What};

/// The most characters [`Report::markdown`] writes: under the 65,536 a
/// GitHub comment holds, leaving room for what a workflow adds around it.
pub const MARKDOWN_LIMIT: usize = 60_000;

/// A class's section is collapsed in a `<details>` block when it has more
/// entries than this.
pub const COLLAPSE_OVER: usize = 10;

/// What is kept free of the limit for the truncation note and the closing
/// of a `<details>` block.
const RESERVE: usize = 400;

impl Report {
    /// The report as Markdown (#77), at most [`MARKDOWN_LIMIT`] characters;
    /// `fail_on` is `--fail-on`'s class, which the summary's verdict
    /// follows, as the exit status does.
    pub fn markdown(&self, fail_on: Class) -> String {
        self.markdown_within(fail_on, MARKDOWN_LIMIT)
    }

    /// [`Report::markdown`], at most `limit` characters, the summary, the
    /// warnings and notes, and the kept counts aside, which are always
    /// written.
    pub fn markdown_within(&self, fail_on: Class, limit: usize) -> String {
        let mut head = self.summary(fail_on);
        head.push_str(&self.notices());
        let tail = self.kept_section();
        let budget = limit.saturating_sub(RESERVE);
        let mut used = chars(&head) + chars(&tail);
        let mut body = String::new();
        let mut omitted = [0; Class::ALL.len()];
        let mut truncated = false;
        for (index, class) in Class::ALL.into_iter().enumerate() {
            let groups = self.groups(class);
            let count: usize = groups.iter().map(|(_, entries)| entries.len()).sum();
            if count == 0 {
                continue;
            }
            if truncated {
                omitted[index] += count;
                continue;
            }
            let mut section = format!("\n### {} ({count})\n\n", title(class));
            let close = if count > COLLAPSE_OVER {
                let open = if class == Class::Voided { " open" } else { "" };
                section.push_str(&format!(
                    "<details{open}>\n<summary>{count} entries</summary>\n\n"
                ));
                "\n</details>\n"
            } else {
                ""
            };
            let mut shown = 0;
            'groups: for (heading, entries) in groups {
                for (at, entry) in entries.into_iter().enumerate() {
                    let mut piece = String::new();
                    if at == 0 {
                        if shown > 0 {
                            piece.push('\n');
                        }
                        piece.push_str(&format!("**{}**\n\n", code(&heading)));
                    }
                    piece.push_str(&entry_markdown(entry));
                    if used + chars(&section) + chars(&piece) + chars(close) > budget {
                        truncated = true;
                        break 'groups;
                    }
                    section.push_str(&piece);
                    shown += 1;
                }
            }
            omitted[index] += count - shown;
            if shown > 0 {
                section.push_str(close);
                used += chars(&section);
                body.push_str(&section);
            }
        }
        let mut out = head;
        out.push_str(&body);
        if truncated {
            let total: usize = omitted.iter().sum();
            let by_class: Vec<String> = Class::ALL
                .into_iter()
                .zip(omitted)
                .filter(|&(_, count)| count > 0)
                .map(|(class, count)| format!("{count} {}", class.name()))
                .collect();
            out.push_str(&format!(
                "\n**Truncated** to fit a comment: {} not shown ({}). Run `cargo warrant diff` \
                 for the full report.\n",
                plural(total, "more entry", "more entries"),
                by_class.join(", ")
            ));
        }
        out.push_str(&tail);
        out
    }

    /// The first line: the verdict, then the counts.
    fn summary(&self, fail_on: Class) -> String {
        let voided = self.count(Class::Voided);
        let weakened = self.count(Class::Weakened);
        let strengthened = self.count(Class::Strengthened);
        let (mut added, mut removed, mut other) = (0, 0, 0);
        for entry in self.entries().filter(|e| e.class == Class::Coverage) {
            match &entry.what {
                What::Function { old: None, .. } => added += 1,
                What::Function { new: None, .. } => removed += 1,
                _ => other += 1,
            }
        }
        let kept: usize = self.kept.iter().map(|(_, count)| count).sum();
        let fails = self.reaches(fail_on);
        let (mark, verdict) = if voided > 0 {
            ("❌", plural(voided, "claim voided.", "claims voided."))
        } else if fails {
            (
                "❌",
                format!(
                    "no claims voided, but {}, which fails `--fail-on weakened`.",
                    plural(weakened, "warrant weakened", "warrants weakened")
                ),
            )
        } else if self.is_empty() {
            ("✅", "no claims changed.".to_owned())
        } else if weakened > 0 {
            ("⚠️", "no claims voided.".to_owned())
        } else {
            ("✅", "no claims voided.".to_owned())
        };
        let mut counts = Vec::new();
        if weakened > 0 && !(fails && voided == 0) {
            counts.push(plural(weakened, "warrant weakened", "warrants weakened"));
        }
        if strengthened > 0 {
            counts.push(plural(
                strengthened,
                "claim strengthened",
                "claims strengthened",
            ));
        }
        if added > 0 {
            counts.push(plural(
                added,
                "function newly claimed",
                "functions newly claimed",
            ));
        }
        if removed > 0 {
            counts.push(plural(
                removed,
                "function no longer claimed",
                "functions no longer claimed",
            ));
        }
        if other > 0 {
            counts.push(plural(
                other,
                "other coverage change",
                "other coverage changes",
            ));
        }
        if kept > 0 {
            counts.push(plural(
                kept,
                "function kept its claims",
                "functions kept their claims",
            ));
        }
        let mut line = format!("{mark} **Warrant: {verdict}**");
        if !counts.is_empty() {
            line.push_str(&format!(" {}.", counts.join(", ")));
        }
        line.push('\n');
        line
    }

    /// The warnings and notes, the report's and then each file's, as one
    /// block quote; empty if there are none.
    fn notices(&self) -> String {
        let mut notices: Vec<String> = Vec::new();
        notices.extend(
            self.warnings
                .iter()
                .map(|warning| format!("**warning:** {}", text(warning))),
        );
        notices.extend(
            self.notes
                .iter()
                .map(|note| format!("**note:** {}", text(note))),
        );
        for file in &self.files {
            notices.extend(
                file.notes
                    .iter()
                    .map(|note| format!("**note** ({}): {}", code(&file.heading), text(note))),
            );
        }
        if notices.is_empty() {
            return String::new();
        }
        format!("\n> {}\n", notices.join("\n>\n> "))
    }

    /// How many lines each crate file kept, as the last section; empty if
    /// none did.
    fn kept_section(&self) -> String {
        let kept: usize = self.kept.iter().map(|(_, count)| count).sum();
        if kept == 0 {
            return String::new();
        }
        let by_file: Vec<String> = self
            .kept
            .iter()
            .map(|(heading, count)| format!("{} {count}", code(heading)))
            .collect();
        format!(
            "\n### Kept ({kept})\n\nFunctions whose claims did not change, by crate: {}.\n",
            by_file.join(", ")
        )
    }

    /// Every entry, `dylint.toml`'s first.
    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.config
            .iter()
            .chain(self.files.iter().flat_map(|file| &file.entries))
    }

    /// The entries of `class`, grouped under their headings, as the text
    /// groups them; groups with none are left out.
    fn groups(&self, class: Class) -> Vec<(String, Vec<&Entry>)> {
        fn of(entries: &[Entry], class: Class) -> Vec<&Entry> {
            entries.iter().filter(|e| e.class == class).collect()
        }
        std::iter::once(("dylint.toml".to_owned(), of(&self.config, class)))
            .chain(
                self.files
                    .iter()
                    .map(|file: &FileReport| (file.heading.clone(), of(&file.entries, class))),
            )
            .filter(|(_, entries)| !entries.is_empty())
            .collect()
    }
}

/// The heading of a class's section.
fn title(class: Class) -> &'static str {
    match class {
        Class::Voided => "Voided",
        Class::Weakened => "Warrant weakened",
        Class::Strengthened => "Strengthened",
        Class::Coverage => "Coverage",
    }
}

/// One entry as a list item, with its changes and its consumers nested
/// under it.
fn entry_markdown(entry: &Entry) -> String {
    let mut out = format!("- {}\n", what_markdown(&entry.what));
    for change in &entry.changes {
        let line = match (&entry.what, change.text.split_at_checked(2)) {
            (What::Duplicates { .. }, Some(("- ", line))) => format!("removed: {}", code(line)),
            (What::Duplicates { .. }, Some(("+ ", line))) => format!("added: {}", code(line)),
            _ => text(&change.text),
        };
        out.push_str(&format!("  - {line}\n"));
    }
    if let Some(consumers) = &entry.consumers {
        out.push_str(&consumers.markdown("  "));
    }
    out
}

/// What an entry is about, as its list item's text: [`What`]'s `Display`
/// with code spans.
fn what_markdown(what: &What) -> String {
    let marked = |marks: &crate::Marks| {
        if marks.is_empty() {
            String::new()
        } else {
            format!(", marked {}", code(&marks.to_string()))
        }
    };
    match what {
        What::File { name, added } => {
            let how = if *added { "added" } else { "removed" };
            format!("file {how}: {}", code(name))
        }
        What::Default {
            module,
            old,
            new,
            count,
            ..
        } => {
            let module = code(module);
            let count = text(count);
            match (old, new) {
                (Some(old), Some(new)) => format!(
                    "default for {module}: {} → {} ({count})",
                    code(&old.to_string()),
                    code(&new.to_string())
                ),
                (None, Some(new)) => {
                    format!(
                        "added: default for {module} = {} ({count})",
                        code(&new.to_string())
                    )
                }
                (Some(old), None) => format!(
                    "removed: default for {module} = {} ({count})",
                    code(&old.to_string())
                ),
                (None, None) => unreachable!("a default is on at least one side"),
            }
        }
        What::Function { path, old, new } => match (old, new) {
            (Some(old), Some(new)) => {
                let claims = if old.claims == new.claims {
                    code(&old.claims.to_string())
                } else {
                    format!(
                        "{} → {}",
                        code(&old.claims.to_string()),
                        code(&new.claims.to_string())
                    )
                };
                let marks = if old.marks == new.marks {
                    marked(&old.marks)
                } else {
                    format!(
                        ", marks {} → {}",
                        code(&super::marks_text(&old.marks)),
                        code(&super::marks_text(&new.marks))
                    )
                };
                format!("{} = {claims}{marks}", code(path))
            }
            (None, Some(line)) | (Some(line), None) => {
                let how = if old.is_none() { "added" } else { "removed" };
                format!(
                    "{how}: {} = {}{}",
                    code(path),
                    code(&line.claims.to_string()),
                    marked(&line.marks)
                )
            }
            (None, None) => unreachable!("a line is on at least one side"),
        },
        What::Duplicates { path } => format!(
            "{}: more than one line, can't be told apart; compare by hand",
            code(path)
        ),
        What::Setting {
            key,
            old,
            new,
            default,
            count,
        } => {
            let value = |value: &Option<String>| match (value, default) {
                (Some(value), _) => code(value),
                (None, Unset::Value(default)) => format!("unset ({})", code(default)),
                (None, Unset::Means(default)) => format!("unset ({})", text(default)),
            };
            format!(
                "{}: {} → {} ({})",
                code(&format!("[warrant_lint] {key}")),
                value(old),
                value(new),
                text(count)
            )
        }
        What::Wire { constant, old, new } => {
            let side = |(version, fp): &(String, crate::fingerprint::Digest)| {
                code(&format!("{version}, fp {fp}"))
            };
            match (old, new) {
                (Some(old), Some(new)) => {
                    format!("version {}: {} → {}", code(constant), side(old), side(new))
                }
                (None, Some(new)) => format!("added: version {} = {}", code(constant), side(new)),
                (Some(old), None) => {
                    format!("removed: version {} = {}", code(constant), side(old))
                }
                (None, None) => unreachable!("a block is on at least one side"),
            }
        }
        What::Evidence { subject, old, new } => match (old, new) {
            (Some(old), Some(new)) => format!("{}: {old} → {new}", code(subject)),
            (None, Some(new)) => format!("added: {}: {new}", code(subject)),
            (Some(old), None) => format!("removed: {}: {old}", code(subject)),
            (None, None) => unreachable!("a line is on at least one side"),
        },
        What::Config {
            section,
            key,
            old,
            new,
        } => {
            let section = section.name();
            match (old, new) {
                (Some(old), Some(new)) => format!(
                    "{}: {} → {}",
                    code(&format!("{section} \"{key}\"")),
                    code(&format!("\"{old}\"")),
                    code(&format!("\"{new}\""))
                ),
                (None, Some(new)) => {
                    format!(
                        "added: {}",
                        code(&format!("{section} \"{key}\" = \"{new}\""))
                    )
                }
                (Some(old), None) => {
                    format!(
                        "removed: {}",
                        code(&format!("{section} \"{key}\" = \"{old}\""))
                    )
                }
                (None, None) => unreachable!("an entry is on at least one side"),
            }
        }
    }
}

/// `text` as a Markdown code span: between backticks, more of them than
/// it has in a row, with a space inside each end if it has any.
pub(crate) fn code(text: &str) -> String {
    let text = text.replace(['\n', '\r'], " ");
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    if text.is_empty() {
        return "` `".to_owned();
    }
    if longest == 0 {
        return format!("`{text}`");
    }
    let fence = "`".repeat(longest + 1);
    format!("{fence} {text} {fence}")
}

/// `text` as Markdown that reads as written: its code spans (between
/// single backticks, if they pair up) kept, and everything else that
/// Markdown or GitHub would read as markup escaped with a backslash:
/// emphasis, links, HTML and entities, headings, tables, strikethrough,
/// mentions, issue references, emoji shortcodes, and a list marker or a
/// block quote at the start.
pub(crate) fn text(text: &str) -> String {
    let parts: Vec<&str> = text.split('`').collect();
    let mut out = String::new();
    if parts.len() % 2 == 0 {
        // Unpaired backticks: escape them all.
        escape_into(&mut out, text);
    } else {
        for (index, part) in parts.into_iter().enumerate() {
            if index % 2 == 1 {
                out.push('`');
                out.push_str(part);
                out.push('`');
            } else {
                escape_into(&mut out, part);
            }
        }
    }
    // A list marker, a numbered list's or a block quote's at the start.
    let digits = out.chars().take_while(char::is_ascii_digit).count();
    match out[digits..].chars().next() {
        Some('-' | '+' | '>') if digits == 0 => out.insert(0, '\\'),
        Some('.' | ')') if digits > 0 => out.insert(digits, '\\'),
        _ => {}
    }
    out
}

fn escape_into(out: &mut String, text: &str) {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let escaped = match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '#' | '|' | '~' | '&' | '@' | '!' => true,
            // `:name:` is an emoji on GitHub (`std::hash::Hash` has one):
            // a colon before a name's character starts one.
            ':' => chars
                .peek()
                .is_some_and(|&next| next.is_ascii_alphanumeric() || "_+-".contains(next)),
            _ => false,
        };
        if escaped {
            out.push('\\');
        }
        out.push(c);
    }
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consumers::Graph;
    use crate::diff::{Builtin, Settings, diff, diff_with_settings};
    use crate::facts::{DefHash, Facts, Function};
    use crate::{Claims, Marks, Table};

    /// A current-format file named after `crate.kind`, with `body`.
    fn file(name: &str, body: &str) -> (String, String) {
        let (crate_name, kind) = name.split_once('.').unwrap();
        (
            format!("{name}.claims"),
            format!(
                "# warrant claims v{}: crate `{crate_name}` ({kind}). Written by warrant-lint; \
                 do not edit.\n{body}",
                crate::SNAPSHOT_VERSION
            ),
        )
    }

    fn table(entries: &[(&str, &str)]) -> Table<()> {
        let mut table = Table::new();
        for (key, value) in entries {
            table.insert(key, value, ()).unwrap();
        }
        table
    }

    /// A unit of crate `name.kind` with functions `(n, path, line)` and
    /// calls `(caller, callee)`.
    fn unit(name: &str, functions: &[(u128, &str, &str)], calls: &[(u128, u128)]) -> Facts {
        let (crate_name, kind) = name.split_once('.').unwrap();
        Facts {
            crate_name: crate_name.to_owned(),
            kind: kind.to_owned(),
            functions: functions
                .iter()
                .map(|&(n, path, line)| Function {
                    hash: DefHash(n),
                    path: path.to_owned(),
                    line: (!line.is_empty()).then(|| {
                        let (claims, marks) = line.split_once("  # ").unwrap_or((line, ""));
                        let marks = if marks.is_empty() {
                            Marks::new()
                        } else {
                            Marks::parse(marks).unwrap()
                        };
                        (Claims::parse(claims).unwrap(), marks)
                    }),
                })
                .collect(),
            calls: calls
                .iter()
                .map(|&(a, b)| (DefHash(a), DefHash(b)))
                .collect(),
            ..Facts::default()
        }
    }

    const STORE: &str = "\
<Vec<T> as store::Sink<'_>>::put_all = effects(db_write)
cart::Cart::add = pure
db::set_price = idempotent, effects(db_write)
legacy::old = pure
orders::place_order = effects(db_read, db_write)
pricing::quote = effects(db_read)
";

    const STORE_CHANGED: &str = "\
<Vec<T> as store::Sink<'_>>::put_all = effects(db_write)
cart::Cart::add = pure
cart::Cart::clear = pure
db::set_price = assert(idempotent), effects(db_write)
orders::place_order = effects(db_write)
pricing::quote = effects(db_read, network)  # allow(warrant_unknown_callee)
";

    /// A report with every class, `dylint.toml`'s entries, a warning and a
    /// note, and the consumers of its voided lines.
    fn every_class() -> Report {
        let app = "quote_and_log = effects(db_read, fs)\n__private::tax_and_log = effects(db_read, fs, network)\n";
        let base = [
            file("app.bin", app),
            file("store.lib", STORE),
            file(
                "sim.lib",
                "# default `sim` = deterministic, pure\nstep = deterministic, pure  # default `sim`\n",
            ),
        ];
        let head = [
            file("app.bin", app),
            file("store.lib", STORE_CHANGED),
            file(
                "sim.lib",
                "# default `sim` = pure\nstep = pure  # default `sim`\n",
            ),
            file("new.lib", "f = pure\n"),
        ];
        let mut head_settings = Settings::default();
        for (key, value) in [
            ("std::collections::HashMap::values", "pure, deterministic"),
            ("std::collections::HashMap::new", "pure"),
        ] {
            head_settings.claims.insert(key, value, ()).unwrap();
        }
        let builtin = Builtin {
            table: table(&[("std::collections::HashMap::values", "pure")]),
            implicit_panics: Table::new(),
        };
        let mut report =
            diff_with_settings(base, head, &Settings::default(), &head_settings, &builtin).unwrap();
        report.warn("`viewer (lib)` was not checked, so its functions are not among the consumers");
        report.note("not checked (not selected): tool (bin)");
        let graph = Graph::new([
            unit(
                "store.lib",
                &[
                    (
                        1,
                        "pricing::quote",
                        "effects(db_read, network)  # allow(warrant_unknown_callee)",
                    ),
                    (
                        2,
                        "<Vec<T> as store::Sink<'_>>::put_all",
                        "effects(db_write)",
                    ),
                    (3, "sim_step", ""),
                ],
                &[(2, 1)],
            ),
            unit(
                "app.bin",
                &[
                    (10, "quote_and_log", "effects(db_read, fs)"),
                    (11, "helper_fn", ""),
                    (
                        12,
                        "__private::tax_and_log",
                        "effects(db_read, fs, network)",
                    ),
                ],
                &[(10, 1), (11, 1), (12, 11)],
            ),
        ]);
        report.add_consumers(&graph);
        report
    }

    /// Every class in order, each grouped as the text groups it,
    /// `dylint.toml`'s entries first; consumers by kind under the voided
    /// line; generic paths, claims and marks in code spans, the rest of
    /// the text escaped; the kept counts last.
    #[test]
    fn every_class_and_consumers() {
        let report = every_class();
        assert_eq!(
            report.markdown(Class::Voided),
            "\
❌ **Warrant: 3 claims voided.** 2 warrants weakened, 1 claim strengthened, 2 functions newly \
claimed, 1 function no longer claimed, 1 other coverage change, 4 functions kept their claims.

> **warning:** `viewer (lib)` was not checked, so its functions are not among the consumers
>
> **note:** not checked (not selected): tool (bin)

### Voided (3)

**`dylint.toml`**

- added: `[warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"`
  - overrides the built-in table's \"std:\\:collections:\\:HashMap:\\:values\" = \"pure\"
  - beyond the built-in entry: property added: deterministic

**`sim (lib)`**

- default for `sim`: `deterministic, pure` → `pure` (1 function)
  - property removed: deterministic
  - consumers: none

**`store (lib)`**

- `pricing::quote` = `effects(db_read)` → `effects(db_read, network)`, marks `(none)` → \
`allow(warrant_unknown_callee)`
  - effect added: network
  - lint silenced: warrant\\_unknown\\_callee (allow)
  - consumers (4):
    - breaks (2):
      - `quote_and_log` in `app (bin)` = `effects(db_read, fs)`
      - `<Vec<T> as store::Sink<'_>>::put_all` in `store (lib)` = `effects(db_write)`
    - unclaimed (1):
      - `helper_fn` in `app (bin)`
    - absorbed (1):
      - `__private::tax_and_log` in `app (bin)` = `effects(db_read, fs, network)` (through \
`helper_fn`)

### Warrant weakened (2)

**`dylint.toml`**

- added: `[warrant_lint.claims] \"std::collections::HashMap::new\" = \"pure\"`

**`store (lib)`**

- `db::set_price` = `idempotent, effects(db_write)` → `assert(idempotent), effects(db_write)`
  - idempotent: checked -> asserted

### Strengthened (1)

**`store (lib)`**

- `orders::place_order` = `effects(db_read, db_write)` → `effects(db_write)`
  - effect removed: db\\_read

### Coverage (4)

**`new (lib)`**

- file added: `new.lib.claims`
- added: `f` = `pure`

**`store (lib)`**

- added: `cart::Cart::clear` = `pure`
- removed: `legacy::old` = `pure`

### Kept (4)

Functions whose claims did not change, by crate: `app (bin)` 2, `store (lib)` 2.
"
        );
    }

    /// The verdict follows `--fail-on` as the exit status does: a
    /// weakened warrant passes by default, with a warning sign, and fails
    /// under `--fail-on weakened`. Nothing changed says so, with the kept
    /// count.
    #[test]
    fn the_summary_line() {
        let base = [file("store.lib", "a = idempotent, effects(fs)\nb = pure\n")];
        let weakened = diff(
            base.clone(),
            [file(
                "store.lib",
                "a = assert(idempotent), effects(fs)\nb = pure\n",
            )],
        )
        .unwrap();
        let first = |markdown: String| markdown.lines().next().unwrap().to_owned();
        assert_eq!(
            first(weakened.markdown(Class::Voided)),
            "⚠️ **Warrant: no claims voided.** 1 warrant weakened, 1 function kept its claims."
        );
        assert_eq!(
            first(weakened.markdown(Class::Weakened)),
            "❌ **Warrant: no claims voided, but 1 warrant weakened, which fails `--fail-on \
             weakened`.** 1 function kept its claims."
        );
        let strengthened = diff(
            base.clone(),
            [file(
                "store.lib",
                "a = idempotent, effects(fs)\nb = pure\nc = pure\n",
            )],
        )
        .unwrap();
        assert_eq!(
            first(strengthened.markdown(Class::Weakened)),
            "✅ **Warrant: no claims voided.** 1 function newly claimed, 2 functions kept their \
             claims."
        );
        let unchanged = diff(base.clone(), base).unwrap();
        assert_eq!(
            unchanged.markdown(Class::Voided),
            "✅ **Warrant: no claims changed.** 2 functions kept their claims.

### Kept (2)

Functions whose claims did not change, by crate: `store (lib)` 2.
"
        );
        assert_eq!(
            diff(Vec::new(), Vec::new())
                .unwrap()
                .markdown(Class::Voided),
            "✅ **Warrant: no claims changed.**\n"
        );
    }

    /// `n` functions, `f00`, `f01`, ..., each with `claims`.
    fn lines(n: usize, claims: &str) -> String {
        (0..n).map(|i| format!("f{i:02} = {claims}\n")).collect()
    }

    /// A section of more than [`COLLAPSE_OVER`] entries is in a
    /// `<details>` block, open for voided; past the limit, the entries
    /// that do not fit are left out, counted by class in a note, and the
    /// block is closed. The output is never over the limit, and only
    /// depends on it.
    #[test]
    fn long_sections_and_truncation() {
        let base = [file("big.lib", &lines(12, "effects(db_read)"))];
        let head = [file(
            "big.lib",
            &(lines(12, "effects(db_read, fs)") + "g = pure\nh = pure\n"),
        )];
        let report = diff(base, head).unwrap();
        let full = report.markdown(Class::Voided);
        assert!(
            full.contains(
                "\n### Voided (12)\n\n<details open>\n<summary>12 entries</summary>\n\n\
                 **`big (lib)`**\n\n- `f00` = `effects(db_read)` → `effects(db_read, fs)`\n  - effect added: fs\n"
            ),
            "{full}"
        );
        assert!(
            full.contains(
                "- `f11` = `effects(db_read)` → `effects(db_read, fs)`\n  - effect added: fs\n\n</details>\n\n\
                 ### Coverage (2)\n\n**`big (lib)`**\n\n- added: `g` = `pure`\n"
            ),
            "{full}"
        );
        assert!(!full.contains("Truncated"));
        assert_eq!(
            report.markdown_within(Class::Voided, chars(&full) + RESERVE),
            full
        );

        // Room for the summary and three entries.
        let summary = "❌ **Warrant: 12 claims voided.** 2 functions newly claimed.\n";
        let entry = "- `f00` = `effects(db_read)` → `effects(db_read, fs)`\n  - effect added: fs\n";
        let opening = "\n### Voided (12)\n\n<details open>\n<summary>12 entries</summary>\n\n\
                       **`big (lib)`**\n\n";
        let limit = RESERVE + chars(summary) + chars(opening) + 3 * chars(entry) + 20;
        assert_eq!(
            report.markdown_within(Class::Voided, limit),
            "\
❌ **Warrant: 12 claims voided.** 2 functions newly claimed.

### Voided (12)

<details open>
<summary>12 entries</summary>

**`big (lib)`**

- `f00` = `effects(db_read)` → `effects(db_read, fs)`
  - effect added: fs
- `f01` = `effects(db_read)` → `effects(db_read, fs)`
  - effect added: fs
- `f02` = `effects(db_read)` → `effects(db_read, fs)`
  - effect added: fs

</details>

**Truncated** to fit a comment: 11 more entries not shown (9 voided, 2 coverage). Run \
`cargo warrant diff` for the full report.
"
        );
        // Too little room for any entry: the summary and the note.
        assert_eq!(
            report.markdown_within(Class::Voided, 0),
            "\
❌ **Warrant: 12 claims voided.** 2 functions newly claimed.

**Truncated** to fit a comment: 14 more entries not shown (12 voided, 2 coverage). Run \
`cargo warrant diff` for the full report.
"
        );
        for limit in (500..chars(&full) + RESERVE).step_by(37) {
            let markdown = report.markdown_within(Class::Voided, limit);
            assert!(chars(&markdown) <= limit, "{limit}: {markdown}");
            assert_eq!(
                markdown.matches("<details").count(),
                markdown.matches("</details>").count(),
                "{markdown}"
            );
        }
    }

    /// Code spans hold any text, backticks too; other text keeps its code
    /// spans and escapes what Markdown or GitHub would read as markup.
    #[test]
    fn escaping() {
        assert_eq!(code("<T as Tr>::f"), "`<T as Tr>::f`");
        assert_eq!(code("trait, default `sim`"), "`` trait, default `sim` ``");
        assert_eq!(code("a``b"), "``` a``b ```");
        assert_eq!(code(""), "` `");
        assert_eq!(
            text("in `<T as Tr>::f`, a *b* _c_ [d](e) <f> #1 @g ~h~ |i| &amp; !j \\k"),
            "in `<T as Tr>::f`, a \\*b\\* \\_c\\_ \\[d\\](e) \\<f> \\#1 \\@g \\~h\\~ \\|i\\| \
             \\&amp; \\!j \\\\k"
        );
        // An unpaired backtick is escaped; an emoji shortcode is broken.
        assert_eq!(text("a ` b"), "a \\` b");
        assert_eq!(text("std::hash::Hash: x"), "std:\\:hash:\\:Hash: x");
        // A list marker, a numbered list's or a block quote's at the start.
        assert_eq!(text("- a"), "\\- a");
        assert_eq!(text("+ a"), "\\+ a");
        assert_eq!(text("> a"), "\\> a");
        assert_eq!(text("12. a"), "12\\. a");
        assert_eq!(text("12 a"), "12 a");
    }
}
