//! The gate every relaxed verdict passes: is the source plain?
//!
//! A relaxed verdict trusts the parse, and tree-sitter misreads shapes that
//! bash and zsh read differently. So nothing relaxes unless the source, and
//! every source it is nested in, holds only shapes all three read alike.

use std::cell::Cell;

thread_local! {
    /// Whether every source from the outermost one to the one being walked
    /// is plain. True between parses, so the outermost source decides alone.
    static PLAIN: Cell<bool> = const { Cell::new(true) };
}

/// Holds the gate for one source and restores the enclosing one on drop,
/// also when the walk unwinds.
pub(crate) struct PlainGate {
    enclosing: bool,
}

impl PlainGate {
    pub(crate) fn enter(source: &str) -> Self {
        let enclosing = PLAIN.with(Cell::get);
        PLAIN.with(|plain| plain.set(enclosing && plain_source(source)));
        Self { enclosing }
    }
}

impl PlainGate {
    /// Nothing relaxes while this is held.
    pub(crate) fn close() -> Self {
        let enclosing = PLAIN.with(|plain| plain.replace(false));
        Self { enclosing }
    }
}

impl Drop for PlainGate {
    fn drop(&mut self) {
        PLAIN.with(|plain| plain.set(self.enclosing));
    }
}

/// Whether the walk running now may relax a verdict.
pub(crate) fn relaxing() -> bool {
    PLAIN.with(Cell::get)
}

#[derive(Clone, Copy, PartialEq)]
enum Quote {
    None,
    Single,
    Double,
}

/// A source made only of shapes tree-sitter reads the way bash and zsh do.
///
/// Kept out, because a review found a misread around each: control and
/// non-ASCII characters, a backslash before a blank or next to a quote, an
/// escape a shell processes inside double quotes, ANSI-C and translated strings, `$((`, zsh `$~`, `$=`,
/// `$^` and subscripts, `${...}` with operators, backquotes, heredocs and
/// here-strings, quotes or parentheses inside `$(...)`, `#` inside a word, and
/// zsh `>!`, which tree-sitter reads as a redirect to a file named `!`. Also
/// kept out: a variable that makes git or a shell run a program.
pub(crate) fn plain_source(source: &str) -> bool {
    let bytes = source.as_bytes();
    if bytes
        .iter()
        .any(|&b| !(0x20..=0x7e).contains(&b) && b != b'\n')
        || source.contains("<<")
        || source.contains(">!")
        || source.contains(">&!")
        || sets_startup_variable(source)
        || source.contains('`')
    {
        return false;
    }
    let mut quote = Quote::None;
    // The quote state nests inside `$(...)`; this tracker does not follow it,
    // so a quote or a parenthesis there makes the source not plain.
    let mut substitution = 0usize;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();
        let previous = index.checked_sub(1).map(|i| bytes[i]);
        if substitution > 0 && quote != Quote::Single {
            match byte {
                b'\'' | b'"' => return false,
                b'(' if previous != Some(b'$') => return false,
                b')' => substitution -= 1,
                _ => {}
            }
        }
        match (quote, byte) {
            (Quote::Single, b'\'') | (Quote::Double, b'"') => {
                quote = Quote::None;
                if next == Some(b'\\') {
                    return false;
                }
            }
            (Quote::Single, _) => {}
            // `"\."` keeps both characters in every shell. The escapes that
            // shells process (`\"`, `\$`, `\\`, a backquote, a newline) do not
            // pass, and a word with any backslash here is never literal.
            (Quote::Double, b'\\') => {
                let kept = |b: u8| b.is_ascii_alphanumeric() || b".|()[]{}*+?/-^ ".contains(&b);
                if !next.is_some_and(kept) {
                    return false;
                }
            }
            (Quote::None, b'\'' | b'"') => {
                if previous == Some(b'$') {
                    return false;
                }
                quote = if byte == b'"' {
                    Quote::Double
                } else {
                    Quote::Single
                };
            }
            (Quote::None, b'\\') => {
                if matches!(next, None | Some(b' ' | b'\n' | b'\'' | b'"')) {
                    return false;
                }
                // The escaped character is text: `\#`, `\$`, `\;`.
                index += 1;
            }
            (Quote::None, b'#') => {
                if !matches!(
                    previous,
                    None | Some(b' ' | b'\n' | b';' | b'&' | b'|' | b'(')
                ) {
                    return false;
                }
                // A comment inside `$(...)` hides the closing parenthesis.
                if substitution > 0 {
                    return false;
                }
                // Quotes in a comment open nothing.
                while index + 1 < bytes.len() && bytes[index + 1] != b'\n' {
                    index += 1;
                }
            }
            (_, b'$') => match plain_expansion(&source[index + 1..]) {
                Some(opens) => substitution += usize::from(opens),
                None => return false,
            },
            _ => {}
        }
        index += 1;
    }
    quote == Quote::None && substitution == 0
}

/// Whether the source sets a variable that names a program or file for git or
/// a shell, as a prefix or, after `set -a`, in a command of its own.
fn sets_startup_variable(source: &str) -> bool {
    source.split('=').any(|before| {
        let name = before
            .trim_end_matches('+')
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        name.starts_with("GIT_")
            || matches!(
                name,
                "BASH_ENV" | "ENV" | "HOME" | "XDG_CONFIG_HOME" | "ZDOTDIR"
            )
    })
}

/// The text after a `$`: `Some(true)` for `$(`, `Some(false)` for `$NAME`,
/// `${NAME}` and `$?`, `None` for anything else.
fn plain_expansion(rest: &str) -> Option<bool> {
    let name = |text: &str| {
        text.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(text.len())
    };
    match rest.bytes().next()? {
        b'(' => (!rest.starts_with("((")).then_some(true),
        b'{' => {
            let inner = &rest[1..];
            let end = name(inner);
            let plain = end > 0
                && !inner.starts_with(|c: char| c.is_ascii_digit())
                && inner[end..].starts_with('}')
                && !inner[end + 1..].starts_with('[');
            plain.then_some(false)
        }
        b'?' => (!rest[1..].starts_with('[')).then_some(false),
        c if c.is_ascii_alphabetic() || c == b'_' => {
            (!rest[name(rest)..].starts_with('[')).then_some(false)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_only_shapes_every_parser_reads_alike() {
        for plain in [
            "sed -i 's/a*/b/' f.txt",
            "sed -i 's/$/;/' f.txt",
            "git -C \"${X}\" status; echo $?",
            "cd /p && make # don't stop",
            "cp a 'b c' && echo $(pwd)",
            "echo \"$(pwd)\" 'x'",
            "until test -s f; do sleep 5; done",
            "rg -n \"a\\.b|c\\(\" src",
        ] {
            assert!(plain_source(plain), "{plain}");
        }
        for odd in [
            "echo a\tb",
            "echo caf\u{e9}",
            "echo $'x'",
            "echo $\"x\"",
            "echo $((1))",
            "echo $X[1]",
            "echo x >! f",
            "set -a; GIT_EXTERNAL_DIFF=x; git diff",
            "BASH_ENV=x bash -n f",
            "set -a; GIT_EXTERNAL_DIFF+=x; git diff",
            "HOME=/x git diff",
            "echo x >>! f",
            "echo x >&! f",
            "echo $?[1]",
            "echo ${X:-y}",
            "echo ${1}",
            "echo `pwd`",
            "cat <<EOF\nx\nEOF",
            "echo a\\ b",
            "echo 'a'\\b",
            "echo \"a\\\"b\"",
            "echo \"a\\\\\"",
            "echo \"a\\$b\"",
            "echo \"a\\\nb\"",
            "echo a#b",
            "echo \"$(echo 'x')\"",
            "echo $( (pwd) )",
            "echo $(pwd # x\n)",
            "echo 'open",
            // The quote in the comment must not hide the arithmetic.
            "# '\necho $((1)) #'",
        ] {
            assert!(!plain_source(odd), "{odd:?}");
        }
    }

    #[test]
    fn a_nested_source_never_reopens_the_gate() {
        assert!(relaxing());
        let outer = PlainGate::enter("bash -c $'x'");
        assert!(!relaxing());
        {
            let _inner = PlainGate::enter("sed -n 1p f");
            assert!(!relaxing());
        }
        assert!(!relaxing());
        drop(outer);
        let _outer = PlainGate::enter("bash -c 'echo $((1))'");
        assert!(relaxing());
        let _inner = PlainGate::enter("echo $((1))");
        assert!(!relaxing());
    }
}
