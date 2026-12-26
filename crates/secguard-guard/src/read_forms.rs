//! Command forms that write no file: git reads and sed without `-i`.
//!
//! Every list here is an allowlist. A subcommand, option or sed command that
//! is not listed makes the form unknown, and the caller falls back to the
//! checks that apply to a possible writer. A missing entry costs a block,
//! never a bypass.

use crate::ast::EffectiveCommand;

/// Whether argument `index` stays an operand whatever the shell makes of it.
///
/// A literal word is what it is. Any other word may only hold characters that
/// leave its first one in place: `~/x`, `HEAD~1`, `v1*`. No `$`, backquote,
/// quote mark or parenthesis (zsh glob qualifiers run code).
fn operand(command: &EffectiveCommand, index: usize) -> bool {
    let arg = command.args()[index].as_str();
    if command.is_literal(index + 1) {
        return !arg.starts_with('-');
    }
    let first = arg.chars().next();
    let anchored = match first {
        Some('~') => arg.len() == 1 || arg.starts_with("~/"),
        Some(c) => c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | ':' | '@'),
        None => false,
    };
    anchored
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:@%+,=-*?[]^~{}".contains(c))
}

/// [`operand`], and the shell passes it as exactly one word.
fn single_operand(command: &EffectiveCommand, index: usize) -> bool {
    operand(command, index)
        && (command.is_literal(index + 1)
            || !command.args()[index].contains(['*', '?', '[', '{', '^']))
}

/// Skip `-C DIR` and `--no-pager`; the index of the git subcommand.
///
/// `-c`, `--git-dir`, `--work-tree`, `--exec-path` and the rest can run code
/// or move the repository. DIR must be one word: a second one would become
/// the subcommand, which may be an alias that runs a program.
fn git_subcommand(command: &EffectiveCommand) -> Option<usize> {
    let args = command.args();
    let mut index = 0;
    loop {
        if !command.is_literal(index + 1) {
            return None;
        }
        match args.get(index)?.as_str() {
            "-C" if index + 1 < args.len() && single_operand(command, index + 1) => index += 2,
            "--no-pager" => index += 1,
            arg if arg.starts_with('-') => return None,
            _ => return Some(index),
        }
    }
}

/// Long options that only select or format what a listed subcommand prints.
/// Left out on purpose: `--output` (writes a file), `--ext-diff`,
/// `--textconv`, `--filters`, `--upload-pack`, `--exec`,
/// `--open-files-in-pager` and `--show-signature` (run a program), and
/// everything that creates, moves or deletes a ref. git accepts a unique
/// prefix of an option, so an option matches only when spelled in full.
const GIT_LONG: &[&str] = &[
    "--abbrev",
    "--abbrev-commit",
    "--abbrev-ref",
    "--all",
    "--always",
    "--branch",
    "--branches",
    "--cached",
    "--cc",
    "--contains",
    "--count",
    "--date-order",
    "--decorate",
    "--exclude-standard",
    "--exit-code",
    "--first-parent",
    "--follow",
    "--full-index",
    "--full-tree",
    "--git-common-dir",
    "--git-dir",
    "--graph",
    "--heads",
    "--ignore-all-space",
    "--ignore-case",
    "--ignore-space-change",
    "--ignored",
    "--is-ancestor",
    "--is-inside-work-tree",
    "--left-right",
    "--line-number",
    "--list",
    "--long",
    "--match",
    "--max-count",
    "--merge-base",
    "--merged",
    "--merges",
    "--name-only",
    "--name-status",
    "--no-abbrev",
    "--no-color",
    "--no-decorate",
    "--no-ext-diff",
    "--no-merged",
    "--no-merges",
    "--no-patch",
    "--no-renames",
    "--no-textconv",
    "--numstat",
    "--oneline",
    "--others",
    "--patch",
    "--points-at",
    "--porcelain",
    "--quiet",
    "--raw",
    "--refs",
    "--remotes",
    "--reverse",
    "--shortstat",
    "--short",
    "--show-current",
    "--show-toplevel",
    "--staged",
    "--stage",
    "--stat",
    "--summary",
    "--symref",
    "--tags",
    "--topo-order",
    "--verbose",
    "--verify",
    "--word-diff",
];

/// The part before `=` of long options that take a value the same way.
const GIT_LONG_VALUE: &[&str] = &[
    "--abbrev",
    "--after",
    "--author",
    "--before",
    "--color",
    "--committer",
    "--contains",
    "--count",
    "--date",
    "--decorate",
    "--diff-filter",
    "--exclude",
    "--find-renames",
    "--format",
    "--grep",
    "--ignored",
    "--match",
    "--max-count",
    "--merged",
    "--no-merged",
    "--points-at",
    "--porcelain",
    "--pretty",
    "--short",
    "--since",
    "--skip",
    "--sort",
    "--stat",
    "--unified",
    "--until",
    "--untracked-files",
    "--word-diff",
];

/// Short options per subcommand, all of which take no value.
fn git_short(subcommand: &str) -> Option<&'static str> {
    Some(match subcommand {
        "status" => "sbzvu",
        "log" | "show" | "diff" | "stash" => "pswbzrtmciEFaqR",
        "ls-files" => "cdmosuztv",
        "ls-tree" => "rdtlz",
        "ls-remote" => "htq",
        "cat-file" => "tsep",
        "branch" => "arvlqi",
        "tag" => "li",
        "blame" => "wlsefnp",
        "grep" => "niIEGPFlLcwvhHoqpa",
        "shortlog" => "snec",
        "show-ref" => "dqs",
        "merge-base" => "a",
        "worktree" => "vz",
        "rev-parse" => "q",
        "describe" | "for-each-ref" | "name-rev" | "rev-list" => "",
        _ => return None,
    })
}

/// A short option whose value may be glued to it: `-n5`, `-5`, `-U3`,
/// `-S'text'`, `-L1,5:f`. The value may also be the next word, which is then
/// checked as an operand.
fn git_short_with_value(subcommand: &str, arg: &str) -> bool {
    let rest = &arg[1..];
    let count = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    let history = matches!(subcommand, "log" | "show" | "diff" | "rev-list" | "stash");
    history && !rest.is_empty() && count(rest)
        || (history || matches!(subcommand, "tag" | "describe"))
            && rest.strip_prefix('n').is_some_and(count)
        || history && rest.strip_prefix(['U', 'M']).is_some_and(count)
        || history && rest.starts_with(['S', 'G'])
        || matches!(subcommand, "log" | "blame") && rest.starts_with('L')
        || subcommand == "grep"
            && (rest == "e" || rest.strip_prefix(['A', 'B', 'C', 'm']).is_some_and(count))
}

/// Whether an option takes the next word as its value, whatever that is:
/// `git grep -e -- -Ox` searches for `--` and still reads `-Ox` as an option.
fn git_takes_next(subcommand: &str, arg: &str) -> bool {
    matches!(
        arg,
        "--match" | "--contains" | "--merged" | "--no-merged" | "--points-at" | "--max-count"
    ) || arg.len() == 2
        && git_short_with_value(subcommand, arg)
        && !arg.ends_with(|c: char| c == 'M' || c.is_ascii_digit())
}

/// `--grep='a*b'` or `-S'a*b'`: argv keeps the quote marks of a value glued
/// to its option, so the word is not reported literal. The caller has a
/// literal subcommand, so the source is plain and the word ends where the
/// closing quote does.
fn quoted_value(subcommand: &str, arg: &str) -> bool {
    let value = match arg.split_once('=') {
        Some((name, value)) if GIT_LONG_VALUE.contains(&name) => value,
        _ if git_short_with_value(subcommand, arg) => &arg[2..],
        _ => return false,
    };
    let quoted_by = |quote: char| {
        value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
    };
    match (quoted_by('\''), quoted_by('"')) {
        (Some(text), _) => !text.contains('\''),
        (_, Some(text)) => !text.contains(['"', '$', '`', '\\']),
        _ => false,
    }
}

/// A git command that prints and writes no file.
pub(crate) fn git_reads(command: &EffectiveCommand) -> bool {
    let Some(start) = git_subcommand(command) else {
        return false;
    };
    let args = command.args();
    let subcommand = args[start].as_str();
    let Some(short) = git_short(subcommand) else {
        return false;
    };
    // `git worktree list`, `git stash list|show`: only right after the
    // subcommand. `git stash -- list f` stashes the files `list` and `f`.
    let action = args
        .get(start + 1)
        .filter(|_| command.is_literal(start + 2))
        .map(String::as_str);
    let mut lists = match subcommand {
        "branch" | "tag" => false,
        "worktree" => action == Some("list"),
        "stash" => matches!(action, Some("list" | "show")),
        _ => true,
    };
    let mut operands = 0;
    let mut options = true;
    for (index, arg) in args.iter().enumerate().skip(start + 1) {
        if options && arg.starts_with('-') && arg.len() > 1 {
            if !command.is_literal(index + 1) && !quoted_value(subcommand, arg) {
                return false;
            }
            if index > start + 1 && git_takes_next(subcommand, &args[index - 1]) {
                return false;
            }
            if arg == "--" {
                options = false;
                continue;
            }
            lists |= matches!(subcommand, "branch" | "tag")
                && matches!(
                    arg.split('=').next(),
                    Some("--list" | "--contains" | "--merged" | "--no-merged" | "--points-at")
                );
            let listed = if arg.starts_with("--") {
                match arg.split_once('=') {
                    Some((name, _)) => GIT_LONG_VALUE.contains(&name),
                    None => GIT_LONG.contains(&arg.as_str()),
                }
            } else {
                let cluster = arg[1..].chars().all(|c| short.contains(c));
                lists |= cluster && matches!(subcommand, "branch" | "tag") && arg.contains('l');
                cluster || git_short_with_value(subcommand, arg)
            };
            if !listed {
                return false;
            }
            continue;
        }
        // After `--` a literal word may start with a dash.
        if !operand(command, index) && (options || !command.is_literal(index + 1)) {
            return false;
        }
        // `ext::sh -c ...` names a program as the remote.
        if subcommand == "ls-remote" && arg.contains("::") {
            return false;
        }
        operands += 1;
    }
    // `git tag NAME` and `git branch NAME` create a ref; without an operand
    // they list.
    lists || operands == 0 && matches!(subcommand, "branch" | "tag")
}

/// Whether argument `index` is the message of a `git commit`.
pub(crate) fn commit_message(command: &EffectiveCommand, index: usize) -> bool {
    let args = command.args();
    let Some(start) = git_subcommand(command) else {
        return false;
    };
    args[start] == "commit"
        && index > start + 1
        && command.is_literal(index + 1)
        && command.is_literal(index)
        && (args[index - 1] == "--message"
            || args[index - 1]
                .strip_prefix('-')
                .and_then(|flags| flags.strip_suffix('m'))
                .is_some_and(|flags| flags.chars().all(|c| "aqsvn".contains(c))))
}

/// A sed command whose script writes no file and runs no program.
pub(crate) struct SedForm {
    /// The files are edited in place.
    pub(crate) in_place: bool,
    /// Which arguments are scripts, not paths.
    pub(crate) scripts: Vec<usize>,
}

/// Model a sed command, or `None` when a word or a script is not known.
pub(crate) fn sed_form(command: &EffectiveCommand) -> Option<SedForm> {
    let args = command.args();
    let literal = |index: usize| command.is_literal(index + 1);
    let script = |index: usize| {
        let known = index < args.len() && literal(index) && harmless_sed_script(&args[index]);
        known.then_some(index)
    };
    let mut form = SedForm {
        in_place: false,
        scripts: Vec::new(),
    };
    let mut positional = Vec::new();
    let mut options = true;
    // BSD sed reads the first operand as the suffix, the next as the script.
    let mut script_is_suffix = false;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if !options || !arg.starts_with('-') || arg == "-" {
            positional.push(index);
        } else if !positional.is_empty() {
            // GNU sed still reads an option here. BSD sed does not, so the
            // first operand is its script even when `-e` follows.
            return None;
        } else if !literal(index) {
            return None;
        } else if arg == "--" {
            options = false;
        } else if let Some(long) = arg.strip_prefix("--") {
            match long {
                "quiet" | "silent" | "regexp-extended" | "separate" | "unbuffered" => {}
                "in-place" => form.in_place = true,
                _ => return None,
            }
        } else {
            for (offset, flag) in arg.char_indices().skip(1) {
                let rest = &arg[offset + 1..];
                match flag {
                    'n' | 'E' | 'r' | 'u' | 's' => {}
                    'e' if rest.is_empty() => {
                        index += 1;
                        form.scripts.push(script(index)?);
                    }
                    'i' => {
                        form.in_place = true;
                        // The copy gets the suffix: `-i.toml` writes
                        // `settings.toml` when it edits `settings`.
                        if !matches!(rest, "" | ".bak" | ".orig" | ".old" | ".tmp") {
                            return None;
                        }
                        // BSD sed takes the suffix as the next word, also
                        // when that word is meant to be the script.
                        if rest.is_empty() {
                            if args.get(index + 1).is_some_and(String::is_empty)
                                && literal(index + 1)
                            {
                                index += 1;
                            } else {
                                script_is_suffix = args
                                    .get(index + 1)
                                    .is_some_and(|next| !next.starts_with('-'));
                            }
                        }
                        break;
                    }
                    _ => return None,
                }
            }
        }
        index += 1;
    }
    if form.scripts.is_empty() {
        if positional.is_empty() {
            return None;
        }
        form.scripts.push(script(positional.remove(0))?);
    }
    // A plain path, which no sed reads as `w FILE`, `1wFILE` or `/x/wFILE`.
    let path = |word: &str| {
        let after_line = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let writes = after_line.starts_with('w')
            || word.contains("w/")
            || word.starts_with('/') && word.contains("/w");
        let plain = |c: char| c.is_ascii_alphanumeric() || "_./-+@%=".contains(c);
        !writes && word.chars().all(plain)
    };
    if script_is_suffix && !positional.iter().all(|&index| path(&args[index])) {
        return None;
    }
    let files_known = positional
        .iter()
        .all(|&index| operand(command, index) || args[index] == "-" || !options && literal(index));
    files_known.then_some(form)
}

/// Whether a sed script only selects, prints and substitutes.
///
/// `w`, `W`, `r`, `R`, `e` and the `w` and `e` flags of `s` touch files or
/// run programs. Text commands (`a`, `i`, `c`), labels and comments are not
/// modelled. A script this cannot follow to its end is not harmless.
fn harmless_sed_script(script: &str) -> bool {
    let mut rest = script.as_bytes();
    loop {
        while let [b' ' | b'\n' | b';' | b'{' | b'}', tail @ ..] = rest {
            rest = tail;
        }
        if rest.is_empty() {
            return true;
        }
        match sed_command(rest) {
            Some(tail) => rest = tail,
            None => return false,
        }
    }
}

fn blanks(mut text: &[u8]) -> &[u8] {
    while let [b' ', tail @ ..] = text {
        text = tail;
    }
    text
}

fn digits(mut text: &[u8]) -> &[u8] {
    while let [b'0'..=b'9', tail @ ..] = text {
        text = tail;
    }
    text
}

/// One command with its addresses; what follows it.
fn sed_command(text: &[u8]) -> Option<&[u8]> {
    let mut text = match sed_address(text) {
        Some(after) => {
            let after = blanks(after?);
            match after {
                [b',', tail @ ..] => {
                    let tail = blanks(tail);
                    match tail {
                        [b'+' | b'~', count @ ..] if digits(count).len() < count.len() => {
                            digits(count)
                        }
                        _ => sed_address(tail)??,
                    }
                }
                _ => after,
            }
        }
        None => text,
    };
    text = blanks(text);
    if let [b'!', tail @ ..] = text {
        text = blanks(tail);
    }
    let (&name, tail) = text.split_first()?;
    let after = match name {
        b'{' => return Some(tail),
        b'p' | b'P' | b'd' | b'D' | b'=' | b'n' | b'N' | b'g' | b'G' | b'h' | b'H' | b'x' => tail,
        b'q' | b'Q' | b'l' => digits(blanks(tail)),
        b's' | b'y' => {
            let (&delimiter, tail) = tail.split_first()?;
            if !delimiter.is_ascii_punctuation() || delimiter == b'\\' {
                return None;
            }
            let tail = delimited(tail, delimiter, name == b's')?;
            let mut tail = delimited(tail, delimiter, false)?;
            if name == b's' {
                while let [b'g' | b'p' | b'i' | b'I' | b'0'..=b'9', more @ ..] = tail {
                    tail = more;
                }
            }
            tail
        }
        _ => return None,
    };
    let after = blanks(after);
    matches!(after, [] | [b';' | b'\n' | b'}', ..]).then_some(after)
}

/// An address at the start of `text`: `None` when there is none, `Some(None)`
/// when it does not end, else what follows it.
#[allow(clippy::option_option)]
fn sed_address(text: &[u8]) -> Option<Option<&[u8]>> {
    match text {
        [b'0'..=b'9', ..] => Some(Some(match digits(text) {
            [b'~', step @ ..] => digits(step),
            after => after,
        })),
        [b'$', tail @ ..] => Some(Some(tail)),
        [b'/', tail @ ..] => Some(delimited(tail, b'/', true).map(|after| match after {
            [b'I', more @ ..] => more,
            _ => after,
        })),
        _ => None,
    }
}

/// Skip to the character after the closing delimiter.
///
/// sed versions disagree on a delimiter or a backslash inside `[...]`, so a
/// regular expression that holds one there does not end.
fn delimited(text: &[u8], delimiter: u8, regex: bool) -> Option<&[u8]> {
    let mut index = 0;
    while index < text.len() {
        match text[index] {
            b'\n' => return None,
            b'\\' => {
                if matches!(text.get(index + 1), None | Some(b'\n')) {
                    return None;
                }
                index += 1;
            }
            byte if byte == delimiter => return Some(&text[index + 1..]),
            b'[' if regex => index = bracket_end(text, index, delimiter)?,
            _ => {}
        }
        index += 1;
    }
    None
}

/// The index of the `]` that closes the bracket expression at `start`.
fn bracket_end(text: &[u8], start: usize, delimiter: u8) -> Option<usize> {
    let mut index = start + 1;
    if text.get(index) == Some(&b'^') {
        index += 1;
    }
    let first = index;
    while index < text.len() {
        match text[index] {
            b']' if index > first => return Some(index),
            b'\\' | b'\n' => return None,
            byte if byte == delimiter => return None,
            // `[:space:]`, `[.x.]`, `[=x=]` hold a `]` of their own.
            b'[' => {
                if let Some(&kind @ (b':' | b'.' | b'=')) = text.get(index + 1) {
                    let inner = &text[index + 2..];
                    let close = inner.windows(2).position(|pair| pair == [kind, b']'])?;
                    if inner[..close].contains(&delimiter) || inner[..close].contains(&b'\n') {
                        return None;
                    }
                    index += close + 3;
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sed_scripts_that_only_print_and_substitute_are_harmless() {
        for script in [
            "1,80p",
            "$p",
            "1p;5,$p",
            "1,/^end$/p",
            "/a/,/b/p",
            "/a/,+3p",
            "0~2d",
            "/x/!d",
            "/x/{s/a/b/;p}",
            "s/a*/b/",
            "s/a*/b/gp",
            "s|a/b|c|g",
            "s/[[:space:]]*$//",
            "s/[]a]/x/2",
            "s/a\\/b/c/",
            "y/abc/xyz/",
            "3q",
            "/heading \"x\"/,$p",
            "",
        ] {
            assert!(harmless_sed_script(script), "{script}");
        }
    }

    #[test]
    fn sed_scripts_that_write_run_or_confuse_are_not_harmless() {
        for script in [
            "w /tmp/x",
            "1w/tmp/x",
            "1,5W x",
            "/a/w x",
            "r x",
            "R x",
            "e",
            "1e rm x",
            "p;w x",
            "p\nw x",
            "/x/{p;w x\n}",
            "s/a/b/w x",
            "s/a/b/gw x",
            "s/a/b/e",
            "s/a/b/ge",
            "s/a/b/m",
            "s/a/b",
            "s/[/]/x/w y",
            "s/[\\/]/x/",
            "s/[[:space:]/]/x/",
            "s\\a\\b\\",
            "sxaxbx",
            "\\,a,w x",
            "a text",
            "i\\\ntext",
            "b end",
            ": end",
            "# c",
            "p x",
            "pw x",
            "1,w x",
            "/open",
        ] {
            assert!(!harmless_sed_script(script), "{script}");
        }
    }
}
