//! Typed text stays out of the run's printed log.
//!
//! The client prints its session log when a run ends (confirmations, brain
//! errors), and that output is often kept: a redirect, a terminal's
//! scrollback. A confirmation's summary is the line it asks about, so a
//! `type "..."` line would print the value the user said yes to. Here the
//! text of every type line becomes its length: `type [typed 7 chars]`.
//! The command itself still carries the text to the OS backend.

const QUOTES: [(char, char); 5] = [('"', '"'), ('\'', '\''), ('“', '”'), ('‘', '’'), ('`', '`')];

/// `s` with the text of each `type "..."`, `type #N "..."` and `write "..."`
/// replaced by its length, to the closing quote on that line or, without
/// one, to the end of the line.
pub fn without_typed_text(s: &str) -> String {
    s.split_inclusive('\n').map(line).collect()
}

fn line(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        if let Some((verb_end, open)) = type_start(&chars, i) {
            let body_end = chars.len() - usize::from(chars.last() == Some(&'\n'));
            let quoted = QUOTES.iter().any(|q| q.0 == chars[open] || q.1 == chars[open]);
            // Unquoted (`type hunter2`): the value is the rest of the line.
            let start = if quoted { open + 1 } else { open };
            let close = QUOTES.iter().find(|q| q.0 == chars[open]).map_or(chars[open], |q| q.1);
            let end = quoted
                .then(|| (start..body_end).rev().find(|&j| chars[j] == close))
                .flatten();
            let (value_end, tail) = match end {
                Some(e) => (e, e + 1),
                None => (body_end, body_end),
            };
            let n = value_end - start;
            out.extend(&chars[i..verb_end]);
            out.push_str(&format!(" [typed {n} char{}]", if n == 1 { "" } else { "s" }));
            out.extend(&chars[tail..]);
            return out;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// At `i`, a `type` or `write` word, an optional `#N`, a space or a colon,
/// then a quote: (where the verb and its `#N` end, where the quote is).
fn type_start(c: &[char], i: usize) -> Option<(usize, usize)> {
    if i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_') {
        return None;
    }
    let word = ["type", "write"].into_iter().find(|w| {
        let n = w.len();
        i + n <= c.len() && c[i..i + n].iter().collect::<String>().eq_ignore_ascii_case(w)
    })?;
    let mut j = i + word.len();
    if j < c.len() && (c[j].is_alphanumeric() || c[j] == '_') {
        return None;
    }
    let mut verb_end = j;
    // An element id: type #3 "..."
    let mut k = j;
    while k < c.len() && c[k].is_whitespace() {
        k += 1;
    }
    if k < c.len() && c[k] == '#' {
        let mut d = k + 1;
        while d < c.len() && c[d].is_whitespace() {
            d += 1;
        }
        let start = d;
        while d < c.len() && c[d].is_ascii_digit() {
            d += 1;
        }
        if d > start {
            verb_end = d;
            j = d;
        }
    }
    // A space or a colon, so a JSON key ("type": "x") is left alone.
    let mut k = j;
    let mut sep = false;
    while k < c.len() && c[k].is_whitespace() && c[k] != '\n' {
        k += 1;
        sep = true;
    }
    if k < c.len() && c[k] == ':' {
        k += 1;
        sep = true;
        while k < c.len() && c[k].is_whitespace() && c[k] != '\n' {
            k += 1;
        }
    }
    if !sep || k >= c.len() || c[k] == '\n' {
        return None;
    }
    if QUOTES.iter().any(|q| q.0 == c[k] || q.1 == c[k]) {
        return Some((verb_end, k));
    }
    // Unquoted, as the parser also takes it (`type hunter2`, `type: hunter2`):
    // lowercase like a command, where a command line stands, never a value
    // already shown as its length.
    let lowercase = c[i..i + word.len()].iter().collect::<String>() == word;
    (lowercase && c[k] != '[' && at_command(c, i)).then_some((verb_end, k))
}

/// The start of a line (after spaces and bullets) or right after ": ".
fn at_command(c: &[char], i: usize) -> bool {
    let mut j = i;
    while j > 0 && matches!(c[j - 1], ' ' | '\t' | '-' | '*' | '>' | '`') {
        j -= 1;
    }
    j == 0 || c[j - 1] == '\n' || (i >= 2 && c[i - 2] == ':' && c[i - 1] == ' ')
}

#[cfg(test)]
mod tests {
    use super::without_typed_text as w;

    #[test]
    fn type_lines_keep_only_their_length() {
        assert_eq!(
            w("confirm true: type \"hunter2\" (password field)"),
            "confirm true: type [typed 7 chars] (password field)"
        );
        assert_eq!(w("type #4 \"4111 1111 1111 1111\""), "type #4 [typed 19 chars]");
        assert_eq!(w("write: “ok”"), "write [typed 2 chars]");
        // Unquoted, as the parser takes it.
        assert_eq!(w("confirm true: type hunter2x"), "confirm true: type [typed 8 chars]");
        assert_eq!(w("type: hunter2x"), "type [typed 8 chars]");
        assert_eq!(w("type #3 hunter2x\nnext"), "type #3 [typed 8 chars]\nnext");
        assert_eq!(w("- type hunter2x"), "- type [typed 8 chars]");
        assert_eq!(
            w("brain error x: type 'unterminated"),
            "brain error x: type [typed 12 chars]"
        );
        assert_eq!(w("type \"a\"\npress return\n"), "type [typed 1 char]\npress return\n");
    }

    #[test]
    fn other_text_is_left_alone() {
        for s in [
            "press #2 (button \"Send\")",
            "{\"type\": \"object\"}",
            "prototype \"x\"",
            "typed \"x\"",
            "brain error x: the type of the field is unknown",
            "Type the query into the box",
            "type [typed 7 chars]",
            "",
        ] {
            assert_eq!(w(s), s);
        }
    }
}
