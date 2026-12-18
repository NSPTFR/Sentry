//! The catalogues of `i18n/` against the sources: every text of the QML
//! (`qsTr`) and of the Rust side (`tr!`, `trn!`) is translated, with the
//! same placeholders, and the catalogues hold no other text. A text added or
//! changed in the sources fails here until the catalogues have it.

use super::catalog::{self, State};
use super::fill;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A translatable text, as `QTranslator` looks it up.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Text {
    context: String,
    source: String,
    comment: String,
    numerus: bool,
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn files(dir: &Path, extension: &str, skip: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path == skip {
            continue;
        }
        if path.is_dir() {
            files(&path, extension, skip, out);
        } else if path.extension().is_some_and(|e| e == extension) {
            out.push(path);
        }
    }
}

/// The string literal at the start of `s` ("…", or '…' in QML), unescaped,
/// and what follows it. None when `s` does not start with one.
fn literal(s: &str, rust: bool) -> Option<(String, &str)> {
    let quote = s.chars().next().filter(|&c| c == '"' || (c == '\'' && !rust))?;
    let mut out = String::new();
    let mut chars = s[1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c == quote => return Some((out, &s[1 + i + 1..])),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '0' => out.push('\0'),
                'u' => {
                    let rest = chars.as_str();
                    let (hex, len) = match rest.strip_prefix('{') {
                        Some(r) => (&r[..r.find('}')?], r.find('}')? + 2),
                        None => (rest.get(..4)?, 4),
                    };
                    out.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
                    for _ in 0..len {
                        chars.next();
                    }
                }
                // Rust: the line break and the next line's indentation
                // are left out; JavaScript: the line break.
                '\n' if rust => {
                    while chars.as_str().starts_with(char::is_whitespace) {
                        chars.next();
                    }
                }
                '\n' => {}
                c => out.push(c),
            },
            c => out.push(c),
        }
    }
    None
}

/// The texts of `code` passed to the calls named in `calls`: `qsTr(text,
/// comment, n)` (the comment and the count optional) in QML; `tr!(text,
/// args…)` and `trn!(text, n, args…)` in Rust. A call whose text is not a
/// literal is an error: the catalogue cannot have it.
fn extract(code: &str, file: &Path, rust: bool, texts: &mut Vec<Text>, errors: &mut Vec<String>) {
    let context = file.file_stem().unwrap().to_str().unwrap();
    let calls: &[&str] = if rust { &["tr!(", "trn!("] } else { &["qsTr("] };
    for (number, line) in code.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('*') {
            continue;
        }
        let mut search = 0;
        while let Some((at, call)) = calls
            .iter()
            .filter_map(|c| line[search..].find(c).map(|i| (search + i, *c)))
            .min()
        {
            search = at + call.len();
            if line[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                continue;
            }
            // The rest of the file from the call's argument: a text may go
            // on over the next lines.
            let offset = line.as_ptr() as usize - code.as_ptr() as usize + search;
            let args = code[offset..].trim_start();
            let Some((source, rest)) = literal(args, rust) else {
                errors.push(format!(
                    "{}:{}: {call}…) without a text literal",
                    file.display(),
                    number + 1
                ));
                continue;
            };
            let rest = rest.trim_start();
            let (comment, numerus) = if rust {
                (String::new(), call == "trn!(")
            } else {
                match rest.strip_prefix(',').map(|r| literal(r.trim_start(), false)) {
                    Some(Some((comment, after))) => (comment, after.trim_start().starts_with(',')),
                    _ => (String::new(), false),
                }
            };
            texts.push(Text {
                context: context.to_string(),
                source,
                comment,
                numerus,
            });
        }
    }
}

/// Every text of the sources.
fn source_texts(errors: &mut Vec<String>) -> Vec<Text> {
    let dir = crate_dir();
    let mut texts = Vec::new();
    for (sub, extension, rust) in [("qml", "qml", false), ("src", "rs", true)] {
        let mut paths = Vec::new();
        files(&dir.join(sub), extension, &dir.join("src/i18n"), &mut paths);
        for path in paths {
            let code = std::fs::read_to_string(&path).unwrap();
            extract(&code, &path, rust, &mut texts, errors);
        }
    }
    texts.sort();
    texts.dedup();
    texts
}

fn placeholders(s: &str) -> Vec<&str> {
    // (ASCII bytes: the slices are on character boundaries)
    let mut found: Vec<&str> = s
        .as_bytes()
        .windows(2)
        .enumerate()
        .filter(|(_, w)| w[0] == b'%' && (b'1'..=b'9').contains(&w[1]))
        .map(|(i, _)| &s[i..i + 2])
        .collect();
    found.sort_unstable();
    found
}

/// The keyboard mnemonics: `&` before a letter.
fn mnemonics(s: &str) -> usize {
    s.match_indices('&')
        .filter(|(i, _)| s[i + 1..].starts_with(char::is_alphanumeric))
        .count()
}

fn tags(s: &str) -> Vec<&str> {
    s.match_indices('<')
        .filter_map(|(i, _)| s[i..].find('>').map(|j| &s[i..i + j + 1]))
        .filter(|t| t[1..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '/'))
        .collect()
}

/// What is wrong with the translation of `text`.
fn check_translation(text: &Text, translations: &[String], forms: usize) -> Vec<String> {
    let mut problems = Vec::new();
    let expected = if text.numerus { forms } else { 1 };
    if translations.len() != expected {
        problems.push(format!("{} translation(s), {expected} expected", translations.len()));
        return problems;
    }
    for (i, t) in translations.iter().enumerate() {
        let form = if text.numerus {
            format!("form {i}: ")
        } else {
            String::new()
        };
        if t.trim().is_empty() {
            problems.push(format!("{form}empty"));
            continue;
        }
        if placeholders(t) != placeholders(&text.source) {
            problems.push(format!(
                "{form}placeholders {:?}, the source has {:?}",
                placeholders(t),
                placeholders(&text.source)
            ));
        }
        // The singular may say "one" instead of %n; the last form not.
        if text.source.contains("%n") && i + 1 == translations.len() && !t.contains("%n") {
            problems.push(format!("{form}%n missing"));
        }
        if mnemonics(t) != mnemonics(&text.source) {
            problems.push(format!("{form}the keyboard mnemonic (&) differs"));
        }
        if tags(t) != tags(&text.source) {
            problems.push(format!(
                "{form}markup {:?}, the source has {:?}",
                tags(t),
                tags(&text.source)
            ));
        }
        if t.starts_with(char::is_whitespace) != text.source.starts_with(char::is_whitespace)
            || t.ends_with(char::is_whitespace) != text.source.ends_with(char::is_whitespace)
        {
            problems.push(format!("{form}spaces at its ends differ from the source's"));
        }
    }
    problems
}

#[test]
fn catalogues_translate_every_text() {
    let mut errors = Vec::new();
    let texts = source_texts(&mut errors);
    assert!(texts.len() > 1000, "only {} texts found in the sources", texts.len());
    let mut catalogues = Vec::new();
    files(&crate_dir().join("i18n"), "ts", Path::new(""), &mut catalogues);
    assert!(!catalogues.is_empty(), "no catalogue in i18n/");
    for path in catalogues {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let parsed = catalog::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let rules = catalog::numerus_rules(&parsed.language).unwrap_or_default();
        // One form per rule (rules apart by 0xff), and the last for the rest.
        let forms = rules.iter().filter(|&&b| b == 0xff).count() + 2;
        let mut by_key = BTreeMap::new();
        for m in parsed.messages.iter().filter(|m| m.state != State::Obsolete) {
            if by_key.insert((&m.context, &m.source, &m.comment), m).is_some() {
                errors.push(format!("{name}: {}: {:?} twice", m.context, m.source));
            }
        }
        for text in &texts {
            let Some(m) = by_key.remove(&(&text.context, &text.source, &text.comment)) else {
                errors.push(format!("{name}: {}: {:?} not translated", text.context, text.source));
                continue;
            };
            if m.state == State::Unfinished {
                errors.push(format!("{name}: {}: {:?} unfinished", text.context, text.source));
            }
            if m.numerus != text.numerus {
                errors.push(format!(
                    "{name}: {}: {:?}: numerus should be {}",
                    text.context, text.source, text.numerus
                ));
                continue;
            }
            for p in check_translation(text, &m.translations, forms) {
                errors.push(format!("{name}: {}: {:?}: {p}", text.context, text.source));
            }
        }
        for m in by_key.values() {
            errors.push(format!(
                "{name}: {}: {:?} is not in the sources: remove it, or mark it vanished",
                m.context, m.source
            ));
        }
    }
    assert!(errors.is_empty(), "{} problem(s):\n{}", errors.len(), errors.join("\n"));
}

#[test]
fn extracts_qml_and_rust_texts() {
    let mut texts = Vec::new();
    let mut errors = Vec::new();
    let qml = r#"
        text: qsTr("Rule \"%1\"").arg(name) + qsTr('it\'s')
        // text: qsTr("commented out")
        label: qsTr("Aa", "case-sensitive toggle")
        title: qsTr("%n rule(s)", "", count)
        other: myqsTr("not a call")
    "#;
    extract(
        qml,
        Path::new("qml/pages/RulesPage.qml"),
        false,
        &mut texts,
        &mut errors,
    );
    let rust = r#"
        let a = tr!("Quit");
        let b = trn!("%n node(s) connected, \
                      filtering connections", n);
        let c = tr!("Desktop notifications are not available: %1", e);
        let d = attr!("not a call");
        let e = tr!(format!("{x}"));
    "#;
    extract(rust, Path::new("src/integration.rs"), true, &mut texts, &mut errors);
    let got: Vec<_> = texts
        .iter()
        .map(|t| (t.context.as_str(), t.source.as_str(), t.comment.as_str(), t.numerus))
        .collect();
    assert_eq!(
        got,
        [
            ("RulesPage", "Rule \"%1\"", "", false),
            ("RulesPage", "it's", "", false),
            ("RulesPage", "Aa", "case-sensitive toggle", false),
            ("RulesPage", "%n rule(s)", "", true),
            ("integration", "Quit", "", false),
            ("integration", "%n node(s) connected, filtering connections", "", true),
            ("integration", "Desktop notifications are not available: %1", "", false),
        ]
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("src/integration.rs:7: tr!(…) without a text literal"),
        "{errors:?}"
    );
}

#[test]
fn fill_replaces_placeholders_once() {
    assert_eq!(fill("%1 → %2 (%1)", &["a%2", "b"]), "a%2 → b (a%2)");
    assert_eq!(fill("100%, %3", &["a"]), "100%, %3");
}

#[test]
fn without_a_catalogue_texts_stay_english() {
    // no init(): no catalogue is loaded in the tests
    assert_eq!(tr!("Quit"), "Quit");
    assert_eq!(
        trn!("%n node(s) connected, filtering connections", 1),
        "1 node connected, filtering connections"
    );
    assert_eq!(
        trn!("%n node(s) connected, filtering connections", 3),
        "3 nodes connected, filtering connections"
    );
    assert_eq!(
        tr!("Desktop notifications are not available: %1", "no bus"),
        "Desktop notifications are not available: no bus"
    );
}
