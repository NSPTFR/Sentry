//! Checks on the QML sources: rules that a page or dialog added later must
//! follow too, and that nothing else enforces (QML is not compiled here, and
//! the self-test only loads it).

use std::path::{Path, PathBuf};

/// Every QML file of the application: (path relative to `qml/`, text).
fn sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "qml") {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("qml");
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.sort();
    assert!(files.len() > 20, "QML sources not found under {}", root.display());
    files
        .into_iter()
        .map(|p| {
            let name = p.strip_prefix(&root).unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(&p).unwrap())
        })
        .collect()
}

/// The code of a line: without its `//` comment (roughly: a `//` inside a
/// string, as in a URL, ends the line too, which only hides text from the
/// checks below).
fn code(line: &str) -> &str {
    line.split("//").next().unwrap_or("").trim()
}

/// (file, line number, code) of every line whose code satisfies `wanted`.
fn lines_with(wanted: impl Fn(&str) -> bool) -> Vec<String> {
    let mut found = Vec::new();
    for (file, text) in sources() {
        for (n, line) in text.lines().enumerate() {
            if wanted(code(line)) {
                found.push(format!("{file}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    found
}

/// The element opened by `line` (`QQC2.Label {`, `contentItem: Text {`...).
fn element(line: &str) -> Option<&str> {
    let head = line.strip_suffix('{')?.trim();
    let name = head.rsplit([' ', ':']).next()?;
    name.starts_with(|c: char| c.is_ascii_uppercase()).then_some(name)
}

/// Text that comes from a process, a daemon or the database is shown as it
/// is: a label guessing its format would render a tag in a path, a command
/// line or a host name as markup, remote images included. Hence the Plain*
/// components; a label of another kind states its format (and why).
#[test]
fn labels_state_their_text_format() {
    const GUESSING: &[&str] = &[
        "QQC2.Label",
        "Kirigami.Heading",
        "Kirigami.SelectableLabel",
        "Text",
        "QQC2.Text",
    ];
    let mut bare = Vec::new();
    let mut seen = 0;
    for (file, text) in sources() {
        let lines: Vec<&str> = text.lines().map(code).collect();
        for (n, line) in lines.iter().enumerate() {
            if !element(line).is_some_and(|e| GUESSING.contains(&e)) {
                continue;
            }
            seen += 1;
            // the element's own properties: up to its closing brace
            let mut depth = 0i32;
            let mut stated = false;
            for inner in &lines[n..] {
                if depth == 1 && inner.starts_with("textFormat:") {
                    stated = true;
                }
                depth += inner.matches('{').count() as i32 - inner.matches('}').count() as i32;
                if depth <= 0 {
                    break;
                }
            }
            if !stated {
                bare.push(format!("{file}:{}: {line}", n + 1));
            }
        }
    }
    // (the three Plain* components at least)
    assert!(seen >= 3, "{seen} labels found: the check no longer reads the sources");
    assert!(
        bare.is_empty(),
        "labels without a text format (use PlainLabel, PlainHeading or PlainSelectableLabel):\n{}",
        bare.join("\n")
    );
}

/// The Plasma style (qqc2-desktop-style, not installed in CI) draws the text
/// of a button itself, in its background. A button that shows its text in a
/// content item of its own would show it twice there, one copy over the
/// other: such a button has no `text` (its content item takes the title
/// from another property), unless it replaces the background too. `display:
/// IconOnly` is not enough: a tool button without icon gets its text drawn
/// all the same.
#[test]
fn buttons_with_their_own_content_have_no_text() {
    // (the controls whose background draws the text in that style)
    const BUTTONS: &[&str] = &["QQC2.Button", "QQC2.ToolButton", "QQC2.DelayButton", "QQC2.TabButton"];
    let mut twice = Vec::new();
    let mut seen = 0;
    for (file, text) in sources() {
        let lines: Vec<&str> = text.lines().map(code).collect();
        for (n, line) in lines.iter().enumerate() {
            if !element(line).is_some_and(|e| BUTTONS.contains(&e)) {
                continue;
            }
            // the button's own properties: up to its closing brace
            let (mut depth, mut content, mut background, mut has_text) = (0i32, false, false, false);
            for inner in &lines[n..] {
                if depth == 1 {
                    content |= inner.starts_with("contentItem:");
                    background |= inner.starts_with("background:");
                    has_text |= inner.starts_with("text:");
                }
                depth += inner.matches('{').count() as i32 - inner.matches('}').count() as i32;
                if depth <= 0 {
                    break;
                }
            }
            if content {
                seen += 1;
                if has_text && !background {
                    twice.push(format!("{file}:{}: {line}", n + 1));
                }
            }
        }
    }
    // (the column titles of the events and sockets pages at least)
    assert!(
        seen >= 2,
        "{seen} such buttons found: the check no longer reads the sources"
    );
    assert!(
        twice.is_empty(),
        "buttons whose text the Plasma style would draw under their content item \
         (give the title to the content item through another property than `text`):\n{}",
        twice.join("\n")
    );
}

/// A passive notification is rich text for Kirigami: every one goes through
/// the window's notify(), which shows its text as it is.
#[test]
fn notifications_go_through_notify() {
    let direct = lines_with(|l| l.contains("showPassiveNotification("));
    assert_eq!(direct.len(), 1, "{direct:#?}");
    assert!(
        direct[0].starts_with("Main.qml:") && direct[0].contains("Format.plain(text)"),
        "{direct:#?}"
    );
}

/// Counting and deleting events are background jobs of the core (a big
/// database takes seconds): a synchronous call would get `{pending}`, not
/// the count.
#[test]
fn event_deletions_are_requests() {
    let sync = lines_with(|l| {
        ["events.summary", "events.delete", "events.clear"]
            .iter()
            .any(|m| l.contains(&format!("Api.call(\"{m}\"")))
    });
    assert!(sync.is_empty(), "{sync:#?}");
    for method in ["events.summary", "events.delete", "events.clear"] {
        let requests = lines_with(|l| l.contains(&format!("Api.request(\"{method}\"")));
        assert!(!requests.is_empty(), "{method} is not requested anywhere");
    }
}

/// The prompt window appears by itself, under the pointer and over what the
/// user was doing: its buttons go through userAnswer() (which ignores input
/// right after a prompt appeared) and its combo boxes ignore the wheel.
#[test]
fn prompt_window_ignores_stray_input() {
    let (_, prompt) = sources()
        .into_iter()
        .find(|(f, _)| f == "dialogs/PromptWindow.qml")
        .unwrap();
    let lines: Vec<&str> = prompt.lines().map(code).collect();
    let combos = lines.iter().filter(|l| element(l) == Some("QQC2.ComboBox")).count();
    let wheel_off = lines.iter().filter(|l| **l == "wheelEnabled: false").count();
    assert!(combos >= 3, "{combos} combo boxes");
    assert_eq!(wheel_off, combos, "combo boxes that ignore the wheel");
    let answers: Vec<&&str> = lines.iter().filter(|l| l.starts_with("onClicked: win.")).collect();
    let direct: Vec<&&&str> = answers.iter().filter(|l| l.contains("answerWith(")).collect();
    assert!(direct.is_empty(), "{direct:#?}");
    let guarded = answers.iter().filter(|l| l.contains("win.userAnswer(")).count();
    assert_eq!(guarded, 3, "answer buttons");
}

/// A rule condition holds what was typed: an editable combo box completes
/// it with the first preset that starts the same (192.168.1.1 became
/// 192.168.1.105), so the presets are a menu beside a plain field.
#[test]
fn rule_values_are_not_completed() {
    let (_, row) = sources()
        .into_iter()
        .find(|(f, _)| f == "components/RulesConditionRow.qml")
        .unwrap();
    let lines: Vec<&str> = row.lines().map(code).collect();
    assert!(!lines.contains(&"editable: true"), "an editable combo box is back");
    assert!(lines.iter().any(|l| l.starts_with("QQC2.Menu {")), "no menu of presets");
}

/// Tagged templates (String.raw`...`) failed in bindings with Qt 6.10
/// ("Value is undefined and could not be converted to an object", once a
/// crash): plain string literals instead.
#[test]
fn no_tagged_templates() {
    let tagged = lines_with(|l| l.contains("String.raw`"));
    assert!(tagged.is_empty(), "{tagged:#?}");
}
