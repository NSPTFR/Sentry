//! Qt Linguist catalogues: the `.ts` files of `i18n/`, and the binary form
//! (`.qm`) that `QTranslator` loads, written as `lrelease` writes it.
//!
//! Used by the build script, which builds the catalogues into the program
//! (no Qt tool is needed to build it), and by the tests.

use std::collections::{BTreeMap, BTreeSet};

/// A text of a catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The QML file's name (`Main` for `Main.qml`), or the Rust file's.
    pub context: String,
    pub source: String,
    /// qsTr's disambiguation (its second argument), often empty.
    pub comment: String,
    /// A text with a count (`%n`): one translation per plural form.
    pub numerus: bool,
    pub translations: Vec<String>,
    pub state: State,
}

/// The `type` of a translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Finished,
    /// `unfinished`: still to be checked, or not translated yet.
    Unfinished,
    /// `obsolete` or `vanished`: the sources no longer have the text.
    Obsolete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    /// `TS`'s `language` attribute (`fr`).
    pub language: String,
    pub messages: Vec<Message>,
}

/// Reads a `.ts` file.
pub fn parse(xml: &str) -> Result<Catalog, String> {
    // A .ts file starts with `<!DOCTYPE TS>` (roxmltree never loads
    // external entities).
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(xml, options).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    if root.tag_name().name() != "TS" {
        return Err(format!("<TS> expected, not <{}>", root.tag_name().name()));
    }
    let mut messages = Vec::new();
    for context in root.children().filter(|n| n.has_tag_name("context")) {
        let name = child(context, "name").map(text).transpose()?.unwrap_or_default();
        for m in context.children().filter(|n| n.has_tag_name("message")) {
            let line = doc.text_pos_at(m.range().start).row;
            let source = child(m, "source").ok_or_else(|| format!("line {line}: a message without <source>"))?;
            let numerus = m.attribute("numerus") == Some("yes");
            let translation = child(m, "translation");
            let state = match translation.and_then(|t| t.attribute("type")) {
                None => State::Finished,
                Some("unfinished") => State::Unfinished,
                Some("obsolete" | "vanished") => State::Obsolete,
                Some(other) => return Err(format!("line {line}: unknown translation type {other:?}")),
            };
            let translations = match translation {
                None => Vec::new(),
                Some(t) if numerus => t
                    .children()
                    .filter(|n| n.has_tag_name("numerusform"))
                    .map(text)
                    .collect::<Result<_, _>>()?,
                Some(t) => vec![text(t)?],
            };
            messages.push(Message {
                context: name.clone(),
                source: text(source)?,
                comment: child(m, "comment").map(text).transpose()?.unwrap_or_default(),
                numerus,
                translations,
                state,
            });
        }
    }
    Ok(Catalog {
        language: root.attribute("language").unwrap_or_default().to_string(),
        messages,
    })
}

fn child<'a, 'i>(node: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    node.children().find(|n| n.has_tag_name(name))
}

/// An element's text. Qt Linguist's other markup inside a text (`<byte>`
/// for control characters, `<lengthvariant>`) is refused: nothing here
/// would read it right.
fn text(node: roxmltree::Node) -> Result<String, String> {
    let mut s = String::new();
    for n in node.children() {
        if let Some(t) = n.text().filter(|_| n.is_text()) {
            s.push_str(t);
        } else if n.is_element() {
            return Err(format!(
                "<{}> inside <{}> is not supported",
                n.tag_name().name(),
                node.tag_name().name()
            ));
        }
    }
    Ok(s)
}

/// The plural rules of a language, as `QTranslator` reads them: the forms'
/// conditions, in order (Qt's `numerus.cpp`). The number of forms is one
/// more than the number of rules.
pub fn numerus_rules(language: &str) -> Option<&'static [u8]> {
    const Q_EQ: u8 = 0x01;
    const Q_LEQ: u8 = 0x03;
    let mut parts = language.split(['_', '-']);
    match (parts.next().unwrap_or_default(), parts.next().unwrap_or_default()) {
        // form 0: n == 1, form 1: the rest (0 too)
        ("de" | "es" | "it" | "nl", _) | ("pt", "PT") => Some(&[Q_EQ, 1]),
        // form 0: n <= 1 (0 and 1), form 1: the rest. Portuguese is
        // Brazil's, but in Portugal's (pt_PT).
        ("fr" | "pt", _) => Some(&[Q_LEQ, 1]),
        _ => None,
    }
}

const MAGIC: [u8; 16] = [
    0x3c, 0xb8, 0x64, 0x18, 0xca, 0xef, 0x9c, 0x95, 0xcd, 0x21, 0x1c, 0xbf, 0x60, 0xa1, 0xbd, 0xdd,
];
// Sections.
const LANGUAGE: u8 = 0xa7;
const HASHES: u8 = 0x42;
const MESSAGES: u8 = 0x69;
const NUMERUS_RULES: u8 = 0x88;
// The tags of a message.
const TAG_END: u8 = 1;
const TAG_TRANSLATION: u8 = 3;
const TAG_SOURCE_TEXT: u8 = 6;
const TAG_CONTEXT: u8 = 7;
const TAG_COMMENT: u8 = 8;

/// The hash `QTranslator` looks a text up with (of its source and comment).
fn elf_hash(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in bytes {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    if h == 0 {
        1
    } else {
        h
    }
}

/// A QString in a QDataStream: its size in bytes, then UTF-16, big endian.
fn put_string(out: &mut Vec<u8>, s: &str) {
    let units: Vec<u16> = s.encode_utf16().collect();
    out.extend_from_slice(&(units.len() as u32 * 2).to_be_bytes());
    for u in units {
        out.extend_from_slice(&u.to_be_bytes());
    }
}

/// A QByteArray in a QDataStream: its size, then its bytes.
fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn put_section(out: &mut Vec<u8>, tag: u8, data: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// A text's (context, source, comment), in UTF-8.
type Key<'a> = (&'a [u8], &'a [u8], &'a [u8]);

/// The catalogue in Qt's binary form, byte for byte what `lrelease` (Qt 6,
/// default options) writes: the texts that have a translation (finished or
/// not), each with its source, context and comment; a comment that does not
/// tell a text from another of its context is left out, as `QTranslator`
/// also looks a text up without it.
pub fn to_qm(catalog: &Catalog) -> Result<Vec<u8>, String> {
    let rules = numerus_rules(&catalog.language);
    let live = || catalog.messages.iter().filter(|m| m.state != State::Obsolete);
    // (context, source) of the texts without a comment.
    let plain: BTreeSet<(&str, &str)> = live()
        .filter(|m| m.comment.is_empty())
        .map(|m| (m.context.as_str(), m.source.as_str()))
        .collect();
    // Sorted as lrelease's QMap: by context, source, then comment.
    let mut messages: BTreeMap<Key, &[String]> = BTreeMap::new();
    for m in live() {
        if m.translations.is_empty() || m.translations.iter().any(String::is_empty) {
            continue;
        }
        if m.numerus && rules.is_none() {
            return Err(format!(
                "no plural rules for language {:?}: add them to numerus_rules",
                catalog.language
            ));
        }
        let key = (m.context.as_bytes(), m.source.as_bytes(), m.comment.as_bytes());
        let keep_comment =
            m.comment.is_empty() || m.context.is_empty() || plain.contains(&(m.context.as_str(), m.source.as_str()));
        let stripped = (key.0, key.1, &b""[..]);
        if !keep_comment && !messages.contains_key(&stripped) {
            messages.insert(stripped, &m.translations);
        } else {
            messages.insert(key, &m.translations);
        }
    }
    let mut data = Vec::new();
    let mut hashes = Vec::new();
    for ((context, source, comment), translations) in &messages {
        hashes.push((elf_hash(&[*source, *comment].concat()), data.len() as u32));
        for t in translations.iter() {
            data.push(TAG_TRANSLATION);
            put_string(&mut data, t);
        }
        data.push(TAG_COMMENT);
        put_bytes(&mut data, comment);
        data.push(TAG_SOURCE_TEXT);
        put_bytes(&mut data, source);
        data.push(TAG_CONTEXT);
        put_bytes(&mut data, context);
        data.push(TAG_END);
    }
    hashes.sort_unstable();
    let mut out = MAGIC.to_vec();
    if !catalog.language.is_empty() {
        put_section(&mut out, LANGUAGE, catalog.language.as_bytes());
    }
    if !hashes.is_empty() {
        let table: Vec<u8> = hashes
            .iter()
            .flat_map(|(h, o)| h.to_be_bytes().into_iter().chain(o.to_be_bytes()))
            .collect();
        put_section(&mut out, HASHES, &table);
        put_section(&mut out, MESSAGES, &data);
    }
    if let Some(rules) = rules {
        put_section(&mut out, NUMERUS_RULES, rules);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A catalogue with what lrelease treats apart: a plural, a comment
    /// left out, an unfinished text without translation, a vanished one,
    /// and the same source in two contexts.
    const SAMPLE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE TS>
<TS version="2.1" language="fr_FR">
<context>
    <name>Main</name>
    <message>
        <source>Quit</source>
        <translation>Quitter</translation>
    </message>
    <message numerus="yes">
        <source>%n node(s) connected</source>
        <translation>
            <numerusform>%n nœud connecté</numerusform>
            <numerusform>%n nœuds connectés</numerusform>
        </translation>
    </message>
    <message>
        <source>Aa</source>
        <comment>case-sensitive toggle</comment>
        <translation>Aa</translation>
    </message>
    <message>
        <source>Open</source>
        <translation type="unfinished"></translation>
    </message>
    <message>
        <source>Gone</source>
        <translation type="vanished">Parti</translation>
    </message>
</context>
<context>
    <name>Tray</name>
    <message>
        <source>Quit</source>
        <translation>Quitter Sentry</translation>
    </message>
</context>
</TS>
"#;

    /// What `lrelease` (Qt 6.10.2) writes for SAMPLE.
    const SAMPLE_QM: &str = "\
        3cb86418caef9c95cd211cbf60a1bddda70000000566725f46524200000020000004710000007600\
        058c040000009500058c04000000c00c6598440000000069000000f903000000200025006e002000\
        6e01530075006400200063006f006e006e00650063007400e903000000240025006e0020006e0153\
        00750064007300200063006f006e006e00650063007400e9007308000000000600000014256e206e\
        6f646528732920636f6e6e656374656407000000044d61696e010300000004004100610800000000\
        0600000002416107000000044d61696e01030000000e005100750069007400740065007208000000\
        0006000000045175697407000000044d61696e01030000001c005100750069007400740065007200\
        2000530065006e007400720079080000000006000000045175697407000000045472617901880000\
        00020301";

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn parses_a_catalogue() {
        let c = parse(SAMPLE).unwrap();
        assert_eq!(c.language, "fr_FR");
        assert_eq!(c.messages.len(), 6);
        let m = &c.messages[1];
        assert!(m.numerus);
        assert_eq!(m.translations, ["%n nœud connecté", "%n nœuds connectés"]);
        assert_eq!(c.messages[2].comment, "case-sensitive toggle");
        assert_eq!(c.messages[3].state, State::Unfinished);
        assert_eq!(c.messages[4].state, State::Obsolete);
        assert_eq!(
            (c.messages[5].context.as_str(), c.messages[5].source.as_str()),
            ("Tray", "Quit")
        );
    }

    #[test]
    fn writes_what_lrelease_writes() {
        let qm = to_qm(&parse(SAMPLE).unwrap()).unwrap();
        assert_eq!(qm, hex(SAMPLE_QM));
    }

    #[test]
    fn refuses_markup_it_cannot_read() {
        let xml = SAMPLE.replace(
            "<translation>Quitter</translation>",
            "<translation>Qu<byte value=\"x9\"/></translation>",
        );
        assert!(parse(&xml).unwrap_err().contains("<byte>"));
    }

    #[test]
    fn elf_hash_is_qt_s() {
        // computed by hand from Qt's elfHash
        assert_eq!(elf_hash(b"Aa"), 0x471);
        assert_eq!(elf_hash(b""), 1);
    }

    #[test]
    fn plural_rules_are_lrelease_s() {
        // what lrelease (Qt 6.10.2) writes in the NumerusRules section
        assert_eq!(numerus_rules("de"), Some(&[0x01, 0x01][..]));
        assert_eq!(numerus_rules("de_AT"), Some(&[0x01, 0x01][..]));
        assert_eq!(numerus_rules("es"), Some(&[0x01, 0x01][..]));
        assert_eq!(numerus_rules("it"), Some(&[0x01, 0x01][..]));
        assert_eq!(numerus_rules("nl"), Some(&[0x01, 0x01][..]));
        assert_eq!(numerus_rules("pt_PT"), Some(&[0x01, 0x01][..]));
        assert_eq!(numerus_rules("pt"), Some(&[0x03, 0x01][..]));
        assert_eq!(numerus_rules("pt_BR"), Some(&[0x03, 0x01][..]));
        assert_eq!(numerus_rules("fr_FR"), Some(&[0x03, 0x01][..]));
        assert_eq!(numerus_rules("xx"), None);
    }
}
