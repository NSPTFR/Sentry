//! The GUI's translations. The catalogues of `i18n/` (Qt Linguist's
//! `sentry-ui_<language>.ts`) are built into the program (see `build.rs`),
//! and the GUI speaks the system's language: the first of its languages
//! (`LANGUAGE`, else `LC_ALL`, `LC_MESSAGES` or `LANG`) that has a
//! catalogue, unless English comes first. The texts are written in English.
//!
//! Qt translates the QML's texts (`qsTr`, whose context is the file's name).
//! The texts of Rust go through [`tr!`] and [`trn!`], with the same
//! catalogue: their context is the Rust file's name (`integration` for
//! `integration.rs`). A test checks that the catalogues translate every text
//! of both, and nothing else (see `tests.rs`).

use std::ffi::{c_char, CStr, CString};

// CATALOGS: &[(&str, &[u8])], each language with its catalogue in Qt's
// binary form.
include!(concat!(env!("OUT_DIR"), "/catalogs.rs"));

/// A catalogue, as `app.cpp` reads it.
#[repr(C)]
struct CCatalog {
    language: *const c_char,
    data: *const u8,
    len: usize,
}

extern "C" {
    fn sentry_ui_init_translations(catalogs: *const CCatalog, count: usize);
    fn sentry_ui_translate(context: *const c_char, source: *const c_char, n: i32) -> *mut c_char;
}

/// Chooses the language and loads its catalogue: before any text is
/// translated (the tray and the notifications start before Qt).
pub fn init() {
    let languages: Vec<CString> = CATALOGS
        .iter()
        .map(|(language, _)| CString::new(*language).expect("a language without NUL"))
        .collect();
    let catalogs: Vec<CCatalog> = CATALOGS
        .iter()
        .zip(&languages)
        .map(|((_, data), language)| CCatalog {
            language: language.as_ptr(),
            data: data.as_ptr(),
            len: data.len(),
        })
        .collect();
    // SAFETY: the languages are read during the call; the data is static,
    // as QTranslator keeps pointing to it.
    unsafe { sentry_ui_init_translations(catalogs.as_ptr(), catalogs.len()) }
}

/// The translation of `source`, from the context of the Rust file `file`
/// (as [`file!`] gives it). With `n` (not negative), `source` has a count:
/// the plural form is chosen for it, and `%n` replaced by it.
pub fn translate(file: &str, source: &str, n: i32) -> String {
    let context = std::path::Path::new(file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let (Ok(context), Ok(source_c)) = (CString::new(context), CString::new(source)) else {
        return source.to_string();
    };
    // SAFETY: both strings outlive the call; the result is a malloc'ed C
    // string, freed below.
    unsafe {
        let p = sentry_ui_translate(context.as_ptr(), source_c.as_ptr(), n);
        if p.is_null() {
            return source.to_string();
        }
        let text = CStr::from_ptr(p).to_string_lossy().into_owned();
        libc::free(p.cast());
        text
    }
}

/// Fills a translated text's `%1`…`%9` with `args`, in one pass: a value
/// holding `%2` is left as it is.
pub fn fill(text: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            if let Some(i) = chars
                .peek()
                .and_then(|d| d.to_digit(10))
                .filter(|d| (1..=9).contains(d))
            {
                if let Some(arg) = args.get(i as usize - 1) {
                    chars.next();
                    out.push_str(arg);
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

/// A text of the GUI, translated: `tr!("Quit")`, or with values for its
/// `%1`…`%9`: `tr!("Node %1 disconnected", node)`.
macro_rules! tr {
    ($text:literal) => {
        $crate::i18n::translate(file!(), $text, -1)
    };
    ($text:literal, $($arg:expr),+ $(,)?) => {
        $crate::i18n::fill(&$crate::i18n::translate(file!(), $text, -1), &[$(::std::convert::AsRef::<str>::as_ref(&$arg)),+])
    };
}

/// A text with a count, translated in the plural form for `n`, which
/// replaces its `%n`: `trn!("%n node(s) connected", count)`. English
/// writes its plurals `(s)`, made right when no catalogue applies.
macro_rules! trn {
    ($text:literal, $n:expr) => {
        $crate::i18n::translate(file!(), $text, i32::try_from($n).unwrap_or(i32::MAX))
    };
    ($text:literal, $n:expr, $($arg:expr),+ $(,)?) => {
        $crate::i18n::fill(
            &$crate::i18n::translate(file!(), $text, i32::try_from($n).unwrap_or(i32::MAX)),
            &[$(::std::convert::AsRef::<str>::as_ref(&$arg)),+],
        )
    };
}

// After the macros, which they use.
#[cfg(test)]
mod catalog;
#[cfg(test)]
mod tests;
