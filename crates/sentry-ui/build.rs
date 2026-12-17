use cxx_qt_build::{CxxQtBuilder, QmlFile, QmlModule};

/// Singletons: `import org.sentry.ui` then `Api.call(...)`, `Format.bytes(...)`.
const QML_SINGLETONS: &[&str] = &["qml/components/Api.qml", "qml/components/Format.qml"];

const QML_FILES: &[&str] = &[
    "qml/Main.qml",
    "qml/pages/EventsPage.qml",
    "qml/pages/NodesPage.qml",
    "qml/pages/RulesPage.qml",
    "qml/pages/StatsPage.qml",
    "qml/pages/AlertsPage.qml",
    "qml/pages/FirewallPage.qml",
    "qml/pages/SettingsPage.qml",
    "qml/pages/ProcessDetailsPage.qml",
    "qml/pages/NetstatPage.qml",
    "qml/pages/ResolvedPage.qml",
    "qml/pages/DnsNamesPage.qml",
    "qml/dialogs/PromptWindow.qml",
    "qml/dialogs/RuleEditorDialog.qml",
    "qml/dialogs/NodeConfigDialog.qml",
    "qml/dialogs/FirewallRuleDialog.qml",
    "qml/components/EventsDetailsDialog.qml",
    "qml/components/EventsRuleDialog.qml",
    "qml/components/RulesConditionRow.qml",
    "qml/components/FirewallStatements.qml",
    "qml/components/FirewallStatementRow.qml",
    "qml/components/PlainLabel.qml",
    "qml/components/PlainHeading.qml",
    "qml/components/PlainSelectableLabel.qml",
    "qml/pages/AboutSentryPage.qml",
];

fn main() {
    keep_rustc_linker();
    let module = QML_SINGLETONS
        .iter()
        .map(|f| QmlFile::from(*f).singleton(true))
        .chain(QML_FILES.iter().map(|f| QmlFile::from(*f)))
        .fold(QmlModule::new("org.sentry.ui"), |m, f| m.qml_file(f));
    CxxQtBuilder::new_qml_module(module)
        .qt_module("Widgets")
        // QNetworkAccessManager: the engine's is replaced (cpp/app.cpp)
        .qt_module("Network")
        .qt_module("Quick")
        .qt_module("QuickControls2")
        .files(["src/bridge/backend.rs", "src/bridge/listmodel.rs"])
        .cpp_file("cpp/screenshot.h")
        .cpp_file("cpp/desktopinfo.h")
        .cpp_file("cpp/app.cpp")
        .build();
    // app.cpp (in the generated static library, linked after the -l flags
    // cxx-qt-build emits) needs QApplication. With `--as-needed` the linker
    // drops libQt6Widgets when it meets it first: link it again, last.
    println!("cargo:rustc-link-arg=-lQt6Widgets");
}

/// cxx-qt-build (qt-build-utils' `QtPlatformLinker`) picks the linker when
/// the system's `ld` is GNU ld.bfd, which it holds cannot link a Qt program:
/// lld, else gold, else mold. sentry-ui links with ld.bfd (checked with GNU
/// ld 2.46), and gold is deprecated (binutils 2.44; rustc warns about it), yet
/// still installed on Arch Linux. So keep rustc's linker, as for the daemon:
/// Rust's own lld on x86_64 Linux since 1.90, else the system's.
/// `QtPlatformLinker` leaves the linker alone when the flags name one: show it
/// a flag that does, in this build script only (rustc does not see it; the cc
/// crate, which reads these flags too, ignores link arguments).
fn keep_rustc_linker() {
    let mut flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    if !flags.contains("-fuse-ld") {
        if !flags.is_empty() {
            flags.push('\x1f');
        }
        flags.push_str("-Clink-arg=-fuse-ld");
        std::env::set_var("CARGO_ENCODED_RUSTFLAGS", flags);
    }
}
