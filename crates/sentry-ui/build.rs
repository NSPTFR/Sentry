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
