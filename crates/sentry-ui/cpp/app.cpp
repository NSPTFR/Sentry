// Application entry point: QApplication (needed by the Plasma
// "org.kde.desktop" Qt Quick Controls style), style selection and engine.
#include <QApplication>
#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QIcon>
#include <QLibraryInfo>
#include <QLocale>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QStandardPaths>
#include <QTimer>
#include <QTranslator>
#include <QQmlApplicationEngine>
#include <QQmlNetworkAccessManagerFactory>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QUrl>
#include <QQmlContext>
#include "screenshot.h"
#include "desktopinfo.h"
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <atomic>

static std::atomic<int> s_qmlWarnings{0};
static QtMessageHandler s_previousHandler = nullptr;

// Kirigami makes the header of a page twice as the page is pushed, and
// discards the first one. When a frame comes in between (a push from a timer
// or a queued call, while one is due: the self-test's steps), the buttons of
// the discarded header's toolbar are still being created, and Kirigami
// reports that their toolbar is gone: "...ActionToolBar.qml: Object or
// context destroyed during incubation". It says nothing about our pages, and
// nothing is missing on screen. Recognized by its place, as the text may be
// translated: Kirigami's own file, without a line (an error inside a button
// has one).
static bool discardedToolBar(const QMessageLogContext &ctx, const QString &msg)
{
    return ctx.category && strcmp(ctx.category, "kf.kirigami.layouts") == 0 &&
           msg.contains(QStringLiteral("/org/kde/kirigami/controls/ActionToolBar.qml: "));
}

// The Plasma style (qqc2-desktop-style) reports, now and then as the
// window starts, a binding loop in its own switch: ".../org/kde/desktop/
// private/SwitchIndicator.qml:24:5: QML QtObject: Binding loop detected for
// property "handleColor"", once per switch (the rules page has one per
// rule). Its handle takes the color of Kirigami's theme, which the theme
// recomputes as it is read. Seen with Fedora's KF6 and Kubuntu's, not with
// plain switches in a test of their own: it says nothing about our pages.
// Recognized by its place and the property's name (the text may be
// translated).
static bool styleSwitchLoop(const QString &msg)
{
    return msg.contains(QStringLiteral("/org/kde/desktop/private/SwitchIndicator.qml:")) &&
           msg.contains(QStringLiteral("\"handleColor\""));
}

// Kirigami 6.33 decides whether a page slides as pages are pushed (the
// property "active" of PageRow.qml, line 1061) by looking at the page's
// background, including its "gradient", a property Qt cannot track. Qt 6.12
// then reports, at each push: "QQmlExpression: Expression .../org/kde/
// kirigami/controls/PageRow.qml:1061:25 depends on non-bindable
// properties:", followed by the properties (QQuickRectangle::gradient), each
// a message of its own. Seen with Arch Linux's and Fedora's packages in
// December 2026. Kirigami's own binding, on the style's background: it says
// nothing about our pages. Recognized by its place and Qt's text (Qt does
// not translate it); the line is left out, as it changes between versions.
static bool pageRowNonBindable(const QString &msg)
{
    return msg.contains(QStringLiteral("/org/kde/kirigami/controls/PageRow.qml:")) &&
           msg.contains(QStringLiteral("depends on non-bindable properties"));
}

// Counts QML warnings so `--selftest` fails on any of them. (Those
// above are still shown.)
static void messageHandler(QtMsgType type, const QMessageLogContext &ctx, const QString &msg)
{
    if ((type == QtWarningMsg || type == QtCriticalMsg) &&
        (msg.contains(QStringLiteral(".qml:")) || (ctx.category && strcmp(ctx.category, "qml") == 0)) &&
        !discardedToolBar(ctx, msg) && !styleSwitchLoop(msg) && !pageRowNonBindable(msg)) {
        s_qmlWarnings++;
    }
    if (s_previousHandler) {
        s_previousHandler(type, ctx, msg);
    }
}

// English plurals of "%n item(s)" texts (qsTr with a count): without a
// translator Qt shows them as written ("1 node(s) connected"). A null
// string when `sourceText` is not such a text.
static QString englishPlural(const char *sourceText, int n)
{
    if (n < 0 || !sourceText || !strstr(sourceText, "(s)")) {
        return QString();
    }
    QString text = QString::fromUtf8(sourceText);
    text.replace(QStringLiteral("(s)"), n == 1 ? QString() : QStringLiteral("s"));
    return text;
}

// englishPlural for Qt. It is installed first, so a catalogue for the
// user's language takes precedence.
class PluralTranslator : public QTranslator
{
public:
    bool isEmpty() const override
    {
        return false;
    }

    QString translate(const char *context, const char *sourceText, const char *disambiguation,
                      int n) const override
    {
        Q_UNUSED(context)
        Q_UNUSED(disambiguation)
        return englishPlural(sourceText, n);
    }
};

// A catalogue built into the program (src/i18n): Qt's binary form of
// i18n/sentry-ui_<language>.ts.
struct SentryCatalog {
    const char *language;
    const unsigned char *data;
    size_t len;
};

// The catalogue of the user's language, and Qt's own (the texts of its
// standard buttons and dialogs) in that language; null in English. Loaded
// before the application exists, as the tray and the notifications start
// first, and never changed after: translate() only reads them, from any
// thread.
static QTranslator *s_catalog = nullptr;
static QTranslator *s_qtCatalog = nullptr;
// Qt has no catalogue of its standard buttons (qtbase) for every country of
// a language: none for Portugal, whose qt_pt_PT is an old one of Qt 4. Then
// that of the language in another country (qt_pt_BR: "Cancelar", "Fechar")
// supplements it, searched after it.
static QTranslator *s_qtFallback = nullptr;

// Qt's catalogue of that name (qt_pt_PT.qm, or a name without the country:
// QTranslator tries qt_pt too), or null.
static QTranslator *loadQtCatalogue(const QString &file)
{
    auto *qt = new QTranslator;
    if (qt->load(file, QLibraryInfo::path(QLibraryInfo::TranslationsPath))) {
        return qt;
    }
    delete qt;
    return nullptr;
}

static bool translatesButtons(const QTranslator *qt)
{
    return qt && !qt->translate("QPlatformTheme", "Cancel").isEmpty();
}

// The user's language: the first of the system's (QLocale's UI languages:
// LANGUAGE, else LC_ALL, LC_MESSAGES or LANG) that has a catalogue, as
// "fr_FR", "fr", or the language in another country ("pt_PT" for
// "pt_BR"). English, the language of the texts, ends the search: a user who
// puts it before French gets English.
extern "C" void sentry_ui_init_translations(const SentryCatalog *catalogs, size_t count)
{
    for (const QString &tag : QLocale::system().uiLanguages()) {
        const QString name = QString(tag).replace(QLatin1Char('-'), QLatin1Char('_'));
        const QString language = name.section(QLatin1Char('_'), 0, 0).toLower();
        if (language == QLatin1String("en") || language == QLatin1String("c")) {
            return;
        }
        for (int pass = 0; pass < 3; pass++) {
            for (size_t i = 0; i < count; i++) {
                const QString catalog = QString::fromUtf8(catalogs[i].language);
                const bool matches = pass == 0   ? catalog == name
                                     : pass == 1 ? catalog == language
                                                 : catalog.section(QLatin1Char('_'), 0, 0) == language;
                if (!matches) {
                    continue;
                }
                auto *translator = new QTranslator;
                // The data is static: QTranslator reads it in place.
                if (!translator->load(catalogs[i].data, int(catalogs[i].len))) {
                    fprintf(stderr, "sentry-ui: the %s catalogue could not be loaded: the texts stay in English\n",
                            catalogs[i].language);
                    delete translator;
                    return;
                }
                s_catalog = translator;
                s_qtCatalog = loadQtCatalogue(QStringLiteral("qt_") + catalog);
                if (!translatesButtons(s_qtCatalog)) {
                    const QDir dir(QLibraryInfo::path(QLibraryInfo::TranslationsPath));
                    const QStringList others = dir.entryList({QStringLiteral("qt_%1_*.qm").arg(language)}, QDir::Files, QDir::Name);
                    for (const QString &file : others) {
                        QTranslator *other = loadQtCatalogue(file);
                        if (translatesButtons(other)) {
                            s_qtFallback = other;
                            break;
                        }
                        delete other;
                    }
                }
                return;
            }
        }
    }
}

// A text of the Rust side (src/i18n), translated as qsTr would: from the
// catalogue, else in English with its plural. With a count (n >= 0), %n is
// replaced by it. A malloc'ed string, which the caller frees.
extern "C" char *sentry_ui_translate(const char *context, const char *sourceText, int n)
{
    QString text;
    if (s_catalog) {
        text = s_catalog->translate(context, sourceText, nullptr, n);
    }
    if (text.isNull()) {
        text = englishPlural(sourceText, n);
    }
    if (text.isNull()) {
        text = QString::fromUtf8(sourceText);
    }
    if (n >= 0) {
        text.replace(QStringLiteral("%n"), QString::number(n));
    }
    return strdup(text.toUtf8().constData());
}

// Kirigami loads its own catalogue (its texts: "Close Sidebar"...) as its
// QML module loads, and installs it on the main thread a moment later, once
// the window's texts are set. Qt then tells the application (LanguageChange),
// not the QML engine: translate the QML's texts again when a catalogue
// comes (once for those that come together).
class Retranslator : public QObject
{
public:
    explicit Retranslator(QQmlEngine *engine)
        : m_engine(engine)
    {
    }

protected:
    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (watched == QCoreApplication::instance() && event->type() == QEvent::LanguageChange && !m_pending) {
            m_pending = true;
            QTimer::singleShot(0, this, [this]() {
                m_pending = false;
                m_engine->retranslate();
            });
        }
        return false;
    }

private:
    QQmlEngine *m_engine;
    bool m_pending = false;
};

// The QML engine's access to the network: none. Local files and resources
// are read without it, so what reaches it is a remote load, which this
// application never needs. The texts it shows come from processes and
// daemons (command lines, host, rule and node names, errors): should one
// ever be rendered as markup, an image it names must not be fetched, or the
// GUI of the firewall would connect where a program tells it to, on behalf
// of a program that may be blocked. The labels show plain text (PlainLabel,
// Format.plain); this is the safety net behind them.
class LocalOnlyAccessManager : public QNetworkAccessManager
{
public:
    using QNetworkAccessManager::QNetworkAccessManager;

protected:
    QNetworkReply *createRequest(Operation op, const QNetworkRequest &request, QIODevice *outgoingData) override
    {
        const QUrl url = request.url();
        const QString scheme = url.scheme();
        if (url.isLocalFile() || scheme == QLatin1String("qrc") || scheme == QLatin1String("data")) {
            return QNetworkAccessManager::createRequest(op, request, outgoingData);
        }
        fprintf(stderr, "sentry-ui: refused to load %s (no network access from the interface)\n",
                qPrintable(url.toDisplayString(QUrl::RemoveUserInfo | QUrl::RemoveQuery)));
        // A request without URL fails at once (unknown protocol), with no
        // name lookup or connection.
        return QNetworkAccessManager::createRequest(op, QNetworkRequest(QUrl()), nullptr);
    }
};

class LocalOnlyAccessManagerFactory : public QQmlNetworkAccessManagerFactory
{
public:
    QNetworkAccessManager *create(QObject *parent) override
    {
        return new LocalOnlyAccessManager(parent);
    }
};

// Whether a QML module (e.g. "org/kde/desktop") is in the engine's import path.
static bool hasImport(const QQmlEngine &engine, const QString &dir)
{
    for (const QString &path : engine.importPathList()) {
        if (QFile::exists(path + QLatin1Char('/') + dir + QStringLiteral("/qmldir"))) {
            return true;
        }
    }
    return false;
}

extern "C" int sentry_ui_exec(int argc, char **argv, const char *qml_url)
{
    bool selftest = false;
    for (int i = 1; i < argc; i++) {
        if (argv[i] && strcmp(argv[i], "--selftest") == 0) {
            selftest = true;
        }
    }
    s_previousHandler = qInstallMessageHandler(messageHandler);
    static int s_argc = argc;
    QApplication app(s_argc, argv);
    QApplication::setApplicationName(QStringLiteral("sentry-ui"));
    QApplication::setApplicationDisplayName(QStringLiteral("Sentry"));
    QApplication::setOrganizationName(QStringLiteral("Sentry"));
    QApplication::setDesktopFileName(QStringLiteral("io.github.nsptfr.sentry-ui"));
    // Breeze icons outside Plasma too (when the platform has no theme or
    // its theme lacks an icon). Without a platform theme Qt only searches
    // ":/icons": add the XDG icon directories.
    QStringList iconPaths = QIcon::themeSearchPaths();
    if (iconPaths.size() <= 1) {
        for (const QString &dir : QStandardPaths::standardLocations(QStandardPaths::GenericDataLocation)) {
            iconPaths << dir + QStringLiteral("/icons");
        }
        iconPaths << QDir::homePath() + QStringLiteral("/.icons");
        QIcon::setThemeSearchPaths(iconPaths);
    }
    if (QIcon::themeName().isEmpty() || QIcon::themeName() == QLatin1String("hicolor")) {
        QIcon::setThemeName(QStringLiteral("breeze"));
    }
    QIcon::setFallbackThemeName(QStringLiteral("breeze"));
    QApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("io.github.nsptfr.sentry-ui"),
                                                 QIcon::fromTheme(QStringLiteral("security-high"))));
    QApplication::setQuitOnLastWindowClosed(false);
    // The last installed is searched first: Sentry's catalogue, Qt's, Qt's in
    // another country, then the English plurals.
    PluralTranslator plurals;
    QCoreApplication::installTranslator(&plurals);
    if (s_qtFallback) {
        QCoreApplication::installTranslator(s_qtFallback);
    }
    if (s_qtCatalog) {
        QCoreApplication::installTranslator(s_qtCatalog);
    }
    if (s_catalog) {
        QCoreApplication::installTranslator(s_catalog);
    }

    // Outlives the engine, which keeps a pointer to it.
    LocalOnlyAccessManagerFactory localOnly;
    QQmlApplicationEngine engine;
    engine.setNetworkAccessManagerFactory(&localOnly);
    Retranslator retranslator(&engine);
    app.installEventFilter(&retranslator);
    // Follow Plasma's look when its style (qqc2-desktop-style) is installed;
    // otherwise Kirigami's own style. A missing style would make every
    // QtQuick.Controls import fail, so check the engine's import paths
    // before any QML is loaded.
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE")) {
        const QByteArray desktop = qgetenv("XDG_CURRENT_DESKTOP");
        if (desktop.contains("KDE") || qEnvironmentVariableIsSet("KDE_FULL_SESSION")) {
            if (hasImport(engine, QStringLiteral("org/kde/desktop"))) {
                QQuickStyle::setStyle(QStringLiteral("org.kde.desktop"));
            } else {
                fprintf(stderr, "sentry-ui: the Plasma style is not installed (qqc2-desktop-style, KF6): "
                                "using Kirigami's default style\n");
            }
        }
    }
    Screenshot screenshot;
    engine.rootContext()->setContextProperty(QStringLiteral("screenshot"), &screenshot);
    DesktopInfo desktopInfo;
    engine.rootContext()->setContextProperty(QStringLiteral("desktopInfo"), &desktopInfo);
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed, &app,
                     []() { QCoreApplication::exit(2); }, Qt::QueuedConnection);
    QObject::connect(&engine, &QQmlApplicationEngine::quit, &app, &QCoreApplication::quit);
    engine.load(QUrl(QString::fromUtf8(qml_url)));
    if (engine.rootObjects().isEmpty()) {
        return 2;
    }
    const int code = app.exec();
    if (selftest && s_qmlWarnings > 0) {
        fprintf(stderr, "selftest: %d QML warning(s)\n", s_qmlWarnings.load());
        return code == 0 ? 3 : code;
    }
    return code;
}
