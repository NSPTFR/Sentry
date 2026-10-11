// Application entry point: QApplication (needed by the Plasma
// "org.kde.desktop" Qt Quick Controls style), style selection and engine.
#include <QApplication>
#include <QByteArray>
#include <QDir>
#include <QIcon>
#include <QStandardPaths>
#include <QQmlApplicationEngine>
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

// Counts QML warnings so `--selftest` fails on any of them.
static void messageHandler(QtMsgType type, const QMessageLogContext &ctx, const QString &msg)
{
    if ((type == QtWarningMsg || type == QtCriticalMsg) &&
        (msg.contains(QStringLiteral(".qml:")) || (ctx.category && strcmp(ctx.category, "qml") == 0))) {
        s_qmlWarnings++;
    }
    if (s_previousHandler) {
        s_previousHandler(type, ctx, msg);
    }
}

extern "C" int sentry_ui_exec(int argc, char **argv, const char *qml_url)
{
    // Follow Plasma's look when available; otherwise Kirigami's own style.
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE")) {
        const QByteArray desktop = qgetenv("XDG_CURRENT_DESKTOP");
        if (desktop.contains("KDE") || qEnvironmentVariableIsSet("KDE_FULL_SESSION")) {
            QQuickStyle::setStyle(QStringLiteral("org.kde.desktop"));
        }
    }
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
    QApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("security-high")));
    QApplication::setQuitOnLastWindowClosed(false);

    QQmlApplicationEngine engine;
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
