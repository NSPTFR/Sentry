// Desktop geometry QML cannot query: the screen under the mouse pointer
// (the connection prompt opens there, like upstream) and its available
// area without panels. Exposed to QML as the `desktopInfo` context property.
#pragma once
#include <QCursor>
#include <QGuiApplication>
#include <QObject>
#include <QRect>
#include <QScreen>
#include <QVariantMap>

class DesktopInfo : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;

    /// {name, x, y, width, height}: the screen under the pointer (else the
    /// primary one) and its available geometry, in virtual desktop
    /// coordinates; empty without screens.
    Q_INVOKABLE QVariantMap cursorScreen() const
    {
        QScreen *screen = QGuiApplication::screenAt(QCursor::pos());
        if (!screen) {
            screen = QGuiApplication::primaryScreen();
        }
        if (!screen) {
            return {};
        }
        const QRect area = screen->availableGeometry();
        return {
            {QStringLiteral("name"), screen->name()},
            {QStringLiteral("x"), area.x()},
            {QStringLiteral("y"), area.y()},
            {QStringLiteral("width"), area.width()},
            {QStringLiteral("height"), area.height()},
        };
    }
};
