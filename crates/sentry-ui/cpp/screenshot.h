// What --selftest needs from C++: a PNG of a whole window (--screenshots),
// and whether the window is still being built.
#pragma once
#include <QObject>
#include <QQmlEngine>
#include <QQmlIncubator>
#include <QQuickWindow>
#include <QImage>

class Screenshot : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;

    Q_INVOKABLE bool grab(QObject *window, const QString &path) const
    {
        auto *w = qobject_cast<QQuickWindow *>(window);
        return w && w->isVisible() && w->grabWindow().save(path);
    }

    /// How many objects the engine of `window` is still creating in the
    /// background (Kirigami builds the buttons of its toolbars this way,
    /// and warns when their page goes away meanwhile).
    Q_INVOKABLE int incubating(QObject *window) const
    {
        const QQmlEngine *engine = qmlEngine(window);
        const QQmlIncubationController *controller = engine ? engine->incubationController() : nullptr;
        return controller ? controller->incubatingObjectCount() : 0;
    }
};
