// Saves a PNG of a whole window (used by --selftest --screenshots).
#pragma once
#include <QObject>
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
};
