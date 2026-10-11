import QtQuick
import org.kde.kirigami as Kirigami
import org.sentry.ui

Kirigami.ScrollablePage {
    property string node
    property int pid: 0
    title: qsTr("Process %1").arg(pid)
}
