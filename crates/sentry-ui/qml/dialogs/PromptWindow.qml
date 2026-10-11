import QtQuick
import org.kde.kirigami as Kirigami
import org.sentry.ui

Kirigami.ApplicationWindow {
    id: win
    signal answered()
    visible: false
    function showPrompt(p) { win.show() }
    function samplePrompt() { return ({}) }
}
