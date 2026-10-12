pragma Singleton
import QtQuick
import org.kde.kirigami as Kirigami

// Display helpers shared by pages and dialogs.
QtObject {
    function bytes(n) {
        n = Number(n) || 0
        const units = ["B", "KiB", "MiB", "GiB", "TiB"]
        let i = 0
        while (n >= 1024 && i < units.length - 1) {
            n /= 1024
            i++
        }
        return n.toLocaleString(Qt.locale(), "f", i === 0 ? 0 : 1) + " " + units[i]
    }

    function duration(secs) {
        secs = Math.floor(Number(secs) || 0)
        const d = Math.floor(secs / 86400), h = Math.floor(secs % 86400 / 3600)
        const m = Math.floor(secs % 3600 / 60), s = secs % 60
        if (d > 0) return d + "d " + h + "h"
        if (h > 0) return h + "h " + m + "m"
        if (m > 0) return m + "m " + s + "s"
        return s + "s"
    }

    function basename(path) {
        if (!path) return ""
        const i = path.lastIndexOf("/")
        return i >= 0 ? path.substring(i + 1) : path
    }

    /// Host when known, else the IP.
    function destination(host, ip) {
        return host && host.length ? host : ip
    }

    function actionColor(action) {
        switch (action) {
        case "allow": return Kirigami.Theme.positiveTextColor
        case "deny":
        case "reject": return Kirigami.Theme.negativeTextColor
        default: return Kirigami.Theme.disabledTextColor
        }
    }

    function actionIcon(action) {
        switch (action) {
        case "allow": return "dialog-ok-apply"
        case "deny": return "dialog-cancel"
        case "reject": return "process-stop"
        default: return "question"
        }
    }

    readonly property var actions: [
        { value: "deny", text: qsTr("Deny") },
        { value: "allow", text: qsTr("Allow") },
        { value: "reject", text: qsTr("Reject") }
    ]

    readonly property var durations: [
        { value: "once", text: qsTr("once") },
        { value: "30s", text: qsTr("30s") },
        { value: "5m", text: qsTr("5m") },
        { value: "15m", text: qsTr("15m") },
        { value: "30m", text: qsTr("30m") },
        { value: "1h", text: qsTr("1h") },
        { value: "12h", text: qsTr("12h") },
        { value: "until restart", text: qsTr("until reboot") },
        { value: "always", text: qsTr("forever") }
    ]

    function durationText(value) {
        for (const d of durations) {
            if (d.value === value) return d.text
        }
        return value
    }

    function indexOfValue(list, value) {
        for (let i = 0; i < list.length; i++) {
            if (list[i].value === value) return i
        }
        return 0
    }
}
