pragma Singleton
import QtQuick
import org.kde.kirigami as Kirigami

// Display helpers shared by pages and dialogs.
QtObject {
    function bytes(n) {
        n = Number(n) || 0
        const units = [qsTr("B", "bytes"), qsTr("KiB"), qsTr("MiB"), qsTr("GiB"), qsTr("TiB")]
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
        if (d > 0) return qsTr("%1d %2h", "a duration: days, hours").arg(d).arg(h)
        if (h > 0) return qsTr("%1h %2m", "a duration: hours, minutes").arg(h).arg(m)
        if (m > 0) return qsTr("%1m %2s", "a duration: minutes, seconds").arg(m).arg(s)
        return qsTr("%1s", "a duration in seconds").arg(s)
    }

    /// A monitor task's interval, as the daemon reads it ("5s", "1m"), to
    /// show.
    function interval(value) {
        const m = /^(\d+)([smh])$/.exec(String(value))
        if (!m) return String(value)
        if (m[2] === "s") return qsTr("%1s", "a duration in seconds").arg(m[1])
        if (m[2] === "m") return qsTr("%1m", "a duration in minutes").arg(m[1])
        return qsTr("%1h", "a duration in hours").arg(m[1])
    }

    /// What an export of rules did, for a notification. `skipped` are the
    /// rules left out, as the core reports them (a name that cannot be a file
    /// name): an export that is not complete says so, and names them.
    function rulesExported(exported, skipped, dir) {
        const done = qsTr("%n rule(s) exported to %1", "", exported).arg(dir)
        if (!skipped || skipped.length === 0) {
            return done
        }
        const names = skipped.slice(0, 5).map(n => qsTr("“%1”").arg(n)).join(", ") + (skipped.length > 5 ? ", …" : "")
        return done + ". " + qsTr("%n rule(s) not exported, their names cannot be file names: %1", "", skipped.length).arg(names)
    }

    /// `text` for a control that takes no text format (button, menu item,
    /// check box, chip, tooltip, inline message, dialog title, passive
    /// notification...): such a control guesses whether its text is markup.
    /// What a process, a daemon or the database sent must not turn into
    /// formatting, links or remote images. Labels use PlainLabel instead,
    /// which shows the text unchanged.
    function plain(text) {
        if (text === undefined || text === null) {
            return ""
        }
        // "<" opens a tag, and "&lt;" alone makes Qt take the text for
        // markup: an invisible word joiner breaks it.
        return String(text).replace(/</g, "\u2039").replace(/&(?=lt;)/g, "&\u2060")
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

    /// The name shown for a protocol as rules name it without its IP
    /// version ("udplite"): "UDP-Lite".
    function protocolName(p) {
        return p === "udplite" ? "UDP-Lite" : String(p).toUpperCase()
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
