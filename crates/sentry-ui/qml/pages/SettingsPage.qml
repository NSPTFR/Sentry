import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Dialogs as QtDialogs
import org.kde.kirigami as Kirigami
import org.sentry.ui

// GUI preferences, by category (prompts, notifications, server, database,
// behavior). Edits go to a draft checked by the core (settings.validate)
// and are saved with Apply; Reset drops them, Defaults restores the
// default values.
Kirigami.Page {
    id: page

    property bool selftest: false
    /// The category shown first: prompts, notifications, server, database
    /// or behavior.
    property string initialCategory: ""
    /// Answers come when the page may be gone: they check this first.
    property var _life: ({ alive: true })
    Component.onDestruction: _life.alive = false

    /// Settings as last applied, the edited copy and the defaults.
    property var saved: ({})
    property var draft: ({})
    property var defaults: ({})
    property bool autostartSaved: false
    /// Sentry's icon is in a system tray (see Main.qml).
    readonly property bool trayAvailable: applicationWindow().trayAvailable
    property bool autostartDraft: false
    /// settings.validate of the draft: {errors, warnings, missedPrompt}.
    property var check: ({})
    /// "In a file" is chosen for the database (possibly with no path yet).
    property bool dbFileMode: false
    /// Values restored when re-enabling an option set to 0 (= off).
    property int lastTimeout: 30
    property int lastMaxDays: 30
    property int lastMaxRows: 50000
    property int lastRefresh: 2
    property string lastDbFile: ""
    /// The address the server restarts on after Apply ("" when settled).
    property string restartingOn: ""
    /// A test notification is being sent; why the last one failed.
    property bool testingNotification: false
    property string notificationError: ""

    readonly property var appArgs: (Api.call("app.info") || {}).args || {}
    /// The address given with --socket: the server listens there for this
    /// run, whatever the address below.
    readonly property string addressOverride: (page.appArgs.socket || "").trim()
    readonly property bool loaded: draft.server !== undefined
    readonly property bool dirty: loaded
        && (JSON.stringify(draft) !== JSON.stringify(saved) || autostartDraft !== autostartSaved)
    /// Errors found here (not by the core).
    readonly property var localErrors: {
        const e = {}
        if (page.dbFileMode && (page.v("db.file") || "").trim().length === 0) {
            e["db.file"] = qsTr("Choose a file, or keep the events in memory.")
        }
        return e
    }
    readonly property var errors: Object.assign({}, check.errors || {}, localErrors)
    readonly property bool valid: Object.keys(errors).length === 0
    /// Changes that restart the server (not the node timeout, read live).
    readonly property bool serverDirty: loaded && page.listenerKey(draft.server) !== page.listenerKey(saved.server)
    /// Daemons dial the address and encryption of their own configuration:
    /// after such a change they stay disconnected until it is updated.
    readonly property bool endpointDirty: serverDirty
        && ((page.addressOverride.length === 0 && draft.server.address.trim() !== saved.server.address.trim())
            || draft.server.authType !== saved.server.authType)
    readonly property bool compact: width < Kirigami.Units.gridUnit * 36
    readonly property real fieldWidth: Kirigami.Units.gridUnit * 20

    title: qsTr("Settings")
    padding: 0

    actions: [
        Kirigami.Action {
            text: qsTr("Apply")
            icon.name: "dialog-ok-apply"
            tooltip: page.valid ? qsTr("Save and apply the changes (Ctrl+S)") : qsTr("Fix the errors first")
            enabled: page.dirty && page.valid
            onTriggered: page.apply()
        },
        Kirigami.Action {
            text: qsTr("Reset")
            icon.name: "edit-undo"
            tooltip: qsTr("Discard the changes")
            enabled: page.dirty
            onTriggered: page.reset()
        },
        Kirigami.Action {
            text: qsTr("Defaults")
            icon.name: "kt-restore-defaults"
            tooltip: qsTr("Restore the default settings (applied with Apply)")
            displayHint: Kirigami.DisplayHint.AlwaysHide
            enabled: page.loaded && page.defaults.server !== undefined
            onTriggered: page.restoreDefaults()
        }
    ]

    // ---- model ------------------------------------------------------------------------

    readonly property var categories: [
        { id: "prompts", text: qsTr("Connection Prompts"), icon: "dialog-question", fields: ["prompt."] },
        { id: "notifications", text: qsTr("Notifications"), icon: "preferences-desktop-notification",
          fields: ["ui.notifications", "ui.notify", "ui.missedPromptTemplate"] },
        { id: "server", text: qsTr("Server"), icon: "network-server", fields: ["server."] },
        { id: "database", text: qsTr("Database"), icon: "server-database", fields: ["db."] },
        { id: "behavior", text: qsTr("Behavior"), icon: "preferences-system-windows-behavior",
          fields: ["ui.closeToTray", "ui.startHidden", "ui.persistInterception", "ui.refreshSecs"] }
    ]

    readonly property var positions: [
        { value: "center", text: qsTr("Center of the screen") },
        { value: "top-right", text: qsTr("Top right corner") },
        { value: "bottom-right", text: qsTr("Bottom right corner") },
        { value: "top-left", text: qsTr("Top left corner") },
        { value: "bottom-left", text: qsTr("Bottom left corner") }
    ]

    /// The prompt's default target ("What"), in upstream order.
    readonly property var targets: [
        { value: "process_path", text: qsTr("From this executable") },
        { value: "process_args", text: qsTr("From this command line") },
        { value: "dst_port", text: qsTr("To this destination port") },
        { value: "dst_ip", text: qsTr("To this destination IP") },
        { value: "user_id", text: qsTr("From this user") },
        { value: "process_id", text: qsTr("From this process (PID)") }
    ]

    readonly property var authTypes: [
        { value: "simple", text: qsTr("None") },
        { value: "tls-simple", text: qsTr("TLS") },
        { value: "tls-mutual", text: qsTr("Mutual TLS (daemons need a certificate)") }
    ]

    /// Largest message accepted from daemons (upstream offers 4 to 16 MiB).
    readonly property var messageSizes: [4, 8, 16, 32].map(n => ({ value: n, text: qsTr("%1 MiB").arg(n) }))

    /// The local sockets the core suggests (the default, and one in the
    /// user's runtime directory when it exists), then TCP.
    readonly property var addressPresets: (Api.call("settings.addressPresets") || ["unix:///tmp/sentry-ui.sock"])
        .map((a, i) => ({ value: a, text: i === 0 ? qsTr("Local socket (default)") : qsTr("Local socket in your private runtime directory") }))
        .concat([
            { value: "127.0.0.1:50051", text: qsTr("TCP, this computer only") },
            { value: "[::]:50051", text: qsTr("TCP, every network interface") }
        ])

    /// Placeholders of the missed-prompt notification (%conn.action% is an
    /// alias of %rule.action%).
    readonly property var placeholders: [
        { token: "%rule.action%", text: qsTr("Action") },
        { token: "%conn.process%", text: qsTr("Executable") },
        { token: "%conn.process_args%", text: qsTr("Command line") },
        { token: "%conn.process_cwd%", text: qsTr("Working directory") },
        { token: "%conn.dsthost%", text: qsTr("Destination host") },
        { token: "%conn.dstip%", text: qsTr("Destination IP") },
        { token: "%conn.dstport%", text: qsTr("Destination port") },
        { token: "%conn.srcip%", text: qsTr("Source IP") },
        { token: "%conn.srcport%", text: qsTr("Source port") },
        { token: "%conn.proto%", text: qsTr("Protocol") },
        { token: "%node.addr%", text: qsTr("Remote node") },
        { token: "%node.hostname%", text: qsTr("Node name") }
    ]

    // ---- draft --------------------------------------------------------------------------

    function clone(o) {
        return JSON.parse(JSON.stringify(o))
    }

    /// The draft's value at "section.key" (undefined when not loaded).
    function v(path) {
        const [section, key] = path.split(".")
        const s = page.draft[section]
        return s ? s[key] : undefined
    }

    function set(path, value) {
        const [section, key] = path.split(".")
        if (!page.draft[section] || page.draft[section][key] === value) {
            return
        }
        const d = Object.assign({}, page.draft)
        d[section] = Object.assign({}, d[section])
        d[section][key] = value
        page.draft = d
    }

    /// What restarts the server when it changes.
    function listenerKey(s) {
        return JSON.stringify([page.addressOverride.length > 0 ? "" : s.address.trim(), s.authType,
            s.caCert.trim(), s.serverCert.trim(), s.serverKey.trim(), s.maxMessageMiB])
    }

    function errorOf(field) {
        return page.errors[field] || ""
    }

    function warningOf(field) {
        return (page.check.warnings || {})[field] || ""
    }

    function categoryErrors(cat) {
        return Object.keys(page.errors).filter(k => cat.fields.some(f => k.startsWith(f))).length
    }

    /// Remembers the last non-zero values, for options switched off by 0.
    function rememberValues(s) {
        if (s.prompt.timeoutSecs > 0) page.lastTimeout = s.prompt.timeoutSecs
        if (s.db.maxDays > 0) page.lastMaxDays = s.db.maxDays
        if (s.db.maxRows > 0) page.lastMaxRows = s.db.maxRows
        if (s.ui.refreshSecs > 0) page.lastRefresh = s.ui.refreshSecs
        if (s.db.file.length > 0) page.lastDbFile = s.db.file
    }

    function load() {
        const s = Api.call("settings.get")
        if (!s) {
            return
        }
        const d = Api.call("settings.validate", {})
        page.defaults = d ? d.settings : {}
        page.saved = s
        page.draft = page.clone(s)
        page.dbFileMode = s.db.file.length > 0
        page.rememberValues(s)
        const a = Api.call("app.autostart")
        page.autostartSaved = a === true
        page.autostartDraft = a === true
        page.validate()
    }

    /// Settings changed elsewhere (e.g. the interception state): take the
    /// new values of the fields not edited here.
    function rebase() {
        const fresh = Api.call("settings.get")
        if (!fresh || !page.loaded) {
            return
        }
        const d = page.clone(page.draft)
        for (const section of Object.keys(fresh)) {
            const was = page.saved[section] || {}
            if (!d[section]) {
                d[section] = fresh[section]
                continue
            }
            for (const key of Object.keys(fresh[section])) {
                if (JSON.stringify(d[section][key]) === JSON.stringify(was[key])) {
                    d[section][key] = fresh[section][key]
                }
            }
        }
        page.saved = fresh
        page.draft = d
        if (d.db.file.length > 0) {
            page.dbFileMode = true
        }
    }

    function validate() {
        if (!page.loaded) {
            return
        }
        const r = Api.call("settings.validate", page.draft)
        if (r) {
            page.check = r
        }
    }

    function reset() {
        page.draft = page.clone(page.saved)
        page.dbFileMode = page.saved.db.file.length > 0
        page.autostartDraft = page.autostartSaved
    }

    function restoreDefaults() {
        const d = page.clone(page.defaults)
        // not a preference: the current pause state
        d.ui.interceptionEnabled = page.saved.ui.interceptionEnabled
        page.draft = d
        page.dbFileMode = d.db.file.length > 0
    }

    /// Saves the draft. Returns whether it was saved (false: errors to fix,
    /// or the core refused it).
    function apply() {
        page.validate()
        if (!page.dirty || !page.valid) {
            const bad = page.categories.findIndex(c => page.categoryErrors(c) > 0)
            if (bad >= 0) {
                categoryList.currentIndex = bad
            }
            return !page.dirty
        }
        const s = page.clone(page.draft)
        s.server.address = s.server.address.trim()
        s.server.serverCert = s.server.serverCert.trim()
        s.server.serverKey = s.server.serverKey.trim()
        s.server.caCert = s.server.caCert.trim()
        s.db.file = page.dbFileMode ? s.db.file.trim() : ""
        // Not edited here, and pausing doesn't announce it: take the current
        // state. Like upstream, without persistence interception starts enabled.
        const current = Api.call("settings.get")
        if (current) {
            s.ui.interceptionEnabled = current.ui.interceptionEnabled
        }
        if (!s.ui.persistInterception) {
            s.ui.interceptionEnabled = true
        }
        const serverChanged = page.listenerKey(s.server) !== page.listenerKey(page.saved.server)
        if (Api.call("settings.set", s) === undefined) {
            return false
        }
        page.saved = page.clone(s)
        page.draft = page.clone(s)
        page.rememberValues(s)
        if (page.autostartDraft !== page.autostartSaved) {
            const a = Api.call("app.autostart", { enable: page.autostartDraft })
            if (a === undefined) {
                page.autostartDraft = page.autostartSaved
            } else {
                page.autostartSaved = a === true
                page.autostartDraft = a === true
            }
        }
        if (serverChanged) {
            // the new server reports with a "status" event (see onEvent)
            page.restartingOn = page.addressOverride.length > 0 ? page.addressOverride : s.server.address
            restartTimeout.restart()
        } else {
            applicationWindow().notify(qsTr("Settings applied"))
        }
        return true
    }

    /// After Apply changed the server, on each "status" event: reports where
    /// it listens, or why it can't. (The previous server stopping reports
    /// "not listening" without an error.)
    function checkRestart(listening) {
        // refreshed before the event is delivered
        const st = Api.status
        const addr = page.restartingOn
        if (st.address !== addr) {
            return
        }
        if (listening && st.listening) {
            page.restartingOn = ""
            applicationWindow().notify(qsTr("Settings applied: server restarted on %1").arg(addr))
        } else if (!listening && (st.error || "").length > 0) {
            page.restartingOn = ""
            applicationWindow().notify(qsTr("The server could not restart: %1").arg(st.error), "long")
        }
    }

    function localPath(url) {
        return decodeURIComponent(url.toString().replace(/^file:\/\//, ""))
    }

    function folderOf(path) {
        const i = path.lastIndexOf("/")
        return i > 0 ? "file://" + path.substring(0, i) : StandardPaths.writableLocation(StandardPaths.HomeLocation)
    }

    function browse(field, title, filters, save) {
        fileDialog.field = field
        fileDialog.title = title
        fileDialog.nameFilters = filters
        fileDialog.fileMode = save ? QtDialogs.FileDialog.SaveFile : QtDialogs.FileDialog.OpenFile
        fileDialog.currentFolder = page.folderOf((page.v(field) || "").trim())
        fileDialog.open()
    }

    /// Shows the automatic answer notification previewed below, whatever
    /// the settings (upstream's Test button).
    function testNotification() {
        const sample = page.check.missedPrompt || {}
        page.testingNotification = true
        Api.request("app.testNotification", { summary: sample.title || "", body: sample.body || "" }, (ok, error) => {
            page.testingNotification = false
            page.notificationError = ok ? "" : String(error)
            return !ok // shown here
        }, page)
    }

    function insertToken(token) {
        const pos = templateArea.cursorPosition
        templateArea.insert(pos, token)
        templateArea.cursorPosition = pos + token.length
        templateArea.forceActiveFocus()
    }

    onDraftChanged: validateTimer.restart()

    Timer {
        id: validateTimer
        interval: 150
        onTriggered: page.validate()
    }

    Timer {
        id: restartTimeout
        interval: 10000
        onTriggered: {
            if (page.restartingOn.length > 0) {
                page.restartingOn = ""
                applicationWindow().notify(Api.listening
                    ? qsTr("Settings applied: server listening on %1").arg(Api.status.address)
                    : qsTr("Settings applied, but the server is not listening"))
            }
        }
    }

    Connections {
        target: Api
        function onEvent(topic, payload) {
            if (topic === "settings") {
                page.rebase()
            } else if (topic === "status" && page.restartingOn.length > 0 && payload && payload.listening !== undefined) {
                page.checkRestart(payload.listening === true)
            }
        }
    }

    Shortcut {
        sequences: [StandardKey.Save]
        enabled: page.dirty
        onActivated: page.apply()
    }

    /// "In a file" with no file chosen yet: a private file in the user's
    /// data directory.
    function defaultDbFile() {
        return page.localPath(StandardPaths.writableLocation(StandardPaths.GenericDataLocation)) + "/sentry-ui/events.db"
    }

    function showCategory(id) {
        const i = page.categories.findIndex(c => c.id === id)
        if (i >= 0) {
            categoryList.currentIndex = i
        }
    }

    /// Shown again from the drawer, the tray or a notification (Main.openPage):
    /// the draft stays.
    function reopen(props) {
        page.showCategory(props.initialCategory || "")
    }

    Component.onCompleted: {
        page.load()
        page.showCategory(page.initialCategory)
    }

    // ---- layout -------------------------------------------------------------------------

    RowLayout {
        anchors.fill: parent
        spacing: 0

        QQC2.ScrollView {
            Layout.fillHeight: true
            Layout.preferredWidth: page.compact ? Kirigami.Units.gridUnit * 3 : Kirigami.Units.gridUnit * 12
            QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff
            Kirigami.Theme.colorSet: Kirigami.Theme.View
            Kirigami.Theme.inherit: false

            background: Rectangle {
                color: Kirigami.Theme.backgroundColor
            }

            ListView {
                id: categoryList

                model: page.categories
                currentIndex: 0
                clip: true
                activeFocusOnTab: true
                keyNavigationEnabled: true
                topMargin: Kirigami.Units.smallSpacing
                bottomMargin: Kirigami.Units.smallSpacing
                Accessible.name: qsTr("Categories")

                delegate: QQC2.ItemDelegate {
                    id: cat

                    required property var modelData
                    required property int index
                    readonly property int errorCount: page.categoryErrors(modelData)

                    width: ListView.view.width
                    text: modelData.text
                    icon.name: modelData.icon
                    highlighted: ListView.isCurrentItem
                    focusPolicy: Qt.NoFocus
                    onClicked: categoryList.currentIndex = index
                    Accessible.description: errorCount > 0 ? qsTr("Has errors") : ""

                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: page.compact && hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay

                    contentItem: RowLayout {
                        spacing: Kirigami.Units.largeSpacing

                        Kirigami.Icon {
                            source: cat.icon.name
                            Layout.alignment: page.compact ? Qt.AlignHCenter : Qt.AlignLeft
                            Layout.fillWidth: page.compact
                            implicitWidth: Kirigami.Units.iconSizes.smallMedium
                            implicitHeight: Kirigami.Units.iconSizes.smallMedium
                            selected: cat.highlighted
                        }
                        PlainLabel {
                            visible: !page.compact
                            Layout.fillWidth: true
                            text: cat.text
                            elide: Text.ElideRight
                            color: cat.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                        }
                        Kirigami.Icon {
                            visible: cat.errorCount > 0 && !page.compact
                            source: "data-error"
                            implicitWidth: Kirigami.Units.iconSizes.small
                            implicitHeight: Kirigami.Units.iconSizes.small
                        }
                    }
                }
            }
        }

        Kirigami.Separator {
            Layout.fillHeight: true
        }

        StackLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            currentIndex: categoryList.currentIndex

            // ---- connection prompts ----
            Category {
                Kirigami.FormLayout {
                    Layout.fillWidth: true

                    QQC2.RadioButton {
                        Kirigami.FormData.label: qsTr("New connections:")
                        text: qsTr("Ask me what to do")
                        checked: page.v("prompt.disablePopups") === false
                        onToggled: if (checked) page.set("prompt.disablePopups", false)
                    }
                    QQC2.RadioButton {
                        text: qsTr("Apply the default answer without asking")
                        checked: page.v("prompt.disablePopups") === true
                        onToggled: if (checked) page.set("prompt.disablePopups", true)
                    }
                    Hint {
                        visible: page.v("prompt.disablePopups") === true
                        text: qsTr("No prompt is shown. A notification tells you about each answer, if enabled in Notifications.")
                    }

                    RowLayout {
                        Kirigami.FormData.label: qsTr("Countdown:")
                        Kirigami.FormData.buddyFor: countdownCheck
                        enabled: page.v("prompt.disablePopups") === false
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.CheckBox {
                            id: countdownCheck
                            text: qsTr("Apply the default answer after")
                            checked: (page.v("prompt.timeoutSecs") || 0) > 0
                            onToggled: page.set("prompt.timeoutSecs", checked ? page.lastTimeout : 0)
                        }
                        QQC2.SpinBox {
                            from: 1
                            to: 100
                            editable: true
                            enabled: countdownCheck.checked
                            value: (page.v("prompt.timeoutSecs") || 0) > 0 ? page.v("prompt.timeoutSecs") : page.lastTimeout
                            onValueModified: {
                                page.lastTimeout = value
                                page.set("prompt.timeoutSecs", value)
                            }
                            Accessible.name: qsTr("Countdown in seconds")
                        }
                        PlainLabel {
                            text: qsTr("seconds")
                        }
                    }
                    Hint {
                        visible: page.v("prompt.disablePopups") === false
                        text: (page.v("prompt.timeoutSecs") || 0) > 0
                            ? qsTr("The prompt counts down, then applies the default answer.")
                            : qsTr("No countdown: the prompt waits for your answer (daemons stop waiting after about two minutes).")
                    }

                    ValueCombo {
                        Kirigami.FormData.label: qsTr("Position:")
                        field: "prompt.position"
                        choices: page.positions
                        enabled: page.v("prompt.disablePopups") === false
                    }
                    FieldMessage {
                        field: "prompt.position"
                    }
                    FlagCheck {
                        Kirigami.FormData.label: qsTr("Advanced options:")
                        text: qsTr("Show them expanded")
                        field: "prompt.showAdvanced"
                        enabled: page.v("prompt.disablePopups") === false
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Default Answer")
                    }
                    ValueCombo {
                        Kirigami.FormData.label: qsTr("Action:")
                        field: "prompt.defaultAction"
                        choices: Format.actions
                    }
                    FieldMessage {
                        field: "prompt.defaultAction"
                    }
                    ValueCombo {
                        Kirigami.FormData.label: qsTr("Duration:")
                        field: "prompt.defaultDuration"
                        choices: Format.durations
                    }
                    FieldMessage {
                        field: "prompt.defaultDuration"
                    }
                    ValueCombo {
                        Kirigami.FormData.label: qsTr("Applies to:")
                        field: "prompt.defaultTarget"
                        choices: page.targets
                    }
                    FieldMessage {
                        field: "prompt.defaultTarget"
                    }
                    Hint {
                        text: qsTr("Preselected in the prompt, and applied when nobody answers.")
                    }
                    Hint {
                        text: qsTr("Daemons also apply the action to connections that arrive while a question is open. Connected daemons pick up a change when they reconnect, and apply Reject as Deny there.")
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Preselected Conditions")
                    }
                    FlagCheck {
                        Kirigami.FormData.label: qsTr("Also match:")
                        text: qsTr("Destination IP")
                        field: "prompt.advancedDstIp"
                    }
                    FlagCheck {
                        text: qsTr("Destination port")
                        field: "prompt.advancedDstPort"
                    }
                    FlagCheck {
                        text: qsTr("Protocol")
                        field: "prompt.advancedProtocol"
                    }
                    FlagCheck {
                        text: qsTr("User ID")
                        field: "prompt.advancedUid"
                    }
                    FlagCheck {
                        text: qsTr("Executable checksum")
                        field: "prompt.advancedChecksum"
                    }
                    Hint {
                        text: qsTr("Extra conditions of the advanced options, checked in advance. They also apply to automatic answers.")
                    }
                }
            }

            // ---- notifications ----
            Category {
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: page.notificationError.length > 0
                    type: Kirigami.MessageType.Error
                    text: Format.plain(page.notificationError)
                }
                Kirigami.FormLayout {
                    Layout.fillWidth: true

                    FlagCheck {
                        id: notificationsCheck
                        Kirigami.FormData.label: qsTr("Desktop notifications:")
                        text: qsTr("Enabled")
                        field: "ui.notifications"
                    }
                    FlagCheck {
                        Kirigami.FormData.label: qsTr("Notify me about:")
                        text: qsTr("Alerts sent by daemons")
                        field: "ui.notifyAlerts"
                        enabled: notificationsCheck.checked
                    }
                    FlagCheck {
                        id: missedCheck
                        text: qsTr("Connections answered automatically")
                        field: "ui.notifyMissedPrompts"
                        enabled: notificationsCheck.checked
                    }
                    FlagCheck {
                        text: qsTr("Remote nodes connecting and disconnecting")
                        field: "ui.notifyNodes"
                        enabled: notificationsCheck.checked
                    }
                    QQC2.Button {
                        text: qsTr("Send Test Notification")
                        icon.name: "preferences-desktop-notification-bell"
                        enabled: !page.testingNotification
                        onClicked: page.testNotification()
                    }
                    Hint {
                        text: qsTr("Shows the automatic answer notification below, even while notifications are off.")
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Automatic Answer Notification")
                    }
                    QQC2.TextArea {
                        id: templateArea
                        Kirigami.FormData.label: qsTr("Message:")
                        Layout.preferredWidth: page.fieldWidth
                        implicitHeight: Math.max(contentHeight + topPadding + bottomPadding, Kirigami.Units.gridUnit * 4)
                        enabled: notificationsCheck.checked && missedCheck.checked
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.Wrap
                        text: page.v("ui.missedPromptTemplate") || ""
                        onTextChanged: {
                            if (page.loaded && text !== page.v("ui.missedPromptTemplate")) {
                                page.set("ui.missedPromptTemplate", text)
                            }
                        }
                        Accessible.name: qsTr("Notification message")
                    }
                    Flow {
                        Kirigami.FormData.label: qsTr("Insert:")
                        Kirigami.FormData.labelAlignment: Qt.AlignTop
                        Layout.preferredWidth: page.fieldWidth
                        Layout.maximumWidth: page.fieldWidth
                        spacing: Kirigami.Units.smallSpacing
                        enabled: templateArea.enabled

                        Repeater {
                            model: page.placeholders
                            delegate: Kirigami.Chip {
                                required property var modelData
                                text: modelData.text
                                closable: false
                                checkable: false
                                onClicked: page.insertToken(modelData.token)
                                Accessible.description: modelData.token
                                QQC2.ToolTip.text: qsTr("Insert %1").arg(modelData.token)
                                QQC2.ToolTip.visible: hovered
                                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                            }
                        }
                    }
                    QQC2.Frame {
                        Kirigami.FormData.label: qsTr("Preview:")
                        Kirigami.FormData.labelAlignment: Qt.AlignTop
                        Layout.preferredWidth: page.fieldWidth
                        enabled: templateArea.enabled
                        padding: Kirigami.Units.largeSpacing

                        contentItem: RowLayout {
                            spacing: Kirigami.Units.largeSpacing

                            Kirigami.Icon {
                                Layout.alignment: Qt.AlignTop
                                source: "security-high"
                                implicitWidth: Kirigami.Units.iconSizes.medium
                                implicitHeight: Kirigami.Units.iconSizes.medium
                            }
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: Kirigami.Units.smallSpacing

                                PlainLabel {
                                    Layout.fillWidth: true
                                    text: (page.check.missedPrompt || {}).title || ""
                                    font.weight: Font.DemiBold
                                    elide: Text.ElideRight
                                }
                                PlainLabel {
                                    Layout.fillWidth: true
                                    text: (page.check.missedPrompt || {}).body || ""
                                    wrapMode: Text.Wrap
                                }
                            }
                        }
                    }
                    Hint {
                        text: qsTr("Shown for a sample connection of curl to kde.org on a remote node.")
                    }
                    QQC2.Button {
                        text: qsTr("Restore Default Message")
                        icon.name: "edit-undo"
                        enabled: templateArea.enabled && page.defaults.ui !== undefined
                            && page.v("ui.missedPromptTemplate") !== page.defaults.ui.missedPromptTemplate
                        onClicked: page.set("ui.missedPromptTemplate", page.defaults.ui.missedPromptTemplate)
                    }
                }
            }

            // ---- server ----
            Category {
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: Api.serverError.length > 0 && page.restartingOn === ""
                    type: Kirigami.MessageType.Error
                    // the advice fits the error: another program holds the
                    // address, and --socket makes the address field moot
                    text: Format.plain((Api.serverBusy
                        ? (page.addressOverride.length > 0
                            ? qsTr("%1\nDaemons cannot connect. Sentry tries again every few seconds: quit the program using this address (e.g. another firewall GUI), or start Sentry without --socket.")
                            : qsTr("%1\nDaemons cannot connect. Sentry tries again every few seconds: quit the program using this address (e.g. another firewall GUI), or choose another address."))
                        : (page.addressOverride.length > 0
                            ? qsTr("%1\nDaemons cannot connect. Sentry tries again every few seconds: check the server settings below, or start Sentry without --socket.")
                            : qsTr("%1\nDaemons cannot connect. Sentry tries again every few seconds: check the server settings below.")))
                        .arg(Api.serverError))
                }
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: page.addressOverride.length > 0
                    type: Kirigami.MessageType.Information
                    text: Format.plain(qsTr("Sentry listens on %1, given on the command line (--socket), until it is started without it. The address below is saved for those starts.")
                        .arg(page.addressOverride))
                }
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: page.endpointDirty
                    type: Kirigami.MessageType.Warning
                    text: qsTr("Daemons connect to the address and encryption set in their own configuration. Change them on each node first (Nodes, Configure), or they will stay disconnected.")
                        + (Api.onlineNodes > 0 ? " " + qsTr("%n node(s) connected now.", "", Api.onlineNodes) : "")
                }
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: page.serverDirty && !page.endpointDirty
                    type: Kirigami.MessageType.Warning
                    text: qsTr("Applying these changes restarts the server: connected daemons will reconnect.")
                }

                Kirigami.FormLayout {
                    Layout.fillWidth: true

                    RowLayout {
                        Kirigami.FormData.label: qsTr("Status:")
                        // long socket paths must not widen the form
                        Layout.preferredWidth: page.fieldWidth
                        Layout.maximumWidth: page.fieldWidth
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.BusyIndicator {
                            visible: page.restartingOn.length > 0
                            running: visible
                            implicitWidth: Kirigami.Units.iconSizes.small
                            implicitHeight: Kirigami.Units.iconSizes.small
                        }
                        Kirigami.Icon {
                            visible: page.restartingOn.length === 0
                            source: Api.listening ? "network-connect" : "network-disconnect"
                            implicitWidth: Kirigami.Units.iconSizes.small
                            implicitHeight: Kirigami.Units.iconSizes.small
                        }
                        PlainLabel {
                            id: statusLabel
                            Layout.fillWidth: true
                            Layout.maximumWidth: Math.ceil(implicitWidth)
                            text: page.restartingOn.length > 0
                                ? qsTr("Restarting on %1…").arg(page.restartingOn)
                                : Api.listening
                                    ? qsTr("Listening on %1").arg(Api.status.address || "")
                                    : qsTr("Not listening")
                            color: Api.listening || page.restartingOn.length > 0 ? Kirigami.Theme.textColor : Kirigami.Theme.negativeTextColor
                            elide: Text.ElideMiddle
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: truncated && statusHover.hovered
                            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                            HoverHandler {
                                id: statusHover
                            }
                        }
                        PlainLabel {
                            visible: Api.listening && page.restartingOn.length === 0
                            text: qsTr("· %n node(s)", "", Api.onlineNodes)
                            opacity: 0.7
                        }
                        Item {
                            Layout.fillWidth: true
                        }
                    }

                    Kirigami.ActionTextField {
                        id: addressField
                        Kirigami.FormData.label: qsTr("Listen on:")
                        Layout.preferredWidth: page.fieldWidth
                        text: page.v("server.address") || ""
                        placeholderText: qsTr("unix:///path/to/socket or IP:port")
                        onTextEdited: page.set("server.address", text)
                        rightActions: [
                            Kirigami.Action {
                                icon.name: "view-list-details"
                                text: qsTr("Common addresses")
                                tooltip: text
                                onTriggered: presetMenu.popup(addressField, addressField.width - presetMenu.implicitWidth, addressField.height)
                            }
                        ]
                        Accessible.name: qsTr("Server address")
                    }
                    FieldMessage {
                        field: "server.address"
                    }
                    Hint {
                        text: qsTr("Daemons connect to this address: unix:///path for a local socket, unix-abstract:name, IP:port, [IPv6]:port or host:port for TCP (remote daemons).")
                    }

                    ValueCombo {
                        Kirigami.FormData.label: qsTr("Encryption:")
                        field: "server.authType"
                        choices: page.authTypes
                    }
                    FieldMessage {
                        field: "server.authType"
                    }
                    FileField {
                        Kirigami.FormData.label: qsTr("Server certificate:")
                        visible: (page.v("server.authType") || "simple") !== "simple"
                        field: "server.serverCert"
                        dialogTitle: qsTr("Server Certificate")
                    }
                    FieldMessage {
                        field: "server.serverCert"
                    }
                    FileField {
                        Kirigami.FormData.label: qsTr("Server key:")
                        visible: (page.v("server.authType") || "simple") !== "simple"
                        field: "server.serverKey"
                        dialogTitle: qsTr("Server Private Key")
                    }
                    FieldMessage {
                        field: "server.serverKey"
                    }
                    FileField {
                        Kirigami.FormData.label: qsTr("CA certificate:")
                        visible: page.v("server.authType") === "tls-mutual"
                        field: "server.caCert"
                        dialogTitle: qsTr("Certificate Authority")
                    }
                    FieldMessage {
                        field: "server.caCert"
                    }
                    Hint {
                        visible: (page.v("server.authType") || "simple") !== "simple"
                        text: page.v("server.authType") === "tls-mutual"
                            ? qsTr("Daemons must use the same encryption, and present a certificate signed by this authority.")
                            : qsTr("Daemons must use the same encryption, and trust this certificate.")
                    }

                    ValueCombo {
                        Kirigami.FormData.label: qsTr("Largest message:")
                        field: "server.maxMessageMiB"
                        choices: page.messageSizes
                    }
                    FieldMessage {
                        field: "server.maxMessageMiB"
                    }
                    Hint {
                        text: qsTr("Daemons sending more at once (e.g. the connection list of a busy server) are disconnected.")
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Nodes")
                    }
                    RowLayout {
                        Kirigami.FormData.label: qsTr("Offline after:")
                        Kirigami.FormData.buddyFor: nodeTimeoutSpin
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.SpinBox {
                            id: nodeTimeoutSpin
                            from: 2
                            to: 600
                            editable: true
                            value: page.v("server.nodeTimeoutSecs") || 10
                            onValueModified: page.set("server.nodeTimeoutSecs", value)
                            Accessible.name: qsTr("Node timeout in seconds")
                        }
                        PlainLabel {
                            text: qsTr("seconds without news")
                        }
                    }
                    Hint {
                        text: qsTr("Daemons ping every second or so; a node silent for longer is shown offline.")
                    }
                }
            }

            // ---- database ----
            Category {
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: (Api.status.dbError || "").length > 0
                    type: Kirigami.MessageType.Error
                    text: Format.plain(qsTr("%1\nEvents are kept in memory until it can be opened.").arg(Api.status.dbError || ""))
                    actions: [
                        Kirigami.Action {
                            text: qsTr("Try Again")
                            icon.name: "view-refresh"
                            // settings.set opens the configured file again;
                            // the core's settings, not this page's snapshot
                            // (e.g. a remembered pause changed since)
                            onTriggered: {
                                const current = Api.call("settings.get")
                                if (current) {
                                    Api.call("settings.set", current)
                                }
                            }
                        }
                    ]
                }

                Kirigami.FormLayout {
                    Layout.fillWidth: true

                    QQC2.RadioButton {
                        Kirigami.FormData.label: qsTr("Store events:")
                        text: qsTr("In memory (lost when Sentry quits)")
                        checked: !page.dbFileMode
                        onToggled: {
                            if (checked) {
                                page.dbFileMode = false
                                page.set("db.file", "")
                            }
                        }
                    }
                    QQC2.RadioButton {
                        text: qsTr("In a file")
                        checked: page.dbFileMode
                        onToggled: {
                            if (checked) {
                                page.dbFileMode = true
                                if (page.lastDbFile.length === 0) {
                                    page.lastDbFile = page.defaultDbFile()
                                }
                                page.set("db.file", page.lastDbFile)
                            }
                        }
                    }
                    FileField {
                        Kirigami.FormData.label: qsTr("File:")
                        enabled: page.dbFileMode
                        field: "db.file"
                        dialogTitle: qsTr("Events Database")
                        nameFilters: [qsTr("SQLite databases (*.db *.sqlite *.sqlite3)"), qsTr("All files (*)")]
                        saveMode: true
                        placeholder: qsTr("/path/to/events.db")
                        onEdited: path => page.lastDbFile = path
                    }
                    FieldMessage {
                        field: "db.file"
                    }
                    Hint {
                        text: qsTr("Applied at once. Stored events and alerts are not copied: those kept in memory are lost, those in a file stay in that file.")
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Retention")
                    }
                    RowLayout {
                        Kirigami.FormData.label: qsTr("Age:")
                        Kirigami.FormData.buddyFor: maxDaysCheck
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.CheckBox {
                            id: maxDaysCheck
                            text: qsTr("Delete events older than")
                            checked: (page.v("db.maxDays") || 0) > 0
                            onToggled: page.set("db.maxDays", checked ? page.lastMaxDays : 0)
                        }
                        QQC2.SpinBox {
                            from: 1
                            to: 3650
                            editable: true
                            enabled: maxDaysCheck.checked
                            value: (page.v("db.maxDays") || 0) > 0 ? page.v("db.maxDays") : page.lastMaxDays
                            onValueModified: {
                                page.lastMaxDays = value
                                page.set("db.maxDays", value)
                            }
                            Accessible.name: qsTr("Days of events to keep")
                        }
                        PlainLabel {
                            text: qsTr("days")
                        }
                    }
                    RowLayout {
                        Kirigami.FormData.label: qsTr("Size:")
                        Kirigami.FormData.buddyFor: maxRowsCheck
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.CheckBox {
                            id: maxRowsCheck
                            text: qsTr("Keep at most")
                            checked: (page.v("db.maxRows") || 0) > 0
                            onToggled: page.set("db.maxRows", checked ? page.lastMaxRows : 0)
                        }
                        QQC2.SpinBox {
                            from: 100
                            to: 10000000
                            stepSize: 1000
                            editable: true
                            enabled: maxRowsCheck.checked
                            value: (page.v("db.maxRows") || 0) > 0 ? page.v("db.maxRows") : page.lastMaxRows
                            onValueModified: {
                                page.lastMaxRows = value
                                page.set("db.maxRows", value)
                            }
                            Accessible.name: qsTr("Maximum number of events")
                        }
                        PlainLabel {
                            text: qsTr("events")
                        }
                    }
                    Hint {
                        text: qsTr("Checked every minute. The limits also apply to alerts, and at most %1 alerts are kept.")
                            .arg(Number(10000).toLocaleString(Qt.locale(), "f", 0))
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Stored Data")
                    }
                    RowLayout {
                        Kirigami.FormData.label: qsTr("Events:")
                        spacing: Kirigami.Units.largeSpacing

                        PlainLabel {
                            text: qsTr("%n event(s) stored", "", Api.status.storedEvents || 0)
                        }
                        QQC2.Button {
                            text: qsTr("Delete All Events…")
                            icon.name: "edit-clear-history"
                            enabled: (Api.status.storedEvents || 0) > 0
                            onClicked: clearEventsDialog.open()
                        }
                    }
                }
            }

            // ---- behavior ----
            Category {
                Kirigami.FormLayout {
                    Layout.fillWidth: true

                    FlagCheck {
                        Kirigami.FormData.label: qsTr("System tray:")
                        text: qsTr("Keep running in the tray when the window is closed")
                        field: "ui.closeToTray"
                        enabled: page.trayAvailable
                    }
                    FlagCheck {
                        text: qsTr("Start hidden in the tray")
                        field: "ui.startHidden"
                        enabled: page.trayAvailable
                    }
                    Hint {
                        visible: !page.trayAvailable
                        text: qsTr("No system tray is available: the window is shown, and closing it quits Sentry.")
                    }
                    QQC2.CheckBox {
                        Kirigami.FormData.label: qsTr("Login:")
                        text: qsTr("Start Sentry automatically when I log in")
                        checked: page.autostartDraft
                        onToggled: page.autostartDraft = checked
                    }
                    Hint {
                        visible: page.autostartDraft
                        text: page.v("ui.startHidden") === true
                            ? qsTr("At login, Sentry starts hidden in the tray.")
                            : qsTr("At login, Sentry opens its window. Check “Start hidden in the tray” to start in the tray instead.")
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Interception")
                    }
                    FlagCheck {
                        Kirigami.FormData.label: qsTr("Pause:")
                        text: qsTr("Remember when interception is paused")
                        field: "ui.persistInterception"
                    }
                    Hint {
                        text: page.v("ui.persistInterception") === true
                            ? qsTr("A pause of every node (from the tray or the Events page) is remembered: after Sentry restarts, a daemon connecting while no other is connected is paused again. Pausing a single node is not remembered.")
                            : qsTr("Pausing interception only affects the daemons connected at that moment.")
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Views")
                    }
                    RowLayout {
                        Kirigami.FormData.label: qsTr("Live views:")
                        Kirigami.FormData.buddyFor: refreshCheck
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.CheckBox {
                            id: refreshCheck
                            text: qsTr("Refresh at most every")
                            checked: (page.v("ui.refreshSecs") || 0) > 0
                            onToggled: page.set("ui.refreshSecs", checked ? page.lastRefresh : 0)
                        }
                        QQC2.SpinBox {
                            from: 1
                            to: 60
                            editable: true
                            enabled: refreshCheck.checked
                            value: (page.v("ui.refreshSecs") || 0) > 0 ? page.v("ui.refreshSecs") : page.lastRefresh
                            onValueModified: {
                                page.lastRefresh = value
                                page.set("ui.refreshSecs", value)
                            }
                            Accessible.name: qsTr("Refresh interval in seconds")
                        }
                        PlainLabel {
                            text: qsTr("seconds")
                        }
                    }
                    Hint {
                        text: qsTr("Otherwise views refresh as soon as daemons send new data. A longer interval saves resources on busy systems.")
                    }
                }
            }
        }
    }

    // ---- components ---------------------------------------------------------------------

    /// A scrollable category of settings.
    component Category: QQC2.ScrollView {
        id: category

        default property alias content: column.data

        contentWidth: availableWidth
        QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

        ColumnLayout {
            width: category.availableWidth
            spacing: 0

            ColumnLayout {
                id: column
                Layout.fillWidth: true
                Layout.margins: Kirigami.Units.gridUnit
                spacing: Kirigami.Units.largeSpacing
            }
        }
    }

    /// Explanation under a field.
    component Hint: PlainLabel {
        Layout.fillWidth: true
        Layout.maximumWidth: page.fieldWidth
        font: Kirigami.Theme.smallFont
        // secondary text (disabledTextColor is for disabled controls)
        opacity: 0.7
        wrapMode: Text.Wrap
    }

    /// The core's error (or warning) about a field.
    component FieldMessage: PlainLabel {
        property string field
        readonly property string error: page.errorOf(field)
        readonly property string warning: page.warningOf(field)

        Layout.fillWidth: true
        Layout.maximumWidth: page.fieldWidth
        visible: text.length > 0
        text: error.length > 0 ? error : warning
        color: error.length > 0 ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.neutralTextColor
        font: Kirigami.Theme.smallFont
        wrapMode: Text.Wrap
    }

    component FlagCheck: QQC2.CheckBox {
        property string field
        checked: page.v(field) === true
        onToggled: page.set(field, checked)
    }

    /// A choice among `choices` ({value, text}). A value that isn't one of
    /// them (e.g. a hand-edited file) is shown as invalid, not as the first.
    component ValueCombo: QQC2.ComboBox {
        property string field
        property var choices: []
        readonly property var fieldValue: page.v(field)
        readonly property int found: choices.findIndex(c => c.value === fieldValue)

        textRole: "text"
        valueRole: "value"
        model: choices
        implicitContentWidthPolicy: QQC2.ComboBox.WidestText
        Layout.minimumWidth: Kirigami.Units.gridUnit * 8
        currentIndex: found
        displayText: Format.plain(found < 0 && fieldValue !== undefined ? qsTr("Invalid: %1").arg(fieldValue) : currentText)
        onActivated: page.set(field, currentValue)
    }

    /// A path with a Browse button.
    component FileField: RowLayout {
        id: ff

        property string field
        property string dialogTitle
        property var nameFilters: [qsTr("Certificates and keys (*.pem *.crt *.cert *.key)"), qsTr("All files (*)")]
        property bool saveMode: false
        property string placeholder: qsTr("/path/to/file.pem")

        signal edited(string path)

        Layout.preferredWidth: page.fieldWidth
        spacing: Kirigami.Units.smallSpacing

        QQC2.TextField {
            Layout.fillWidth: true
            text: page.v(ff.field) || ""
            placeholderText: ff.placeholder
            onTextEdited: {
                page.set(ff.field, text)
                ff.edited(text)
            }
            // (French puts a space before the colon)
            Accessible.name: ff.Kirigami.FormData.label.replace(/\s*:$/, "")
        }
        QQC2.Button {
            Layout.preferredWidth: implicitHeight
            icon.name: "document-open"
            text: qsTr("Browse…")
            display: QQC2.AbstractButton.IconOnly
            onClicked: page.browse(ff.field, ff.dialogTitle, ff.nameFilters, ff.saveMode)
            QQC2.ToolTip.text: text
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        }
    }

    // ---- menus and dialogs --------------------------------------------------------------

    QQC2.Menu {
        id: presetMenu

        Instantiator {
            model: page.addressPresets
            delegate: QQC2.MenuItem {
                required property var modelData
                text: qsTr("%1 — %2").arg(modelData.value).arg(modelData.text)
                onTriggered: page.set("server.address", modelData.value)
            }
            onObjectAdded: (index, object) => presetMenu.insertItem(index, object)
            onObjectRemoved: (index, object) => presetMenu.removeItem(object)
        }
    }

    QtDialogs.FileDialog {
        id: fileDialog

        property string field

        options: QtDialogs.FileDialog.DontConfirmOverwrite
        onAccepted: {
            const path = page.localPath(selectedFile)
            page.set(field, path)
            if (field === "db.file") {
                page.lastDbFile = path
            }
        }
    }

    Kirigami.PromptDialog {
        id: clearEventsDialog

        /// The events are being deleted: in the background (emptying a
        /// large database takes a while), and asked once.
        property bool busy: false

        title: qsTr("Delete All Events?")
        subtitle: busy ? qsTr("Deleting the events…")
            : qsTr("Every connection event stored in the database is deleted. Statistics start again from zero. This cannot be undone.")
        preferredWidth: Kirigami.Units.gridUnit * 24
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Delete All")
                icon.name: "edit-clear-history"
                enabled: !clearEventsDialog.busy
                onTriggered: {
                    // the page may be gone when it ends: the confirmation
                    // is still wanted
                    const win = applicationWindow()
                    const life = page._life
                    clearEventsDialog.busy = true
                    Api.request("events.clear", {}, ok => {
                        if (ok) {
                            win.notify(qsTr("All events deleted"))
                        }
                        if (life.alive) {
                            clearEventsDialog.busy = false
                            clearEventsDialog.close()
                        }
                    })
                }
            }
        ]
    }
}
