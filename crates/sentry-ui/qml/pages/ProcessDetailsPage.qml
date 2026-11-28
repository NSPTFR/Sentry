import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Live details of a process running on a node (the daemon's pid-monitor
/// task): command line, tree, checksums, memory, I/O, open files,
/// environment, memory maps, stack and status.
Kirigami.Page {
    id: page

    property string node
    property int pid: 0
    /// The executable that had this PID (e.g. in an old event), or "": a
    /// warning says when the PID now belongs to another program.
    property string expectedPath: ""
    /// Processes to choose from, [{node, pid}] (e.g. those of an
    /// application's events): with more than one, a list picks the one
    /// monitored.
    property var pids: []

    /// Last result of the task (the daemon's procmon.Process JSON).
    property var proc: null
    property date updated
    /// Running task id ("" when not monitoring) and the data it started with.
    property string taskId: ""
    property var taskData: null
    property string interval: "3s"
    /// Monitoring paused by the user.
    property bool paused: false
    /// The process is gone: nothing more to monitor.
    property bool exited: false
    property string errorText: ""
    property int retries: 0
    property var nodeRow: null

    readonly property bool nodeOnline: page.nodeRow !== null && page.nodeRow.online === true
    readonly property bool windowShown: {
        const w = applicationWindow()
        return w ? w.visible : false
    }
    /// The task runs while the page is shown and not paused.
    readonly property bool wanted: page.visible && page.windowShown && !page.paused && !page.exited
        && page.nodeOnline && page.pid > 0
        && (page.Kirigami.ColumnView.view ? page.Kirigami.ColumnView.inViewport : true)

    readonly property string path: page.proc ? String(page.proc.Path || "") : ""
    readonly property var args: page.proc && Array.isArray(page.proc.Args) ? page.proc.Args : []
    /// Process tree from init to this process: [{path, pid}].
    readonly property var tree: page.proc && Array.isArray(page.proc.Tree)
        ? page.proc.Tree.slice().reverse().map(t => ({ path: String(t.key || ""), pid: Number(t.value) || 0 }))
        : []
    /// Open files and environment variables of the last result: rows with
    /// a `key`, sorted. The lists show them through fdModel and envModel,
    /// which are updated in place (the views keep their position).
    property var descriptors: []
    property var env: []
    /// The last data they were read from: unchanged data is skipped.
    property string descriptorsJson: ""
    property string envJson: ""
    /// The open files shown: "all", "files" or "sockets".
    property string fdFilter: "all"

    title: Format.plain(page.path ? qsTr("%1 (%2)").arg(Format.basename(page.path)).arg(page.pid) : qsTr("Process %1").arg(page.pid))
    // a full-width page: its content doesn't fit a column
    Kirigami.ColumnView.fillWidth: true
    Kirigami.ColumnView.reservedSpace: 0
    padding: 0
    Kirigami.Theme.colorSet: Kirigami.Theme.View
    Kirigami.Theme.inherit: false

    actions: [
        Kirigami.Action {
            text: page.paused ? qsTr("Resume") : qsTr("Pause")
            icon.name: page.paused ? "media-playback-start" : "media-playback-pause"
            tooltip: page.paused ? qsTr("Resume monitoring this process") : qsTr("Stop updating these details")
            enabled: !page.exited && page.nodeOnline
            onTriggered: page.paused = !page.paused
        },
        Kirigami.Action {
            text: qsTr("Update Interval")
            icon.name: "chronometer"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            ChoiceAction {
                value: "1s"
                text: qsTr("Every second")
                current: page.interval
                onChosen: value => page.setInterval(value)
            }
            ChoiceAction {
                value: "3s"
                text: qsTr("Every 3 seconds")
                current: page.interval
                onChosen: value => page.setInterval(value)
            }
            ChoiceAction {
                value: "10s"
                text: qsTr("Every 10 seconds")
                current: page.interval
                onChosen: value => page.setInterval(value)
            }
        }
    ]

    /// One of exclusive choices (a submenu entry), checked when its `value`
    /// is `current`.
    component ChoiceAction: Kirigami.Action {
        property string value
        property string current
        signal chosen(string value)
        checkable: true
        checked: current === value
        onTriggered: {
            // triggering toggled `checked`: bind it again
            checked = Qt.binding(() => current === value)
            chosen(value)
        }
    }

    // ---- helpers ------------------------------------------------------------

    function descriptorKind(target) {
        if (target.startsWith("socket:")) return "socket"
        if (target.startsWith("pipe:")) return "pipe"
        if (target.startsWith("anon_inode:")) return "anon"
        if (target.startsWith("/dev/")) return "device"
        return "file"
    }

    function descriptorIcon(kind) {
        switch (kind) {
        case "socket": return "network-connect"
        case "pipe": return "format-text-direction-ltr"
        case "anon": return "unknown"
        case "device": return "drive-harddisk"
        default: return "text-x-generic"
        }
    }

    /// A memory size (the daemons send Statm values in bytes).
    function memory(key) {
        return Format.bytes(Number(page.stat("Statm", key)) || 0)
    }

    function stat(group, key) {
        return page.proc && page.proc[group] ? page.proc[group][key] : undefined
    }

    function count(n) {
        return Number(n || 0).toLocaleString(Qt.locale(), "f", 0)
    }

    /// Reads the open files and the environment of `p` (a result), when
    /// they changed.
    function readLists(p) {
        const fds = p && Array.isArray(p.Descriptors) ? p.Descriptors : []
        const fdJson = JSON.stringify(fds)
        if (fdJson !== page.descriptorsJson) {
            page.descriptorsJson = fdJson
            page.descriptors = fds.map(d => ({
                key: String(d.Name || ""),
                fd: String(d.Name || ""),
                target: String(d.SymLink || ""),
                size: Number(d.Size) || 0,
                kind: page.descriptorKind(String(d.SymLink || ""))
            })).sort((a, b) => Number(a.fd) - Number(b.fd))
            page.fillDescriptors()
        }
        const e = p && p.Env && typeof p.Env === "object" ? p.Env : {}
        const envJson = JSON.stringify(e)
        if (envJson !== page.envJson) {
            page.envJson = envJson
            page.env = Object.keys(e).sort().map(k => ({ key: k, name: k, value: String(e[k]) }))
            page.fillEnv()
        }
    }

    function fillDescriptors() {
        const f = page.fdFilter
        page.syncRows(fdModel, page.descriptors.filter(d => f === "all"
            || (f === "sockets" && d.kind === "socket")
            || (f === "files" && d.kind !== "socket")))
    }

    function fillEnv() {
        const t = envSearch.text.toLowerCase()
        page.syncRows(envModel, t ? page.env.filter(e => (e.name + "=" + e.value).toLowerCase().indexOf(t) >= 0) : page.env)
    }

    /// Makes `model` hold `rows` (each with a unique `key`), changing,
    /// moving, adding and removing rows in place: the view keeps its
    /// position, and rows that didn't change are left alone.
    function syncRows(model, rows) {
        const wanted = new Set(rows.map(r => r.key))
        for (let i = model.count - 1; i >= 0; i--) {
            if (!wanted.has(model.get(i).key)) {
                model.remove(i)
            }
        }
        for (let i = 0; i < rows.length; i++) {
            if (i < model.count && model.get(i).key === rows[i].key) {
                model.set(i, rows[i])
                continue
            }
            let j = -1
            for (let k = i + 1; k < model.count; k++) {
                if (model.get(k).key === rows[i].key) {
                    j = k
                    break
                }
            }
            if (j >= 0) {
                model.move(j, i, 1)
                model.set(i, rows[i])
            } else {
                model.insert(i, rows[i])
            }
        }
    }

    /// Monitors another process of `page.pids`.
    function choose(index) {
        const p = page.pids[index]
        if (!p || (p.pid === page.pid && p.node === page.node)) {
            return
        }
        page.stop()
        page.node = p.node
        page.pid = p.pid
        page.proc = null
        page.readLists(null)
        page.errorText = ""
        page.exited = false
        page.retries = 0
        page.readNode()
        syncTimer.restart()
    }

    function readNode() {
        for (let i = 0; ; i++) {
            const n = nodesModel.get(i)
            if (!n) {
                break
            }
            if (n.addr === page.node) {
                page.nodeRow = n
                return
            }
        }
        page.nodeRow = null
    }

    // ---- monitoring ---------------------------------------------------------

    function sync() {
        if (page.wanted && !page.taskId) {
            page.start()
        } else if (!page.wanted && page.taskId) {
            page.stop()
        }
    }

    function start() {
        page.taskData = { pid: String(page.pid), interval: page.interval }
        const r = Api.call("task.start", { node: page.node, name: "pid-monitor", data: page.taskData })
        if (r && r.task) {
            page.taskId = r.task
        } else {
            page.errorText = qsTr("Unable to monitor this process.")
        }
    }

    function stop() {
        if (!page.taskId) {
            return
        }
        const args = { node: page.node, task: page.taskId, name: "pid-monitor", data: page.taskData }
        page.taskId = ""
        if (page.nodeOnline) {
            Api.request("task.stop", args, null)
        }
    }

    function restart() {
        page.stop()
        restartTimer.restart()
    }

    function setInterval(value) {
        if (page.interval !== value) {
            page.interval = value
            if (page.taskId) {
                page.restart()
            }
        }
    }

    function retry() {
        page.errorText = ""
        page.exited = false
        page.paused = false
        page.retries = 0
        page.readNode()
        page.sync()
    }

    function onTask(p) {
        if (!page.taskId || p.task !== page.taskId) {
            return
        }
        if (p.code === 1) {
            const msg = String(p.data || "")
            if (msg.indexOf("already exists") >= 0 && page.retries < 2) {
                // left over from an earlier session (the daemon keeps it):
                // stop it and start again
                page.retries++
                page.restart()
                return
            }
            page.stop()
            if (/no longer running|no such process|not found/i.test(msg)) {
                page.exited = true
            } else {
                page.errorText = qsTr("Unable to load the process details: %1").arg(msg)
            }
            return
        }
        try {
            page.proc = JSON.parse(p.data)
            page.readLists(page.proc)
            page.updated = new Date()
            page.errorText = ""
            page.retries = 0
        } catch (e) {
            page.errorText = qsTr("Invalid data from the node: %1").arg(e.message)
        }
    }

    // debounced: the page briefly leaves the viewport while pages move
    onWantedChanged: syncTimer.restart()

    Timer {
        id: restartTimer
        interval: 1000
        onTriggered: page.sync()
    }

    Timer {
        id: syncTimer
        interval: Kirigami.Units.humanMoment / 4
        onTriggered: page.sync()
    }

    onFdFilterChanged: page.fillDescriptors()

    ListModel {
        id: fdModel
    }

    ListModel {
        id: envModel
    }

    SentryListModel {
        id: nodesModel
        source: "nodes"
    }

    Connections {
        target: nodesModel
        function onModelReset() {
            page.readNode()
        }
    }

    Connections {
        target: Api
        function onEvent(topic, payload) {
            if (topic === "task" && payload) {
                page.onTask(payload)
            } else if (topic === "status" && payload && payload.node === page.node) {
                if (payload.event === "disconnected") {
                    // the core forgot the task
                    page.taskId = ""
                } else if (payload.event === "connected") {
                    Qt.callLater(page.sync)
                }
            }
        }
    }

    /// Read-only monospace text that keeps its scroll position on updates.
    /// The text is only laid out while `active` (its tab is shown): long
    /// texts (memory maps) take a while.
    component MonoText: QQC2.ScrollView {
        id: mono
        property string text
        property bool active: false
        function show() {
            if (!mono.active || area.text === mono.text) {
                return
            }
            const f = mono.contentItem
            const y = f ? f.contentY : 0
            area.text = mono.text
            if (f && y > 0) {
                f.contentY = Math.min(y, Math.max(0, f.contentHeight - f.height))
            }
        }
        onTextChanged: show()
        onActiveChanged: show()
        QQC2.TextArea {
            id: area
            readOnly: true
            selectByMouse: true
            wrapMode: TextEdit.NoWrap
            textFormat: TextEdit.PlainText
            font: Kirigami.Theme.fixedWidthFont
            background: null
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        Kirigami.InlineMessage {
            id: message
            readonly property bool offline: page.nodeRow === null || !page.nodeOnline
            visible: offline || page.exited || page.errorText.length > 0
            position: Kirigami.InlineMessage.Position.Header
            type: page.exited ? Kirigami.MessageType.Information
                : offline ? Kirigami.MessageType.Warning
                : Kirigami.MessageType.Error
            text: Format.plain(offline
                ? (page.nodeRow === null
                    ? qsTr("The node %1 is not connected: the process details can't be loaded.").arg(page.node)
                    : qsTr("The node %1 is offline.").arg(page.nodeRow.name || page.node))
                : page.exited ? qsTr("The process has exited.")
                : page.errorText)
            actions: [
                Kirigami.Action {
                    text: qsTr("Try Again")
                    icon.name: "view-refresh"
                    visible: !page.exited && !message.offline
                    onTriggered: page.retry()
                }
            ]
            Layout.fillWidth: true
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            type: Kirigami.MessageType.Warning
            visible: page.expectedPath.length > 0 && page.path.length > 0 && page.path !== page.expectedPath
            text: Format.plain(qsTr("PID %1 now belongs to %2, not to %3: that process has probably exited and its PID was reused.")
                .arg(page.pid).arg(page.path).arg(page.expectedPath))
        }

        // the processes of an application (several PIDs): shown whatever
        // the chosen one's state, so an exited PID never traps the user
        RowLayout {
            visible: page.pids.length > 1
            spacing: Kirigami.Units.smallSpacing
            Layout.fillWidth: true
            Layout.leftMargin: Kirigami.Units.largeSpacing * 2
            Layout.rightMargin: Kirigami.Units.largeSpacing * 2
            Layout.topMargin: Kirigami.Units.largeSpacing

            PlainLabel {
                text: qsTr("Process:")
            }
            QQC2.ComboBox {
                id: pidCombo
                readonly property bool severalNodes: page.pids.some(p => p.node !== page.pids[0].node)
                model: page.pids.map(p => pidCombo.severalNodes
                    ? Format.plain(qsTr("PID %1 on %2").arg(p.pid).arg(p.node)) : qsTr("PID %1").arg(p.pid))
                currentIndex: page.pids.findIndex(p => p.pid === page.pid && p.node === page.node)
                onActivated: index => page.choose(index)
                Accessible.name: qsTr("Process")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("The processes of this application: choose the one to inspect")
            }
            Item {
                Layout.fillWidth: true
            }
        }

        // header: icon, name, command line
        RowLayout {
            visible: page.proc !== null
            spacing: Kirigami.Units.largeSpacing
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.largeSpacing * 2

            Kirigami.Icon {
                source: Format.basename(page.path) || "application-x-executable"
                fallback: "application-x-executable"
                Layout.preferredWidth: Kirigami.Units.iconSizes.large
                Layout.preferredHeight: Kirigami.Units.iconSizes.large
                Layout.alignment: Qt.AlignTop
            }

            ColumnLayout {
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true

                RowLayout {
                    Layout.fillWidth: true
                    PlainHeading {
                        level: 2
                        text: Format.basename(page.path) || qsTr("Process %1").arg(page.pid)
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                    PlainLabel {
                        text: page.exited ? qsTr("Exited")
                            : page.paused ? qsTr("Paused")
                            : page.taskId ? qsTr("Updated at %1").arg(Qt.formatTime(page.updated, "hh:mm:ss"))
                            : ""
                        color: Kirigami.Theme.disabledTextColor
                        font: Kirigami.Theme.smallFont
                    }
                }
                PlainSelectableLabel {
                    text: page.args.join(" ")
                    font: Kirigami.Theme.fixedWidthFont
                    wrapMode: Text.WrapAnywhere
                    Layout.fillWidth: true
                }
                PlainLabel {
                    visible: page.path.length > 0 && page.args.indexOf(page.path) < 0
                    text: page.path
                    color: Kirigami.Theme.disabledTextColor
                    elide: Text.ElideMiddle
                    Layout.fillWidth: true
                }
            }
        }

        QQC2.TabBar {
            id: tabs
            visible: page.proc !== null
            Layout.fillWidth: true
            Kirigami.Theme.colorSet: Kirigami.Theme.Window
            Kirigami.Theme.inherit: false

            QQC2.TabButton { text: qsTr("General"); width: implicitWidth }
            QQC2.TabButton { text: qsTr("Open Files (%1)").arg(page.descriptors.length); width: implicitWidth }
            QQC2.TabButton { text: qsTr("Environment (%1)").arg(page.env.length); width: implicitWidth }
            QQC2.TabButton { text: qsTr("Memory Maps"); width: implicitWidth }
            QQC2.TabButton { text: qsTr("Stack"); width: implicitWidth }
            QQC2.TabButton { text: qsTr("Status"); width: implicitWidth }
        }

        Kirigami.Separator {
            visible: page.proc !== null
            Layout.fillWidth: true
        }

        StackLayout {
            visible: page.proc !== null
            currentIndex: tabs.currentIndex
            Layout.fillWidth: true
            Layout.fillHeight: true

            // General
            QQC2.ScrollView {
                id: generalView
                padding: Kirigami.Units.largeSpacing * 2
                QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff
                contentWidth: availableWidth

                Kirigami.FormLayout {
                    width: generalView.availableWidth

                    PlainSelectableLabel {
                        Kirigami.FormData.label: qsTr("Executable:")
                        text: page.path
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                    PlainSelectableLabel {
                        Kirigami.FormData.label: qsTr("Working directory:")
                        text: page.proc ? String(page.proc.CWD || "") : ""
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Process ID:")
                        text: String(page.pid)
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("User ID:")
                        visible: page.proc !== null && page.proc.UID !== undefined
                        text: page.proc ? String(page.proc.UID) : ""
                    }
                    ColumnLayout {
                        Kirigami.FormData.label: qsTr("Parents:")
                        visible: page.tree.length > 1
                        spacing: 0
                        Repeater {
                            id: treeRepeater
                            model: page.tree
                            delegate: RowLayout {
                                required property var modelData
                                required property int index
                                spacing: Kirigami.Units.smallSpacing
                                Layout.leftMargin: index * Kirigami.Units.gridUnit
                                PlainLabel {
                                    visible: index > 0
                                    text: "└"
                                    color: Kirigami.Theme.disabledTextColor
                                }
                                PlainLabel {
                                    text: modelData.path || qsTr("(unknown)")
                                    font.bold: index === page.tree.length - 1
                                }
                                PlainLabel {
                                    text: modelData.pid
                                    color: Kirigami.Theme.disabledTextColor
                                }
                            }
                        }
                    }
                    PlainSelectableLabel {
                        Kirigami.FormData.label: qsTr("MD5:")
                        readonly property string hash: page.stat("Checksums", "process.hash.md5") || ""
                        visible: hash.length > 0
                        text: hash
                        font: Kirigami.Theme.fixedWidthFont
                        Layout.fillWidth: true
                    }
                    PlainSelectableLabel {
                        Kirigami.FormData.label: qsTr("SHA1:")
                        readonly property string hash: page.stat("Checksums", "process.hash.sha1") || ""
                        visible: hash.length > 0
                        text: hash
                        font: Kirigami.Theme.fixedWidthFont
                        Layout.fillWidth: true
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Memory")
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Resident:")
                        text: page.memory("Resident")
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Shared:")
                        text: page.memory("Shared")
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Virtual:")
                        text: page.memory("Size")
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Code:")
                        text: page.memory("Text")
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Data and stack:")
                        text: page.memory("Data")
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: qsTr("Input and Output")
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Read:")
                        text: qsTr("%1 (%2 from storage)").arg(Format.bytes(page.stat("IOStats", "RChar")))
                            .arg(Format.bytes(page.stat("IOStats", "ReadBytes")))
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("Written:")
                        text: qsTr("%1 (%2 to storage)").arg(Format.bytes(page.stat("IOStats", "WChar")))
                            .arg(Format.bytes(page.stat("IOStats", "WriteBytes")))
                    }
                    PlainLabel {
                        Kirigami.FormData.label: qsTr("System calls:")
                        text: qsTr("%1 reads, %2 writes").arg(page.count(page.stat("IOStats", "SyscallRead")))
                            .arg(page.count(page.stat("IOStats", "SyscallWrite")))
                    }
                }
            }

            // Open files
            ColumnLayout {
                spacing: 0

                QQC2.ToolBar {
                    Layout.fillWidth: true
                    RowLayout {
                        anchors.fill: parent
                        spacing: Kirigami.Units.smallSpacing
                        QQC2.ButtonGroup { id: fdFilterGroup }
                        QQC2.ToolButton {
                            text: qsTr("All")
                            checkable: true
                            checked: page.fdFilter === "all"
                            QQC2.ButtonGroup.group: fdFilterGroup
                            onClicked: page.fdFilter = "all"
                        }
                        QQC2.ToolButton {
                            text: qsTr("Files")
                            icon.name: "text-x-generic"
                            checkable: true
                            checked: page.fdFilter === "files"
                            QQC2.ButtonGroup.group: fdFilterGroup
                            onClicked: page.fdFilter = "files"
                        }
                        QQC2.ToolButton {
                            text: qsTr("Sockets")
                            icon.name: "network-connect"
                            checkable: true
                            checked: page.fdFilter === "sockets"
                            QQC2.ButtonGroup.group: fdFilterGroup
                            onClicked: page.fdFilter = "sockets"
                        }
                        Item { Layout.fillWidth: true }
                    }
                }

                QQC2.ScrollView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true

                    ListView {
                        id: fdList
                        clip: true
                        model: fdModel
                        delegate: QQC2.ItemDelegate {
                            id: fdItem
                            required property string fd
                            required property string target
                            required property real size
                            required property string kind
                            width: ListView.view.width
                            leftPadding: Kirigami.Units.largeSpacing * 2
                            rightPadding: Kirigami.Units.largeSpacing * 2
                            Accessible.name: qsTr("File descriptor %1: %2").arg(fdItem.fd).arg(fdItem.target)
                            contentItem: RowLayout {
                                spacing: Kirigami.Units.largeSpacing
                                PlainLabel {
                                    text: fdItem.fd
                                    font: Kirigami.Theme.fixedWidthFont
                                    horizontalAlignment: Text.AlignRight
                                    color: Kirigami.Theme.disabledTextColor
                                    Layout.preferredWidth: Kirigami.Units.gridUnit * 2
                                }
                                Kirigami.Icon {
                                    source: page.descriptorIcon(fdItem.kind)
                                    Layout.preferredWidth: Kirigami.Units.iconSizes.small
                                    Layout.preferredHeight: Kirigami.Units.iconSizes.small
                                }
                                PlainLabel {
                                    text: fdItem.target
                                    elide: Text.ElideMiddle
                                    Layout.fillWidth: true
                                }
                                PlainLabel {
                                    visible: fdItem.size > 0
                                    text: Format.bytes(fdItem.size)
                                    color: Kirigami.Theme.disabledTextColor
                                }
                            }
                            QQC2.ToolTip.visible: hovered && fdItem.target.length > 0
                            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                            QQC2.ToolTip.text: Format.plain(fdItem.target)
                        }

                        Kirigami.PlaceholderMessage {
                            anchors.centerIn: parent
                            width: parent.width - Kirigami.Units.gridUnit * 4
                            visible: fdList.count === 0
                            icon.name: "document-open"
                            text: qsTr("No open files")
                        }
                    }
                }
            }

            // Environment
            ColumnLayout {
                spacing: 0

                QQC2.ToolBar {
                    Layout.fillWidth: true
                    Kirigami.SearchField {
                        id: envSearch
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        width: Math.min(parent.width, Kirigami.Units.gridUnit * 18)
                        placeholderText: qsTr("Filter variables…")
                        onTextChanged: page.fillEnv()
                    }
                }

                QQC2.ScrollView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true

                    ListView {
                        id: envList
                        clip: true
                        model: envModel
                        delegate: QQC2.ItemDelegate {
                            id: envItem
                            required property string name
                            required property string value
                            width: ListView.view.width
                            leftPadding: Kirigami.Units.largeSpacing * 2
                            rightPadding: Kirigami.Units.largeSpacing * 2
                            Accessible.name: envItem.name + "=" + envItem.value
                            contentItem: ColumnLayout {
                                spacing: 0
                                PlainLabel {
                                    text: envItem.name
                                    font.bold: true
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                                PlainSelectableLabel {
                                    text: envItem.value
                                    font: Kirigami.Theme.fixedWidthFont
                                    wrapMode: Text.WrapAnywhere
                                    Layout.fillWidth: true
                                }
                            }
                        }

                        Kirigami.PlaceholderMessage {
                            anchors.centerIn: parent
                            width: parent.width - Kirigami.Units.gridUnit * 4
                            visible: envList.count === 0
                            icon.name: "format-list-unordered"
                            text: envSearch.text ? qsTr("No matching variables") : qsTr("No environment variables")
                        }
                    }
                }
            }

            MonoText {
                active: tabs.currentIndex === 3
                text: page.proc ? String(page.proc.Maps || "") : ""
            }
            MonoText {
                active: tabs.currentIndex === 4
                text: page.proc ? String(page.proc.Stack || "") : ""
            }
            MonoText {
                active: tabs.currentIndex === 5
                text: page.proc ? String(page.proc.Status || "") : ""
            }
        }

        // before the first result
        Item {
            visible: page.proc === null
            Layout.fillWidth: true
            Layout.fillHeight: true

            Kirigami.LoadingPlaceholder {
                anchors.centerIn: parent
                visible: page.taskId !== "" && page.errorText.length === 0
                text: qsTr("Loading the process details…")
            }
            Kirigami.PlaceholderMessage {
                anchors.centerIn: parent
                width: parent.width - Kirigami.Units.gridUnit * 4
                visible: page.taskId === "" || page.errorText.length > 0
                icon.name: page.exited ? "process-stop" : "view-process-tree"
                text: Format.plain(page.exited ? qsTr("The process has exited")
                    : page.paused ? qsTr("Monitoring paused")
                    : qsTr("No details for process %1").arg(page.pid))
            }
        }
    }

    Component.onCompleted: {
        page.readNode()
        syncTimer.restart()
    }

    Component.onDestruction: page.stop()
}
