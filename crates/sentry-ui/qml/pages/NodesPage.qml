import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// The daemons ("nodes") connected to the GUI: identity, versions,
/// counters, the interception (pause) switch, a live system monitor and
/// per-node actions (configuration, sockets, rules).
Kirigami.ScrollablePage {
    id: page

    property bool selftest: false

    /// Rows of the nodes source, and the same by address.
    property var nodes: []
    property var nodeMap: ({})
    /// Addresses of the nodes: the cards' model, only replaced when the
    /// set of nodes changes so that cards (and their menus) survive the
    /// frequent counter updates.
    property var addrs: []

    /// Node monitor. `monitored`: addresses the user wants to monitor;
    /// `monitorTasks`: running node-monitor tasks (address -> task id);
    /// `monitorData`: last system information per address.
    property var monitored: ({})
    property var monitorTasks: ({})
    property var monitorData: ({})
    property var monitorRetries: ({})
    readonly property string monitorInterval: "5s"

    /// Interception state requested per address, until the daemon replies.
    property var interceptionRequests: ({})

    /// Tasks only run while the page is shown.
    readonly property bool active: page.visible && page.windowShown
        && (page.Kirigami.ColumnView.view ? page.Kirigami.ColumnView.inViewport : true)
    readonly property bool windowShown: {
        const w = applicationWindow()
        return w ? w.visible : false
    }
    readonly property string guiVersion: (Api.call("app.info") || {}).version || ""
    /// Replies may arrive after the page is gone.
    property var _life: ({ alive: true })

    title: qsTr("Nodes")

    /// Label of a value in the node cards.
    component Key: PlainLabel {
        color: Kirigami.Theme.disabledTextColor
        Layout.alignment: Qt.AlignRight | Qt.AlignTop
    }

    component Value: PlainLabel {
        elide: Text.ElideRight
        Layout.fillWidth: true
        Layout.preferredWidth: Kirigami.Units.gridUnit * 8
    }

    /// Used/total bar (memory, swap).
    component Meter: ColumnLayout {
        property real total: 0
        property real free: 0
        property bool loaded: false
        spacing: 0
        Layout.fillWidth: true
        Layout.preferredWidth: Kirigami.Units.gridUnit * 8
        QQC2.ProgressBar {
            from: 0
            to: 1
            indeterminate: !parent.loaded
            value: parent.total > 0 ? (parent.total - parent.free) / parent.total : 0
            Layout.fillWidth: true
        }
        PlainLabel {
            text: !parent.loaded ? qsTr("Waiting for the node…")
                : parent.total > 0
                    ? qsTr("%1 used of %2 (%3%)").arg(Format.bytes(parent.total - parent.free))
                        .arg(Format.bytes(parent.total))
                        .arg(Math.round((parent.total - parent.free) * 100 / parent.total))
                    : qsTr("none")
            font: Kirigami.Theme.smallFont
            color: Kirigami.Theme.disabledTextColor
            elide: Text.ElideRight
            Layout.fillWidth: true
        }
    }

    // ---- data ---------------------------------------------------------------

    function readNodes() {
        const out = []
        const map = {}
        for (let i = 0; ; i++) {
            const n = nodesModel.get(i)
            if (!n) {
                break
            }
            out.push(n)
            map[n.addr] = n
        }
        page.nodes = out
        page.nodeMap = map
        const addrs = out.map(n => n.addr)
        if (addrs.join("\n") !== page.addrs.join("\n")) {
            page.addrs = addrs
        }
        page.syncMonitors()
    }

    function nodeTitle(addr) {
        const n = page.nodeMap[addr]
        return n && n.name ? n.name : addr
    }

    /// "major.minor" of a version string, or "" when it has another shape.
    function majorMinor(v) {
        const p = String(v || "").split(".")
        return p.length >= 2 ? p[0] + "." + p[1] : ""
    }

    function logLevelText(level) {
        const names = [qsTr("Debug"), qsTr("Info"), qsTr("Important"), qsTr("Warning"), qsTr("Error"), qsTr("Fatal")]
        return names[level] || String(level)
    }

    function count(n) {
        return Number(n || 0).toLocaleString(Qt.locale(), "f", 0)
    }

    function dateText(secs) {
        return secs ? new Date(secs * 1000).toLocaleString(Qt.locale(), Locale.ShortFormat) : ""
    }

    // ---- interception -------------------------------------------------------

    function interceptionState(addr) {
        const r = page.interceptionRequests[addr]
        if (r !== undefined) {
            return r
        }
        const n = page.nodeMap[addr]
        return n ? n.interception === true : false
    }

    function setInterception(addr, enable) {
        const req = Object.assign({}, page.interceptionRequests)
        req[addr] = enable
        page.interceptionRequests = req
        const life = page._life
        Api.request("node.interception", { node: addr, enable: enable }, (ok, result) => {
            if (!life.alive) {
                return
            }
            // the node changed once its daemon replied: show that state
            nodesModel.refresh()
            const done = Object.assign({}, page.interceptionRequests)
            delete done[addr]
            page.interceptionRequests = done
            if (ok) {
                applicationWindow().notify(enable
                    ? qsTr("%1: interception resumed").arg(page.nodeTitle(addr))
                    : qsTr("%1: interception paused, connections are no longer filtered").arg(page.nodeTitle(addr)))
            }
        }, page)
    }

    // ---- node monitor -------------------------------------------------------

    function monitorArgs(addr) {
        return { node: addr, interval: page.monitorInterval }
    }

    function setMonitored(addr, on) {
        const m = Object.assign({}, page.monitored)
        if (on) {
            m[addr] = true
        } else {
            delete m[addr]
            const d = Object.assign({}, page.monitorData)
            delete d[addr]
            page.monitorData = d
        }
        page.monitored = m
        page.syncMonitors()
    }

    function stopMonitorTask(addr, task) {
        Api.request("task.stop", { node: addr, task: task, name: "node-monitor", data: page.monitorArgs(addr) }, null)
    }

    /// Starts or stops node-monitor tasks so that exactly the monitored,
    /// online nodes are monitored while the page is shown.
    function syncMonitors() {
        const tasks = Object.assign({}, page.monitorTasks)
        let changed = false
        for (const addr of Object.keys(tasks)) {
            const n = page.nodeMap[addr]
            if (!page.active || !page.monitored[addr] || !n || !n.online) {
                if (n && n.online) {
                    page.stopMonitorTask(addr, tasks[addr])
                }
                delete tasks[addr]
                changed = true
            }
        }
        if (page.active) {
            for (const addr of Object.keys(page.monitored)) {
                const n = page.nodeMap[addr]
                if (tasks[addr] || !n || !n.online) {
                    continue
                }
                const r = Api.call("task.start", { node: addr, name: "node-monitor", data: page.monitorArgs(addr) })
                if (r && r.task) {
                    tasks[addr] = r.task
                    changed = true
                }
            }
        }
        if (changed) {
            page.monitorTasks = tasks
        }
    }

    function taskAddr(task) {
        for (const addr of Object.keys(page.monitorTasks)) {
            if (page.monitorTasks[addr] === task) {
                return addr
            }
        }
        return ""
    }

    /// Sysinfo (Go syscall.Sysinfo_t) -> sizes in bytes and real loads.
    function sysinfo(s) {
        const unit = Number(s.Unit) || 1
        const bytes = k => (Number(s[k]) || 0) * unit
        return {
            totalRam: bytes("Totalram"), freeRam: bytes("Freeram"),
            totalSwap: bytes("Totalswap"), freeSwap: bytes("Freeswap"),
            // the kernel's fixed-point loads: 1.0 == 65536
            loads: (s.Loads || []).slice(0, 3).map(l => (Number(l) || 0) / 65536),
            uptime: Number(s.Uptime) || 0,
            procs: Number(s.Procs) || 0,
            error: ""
        }
    }

    function onTaskResult(p) {
        const addr = page.taskAddr(p.task)
        if (!addr) {
            return
        }
        const data = Object.assign({}, page.monitorData)
        if (p.code === 1) {
            const msg = String(p.data || "")
            const retries = page.monitorRetries[addr] || 0
            if (msg.indexOf("already exists") >= 0 && retries < 2) {
                // left over from a previous session: stop it, then start again
                const r = Object.assign({}, page.monitorRetries)
                r[addr] = retries + 1
                page.monitorRetries = r
                const tasks = Object.assign({}, page.monitorTasks)
                delete tasks[addr]
                page.monitorTasks = tasks
                page.stopMonitorTask(addr, p.task)
                retryTimer.restart()
                return
            }
            data[addr] = Object.assign({}, data[addr] || {}, { error: msg })
        } else {
            try {
                data[addr] = page.sysinfo(JSON.parse(p.data))
                if (page.monitorRetries[addr]) {
                    const r = Object.assign({}, page.monitorRetries)
                    delete r[addr]
                    page.monitorRetries = r
                }
            } catch (e) {
                data[addr] = Object.assign({}, data[addr] || {}, { error: qsTr("Invalid data: %1").arg(e.message) })
            }
        }
        page.monitorData = data
    }

    /// The node went away: the core forgot its tasks, and its last system
    /// information is stale. Monitoring starts again when it comes back.
    function forgetTasks(addr) {
        if (page.monitorTasks[addr]) {
            const tasks = Object.assign({}, page.monitorTasks)
            delete tasks[addr]
            page.monitorTasks = tasks
        }
        if (page.monitorData[addr]) {
            const data = Object.assign({}, page.monitorData)
            delete data[addr]
            page.monitorData = data
        }
    }

    // ---- actions ------------------------------------------------------------

    function configure(addr) {
        configDialog.openFor(addr)
    }

    function exportRules(addr) {
        exportDialog.node = addr
        exportDialog.open()
    }

    function importRules(addr) {
        importDialog.node = addr
        importDialog.open()
    }

    function confirmForget(addr) {
        forgetDialog.node = addr
        forgetDialog.open()
    }

    function forget(addr) {
        if (Api.call("node.forget", { node: addr }) !== undefined) {
            if (page.monitored[addr]) {
                page.setMonitored(addr, false)
            }
            applicationWindow().notify(qsTr("%1 removed from the list").arg(page.nodeTitle(addr)))
        }
    }

    function localPath(url) {
        return decodeURIComponent(String(url).replace(/^file:\/\//, ""))
    }

    // debounced: the page briefly leaves the viewport while pages move
    onActiveChanged: syncTimer.restart()

    SentryListModel {
        id: nodesModel
        source: "nodes"
    }

    Connections {
        target: nodesModel
        function onModelReset() {
            page.readNodes()
        }
    }

    Connections {
        target: Api
        function onEvent(topic, payload) {
            if (topic === "task" && payload) {
                page.onTaskResult(payload)
            } else if (topic === "status" && payload && payload.node) {
                if (payload.event === "disconnected") {
                    // the core forgets its tasks: start again on reconnection
                    page.forgetTasks(payload.node)
                } else {
                    Qt.callLater(page.syncMonitors)
                }
            }
        }
    }

    Timer {
        id: retryTimer
        interval: 1500
        onTriggered: page.syncMonitors()
    }

    Timer {
        id: syncTimer
        interval: Kirigami.Units.humanMoment / 4
        onTriggered: page.syncMonitors()
    }

    NodeConfigDialog {
        id: configDialog
        onSaved: nodesModel.refresh()
    }

    FolderDialog {
        id: importDialog
        property string node
        title: Format.plain(qsTr("Import Rules to %1").arg(page.nodeTitle(node)))
        onAccepted: {
            const dir = page.localPath(selectedFolder)
            const addr = importDialog.node
            const life = page._life
            Api.request("rules.import", { dir: dir, node: addr }, (ok, res) => {
                if (ok && life.alive) {
                    applicationWindow().notify(
                        qsTr("%n rule(s) imported to %1", "", res.rules).arg(page.nodeTitle(addr)))
                }
            })
        }
    }

    Kirigami.PromptDialog {
        id: forgetDialog
        property string node
        title: Format.plain(qsTr("Remove %1?").arg(page.nodeTitle(node)))
        subtitle: qsTr("This node is offline. It is removed from the list until it connects again; its events are kept.")
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Remove")
                icon.name: "edit-delete-remove"
                onTriggered: {
                    forgetDialog.close()
                    page.forget(forgetDialog.node)
                }
            }
        ]
    }

    FolderDialog {
        id: exportDialog
        property string node
        title: Format.plain(qsTr("Export the Rules of %1").arg(page.nodeTitle(node)))
        onAccepted: {
            const dir = page.localPath(selectedFolder)
            const r = Api.call("rules.export", { dir: dir, node: exportDialog.node })
            if (r) {
                const skipped = r.skipped || []
                applicationWindow().notify(Format.rulesExported(r.exported, skipped, dir), skipped.length > 0 ? "long" : undefined)
            }
        }
    }

    ListView {
        id: cards

        model: page.addrs
        spacing: Kirigami.Units.largeSpacing * 2
        topMargin: Kirigami.Units.largeSpacing * 2
        bottomMargin: Kirigami.Units.largeSpacing * 2
        leftMargin: Kirigami.Units.largeSpacing * 2
        rightMargin: Kirigami.Units.largeSpacing * 2
        keyNavigationEnabled: false
        currentIndex: -1

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: cards.count === 0
            icon.name: Api.listening ? "network-disconnect" : "dialog-error"
            text: Api.listening ? qsTr("No node connected") : qsTr("Not listening for daemons")
            explanation: Format.plain(Api.listening
                ? qsTr("Sentry daemons connect to this application at %1. Start the daemon and make sure the Server.Address of its configuration (usually /etc/sentryd/default-config.json) is this address.").arg(Api.status.address || "")
                : (Api.status.error || qsTr("The server address can be changed in the settings.")))
            helpfulAction: Kirigami.Action {
                text: qsTr("Server Settings")
                icon.name: "configure"
                onTriggered: applicationWindow().showServerSettings()
            }
        }

        // An AbstractCard: Kirigami.Card's empty banner header has a
        // negative height, which draws the content over the top border.
        delegate: Kirigami.AbstractCard {
            id: card

            required property string modelData
            readonly property string addr: modelData
            readonly property var node: page.nodeMap[addr] || ({})
            readonly property bool online: node.online === true
            readonly property bool intercepting: page.interceptionState(addr)
            readonly property bool monitoring: page.monitored[addr] === true
            readonly property var mon: page.monitorData[addr] || null
            readonly property bool versionMismatch: page.majorMinor(node.daemonVersion) !== ""
                && page.majorMinor(page.guiVersion) !== ""
                && page.majorMinor(node.daemonVersion) !== page.majorMinor(page.guiVersion)
            readonly property bool wide: width > Kirigami.Units.gridUnit * 34

            width: ListView.view.width - ListView.view.leftMargin - ListView.view.rightMargin
            padding: Kirigami.Units.largeSpacing * 2

            footer: Kirigami.ActionToolBar {
                position: QQC2.ToolBar.Footer
                actions: [
                    Kirigami.Action {
                        text: qsTr("Configure…")
                        icon.name: "configure"
                        tooltip: qsTr("Edit the configuration of this daemon")
                        enabled: card.online
                        onTriggered: page.configure(card.addr)
                    },
                    Kirigami.Action {
                        text: qsTr("System Monitor")
                        icon.name: "utilities-system-monitor"
                        tooltip: qsTr("Show the memory, load and uptime of this node, updated every 5 seconds")
                        checkable: true
                        checked: card.monitoring
                        // it can be switched off while the node is offline
                        enabled: card.online || card.monitoring
                        onTriggered: {
                            page.setMonitored(card.addr, !card.monitoring)
                            checked = Qt.binding(() => card.monitoring)
                        }
                    },
                    Kirigami.Action {
                        text: qsTr("Sockets")
                        icon.name: "network-connect"
                        tooltip: qsTr("List the open sockets of this node")
                        enabled: card.online
                        onTriggered: applicationWindow().pushPage("NetstatPage", { node: card.addr })
                    },
                    Kirigami.Action {
                        text: qsTr("systemd-resolved")
                        icon.name: "network-server-database"
                        tooltip: qsTr("Show the state of systemd-resolved on this node: its settings, servers and statistics")
                        enabled: card.online
                        onTriggered: applicationWindow().pushPage("ResolvedPage", { node: card.addr })
                    },
                    Kirigami.Action {
                        text: qsTr("DNS Names")
                        icon.name: "globe"
                        tooltip: qsTr("List the names the DNS server answered on this node: resolved, or blocked")
                        enabled: card.online
                        onTriggered: applicationWindow().pushPage("DnsNamesPage", { node: card.addr })
                    },
                    Kirigami.Action {
                        text: qsTr("Show Events")
                        icon.name: "view-list-details"
                        tooltip: qsTr("Show the connections of this node")
                        onTriggered: applicationWindow().showPage("EventsPage", { nodeFilter: card.addr })
                    },
                    Kirigami.Action {
                        text: qsTr("Show Rules")
                        icon.name: "view-filter"
                        onTriggered: applicationWindow().showPage("RulesPage", { nodeFilter: card.addr })
                    },
                    Kirigami.Action {
                        text: qsTr("Firewall")
                        icon.name: "firewall-config"
                        tooltip: qsTr("Show the system firewall rules of this node")
                        onTriggered: applicationWindow().showPage("FirewallPage", { node: card.addr })
                    },
                    Kirigami.Action {
                        text: qsTr("Import Rules…")
                        icon.name: "document-import"
                        tooltip: qsTr("Send the rules saved as files in a folder to this node")
                        displayHint: Kirigami.DisplayHint.AlwaysHide
                        enabled: card.online
                        onTriggered: page.importRules(card.addr)
                    },
                    Kirigami.Action {
                        text: qsTr("Export Rules…")
                        icon.name: "document-export"
                        tooltip: qsTr("Save the rules of this node as files in a folder")
                        displayHint: Kirigami.DisplayHint.AlwaysHide
                        enabled: (card.node.rules || 0) > 0
                        onTriggered: page.exportRules(card.addr)
                    },
                    Kirigami.Action {
                        text: qsTr("Remove from List…")
                        icon.name: "edit-delete-remove"
                        tooltip: qsTr("Forget this offline node until it connects again")
                        displayHint: Kirigami.DisplayHint.AlwaysHide
                        visible: !card.online
                        onTriggered: page.confirmForget(card.addr)
                    }
                ]
            }

            contentItem: ColumnLayout {
                spacing: Kirigami.Units.largeSpacing

                // identity, state and the interception switch
                RowLayout {
                    spacing: Kirigami.Units.largeSpacing
                    Layout.fillWidth: true

                    Kirigami.Icon {
                        source: card.addr.startsWith("unix") ? "computer" : "network-server"
                        // Rendered on its own: otherwise this large icon can
                        // show through a dialog's message (seen with an
                        // InlineMessage of NodeConfigDialog over it).
                        layer.enabled: true
                        opacity: card.online ? 1 : 0.5
                        Layout.preferredWidth: Kirigami.Units.iconSizes.large
                        Layout.preferredHeight: Kirigami.Units.iconSizes.large
                    }

                    ColumnLayout {
                        spacing: 0
                        Layout.fillWidth: true
                        PlainHeading {
                            level: 2
                            text: card.node.name || card.addr
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                        PlainLabel {
                            text: card.addr.startsWith("unix")
                                ? qsTr("%1 · this computer").arg(card.addr)
                                : card.addr
                            color: Kirigami.Theme.disabledTextColor
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                        RowLayout {
                            spacing: Kirigami.Units.smallSpacing
                            Layout.fillWidth: true
                            Rectangle {
                                implicitWidth: Kirigami.Units.smallSpacing * 2
                                implicitHeight: implicitWidth
                                radius: width / 2
                                color: !card.online ? Kirigami.Theme.disabledTextColor
                                    : card.intercepting ? Kirigami.Theme.positiveTextColor
                                    : Kirigami.Theme.neutralTextColor
                            }
                            PlainLabel {
                                text: !card.online
                                    ? (card.node.lastSeen ? qsTr("Offline, last seen %1").arg(page.dateText(card.node.lastSeen)) : qsTr("Offline"))
                                    : card.intercepting ? qsTr("Online, filtering connections")
                                    : qsTr("Online, interception paused")
                                color: !card.online ? Kirigami.Theme.disabledTextColor
                                    : card.intercepting ? Kirigami.Theme.positiveTextColor
                                    : Kirigami.Theme.neutralTextColor
                                font: Kirigami.Theme.smallFont
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                        }
                    }

                    QQC2.Switch {
                        text: qsTr("Interception")
                        checked: card.intercepting
                        enabled: card.online && page.interceptionRequests[card.addr] === undefined
                        Layout.alignment: Qt.AlignTop
                        QQC2.ToolTip.visible: hovered
                        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                        QQC2.ToolTip.text: checked
                            ? qsTr("Connections are filtered: switch off to let every connection through")
                            : qsTr("Connections are not filtered: switch on to resume interception")
                        onToggled: {
                            const want = checked
                            page.setInterception(card.addr, want)
                            checked = Qt.binding(() => card.intercepting)
                        }
                    }
                }

                // details
                GridLayout {
                    columns: card.wide ? 4 : 2
                    rowSpacing: Kirigami.Units.smallSpacing
                    columnSpacing: Kirigami.Units.largeSpacing
                    Layout.fillWidth: true


                    Key { text: qsTr("Daemon:") }
                    RowLayout {
                        spacing: Kirigami.Units.smallSpacing
                        Layout.fillWidth: true
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 8
                        PlainLabel {
                            text: card.node.daemonVersion
                                ? (card.versionMismatch
                                    ? qsTr("%1 (GUI %2)").arg(card.node.daemonVersion).arg(page.guiVersion)
                                    : qsTr("version %1").arg(card.node.daemonVersion))
                                : qsTr("unknown version")
                            color: card.versionMismatch ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.textColor
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                        Kirigami.Icon {
                            visible: card.versionMismatch
                            source: "data-warning"
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                            Accessible.role: Accessible.StaticText
                            Accessible.name: qsTr("Version mismatch")
                            Accessible.description: versionTip.text
                            HoverHandler { id: versionHover }
                            QQC2.ToolTip {
                                id: versionTip
                                visible: versionHover.hovered
                                text: qsTr("The daemon and the GUI versions differ: they might not be fully compatible.")
                            }
                        }
                    }
                    Key { text: qsTr("Kernel:") }
                    Value { text: card.node.version || qsTr("unknown") }
                    Key { text: qsTr("Uptime:") }
                    Value { text: card.node.uptime ? Format.duration(card.node.uptime) : "–" }
                    Key { text: qsTr("Firewall:") }
                    Value {
                        text: (card.node.firewallType || qsTr("unknown"))
                            + " · " + (card.node.firewallEnabled ? qsTr("system rules enabled") : qsTr("system rules disabled"))
                    }
                    Key { text: qsTr("Rules:") }
                    Value { text: page.count(card.node.rules) }
                    Key { text: qsTr("Log level:") }
                    Value { text: page.logLevelText(card.node.logLevel || 0) }
                }

                // counters
                GridLayout {
                    id: counters
                    readonly property var items: [
                        { label: qsTr("Connections"), value: card.node.connections },
                        { label: qsTr("Accepted"), value: card.node.accepted },
                        { label: qsTr("Dropped"), value: card.node.dropped },
                        { label: qsTr("Rule hits"), value: card.node.ruleHits },
                        { label: qsTr("Rule misses"), value: card.node.ruleMisses },
                        { label: qsTr("DNS responses"), value: card.node.dnsResponses }
                    ]
                    columns: Math.max(2, Math.min(items.length, Math.floor(width / (Kirigami.Units.gridUnit * 7))))
                    uniformCellWidths: true
                    rowSpacing: Kirigami.Units.smallSpacing
                    columnSpacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    Repeater {
                        model: counters.items
                        delegate: Rectangle {
                            required property var modelData
                            radius: Kirigami.Units.cornerRadius
                            color: Kirigami.Theme.alternateBackgroundColor
                            implicitHeight: tile.implicitHeight + Kirigami.Units.largeSpacing * 2
                            implicitWidth: tile.implicitWidth + Kirigami.Units.largeSpacing * 2
                            Layout.fillWidth: true

                            ColumnLayout {
                                id: tile
                                anchors.fill: parent
                                anchors.margins: Kirigami.Units.largeSpacing
                                spacing: 0
                                PlainHeading {
                                    level: 3
                                    text: page.count(modelData.value)
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                                PlainLabel {
                                    text: modelData.label
                                    color: Kirigami.Theme.disabledTextColor
                                    font: Kirigami.Theme.smallFont
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }
                        }
                    }
                }

                // system monitor
                ColumnLayout {
                    visible: card.monitoring
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    Kirigami.ListSectionHeader {
                        text: qsTr("System")
                        Layout.fillWidth: true
                    }

                    PlainLabel {
                        visible: !card.online
                        text: qsTr("Paused while the node is offline.")
                        color: Kirigami.Theme.disabledTextColor
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }

                    Kirigami.InlineMessage {
                        visible: card.online && card.mon !== null && card.mon.error.length > 0
                        type: Kirigami.MessageType.Warning
                        text: Format.plain(card.mon ? qsTr("Unable to read the system information: %1").arg(card.mon.error) : "")
                        Layout.fillWidth: true
                    }

                    GridLayout {
                        readonly property bool loaded: card.mon !== null && card.mon.totalRam !== undefined
                        visible: card.online
                        columns: card.wide ? 4 : 2
                        rowSpacing: Kirigami.Units.smallSpacing
                        columnSpacing: Kirigami.Units.largeSpacing
                        Layout.fillWidth: true

                        PlainLabel {
                            text: qsTr("Memory:")
                            color: Kirigami.Theme.disabledTextColor
                            Layout.alignment: Qt.AlignRight | Qt.AlignTop
                        }
                        Meter {
                            loaded: parent.loaded
                            total: card.mon ? card.mon.totalRam || 0 : 0
                            free: card.mon ? card.mon.freeRam || 0 : 0
                        }
                        PlainLabel {
                            text: qsTr("Load average:")
                            color: Kirigami.Theme.disabledTextColor
                            Layout.alignment: Qt.AlignRight | Qt.AlignTop
                        }
                        PlainLabel {
                            text: parent.loaded
                                ? card.mon.loads.map(l => l.toLocaleString(Qt.locale(), "f", 2)).join("   ")
                                : "–"
                            Layout.fillWidth: true
                            Layout.preferredWidth: Kirigami.Units.gridUnit * 8
                            Layout.alignment: Qt.AlignTop
                            QQC2.ToolTip.visible: loadHover.hovered
                            QQC2.ToolTip.text: qsTr("Average number of runnable processes over 1, 5 and 15 minutes")
                            HoverHandler { id: loadHover }
                        }
                        PlainLabel {
                            text: qsTr("Swap:")
                            color: Kirigami.Theme.disabledTextColor
                            Layout.alignment: Qt.AlignRight | Qt.AlignTop
                        }
                        Meter {
                            loaded: parent.loaded
                            total: card.mon ? card.mon.totalSwap || 0 : 0
                            free: card.mon ? card.mon.freeSwap || 0 : 0
                        }
                        PlainLabel {
                            text: qsTr("System uptime:")
                            color: Kirigami.Theme.disabledTextColor
                            Layout.alignment: Qt.AlignRight | Qt.AlignTop
                        }
                        PlainLabel {
                            text: parent.loaded ? Format.duration(card.mon.uptime) : "–"
                            Layout.fillWidth: true
                            Layout.preferredWidth: Kirigami.Units.gridUnit * 8
                            Layout.alignment: Qt.AlignTop
                        }
                        PlainLabel {
                            text: qsTr("Processes:")
                            color: Kirigami.Theme.disabledTextColor
                            Layout.alignment: Qt.AlignRight | Qt.AlignTop
                        }
                        PlainLabel {
                            text: parent.loaded ? page.count(card.mon.procs) : "–"
                            Layout.fillWidth: true
                            Layout.preferredWidth: Kirigami.Units.gridUnit * 8
                        }
                    }
                }
            }
        }
    }

    Component.onCompleted: {
        page.readNodes()
        if (page.selftest) {
            // load the dialog (selftest contract): for the first node, or
            // with an empty sample configuration
            Qt.callLater(() => {
                const first = page.nodes.find(n => n.online)
                configDialog.openFor(first ? first.addr : "")
            })
        }
    }

    Component.onDestruction: {
        page._life.alive = false
        for (const addr of Object.keys(page.monitorTasks)) {
            page.stopMonitorTask(addr, page.monitorTasks[addr])
        }
    }
}
