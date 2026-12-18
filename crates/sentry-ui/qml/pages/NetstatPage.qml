import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Open sockets of a node (the daemon's sockets-monitor task), refreshed
/// periodically, filtered by protocol, family and state.
Kirigami.ScrollablePage {
    id: page

    property string node

    /// Daemon filters (0: any), sent with the task: changing them restarts it.
    property int protoFilter: 0
    property int familyFilter: 0
    property int stateFilter: 0
    property string interval: "5s"
    property bool paused: false
    property string searchText: ""
    /// Sort column (see `sortKey`) and order.
    property string sortColumn: "process"
    property bool sortDescending: false

    property string taskId: ""
    property var taskData: null
    property int retries: 0
    property string errorText: ""
    /// Last snapshot: socket rows, and when it arrived.
    property var sockets: []
    property bool loaded: false
    property date updated
    property var nodeRow: null
    /// Key of the selected socket, kept across refreshes.
    property string selectedKey: ""

    readonly property bool nodeOnline: page.nodeRow !== null && page.nodeRow.online === true
    readonly property bool windowShown: {
        const w = applicationWindow()
        return w ? w.visible : false
    }
    readonly property bool wanted: page.visible && page.windowShown && !page.paused && page.nodeOnline
        && (page.Kirigami.ColumnView.view ? page.Kirigami.ColumnView.inViewport : true)
    readonly property bool wide: page.width > Kirigami.Units.gridUnit * 40

    readonly property var protocols: [
        { value: 0, text: qsTr("All protocols") },
        { value: 6, text: "TCP" },
        { value: 17, text: "UDP" },
        { value: 132, text: "SCTP" },
        { value: 33, text: "DCCP" },
        { value: 1, text: "ICMP" },
        { value: 58, text: "ICMPv6" },
        { value: 2, text: "IGMP" },
        { value: 255, text: "RAW" }
    ]
    readonly property var families: [
        { value: 0, text: qsTr("All families") },
        { value: 2, text: qsTr("IPv4") },
        { value: 10, text: qsTr("IPv6") },
        { value: 17, text: qsTr("Packet") },
        { value: 44, text: qsTr("XDP") }
    ]
    readonly property var states: [
        { value: 0, text: qsTr("All states") },
        { value: 1, text: qsTr("Established") },
        { value: 2, text: qsTr("SYN sent") },
        { value: 3, text: qsTr("SYN received") },
        { value: 4, text: qsTr("FIN wait 1") },
        { value: 5, text: qsTr("FIN wait 2") },
        { value: 6, text: qsTr("Time wait") },
        { value: 7, text: qsTr("Closed") },
        { value: 8, text: qsTr("Close wait") },
        { value: 9, text: qsTr("Last ACK") },
        { value: 10, text: qsTr("Listening") },
        { value: 11, text: qsTr("Closing") },
        { value: 12, text: qsTr("New SYN received") }
    ]

    title: Format.plain(page.nodeRow && page.nodeRow.name ? qsTr("Sockets of %1").arg(page.nodeRow.name) : qsTr("Sockets"))
    // a full-width page: the table doesn't fit a column
    Kirigami.ColumnView.fillWidth: true
    Kirigami.ColumnView.reservedSpace: 0

    actions: [
        Kirigami.Action {
            text: page.paused ? qsTr("Resume") : qsTr("Pause")
            icon.name: page.paused ? "media-playback-start" : "media-playback-pause"
            tooltip: page.paused ? qsTr("Resume the updates") : qsTr("Stop updating the list")
            enabled: page.nodeOnline
            onTriggered: page.paused = !page.paused
        },
        Kirigami.Action {
            text: qsTr("Sort By")
            icon.name: "view-sort"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            ChoiceAction {
                value: "process"
                text: qsTr("Process")
                current: page.sortColumn
                onChosen: value => page.setSort(value)
            }
            ChoiceAction {
                value: "local"
                text: qsTr("Local address")
                current: page.sortColumn
                onChosen: value => page.setSort(value)
            }
            ChoiceAction {
                value: "remote"
                text: qsTr("Remote address")
                current: page.sortColumn
                onChosen: value => page.setSort(value)
            }
            ChoiceAction {
                value: "state"
                text: qsTr("State")
                current: page.sortColumn
                onChosen: value => page.setSort(value)
            }
            ChoiceAction {
                value: "proto"
                text: qsTr("Protocol")
                current: page.sortColumn
                onChosen: value => page.setSort(value)
            }
            ChoiceAction {
                value: "uid"
                text: qsTr("User")
                current: page.sortColumn
                onChosen: value => page.setSort(value)
            }
            ChoiceAction {
                value: "inode"
                text: qsTr("Inode")
                current: page.sortColumn
                onChosen: value => page.setSort(value)
            }
        },
        Kirigami.Action {
            text: qsTr("Update Interval")
            icon.name: "chronometer"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            ChoiceAction {
                value: "2s"
                text: qsTr("Every 2 seconds")
                current: page.interval
                onChosen: value => page.setFilter("interval", value)
            }
            ChoiceAction {
                value: "5s"
                text: qsTr("Every 5 seconds")
                current: page.interval
                onChosen: value => page.setFilter("interval", value)
            }
            ChoiceAction {
                value: "10s"
                text: qsTr("Every 10 seconds")
                current: page.interval
                onChosen: value => page.setFilter("interval", value)
            }
            ChoiceAction {
                value: "30s"
                text: qsTr("Every 30 seconds")
                current: page.interval
                onChosen: value => page.setFilter("interval", value)
            }
            ChoiceAction {
                value: "1m"
                text: qsTr("Every minute")
                current: page.interval
                onChosen: value => page.setFilter("interval", value)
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

    // ---- display helpers ----------------------------------------------------

    function protoName(proto, family) {
        const names = {
            0: "IP", 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 33: "DCCP", 41: "IPv6", 58: "ICMPv6",
            132: "SCTP", 136: "UDPLite", 255: "RAW"
        }
        // packet sockets: the ethertype they receive (host order)
        const packet = {
            3: "ETH_P_ALL", 2048: "ETH_P_IP", 34525: "ETH_P_IPV6", 2054: "ETH_P_ARP", 32821: "ETH_P_RARP",
            33024: "ETH_P_8021Q", 4: "ETH_P_802_2", 34916: "ETH_P_PPPOE", 34958: "ETH_P_PAE", 35085: "ETH_P_FCOE",
            35020: "ETH_P_LLDP", 1: "ETH_P_802_3"
        }
        if (family === 17) {
            // 255 (IPPROTO_RAW): a daemon that doesn't report it
            return packet[proto] || (proto === 255 || proto === 0 ? qsTr("packet")
                : qsTr("packet 0x%1").arg(proto.toString(16).padStart(4, "0")))
        }
        if (family === 44) {
            return "XDP"
        }
        const n = names[proto] || String(proto)
        return family === 10 && (proto === 6 || proto === 17) ? n + "6" : n
    }

    function familyName(family) {
        const names = { 0: "AF_UNSPEC", 2: "AF_INET", 10: "AF_INET6", 17: "AF_PACKET", 40: "AF_VSOCK", 44: "AF_XDP", 45: "AF_MCTP" }
        return names[family] || String(family)
    }

    function stateName(s) {
        // UDP and raw sockets that aren't connected report "closed"
        if (s.sockState === 7 && s.proto !== 6) {
            return qsTr("Unconnected")
        }
        if (s.sockState === 0) {
            return s.family === 17 ? qsTr("Listening") : ""
        }
        if (s.sockState === 13) {
            return "TCP_MAX_STATES"
        }
        const st = page.states.find(x => x.value === s.sockState)
        return st ? st.text : String(s.sockState)
    }

    function stateColor(s) {
        if (s.sockState === 10 || (s.sockState === 0 && s.family === 17)) {
            return Kirigami.Theme.positiveTextColor
        }
        if (s.sockState === 1) {
            return Kirigami.Theme.linkColor
        }
        if (s.sockState === 7 && s.proto === 6) {
            return Kirigami.Theme.negativeTextColor
        }
        return Kirigami.Theme.textColor
    }

    function endpoint(ip, port) {
        const a = ip ? (ip.indexOf(":") >= 0 ? "[" + ip + "]" : ip) : "*"
        return a + ":" + (port ? port : "*")
    }

    function sortKey(s) {
        switch (page.sortColumn) {
        case "proto": return page.protoName(s.proto, s.family)
        case "local": return s.srcIp + ":" + String(s.srcPort).padStart(5, "0")
        case "remote": return s.dstIp + ":" + String(s.dstPort).padStart(5, "0")
        case "state": return page.stateName(s)
        case "uid": return String(s.uid).padStart(10, "0")
        case "inode": return String(s.inode).padStart(12, "0")
        default: return (s.path ? "0" + Format.basename(s.path).toLowerCase() : "1") + String(s.srcPort).padStart(5, "0")
        }
    }

    // ---- data ---------------------------------------------------------------

    function readNode() {
        let first = null
        for (let i = 0; ; i++) {
            const n = nodesModel.get(i)
            if (!n) {
                break
            }
            if (!first && n.online) {
                first = n
            }
            if (n.addr === page.node) {
                page.nodeRow = n
                return
            }
        }
        if (!page.node && first) {
            // no node given: the first connected one
            page.node = first.addr
            page.nodeRow = first
            return
        }
        page.nodeRow = null
    }

    /// SocketsTable JSON -> flat rows.
    function parse(json) {
        const t = JSON.parse(json)
        const procs = t.Processes || {}
        const out = []
        for (const k of (t.Table || [])) {
            if (!k || !k.Socket) {
                continue
            }
            const s = k.Socket
            const id = s.ID || {}
            const pid = Number(k.PID)
            const p = pid !== -1 && procs[String(pid)] ? procs[String(pid)] : null
            out.push({
                proto: Number(k.Proto) || 0,
                family: Number(s.Family) || 0,
                sockState: Number(s.State) || 0,
                srcIp: String(id.Source || ""),
                srcPort: Number(id.SourcePort) || 0,
                dstIp: String(id.Destination || ""),
                dstPort: Number(id.DestinationPort) || 0,
                uid: s.UID !== undefined ? Number(s.UID) : -1,
                inode: Number(s.INode) || 0,
                iface: k.Iface ? String(k.Iface) : String(id.Interface || ""),
                pid: p ? pid : -1,
                path: p ? String(p.Path || "") : "",
                comm: p ? String(p.Comm || "") : "",
                rqueue: Number(s.RQueue) || 0,
                wqueue: Number(s.WQueue) || 0,
                cookies: Array.isArray(id.Cookie) ? id.Cookie.join(", ") : ""
            })
        }
        return out
    }

    function key(s) {
        return [s.proto, s.family, s.srcIp, s.srcPort, s.dstIp, s.dstPort, s.inode].join("|")
    }

    /// Fills the list model in place, so the view keeps its position.
    function fill() {
        const t = page.searchText.toLowerCase()
        let rows = page.sockets
        if (t) {
            rows = rows.filter(s => [page.protoName(s.proto, s.family), page.endpoint(s.srcIp, s.srcPort),
                page.endpoint(s.dstIp, s.dstPort), page.stateName(s), s.uid, s.pid, s.path, s.comm, s.inode, s.iface]
                .join(" ").toLowerCase().indexOf(t) >= 0)
        }
        rows = rows.map(s => Object.assign({ key: page.key(s), sort: page.sortKey(s) }, s))
        rows.sort((a, b) => a.sort < b.sort ? -1 : a.sort > b.sort ? 1 : 0)
        if (page.sortDescending) {
            rows.reverse()
        }
        let selected = -1
        for (let i = 0; i < rows.length; i++) {
            if (i < socketsModel.count) {
                socketsModel.set(i, rows[i])
            } else {
                socketsModel.append(rows[i])
            }
            if (rows[i].key === page.selectedKey) {
                selected = i
            }
        }
        if (socketsModel.count > rows.length) {
            socketsModel.remove(rows.length, socketsModel.count - rows.length)
        }
        list.currentIndex = selected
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
        page.taskData = { interval: page.interval, state: page.stateFilter, proto: page.protoFilter, family: page.familyFilter }
        const r = Api.call("task.start", { node: page.node, name: "sockets-monitor", data: page.taskData })
        if (r && r.task) {
            page.taskId = r.task
            page.errorText = ""
        } else {
            page.errorText = qsTr("Unable to list the sockets of this node.")
        }
    }

    function stop() {
        if (!page.taskId) {
            return
        }
        const args = { node: page.node, task: page.taskId, name: "sockets-monitor", data: {} }
        page.taskId = ""
        if (page.nodeOnline) {
            Api.request("task.stop", args, null)
        }
    }

    /// The daemon has one sockets-monitor at a time: stop it, then start it
    /// again with the new filters.
    function restart() {
        page.stop()
        restartTimer.restart()
    }

    function setFilter(what, value) {
        switch (what) {
        case "proto": page.protoFilter = value; break
        case "family": page.familyFilter = value; break
        case "state": page.stateFilter = value; break
        case "interval": page.interval = value; break
        }
        page.loaded = false
        if (page.taskId) {
            page.restart()
        }
    }

    function setSort(column) {
        if (page.sortColumn === column) {
            page.sortDescending = !page.sortDescending
        } else {
            page.sortColumn = column
            page.sortDescending = false
        }
        page.fill()
    }

    function onTask(p) {
        if (!page.taskId || p.task !== page.taskId) {
            return
        }
        if (p.code === 1) {
            const msg = String(p.data || "")
            if (msg.indexOf("already exists") >= 0 && page.retries < 2) {
                // left over from an earlier session: stop it, start again
                page.retries++
                page.restart()
                return
            }
            page.errorText = qsTr("Unable to list the sockets: %1").arg(msg)
            return
        }
        try {
            page.sockets = page.parse(p.data)
            page.updated = new Date()
            page.loaded = true
            page.errorText = ""
            page.retries = 0
            page.fill()
        } catch (e) {
            page.errorText = qsTr("Invalid data from the node: %1").arg(e.message)
        }
    }

    /// What the page remembers for the next visit.
    readonly property var savedState: ({
        proto: page.protoFilter, family: page.familyFilter, state: page.stateFilter,
        sort: page.sortColumn, desc: page.sortDescending
    })
    property bool remember: false
    onSavedStateChanged: {
        if (page.remember) {
            Qt.callLater(page.saveState)
        }
    }

    function saveState() {
        Api.call("state.set", { key: "netstat", value: page.savedState })
    }

    function restoreState() {
        const all = Api.call("state.get") || {}
        const s = all.netstat || {}
        const known = (list, v) => list.some(x => x.value === v)
        if (known(page.protocols, s.proto)) page.protoFilter = s.proto
        if (known(page.families, s.family)) page.familyFilter = s.family
        if (known(page.states, s.state)) page.stateFilter = s.state
        if (["process", "local", "remote", "state", "proto", "uid", "inode"].indexOf(s.sort) >= 0) page.sortColumn = s.sort
        if (typeof s.desc === "boolean") page.sortDescending = s.desc
    }

    /// The events of this node with `column` = `value` (upstream's jumps
    /// from a socket to the application, address, port or user).
    function showEvents(column, value, label) {
        applicationWindow().pushPage("EventsPage", {
            nodeFilter: page.node,
            filterColumn: column,
            filterValue: String(value),
            filterLabel: label,
            title: Format.plain(label)
        })
    }

    function showProcess(row) {
        if (row && row.pid > 0) {
            applicationWindow().pushPage("ProcessDetailsPage", { node: page.node, pid: row.pid })
        }
    }

    function copy(text) {
        clipboard.text = text
        clipboard.selectAll()
        clipboard.copy()
        applicationWindow().notify(qsTr("Copied “%1”").arg(text))
    }

    function openMenu(index) {
        if (index < 0 || index >= socketsModel.count) {
            return
        }
        list.currentIndex = index
        const row = socketsModel.get(index)
        page.selectedKey = row.key
        menu.row = {
            key: row.key, pid: row.pid, path: row.path, dstIp: row.dstIp, dstPort: row.dstPort, uid: row.uid,
            local: page.endpoint(row.srcIp, row.srcPort), remote: page.endpoint(row.dstIp, row.dstPort)
        }
        menu.popup()
    }

    // debounced: the page briefly leaves the viewport while pages move
    onWantedChanged: syncTimer.restart()
    onSearchTextChanged: page.fill()

    ListModel {
        id: socketsModel
    }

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
                    page.taskId = ""
                } else if (payload.event === "connected") {
                    Qt.callLater(page.sync)
                }
            }
        }
    }

    // clipboard access
    TextEdit {
        id: clipboard
        visible: false
    }

    QQC2.Menu {
        id: menu
        property var row: ({})

        QQC2.MenuItem {
            text: qsTr("Process Details")
            icon.name: "view-process-tree"
            enabled: (menu.row.pid || 0) > 0
            onTriggered: page.showProcess(menu.row)
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: qsTr("Events of This Application")
            icon.name: "view-list-details"
            enabled: (menu.row.path || "").length > 0
            onTriggered: page.showEvents("process", menu.row.path, Format.basename(menu.row.path))
        }
        QQC2.MenuItem {
            text: qsTr("Events to This Address")
            icon.name: "view-list-details"
            enabled: (menu.row.dstPort || 0) > 0 && (menu.row.dstIp || "").length > 0
            onTriggered: page.showEvents("dst_ip", menu.row.dstIp, menu.row.dstIp)
        }
        QQC2.MenuItem {
            text: qsTr("Events to This Port")
            icon.name: "view-list-details"
            enabled: (menu.row.dstPort || 0) > 0
            onTriggered: page.showEvents("dst_port", menu.row.dstPort, qsTr("Port %1").arg(menu.row.dstPort))
        }
        QQC2.MenuItem {
            text: qsTr("Events of This User")
            icon.name: "view-list-details"
            enabled: menu.row.uid !== undefined && menu.row.uid >= 0
            onTriggered: page.showEvents("uid", menu.row.uid, qsTr("User %1").arg(menu.row.uid))
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: qsTr("Copy Local Address")
            icon.name: "edit-copy"
            onTriggered: page.copy(menu.row.local)
        }
        QQC2.MenuItem {
            text: qsTr("Copy Remote Address")
            icon.name: "edit-copy"
            onTriggered: page.copy(menu.row.remote)
        }
        QQC2.MenuItem {
            text: qsTr("Copy Executable Path")
            icon.name: "edit-copy"
            enabled: (menu.row.path || "").length > 0
            onTriggered: page.copy(menu.row.path)
        }
    }

    header: QQC2.ToolBar {
        leftPadding: Kirigami.Units.largeSpacing
        rightPadding: Kirigami.Units.largeSpacing
        topPadding: Kirigami.Units.smallSpacing
        bottomPadding: Kirigami.Units.smallSpacing
        contentItem: ColumnLayout {
            spacing: Kirigami.Units.smallSpacing

            Flow {
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true

                Kirigami.SearchField {
                    width: Kirigami.Units.gridUnit * 14
                    placeholderText: qsTr("Filter sockets…")
                    onTextChanged: page.searchText = text
                }
                QQC2.ComboBox {
                    model: page.protocols
                    textRole: "text"
                    valueRole: "value"
                    currentIndex: Math.max(0, indexOfValue(page.protoFilter))
                    onActivated: page.setFilter("proto", currentValue)
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    QQC2.ToolTip.text: qsTr("Protocol")
                }
                QQC2.ComboBox {
                    model: page.families
                    textRole: "text"
                    valueRole: "value"
                    currentIndex: Math.max(0, indexOfValue(page.familyFilter))
                    onActivated: page.setFilter("family", currentValue)
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    QQC2.ToolTip.text: qsTr("Address family")
                }
                QQC2.ComboBox {
                    model: page.states
                    textRole: "text"
                    valueRole: "value"
                    currentIndex: Math.max(0, indexOfValue(page.stateFilter))
                    onActivated: page.setFilter("state", currentValue)
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    QQC2.ToolTip.text: qsTr("Connection state (TCP)")
                }
            }

            PlainLabel {
                text: !page.loaded
                    ? (page.paused ? qsTr("Paused") : "")
                    : (page.searchText
                        ? qsTr("%1 of %n socket(s)", "", page.sockets.length).arg(socketsModel.count)
                        : qsTr("%n socket(s)", "", page.sockets.length))
                      + " · " + (page.paused ? qsTr("paused") : qsTr("updated at %1, every %2").arg(Qt.formatTime(page.updated, "hh:mm:ss")).arg(Format.interval(page.interval)))
                visible: text.length > 0
                color: Kirigami.Theme.disabledTextColor
                font: Kirigami.Theme.smallFont
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
        }
    }

    ListView {
        id: list

        model: socketsModel
        currentIndex: -1
        clip: true
        headerPositioning: ListView.OverlayHeader
        keyNavigationEnabled: true
        activeFocusOnTab: true

        /// Column widths shared by the header and the rows.
        readonly property real protoWidth: Kirigami.Units.gridUnit * 4
        readonly property real stateWidth: Kirigami.Units.gridUnit * 7
        readonly property real uidWidth: Kirigami.Units.gridUnit * 3
        readonly property real inodeWidth: Kirigami.Units.gridUnit * 4
        readonly property real addressWidth: Math.max(Kirigami.Units.gridUnit * 8,
            (width - protoWidth - stateWidth - uidWidth - inodeWidth - Kirigami.Units.largeSpacing * 10) * 0.28)

        function columnWidth(column) {
            switch (column) {
            case "proto": return list.protoWidth
            case "local":
            case "remote": return list.addressWidth
            case "state": return list.stateWidth
            case "uid": return list.uidWidth
            case "inode": return list.inodeWidth
            default: return -1
            }
        }

        Keys.onMenuPressed: event => {
            if (list.currentIndex >= 0) {
                page.openMenu(list.currentIndex)
            }
        }
        Keys.onReturnPressed: page.showProcess(socketsModel.get(list.currentIndex))
        Keys.onEnterPressed: page.showProcess(socketsModel.get(list.currentIndex))

        header: QQC2.Control {
            width: ListView.view.width
            height: visible ? implicitHeight : 0
            z: 2
            leftPadding: Kirigami.Units.largeSpacing * 2
            rightPadding: Kirigami.Units.largeSpacing * 2
            topPadding: Kirigami.Units.smallSpacing
            bottomPadding: Kirigami.Units.smallSpacing
            visible: socketsModel.count > 0 && page.wide
            background: Rectangle {
                color: Kirigami.Theme.backgroundColor
                Kirigami.Separator {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                }
            }
            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing

                Repeater {
                    model: [
                        { column: "proto", text: qsTr("Protocol") },
                        { column: "local", text: qsTr("Local address") },
                        { column: "remote", text: qsTr("Remote address") },
                        { column: "state", text: qsTr("State") },
                        { column: "uid", text: qsTr("User") },
                        { column: "inode", text: qsTr("Inode") },
                        { column: "process", text: qsTr("Process") }
                    ]
                    delegate: QQC2.ToolButton {
                        id: headerButton
                        required property var modelData
                        readonly property bool sorted: page.sortColumn === modelData.column
                        // The content item shows the title; the button has
                        // no `text`: the Plasma style draws that itself, in
                        // the background, and the title would be there twice.
                        Accessible.name: modelData.text
                        font.bold: sorted
                        leftPadding: 0
                        rightPadding: 0
                        onClicked: page.setSort(modelData.column)
                        Layout.preferredWidth: list.columnWidth(modelData.column)
                        Layout.fillWidth: modelData.column === "process"
                        Accessible.description: qsTr("Sort by this column")
                        contentItem: RowLayout {
                            spacing: Kirigami.Units.smallSpacing
                            PlainLabel {
                                text: headerButton.modelData.text
                                font: headerButton.font
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            Kirigami.Icon {
                                visible: headerButton.sorted
                                source: page.sortDescending ? "view-sort-descending" : "view-sort-ascending"
                                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                            }
                        }
                    }
                }
            }
        }

        delegate: QQC2.ItemDelegate {
            id: row

            required property int index
            required property string key
            required property int proto
            required property int family
            required property int sockState
            required property string srcIp
            required property int srcPort
            required property string dstIp
            required property int dstPort
            required property int uid
            required property int inode
            required property string iface
            required property int pid
            required property string path
            required property string comm
            required property int rqueue
            required property int wqueue

            width: ListView.view.width
            highlighted: ListView.isCurrentItem
            leftPadding: Kirigami.Units.largeSpacing * 2
            rightPadding: Kirigami.Units.largeSpacing * 2
            Accessible.name: qsTr("%1, %2, %3 to %4, %5").arg(row.processText).arg(page.protoName(row.proto, row.family))
                .arg(page.endpoint(row.srcIp, row.srcPort)).arg(page.endpoint(row.dstIp, row.dstPort))
                .arg(page.stateName(row) || qsTr("no state"))

            onClicked: {
                list.currentIndex = index
                page.selectedKey = key
                list.forceActiveFocus()
            }
            onDoubleClicked: page.showProcess(socketsModel.get(index))
            onPressAndHold: page.openMenu(index)

            TapHandler {
                acceptedButtons: Qt.RightButton
                onTapped: page.openMenu(row.index)
            }

            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay * 3
            QQC2.ToolTip.text: Format.plain((path ? path + "\n" : "")
                + qsTr("Family: %1 · Interface: %2 · Inode: %3 · Receive queue: %4 · Send queue: %5")
                    .arg(page.familyName(family)).arg(iface || "–").arg(inode).arg(rqueue).arg(wqueue))

            readonly property color textColor: highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
            readonly property color dimColor: highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.disabledTextColor
            readonly property string processText: path ? qsTr("%1 (%2)").arg(Format.basename(path)).arg(pid) : "–"

            contentItem: Item {
                implicitHeight: page.wide ? tableRow.implicitHeight : compactRow.implicitHeight

                // wide: one line, in the columns of the header
                RowLayout {
                    id: tableRow
                    anchors.fill: parent
                    visible: page.wide
                    spacing: Kirigami.Units.largeSpacing

                    PlainLabel {
                        text: page.protoName(row.proto, row.family)
                        color: row.textColor
                        elide: Text.ElideRight
                        Layout.preferredWidth: list.protoWidth
                    }
                    PlainLabel {
                        text: page.endpoint(row.srcIp, row.srcPort)
                        color: row.textColor
                        elide: Text.ElideMiddle
                        Layout.preferredWidth: list.addressWidth
                    }
                    PlainLabel {
                        text: page.endpoint(row.dstIp, row.dstPort)
                        color: row.textColor
                        elide: Text.ElideMiddle
                        Layout.preferredWidth: list.addressWidth
                    }
                    PlainLabel {
                        text: page.stateName(row)
                        color: row.highlighted ? Kirigami.Theme.highlightedTextColor : page.stateColor(row)
                        elide: Text.ElideRight
                        Layout.preferredWidth: list.stateWidth
                    }
                    PlainLabel {
                        text: row.uid >= 0 ? String(row.uid) : ""
                        color: row.textColor
                        elide: Text.ElideRight
                        Layout.preferredWidth: list.uidWidth
                    }
                    PlainLabel {
                        text: row.inode > 0 ? String(row.inode) : ""
                        color: row.dimColor
                        elide: Text.ElideRight
                        Layout.preferredWidth: list.inodeWidth
                    }
                    RowLayout {
                        spacing: Kirigami.Units.smallSpacing
                        Layout.fillWidth: true
                        Kirigami.Icon {
                            source: row.comm || "application-x-executable"
                            fallback: "application-x-executable"
                            visible: row.path.length > 0
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        }
                        PlainLabel {
                            text: row.processText
                            color: row.path ? row.textColor : row.dimColor
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                    }
                }

                // narrow: process and state, then the addresses
                ColumnLayout {
                    id: compactRow
                    anchors.fill: parent
                    visible: !page.wide
                    spacing: 0

                    RowLayout {
                        spacing: Kirigami.Units.largeSpacing
                        Layout.fillWidth: true
                        PlainLabel {
                            text: row.processText
                            color: row.path ? row.textColor : row.dimColor
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                        PlainLabel {
                            text: page.stateName(row)
                            color: row.highlighted ? Kirigami.Theme.highlightedTextColor : page.stateColor(row)
                        }
                    }
                    PlainLabel {
                        text: qsTr("%1 · %2 → %3").arg(page.protoName(row.proto, row.family))
                            .arg(page.endpoint(row.srcIp, row.srcPort)).arg(page.endpoint(row.dstIp, row.dstPort))
                        color: row.dimColor
                        font: Kirigami.Theme.smallFont
                        elide: Text.ElideMiddle
                        Layout.fillWidth: true
                    }
                }
            }
        }

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: list.count === 0 && !loading.visible
            icon.name: page.errorText || !page.nodeOnline ? "network-disconnect" : "network-connect"
            text: page.nodeRow === null ? qsTr("Node not connected")
                : !page.nodeOnline ? qsTr("Node offline")
                : page.errorText ? qsTr("Unable to list the sockets")
                : page.paused && !page.loaded ? qsTr("Updates paused")
                : page.searchText ? qsTr("No matching sockets")
                : qsTr("No sockets")
            explanation: Format.plain(page.nodeRow === null
                ? qsTr("The node %1 is not connected, its sockets can't be listed.").arg(page.node || qsTr("(none)"))
                : page.errorText ? page.errorText
                : page.loaded && !page.searchText ? qsTr("No socket matches the selected protocol, family and state.")
                : "")
            helpfulAction: Kirigami.Action {
                text: qsTr("Try Again")
                icon.name: "view-refresh"
                enabled: page.nodeOnline && page.errorText.length > 0
                onTriggered: {
                    page.retries = 0
                    page.restart()
                }
            }
        }

        Kirigami.LoadingPlaceholder {
            id: loading
            anchors.centerIn: parent
            visible: list.count === 0 && !page.loaded && page.taskId !== "" && page.errorText.length === 0
            text: qsTr("Listing the sockets…")
        }
    }

    Component.onCompleted: {
        // --selftest: the user's remembered state is neither used nor changed
        const w = applicationWindow()
        if (!(w !== null && w.selftest === true)) {
            page.restoreState()
            page.remember = true
        }
        page.readNode()
        syncTimer.restart()
    }

    Component.onDestruction: page.stop()
}
