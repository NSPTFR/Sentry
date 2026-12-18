import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// The names a node's DNS resolvers answered (the daemon's dns-monitor
/// task), refreshed periodically: resolved to addresses, or blocked by the
/// server, which answers 0.0.0.0 or :: for a name it filters (NextDNS...).
Kirigami.ScrollablePage {
    id: page

    property string node
    readonly property string interval: "5s"
    property bool paused: false
    property string searchText: ""
    /// "", "resolved" or "blocked".
    property string stateFilter: ""
    /// Sort column (see `sortKey`) and order.
    property string sortColumn: "last"
    property bool sortDescending: true

    property string taskId: ""
    property int retries: 0
    property string errorText: ""
    /// Last snapshot: the names, and when it arrived.
    property var names: []
    property bool following: true
    property bool loaded: false
    property date updated
    property var nodeRow: null
    /// Name of the selected row, kept across refreshes.
    property string selectedName: ""

    readonly property bool nodeOnline: page.nodeRow !== null && page.nodeRow.online === true
    readonly property bool windowShown: {
        const w = applicationWindow()
        return w ? w.visible : false
    }
    readonly property bool wanted: page.visible && page.windowShown && !page.paused && page.nodeOnline
        && (page.Kirigami.ColumnView.view ? page.Kirigami.ColumnView.inViewport : true)
    readonly property bool wide: page.width > Kirigami.Units.gridUnit * 36
    readonly property int blockedCount: page.names.filter(n => n.nameState === "blocked").length

    readonly property var states: [
        { value: "", text: qsTr("All names") },
        { value: "resolved", text: qsTr("Resolved") },
        { value: "blocked", text: qsTr("Blocked") }
    ]

    title: Format.plain(page.nodeRow && page.nodeRow.name ? qsTr("DNS names of %1").arg(page.nodeRow.name) : qsTr("DNS names"))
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
            text: qsTr("Blocked Names Events")
            icon.name: "view-list-details"
            tooltip: qsTr("Show the events of the names the DNS server blocked on this node")
            onTriggered: page.showEvents("rule", "dns-blocked-by-server", qsTr("Blocked DNS names"))
        }
    ]

    // ---- display helpers ----------------------------------------------------

    function isBlocked(state) {
        return state === "blocked"
    }

    function stateText(state) {
        return page.isBlocked(state) ? qsTr("Blocked") : qsTr("Resolved")
    }

    function stateColor(state, highlighted) {
        return highlighted ? Kirigami.Theme.highlightedTextColor
            : page.isBlocked(state) ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.positiveTextColor
    }

    function stateIcon(state) {
        return page.isBlocked(state) ? "dialog-cancel" : "dialog-ok-apply"
    }

    /// When a name was last answered: the time today, the date before.
    function whenText(secs) {
        if (!secs) {
            return ""
        }
        const d = new Date(secs * 1000)
        return d.toDateString() === new Date().toDateString()
            ? Qt.formatTime(d, "hh:mm:ss") : Qt.formatDateTime(d, "yyyy-MM-dd hh:mm")
    }

    /// How many times the name was resolved and blocked.
    function lookupsText(resolved, blocked) {
        if (blocked === 0) {
            return qsTr("Resolved %n time(s)", "", resolved)
        }
        if (resolved === 0) {
            return qsTr("Blocked %n time(s)", "", blocked)
        }
        return qsTr("Resolved %1 times, blocked %2 times").arg(resolved).arg(blocked)
    }

    /// The sort key of a name (always a string: a role of the list model
    /// has one type).
    function sortKey(n) {
        switch (page.sortColumn) {
        case "state": return (page.isBlocked(n.nameState) ? "0" : "1") + n.name.toLowerCase()
        case "name": return n.name.toLowerCase()
        case "lookups": return String(n.resolved + n.blocked).padStart(12, "0")
        case "addresses": return n.addresses
        default: return String(n.last).padStart(12, "0")
        }
    }

    // ---- data ---------------------------------------------------------------

    function readNode() {
        let first = null
        let row = null
        for (let i = 0; ; i++) {
            const n = nodesModel.get(i)
            if (!n) {
                break
            }
            if (!first && n.online) {
                first = n
            }
            if (n.addr === page.node) {
                row = n
            }
        }
        if (!page.node && first) {
            // no node given: the first connected one
            page.node = first.addr
            row = first
        }
        page.nodeRow = row
    }

    /// The task's names, checked.
    function parse(json) {
        const s = JSON.parse(json)
        if (s === null || typeof s !== "object") {
            throw new Error(qsTr("not an object"))
        }
        const list = Array.isArray(s.Names) ? s.Names : []
        return {
            following: s.Following !== false,
            names: list.filter(n => n && typeof n.Name === "string").map(n => ({
                name: n.Name,
                // (`state` is an Item's property: not a role's name)
                nameState: n.State === "blocked" ? "blocked" : "resolved",
                resolved: Number(n.Resolved) || 0,
                blocked: Number(n.Blocked) || 0,
                last: Number(n.Last) || 0,
                addresses: (Array.isArray(n.Addresses) ? n.Addresses : []).map(a => String(a)).join(", ")
            }))
        }
    }

    /// Fills the list model in place, so the view keeps its position.
    function fill() {
        const t = page.searchText.toLowerCase()
        let rows = page.names
        if (page.stateFilter) {
            rows = rows.filter(n => n.nameState === page.stateFilter)
        }
        if (t) {
            rows = rows.filter(n => (n.name + " " + n.addresses).toLowerCase().indexOf(t) >= 0)
        }
        rows = rows.map(n => Object.assign({ sort: page.sortKey(n) }, n))
        rows.sort((a, b) => a.sort < b.sort ? -1 : a.sort > b.sort ? 1 : 0)
        if (page.sortDescending) {
            rows.reverse()
        }
        let selected = -1
        for (let i = 0; i < rows.length; i++) {
            if (i < namesModel.count) {
                namesModel.set(i, rows[i])
            } else {
                namesModel.append(rows[i])
            }
            if (rows[i].name === page.selectedName) {
                selected = i
            }
        }
        if (namesModel.count > rows.length) {
            namesModel.remove(rows.length, namesModel.count - rows.length)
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
        const r = Api.call("task.start", { node: page.node, name: "dns-monitor", data: { interval: page.interval } })
        if (r && r.task) {
            page.taskId = r.task
            page.errorText = ""
        } else {
            page.errorText = qsTr("Unable to ask this node.")
        }
    }

    function stop() {
        if (!page.taskId) {
            return
        }
        const args = { node: page.node, task: page.taskId, name: "dns-monitor", data: {} }
        page.taskId = ""
        if (page.nodeOnline) {
            Api.request("task.stop", args, null)
        }
    }

    function restart() {
        page.stop()
        restartTimer.restart()
    }

    function setState(value) {
        page.stateFilter = value
        page.fill()
    }

    function setSort(column) {
        if (page.sortColumn === column) {
            page.sortDescending = !page.sortDescending
        } else {
            page.sortColumn = column
            // the latest and most asked first
            page.sortDescending = column === "last" || column === "lookups"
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
            page.errorText = msg.indexOf("unknown task") >= 0
                ? qsTr("The daemon of this node can't list the DNS names: it is older than this application.")
                : qsTr("Unable to list the DNS names: %1").arg(msg)
            return
        }
        try {
            const s = page.parse(p.data)
            page.names = s.names
            page.following = s.following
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
    readonly property var savedState: ({ state: page.stateFilter, sort: page.sortColumn, desc: page.sortDescending })
    property bool remember: false
    onSavedStateChanged: {
        if (page.remember) {
            Qt.callLater(page.saveState)
        }
    }

    function saveState() {
        Api.call("state.set", { key: "dnsNames", value: page.savedState })
    }

    function restoreState() {
        const all = Api.call("state.get") || {}
        const s = all.dnsNames || {}
        if (page.states.some(x => x.value === s.state)) page.stateFilter = s.state
        if (["state", "name", "lookups", "last", "addresses"].indexOf(s.sort) >= 0) page.sortColumn = s.sort
        if (typeof s.desc === "boolean") page.sortDescending = s.desc
    }

    /// The events of this node with `column` = `value`.
    function showEvents(column, value, label) {
        applicationWindow().pushPage("EventsPage", {
            nodeFilter: page.node,
            filterColumn: column,
            filterValue: String(value),
            filterLabel: label,
            title: Format.plain(label)
        })
    }

    function copy(text) {
        clipboard.text = text
        clipboard.selectAll()
        clipboard.copy()
        applicationWindow().notify(qsTr("Copied “%1”").arg(text))
    }

    function openMenu(index) {
        if (index < 0 || index >= namesModel.count) {
            return
        }
        list.currentIndex = index
        const row = namesModel.get(index)
        page.selectedName = row.name
        menu.row = { name: row.name, addresses: row.addresses }
        menu.popup()
    }

    // debounced: the page briefly leaves the viewport while pages move
    onWantedChanged: syncTimer.restart()
    onSearchTextChanged: page.fill()

    ListModel {
        id: namesModel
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
            text: qsTr("Events of This Name")
            icon.name: "view-list-details"
            onTriggered: page.showEvents("dst_host", menu.row.name, menu.row.name)
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: qsTr("Copy Name")
            icon.name: "edit-copy"
            onTriggered: page.copy(menu.row.name)
        }
        QQC2.MenuItem {
            text: qsTr("Copy Addresses")
            icon.name: "edit-copy"
            enabled: (menu.row.addresses || "").length > 0
            onTriggered: page.copy(menu.row.addresses)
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
                    placeholderText: qsTr("Filter names…")
                    onTextChanged: page.searchText = text
                }
                QQC2.ComboBox {
                    model: page.states
                    textRole: "text"
                    valueRole: "value"
                    currentIndex: Math.max(0, indexOfValue(page.stateFilter))
                    onActivated: page.setState(currentValue)
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    QQC2.ToolTip.text: qsTr("What the DNS server last answered")
                }
            }

            PlainLabel {
                text: !page.loaded
                    ? (page.paused ? qsTr("Paused") : "")
                    : qsTr("%n name(s), %1 blocked", "", page.names.length).arg(page.blockedCount)
                      + (page.searchText || page.stateFilter ? " · " + qsTr("%n shown", "", namesModel.count) : "")
                      + " · " + (page.paused ? qsTr("paused") : qsTr("updated at %1, every %2").arg(Qt.formatTime(page.updated, "hh:mm:ss")).arg(Format.interval(page.interval)))
                visible: text.length > 0
                color: Kirigami.Theme.disabledTextColor
                font: Kirigami.Theme.smallFont
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
            PlainLabel {
                text: qsTr("Blocked: the DNS server answered 0.0.0.0 or :: (as NextDNS does for a name it filters). The last 1000 names answered are kept.")
                visible: page.loaded
                color: Kirigami.Theme.disabledTextColor
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            Kirigami.InlineMessage {
                visible: page.loaded && !page.following
                type: Kirigami.MessageType.Information
                text: qsTr("The daemon of this node does not follow systemd-resolved: only the names answered in DNS packets are listed, not those programs get from it without one (nss-resolve).")
                Layout.fillWidth: true
            }
        }
    }

    ListView {
        id: list

        model: namesModel
        currentIndex: -1
        clip: true
        headerPositioning: ListView.OverlayHeader
        keyNavigationEnabled: true
        activeFocusOnTab: true

        /// Column widths shared by the header and the rows.
        readonly property real stateWidth: Kirigami.Units.gridUnit * 6
        readonly property real lookupsWidth: Kirigami.Units.gridUnit * 4
        readonly property real lastWidth: Kirigami.Units.gridUnit * 7
        readonly property real addressesWidth: Math.max(Kirigami.Units.gridUnit * 8,
            (width - stateWidth - lookupsWidth - lastWidth - Kirigami.Units.largeSpacing * 8) * 0.4)

        function columnWidth(column) {
            switch (column) {
            case "state": return list.stateWidth
            case "lookups": return list.lookupsWidth
            case "last": return list.lastWidth
            case "addresses": return list.addressesWidth
            default: return -1
            }
        }

        Keys.onMenuPressed: event => {
            if (list.currentIndex >= 0) {
                page.openMenu(list.currentIndex)
            }
        }

        header: QQC2.Control {
            width: ListView.view.width
            height: visible ? implicitHeight : 0
            z: 2
            leftPadding: Kirigami.Units.largeSpacing * 2
            rightPadding: Kirigami.Units.largeSpacing * 2
            topPadding: Kirigami.Units.smallSpacing
            bottomPadding: Kirigami.Units.smallSpacing
            visible: namesModel.count > 0 && page.wide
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
                        { column: "state", text: qsTr("State") },
                        { column: "name", text: qsTr("Name") },
                        { column: "lookups", text: qsTr("Lookups") },
                        { column: "last", text: qsTr("Last answer") },
                        { column: "addresses", text: qsTr("Addresses") }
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
                        Layout.fillWidth: modelData.column === "name"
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
            required property string name
            required property string nameState
            required property int resolved
            required property int blocked
            required property real last
            required property string addresses

            width: ListView.view.width
            highlighted: ListView.isCurrentItem
            leftPadding: Kirigami.Units.largeSpacing * 2
            rightPadding: Kirigami.Units.largeSpacing * 2
            Accessible.name: qsTr("%1, %2").arg(row.name).arg(page.stateText(row.nameState))

            onClicked: {
                list.currentIndex = index
                page.selectedName = name
                list.forceActiveFocus()
            }
            onDoubleClicked: page.showEvents("dst_host", row.name, row.name)
            onPressAndHold: page.openMenu(index)

            TapHandler {
                acceptedButtons: Qt.RightButton
                onTapped: page.openMenu(row.index)
            }

            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay * 3
            QQC2.ToolTip.text: Format.plain(row.name + "\n" + page.lookupsText(row.resolved, row.blocked)
                + (row.addresses ? "\n" + qsTr("Addresses: %1").arg(row.addresses) : ""))

            readonly property color textColor: highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
            readonly property color dimColor: highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.disabledTextColor

            contentItem: Item {
                implicitHeight: page.wide ? tableRow.implicitHeight : compactRow.implicitHeight

                // wide: one line, in the columns of the header
                RowLayout {
                    id: tableRow
                    anchors.fill: parent
                    visible: page.wide
                    spacing: Kirigami.Units.largeSpacing

                    RowLayout {
                        spacing: Kirigami.Units.smallSpacing
                        Layout.preferredWidth: list.stateWidth
                        Layout.maximumWidth: list.stateWidth
                        Kirigami.Icon {
                            source: page.stateIcon(row.nameState)
                            color: page.stateColor(row.nameState, row.highlighted)
                            isMask: true
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        }
                        PlainLabel {
                            text: page.stateText(row.nameState)
                            color: page.stateColor(row.nameState, row.highlighted)
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                    }
                    PlainLabel {
                        text: row.name
                        color: row.textColor
                        elide: Text.ElideMiddle
                        Layout.fillWidth: true
                    }
                    PlainLabel {
                        text: String(row.resolved + row.blocked)
                        color: row.textColor
                        elide: Text.ElideRight
                        Layout.preferredWidth: list.lookupsWidth
                    }
                    PlainLabel {
                        text: page.whenText(row.last)
                        color: row.textColor
                        elide: Text.ElideRight
                        Layout.preferredWidth: list.lastWidth
                    }
                    PlainLabel {
                        text: row.addresses
                        color: row.dimColor
                        elide: Text.ElideRight
                        Layout.preferredWidth: list.addressesWidth
                    }
                }

                // narrow: name and state, then the addresses and the time
                ColumnLayout {
                    id: compactRow
                    anchors.fill: parent
                    visible: !page.wide
                    spacing: 0

                    RowLayout {
                        spacing: Kirigami.Units.largeSpacing
                        Layout.fillWidth: true
                        PlainLabel {
                            text: row.name
                            color: row.textColor
                            elide: Text.ElideMiddle
                            Layout.fillWidth: true
                        }
                        Kirigami.Icon {
                            source: page.stateIcon(row.nameState)
                            color: page.stateColor(row.nameState, row.highlighted)
                            isMask: true
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        }
                        PlainLabel {
                            text: page.stateText(row.nameState)
                            color: page.stateColor(row.nameState, row.highlighted)
                        }
                    }
                    PlainLabel {
                        text: [page.whenText(row.last), page.lookupsText(row.resolved, row.blocked), row.addresses]
                            .filter(t => t.length > 0).join(" · ")
                        color: row.dimColor
                        font: Kirigami.Theme.smallFont
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                }
            }
        }

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: list.count === 0 && !loading.visible
            icon.name: page.errorText || !page.nodeOnline ? "network-disconnect" : "globe"
            text: page.nodeRow === null ? qsTr("Node not connected")
                : !page.nodeOnline ? qsTr("Node offline")
                : page.errorText ? qsTr("Unable to list the DNS names")
                : page.paused && !page.loaded ? qsTr("Updates paused")
                : page.searchText || page.stateFilter ? qsTr("No matching names")
                : qsTr("No names answered yet")
            explanation: Format.plain(page.nodeRow === null
                ? qsTr("The node %1 is not connected, its DNS names can't be listed.").arg(page.node || qsTr("(none)"))
                : page.errorText ? page.errorText
                : page.loaded && !page.searchText && !page.stateFilter
                    ? qsTr("The names appear as the DNS server answers them, from the daemon's start.")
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
            text: qsTr("Listing the DNS names…")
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
