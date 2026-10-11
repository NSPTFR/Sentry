import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Connection statistics: hits per host, application, address, port, user,
/// protocol and rule. Each entry drills down to its events.
Kirigami.ScrollablePage {
    id: page

    property bool selftest: false

    property int currentTab: 0
    property string searchText: ""
    /// "", "allow", "deny" or "reject".
    property string actionFilter: ""
    /// A node address, or "" for every node.
    property string nodeFilter: ""
    property int limit: 100

    property var nodes: []
    property var nodeAddrs: []
    readonly property bool multipleNodes: nodes.length > 1

    /// Hits of the most hit entry: the bars are relative to it.
    property real maxHits: 0
    property real totalHits: 0
    property int rows: 0

    /// One tab per aggregate source; `column` is the events column it
    /// groups (used to drill down).
    readonly property var tabs: [
        { source: "hosts", column: "dst_host", title: qsTr("Hosts"), search: qsTr("Search hosts…") },
        { source: "apps", column: "process", title: qsTr("Applications"), search: qsTr("Search applications…") },
        { source: "addresses", column: "dst_ip", title: qsTr("Addresses"), search: qsTr("Search addresses…") },
        { source: "ports", column: "dst_port", title: qsTr("Ports"), search: qsTr("Search ports…") },
        { source: "users", column: "uid", title: qsTr("Users"), search: qsTr("Search user IDs…") },
        { source: "protocols", column: "protocol", title: qsTr("Protocols"), search: qsTr("Search protocols…") },
        { source: "rules-hits", column: "rule", title: qsTr("Rules"), search: qsTr("Search rules…") }
    ]
    readonly property var tab: tabs[currentTab]
    readonly property bool filtered: searchText.length > 0 || actionFilter.length > 0 || nodeFilter.length > 0

    /// Keeps the scroll position across live refreshes (but not when the
    /// tab or the filters change).
    property bool keepPosition: true
    property real savedY: 0
    property bool restoreY: false

    title: qsTr("Statistics")

    function nodeName(addr) {
        const n = page.nodes.find(x => x.addr === addr)
        return n && n.name ? n.name : addr
    }

    /// Name and address: several nodes can share a host name.
    function nodeLabel(addr) {
        const name = page.nodeName(addr)
        return name === addr ? addr : qsTr("%1 (%2)").arg(name).arg(addr)
    }

    function actionText(action) {
        switch (action) {
        case "allow": return qsTr("Allowed")
        case "deny": return qsTr("Denied")
        case "reject": return qsTr("Rejected")
        default: return action
        }
    }

    function number(n) {
        return Number(n || 0).toLocaleString(Qt.locale(), "f", 0)
    }

    /// The entry as shown: user names, upper-case protocols, executable
    /// names (the full path is the subtitle).
    function displayText(what) {
        const w = String(what === undefined || what === null ? "" : what)
        switch (page.tab.source) {
        case "users": {
            if (!w.length) return qsTr("Unknown user")
            const name = Api.call("users.name", { uid: w })
            return name ? qsTr("%1 (%2)").arg(w).arg(name) : w
        }
        case "protocols": return w.length ? w.toUpperCase() : qsTr("Unknown protocol")
        case "apps": return w.length ? Format.basename(w) : qsTr("Unknown process")
        case "hosts": return w.length ? w : qsTr("No host name")
        case "rules-hits": return w.length ? w : qsTr("No rule")
        default: return w.length ? w : qsTr("Unknown")
        }
    }

    function lastSeenText(last) {
        const s = String(last || "")
        if (!s.length) {
            return ""
        }
        const d = new Date(s.replace(" ", "T"))
        if (isNaN(d.getTime())) {
            return qsTr("Last seen %1").arg(s)
        }
        const today = new Date()
        return d.toDateString() === today.toDateString()
            ? qsTr("Last seen at %1").arg(Qt.formatTime(d, "hh:mm:ss"))
            : qsTr("Last seen %1").arg(d.toLocaleString(Qt.locale(), Locale.ShortFormat))
    }

    function choice(group) {
        switch (group) {
        case "action": return page.actionFilter
        case "node": return page.nodeFilter
        case "limit": return String(page.limit)
        }
        return ""
    }

    function choose(group, value) {
        page.keepPosition = false
        switch (group) {
        case "action": page.actionFilter = value; break
        case "node": page.nodeFilter = value; break
        case "limit": page.limit = Number(value); break
        }
        page.keepPosition = true
    }

    function selectTab(i) {
        if (i === page.currentTab || i < 0 || i >= page.tabs.length) {
            return
        }
        page.keepPosition = false
        page.currentTab = i
        page.keepPosition = true
        statsView.currentIndex = -1
    }

    function readNodes() {
        // count is updated after the reset signal: read rows until the end
        const out = []
        for (let i = 0; ; i++) {
            const n = nodesModel.get(i)
            if (!n) {
                break
            }
            out.push(n)
        }
        page.nodes = out
        const addrs = out.map(n => n.addr)
        if (addrs.join("\n") !== page.nodeAddrs.join("\n")) {
            page.nodeAddrs = addrs
        }
    }

    /// Opens the events of one entry.
    function drillDown(row) {
        const text = page.displayText(row.what)
        applicationWindow().pushPage("EventsPage", {
            filterColumn: page.tab.column,
            filterValue: String(row.what === undefined || row.what === null ? "" : row.what),
            filterLabel: text,
            nodeFilter: page.nodeFilter,
            actionFilter: page.actionFilter,
            title: text
        })
    }

    // --- header actions ------------------------------------------------

    /// The search field instance shown in the toolbar.
    property Item searchField: null

    component ChoiceAction: Kirigami.Action {
        property string group
        property string value
        checkable: true
        autoExclusive: true
        checked: page.choice(group) === value
        onTriggered: {
            page.choose(group, value)
            checked = Qt.binding(() => page.choice(group) === value)
        }
    }

    Component {
        id: nodeActionComponent
        ChoiceAction {
            group: "node"
        }
    }
    property var nodeActions: []
    onNodeAddrsChanged: {
        const old = page.nodeActions
        page.nodeActions = page.nodeAddrs.map(addr => nodeActionComponent.createObject(page, {
            value: addr,
            text: page.nodeLabel(addr)
        }))
        for (const a of old) {
            a.destroy()
        }
        if (page.nodeFilter && page.nodeAddrs.indexOf(page.nodeFilter) < 0) {
            page.nodeFilter = ""
        }
    }

    ChoiceAction {
        id: allNodesAction
        group: "node"
        value: ""
        text: qsTr("All Nodes")
    }

    actions: [
        Kirigami.Action {
            text: qsTr("Search")
            icon.name: "search"
            displayHint: Kirigami.DisplayHint.KeepVisible
            displayComponent: Kirigami.SearchField {
                implicitWidth: Kirigami.Units.gridUnit * 13
                placeholderText: page.tab.search
                focusSequences: page.isCurrentPage ? [StandardKey.Find, "/"] : []
                Component.onCompleted: {
                    text = page.searchText
                    if (!page.searchField) {
                        page.searchField = this
                    }
                }
                Component.onDestruction: {
                    if (page.searchField === this) {
                        page.searchField = null
                    }
                }
                onAccepted: {
                    page.keepPosition = false
                    page.searchText = text
                    page.keepPosition = true
                }
            }
        },
        Kirigami.Action {
            text: page.actionFilter ? page.actionText(page.actionFilter) : qsTr("All Actions")
            icon.name: "view-filter"
            tooltip: qsTr("Count only the connections with this outcome")
            ChoiceAction { group: "action"; value: ""; text: qsTr("All Actions") }
            ChoiceAction { group: "action"; value: "allow"; text: qsTr("Allowed"); icon.name: Format.actionIcon("allow") }
            ChoiceAction { group: "action"; value: "deny"; text: qsTr("Denied"); icon.name: Format.actionIcon("deny") }
            ChoiceAction { group: "action"; value: "reject"; text: qsTr("Rejected"); icon.name: Format.actionIcon("reject") }
        },
        Kirigami.Action {
            visible: page.multipleNodes
            text: page.nodeFilter ? page.nodeName(page.nodeFilter) : qsTr("All Nodes")
            icon.name: "network-server"
            tooltip: qsTr("Count only the connections of one node")
            children: [allNodesAction].concat(page.nodeActions)
        },
        Kirigami.Action {
            text: qsTr("Top %1").arg(page.number(page.limit))
            icon.name: "view-list-details"
            tooltip: qsTr("How many entries to show")
            ChoiceAction { group: "limit"; value: "25"; text: qsTr("Top %1").arg(25) }
            ChoiceAction { group: "limit"; value: "50"; text: qsTr("Top %1").arg(50) }
            ChoiceAction { group: "limit"; value: "100"; text: qsTr("Top %1").arg(100) }
            ChoiceAction { group: "limit"; value: "500"; text: qsTr("Top %1").arg(500) }
            ChoiceAction { group: "limit"; value: "1000"; text: qsTr("Top %1").arg(page.number(1000)) }
        }
    ]

    // --- models ----------------------------------------------------------

    SentryListModel {
        id: statsModel
        source: page.tab.source
        params: JSON.stringify({
            text: page.searchText,
            action: page.actionFilter,
            node: page.nodeFilter,
            limit: page.limit
        })
        live: page.shown && page.refreshSecs === 0
    }

    /// On screen: not refreshed while the window is hidden in the tray or
    /// minimized (like upstream).
    readonly property bool shown: {
        const w = applicationWindow()
        return page.visible && w !== null && w.visible && w.visibility !== Window.Minimized
    }
    onShownChanged: {
        if (page.shown && !statsModel.loading) {
            statsModel.refresh()
        }
    }

    readonly property int refreshSecs: {
        const w = applicationWindow()
        return w && w.settings && w.settings.ui ? (w.settings.ui.refreshSecs || 0) : 0
    }

    // Settings › refresh interval: refresh on a timer instead of live.
    Timer {
        interval: Math.max(1, page.refreshSecs) * 1000
        repeat: true
        running: page.refreshSecs > 0 && page.shown
        onTriggered: statsModel.refresh()
    }

    /// The current entry follows its value across refreshes.
    property var currentWhat: null

    Connections {
        target: statsModel
        function onModelAboutToBeReset() {
            page.restoreY = page.keepPosition
            page.savedY = statsView.contentY
            const row = page.keepPosition && statsView.currentIndex >= 0 ? statsModel.get(statsView.currentIndex) : null
            page.currentWhat = row ? row.what : null
        }
        function onModelReset() {
            // count is updated after the reset signal: read rows until the end
            let max = 0
            let total = 0
            let rows = 0
            let current = -1
            for (let r = statsModel.get(0); r; r = statsModel.get(++rows)) {
                const h = Number(r.hits) || 0
                max = Math.max(max, h)
                total += h
                if (page.currentWhat !== null && r.what === page.currentWhat) {
                    current = rows
                }
            }
            statsView.currentIndex = current
            page.maxHits = max
            page.totalHits = total
            page.rows = rows
            if (page.restoreY) {
                // the view jumps to the top on a model reset: go back
                const y = page.savedY
                Qt.callLater(() => {
                    statsView.contentY = Math.max(statsView.originY,
                        Math.min(y, statsView.originY + statsView.contentHeight - statsView.height))
                })
            }
        }
    }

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

    // --- header: tabs and errors -------------------------------------------

    header: ColumnLayout {
        spacing: 0

        QQC2.TabBar {
            id: tabBar
            Layout.fillWidth: true
            currentIndex: page.currentTab
            onCurrentIndexChanged: page.selectTab(currentIndex)

            Repeater {
                model: page.tabs
                delegate: QQC2.TabButton {
                    required property var modelData
                    // equal widths when they fit, else scrollable tabs
                    width: Math.max(implicitWidth, Math.floor(page.width / page.tabs.length))
                    text: modelData.title
                }
            }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            type: Kirigami.MessageType.Error
            visible: statsModel.error.length > 0
            text: qsTr("Could not load the statistics: %1").arg(statsModel.error)
        }
    }

    // --- the list --------------------------------------------------------

    ListView {
        id: statsView

        model: statsModel
        clip: true
        activeFocusOnTab: true
        keyNavigationEnabled: true
        currentIndex: -1
        reuseItems: true
        Accessible.name: page.tab.title
        Accessible.role: Accessible.List

        Keys.onReturnPressed: {
            if (currentIndex >= 0) page.drillDown(statsModel.get(currentIndex))
        }
        Keys.onEnterPressed: {
            if (currentIndex >= 0) page.drillDown(statsModel.get(currentIndex))
        }
        Keys.onPressed: event => {
            if (event.modifiers & Qt.ControlModifier) {
                if (event.key === Qt.Key_PageDown || event.key === Qt.Key_Tab) {
                    page.selectTab((page.currentTab + 1) % page.tabs.length)
                    event.accepted = true
                } else if (event.key === Qt.Key_PageUp || event.key === Qt.Key_Backtab) {
                    page.selectTab((page.currentTab + page.tabs.length - 1) % page.tabs.length)
                    event.accepted = true
                }
            }
        }

        header: QQC2.Control {
            width: statsView.width
            visible: statsView.count > 0
            leftPadding: Kirigami.Units.largeSpacing
            rightPadding: Kirigami.Units.largeSpacing
            topPadding: Kirigami.Units.largeSpacing
            bottomPadding: Kirigami.Units.smallSpacing
            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing
                QQC2.Label {
                    Layout.fillWidth: true
                    text: page.rows < page.limit
                        ? qsTr("Entries: %1 · Connections: %2").arg(page.number(page.rows)).arg(page.number(page.totalHits))
                        : qsTr("Top %1 entries").arg(page.number(page.rows))
                    elide: Text.ElideRight
                    opacity: 0.7
                }
                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    Rectangle {
                        implicitWidth: Kirigami.Units.smallSpacing * 2
                        implicitHeight: implicitWidth
                        radius: height / 2
                        color: Kirigami.Theme.positiveTextColor
                    }
                    QQC2.Label {
                        text: qsTr("Allowed")
                        font: Kirigami.Theme.smallFont
                        opacity: 0.7
                    }
                    Rectangle {
                        Layout.leftMargin: Kirigami.Units.smallSpacing
                        implicitWidth: Kirigami.Units.smallSpacing * 2
                        implicitHeight: implicitWidth
                        radius: height / 2
                        color: Kirigami.Theme.negativeTextColor
                    }
                    QQC2.Label {
                        text: qsTr("Denied or rejected")
                        font: Kirigami.Theme.smallFont
                        opacity: 0.7
                    }
                }
            }
        }

        delegate: QQC2.ItemDelegate {
            id: delegate

            required property var row
            required property int index

            readonly property real hits: Number(row.hits) || 0
            readonly property real allowed: Number(row.allowed) || 0
            readonly property real denied: Number(row.denied) || 0
            readonly property string label: page.displayText(row.what)
            readonly property color textColor: highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor

            width: ListView.view.width
            leftPadding: Kirigami.Units.largeSpacing
            rightPadding: Kirigami.Units.largeSpacing
            topPadding: Kirigami.Units.smallSpacing * 1.5
            bottomPadding: Kirigami.Units.smallSpacing * 1.5
            focusPolicy: Qt.NoFocus
            highlighted: ListView.isCurrentItem && statsView.activeFocus
            hoverEnabled: true

            Accessible.name: qsTr("%1: %2 connections, %3 allowed, %4 denied")
                .arg(label).arg(page.number(hits)).arg(page.number(allowed)).arg(page.number(denied))
            QQC2.ToolTip.text: qsTr("Show the events of %1").arg(label)
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay * 2

            onClicked: {
                statsView.currentIndex = index
                page.drillDown(row)
            }

            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing

                // applications get their icon; other entries are text
                Kirigami.Icon {
                    visible: page.tab.source === "apps"
                    Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                    Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                    Layout.alignment: Qt.AlignVCenter
                    source: visible ? Format.basename(String(delegate.row.what || "")) : ""
                    fallback: "application-x-executable"
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: Kirigami.Units.smallSpacing / 2

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.largeSpacing
                        QQC2.Label {
                            Layout.fillWidth: true
                            text: delegate.label
                            elide: page.tab.source === "hosts" ? Text.ElideLeft : Text.ElideRight
                            color: delegate.textColor
                            font.italic: !String(delegate.row.what || "").length
                        }
                        QQC2.Label {
                            text: page.number(delegate.hits)
                            font.weight: Font.DemiBold
                            color: delegate.textColor
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.largeSpacing
                        // applications: the full path (elided first), then
                        // when it was last seen
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing
                            QQC2.Label {
                                id: pathLabel
                                Layout.fillWidth: true
                                // whole pixels: a rounded-down width would elide it
                                Layout.maximumWidth: Math.ceil(implicitWidth)
                                visible: page.tab.source === "apps" && String(delegate.row.what || "").length > 0
                                text: qsTr("%1 ·").arg(delegate.row.what || "")
                                elide: Text.ElideMiddle
                                font: Kirigami.Theme.smallFont
                                color: delegate.textColor
                                opacity: 0.7
                            }
                            QQC2.Label {
                                Layout.fillWidth: true
                                // the path is elided first
                                Layout.minimumWidth: pathLabel.visible ? Math.ceil(implicitWidth) : 0
                                text: page.lastSeenText(delegate.row.last)
                                elide: Text.ElideRight
                                font: Kirigami.Theme.smallFont
                                color: delegate.textColor
                                opacity: 0.7
                            }
                        }
                        QQC2.Label {
                            visible: delegate.allowed > 0
                            text: qsTr("%1 allowed").arg(page.number(delegate.allowed))
                            font: Kirigami.Theme.smallFont
                            color: delegate.highlighted ? delegate.textColor : Kirigami.Theme.positiveTextColor
                        }
                        QQC2.Label {
                            visible: delegate.denied > 0
                            text: qsTr("%1 denied").arg(page.number(delegate.denied))
                            font: Kirigami.Theme.smallFont
                            color: delegate.highlighted ? delegate.textColor : Kirigami.Theme.negativeTextColor
                        }
                    }

                    // Hits relative to the most hit entry, split into
                    // allowed and denied connections.
                    Item {
                        id: bar
                        Layout.fillWidth: true
                        Layout.topMargin: Kirigami.Units.smallSpacing / 2
                        implicitHeight: Math.round(Kirigami.Units.smallSpacing * 1.5)
                        readonly property real filled: page.maxHits > 0 ? width * delegate.hits / page.maxHits : 0

                        Rectangle {
                            anchors.fill: parent
                            radius: height / 2
                            color: delegate.textColor
                            opacity: 0.1
                        }
                        Rectangle {
                            id: allowedBar
                            anchors.left: parent.left
                            height: parent.height
                            width: delegate.hits > 0 ? bar.filled * delegate.allowed / delegate.hits : 0
                            radius: height / 2
                            topRightRadius: delegate.denied > 0 ? 0 : radius
                            bottomRightRadius: delegate.denied > 0 ? 0 : radius
                            color: Kirigami.Theme.positiveTextColor
                        }
                        Rectangle {
                            anchors.left: allowedBar.right
                            height: parent.height
                            width: delegate.hits > 0 ? bar.filled * delegate.denied / delegate.hits : 0
                            radius: height / 2
                            topLeftRadius: delegate.allowed > 0 ? 0 : radius
                            bottomLeftRadius: delegate.allowed > 0 ? 0 : radius
                            color: Kirigami.Theme.negativeTextColor
                        }
                    }
                }
            }
        }

        Kirigami.PlaceholderMessage {
            parent: statsView
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: statsView.count === 0 && statsModel.error.length === 0 && !statsModel.loading
            icon.name: page.filtered ? "edit-none" : "office-chart-bar"
            text: page.filtered ? qsTr("No matching entries") : qsTr("No statistics yet")
            explanation: page.filtered ? qsTr("Nothing matches the current filters.")
                : qsTr("Statistics are computed from the stored connection events. They appear once the daemons report connections.")
            helpfulAction: page.filtered ? clearFiltersAction : null
        }
    }

    Kirigami.Action {
        id: clearFiltersAction
        text: qsTr("Clear Filters")
        icon.name: "edit-clear-all"
        onTriggered: {
            page.keepPosition = false
            page.actionFilter = ""
            page.nodeFilter = ""
            if (page.searchField) {
                page.searchField.clear()
            }
            page.searchText = ""
            page.keepPosition = true
        }
    }

    // --selftest: visit every tab once, then come back to the first.
    Timer {
        id: selftestTimer
        interval: 30
        repeat: true
        property int step: 0
        running: {
            const w = applicationWindow()
            return page.selftest || (w !== null && w.selftest === true)
        }
        onTriggered: {
            step++
            page.selectTab(step % page.tabs.length)
            if (step >= page.tabs.length) {
                stop()
            }
        }
    }

    Component.onCompleted: readNodes()
}
