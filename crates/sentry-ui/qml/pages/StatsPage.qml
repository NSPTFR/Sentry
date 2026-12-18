import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs as QtDialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Connection statistics: hits per host, application, address, port, user,
/// protocol and rule, computed from the stored events. Each entry drills
/// down to its events.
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
    /// Count every connection with the daemons' own counters instead of
    /// the stored events (no outcome, no rules, no history).
    property bool counters: false

    property var nodes: []
    property var nodeAddrs: []
    readonly property bool multipleNodes: nodes.length > 1
    /// The uids counted are this host's: user names apply.
    readonly property bool localUsers: page.nodeFilter
        ? page.nodes.some(n => n.addr === page.nodeFilter && n.local === true)
        : page.nodes.length > 0 && page.nodes.every(n => n.local === true)
    /// unixnano of the oldest stored event of the node(s): the period the
    /// statistics cover.
    property real oldest: 0

    /// Hits of the most hit entry: the bars are relative to it.
    property real maxHits: 0
    property real totalHits: 0
    property int rows: 0

    /// One tab per aggregate source; `column` is the events column it
    /// groups (used to drill down). Constant: a change would rebuild the
    /// tab bar, which then selects another tab.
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
    /// The tab of the rows shown, set when they are read. Another tab's
    /// rows are read in the background: until they are in, the list keeps
    /// the previous tab's, shown and drilled into as that tab's.
    property var rowsTab: tabs[0]
    readonly property bool filtered: searchText.trim().length > 0 || (actionFilter.length > 0 && !counters) || nodeFilter.length > 0

    /// Keeps the scroll position across live refreshes (but not when the
    /// tab or the filters change).
    property bool keepPosition: true
    property real savedY: 0
    property bool restoreY: false

    /// No refresh while the user points at, scrolls or walks the list: the
    /// entries would move under the pointer (like upstream).
    readonly property bool frozen: statsView.moving || statsView.dragging || statsHover.hovered
        || (statsView.activeFocus && statsView.currentIndex >= 0)
    onFrozenChanged: {
        if (!frozen) {
            Qt.callLater(page.refreshIfLive)
        }
    }

    function refreshIfLive() {
        if (!page.frozen) {
            statsModel.refresh()
        }
    }

    /// The filters and the tab are remembered for the next visit.
    property bool remember: false
    readonly property var savedState: ({
        tab: page.tabs[page.currentTab].source, limit: page.limit, action: page.actionFilter,
        search: page.searchText, node: page.nodeFilter, counters: page.counters
    })
    onSavedStateChanged: {
        if (page.remember) {
            Qt.callLater(page.saveState)
        }
    }

    function saveState() {
        Api.call("state.set", { key: "stats", value: page.savedState })
    }

    function restoreState() {
        const all = Api.call("state.get") || {}
        const s = all.stats || {}
        const tab = page.tabs.findIndex(t => t.source === s.tab)
        if (tab >= 0) page.currentTab = tab
        if ([25, 50, 100, 500, 1000].indexOf(s.limit) >= 0) page.limit = s.limit
        if (["", "allow", "deny", "reject"].indexOf(s.action) >= 0) page.actionFilter = s.action
        if (typeof s.search === "string") page.searchText = s.search
        if (s.node && page.nodeAddrs.indexOf(s.node) >= 0) page.nodeFilter = s.node
        if (s.counters === true && page.tab.source !== "rules-hits") page.counters = true
    }

    // The search is the trimmed text: a field that only differs by spaces
    // (being typed) is left alone.
    onSearchTextChanged: {
        if (page.searchField && page.searchField.text.trim() !== page.searchText) {
            page.searchField.text = page.searchText
        }
    }

    /// The query parameters of the current tab, without the limit.
    function queryParams() {
        return { text: page.searchText, action: page.actionFilter, node: page.nodeFilter }
    }

    /// file:// URL to a local path.
    function localPath(url) {
        const s = url.toString()
        return s.startsWith("file://") ? decodeURIComponent(s.substring(7)) : s
    }

    function exportTo(path) {
        const args = Object.assign(page.queryParams(), { path: path, source: page.tab.source })
        // the page may be gone when the export ends: its confirmation is
        // still wanted
        const win = applicationWindow()
        Api.request("events.export", args, (ok, result) => {
            if (ok) {
                win.notify(qsTr("%n row(s) exported to %1", "", result.rows).arg(result.path))
            }
        })
    }

    /// An index lookup (no count of the events): cheap on the GUI thread.
    /// A read of the oldest event is running (one at a time).
    property bool readingOldest: false

    function readOldest() {
        if (page.readingOldest) {
            return
        }
        const node = page.nodeFilter
        page.readingOldest = true
        Api.request("events.oldest", { node: node }, (ok, t) => {
            page.readingOldest = false
            if (ok && node === page.nodeFilter) {
                page.oldest = Number(t) || 0
            }
            return true // the header keeps its last value
        }, page)
    }

    /// "10:02" today, else the date.
    function dateText(nanos) {
        const d = new Date(Number(nanos) / 1e6)
        return d.toDateString() === new Date().toDateString()
            ? Qt.formatTime(d, "hh:mm")
            : d.toLocaleDateString(Qt.locale(), Locale.ShortFormat)
    }

    /// How long events are kept (Settings › Database), for the explanations.
    readonly property string retentionText: {
        const w = applicationWindow()
        const db = w && w.settings && w.settings.db ? w.settings.db : {}
        const rows = Number(db.maxRows) || 0
        const days = Number(db.maxDays) || 0
        if (rows > 0 && days > 0) {
            return qsTr("the last %1 days, at most %2 events").arg(page.number(days)).arg(page.number(rows))
        }
        if (rows > 0) {
            return qsTr("at most the last %1 events").arg(page.number(rows))
        }
        if (days > 0) {
            return qsTr("the last %1 days").arg(page.number(days))
        }
        return qsTr("every event")
    }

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
        switch (page.rowsTab.source) {
        case "users": {
            if (!w.length) return qsTr("Unknown user")
            // uids of other hosts are not this host's users. Only uids: on a
            // model reset, rowsTab changes before the list drops the
            // previous rows, which are read once more as the new tab's.
            const name = page.localUsers && /^[0-9]+$/.test(w) ? Api.call("users.name", { uid: w }) : null
            return name ? qsTr("%1 (%2)").arg(w).arg(name) : w
        }
        case "protocols": return w.length ? w.toUpperCase() : qsTr("Unknown protocol")
        case "apps": return w.length ? Format.basename(w) : qsTr("Unknown process")
        case "hosts": return w.length ? w : qsTr("No host name")
        case "rules-hits": return w.length ? w : qsTr("No rule")
        default: return w.length ? w : qsTr("Unknown")
        }
    }

    /// `last` is the unixnano of the latest event (the daemons' own time
    /// strings are in their time zone).
    function lastSeenText(last) {
        const n = Number(last)
        if (!n) {
            return ""
        }
        const d = new Date(n / 1e6)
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
        case "count": return page.counters ? "counters" : "events"
        }
        return ""
    }

    function choose(group, value) {
        page.keepPosition = false
        switch (group) {
        case "action": page.actionFilter = value; break
        case "node": page.nodeFilter = value; break
        case "limit": page.limit = Number(value); break
        case "count": page.setCounters(value === "counters"); break
        }
        page.keepPosition = true
    }

    function setCounters(on) {
        if (on && page.tab.source === "rules-hits") {
            page.currentTab = 0
        }
        page.counters = on
        statsView.currentIndex = -1
    }

    function selectTab(i) {
        if (i === page.currentTab || i < 0 || i >= page.tabs.length) {
            return
        }
        if (page.counters && page.tabs[i].source === "rules-hits") {
            // the daemons don't count rule hits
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
        const text = row.asn ? qsTr("%1 (%2)").arg(page.displayText(row.what)).arg(row.asn) : page.displayText(row.what)
        applicationWindow().pushPage("EventsPage", {
            filterColumn: page.rowsTab.column,
            filterValue: String(row.what === undefined || row.what === null ? "" : row.what),
            filterLabel: text,
            nodeFilter: page.nodeFilter,
            // the daemon counters count every outcome
            actionFilter: page.counters ? "" : page.actionFilter,
            title: Format.plain(text)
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
            text: Format.plain(page.nodeLabel(addr))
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
                placeholderText: page.tab.source === "users" && page.localUsers ? qsTr("Search users…") : page.tab.search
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
                    page.searchText = text.trim()
                    page.keepPosition = true
                }
            }
        },
        Kirigami.Action {
            text: page.counters ? qsTr("All Connections") : qsTr("Stored Events")
            icon.name: "office-chart-bar"
            tooltip: qsTr("Count the stored events, or every connection with the daemons' own counters")
            ChoiceAction {
                group: "count"
                value: "events"
                text: qsTr("Stored Events")
                tooltip: qsTr("The events kept in the database: outcomes, rules and when they were last seen")
            }
            ChoiceAction {
                group: "count"
                value: "counters"
                text: qsTr("All Connections (Daemon Counters)")
                tooltip: qsTr("Every connection the daemons counted since they started, without outcome")
            }
        },
        Kirigami.Action {
            text: Format.plain(page.actionFilter ? page.actionText(page.actionFilter) : qsTr("All Actions"))
            icon.name: "view-filter"
            enabled: !page.counters
            tooltip: page.counters ? qsTr("The daemon counters have no outcome") : qsTr("Count only the connections with this outcome")
            ChoiceAction { group: "action"; value: ""; text: qsTr("All Actions") }
            ChoiceAction { group: "action"; value: "allow"; text: qsTr("Allowed"); icon.name: Format.actionIcon("allow") }
            ChoiceAction { group: "action"; value: "deny"; text: qsTr("Denied"); icon.name: Format.actionIcon("deny") }
            ChoiceAction { group: "action"; value: "reject"; text: qsTr("Rejected"); icon.name: Format.actionIcon("reject") }
        },
        Kirigami.Action {
            visible: page.multipleNodes
            text: Format.plain(page.nodeFilter ? page.nodeName(page.nodeFilter) : qsTr("All Nodes"))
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
        },
        Kirigami.Action {
            text: qsTr("Export…")
            icon.name: "document-export"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            tooltip: qsTr("Save every entry of this tab as a CSV file")
            enabled: statsView.count > 0 && !page.counters
            onTriggered: exportDialog.open()
        }
    ]

    QtDialogs.FileDialog {
        id: exportDialog
        title: qsTr("Export Statistics")
        fileMode: QtDialogs.FileDialog.SaveFile
        nameFilters: [qsTr("CSV files (*.csv)"), qsTr("All files (*)")]
        defaultSuffix: "csv"
        currentFolder: StandardPaths.writableLocation(StandardPaths.HomeLocation)
        selectedFile: currentFolder + "/" + page.tab.source + ".csv"
        onAccepted: page.exportTo(page.localPath(selectedFile))
    }

    // --- models ----------------------------------------------------------

    SentryListModel {
        id: statsModel
        source: page.counters ? "counters" : page.tab.source
        params: JSON.stringify(page.counters
            ? { view: page.tab.source, text: page.searchText, node: page.nodeFilter, limit: page.limit }
            : { text: page.searchText, action: page.actionFilter, node: page.nodeFilter, limit: page.limit })
        live: page.shown && !page.frozen && page.refreshSecs === 0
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

    // Settings › refresh interval: refresh on a timer instead of live. The
    // daemon counters change with every ping, events or not.
    Timer {
        interval: Math.max(page.counters ? 2 : 1, page.refreshSecs) * 1000
        repeat: true
        running: (page.refreshSecs > 0 || page.counters) && !page.frozen && page.shown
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
            // the rows of the current tab (the results of a previous one
            // are dropped)
            page.rowsTab = page.tab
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
            if (!page.counters) {
                page.readOldest()
            }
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
            // not while the buttons are rebuilt
            onCurrentIndexChanged: {
                if (count === page.tabs.length) {
                    page.selectTab(currentIndex)
                }
            }

            Repeater {
                model: page.tabs
                delegate: QQC2.TabButton {
                    required property var modelData
                    // equal widths when they fit, else scrollable tabs
                    width: Math.max(implicitWidth, Math.floor(page.width / page.tabs.length))
                    text: modelData.title
                    enabled: !(page.counters && modelData.source === "rules-hits")
                }
            }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            type: Kirigami.MessageType.Error
            visible: statsModel.error.length > 0
            text: Format.plain(qsTr("Could not load the statistics: %1").arg(statsModel.error))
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

        HoverHandler {
            id: statsHover
        }

        Keys.onReturnPressed: {
            if (currentIndex >= 0) page.drillDown(statsModel.get(currentIndex))
        }
        Keys.onEnterPressed: {
            if (currentIndex >= 0) page.drillDown(statsModel.get(currentIndex))
        }
        Keys.onPressed: event => {
            if (!(event.modifiers & Qt.ControlModifier)) {
                return
            }
            const step = event.key === Qt.Key_PageDown || event.key === Qt.Key_Tab ? 1
                : event.key === Qt.Key_PageUp || event.key === Qt.Key_Backtab ? -1 : 0
            if (step !== 0) {
                // skip the Rules tab, disabled with the daemon counters
                const n = page.tabs.length
                let i = page.currentTab
                do {
                    i = (i + step + n) % n
                } while (page.counters && page.tabs[i].source === "rules-hits")
                page.selectTab(i)
                event.accepted = true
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
                PlainLabel {
                    Layout.fillWidth: true
                    // the stored events only: say since when
                    text: page.counters
                        ? (page.rows < page.limit
                            ? qsTr("Since the daemons started · Entries: %1 · Connections: %2").arg(page.number(page.rows)).arg(page.number(page.totalHits))
                            : qsTr("Since the daemons started · Top %1 entries").arg(page.number(page.rows)))
                        : (page.oldest > 0 ? qsTr("Since %1 · ").arg(page.dateText(page.oldest)) : "")
                            + (page.rows < page.limit
                                ? qsTr("Entries: %1 · Events: %2").arg(page.number(page.rows)).arg(page.number(page.totalHits))
                                : qsTr("Top %1 entries").arg(page.number(page.rows)))
                    elide: Text.ElideRight
                    opacity: 0.7
                    QQC2.ToolTip.text: page.counters
                        ? qsTr("The daemons' own counters of every connection since they started, rule misses included.")
                        : qsTr("Counted from the stored connection events (%1, see Settings), not from every connection the daemons saw.")
                            .arg(page.retentionText)
                    QQC2.ToolTip.visible: statsHeaderHover.hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    HoverHandler {
                        id: statsHeaderHover
                    }
                }
                RowLayout {
                    visible: !page.counters
                    spacing: Kirigami.Units.smallSpacing
                    Rectangle {
                        implicitWidth: Kirigami.Units.smallSpacing * 2
                        implicitHeight: implicitWidth
                        radius: height / 2
                        color: Kirigami.Theme.positiveTextColor
                    }
                    PlainLabel {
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
                    PlainLabel {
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
            readonly property real rejected: Number(row.rejected) || 0
            /// Denied or rejected: the red part of the bar.
            readonly property real blocked: denied + rejected
            /// Without a known outcome (all of the daemon counters).
            readonly property real other: Math.max(0, hits - allowed - blocked)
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

            Accessible.name: page.counters
                ? qsTr("%1: %2 connections").arg(label).arg(page.number(hits))
                : qsTr("%1: %2 connections, %3 allowed, %4 denied, %5 rejected")
                    .arg(label).arg(page.number(hits)).arg(page.number(allowed)).arg(page.number(denied)).arg(page.number(rejected))
            QQC2.ToolTip.text: Format.plain(qsTr("Show the events of %1").arg(label))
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
                    visible: page.rowsTab.source === "apps"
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
                        PlainLabel {
                            Layout.fillWidth: true
                            text: delegate.label
                            elide: page.rowsTab.source === "hosts" ? Text.ElideLeft : Text.ElideRight
                            color: delegate.textColor
                            font.italic: !String(delegate.row.what || "").length
                        }
                        PlainLabel {
                            text: page.number(delegate.hits)
                            font.weight: Font.DemiBold
                            color: delegate.textColor
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.largeSpacing
                        // applications: the full path (elided first);
                        // addresses: the network name; then when it was
                        // last seen
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing
                            PlainLabel {
                                id: pathLabel
                                readonly property string detail: page.rowsTab.source === "apps" ? String(delegate.row.what || "")
                                    : page.rowsTab.source === "addresses" ? String(delegate.row.asn || "")
                                    : ""
                                Layout.fillWidth: true
                                // whole pixels: a rounded-down width would elide it
                                Layout.maximumWidth: Math.ceil(implicitWidth)
                                visible: detail.length > 0
                                text: lastSeenLabel.text.length > 0 ? qsTr("%1 ·").arg(detail) : detail
                                elide: Text.ElideMiddle
                                font: Kirigami.Theme.smallFont
                                color: delegate.textColor
                                opacity: 0.7
                            }
                            PlainLabel {
                                id: lastSeenLabel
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
                        PlainLabel {
                            visible: delegate.allowed > 0
                            text: qsTr("%1 allowed").arg(page.number(delegate.allowed))
                            font: Kirigami.Theme.smallFont
                            color: delegate.highlighted ? delegate.textColor : Kirigami.Theme.positiveTextColor
                        }
                        PlainLabel {
                            visible: delegate.denied > 0
                            text: qsTr("%1 denied").arg(page.number(delegate.denied))
                            font: Kirigami.Theme.smallFont
                            color: delegate.highlighted ? delegate.textColor : Kirigami.Theme.negativeTextColor
                        }
                        PlainLabel {
                            visible: delegate.rejected > 0
                            text: qsTr("%1 rejected").arg(page.number(delegate.rejected))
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
                            topRightRadius: delegate.blocked + delegate.other > 0 ? 0 : radius
                            bottomRightRadius: delegate.blocked + delegate.other > 0 ? 0 : radius
                            color: Kirigami.Theme.positiveTextColor
                        }
                        Rectangle {
                            id: blockedBar
                            anchors.left: allowedBar.right
                            height: parent.height
                            width: delegate.hits > 0 ? bar.filled * delegate.blocked / delegate.hits : 0
                            radius: height / 2
                            topLeftRadius: delegate.allowed > 0 ? 0 : radius
                            bottomLeftRadius: delegate.allowed > 0 ? 0 : radius
                            topRightRadius: delegate.other > 0 ? 0 : radius
                            bottomRightRadius: delegate.other > 0 ? 0 : radius
                            color: Kirigami.Theme.negativeTextColor
                        }
                        // outcome unknown: the daemon counters
                        Rectangle {
                            anchors.left: blockedBar.right
                            height: parent.height
                            width: delegate.hits > 0 ? bar.filled * delegate.other / delegate.hits : 0
                            radius: height / 2
                            topLeftRadius: delegate.allowed + delegate.blocked > 0 ? 0 : radius
                            bottomLeftRadius: delegate.allowed + delegate.blocked > 0 ? 0 : radius
                            color: page.counters ? Kirigami.Theme.highlightColor : Kirigami.Theme.disabledTextColor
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
                : page.counters ? qsTr("The connected daemons have not counted any connection of this kind yet.")
                : qsTr("Statistics are computed from the stored connection events (%1, see Settings). They appear once the daemons report connections.")
                    .arg(page.retentionText)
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

    // --selftest: visit every tab once, then come back to the first; the
    // daemon counters too.
    Timer {
        id: selftestTimer
        interval: 30
        repeat: true
        property int step: 0
        running: page.testing()
        onTriggered: {
            step++
            if (step <= page.tabs.length) {
                page.selectTab(step % page.tabs.length)
            } else {
                page.setCounters(step === page.tabs.length + 1)
                if (!page.counters) {
                    stop()
                }
            }
        }
    }

    /// --selftest: the user's remembered state is neither used nor changed.
    function testing() {
        const w = applicationWindow()
        return page.selftest || (w !== null && w.selftest === true)
    }
    /// --selftest: the tabs are still being gone through (the window's
    /// self-test waits for the end before its next step).
    readonly property bool selftestBusy: selftestTimer.running

    Component.onCompleted: {
        readNodes()
        if (!page.testing()) {
            page.restoreState()
            page.remember = true
        }
    }
}
