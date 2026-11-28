import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs as QtDialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Live connection events, newest first, with filters, details, rules
/// created from an event and the interception (pause) switch.
Kirigami.ScrollablePage {
    id: page

    property bool selftest: false

    /// Optional initial filter on one events column (see the events query
    /// source), e.g. filterColumn "dst_host", filterValue "kde.org". Set when
    /// drilling down from the statistics.
    property string filterColumn: ""
    property string filterValue: ""
    /// How the filter value is shown (defaults to the value itself).
    property string filterLabel: ""

    property string searchText: ""
    /// "", "allow", "deny" or "reject".
    property string actionFilter: ""
    /// A node address, or "" for every node.
    property string nodeFilter: ""
    property int limit: 100
    /// Older events loaded with "Show More" (reset when the query changes,
    /// and by going back to the newest events).
    property int extraRows: 0
    readonly property int shownLimit: Math.min(page.maxRows, limit + extraRows)
    /// The most events the core returns at once.
    readonly property int maxRows: 100000
    /// Sort key of the events query (see docs/gui-architecture.md) and
    /// direction. Any other order than the newest first freezes the list.
    property string sortKey: "time"
    property bool sortDesc: true
    readonly property bool customSort: sortKey !== "time" || !sortDesc
    /// Optional columns shown.
    property var columns: ({ uid: false, pid: false, args: false, source: false })
    /// Live updates paused by the user.
    property bool paused: false
    /// Events received while the list was frozen.
    property int newEvents: 0
    /// The filters, order and columns are remembered for the next visit
    /// (the root page only, not a drill-down).
    property bool remember: false

    /// Every node (rows of the nodes source) and the connected ones.
    property var nodes: []
    property var nodeAddrs: []
    readonly property var onlineNodes: nodes.filter(n => n.online)
    readonly property bool multipleNodes: nodes.length > 1
    readonly property bool intercepting: onlineNodes.length > 0 && onlineNodes.every(n => n.interception)
    readonly property int pausedNodes: onlineNodes.filter(n => !n.interception).length
    /// Requested interception state while the daemons acknowledge it.
    property var interceptionRequest: null

    readonly property int refreshSecs: {
        const w = applicationWindow()
        return w && w.settings && w.settings.ui ? (w.settings.ui.refreshSecs || 0) : 0
    }
    /// A refresh can still land while the list is frozen (one the model
    /// scheduled just before): the first visible event is then put back in
    /// place instead of the view jumping to the newest events.
    property bool restoring: false
    property var anchorEventId: null
    property real anchorOffset: 0

    /// The list stops changing while the user reads it: paused, scrolled
    /// away from the newest events, a menu or dialog is open, or older
    /// events were loaded ("Show More": not re-read on each event).
    readonly property bool browsing: restoring || !eventsView.atYBeginning || contextMenu.visible
        || columnsMenu.visible || detailsDialog.visible || ruleDialog.visible || clearDialog.visible
        || ruleEditor.visible || deleteDialog.visible || exportDialog.visible
    readonly property bool frozen: paused || browsing || customSort || extraRows > 0
    /// On screen: not refreshed while the window is hidden in the tray or
    /// minimized (like upstream).
    readonly property bool shown: {
        const w = applicationWindow()
        return page.visible && w !== null && w.visible && w.visibility !== Window.Minimized
    }
    onShownChanged: {
        if (page.shown && !eventsModel.loading) {
            page.refreshIfLive()
        }
    }
    // a blank search matches everything (the core ignores it)
    readonly property bool filtered: searchText.trim().length > 0 || actionFilter.length > 0
        || nodeFilter.length > 0 || filterColumn.length > 0

    title: qsTr("Events")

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
        default: return action || qsTr("Unknown")
        }
    }

    function columnText(column) {
        switch (column) {
        case "dst_host": return qsTr("Host")
        case "dst_ip": return qsTr("Address")
        case "dst_port": return qsTr("Port")
        case "process": return qsTr("Application")
        case "process_args": return qsTr("Command line")
        case "uid": return qsTr("User")
        case "protocol": return qsTr("Protocol")
        case "rule": return qsTr("Rule")
        case "node": return qsTr("Node")
        case "action": return qsTr("Action")
        case "src_ip": return qsTr("Source")
        default: return column
        }
    }

    function number(n) {
        return Number(n || 0).toLocaleString(Qt.locale(), "f", 0)
    }

    function hostPort(ip, port) {
        const a = String(ip || "")
        return (a.indexOf(":") >= 0 ? "[" + a + "]" : a) + (port ? ":" + port : "")
    }

    function eventDate(row) {
        return row.unixnano ? new Date(row.unixnano / 1e6) : null
    }

    function dayText(d) {
        if (!d) {
            return ""
        }
        const today = new Date()
        if (d.toDateString() === today.toDateString()) {
            return qsTr("Today")
        }
        const yesterday = new Date(today.getTime() - 86400000)
        if (d.toDateString() === yesterday.toDateString()) {
            return qsTr("Yesterday")
        }
        return d.toLocaleDateString(Qt.locale(), Locale.ShortFormat)
    }

    /// Current value of a filter group, as a string (see ChoiceAction).
    function choice(group) {
        switch (group) {
        case "action": return page.actionFilter
        case "node": return page.nodeFilter
        case "limit": return String(page.limit)
        }
        return ""
    }

    function choose(group, value) {
        switch (group) {
        case "action": page.actionFilter = value; break
        case "node": page.nodeFilter = value; break
        case "limit": page.limit = Number(value); break
        }
    }

    readonly property var limits: [50, 100, 200, 500, 1000, 5000]
    readonly property var sortKeys: ["time", "process", "destination", "protocol", "rule", "node", "uid", "pid",
        "process_args", "src_ip"]

    /// Sorts by `key`; again: the other direction. Times start with the
    /// newest, everything else in ascending order.
    function sortBy(key) {
        // a new order starts at the top
        eventsView.positionViewAtBeginning()
        if (page.sortKey === key) {
            page.sortDesc = !page.sortDesc
        } else {
            page.sortKey = key
            page.sortDesc = key === "time"
        }
    }

    function setColumn(name, shown) {
        const c = Object.assign({}, page.columns)
        c[name] = shown
        page.columns = c
    }

    /// Loads older events (or the next ones in the current order).
    function showMore() {
        page.extraRows = Math.min(page.maxRows - page.limit, page.extraRows + Math.max(page.limit, 500))
    }

    /// The events query parameters, without paging.
    function queryParams() {
        return {
            text: page.searchText,
            action: page.actionFilter,
            node: page.nodeFilter,
            column: page.filterColumn || undefined,
            value: page.filterColumn ? page.filterValue : undefined,
            sort: page.sortKey,
            desc: page.sortDesc
        }
    }

    /// The active filters, for the delete confirmation.
    function filterText() {
        const parts = []
        if (page.filterColumn) {
            parts.push(qsTr("%1: %2").arg(page.columnText(page.filterColumn)).arg(page.filterLabel || page.filterValue || qsTr("(none)")))
        }
        if (page.actionFilter) {
            parts.push(page.actionText(page.actionFilter))
        }
        if (page.nodeFilter) {
            parts.push(qsTr("Node: %1").arg(page.nodeLabel(page.nodeFilter)))
        }
        if (page.searchText.trim()) {
            parts.push(qsTr("Search: %1").arg(page.searchText))
        }
        return parts.join(", ")
    }

    /// What the page remembers for the next visit.
    readonly property var savedState: ({
        limit: page.limit, action: page.actionFilter, search: page.searchText, node: page.nodeFilter,
        sort: page.sortKey, desc: page.sortDesc, columns: page.columns
    })
    onSavedStateChanged: {
        if (page.remember) {
            Qt.callLater(page.saveState)
        }
    }

    function saveState() {
        Api.call("state.set", { key: "events", value: page.savedState })
    }

    function restoreState() {
        const all = Api.call("state.get") || {}
        const s = all.events || {}
        if (page.limits.indexOf(s.limit) >= 0) page.limit = s.limit
        if (["", "allow", "deny", "reject"].indexOf(s.action) >= 0) page.actionFilter = s.action
        if (typeof s.search === "string") page.searchText = s.search
        if (s.node && page.nodeAddrs.indexOf(s.node) >= 0) page.nodeFilter = s.node
        if (page.sortKeys.indexOf(s.sort) >= 0) page.sortKey = s.sort
        if (typeof s.desc === "boolean") page.sortDesc = s.desc
        if (s.columns && typeof s.columns === "object") {
            page.columns = {
                uid: s.columns.uid === true, pid: s.columns.pid === true,
                args: s.columns.args === true, source: s.columns.source === true
            }
        }
    }

    /// A different query starts again from the first page of events.
    readonly property string queryKey: [searchText, actionFilter, nodeFilter, filterColumn, filterValue, limit,
        sortKey, sortDesc].join("\n")
    onQueryKeyChanged: page.extraRows = 0
    // The search is the trimmed text: a field that only differs by spaces
    // (being typed) is left alone.
    onSearchTextChanged: {
        if (page.searchField && page.searchField.text.trim() !== page.searchText) {
            page.searchField.text = page.searchText
        }
    }

    function clearFilters() {
        page.actionFilter = ""
        page.nodeFilter = ""
        page.filterColumn = ""
        page.filterValue = ""
        page.title = qsTr("Events")
        if (page.searchField) {
            page.searchField.clear()
        }
        page.searchText = ""
    }

    function showNewest() {
        page.paused = false
        page.extraRows = 0
        eventsView.positionViewAtBeginning()
        eventsModel.refresh()
    }

    function refreshIfLive() {
        if (!page.frozen) {
            eventsModel.refresh()
        }
    }

    /// Scrolls back to the event that was at the top before a refresh.
    function restoreAnchor(index) {
        if (index >= 0) {
            eventsView.positionViewAtIndex(index, ListView.Beginning)
            const placed = eventsView.itemAtIndex(index)
            if (placed) {
                const maxY = eventsView.originY + eventsView.contentHeight - eventsView.height
                eventsView.contentY = Math.max(eventsView.originY, Math.min(placed.y - page.anchorOffset, maxY))
            }
        }
        page.restoring = false
    }

    /// Filters the events on one column; a drill-down page's title follows.
    function showOnly(column, value, label) {
        if (page.title !== qsTr("Events")) {
            page.title = Format.plain(label || value)
        }
        page.filterColumn = column
        page.filterValue = value
        page.filterLabel = label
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

    function setInterception(enable) {
        const online = page.onlineNodes
        if (online.length === 0) {
            return
        }
        const args = online.length > 1 ? { all: true, enable: enable } : { node: online[0].addr, enable: enable }
        page.interceptionRequest = enable
        Api.request("node.interception", args, (ok, result) => {
            // the nodes changed once their daemon replied: show that state
            nodesModel.refresh()
            page.interceptionRequest = null
            if (ok) {
                applicationWindow().notify(enable
                    ? qsTr("Interception resumed: connections are filtered again")
                    : qsTr("Interception paused: connections are no longer filtered"))
            }
        }, page)
    }

    function showDetails(row) {
        detailsDialog.event = row
        detailsDialog.open()
    }

    /// The processes of the application shown (filtered on its path):
    /// those of its listed events, on connected nodes, newest first.
    function showProcesses() {
        const online = {}
        for (const n of page.onlineNodes) {
            online[n.addr] = true
        }
        const pids = []
        const seen = {}
        for (let i = 0, row = eventsModel.get(0); row; row = eventsModel.get(++i)) {
            const key = row.node + "/" + row.pid
            if (row.pid > 0 && online[row.node] && !seen[key] && pids.length < 100) {
                seen[key] = true
                pids.push({ node: row.node, pid: row.pid })
            }
        }
        if (pids.length === 0) {
            applicationWindow().notify(qsTr("No process of this application is listed on a connected node"))
            return
        }
        applicationWindow().pushPage("ProcessDetailsPage", {
            node: pids[0].node, pid: pids[0].pid, expectedPath: page.filterValue, pids: pids
        })
    }

    function createRule(row, action, target) {
        ruleDialog.openFor(row, action, target)
    }

    /// Opens the rule that matched `row` in the rule editor.
    function editRule(row) {
        const name = row.rule || ""
        if (!name) {
            return
        }
        if (Api.call("rules.exists", { node: row.node, name: name }) !== true) {
            applicationWindow().notify(qsTr("The rule “%1” no longer exists on %2")
                .arg(name).arg(page.nodeName(row.node)))
            return
        }
        ruleEditor.openEdit(row.node, name)
    }

    /// Whether `addr` is a daemon on this host (its uids are this host's).
    function isLocal(addr) {
        const n = page.nodes.find(x => x.addr === addr)
        return n ? n.local === true : false
    }

    /// file:// URL to a local path.
    function localPath(url) {
        const s = url.toString()
        return s.startsWith("file://") ? decodeURIComponent(s.substring(7)) : s
    }

    function exportTo(path) {
        // the page may be gone when the export ends: its confirmation is
        // still wanted
        const win = applicationWindow()
        Api.request("events.export", Object.assign(page.queryParams(), { path: path }), (ok, result) => {
            if (ok) {
                win.notify(qsTr("%n event(s) exported to %1", "", result.rows).arg(result.path))
            }
        })
    }

    /// Events are being deleted. Counting and deleting walk the events
    /// table, which takes a while on a large database: the core does both
    /// in the background (Api.request), and no other deletion is started
    /// meanwhile.
    property bool deleting: false
    /// Answers come when the page may be gone: they check this first.
    property var _life: ({ alive: true })
    Component.onDestruction: _life.alive = false

    function confirmDelete() {
        if (page.deleting) {
            return
        }
        // The question is about these parameters: they are counted, their
        // filters shown, and they are what gets deleted, whatever the
        // page's filters become meanwhile.
        const params = page.queryParams()
        const seq = ++deleteDialog.seq
        deleteDialog.params = params
        deleteDialog.filters = page.filterText()
        deleteDialog.count = 0
        deleteDialog.counting = true
        deleteDialog.open()
        const life = page._life
        Api.request("events.summary", params, (ok, s) => {
            // asked again or closed meanwhile: another count is shown
            if (!life.alive || deleteDialog.seq !== seq) {
                return
            }
            deleteDialog.counting = false
            deleteDialog.count = ok && s ? s.count : 0
            if (!ok) {
                deleteDialog.close()
            }
        })
    }

    /// Deletes the events matching `params` (the delete confirmation's).
    function deleteMatching(params) {
        if (page.deleting || !params) {
            return
        }
        // the page may be gone when the deletion ends: its confirmation is
        // still wanted
        const win = applicationWindow()
        const life = page._life
        page.deleting = true
        Api.request("events.delete", params, (ok, r) => {
            if (ok) {
                win.notify(qsTr("%n event(s) deleted", "", r.deleted))
            }
            if (!life.alive) {
                return
            }
            page.deleting = false
            deleteDialog.close()
            if (ok) {
                page.newEvents = 0
                // even while the list is frozen (paused, sorted, enlarged)
                eventsModel.refresh()
            }
        })
    }

    function clearEvents() {
        if (page.deleting) {
            return
        }
        const win = applicationWindow()
        const life = page._life
        page.deleting = true
        Api.request("events.clear", {}, ok => {
            if (ok) {
                win.notify(qsTr("Events cleared"))
            }
            if (!life.alive) {
                return
            }
            page.deleting = false
            clearDialog.close()
            if (ok) {
                page.newEvents = 0
                eventsModel.refresh()
            }
        })
    }

    /// Target matching the event's destination: its host when known.
    function hostTarget(row) {
        return row.dst_host && row.dst_host !== row.dst_ip ? "simple_host" : "dst_ip"
    }

    /// `text`, shortened in the middle when too long for a menu.
    function shortText(text) {
        const t = String(text || "")
        return t.length > 28 ? t.substring(0, 13) + "…" + t.substring(t.length - 14) : t
    }

    function copyText(text) {
        clipboardHelper.text = text
        clipboardHelper.selectAll()
        clipboardHelper.copy()
        clipboardHelper.text = ""
        applicationWindow().notify(qsTr("Copied to the clipboard"))
    }

    function openContextMenu(row, item, x, y) {
        contextMenu.row = row
        contextMenu.popup(item, x, y)
    }

    /// Stand-in event for the self-test, with a long command line (as
    /// browsers have) and long paths.
    function sampleEvent() {
        return {
            id: 0, time: "", unixnano: Date.now() * 1e6, node: "unix:/local", action: "allow",
            rule: "allow-always-list-simple-usr-lib-firefox-firefox-dest-host-contile-services-mozilla-com",
            protocol: "tcp", src_ip: "192.168.1.23", src_port: 40000,
            dst_ip: "2001:db8:85a3:8d3:1319:8a2e:370:7348", dst_host: "contile.services.mozilla.com.example.org",
            dst_port: 443, uid: 1000, pid: 2000, process: "/usr/lib/firefox/firefox",
            process_args: "/usr/lib/firefox/firefox -contentproc -childID 12 -isForBrowser -prefsLen 31337 "
                + "-prefMapSize 244787 -jsInitLen 231800 -parentBuildID 20241010123456 -greomni "
                + "/usr/lib/firefox/omni.ja -appomni /usr/lib/firefox/browser/omni.ja -appDir "
                + "/usr/lib/firefox/browser {8d4e1d2c-9a1b-4c3d-8e5f-6a7b8c9d0e1f} 4242 true tab",
            process_cwd: "/home/user/Downloads/a-folder-with-a-rather-long-name/and-another-one-below-it"
        }
    }

    onFrozenChanged: {
        page.newEvents = 0
        if (!frozen) {
            // not from within a model reset (the view moving to the top)
            Qt.callLater(page.refreshIfLive)
        }
    }

    // --- header actions ------------------------------------------------

    /// The search field instance shown in the toolbar (for the shortcut).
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

    /// A column title; a click sorts the list by it (again: reversed).
    component ColumnHeading: QQC2.ToolButton {
        id: heading
        /// The title of the column, shown by the content item. Not the
        /// button's `text`: the Plasma style draws that itself, in the
        /// background, and the title would be there twice, one copy over
        /// the other.
        property string title
        /// Sort key of the events query.
        property string sortKey
        readonly property bool sorted: page.sortKey === sortKey
        // the title lines up with the column's text
        leftPadding: 0
        rightPadding: Kirigami.Units.smallSpacing
        font.weight: Font.DemiBold
        Accessible.name: sorted
            ? (page.sortDesc ? qsTr("%1, sorted in descending order").arg(title) : qsTr("%1, sorted in ascending order").arg(title))
            : title
        Accessible.description: qsTr("Sort by %1").arg(title)
        QQC2.ToolTip.text: qsTr("Sort by %1").arg(title)
        QQC2.ToolTip.visible: hovered
        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        onClicked: page.sortBy(sortKey)
        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing
            PlainLabel {
                Layout.fillWidth: true
                Layout.maximumWidth: Math.ceil(implicitWidth)
                text: heading.title
                font: heading.font
                elide: Text.ElideRight
                opacity: heading.sorted ? 1 : 0.8
            }
            Kirigami.Icon {
                visible: heading.sorted
                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                source: page.sortDesc ? "view-sort-descending" : "view-sort-ascending"
            }
            Item {
                Layout.fillWidth: true
            }
        }
    }

    component Cell: ColumnLayout {
        id: cell
        property alias title: titleLabel.text
        property alias subtitle: subtitleLabel.text
        property alias titleLabel: titleLabel
        property alias subtitleLabel: subtitleLabel
        property bool selected: false
        spacing: 0
        PlainLabel {
            id: titleLabel
            Layout.fillWidth: true
            elide: Text.ElideRight
            color: cell.selected ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
        }
        PlainLabel {
            id: subtitleLabel
            Layout.fillWidth: true
            elide: Text.ElideRight
            font: Kirigami.Theme.smallFont
            color: cell.selected ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
            opacity: 0.7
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

    actions: [
        Kirigami.Action {
            text: qsTr("Search")
            icon.name: "search"
            displayHint: Kirigami.DisplayHint.KeepVisible
            displayComponent: Kirigami.SearchField {
                implicitWidth: Kirigami.Units.gridUnit * 13
                placeholderText: qsTr("Search events…")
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
                onAccepted: page.searchText = text.trim()
            }
        },
        Kirigami.Action {
            text: Format.plain(page.actionFilter ? page.actionText(page.actionFilter) : qsTr("All Actions"))
            icon.name: "view-filter"
            tooltip: qsTr("Show only the events with this outcome")
            ChoiceAction { group: "action"; value: ""; text: qsTr("All Actions") }
            ChoiceAction { group: "action"; value: "allow"; text: qsTr("Allowed"); icon.name: Format.actionIcon("allow") }
            ChoiceAction { group: "action"; value: "deny"; text: qsTr("Denied"); icon.name: Format.actionIcon("deny") }
            ChoiceAction { group: "action"; value: "reject"; text: qsTr("Rejected"); icon.name: Format.actionIcon("reject") }
        },
        Kirigami.Action {
            visible: page.multipleNodes
            text: Format.plain(page.nodeFilter ? page.nodeName(page.nodeFilter) : qsTr("All Nodes"))
            icon.name: "network-server"
            tooltip: qsTr("Show only the events of one node")
            children: [allNodesAction].concat(page.nodeActions)
        },
        Kirigami.Action {
            text: qsTr("Last %1").arg(page.limit.toLocaleString(Qt.locale(), "f", 0))
            icon.name: "view-list-details"
            tooltip: qsTr("How many events to show")
            ChoiceAction { group: "limit"; value: "50"; text: qsTr("%1 events").arg(50) }
            ChoiceAction { group: "limit"; value: "100"; text: qsTr("%1 events").arg(100) }
            ChoiceAction { group: "limit"; value: "200"; text: qsTr("%1 events").arg(200) }
            ChoiceAction { group: "limit"; value: "500"; text: qsTr("%1 events").arg(500) }
            ChoiceAction { group: "limit"; value: "1000"; text: qsTr("%1 events").arg((1000).toLocaleString(Qt.locale(), "f", 0)) }
            ChoiceAction { group: "limit"; value: "5000"; text: qsTr("%1 events").arg((5000).toLocaleString(Qt.locale(), "f", 0)) }
            Kirigami.Action { separator: true }
            Kirigami.Action {
                text: qsTr("Show More Events")
                icon.name: "go-down"
                enabled: page.moreRows
                onTriggered: page.showMore()
            }
        },
        Kirigami.Action {
            text: page.paused ? qsTr("Resume Updates") : qsTr("Pause Updates")
            icon.name: page.paused ? "media-playback-start" : "media-playback-pause"
            tooltip: page.paused ? qsTr("Show new events as they arrive") : qsTr("Stop updating the list")
            onTriggered: {
                if (page.paused) {
                    page.showNewest()
                } else {
                    page.paused = true
                }
            }
        },
        Kirigami.Action {
            id: interceptionAction
            text: qsTr("Interception")
            icon.name: "network-connect"
            checkable: true
            enabled: page.onlineNodes.length > 0
            checked: page.interceptionRequest !== null ? page.interceptionRequest : page.intercepting
            tooltip: page.onlineNodes.length > 0
                ? qsTr("Start or stop intercepting connections on every connected node")
                : qsTr("No node is connected")
            displayHint: Kirigami.DisplayHint.KeepVisible
            onTriggered: {
                const enable = !page.intercepting
                checked = Qt.binding(() => page.interceptionRequest !== null ? page.interceptionRequest : page.intercepting)
                page.setInterception(enable)
            }
            displayComponent: QQC2.Switch {
                text: interceptionAction.text
                enabled: interceptionAction.enabled
                checked: interceptionAction.checked
                QQC2.ToolTip.text: interceptionAction.tooltip
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                onToggled: {
                    checked = Qt.binding(() => interceptionAction.checked)
                    page.setInterception(!page.intercepting)
                }
            }
        },
        Kirigami.Action {
            text: qsTr("Process Details")
            icon.name: "view-process-tree"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            visible: page.filterColumn === "process"
            enabled: eventsModel.count > 0 && page.onlineNodes.length > 0
            tooltip: qsTr("Inspect the running processes of this application")
            onTriggered: page.showProcesses()
        },
        Kirigami.Action {
            text: qsTr("Columns")
            icon.name: "view-visible"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            tooltip: qsTr("Choose the columns of the list")
            ColumnAction { name: "uid"; text: qsTr("User ID") }
            ColumnAction { name: "pid"; text: qsTr("Process ID") }
            ColumnAction { name: "args"; text: qsTr("Command Line") }
            ColumnAction { name: "source"; text: qsTr("Source") }
        },
        Kirigami.Action {
            text: qsTr("Export…")
            icon.name: "document-export"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            tooltip: qsTr("Save every event matching the filters as a CSV file")
            enabled: eventsModel.count > 0
            onTriggered: exportDialog.open()
        },
        Kirigami.Action {
            text: qsTr("Delete Matching Events…")
            icon.name: "edit-delete"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            visible: page.filtered
            enabled: eventsModel.count > 0 && !page.deleting
            onTriggered: page.confirmDelete()
        },
        Kirigami.Action {
            text: qsTr("Clear Events…")
            icon.name: "edit-clear-all"
            displayHint: Kirigami.DisplayHint.AlwaysHide
            enabled: (eventsModel.count > 0 || (Api.status.storedEvents || 0) > 0) && !page.deleting
            onTriggered: clearDialog.open()
        }
    ]

    component ColumnAction: Kirigami.Action {
        property string name
        checkable: true
        checked: page.columns[name] === true
        onTriggered: {
            page.setColumn(name, !(page.columns[name] === true))
            checked = Qt.binding(() => page.columns[name] === true)
        }
    }

    /// The list may stop before the last matching event.
    readonly property bool moreRows: eventsModel.count >= page.shownLimit && page.shownLimit < page.maxRows

    ChoiceAction {
        id: allNodesAction
        group: "node"
        value: ""
        text: qsTr("All Nodes")
    }

    // --- models ----------------------------------------------------------

    SentryListModel {
        id: eventsModel
        source: "events"
        live: page.shown && !page.frozen && page.refreshSecs === 0
        params: JSON.stringify(Object.assign(page.queryParams(), { limit: page.shownLimit }))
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

    // The current row follows its event across refreshes.
    property var currentEventId: null
    Connections {
        target: eventsModel
        function onModelAboutToBeReset() {
            const row = eventsView.currentIndex >= 0 ? eventsModel.get(eventsView.currentIndex) : null
            page.currentEventId = row ? row.id : null
            page.anchorEventId = null
            if (!eventsView.atYBeginning) {
                // the first row below the column headings
                const top = eventsView.contentY + (eventsView.headerItem ? eventsView.headerItem.height : 0)
                const i = eventsView.indexAt(eventsView.width / 2, top + 1)
                const item = i >= 0 ? eventsView.itemAtIndex(i) : null
                const anchor = item ? eventsModel.get(i) : null
                if (anchor) {
                    page.anchorEventId = anchor.id
                    page.anchorOffset = item.y - eventsView.contentY
                    page.restoring = true
                }
            }
        }
        function onModelReset() {
            // the reload shows the counted events, unless they are above
            // the place the view goes back to
            if (!page.restoring) {
                page.newEvents = 0
            }
            let index = -1
            let anchor = -1
            if (page.currentEventId !== null || page.anchorEventId !== null) {
                for (let i = 0, row = eventsModel.get(0); row; row = eventsModel.get(++i)) {
                    if (row.id === page.currentEventId) {
                        index = i
                    }
                    if (row.id === page.anchorEventId) {
                        anchor = i
                    }
                }
            }
            eventsView.currentIndex = index
            if (page.restoring) {
                // once the view has laid out the new rows
                Qt.callLater(() => page.restoreAnchor(anchor))
            }
        }
    }

    Connections {
        target: Api
        function onEvent(topic, payload) {
            if (topic === "events" && page.frozen && payload && payload.count) {
                page.newEvents += payload.count
            }
        }
    }

    // Settings › refresh interval: refresh on a timer instead of live.
    Timer {
        interval: Math.max(1, page.refreshSecs) * 1000
        repeat: true
        running: page.refreshSecs > 0 && !page.frozen && page.shown
        onTriggered: eventsModel.refresh()
    }

    // Hidden helper: QML has no clipboard API.
    TextEdit {
        id: clipboardHelper
        visible: false
    }

    // --- header: interception warning, errors and active filters ---------

    readonly property bool hasChips: actionFilter.length > 0 || nodeFilter.length > 0 || filterColumn.length > 0

    header: ColumnLayout {
        spacing: 0
        // not the children's visible: it is false while the parent is hidden
        visible: page.pausedNodes > 0 || eventsModel.error.length > 0 || page.hasChips

        Kirigami.InlineMessage {
            id: interceptionMessage
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            type: Kirigami.MessageType.Warning
            visible: page.pausedNodes > 0
            text: page.onlineNodes.length === 1
                ? qsTr("Interception is paused: new connections are not checked against your rules.")
                : qsTr("Interception is paused on %1 of %2 nodes: their new connections are not checked against your rules.")
                    .arg(page.pausedNodes).arg(page.onlineNodes.length)
            actions: [
                Kirigami.Action {
                    text: qsTr("Resume Interception")
                    icon.name: "media-playback-start"
                    enabled: page.interceptionRequest === null
                    onTriggered: page.setInterception(true)
                }
            ]
        }

        Kirigami.InlineMessage {
            id: errorMessage
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            type: Kirigami.MessageType.Error
            visible: eventsModel.error.length > 0
            text: Format.plain(qsTr("Could not load the events: %1").arg(eventsModel.error))
        }

        QQC2.Control {
            id: filterBar
            Layout.fillWidth: true
            visible: page.hasChips
            leftPadding: Kirigami.Units.largeSpacing
            rightPadding: Kirigami.Units.largeSpacing
            topPadding: Kirigami.Units.smallSpacing
            bottomPadding: Kirigami.Units.smallSpacing
            background: Rectangle {
                color: Kirigami.Theme.backgroundColor
                Kirigami.Separator {
                    anchors {
                        left: parent.left
                        right: parent.right
                        bottom: parent.bottom
                    }
                }
            }
            contentItem: Flow {
                spacing: Kirigami.Units.smallSpacing

                PlainLabel {
                    height: columnChip.implicitHeight
                    verticalAlignment: Text.AlignVCenter
                    text: qsTr("Showing:")
                }
                Kirigami.Chip {
                    id: columnChip
                    width: Math.min(implicitWidth, filterBar.availableWidth)
                    visible: page.filterColumn.length > 0
                    text: Format.plain(qsTr("%1: %2").arg(page.columnText(page.filterColumn))
                        .arg(page.filterLabel || page.filterValue || qsTr("(none)")))
                    icon.name: "view-filter"
                    checkable: false
                    onRemoved: {
                        page.filterColumn = ""
                        page.filterValue = ""
                        page.title = qsTr("Events")
                    }
                    onClicked: removed()
                }
                Kirigami.Chip {
                    visible: page.actionFilter.length > 0
                    text: Format.plain(page.actionText(page.actionFilter))
                    icon.name: Format.actionIcon(page.actionFilter)
                    icon.color: Format.actionColor(page.actionFilter)
                    iconMask: true
                    checkable: false
                    onRemoved: page.actionFilter = ""
                    onClicked: removed()
                }
                Kirigami.Chip {
                    width: Math.min(implicitWidth, filterBar.availableWidth)
                    visible: page.nodeFilter.length > 0
                    text: Format.plain(qsTr("Node: %1").arg(page.nodeLabel(page.nodeFilter)))
                    icon.name: "network-server"
                    checkable: false
                    onRemoved: page.nodeFilter = ""
                    onClicked: removed()
                }
            }
        }
    }

    // --- the list --------------------------------------------------------

    // Column widths shared by the header row and the rows.
    readonly property real rowWidth: eventsView.width - Kirigami.Units.largeSpacing * 2
    readonly property bool showProtocol: rowWidth > Kirigami.Units.gridUnit * 36
    readonly property bool showRule: rowWidth > Kirigami.Units.gridUnit * 30
    readonly property bool showNode: multipleNodes && rowWidth > Kirigami.Units.gridUnit * 42
    readonly property bool showUid: columns.uid === true
    readonly property bool showPid: columns.pid === true
    readonly property bool showArgs: columns.args === true
    readonly property bool showSource: columns.source === true
    readonly property real iconColumn: Kirigami.Units.iconSizes.small
    readonly property real timeColumn: Kirigami.Units.gridUnit * 4.5
    readonly property real protocolColumn: Kirigami.Units.gridUnit * 4
    readonly property real idColumn: Kirigami.Units.gridUnit * 3.5
    readonly property real flexWidth: {
        const s = Kirigami.Units.largeSpacing
        let fixed = iconColumn + timeColumn + s * 3
        if (showProtocol) fixed += protocolColumn + s
        if (showRule) fixed += s
        if (showNode) fixed += s
        if (showUid) fixed += idColumn + s
        if (showPid) fixed += idColumn + s
        if (showArgs) fixed += s
        if (showSource) fixed += s
        return Math.max(0, rowWidth - fixed)
    }
    readonly property real flexTotal: 3 + 3 + (showRule ? 2.4 : 0) + (showNode ? 1.6 : 0) + (showArgs ? 3 : 0)
        + (showSource ? 2 : 0)
    readonly property real processColumn: flexWidth * 3 / flexTotal
    readonly property real destinationColumn: flexWidth * 3 / flexTotal
    readonly property real ruleColumn: showRule ? flexWidth * 2.4 / flexTotal : 0
    readonly property real nodeColumn: showNode ? flexWidth * 1.6 / flexTotal : 0
    readonly property real argsColumn: showArgs ? flexWidth * 3 / flexTotal : 0
    readonly property real sourceColumn: showSource ? flexWidth * 2 / flexTotal : 0

    ListView {
        id: eventsView

        model: eventsModel
        clip: true
        activeFocusOnTab: true
        keyNavigationEnabled: true
        currentIndex: -1
        reuseItems: true
        headerPositioning: ListView.OverlayHeader
        Accessible.name: qsTr("Connection events")
        Accessible.role: Accessible.List

        Keys.onReturnPressed: {
            if (currentIndex >= 0) page.showDetails(eventsModel.get(currentIndex))
        }
        Keys.onEnterPressed: {
            if (currentIndex >= 0) page.showDetails(eventsModel.get(currentIndex))
        }
        Keys.onMenuPressed: {
            if (currentItem) page.openContextMenu(eventsModel.get(currentIndex), currentItem, currentItem.width / 3, currentItem.height / 2)
        }
        Keys.onPressed: event => {
            if (event.key === Qt.Key_C && (event.modifiers & Qt.ControlModifier) && currentIndex >= 0) {
                page.copyText(detailsDialog.detailsText(eventsModel.get(currentIndex)))
                event.accepted = true
            }
        }

        header: QQC2.Control {
            width: eventsView.width
            z: 2
            leftPadding: Kirigami.Units.largeSpacing
            rightPadding: Kirigami.Units.largeSpacing
            topPadding: 0
            bottomPadding: 0
            visible: eventsView.count > 0
            // the optional columns
            TapHandler {
                acceptedButtons: Qt.RightButton
                onTapped: eventPoint => columnsMenu.popup(eventPoint.position.x, eventPoint.position.y)
            }
            Kirigami.Theme.colorSet: Kirigami.Theme.Window
            Kirigami.Theme.inherit: false
            background: Rectangle {
                color: Kirigami.Theme.backgroundColor
                Kirigami.Separator {
                    anchors {
                        left: parent.left
                        right: parent.right
                        bottom: parent.bottom
                    }
                }
            }
            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Item {
                    Layout.preferredWidth: page.iconColumn
                }
                ColumnHeading {
                    title: qsTr("Time")
                    sortKey: "time"
                    Layout.preferredWidth: page.timeColumn
                }
                ColumnHeading {
                    title: qsTr("Process")
                    sortKey: "process"
                    Layout.preferredWidth: page.processColumn - Layout.leftMargin
                    Layout.leftMargin: Kirigami.Units.iconSizes.smallMedium + Kirigami.Units.smallSpacing
                }
                ColumnHeading {
                    visible: page.showArgs
                    title: qsTr("Command Line")
                    sortKey: "process_args"
                    Layout.preferredWidth: page.argsColumn
                }
                ColumnHeading {
                    visible: page.showUid
                    title: qsTr("User")
                    sortKey: "uid"
                    Layout.preferredWidth: page.idColumn
                }
                ColumnHeading {
                    visible: page.showPid
                    title: qsTr("PID")
                    sortKey: "pid"
                    Layout.preferredWidth: page.idColumn
                }
                ColumnHeading {
                    visible: page.showSource
                    title: qsTr("Source")
                    sortKey: "src_ip"
                    Layout.preferredWidth: page.sourceColumn
                }
                ColumnHeading {
                    title: qsTr("Destination")
                    sortKey: "destination"
                    Layout.preferredWidth: page.destinationColumn
                }
                ColumnHeading {
                    visible: page.showProtocol
                    title: qsTr("Protocol")
                    sortKey: "protocol"
                    Layout.preferredWidth: page.protocolColumn
                }
                ColumnHeading {
                    visible: page.showRule
                    title: qsTr("Rule")
                    sortKey: "rule"
                    Layout.preferredWidth: page.ruleColumn
                }
                ColumnHeading {
                    visible: page.showNode
                    title: qsTr("Node")
                    sortKey: "node"
                    Layout.preferredWidth: page.nodeColumn
                }
            }
        }

        delegate: QQC2.ItemDelegate {
            id: delegate

            required property var row
            required property int index

            readonly property var when: page.eventDate(row)
            readonly property string host: row.dst_host && row.dst_host !== row.dst_ip ? row.dst_host : ""
            readonly property bool selected: highlighted

            width: ListView.view.width
            leftPadding: Kirigami.Units.largeSpacing
            rightPadding: Kirigami.Units.largeSpacing
            topPadding: Kirigami.Units.smallSpacing
            bottomPadding: Kirigami.Units.smallSpacing
            focusPolicy: Qt.NoFocus
            highlighted: ListView.isCurrentItem && eventsView.activeFocus

            Accessible.name: qsTr("%1: %2 to %3, %4").arg(page.actionText(row.action))
                .arg(Format.basename(row.process)).arg(page.hostPort(Format.destination(row.dst_host, row.dst_ip), row.dst_port))
                .arg(when ? when.toLocaleTimeString(Qt.locale(), Locale.ShortFormat) : row.time)

            onClicked: {
                eventsView.currentIndex = index
                eventsView.forceActiveFocus()
                page.showDetails(row)
            }

            TapHandler {
                acceptedButtons: Qt.RightButton
                onTapped: (eventPoint, button) => {
                    eventsView.currentIndex = delegate.index
                    page.openContextMenu(delegate.row, delegate, eventPoint.position.x, eventPoint.position.y)
                }
            }
            TapHandler {
                acceptedDevices: PointerDevice.TouchScreen
                onLongPressed: page.openContextMenu(delegate.row, delegate, point.position.x, point.position.y)
            }

            background: Rectangle {
                readonly property color tint: delegate.down ? Kirigami.Theme.highlightColor : Kirigami.Theme.hoverColor
                color: delegate.highlighted ? Kirigami.Theme.highlightColor
                    : delegate.down || delegate.hovered ? Qt.rgba(tint.r, tint.g, tint.b, delegate.down ? 0.4 : 0.25)
                    : delegate.index % 2 ? Kirigami.Theme.alternateBackgroundColor : "transparent"
            }

            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing

                Kirigami.Icon {
                    Layout.preferredWidth: page.iconColumn
                    Layout.preferredHeight: page.iconColumn
                    source: Format.actionIcon(delegate.row.action)
                    color: delegate.selected ? Kirigami.Theme.highlightedTextColor : Format.actionColor(delegate.row.action)
                    isMask: true
                }
                Cell {
                    Layout.preferredWidth: page.timeColumn
                    selected: delegate.selected
                    title: delegate.when ? Qt.formatTime(delegate.when, "hh:mm:ss") : delegate.row.time
                    subtitle: page.dayText(delegate.when)
                }
                RowLayout {
                    Layout.preferredWidth: page.processColumn
                    Layout.maximumWidth: page.processColumn
                    spacing: Kirigami.Units.smallSpacing
                    Kirigami.Icon {
                        Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                        Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                        source: Format.basename(delegate.row.process)
                        fallback: "application-x-executable"
                    }
                    Cell {
                        Layout.fillWidth: true
                        selected: delegate.selected
                        title: Format.basename(delegate.row.process) || qsTr("Unknown process")
                        subtitle: delegate.row.process
                        subtitleLabel.elide: Text.ElideMiddle
                    }
                }
                Cell {
                    Layout.preferredWidth: page.argsColumn
                    visible: page.showArgs
                    selected: delegate.selected
                    title: delegate.row.process_args || ""
                    subtitle: delegate.row.process_cwd || ""
                    subtitleLabel.elide: Text.ElideMiddle
                }
                PlainLabel {
                    Layout.preferredWidth: page.idColumn
                    visible: page.showUid
                    text: String(delegate.row.uid)
                    elide: Text.ElideRight
                    color: delegate.selected ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                }
                PlainLabel {
                    Layout.preferredWidth: page.idColumn
                    visible: page.showPid
                    text: String(delegate.row.pid)
                    elide: Text.ElideRight
                    color: delegate.selected ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                }
                PlainLabel {
                    Layout.preferredWidth: page.sourceColumn
                    visible: page.showSource
                    text: page.hostPort(delegate.row.src_ip, delegate.row.src_port)
                    elide: Text.ElideMiddle
                    color: delegate.selected ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                }
                Cell {
                    Layout.preferredWidth: page.destinationColumn
                    selected: delegate.selected
                    title: delegate.host || delegate.row.dst_ip
                    titleLabel.elide: Text.ElideMiddle
                    subtitle: delegate.host ? page.hostPort(delegate.row.dst_ip, delegate.row.dst_port)
                        : qsTr("Port %1").arg(delegate.row.dst_port)
                }
                PlainLabel {
                    Layout.preferredWidth: page.protocolColumn
                    visible: page.showProtocol
                    text: String(delegate.row.protocol || "").toUpperCase()
                    elide: Text.ElideRight
                    color: delegate.selected ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                }
                Cell {
                    Layout.preferredWidth: page.ruleColumn
                    visible: page.showRule
                    selected: delegate.selected
                    title: delegate.row.rule || qsTr("No rule")
                    titleLabel.elide: Text.ElideMiddle
                    subtitle: page.actionText(delegate.row.action)
                    subtitleLabel.color: delegate.selected ? Kirigami.Theme.highlightedTextColor : Format.actionColor(delegate.row.action)
                    subtitleLabel.opacity: 1
                }
                Cell {
                    Layout.preferredWidth: page.nodeColumn
                    visible: page.showNode
                    selected: delegate.selected
                    title: page.nodeName(delegate.row.node)
                    subtitle: title === delegate.row.node ? "" : delegate.row.node
                }
            }
        }

        // the list holds the first `shownLimit` events: more on demand
        footer: QQC2.Control {
            width: eventsView.width
            visible: page.moreRows
            height: visible ? implicitHeight : 0
            padding: Kirigami.Units.largeSpacing
            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing
                PlainLabel {
                    Layout.fillWidth: true
                    text: page.filtered || page.customSort
                        ? qsTr("Only the first %1 matching events are shown.").arg(page.number(eventsView.count))
                        : qsTr("The newest %1 of %2 stored events are shown.").arg(page.number(eventsView.count))
                            .arg(page.number(Math.max(eventsView.count, Api.status.storedEvents || 0)))
                    wrapMode: Text.Wrap
                    opacity: 0.7
                }
                QQC2.Button {
                    text: qsTr("Show More")
                    icon.name: "go-down"
                    onClicked: page.showMore()
                }
            }
        }

        Kirigami.PlaceholderMessage {
            parent: eventsView
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: eventsView.count === 0 && eventsModel.error.length === 0 && !eventsModel.loading
            // the server can't listen: daemons can't connect
            readonly property bool down: !page.filtered && Api.serverError.length > 0
            icon.name: down ? "dialog-error" : page.filtered ? "edit-none" : (page.onlineNodes.length > 0 ? "view-list-details" : "network-disconnect")
            text: down ? qsTr("Not listening for daemons") : page.filtered ? qsTr("No matching events")
                : page.onlineNodes.length > 0 ? qsTr("No connections yet")
                : qsTr("No node connected")
            explanation: Format.plain(down ? Api.serverError : page.filtered ? qsTr("No stored event matches the current filters.")
                : page.onlineNodes.length > 0 ? qsTr("Connections intercepted by the daemons appear here as they happen.")
                : qsTr("Start the Sentry or OpenSnitch daemon and point it at %1.").arg(Api.status.address || qsTr("this application")))
            helpfulAction: down ? applicationWindow().serverSettingsAction : page.filtered ? clearFiltersAction : null
        }
    }

    Kirigami.Action {
        id: clearFiltersAction
        text: qsTr("Clear Filters")
        icon.name: "edit-clear-all"
        onTriggered: page.clearFilters()
    }

    // New events while the list is frozen: jump back to the newest.
    QQC2.Button {
        id: newEventsButton
        parent: page.overlay
        z: 3
        anchors.horizontalCenter: parent ? parent.horizontalCenter : undefined
        y: (page.header && page.header.visible ? page.header.height : 0) + (eventsView.headerItem ? eventsView.headerItem.height : 0)
            + Kirigami.Units.largeSpacing
        visible: (page.paused || !eventsView.atYBeginning || page.customSort || page.extraRows > 0) && page.newEvents > 0
        leftPadding: Kirigami.Units.largeSpacing * 2
        rightPadding: Kirigami.Units.largeSpacing * 2
        topPadding: Kirigami.Units.smallSpacing * 2
        bottomPadding: Kirigami.Units.smallSpacing * 2
        text: page.filtered ? qsTr("Show New Events") : qsTr("New Events: %1").arg(page.newEvents.toLocaleString(Qt.locale(), "f", 0))
        Accessible.name: text
        onClicked: page.showNewest()

        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing
            Kirigami.Icon {
                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                source: "go-up"
                color: Kirigami.Theme.highlightedTextColor
                isMask: true
            }
            PlainLabel {
                text: newEventsButton.text
                color: Kirigami.Theme.highlightedTextColor
            }
        }
        background: Kirigami.ShadowedRectangle {
            radius: height / 2
            color: newEventsButton.down ? Qt.darker(Kirigami.Theme.highlightColor, 1.2)
                : newEventsButton.hovered ? Qt.lighter(Kirigami.Theme.highlightColor, 1.1)
                : Kirigami.Theme.highlightColor
            shadow.size: Kirigami.Units.largeSpacing
            shadow.color: Qt.rgba(0, 0, 0, 0.25)
            shadow.yOffset: 1
        }
    }

    // --- menus and dialogs -----------------------------------------------

    QQC2.Menu {
        id: contextMenu
        property var row: ({})
        readonly property string app: page.shortText(Format.basename(row.process || "")) || qsTr("this application")
        readonly property string dest: page.shortText(Format.destination(row.dst_host, row.dst_ip)) || qsTr("this destination")

        QQC2.MenuItem {
            text: qsTr("Details…")
            icon.name: "documentinfo"
            onTriggered: page.showDetails(contextMenu.row)
        }
        QQC2.MenuItem {
            text: qsTr("Edit Rule…")
            icon.name: "document-edit"
            enabled: (contextMenu.row.rule || "").length > 0
            onTriggered: page.editRule(contextMenu.row)
        }
        QQC2.MenuSeparator {}
        // a rule on the executable needs its path
        QQC2.MenuItem {
            text: Format.plain(qsTr("Allow %1…").arg(contextMenu.app))
            icon.name: Format.actionIcon("allow")
            enabled: (contextMenu.row.process || "").length > 0
            onTriggered: page.createRule(contextMenu.row, "allow", "process_path")
        }
        QQC2.MenuItem {
            text: Format.plain(qsTr("Deny %1…").arg(contextMenu.app))
            icon.name: Format.actionIcon("deny")
            enabled: (contextMenu.row.process || "").length > 0
            onTriggered: page.createRule(contextMenu.row, "deny", "process_path")
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: Format.plain(qsTr("Allow %1…").arg(contextMenu.dest))
            icon.name: Format.actionIcon("allow")
            onTriggered: page.createRule(contextMenu.row, "allow", page.hostTarget(contextMenu.row))
        }
        QQC2.MenuItem {
            text: Format.plain(qsTr("Deny %1…").arg(contextMenu.dest))
            icon.name: Format.actionIcon("deny")
            onTriggered: page.createRule(contextMenu.row, "deny", page.hostTarget(contextMenu.row))
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: qsTr("Create Rule…")
            icon.name: "list-add"
            onTriggered: page.createRule(contextMenu.row, "", "")
        }
        QQC2.MenuItem {
            text: Format.plain(qsTr("Show Only %1").arg(contextMenu.app))
            icon.name: "view-filter"
            onTriggered: page.showOnly("process", contextMenu.row.process || "", Format.basename(contextMenu.row.process || ""))
        }
        QQC2.MenuItem {
            text: Format.plain(qsTr("Show Only %1").arg(contextMenu.dest))
            icon.name: "view-filter"
            onTriggered: {
                const byHost = page.hostTarget(contextMenu.row) === "simple_host"
                page.showOnly(byHost ? "dst_host" : "dst_ip", (byHost ? contextMenu.row.dst_host : contextMenu.row.dst_ip) || "", "")
            }
        }
        QQC2.MenuItem {
            text: qsTr("Show Only This Rule")
            icon.name: "view-filter"
            enabled: (contextMenu.row.rule || "").length > 0
            onTriggered: page.showOnly("rule", contextMenu.row.rule, "")
        }
        QQC2.MenuItem {
            text: qsTr("Copy")
            icon.name: "edit-copy"
            onTriggered: page.copyText(detailsDialog.detailsText(contextMenu.row))
        }
    }

    // the optional columns, from the column titles
    QQC2.Menu {
        id: columnsMenu
        QQC2.MenuItem {
            text: qsTr("User ID")
            checkable: true
            checked: page.showUid
            onToggled: page.setColumn("uid", checked)
        }
        QQC2.MenuItem {
            text: qsTr("Process ID")
            checkable: true
            checked: page.showPid
            onToggled: page.setColumn("pid", checked)
        }
        QQC2.MenuItem {
            text: qsTr("Command Line")
            checkable: true
            checked: page.showArgs
            onToggled: page.setColumn("args", checked)
        }
        QQC2.MenuItem {
            text: qsTr("Source")
            checkable: true
            checked: page.showSource
            onToggled: page.setColumn("source", checked)
        }
    }

    EventsDetailsDialog {
        id: detailsDialog
        nodeName: addr => page.nodeName(addr)
        isLocal: addr => page.isLocal(addr)
        nodeOnline: page.onlineNodes.some(n => n.addr === detailsDialog.event.node)
        multipleNodes: page.multipleNodes
        onCreateRuleRequested: event => page.createRule(event, "", "")
        onEditRuleRequested: event => page.editRule(event)
        onCopyRequested: text => page.copyText(text)
    }

    EventsRuleDialog {
        id: ruleDialog
        onlineNodes: page.onlineNodes.map(n => n.addr)
        nodeName: addr => page.nodeName(addr)
        isLocal: addr => page.isLocal(addr)
        onEditRequested: (node, rule) => ruleEditor.openNew(node, rule)
    }

    RuleEditorDialog {
        id: ruleEditor
        nodes: page.onlineNodes
    }

    QtDialogs.FileDialog {
        id: exportDialog
        title: qsTr("Export Events")
        fileMode: QtDialogs.FileDialog.SaveFile
        nameFilters: [qsTr("CSV files (*.csv)"), qsTr("All files (*)")]
        defaultSuffix: "csv"
        currentFolder: StandardPaths.writableLocation(StandardPaths.HomeLocation)
        selectedFile: currentFolder + "/" + qsTr("events") + ".csv"
        onAccepted: page.exportTo(page.localPath(selectedFile))
    }

    Kirigami.PromptDialog {
        id: deleteDialog
        /// What the question is about, kept from when it was asked (see
        /// confirmDelete()): the query parameters and the filters' text.
        property var params: null
        property string filters: ""
        property int count: 0
        /// The count is not known yet.
        property bool counting: false
        /// The question asked last (answers to earlier ones are dropped).
        property int seq: 0
        title: qsTr("Delete Matching Events?")
        subtitle: Format.plain(page.deleting ? qsTr("Deleting %n event(s)…", "", deleteDialog.count)
            : deleteDialog.counting ? qsTr("Counting the stored events that match the current filters (%1)…").arg(deleteDialog.filters)
            : qsTr("%n stored event(s) match the current filters (%1) and will be deleted. Rules are not affected.", "", deleteDialog.count)
                .arg(deleteDialog.filters))
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Delete Events")
                icon.name: "edit-delete"
                // once: the dialog stays, with this off, until it is done
                enabled: deleteDialog.count > 0 && !deleteDialog.counting && !page.deleting
                onTriggered: page.deleteMatching(deleteDialog.params)
            }
        ]
        // a count still on its way is for a question no longer shown
        onClosed: deleteDialog.seq++
    }

    Kirigami.PromptDialog {
        id: clearDialog
        title: qsTr("Clear Events?")
        subtitle: page.deleting ? qsTr("Deleting the events…")
            : qsTr("Every stored connection event will be deleted, for all nodes. Rules are not affected.")
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Clear Events")
                icon.name: "edit-clear-all"
                // once: the dialog stays, with this off, until it is done
                enabled: !page.deleting
                onTriggered: page.clearEvents()
            }
        ]
    }

    // --selftest: open the dialogs once with real data and once with the
    // sample event, then close them. With `selftest: true` the details of
    // the sample stay open for the screenshot.
    Timer {
        id: selftestTimer
        interval: 100
        running: page.testing()
        onTriggered: {
            const row = eventsModel.count > 0 ? eventsModel.get(0) : page.sampleEvent()
            page.showDetails(row)
            page.createRule(row, "allow", page.hostTarget(row))
            contextMenu.row = row
            columnsMenu.open()
            selftestCloseTimer.start()
        }
    }
    Timer {
        id: selftestCloseTimer
        interval: 120
        property int step: 0
        onTriggered: {
            step++
            ruleDialog.close()
            detailsDialog.close()
            ruleEditor.close()
            deleteDialog.close()
            columnsMenu.close()
            const sample = page.sampleEvent()
            if (step === 1) {
                // an event without executable; the editor from an event's
                // rule; the delete confirmation
                page.createRule(Object.assign({}, sample, { process: "", process_args: "", pid: 0 }), "allow", "process_path")
                ruleDialog.close()
                page.createRule(sample, "", "")
                ruleDialog.editRequested(sample.node, ruleDialog.preview.rule)
                deleteDialog.filters = page.filterText()
                deleteDialog.count = 3
                deleteDialog.open()
                start()
            } else if (step === 2) {
                // a long command line
                page.showDetails(sample)
                if (!page.selftest) {
                    start()
                }
            }
        }
    }

    /// --selftest: the user's remembered state is neither used nor changed.
    function testing() {
        const w = applicationWindow()
        return page.selftest || (w !== null && w.selftest === true)
    }
    /// --selftest: the dialogs are still being gone through (the window's
    /// self-test waits for the end before its next step).
    readonly property bool selftestBusy: selftestTimer.running || selftestCloseTimer.running

    Component.onCompleted: {
        readNodes()
        if (page.filterColumn === "" && !page.testing()) {
            // opened for a node (e.g. from its card): that node is shown
            const node = page.nodeFilter
            page.restoreState()
            if (node) {
                page.nodeFilter = node
            }
            page.remember = true
        }
    }
}
