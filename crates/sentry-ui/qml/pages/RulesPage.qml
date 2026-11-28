import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Dialogs as QtDialogs
import org.kde.kirigami as Kirigami
import org.sentry.ui

// The rules of every node: filters (node, permanent/temporary, search),
// sorting, per-rule switch and actions (edit, duplicate, action, duration,
// apply to another node, connections matched, export, delete),
// multi-selection, import and export.
Kirigami.ScrollablePage {
    id: page

    /// --selftest: open the dialogs so that they get loaded.
    property bool selftest: false

    /// "" (all nodes) or the address of the node shown.
    property string nodeFilter: ""
    /// "all", "permanent" (duration "always") or "temporary".
    property string durationFilter: "all"
    property string searchText: ""
    /// Sort of the rules query: "name" (the evaluation order), "lastHit",
    /// "created", "action" or "duration".
    property string sortKey: "name"
    readonly property var sortChoices: [
        { value: "name", text: qsTr("Name"), tip: qsTr("Rules are checked in this order") },
        { value: "lastHit", text: qsTr("Last match"), tip: qsTr("Most recently matched first") },
        { value: "created", text: qsTr("Newest"), tip: qsTr("Most recently created first") },
        { value: "action", text: qsTr("Action"), tip: qsTr("Allow, deny, then reject rules") },
        { value: "duration", text: qsTr("Duration"), tip: qsTr("Shortest-lived first") }
    ]

    /// Known nodes [{addr, name, online, local}]. Only replaced when they
    /// change: the nodes model refreshes on every ping.
    property var nodes: []
    readonly property var onlineNodes: nodes.filter(n => n.online)
    /// The nodes whose rules are shown are all offline: the list is their
    /// last known state.
    readonly property var shownNodes: nodeFilter ? nodes.filter(n => n.addr === nodeFilter) : nodes
    readonly property bool allShownOffline: shownNodes.length > 0 && shownNodes.every(n => !n.online)
    readonly property bool multiNode: nodes.length > 1
    readonly property bool grouped: multiNode && nodeFilter === ""
    readonly property bool filtered: searchText.length > 0 || durationFilter !== "all"
    readonly property var nodeFilterChoices: [{ value: "", text: qsTr("All nodes") }].concat(nodes.map(n => ({
        value: n.addr,
        text: Format.plain(nodeLabel(n.addr))
    })))

    /// Selected rules, by key ("<node>\n<name>"), and the anchor of
    /// Shift+click ranges.
    property var selection: ({})
    readonly property int selectionCount: Object.keys(selection).length
    property int anchorIndex: -1
    /// key -> rule row (rule fields + node, summary).
    property var _rows: ({})
    /// key -> enabled state asked for, until the daemon applied it.
    property var pendingEnabled: ({})
    /// key -> enable requests still running for that rule (plain counters).
    property var _inflight: ({})
    /// Select this rule once it shows up (after the editor saved it).
    property string _focusName: ""
    property string _focusNode: ""

    /// Request callbacks may outlive the page.
    property var _life: ({ alive: true })
    Component.onDestruction: _life.alive = false

    title: qsTr("Rules")

    actions: [
        Kirigami.Action {
            id: newRuleAction
            text: qsTr("New Rule…")
            icon.name: "list-add"
            enabled: page.onlineNodes.length > 0
            shortcut: StandardKey.New
            onTriggered: page.newRule()
        },
        Kirigami.Action {
            text: qsTr("Import…")
            icon.name: "document-import"
            tooltip: qsTr("Import the rule files of a folder into every connected node")
            enabled: page.onlineNodes.length > 0
            onTriggered: page.chooseFolder("import", [])
        },
        Kirigami.Action {
            text: qsTr("Export All…")
            icon.name: "document-export"
            tooltip: qsTr("Save the rules of every connected node into a folder, one subfolder per node")
            enabled: page.onlineNodes.length > 0
            onTriggered: page.chooseFolder("exportAll", [])
        }
    ]

    header: QQC2.ToolBar {
        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing

            Kirigami.SearchField {
                id: searchField
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 18
                placeholderText: qsTr("Search rules…")
                // only the page shown claims the shortcuts
                focusSequences: page.isCurrentPage ? [StandardKey.Find, "/"] : []
                delaySearch: true
                onAccepted: page.searchText = text.trim()
            }

            QQC2.ComboBox {
                visible: page.multiNode
                // as wide as the longest node label (not the current one)
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
                Layout.maximumWidth: Kirigami.Units.gridUnit * 14
                textRole: "text"
                valueRole: "value"
                model: page.nodeFilterChoices
                currentIndex: Math.max(0, page.nodeFilterChoices.findIndex(m => m.value === page.nodeFilter))
                onActivated: page.nodeFilter = currentValue
                Accessible.name: qsTr("Node")
            }

            PlainLabel {
                text: qsTr("Sort:")
                leftPadding: Kirigami.Units.smallSpacing
            }
            QQC2.ComboBox {
                id: sortBox
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
                textRole: "text"
                valueRole: "value"
                model: page.sortChoices
                currentIndex: Math.max(0, page.sortChoices.findIndex(m => m.value === page.sortKey))
                onActivated: page.sortKey = currentValue
                Accessible.name: qsTr("Sort by")
                QQC2.ToolTip.text: page.sortChoices[currentIndex] ? page.sortChoices[currentIndex].tip : ""
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            }

            Item {
                Layout.fillWidth: true
            }

            PlainLabel {
                text: page.selectionCount > 1
                    ? qsTr("%1 of %n rule(s) selected", "", list.count).arg(page.selectionCount)
                    : qsTr("%n rule(s)", "", list.count)
                color: Kirigami.Theme.textColor
                opacity: 0.7
                rightPadding: Kirigami.Units.largeSpacing
            }

            Repeater {
                model: [
                    { value: "all", text: qsTr("All"), tip: qsTr("Every rule") },
                    { value: "permanent", text: qsTr("Permanent"), tip: qsTr("Rules kept forever") },
                    { value: "temporary", text: qsTr("Temporary"),
                      tip: qsTr("Rules that expire after a while, or at the next reboot") }
                ]
                delegate: QQC2.ToolButton {
                    required property var modelData
                    text: modelData.text
                    checkable: true
                    autoExclusive: true
                    checked: page.durationFilter === modelData.value
                    onClicked: page.durationFilter = modelData.value
                    QQC2.ToolTip.text: modelData.tip
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                }
            }
        }
    }

    onDurationFilterChanged: sync()

    // ---- data ---------------------------------------------------------------------

    SentryListModel {
        id: rulesModel
        source: "rules"
        params: JSON.stringify({ node: page.nodeFilter, text: page.searchText, sort: page.sortKey })
    }

    /// On screen: hits are not reloaded while the window is hidden in the
    /// tray or minimized, or another page covers this one.
    readonly property bool shown: {
        const w = applicationWindow()
        return page.visible && w !== null && w.visible && w.visibility !== Window.Minimized
    }
    onShownChanged: {
        if (page.sortKey !== "lastHit") {
            return
        }
        if (!page.shown) {
            hitsRefresh.stop()
        } else if (!rulesModel.loading) {
            rulesModel.refresh()
        }
    }

    // Sorted by last match (read from the database, in the background): new
    // events change the order and times.
    Connections {
        target: Api
        enabled: page.sortKey === "lastHit" && page.shown
        function onEvent(topic, payload) {
            if (topic === "events") {
                hitsRefresh.start()
            }
        }
    }
    Timer {
        id: hitsRefresh
        interval: 3000
        onTriggered: rulesModel.refresh()
    }

    SentryListModel {
        id: nodesModel
        source: "nodes"
    }

    Connections {
        target: rulesModel
        function onModelReset() {
            page.sync()
        }
    }

    Connections {
        target: nodesModel
        function onModelReset() {
            page.syncNodes()
        }
    }

    /// Rows of the list: flat copies of the filtered rules (the list keeps
    /// its delegates, scroll position and sections across refreshes).
    ListModel {
        id: view
    }

    function rowsOf(model) {
        const rows = []
        for (let i = 0; ; i++) {
            const r = model.get(i)
            if (!r) {
                break
            }
            rows.push(r)
        }
        return rows
    }

    function syncNodes() {
        const list = page.rowsOf(nodesModel).map(n => ({
            addr: n.addr, name: n.name || "", online: n.online === true, local: n.local === true
        }))
        if (JSON.stringify(list) !== JSON.stringify(page.nodes)) {
            page.nodes = list
            if (page.nodeFilter && !list.some(n => n.addr === page.nodeFilter)) {
                page.nodeFilter = ""
            }
            // rows show whether their node is online
            page.sync()
        }
    }

    function keyOf(node, name) {
        return node + "\n" + name
    }

    /// "allow always: process.path is …" -> "process.path is …"
    function conditionsOf(summary) {
        const i = summary.indexOf(": ")
        return i >= 0 ? summary.substring(i + 2) : summary
    }

    /// Merges the model's rows into the list by key: rules that are gone are
    /// removed, new ones inserted, moved ones (sorted by last match) moved
    /// and changed ones updated, so that the other rows, the current row
    /// and the Shift anchor stay on their rules.
    function sync() {
        const rows = page.rowsOf(rulesModel).filter(r => page.durationFilter === "all"
            || (page.durationFilter === "permanent") === (r.duration === "always"))
        const map = {}
        const items = rows.map(r => {
            const item = {
                key: page.keyOf(r.node, r.name),
                node: r.node,
                name: r.name,
                ruleEnabled: r.enabled === true,
                precedence: r.precedence === true,
                nolog: r.nolog === true,
                action: r.action || "",
                duration: r.duration || "",
                conditions: page.conditionsOf(r.summary || ""),
                description: r.description || "",
                lastHit: Number(r.lastHit) || 0,
                hits: r.hits || 0,
                nodeOnline: page.isOnline(r.node),
                sig: JSON.stringify(r) + page.isOnline(r.node)
            }
            map[item.key] = r
            return item
        })
        const keyAt = i => i >= 0 && i < view.count ? view.get(i).key : ""
        const oldCurrent = list.currentIndex
        const currentKey = keyAt(oldCurrent)
        const anchorKey = keyAt(page.anchorIndex)
        // the list's keys, kept in step with it
        const keys = []
        for (let i = 0; i < view.count; i++) {
            keys.push(view.get(i).key)
        }
        for (let i = keys.length - 1; i >= 0; i--) {
            if (map[keys[i]] === undefined) {
                view.remove(i)
                keys.splice(i, 1)
            }
        }
        for (let i = 0; i < items.length; i++) {
            const item = items[i]
            if (keys[i] !== item.key) {
                const from = keys.indexOf(item.key, i + 1)
                keys.splice(i, 0, item.key)
                if (from < 0) {
                    view.insert(i, item)
                    continue
                }
                keys.splice(from + 1, 1)
                view.move(from, i, 1)
            }
            if (view.get(i).sig !== item.sig) {
                view.set(i, item)
            }
        }
        page._rows = map
        const pending = Object.assign({}, page.pendingEnabled)
        for (const k of Object.keys(pending)) {
            if (!map[k] || map[k].enabled === pending[k]) {
                delete pending[k]
            }
        }
        if (Object.keys(pending).length !== Object.keys(page.pendingEnabled).length) {
            page.pendingEnabled = pending
        }
        // forget selected rules that went away
        const kept = Object.keys(page.selection).filter(k => map[k] !== undefined)
        if (kept.length !== page.selectionCount) {
            page.setSelection(kept)
        }
        const current = keys.indexOf(currentKey)
        if (current >= 0) {
            list.currentIndex = current
        } else if (oldCurrent >= 0) {
            // its rule is gone: the row now there
            list.currentIndex = Math.min(oldCurrent, view.count - 1)
        }
        page.anchorIndex = anchorKey ? keys.indexOf(anchorKey) : -1
        if (page._focusName) {
            for (let i = 0; i < view.count; i++) {
                const v = view.get(i)
                if (v.name === page._focusName && (!page._focusNode || v.node === page._focusNode)) {
                    page._focusName = ""
                    page.selectOnly(i)
                    list.positionViewAtIndex(i, ListView.Contain)
                    break
                }
            }
        }
    }

    function isOnline(addr) {
        return page.nodes.some(n => n.addr === addr && n.online)
    }

    /// "Last matched at 10:02:03", or the date; "Never matched".
    /// `last`: unixnano of the newest stored event of the rule, 0 if none.
    function lastHitText(last, hits) {
        const n = Number(last)
        if (!n) {
            return qsTr("Never matched")
        }
        const d = new Date(n / 1e6)
        const today = new Date()
        return d.toDateString() === today.toDateString()
            ? qsTr("Last matched at %1, %n time(s)", "", hits).arg(Qt.formatTime(d, "hh:mm:ss"))
            : qsTr("Last matched %1, %n time(s)", "", hits).arg(d.toLocaleString(Qt.locale(), Locale.ShortFormat))
    }

    /// "name (address)", or the address.
    function nodeName(addr) {
        const n = page.nodes.find(x => x.addr === addr)
        return n && n.name && n.name !== addr ? qsTr("%1 (%2)").arg(n.name).arg(addr) : addr
    }

    /// nodeName(), marked when offline.
    function nodeLabel(addr) {
        const n = page.nodes.find(x => x.addr === addr)
        return !n || n.online ? page.nodeName(addr) : qsTr("%1, offline").arg(page.nodeName(addr))
    }

    function actionText(action) {
        const a = Format.actions.find(x => x.value === action)
        return a ? a.text : action
    }

    /// The rule as rules.save takes it (without the row's extra fields), with
    /// the enabled state asked for if a switch is still pending: saving the
    /// stale state would undo it.
    function ruleOf(row) {
        return {
            created: row.created, name: row.name, description: row.description,
            enabled: page.shownEnabled(page.keyOf(row.node, row.name), row.enabled === true),
            precedence: row.precedence, nolog: row.nolog, action: row.action, duration: row.duration,
            operator: row.operator
        }
    }

    // ---- selection ------------------------------------------------------------------

    function setSelection(keys) {
        const s = {}
        for (const k of keys) {
            s[k] = true
        }
        page.selection = s
    }

    function selectOnly(i) {
        list.currentIndex = i
        page.anchorIndex = i
        page.setSelection(i >= 0 && i < view.count ? [view.get(i).key] : [])
    }

    function selectRange(from, to) {
        const keys = []
        for (let i = Math.min(from, to); i <= Math.max(from, to); i++) {
            keys.push(view.get(i).key)
        }
        list.currentIndex = to
        page.setSelection(keys)
    }

    function toggleSelected(i) {
        const key = view.get(i).key
        const keys = Object.keys(page.selection).filter(k => k !== key)
        if (page.selection[key] !== true) {
            keys.push(key)
        }
        list.currentIndex = i
        page.anchorIndex = i
        page.setSelection(keys)
    }

    function selectAll() {
        const keys = []
        for (let i = 0; i < view.count; i++) {
            keys.push(view.get(i).key)
        }
        page.setSelection(keys)
    }

    function clicked(i, modifiers) {
        list.forceActiveFocus()
        if (modifiers & Qt.ControlModifier) {
            page.toggleSelected(i)
        } else if ((modifiers & Qt.ShiftModifier) && page.anchorIndex >= 0 && page.anchorIndex < view.count) {
            page.selectRange(page.anchorIndex, i)
        } else {
            page.selectOnly(i)
        }
    }

    /// The selected rules, in list order.
    function selectedRows() {
        const rows = []
        for (let i = 0; i < view.count; i++) {
            const key = view.get(i).key
            if (page.selection[key] === true && page._rows[key]) {
                rows.push(page._rows[key])
            }
        }
        return rows
    }

    function handleKey(event) {
        const n = view.count
        if (n === 0) {
            return
        }
        const ctrl = (event.modifiers & Qt.ControlModifier) !== 0
        const shift = (event.modifiers & Qt.ShiftModifier) !== 0
        const cur = list.currentIndex
        const page_ = Math.max(1, Math.floor(list.height / Math.max(1, list.currentItem ? list.currentItem.height : 1)) - 1)
        let next = -1
        switch (event.key) {
        case Qt.Key_Up: next = Math.max(0, cur - 1); break
        case Qt.Key_Down: next = Math.min(n - 1, cur + 1); break
        case Qt.Key_PageUp: next = Math.max(0, cur - page_); break
        case Qt.Key_PageDown: next = Math.min(n - 1, cur + page_); break
        case Qt.Key_Home: next = 0; break
        case Qt.Key_End: next = n - 1; break
        case Qt.Key_A:
            if (ctrl) {
                page.selectAll()
                event.accepted = true
            }
            return
        case Qt.Key_Space:
            if (cur >= 0) {
                page.toggleSelected(cur)
                event.accepted = true
            }
            return
        case Qt.Key_Escape:
            if (page.selectionCount > 0) {
                page.setSelection([])
                event.accepted = true
            }
            return
        case Qt.Key_Return:
        case Qt.Key_Enter:
            if (cur >= 0) {
                page.edit(page._rows[view.get(cur).key])
                event.accepted = true
            }
            return
        case Qt.Key_Delete:
            if (page.selectionCount > 0) {
                const rows = page.selectedRows()
                if (rows.every(r => page.isOnline(r.node))) {
                    page.confirmDelete(rows)
                } else {
                    page.notify(qsTr("Rules of an offline node cannot be deleted."))
                }
                event.accepted = true
            }
            return
        case Qt.Key_Menu:
        case Qt.Key_F10:
            if (event.key === Qt.Key_F10 && !shift) {
                return
            }
            if (cur >= 0 && list.currentItem) {
                page.openMenu(cur, list.currentItem, Kirigami.Units.gridUnit * 2, list.currentItem.height / 2)
                event.accepted = true
            }
            return
        default:
            return
        }
        event.accepted = true
        if (shift) {
            if (page.anchorIndex < 0) {
                page.anchorIndex = Math.max(0, cur)
            }
            page.selectRange(page.anchorIndex, next)
        } else if (ctrl) {
            list.currentIndex = next
        } else {
            page.selectOnly(next)
        }
        list.positionViewAtIndex(next, ListView.Contain)
    }

    // ---- actions ----------------------------------------------------------------------

    function newRule() {
        if (editor.opened) {
            return
        }
        const node = page.nodeFilter && page.onlineNodes.some(n => n.addr === page.nodeFilter)
            ? page.nodeFilter : (page.onlineNodes.length > 0 ? page.onlineNodes[0].addr : "")
        editor.openNew(node)
    }

    function edit(row) {
        if (row) {
            editor.openEdit(row.node, row.name)
        }
    }

    /// Runs one request per item of `calls` ({method, args, count?: rules
    /// in it, 1 by default}); `done(okCount, results)` once they all
    /// completed, while the page exists. Failures, including the `errors`
    /// of a partly done request, make one notification, `failText(failed,
    /// total, firstError)`, rather than one per request, even once the page
    /// is gone.
    function runAll(calls, done, failText) {
        let pending = calls.length
        let ok = 0
        let failed = 0
        const total = calls.reduce((n, c) => n + (c.count || 1), 0)
        const results = []
        const errors = []
        const life = page._life
        for (const c of calls) {
            Api.request(c.method, c.args, (success, res) => {
                if (success) {
                    ok++
                    results.push(res)
                    if (res && Array.isArray(res.errors) && res.errors.length > 0) {
                        errors.push(...res.errors)
                        failed += res.errors.length
                    }
                } else {
                    const lines = String(res).split("\n").filter(l => l.length > 0)
                    errors.push(...lines)
                    failed += Math.max(1, Math.min(c.count || 1, lines.length))
                }
                pending--
                if (pending > 0) {
                    return
                }
                if (life.alive && done) {
                    done(ok, results)
                }
                if (errors.length > 0) {
                    const first = errors.length > 1 ? qsTr("%1 (and %n more)", "", errors.length - 1).arg(errors[0]) : errors[0]
                    // Main shows it as plain text, once
                    Api.failed(failText(failed, total, first))
                }
            }, true)
        }
    }

    /// Whether rule `key` is now `enabled` in the core but its row doesn't
    /// show that yet (the next rows will).
    function awaitsRow(key, enabled) {
        const row = page._rows[key]
        if (!row || (row.enabled === true) === enabled) {
            return false
        }
        let applied = false
        // a memory read, answered at once; quiet: a rule gone is no error
        Api.request("rules.get", { node: row.node, name: row.name }, (ok, rule) => {
            applied = ok && (rule.enabled === true) === enabled
            return true
        }, true)
        return applied
    }

    /// Enabled state shown for a rule: the one asked for, while pending.
    function shownEnabled(key, enabled) {
        const p = page.pendingEnabled[key]
        return p !== undefined ? p : enabled
    }

    /// `text` may hold daemon data (node and rule names): shown as plain text.
    function notify(text) {
        const w = applicationWindow()
        w.notify(text)
    }

    function setEnabled(rows, enabled) {
        const keys = rows.map(r => page.keyOf(r.node, r.name))
        const p = Object.assign({}, page.pendingEnabled)
        for (const k of keys) {
            p[k] = enabled
            page._inflight[k] = (page._inflight[k] || 0) + 1
        }
        page.pendingEnabled = p
        const calls = rows.map(r => ({
            method: "rules.enable",
            args: { node: r.node, name: r.name, enabled: enabled }
        }))
        page.runAll(calls, ok => {
            // The core now holds the outcome of each request (applied, failed,
            // or overridden meanwhile by another change). A rule keeps the
            // state asked for until its row shows it (sorted by last match,
            // rows are reloaded in the background), so that its switch does
            // not flicker; the others show their row's state at once.
            const done = Object.assign({}, page.pendingEnabled)
            for (const k of keys) {
                if (--page._inflight[k] <= 0) {
                    delete page._inflight[k]
                    if (!page.awaitsRow(k, done[k])) {
                        delete done[k]
                    }
                }
            }
            page.pendingEnabled = done
            rulesModel.refresh()
            if (ok > 0) {
                page.notify(enabled ? qsTr("%n rule(s) enabled", "", ok) : qsTr("%n rule(s) disabled", "", ok))
            }
        }, (failed, total, error) => enabled
            ? qsTr("%1 of %n rule(s) could not be enabled: %2", "", total).arg(failed).arg(error)
            : qsTr("%1 of %n rule(s) could not be disabled: %2", "", total).arg(failed).arg(error))
    }

    function changeField(rows, field, value, label) {
        const calls = rows.filter(r => r[field] !== value).map(r => {
            const rule = page.ruleOf(r)
            rule[field] = value
            return { method: "rules.save", args: { node: r.node, rule: rule } }
        })
        page.runAll(calls, ok => {
            if (ok > 0) {
                page.notify(field === "action"
                    ? qsTr("%n rule(s) changed to “%1”", "", ok).arg(label)
                    : qsTr("%n rule(s) now last “%1”", "", ok).arg(label))
            }
        }, (failed, total, error) => qsTr("%1 of %n rule(s) could not be changed: %2", "", total).arg(failed).arg(error))
    }

    /// One request per node: the copies get distinct names.
    function duplicate(rows) {
        const calls = page.byNode(rows).map(g => ({
            method: "rules.duplicate",
            args: { node: g.node, names: g.names },
            count: g.names.length
        }))
        page.runAll(calls, (ok, results) => {
            const n = results.reduce((sum, r) => sum + (r && r.names ? r.names.length : 0), 0)
            if (n > 0) {
                page.notify(qsTr("%n rule(s) duplicated", "", n))
            }
        }, (failed, total, error) => qsTr("%1 of %n rule(s) could not be duplicated: %2", "", total).arg(failed).arg(error))
    }

    /// The connections a rule matched (upstream's rule details).
    function showConnections(row) {
        applicationWindow().pushPage("EventsPage", {
            filterColumn: "rule",
            filterValue: row.name,
            filterLabel: row.name,
            nodeFilter: page.multiNode ? row.node : "",
            title: Format.plain(qsTr("Rule %1").arg(row.name))
        })
    }

    function applyTo(rows, target) {
        const calls = rows.map(r => ({
            method: "rules.save",
            args: target ? { node: target, rule: page.ruleOf(r) } : { all: true, rule: page.ruleOf(r) }
        }))
        page.runAll(calls, ok => {
            if (ok > 0) {
                page.notify(target
                    ? qsTr("%n rule(s) applied to %1", "", ok).arg(page.nodeLabel(target))
                    : qsTr("%n rule(s) applied to all nodes", "", ok))
            }
        }, (failed, total, error) => qsTr("%1 of %n rule(s) could not be applied: %2", "", total).arg(failed).arg(error))
    }

    function deleteRows(rows) {
        page.runAll(rows.map(r => ({ method: "rules.delete", args: { node: r.node, name: r.name } })), ok => {
            if (ok > 0) {
                page.notify(qsTr("%n rule(s) deleted", "", ok))
            }
        }, (failed, total, error) => qsTr("%1 of %n rule(s) could not be deleted: %2", "", total).arg(failed).arg(error))
    }

    function confirmDelete(rows) {
        if (rows.length > 0) {
            deleteDialog.rows = rows
            deleteDialog.open()
        }
    }

    function confirmApply(rows, target) {
        applyDialog.rows = rows
        applyDialog.target = target
        applyDialog.open()
    }

    /// "• a\n• b\n• c\nand 2 more" for a confirmation.
    function nameList(rows) {
        const shown = rows.slice(0, 5).map(r => "• " + r.name)
        if (rows.length > shown.length) {
            shown.push(qsTr("and %n more", "", rows.length - shown.length))
        }
        return shown.join("\n")
    }

    /// Rows grouped by node: [{node, names}].
    function byNode(rows) {
        const groups = []
        for (const r of rows) {
            let g = groups.find(x => x.node === r.node)
            if (!g) {
                g = { node: r.node, names: [] }
                groups.push(g)
            }
            g.names.push(r.name)
        }
        return groups
    }

    function copyRows(rows) {
        let text = ""
        for (const g of page.byNode(rows)) {
            const t = Api.call("rules.exportText", { node: g.node, names: g.names })
            if (t === undefined) {
                return
            }
            text += t
        }
        clipboard.text = text
        clipboard.selectAll()
        clipboard.copy()
        clipboard.text = ""
        page.notify(qsTr("%n rule(s) copied to the clipboard", "", rows.length))
    }

    function chooseFolder(mode, rows) {
        folderDialog.mode = mode
        folderDialog.rows = rows
        folderDialog.open()
    }

    function localPath(url) {
        return decodeURIComponent(url.toString().replace(/^file:\/\//, ""))
    }

    function folderChosen(mode, dir, rows) {
        if (mode === "import") {
            const life = page._life
            Api.request("rules.import", { dir: dir, all: true }, (ok, res) => {
                if (ok && life.alive) {
                    page.notify(qsTr("%n rule(s) imported from %1", "", res.rules).arg(dir))
                }
            })
            return
        }
        let exported = 0
        // the rules left out: their names cannot be file names
        let skipped = []
        if (mode === "exportAll") {
            const r = Api.call("rules.export", { dir: dir })
            if (r === undefined) {
                return
            }
            exported = r.exported
            skipped = r.skipped || []
        } else {
            for (const g of page.byNode(rows)) {
                const r = Api.call("rules.export", { dir: dir, node: g.node, names: g.names })
                if (r === undefined) {
                    return
                }
                exported += r.exported
                skipped = skipped.concat(r.skipped || [])
            }
        }
        applicationWindow().notify(Format.rulesExported(exported, skipped, dir), skipped.length > 0 ? "long" : undefined)
    }

    function openMenu(index, item, x, y) {
        if (index < 0 || index >= view.count) {
            return
        }
        const key = view.get(index).key
        if (page.selection[key] !== true) {
            page.selectOnly(index)
        } else {
            list.currentIndex = index
        }
        ruleMenu.rows = page.selectedRows()
        ruleMenu.popup(item, x, y)
    }

    // ---- view -----------------------------------------------------------------------

    ListView {
        id: list

        model: view
        currentIndex: -1
        reuseItems: false
        Accessible.name: qsTr("Rules")

        section.property: page.grouped ? "node" : ""
        section.criteria: ViewSection.FullString
        section.delegate: Kirigami.ListSectionHeader {
            required property string section
            width: ListView.view.width
            text: Format.plain(page.nodeLabel(section))
            icon.name: "network-server"
        }

        Keys.onPressed: event => page.handleKey(event)

        header: Kirigami.InlineMessage {
            width: ListView.view.width
            height: visible ? implicitHeight : 0
            visible: page.allShownOffline && list.count > 0
            type: Kirigami.MessageType.Warning
            position: Kirigami.InlineMessage.Position.Header
            text: Format.plain(page.shownNodes.length === 1
                ? qsTr("%1 is offline: these are its last known rules. Changes need it to be connected.")
                    .arg(page.nodeName(page.shownNodes[0].addr))
                : qsTr("No node is connected: these are their last known rules. Changes need them to be connected."))
        }

        delegate: Item {
            id: d

            required property int index
            required property string key
            required property string node
            required property string name
            required property bool ruleEnabled
            required property bool precedence
            required property bool nolog
            required property string action
            required property string duration
            required property string conditions
            required property string description
            required property real lastHit
            required property int hits
            required property bool nodeOnline

            readonly property bool selected: page.selection[key] === true
            readonly property bool shownEnabled: page.shownEnabled(key, ruleEnabled)
            readonly property bool isCurrent: ListView.isCurrentItem
            readonly property string hitText: page.sortKey === "lastHit" ? page.lastHitText(lastHit, hits) : ""

            width: ListView.view.width
            implicitHeight: content.implicitHeight + Kirigami.Units.largeSpacing * 2

            Accessible.role: Accessible.ListItem
            Accessible.name: [d.name, page.actionText(d.action), Format.durationText(d.duration),
                d.shownEnabled ? qsTr("enabled") : qsTr("disabled")]
                .concat(d.precedence ? [qsTr("priority")] : [])
                .concat(d.nolog ? [qsTr("not logged")] : [])
                .concat(d.nodeOnline ? [] : [qsTr("node offline")])
                .join(qsTr(", ", "list separator"))
            Accessible.description: [d.description, d.conditions, d.hitText].filter(t => t.length > 0).join(". ")
            Accessible.selected: selected

            Rectangle {
                anchors.fill: parent
                color: d.selected
                    ? Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.highlightColor, 0.3)
                    : mouse.containsMouse
                        ? Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.highlightColor, 0.1)
                        : "transparent"
                border.width: d.isCurrent && list.activeFocus ? 1 : 0
                border.color: Kirigami.Theme.highlightColor
            }

            MouseArea {
                id: mouse
                anchors.fill: parent
                hoverEnabled: true
                acceptedButtons: Qt.LeftButton | Qt.RightButton
                onClicked: m => {
                    if (m.button === Qt.RightButton) {
                        list.forceActiveFocus()
                        page.openMenu(d.index, d, m.x, m.y)
                    } else {
                        page.clicked(d.index, m.modifiers)
                    }
                }
                onDoubleClicked: m => {
                    if (m.button === Qt.LeftButton) {
                        page.edit(page._rows[d.key])
                    }
                }
                onPressAndHold: m => page.openMenu(d.index, d, m.x, m.y)
            }

            RowLayout {
                id: content
                anchors {
                    left: parent.left
                    right: parent.right
                    verticalCenter: parent.verticalCenter
                    leftMargin: Kirigami.Units.largeSpacing
                    rightMargin: Kirigami.Units.smallSpacing
                }
                spacing: Kirigami.Units.largeSpacing

                // the switch is disabled while its node is offline: the
                // hover (telling why) is caught around it
                Item {
                    implicitWidth: ruleSwitch.implicitWidth
                    implicitHeight: ruleSwitch.implicitHeight

                    HoverHandler {
                        id: switchHover
                    }

                    QQC2.Switch {
                        id: ruleSwitch
                        anchors.fill: parent
                        // keyboard: the list's context menu (Menu key) has Enable/Disable
                        focusPolicy: Qt.NoFocus
                        checked: d.shownEnabled
                        enabled: d.nodeOnline
                        Accessible.name: qsTr("Rule %1 enabled").arg(d.name)
                        QQC2.ToolTip.text: Format.plain(!d.nodeOnline
                            ? qsTr("The node is offline: its rules can only be changed while it is connected.")
                            : d.shownEnabled ? qsTr("Enabled") : qsTr("Disabled"))
                        QQC2.ToolTip.visible: switchHover.hovered
                        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                        onToggled: {
                            page.setEnabled([page._rows[d.key]], checked)
                            // shows the pending state, then the rule's
                            checked = Qt.binding(() => d.shownEnabled)
                        }
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    opacity: d.shownEnabled ? 1 : 0.6

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        PlainLabel {
                            Layout.fillWidth: true
                            Layout.maximumWidth: Math.ceil(implicitWidth)
                            text: d.name
                            font.weight: Font.DemiBold
                            elide: Text.ElideRight
                        }
                        Badge {
                            visible: d.precedence
                            text: qsTr("Priority")
                        }
                        Badge {
                            visible: d.nolog
                            text: qsTr("Not logged")
                        }
                        Item {
                            Layout.fillWidth: true
                        }
                    }
                    PlainLabel {
                        id: descriptionLabel
                        visible: d.description.length > 0
                        Layout.fillWidth: true
                        // the first line; all of it in the tooltip
                        text: d.description.split("\n")[0]
                        elide: Text.ElideRight
                        font: Kirigami.Theme.smallFont
                        QQC2.ToolTip.text: d.description
                        QQC2.ToolTip.visible: (descriptionLabel.truncated || d.description.includes("\n"))
                            && descriptionHover.hovered
                        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                        HoverHandler {
                            id: descriptionHover
                        }
                    }
                    PlainLabel {
                        Layout.fillWidth: true
                        text: d.conditions
                        color: Kirigami.Theme.textColor
                        opacity: d.selected ? 0.9 : 0.7
                        elide: Text.ElideRight
                        font: Kirigami.Theme.smallFont
                    }
                    PlainLabel {
                        visible: d.hitText.length > 0
                        Layout.fillWidth: true
                        text: d.hitText
                        color: Kirigami.Theme.textColor
                        opacity: d.selected ? 0.9 : 0.7
                        elide: Text.ElideRight
                        font: Kirigami.Theme.smallFont
                    }
                }

                RowLayout {
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 5
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 5
                    Layout.maximumWidth: Kirigami.Units.gridUnit * 5
                    spacing: Kirigami.Units.smallSpacing
                    opacity: d.shownEnabled ? 1 : 0.6

                    Kirigami.Icon {
                        source: Format.actionIcon(d.action)
                        color: Format.actionColor(d.action)
                        isMask: true
                        implicitWidth: Kirigami.Units.iconSizes.small
                        implicitHeight: Kirigami.Units.iconSizes.small
                    }
                    PlainLabel {
                        Layout.fillWidth: true
                        text: page.actionText(d.action)
                        color: Format.actionColor(d.action)
                        elide: Text.ElideRight
                    }
                }

                PlainLabel {
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 6
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 6
                    Layout.maximumWidth: Kirigami.Units.gridUnit * 6
                    text: Format.durationText(d.duration)
                    color: d.duration === "always" ? Kirigami.Theme.textColor : Kirigami.Theme.neutralTextColor
                    opacity: d.shownEnabled ? 1 : 0.6
                    elide: Text.ElideRight
                }

                QQC2.ToolButton {
                    id: menuButton
                    focusPolicy: Qt.NoFocus
                    icon.name: "overflow-menu"
                    text: Format.plain(qsTr("Actions for %1").arg(d.name))
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: qsTr("Actions")
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    onClicked: page.openMenu(d.index, menuButton, 0, menuButton.height)
                }
            }

            Kirigami.Separator {
                anchors {
                    left: parent.left
                    right: parent.right
                    bottom: parent.bottom
                    leftMargin: Kirigami.Units.largeSpacing
                    rightMargin: Kirigami.Units.largeSpacing
                }
                visible: d.index < view.count - 1 && !d.selected
                opacity: 0.5
            }
        }

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            // sorted by last match, the rules load in the background
            visible: list.count === 0 && !rulesModel.loading
            // the server can't listen: daemons can't connect
            readonly property bool down: page.nodes.length === 0 && Api.serverError.length > 0
            icon.name: down ? "dialog-error" : page.nodes.length === 0 ? "network-disconnect"
                : page.filtered ? "edit-find" : "view-filter"
            text: down ? qsTr("Not listening for daemons") : page.nodes.length === 0 ? qsTr("No node connected")
                : page.filtered ? qsTr("No matching rules") : qsTr("No rules yet")
            explanation: Format.plain(down ? Api.serverError : page.nodes.length === 0
                ? qsTr("Rules appear here once a daemon connects to %1.").arg(Api.status.address || qsTr("this application"))
                : page.filtered ? qsTr("Try another search or filter.")
                    : qsTr("Rules are created when you answer a connection prompt, or by hand."))
            helpfulAction: down ? applicationWindow().serverSettingsAction
                : page.nodes.length > 0 && !page.filtered ? newRuleAction : null
        }
    }

    component Badge: PlainLabel {
        font: Kirigami.Theme.smallFont
        leftPadding: Kirigami.Units.smallSpacing
        rightPadding: Kirigami.Units.smallSpacing
        topPadding: 0
        bottomPadding: 0
        background: Rectangle {
            radius: Kirigami.Units.cornerRadius
            color: Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.1)
        }
    }

    // ---- menus and dialogs --------------------------------------------------------

    /// Durations offered by the menu (upstream's), longest first.
    readonly property var menuDurations: ["always", "until restart", "12h", "1h", "30m", "15m", "5m"]

    QQC2.Menu {
        id: ruleMenu

        property var rows: []
        readonly property bool single: rows.length === 1
        readonly property bool firstEnabled: rows.length > 0
            && page.shownEnabled(page.keyOf(rows[0].node, rows[0].name), rows[0].enabled === true)
        /// Rules of an offline node can be copied elsewhere, not changed.
        readonly property bool online: rows.length > 0 && rows.every(r => page.isOnline(r.node))

        QQC2.MenuItem {
            text: qsTr("Edit…")
            icon.name: "document-edit"
            enabled: ruleMenu.single
            onTriggered: page.edit(ruleMenu.rows[0])
        }
        QQC2.MenuItem {
            text: qsTr("Show Connections")
            icon.name: "view-list-details"
            enabled: ruleMenu.single
            onTriggered: page.showConnections(ruleMenu.rows[0])
        }
        QQC2.MenuItem {
            text: qsTr("Duplicate")
            icon.name: "edit-copy"
            enabled: ruleMenu.online
            onTriggered: page.duplicate(ruleMenu.rows)
        }
        QQC2.MenuItem {
            text: ruleMenu.firstEnabled ? qsTr("Disable") : qsTr("Enable")
            icon.name: ruleMenu.firstEnabled ? "media-playback-pause" : "media-playback-start"
            enabled: ruleMenu.online
            onTriggered: page.setEnabled(ruleMenu.rows, !ruleMenu.firstEnabled)
        }
        QQC2.MenuSeparator {}
        QQC2.Menu {
            id: actionMenu
            title: qsTr("Action")
            enabled: ruleMenu.online
            Instantiator {
                model: Format.actions
                delegate: QQC2.MenuItem {
                    required property var modelData
                    text: modelData.text
                    checkable: true
                    checked: ruleMenu.rows.length > 0 && ruleMenu.rows.every(r => r.action === modelData.value)
                    onTriggered: page.changeField(ruleMenu.rows, "action", modelData.value, modelData.text)
                }
                onObjectAdded: (index, object) => actionMenu.insertItem(index, object)
                onObjectRemoved: (index, object) => actionMenu.removeItem(object)
            }
        }
        QQC2.Menu {
            id: durationMenu
            title: qsTr("Duration")
            enabled: ruleMenu.online
            Instantiator {
                model: page.menuDurations
                delegate: QQC2.MenuItem {
                    required property string modelData
                    text: Format.durationText(modelData)
                    checkable: true
                    checked: ruleMenu.rows.length > 0 && ruleMenu.rows.every(r => r.duration === modelData)
                    onTriggered: page.changeField(ruleMenu.rows, "duration", modelData, text)
                }
                onObjectAdded: (index, object) => durationMenu.insertItem(index, object)
                onObjectRemoved: (index, object) => durationMenu.removeItem(object)
            }
        }
        QQC2.MenuSeparator {}
        QQC2.Menu {
            title: qsTr("Export")
            icon.name: "document-export"
            QQC2.MenuItem {
                text: qsTr("Copy to Clipboard")
                icon.name: "edit-copy"
                onTriggered: page.copyRows(ruleMenu.rows)
            }
            QQC2.MenuItem {
                text: qsTr("Save to Folder…")
                icon.name: "document-save"
                onTriggered: page.chooseFolder("export", ruleMenu.rows)
            }
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: ruleMenu.single ? qsTr("Delete…") : qsTr("Delete %n Rules…", "", ruleMenu.rows.length)
            icon.name: "edit-delete"
            enabled: ruleMenu.online
            onTriggered: page.confirmDelete(ruleMenu.rows)
        }
    }

    /// "Apply To" (after "Duration") is only offered with several nodes.
    QQC2.Menu {
        id: applyMenu
        title: qsTr("Apply To")
        enabled: page.onlineNodes.length > 1
        Instantiator {
            model: page.onlineNodes
            delegate: QQC2.MenuItem {
                required property var modelData
                text: Format.plain(page.nodeLabel(modelData.addr))
                // rules already on that node would only be sent again
                enabled: !ruleMenu.rows.every(r => r.node === modelData.addr)
                onTriggered: page.confirmApply(ruleMenu.rows, modelData.addr)
            }
            onObjectAdded: (index, object) => applyMenu.insertItem(index, object)
            onObjectRemoved: (index, object) => applyMenu.removeItem(object)
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: qsTr("All Nodes")
            onTriggered: page.confirmApply(ruleMenu.rows, "")
        }
    }

    /// Keeps the menu alive while it is out of ruleMenu.
    property var _applyMenuRef: applyMenu
    property bool _applyShown: false
    function updateApplyMenu() {
        // after "Duration"
        if (page.multiNode && !page._applyShown) {
            ruleMenu.insertMenu(7, applyMenu)
            page._applyShown = true
        } else if (!page.multiNode && page._applyShown) {
            ruleMenu.takeMenu(7)
            page._applyShown = false
        }
    }
    onMultiNodeChanged: updateApplyMenu()

    Kirigami.PromptDialog {
        id: deleteDialog

        property var rows: []

        title: rows.length > 1 ? qsTr("Delete %n Rules?", "", rows.length) : qsTr("Delete Rule?")
        subtitle: Format.plain(rows.length === 1
            ? qsTr("“%1” will be removed from %2.").arg(rows[0].name).arg(page.nodeLabel(rows[0].node))
            : qsTr("These rules will be removed from their nodes:") + "\n" + page.nameList(rows))
        preferredWidth: Kirigami.Units.gridUnit * 24
        maximumWidth: Kirigami.Units.gridUnit * 24
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Delete")
                icon.name: "edit-delete"
                onTriggered: {
                    page.deleteRows(deleteDialog.rows)
                    deleteDialog.close()
                }
            }
        ]
    }

    Kirigami.PromptDialog {
        id: applyDialog

        property var rows: []
        property string target: ""

        title: rows.length > 1 ? qsTr("Apply %n Rules?", "", rows.length) : qsTr("Apply Rule?")
        preferredWidth: Kirigami.Units.gridUnit * 24
        maximumWidth: Kirigami.Units.gridUnit * 24
        subtitle: {
            const what = rows.length === 1 ? qsTr("“%1”").arg(rows[0].name) : qsTr("%n rules", "", rows.length)
            return Format.plain(target
                ? qsTr("Apply %1 to %2? A rule with the same name there is replaced.").arg(what).arg(page.nodeLabel(target))
                : qsTr("Apply %1 to all connected nodes? Rules with the same name are replaced.").arg(what))
        }
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Apply")
                icon.name: "dialog-ok-apply"
                onTriggered: {
                    page.applyTo(applyDialog.rows, applyDialog.target)
                    applyDialog.close()
                }
            }
        ]
    }

    QtDialogs.FolderDialog {
        id: folderDialog

        property string mode: "import"
        property var rows: []

        title: mode === "import" ? qsTr("Import Rules From") : qsTr("Export Rules To")
        currentFolder: StandardPaths.writableLocation(StandardPaths.HomeLocation)
        onAccepted: page.folderChosen(mode, page.localPath(selectedFolder), rows)
    }

    RuleEditorDialog {
        id: editor
        nodes: page.onlineNodes
        onSaved: (node, name) => {
            page._focusNode = node
            page._focusName = name
            page.sync()
        }
    }

    // copies text to the clipboard
    TextEdit {
        id: clipboard
        visible: false
    }

    Component.onCompleted: {
        page.syncNodes()
        page.sync()
        page.updateApplyMenu()
        if (page.selftest) {
            // with a rule using every kind of condition row, so they get loaded too
            Qt.callLater(() => editor.openNew(page.onlineNodes.length > 0 ? page.onlineNodes[0].addr : "",
                                              editor.sampleRule()))
        }
    }
}
