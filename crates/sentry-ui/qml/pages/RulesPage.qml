import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Dialogs as QtDialogs
import org.kde.kirigami as Kirigami
import org.sentry.ui

// The rules of every node: filters (node, permanent/temporary, search),
// per-rule switch and actions (edit, duplicate, action, duration, apply to
// another node, export, delete), multi-selection, import and export.
Kirigami.ScrollablePage {
    id: page

    /// --selftest: open the dialogs so that they get loaded.
    property bool selftest: false

    /// "" (all nodes) or the address of the node shown.
    property string nodeFilter: ""
    /// "all", "permanent" (duration "always") or "temporary".
    property string durationFilter: "all"
    property string searchText: ""

    /// Known nodes [{addr, name, online}]. Only replaced when they change:
    /// the nodes model refreshes on every ping.
    property var nodes: []
    readonly property var onlineNodes: nodes.filter(n => n.online)
    readonly property bool multiNode: nodes.length > 1
    readonly property bool grouped: multiNode && nodeFilter === ""
    readonly property bool filtered: searchText.length > 0 || durationFilter !== "all"
    readonly property var nodeFilterChoices: [{ value: "", text: qsTr("All nodes") }].concat(nodes.map(n => ({
        value: n.addr,
        text: nodeLabel(n.addr)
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

            Item {
                Layout.fillWidth: true
            }

            QQC2.Label {
                text: page.selectionCount > 1
                    ? qsTr("%1 of %n rule(s) selected", "", list.count).arg(page.selectionCount)
                    : qsTr("%n rule(s)", "", list.count)
                color: Kirigami.Theme.disabledTextColor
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
        params: JSON.stringify({ node: page.nodeFilter, text: page.searchText })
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
        const list = page.rowsOf(nodesModel).map(n => ({ addr: n.addr, name: n.name || "", online: n.online === true }))
        if (JSON.stringify(list) !== JSON.stringify(page.nodes)) {
            page.nodes = list
            if (page.nodeFilter && !list.some(n => n.addr === page.nodeFilter)) {
                page.nodeFilter = ""
            }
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

    function sync() {
        const rows = page.rowsOf(rulesModel).filter(r => page.durationFilter === "all"
            || (page.durationFilter === "permanent") === (r.duration === "always"))
        const map = {}
        for (let i = 0; i < rows.length; i++) {
            const r = rows[i]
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
                sig: JSON.stringify(r)
            }
            map[item.key] = r
            if (i < view.count) {
                if (view.get(i).sig !== item.sig) {
                    view.set(i, item)
                }
            } else {
                view.append(item)
            }
        }
        if (view.count > rows.length) {
            view.remove(rows.length, view.count - rows.length)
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
        if (list.currentIndex >= view.count) {
            list.currentIndex = view.count - 1
        }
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

    function nodeLabel(addr) {
        const n = page.nodes.find(x => x.addr === addr)
        if (!n) {
            return addr
        }
        const label = n.name && n.name !== addr ? qsTr("%1 (%2)").arg(n.name).arg(addr) : addr
        return n.online ? label : qsTr("%1, offline").arg(label)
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
                page.confirmDelete(page.selectedRows())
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

    /// Runs one request per item of `calls` ({method, args}); `done(okCount)`
    /// once they all completed. Failures are reported by Api.failed.
    function runAll(calls, done) {
        let pending = calls.length
        let ok = 0
        const life = page._life
        for (const c of calls) {
            Api.request(c.method, c.args, success => {
                if (!life.alive) {
                    return
                }
                if (success) {
                    ok++
                }
                pending--
                if (pending === 0 && done) {
                    done(ok)
                }
            })
        }
    }

    /// Enabled state shown for a rule: the one asked for, while pending.
    function shownEnabled(key, enabled) {
        const p = page.pendingEnabled[key]
        return p !== undefined ? p : enabled
    }

    function notify(text) {
        applicationWindow().showPassiveNotification(text)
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
            // or overridden meanwhile by another change): show the rules' real
            // state, reloaded at once so that the switches do not flicker.
            const done = Object.assign({}, page.pendingEnabled)
            for (const k of keys) {
                if (--page._inflight[k] <= 0) {
                    delete page._inflight[k]
                    delete done[k]
                }
            }
            page.pendingEnabled = done
            rulesModel.refresh()
            if (ok > 0) {
                page.notify(enabled ? qsTr("%n rule(s) enabled", "", ok) : qsTr("%n rule(s) disabled", "", ok))
            }
        })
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
        })
    }

    function duplicate(rows) {
        page.runAll(rows.map(r => ({ method: "rules.duplicate", args: { node: r.node, name: r.name } })), ok => {
            if (ok > 0) {
                page.notify(qsTr("%n rule(s) duplicated", "", ok))
            }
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
        })
    }

    function deleteRows(rows) {
        page.runAll(rows.map(r => ({ method: "rules.delete", args: { node: r.node, name: r.name } })), ok => {
            if (ok > 0) {
                page.notify(qsTr("%n rule(s) deleted", "", ok))
            }
        })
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
            Api.request("rules.import", { dir: dir, all: true }, ok => {
                if (ok && life.alive) {
                    page.notify(qsTr("Rules imported from %1").arg(dir))
                }
            })
            return
        }
        let exported = 0
        if (mode === "exportAll") {
            const r = Api.call("rules.export", { dir: dir })
            if (r === undefined) {
                return
            }
            exported = r.exported
        } else {
            for (const g of page.byNode(rows)) {
                const r = Api.call("rules.export", { dir: dir, node: g.node, names: g.names })
                if (r === undefined) {
                    return
                }
                exported += r.exported
            }
        }
        page.notify(qsTr("%n rule(s) exported to %1", "", exported).arg(dir))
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
            text: page.nodeLabel(section)
            icon.name: "network-server"
        }

        Keys.onPressed: event => page.handleKey(event)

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

            readonly property bool selected: page.selection[key] === true
            readonly property bool shownEnabled: page.shownEnabled(key, ruleEnabled)
            readonly property bool isCurrent: ListView.isCurrentItem

            width: ListView.view.width
            implicitHeight: content.implicitHeight + Kirigami.Units.largeSpacing * 2

            Accessible.role: Accessible.ListItem
            Accessible.name: qsTr("%1, %2, %3").arg(name).arg(page.actionText(action)).arg(Format.durationText(duration))
            Accessible.description: conditions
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

                QQC2.Switch {
                    // keyboard: the list's context menu (Menu key) has Enable/Disable
                    focusPolicy: Qt.NoFocus
                    checked: d.shownEnabled
                    Accessible.name: qsTr("Rule %1 enabled").arg(d.name)
                    QQC2.ToolTip.text: d.shownEnabled ? qsTr("Enabled") : qsTr("Disabled")
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    onToggled: {
                        page.setEnabled([page._rows[d.key]], checked)
                        // shows the pending state, then the rule's
                        checked = Qt.binding(() => d.shownEnabled)
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    opacity: d.shownEnabled ? 1 : 0.6

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.Label {
                            Layout.fillWidth: true
                            Layout.maximumWidth: Math.ceil(implicitWidth)
                            text: d.name
                            font.weight: Font.DemiBold
                            elide: Text.ElideRight
                        }
                        Kirigami.Icon {
                            visible: d.description.length > 0
                            source: "documentinfo"
                            implicitWidth: Kirigami.Units.iconSizes.small
                            implicitHeight: Kirigami.Units.iconSizes.small
                            QQC2.ToolTip.text: d.description
                            QQC2.ToolTip.visible: descriptionHover.hovered
                            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                            HoverHandler {
                                id: descriptionHover
                            }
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
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: d.conditions
                        color: Kirigami.Theme.disabledTextColor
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
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: page.actionText(d.action)
                        color: Format.actionColor(d.action)
                        elide: Text.ElideRight
                    }
                }

                QQC2.Label {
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
                    text: qsTr("Actions for %1").arg(d.name)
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
            visible: list.count === 0
            // the server can't listen: daemons can't connect
            readonly property bool down: page.nodes.length === 0 && Api.serverError.length > 0
            icon.name: down ? "dialog-error" : page.nodes.length === 0 ? "network-disconnect"
                : page.filtered ? "edit-find" : "view-filter"
            text: down ? qsTr("Not listening for daemons") : page.nodes.length === 0 ? qsTr("No node connected")
                : page.filtered ? qsTr("No matching rules") : qsTr("No rules yet")
            explanation: down ? Api.serverError : page.nodes.length === 0
                ? qsTr("Rules appear here once a daemon connects to %1.").arg(Api.status.address || qsTr("this application"))
                : page.filtered ? qsTr("Try another search or filter.")
                    : qsTr("Rules are created when you answer a connection prompt, or by hand.")
            helpfulAction: down ? applicationWindow().serverSettingsAction
                : page.nodes.length > 0 && !page.filtered ? newRuleAction : null
        }
    }

    component Badge: QQC2.Label {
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

        QQC2.MenuItem {
            text: qsTr("Edit…")
            icon.name: "document-edit"
            enabled: ruleMenu.single
            onTriggered: page.edit(ruleMenu.rows[0])
        }
        QQC2.MenuItem {
            text: qsTr("Duplicate")
            icon.name: "edit-copy"
            onTriggered: page.duplicate(ruleMenu.rows)
        }
        QQC2.MenuItem {
            text: ruleMenu.firstEnabled ? qsTr("Disable") : qsTr("Enable")
            icon.name: ruleMenu.firstEnabled ? "media-playback-pause" : "media-playback-start"
            onTriggered: page.setEnabled(ruleMenu.rows, !ruleMenu.firstEnabled)
        }
        QQC2.MenuSeparator {}
        QQC2.Menu {
            id: actionMenu
            title: qsTr("Action")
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
                text: page.nodeLabel(modelData.addr)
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
        if (page.multiNode && !page._applyShown) {
            ruleMenu.insertMenu(6, applyMenu)
            page._applyShown = true
        } else if (!page.multiNode && page._applyShown) {
            ruleMenu.takeMenu(6)
            page._applyShown = false
        }
    }
    onMultiNodeChanged: updateApplyMenu()

    Kirigami.PromptDialog {
        id: deleteDialog

        property var rows: []

        title: rows.length > 1 ? qsTr("Delete %n Rules?", "", rows.length) : qsTr("Delete Rule?")
        subtitle: rows.length === 1
            ? qsTr("“%1” will be removed from %2.").arg(rows[0].name).arg(page.nodeLabel(rows[0].node))
            : qsTr("These rules will be removed from their nodes:") + "\n" + page.nameList(rows)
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
            return target ? qsTr("Apply %1 to %2? A rule with the same name there is replaced.").arg(what).arg(page.nodeLabel(target))
                          : qsTr("Apply %1 to all connected nodes? Rules with the same name are replaced.").arg(what)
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

    Shortcut {
        sequences: [StandardKey.Find]
        onActivated: searchField.forceActiveFocus()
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
