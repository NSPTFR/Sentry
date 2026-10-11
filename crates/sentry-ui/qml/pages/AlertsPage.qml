import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs as QtDialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

// Alerts sent by daemons (errors, warnings, information): search, details,
// multi-selection (Ctrl/Shift+click, Ctrl+A, Shift+arrows), copy to the
// clipboard, export to a CSV file, delete and delete all.
Kirigami.ScrollablePage {
    id: page

    property bool selftest: false

    property string searchText: ""
    /// Alert type shown (-1: all, 0: errors, 1: warnings, 2: information).
    property int typeFilter: -1
    readonly property bool filtered: searchText.length > 0 || typeFilter >= 0
    /// Most recent alerts loaded.
    readonly property int limit: 1000

    /// Selected alerts by id. The current row and the anchor of Shift
    /// ranges are kept by id too: new alerts move rows down.
    property var selection: ({})
    readonly property int selectionCount: Object.keys(selection).length
    property string currentKey: ""
    property string anchorKey: ""
    /// id -> alert row.
    property var _rows: ({})
    /// addr -> node name, for labels.
    property var _nodeNames: ({})
    /// Shows the node on rows when alerts come from several nodes, or from
    /// a remote one.
    property bool showNodes: false

    title: qsTr("Alerts")

    actions: [
        Kirigami.Action {
            text: qsTr("Copy")
            icon.name: "edit-copy"
            tooltip: qsTr("Copy the selected alerts to the clipboard (Ctrl+C)")
            enabled: page.selectionCount > 0
            onTriggered: page.copyRows(page.selectedRows())
        },
        Kirigami.Action {
            text: qsTr("Export…")
            icon.name: "document-export"
            tooltip: page.selectionCount > 0
                ? qsTr("Save the selected alerts to a CSV file")
                : qsTr("Save the alerts listed to a CSV file")
            enabled: view.count > 0
            onTriggered: page.exportRows(page.selectionCount > 0 ? page.selectedRows() : page.listedRows())
        },
        Kirigami.Action {
            text: qsTr("Delete")
            icon.name: "edit-delete"
            tooltip: qsTr("Delete the selected alerts (Delete)")
            enabled: page.selectionCount > 0
            onTriggered: page.confirmDelete(page.selectedRows())
        },
        Kirigami.Action {
            text: qsTr("Delete All…")
            icon.name: "edit-clear-all"
            tooltip: qsTr("Delete every stored alert")
            enabled: alertsModel.count > 0 || page.filtered
            onTriggered: clearDialog.open()
        }
    ]

    header: QQC2.ToolBar {
        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing

            Kirigami.SearchField {
                id: searchField
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 18
                placeholderText: qsTr("Search alerts…")
                // only the page shown claims the shortcuts
                focusSequences: page.isCurrentPage ? [StandardKey.Find, "/"] : []
                delaySearch: true
                onAccepted: page.searchText = text.trim()
            }

            Item {
                Layout.fillWidth: true
            }

            QQC2.Label {
                text: page.selectionCount > 1
                    ? qsTr("%1 of %n alert(s) selected", "", view.count).arg(page.selectionCount)
                    : alertsModel.count >= page.limit
                        ? qsTr("Latest %n alert(s)", "", view.count)
                        : qsTr("%n alert(s)", "", view.count)
                opacity: 0.7
                rightPadding: Kirigami.Units.largeSpacing
            }

            Repeater {
                model: [
                    { value: -1, text: qsTr("All"), tip: qsTr("Every alert") },
                    { value: 0, text: qsTr("Errors"), tip: qsTr("Errors only") },
                    { value: 1, text: qsTr("Warnings"), tip: qsTr("Warnings only") },
                    { value: 2, text: qsTr("Information"), tip: qsTr("Informational alerts only") }
                ]
                delegate: QQC2.ToolButton {
                    required property var modelData
                    text: modelData.text
                    checkable: true
                    autoExclusive: true
                    checked: page.typeFilter === modelData.value
                    onClicked: page.typeFilter = modelData.value
                    QQC2.ToolTip.text: modelData.tip
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                }
            }
        }
    }

    // ---- data -----------------------------------------------------------------------

    SentryListModel {
        id: alertsModel
        source: "alerts"
        // the type is filtered by the database, before the limit
        params: JSON.stringify({ text: page.searchText, limit: page.limit,
                                 type: page.typeFilter >= 0 ? page.typeFilter : undefined })
    }

    Connections {
        target: alertsModel
        function onModelReset() {
            page.sync()
        }
    }

    /// Rows of the list: flat copies of the alerts (the list keeps its
    /// delegates, scroll position and selection across refreshes).
    ListModel {
        id: view
    }

    readonly property var typeInfo: [
        { text: qsTr("Error"), icon: "dialog-error", wire: "ERROR" },
        { text: qsTr("Warning"), icon: "dialog-warning", wire: "WARNING" },
        { text: qsTr("Information"), icon: "dialog-information", wire: "INFO" }
    ]
    readonly property var priorityText: [qsTr("Low"), qsTr("Medium"), qsTr("High")]
    readonly property var priorityWire: ["LOW", "MEDIUM", "HIGH"]
    readonly property var whatInfo: [
        { text: qsTr("General"), wire: "GENERIC" },
        { text: qsTr("Process monitor"), wire: "PROC MONITOR" },
        { text: qsTr("Firewall"), wire: "FIREWALL" },
        { text: qsTr("Connection"), wire: "CONNECTION" },
        { text: qsTr("Rule"), wire: "RULE" },
        { text: qsTr("Netlink"), wire: "NETLINK" },
        { text: qsTr("Kernel event"), wire: "KERNEL EVENT" }
    ]

    function typeOf(t) {
        return page.typeInfo[t] || page.typeInfo[2]
    }

    function typeColor(t) {
        switch (t) {
        case 0: return Kirigami.Theme.negativeTextColor
        case 1: return Kirigami.Theme.neutralTextColor
        default: return Kirigami.Theme.textColor
        }
    }

    function whatOf(w) {
        return page.whatInfo[w] || page.whatInfo[0]
    }

    function nodeLabel(addr) {
        const name = page._nodeNames[addr]
        return name && name !== addr ? qsTr("%1 (%2)").arg(name).arg(addr) : addr
    }

    /// The body without the "node: <addr>" header the core adds for remote
    /// nodes (the node is shown on its own).
    function bodyText(row) {
        const body = row.body || ""
        const header = "node: " + row.node + "\n\n"
        return body.startsWith(header) ? body.substring(header.length) : body
    }

    /// "HH:mm:ss" today, "yyyy-MM-dd HH:mm" before.
    function shortTime(time) {
        const today = Qt.formatDate(new Date(), "yyyy-MM-dd")
        return time.startsWith(today) ? time.substring(11) : time.substring(0, 16)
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

    /// The row of the list for this model row.
    function itemOf(r) {
        const lines = page.bodyText(r).split("\n").map(l => l.trim()).filter(l => l.length > 0)
        return {
            key: String(r.id),
            time: r.time || "",
            node: r.node || "",
            type: Number(r.type) || 0,
            priority: Number(r.priority) || 0,
            what: Number(r.what) || 0,
            headline: lines.length > 0 ? lines[0] : page.whatOf(Number(r.what) || 0).text,
            more: lines.slice(1).join("  "),
            sig: JSON.stringify(r)
        }
    }

    /// Merges the model's rows into the list by id: alerts that are gone
    /// are removed, new ones inserted where they belong (usually at the
    /// top) and changed ones updated. The list then keeps the rows a
    /// reader looks at in place, and the current row stays on its alert.
    function sync() {
        const rows = page.rowsOf(alertsModel)
        const names = {}
        for (const n of Api.query("nodes")) {
            names[n.addr] = n.name || ""
        }
        page._nodeNames = names
        const map = {}
        const nodes = {}
        const items = rows.map(r => {
            const item = page.itemOf(r)
            map[item.key] = r
            nodes[item.node] = true
            return item
        })
        for (let i = view.count - 1; i >= 0; i--) {
            if (map[view.get(i).key] === undefined) {
                view.remove(i)
            }
        }
        // Both are newest first: what is left of the list comes in the
        // same order in `items`.
        let j = 0
        for (const item of items) {
            if (j < view.count && view.get(j).key === item.key) {
                if (view.get(j).sig !== item.sig) {
                    view.set(j, item)
                }
            } else if (j === view.count) {
                view.append(item)
            } else {
                view.insert(j, item)
            }
            j++
        }
        if (view.count !== items.length) {
            // not in the same order after all
            view.clear()
            view.append(items)
        }
        page._rows = map
        const nodeList = Object.keys(nodes)
        page.showNodes = nodeList.length > 1 || (nodeList.length === 1 && !nodeList[0].startsWith("unix"))
        const kept = Object.keys(page.selection).filter(k => map[k] !== undefined)
        if (kept.length !== page.selectionCount) {
            page.setSelection(kept)
        }
        const current = page.indexOfKey(page.currentKey)
        if (current >= 0) {
            list.currentIndex = current
        } else if (page.currentKey.length > 0) {
            // its alert is gone: the row now there
            page.setCurrent(Math.min(list.currentIndex, view.count - 1))
        }
        if (details.opened && !map[String(details.row.id)]) {
            details.close()
        }
        if (page.selftest && page.selectionCount === 0 && view.count > 1) {
            // shows the selected rows' colors, and the menu
            page.selectOnly(0)
            page.selectRange(0, Math.min(2, view.count - 1))
            Qt.callLater(() => {
                if (list.currentItem) {
                    page.openMenu(list.currentIndex, list.currentItem, list.width / 2, list.currentItem.height / 2)
                }
            })
        }
    }

    /// The index of the alert with this key in the list, or -1.
    function indexOfKey(key) {
        if (key.length > 0) {
            for (let i = 0; i < view.count; i++) {
                if (view.get(i).key === key) {
                    return i
                }
            }
        }
        return -1
    }

    function keyAt(i) {
        return i >= 0 && i < view.count ? view.get(i).key : ""
    }

    function setCurrent(i) {
        list.currentIndex = i
        page.currentKey = page.keyAt(i)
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
        page.setCurrent(i)
        page.anchorKey = page.keyAt(i)
        page.setSelection(i >= 0 && i < view.count ? [view.get(i).key] : [])
    }

    function selectRange(from, to) {
        const keys = []
        for (let i = Math.min(from, to); i <= Math.max(from, to); i++) {
            keys.push(view.get(i).key)
        }
        page.setCurrent(to)
        page.setSelection(keys)
    }

    function toggleSelected(i) {
        const key = view.get(i).key
        const keys = Object.keys(page.selection).filter(k => k !== key)
        if (page.selection[key] !== true) {
            keys.push(key)
        }
        page.setCurrent(i)
        page.anchorKey = key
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
        } else if ((modifiers & Qt.ShiftModifier) && page.indexOfKey(page.anchorKey) >= 0) {
            page.selectRange(page.indexOfKey(page.anchorKey), i)
        } else {
            page.selectOnly(i)
        }
    }

    /// The selected alerts, in list order.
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
        const step = Math.max(1, Math.floor(list.height / Math.max(1, list.currentItem ? list.currentItem.height : 1)) - 1)
        let next = -1
        switch (event.key) {
        case Qt.Key_Up: next = Math.max(0, cur - 1); break
        case Qt.Key_Down: next = Math.min(n - 1, cur + 1); break
        case Qt.Key_PageUp: next = Math.max(0, cur - step); break
        case Qt.Key_PageDown: next = Math.min(n - 1, cur + step); break
        case Qt.Key_Home: next = 0; break
        case Qt.Key_End: next = n - 1; break
        case Qt.Key_A:
            if (ctrl) {
                page.selectAll()
                event.accepted = true
            }
            return
        case Qt.Key_C:
            if (ctrl && page.selectionCount > 0) {
                page.copyRows(page.selectedRows())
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
                page.showDetails(page._rows[view.get(cur).key])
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
            let anchor = page.indexOfKey(page.anchorKey)
            if (anchor < 0) {
                anchor = Math.max(0, cur)
                page.anchorKey = page.keyAt(anchor)
            }
            page.selectRange(anchor, next)
        } else if (ctrl) {
            page.setCurrent(next)
        } else {
            page.selectOnly(next)
        }
        list.positionViewAtIndex(next, ListView.Contain)
    }

    function openMenu(i, item, x, y) {
        if (page.selection[view.get(i).key] !== true) {
            page.selectOnly(i)
        } else {
            page.setCurrent(i)
        }
        alertMenu.rows = page.selectedRows()
        alertMenu.popup(item, x, y)
    }

    // ---- actions ----------------------------------------------------------------------

    /// One line per alert: time, node, type, source, text (upstream's
    /// clipboard export, without its extra empty column).
    function lineOf(row) {
        return [row.time, row.node, page.typeOf(row.type).wire, page.whatOf(row.what).wire,
                page.bodyText(row).replace(/\s*\n+\s*/g, " ").trim()].join(",")
    }

    function copyRows(rows) {
        if (rows.length === 0) {
            return
        }
        clipboard.text = rows.map(r => page.lineOf(r)).join("\n") + "\n"
        clipboard.selectAll()
        clipboard.copy()
        clipboard.text = ""
        applicationWindow().showPassiveNotification(qsTr("%n alert(s) copied to the clipboard", "", rows.length))
    }

    /// Every alert of the list, in list order.
    function listedRows() {
        const rows = []
        for (let i = 0; i < view.count; i++) {
            const r = page._rows[view.get(i).key]
            if (r) {
                rows.push(r)
            }
        }
        return rows
    }

    /// Asks for a file, then saves the alerts there as CSV (alerts.export).
    function exportRows(rows) {
        if (rows.length === 0) {
            return
        }
        exportDialog.ids = rows.map(r => r.id)
        exportDialog.selectedFile = exportDialog.currentFolder + "/sentry-alerts-"
            + Qt.formatDateTime(new Date(), "yyyyMMdd-HHmm") + ".csv"
        exportDialog.open()
    }

    function exportTo(path, ids) {
        Api.request("alerts.export", { path: path, ids: ids }, (ok, result) => {
            if (ok) {
                applicationWindow().showPassiveNotification(
                    qsTr("%n alert(s) exported to %1", "", result.exported).arg(path), "long")
            }
        }, page)
    }

    function confirmDelete(rows) {
        if (rows.length === 0) {
            return
        }
        deleteDialog.rows = rows
        deleteDialog.open()
    }

    function deleteRows(rows) {
        if (Api.call("alerts.delete", { ids: rows.map(r => r.id) }) !== undefined) {
            applicationWindow().showPassiveNotification(qsTr("%n alert(s) deleted", "", rows.length))
        }
    }

    function deleteAll() {
        if (Api.call("alerts.clear") !== undefined) {
            page.setSelection([])
            applicationWindow().showPassiveNotification(qsTr("All alerts deleted"))
        }
    }

    function showDetails(row) {
        if (!row) {
            return
        }
        details.row = row
        details.open()
    }

    // ---- view -------------------------------------------------------------------------

    ListView {
        id: list

        model: view
        currentIndex: -1
        reuseItems: false
        Accessible.name: qsTr("Alerts")

        Keys.onPressed: event => page.handleKey(event)

        delegate: Item {
            id: d

            required property int index
            required property string key
            required property string time
            required property string node
            required property int type
            required property int priority
            required property int what
            required property string headline
            required property string more

            readonly property bool selected: page.selection[key] === true
            readonly property bool isCurrent: ListView.isCurrentItem

            width: ListView.view.width
            implicitHeight: content.implicitHeight + Kirigami.Units.largeSpacing * 2

            Accessible.role: Accessible.ListItem
            Accessible.name: qsTr("%1: %2").arg(page.typeOf(type).text).arg(headline)
            Accessible.description: more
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
                        page.showDetails(page._rows[d.key])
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

                Kirigami.Icon {
                    Layout.alignment: Qt.AlignTop
                    source: page.typeOf(d.type).icon
                    implicitWidth: Kirigami.Units.iconSizes.medium
                    implicitHeight: Kirigami.Units.iconSizes.medium
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.Label {
                            Layout.fillWidth: true
                            Layout.maximumWidth: Math.ceil(implicitWidth)
                            text: d.headline
                            font.weight: Font.DemiBold
                            elide: Text.ElideRight
                            maximumLineCount: 1
                        }
                        Badge {
                            visible: d.priority === 2
                            text: qsTr("High priority")
                            color: Kirigami.Theme.negativeTextColor
                        }
                        Item {
                            Layout.fillWidth: true
                        }
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        visible: d.more.length > 0
                        text: d.more
                        elide: Text.ElideRight
                        maximumLineCount: 1
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.Label {
                            text: page.typeOf(d.type).text
                            color: page.typeColor(d.type)
                            font: Kirigami.Theme.smallFont
                        }
                        QQC2.Label {
                            Layout.fillWidth: true
                            text: "· " + (page.showNodes
                                ? qsTr("%1 · %2").arg(page.whatOf(d.what).text).arg(page.nodeLabel(d.node))
                                : page.whatOf(d.what).text)
                            // secondary text, readable on the selection too
                            opacity: d.selected ? 0.9 : 0.7
                            font: Kirigami.Theme.smallFont
                            elide: Text.ElideRight
                        }
                    }
                }

                QQC2.Label {
                    Layout.alignment: Qt.AlignTop
                    text: page.shortTime(d.time)
                    opacity: d.selected ? 0.9 : 0.7
                    QQC2.ToolTip.text: d.time
                    QQC2.ToolTip.visible: timeHover.hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    HoverHandler {
                        id: timeHover
                    }
                }

                QQC2.ToolButton {
                    id: menuButton
                    Layout.alignment: Qt.AlignTop
                    focusPolicy: Qt.NoFocus
                    icon.name: "overflow-menu"
                    text: qsTr("Actions")
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: text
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
            visible: list.count === 0 && !alertsModel.loading
            icon.name: page.filtered ? "edit-find" : "data-information"
            text: page.filtered ? qsTr("No matching alerts") : qsTr("No alerts")
            explanation: page.searchText.length > 0
                ? qsTr("No alert mentions “%1”.").arg(page.searchText)
                : page.filtered ? qsTr("No alert of this type.")
                    : qsTr("Daemons report problems here, for example a firewall that cannot be configured or a monitoring module that failed to load.")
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
            color: Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.negativeTextColor, 0.15)
        }
    }

    // ---- menus and dialogs ------------------------------------------------------------

    QQC2.Menu {
        id: alertMenu

        property var rows: []

        QQC2.MenuItem {
            text: qsTr("View Details…")
            icon.name: "documentinfo"
            enabled: alertMenu.rows.length === 1
            onTriggered: page.showDetails(alertMenu.rows[0])
        }
        QQC2.MenuItem {
            text: alertMenu.rows.length > 1 ? qsTr("Copy %n Alerts", "", alertMenu.rows.length) : qsTr("Copy")
            icon.name: "edit-copy"
            onTriggered: page.copyRows(alertMenu.rows)
        }
        QQC2.MenuItem {
            text: alertMenu.rows.length > 1 ? qsTr("Export %n Alerts…", "", alertMenu.rows.length) : qsTr("Export…")
            icon.name: "document-export"
            onTriggered: page.exportRows(alertMenu.rows)
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: qsTr("Select All")
            icon.name: "edit-select-all"
            onTriggered: page.selectAll()
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: alertMenu.rows.length > 1 ? qsTr("Delete %n Alerts…", "", alertMenu.rows.length) : qsTr("Delete…")
            icon.name: "edit-delete"
            onTriggered: page.confirmDelete(alertMenu.rows)
        }
    }

    Kirigami.Dialog {
        id: details

        property var row: ({})
        readonly property int type: Number(row.type) || 0
        readonly property string body: row.node !== undefined ? page.bodyText(row) : ""
        readonly property bool structured: /^\s*[\[{]/.test(body)

        title: qsTr("Alert Details")
        preferredWidth: Kirigami.Units.gridUnit * 32
        padding: Kirigami.Units.largeSpacing
        standardButtons: Kirigami.Dialog.NoButton
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Copy")
                icon.name: "edit-copy"
                onTriggered: page.copyRows([details.row])
            },
            Kirigami.Action {
                text: qsTr("Delete…")
                icon.name: "edit-delete"
                onTriggered: page.confirmDelete([details.row])
            },
            Kirigami.Action {
                text: qsTr("Close")
                icon.name: "dialog-close"
                onTriggered: details.close()
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            RowLayout {
                Layout.fillWidth: true
                spacing: Kirigami.Units.largeSpacing

                Kirigami.Icon {
                    source: page.typeOf(details.type).icon
                    implicitWidth: Kirigami.Units.iconSizes.medium
                    implicitHeight: Kirigami.Units.iconSizes.medium
                }
                Kirigami.Heading {
                    Layout.fillWidth: true
                    level: 3
                    text: page.typeOf(details.type).text
                    color: page.typeColor(details.type)
                }
            }

            Kirigami.FormLayout {
                Layout.fillWidth: true

                QQC2.Label {
                    Kirigami.FormData.label: qsTr("Time:")
                    text: details.row.time || ""
                }
                QQC2.Label {
                    Kirigami.FormData.label: qsTr("Node:")
                    text: page.nodeLabel(details.row.node || "")
                    elide: Text.ElideRight
                    Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                }
                QQC2.Label {
                    Kirigami.FormData.label: qsTr("Source:")
                    text: page.whatOf(Number(details.row.what) || 0).text
                }
                QQC2.Label {
                    Kirigami.FormData.label: qsTr("Priority:")
                    text: page.priorityText[Number(details.row.priority) || 0] || ""
                    color: Number(details.row.priority) === 2 ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
                }
            }

            Kirigami.Separator {
                Layout.fillWidth: true
            }

            Kirigami.SelectableLabel {
                Layout.fillWidth: true
                text: details.body.length > 0 ? details.body : qsTr("(no message)")
                wrapMode: Text.Wrap
                font: details.structured ? Kirigami.Theme.fixedWidthFont : Kirigami.Theme.defaultFont
                Accessible.name: qsTr("Message")
            }
        }
    }

    Kirigami.PromptDialog {
        id: deleteDialog

        property var rows: []

        title: rows.length > 1 ? qsTr("Delete %n Alerts?", "", rows.length) : qsTr("Delete Alert?")
        subtitle: qsTr("Deleted alerts cannot be recovered.")
        preferredWidth: Kirigami.Units.gridUnit * 22
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Delete")
                icon.name: "edit-delete"
                onTriggered: {
                    page.deleteRows(deleteDialog.rows)
                    deleteDialog.close()
                    details.close()
                }
            }
        ]
    }

    Kirigami.PromptDialog {
        id: clearDialog

        title: qsTr("Delete All Alerts?")
        subtitle: page.filtered
            ? qsTr("Every stored alert is deleted, not only those shown. This cannot be undone.")
            : qsTr("Every stored alert is deleted. This cannot be undone.")
        preferredWidth: Kirigami.Units.gridUnit * 22
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Delete All")
                icon.name: "edit-clear-all"
                onTriggered: {
                    page.deleteAll()
                    clearDialog.close()
                }
            }
        ]
    }

    QtDialogs.FileDialog {
        id: exportDialog

        /// The alerts to save.
        property var ids: []

        title: qsTr("Export Alerts")
        fileMode: QtDialogs.FileDialog.SaveFile
        defaultSuffix: "csv"
        nameFilters: [qsTr("CSV files (*.csv)"), qsTr("All files (*)")]
        currentFolder: StandardPaths.writableLocation(StandardPaths.DocumentsLocation)
        onAccepted: page.exportTo(decodeURIComponent(selectedFile.toString().replace(/^file:\/\//, "")), ids)
    }

    // copies text to the clipboard
    TextEdit {
        id: clipboard
        visible: false
    }

    Component.onCompleted: {
        page.sync()
        list.forceActiveFocus()
    }
}
