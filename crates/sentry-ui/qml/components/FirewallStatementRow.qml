import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

// One statement of a system firewall rule, in FirewallRuleDialog: what it
// matches (type), its option (protocol, family, key...), operator and value.
// The encoding is FirewallStatements'. A statement the editor cannot
// represent (`raw`) is shown read-only and kept as it is; one it can
// represent is kept as it is too until it is edited (`original`).
ColumnLayout {
    id: row

    /// The statement types and their encoding (FirewallStatements).
    required property var catalogue

    /// Initial state, set by the dialog.
    property string initType: ""
    property string initOpts: ""
    property string initOp: "=="
    property string initValue: ""
    property var raw: null
    /// The statement as it was loaded, when the editor can represent it
    /// (null for a new one). It is what is saved while the row shows what
    /// it was loaded as: encoding is not neutral (a log prefix loses its
    /// spaces, an unknown log level becomes "warn", states and interfaces
    /// change places...), and a rule saved for another change, its
    /// description for instance, must keep its statements.
    property var original: null
    /// The type cannot change (e.g. "allow a service").
    property bool fixedType: false
    property bool removable: true
    /// Show the error even if the value was not edited yet.
    property bool showErrors: false

    /// Something was edited.
    signal edited
    signal removeRequested
    /// A service was picked: its text can describe the rule.
    signal serviceChosen(string text)
    signal accepted

    property string type: initType
    property string opts: initOpts
    property string op: initOp
    property bool touched: false

    readonly property var spec: row.catalogue.specOf(row.type)
    /// Nothing differs from what `original` was loaded as (also after an
    /// edit taken back).
    readonly property bool asLoaded: row.original !== null && row.type === row.initType && row.opts === row.initOpts
        && row.op === row.initOp && valueField.text === row.initValue
    readonly property var result: {
        if (row.raw) {
            return { statement: row.raw, nft: row.catalogue.describe(row.raw) }
        }
        const encoded = row.catalogue.encode(row.type, row.opts, row.op, valueField.text)
        if (row.asLoaded) {
            // no error either: the node has this statement
            return { statement: row.original, nft: row.catalogue.describe(row.original), service: encoded.service || "" }
        }
        return encoded
    }
    /// The encoded Statement, or null when invalid.
    readonly property var statement: result.statement || null
    readonly property string error: result.error || ""
    /// nft-like text, for the preview.
    readonly property string nft: result.nft || ""
    /// The service the port value names ("ssh/22 (tcp)"), if any.
    readonly property string serviceText: result.service || ""
    readonly property bool hasSuggestions: row.catalogue.hasSuggestions(row.type, row.opts)
    readonly property bool ports: row.type === "dport" || row.type === "sport"
    /// The suggestion menu's items, computed when it opens (ports: the
    /// services matching the text typed).
    property var menuSuggestions: []
    readonly property bool multi: row.spec !== null && row.spec.multi !== undefined
    /// What OpenSnitch daemons would do differently (non blocking).
    readonly property string warning: row.raw ? "" : row.catalogue.compatibility(row.type, row.op, valueField.text)

    function openSuggestions() {
        row.menuSuggestions = row.catalogue.suggestionsFor(row.type, row.opts, valueField.text)
        suggestMenu.popup(suggestButton, 0, suggestButton.height)
    }

    function focusField() {
        if (valueField.visible) {
            valueField.forceActiveFocus()
        } else if (typeBox.visible && typeBox.enabled) {
            typeBox.forceActiveFocus()
        }
    }

    function setType(key) {
        if (key === row.type) {
            return
        }
        const s = row.catalogue.specOf(key)
        row.type = key
        // the text is kept; so is the option when the new type has it
        if (s && s.opts) {
            if (!s.opts.some(o => o.value === row.opts)) {
                row.opts = s.def
            }
        } else {
            row.opts = ""
        }
        if (s && !s.op) {
            row.op = "=="
        }
        row.edited()
    }

    function pick(item) {
        if (row.multi) {
            // toggles the value in the comma separated list
            const list = valueField.text.replace(/\s+/g, "").split(",").filter(x => x.length > 0)
            const i = list.indexOf(item.value)
            if (i >= 0) {
                list.splice(i, 1)
            } else {
                list.push(item.value)
            }
            valueField.text = list.join(",")
        } else {
            valueField.text = item.value
            // a service sets the protocol (upstream's auto-protocol)
            if (item.proto) {
                row.opts = item.proto
                row.serviceChosen(item.text)
            }
        }
        row.touched = true
        row.edited()
    }

    spacing: Kirigami.Units.smallSpacing

    RowLayout {
        Layout.fillWidth: true
        spacing: Kirigami.Units.smallSpacing
        visible: row.raw === null

        QQC2.ComboBox {
            id: typeBox
            visible: !row.fixedType
            Layout.preferredWidth: Kirigami.Units.gridUnit * 11
            model: row.catalogue.types
            textRole: "label"
            valueRole: "key"
            currentIndex: row.catalogue.types.findIndex(t => t.key === row.type)
            displayText: currentIndex < 0 ? qsTr("Choose…") : currentText
            onActivated: row.setType(currentValue)
            Accessible.name: qsTr("Statement")
        }

        PlainLabel {
            visible: row.fixedType
            text: row.spec ? qsTr("%1:").arg(row.spec.label) : ""
        }

        QQC2.ComboBox {
            id: optsBox
            visible: row.spec !== null && row.spec.opts !== undefined
            Layout.preferredWidth: Kirigami.Units.gridUnit * 7
            model: row.spec && row.spec.opts ? row.spec.opts : []
            textRole: "text"
            valueRole: "value"
            currentIndex: row.spec && row.spec.opts ? row.spec.opts.findIndex(o => o.value === row.opts) : -1
            onActivated: {
                row.opts = currentValue
                row.edited()
            }
            Accessible.name: row.type === "log" ? qsTr("Log level")
                : row.type === "dport" || row.type === "sport" ? qsTr("Protocol")
                : row.type === "daddr" || row.type === "saddr" ? qsTr("Address family")
                : qsTr("Option")
        }
        // keeps the columns of the rows aligned
        Item {
            visible: !row.fixedType && (row.spec === null || row.spec.opts === undefined)
            Layout.preferredWidth: optsBox.Layout.preferredWidth
        }

        QQC2.ComboBox {
            id: opBox
            visible: row.spec !== null && row.spec.op === true && !row.fixedType
            Layout.preferredWidth: Kirigami.Units.gridUnit * 3.5
            model: row.catalogue.operators
            textRole: "text"
            valueRole: "value"
            currentIndex: Math.max(0, row.catalogue.operators.findIndex(o => o.value === row.op))
            onActivated: {
                row.op = currentValue
                row.edited()
            }
            Accessible.name: qsTr("Operator")
            Accessible.description: row.catalogue.operators[currentIndex] ? row.catalogue.operators[currentIndex].name : ""
            QQC2.ToolTip.text: row.catalogue.operators[currentIndex] ? row.catalogue.operators[currentIndex].name : ""
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        }
        Item {
            visible: !row.fixedType && (row.spec === null || row.spec.op !== true)
            Layout.preferredWidth: opBox.Layout.preferredWidth
        }

        QQC2.TextField {
            id: valueField
            visible: row.spec === null || row.spec.novalue !== true
            enabled: row.spec !== null
            Layout.fillWidth: true
            // not the text's width: long values must not widen the dialog
            Layout.preferredWidth: Kirigami.Units.gridUnit * 8
            Layout.minimumWidth: Kirigami.Units.gridUnit * 5
            text: row.initValue
            placeholderText: row.spec && row.spec.placeholder ? row.spec.placeholder : ""
            Accessible.name: row.spec ? row.spec.label : qsTr("Value")
            onTextEdited: {
                row.touched = true
                row.edited()
            }
            onAccepted: row.accepted()
            // long values show from their start
            Component.onCompleted: cursorPosition = 0
            QQC2.ToolTip.text: row.spec && row.spec.hint ? row.spec.hint : ""
            QQC2.ToolTip.visible: hovered && QQC2.ToolTip.text.length > 0
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        }

        PlainLabel {
            visible: row.spec !== null && row.spec.novalue === true
            Layout.fillWidth: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 8
            text: qsTr("Matching packets are not tracked by conntrack.")
            opacity: 0.7
            elide: Text.ElideRight
        }

        QQC2.ToolButton {
            id: suggestButton
            visible: row.hasSuggestions && (row.spec === null || row.spec.novalue !== true)
            icon.name: "view-list-details"
            text: row.multi ? qsTr("Choose values") : row.ports ? qsTr("Choose a service") : qsTr("Choose a value")
            display: QQC2.AbstractButton.IconOnly
            onClicked: row.openSuggestions()
            QQC2.ToolTip.text: row.ports ? qsTr("Choose a service (type part of its name first to find others)") : text
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        }
        Item {
            visible: !suggestButton.visible
            Layout.preferredWidth: suggestButton.implicitWidth
        }

        QQC2.ToolButton {
            visible: row.removable
            icon.name: "list-remove"
            text: qsTr("Remove the statement")
            display: QQC2.AbstractButton.IconOnly
            onClicked: row.removeRequested()
            QQC2.ToolTip.text: text
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        }
    }

    // a statement the editor cannot edit
    RowLayout {
        Layout.fillWidth: true
        spacing: Kirigami.Units.smallSpacing
        visible: row.raw !== null

        Kirigami.Icon {
            source: "documentinfo"
            implicitWidth: Kirigami.Units.iconSizes.small
            implicitHeight: Kirigami.Units.iconSizes.small
        }
        PlainLabel {
            Layout.fillWidth: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 10
            text: qsTr("%1 (kept as it is: this editor cannot change it)").arg(row.nft)
            wrapMode: Text.Wrap
        }
        QQC2.ToolButton {
            visible: row.removable
            icon.name: "list-remove"
            text: qsTr("Remove the statement")
            display: QQC2.AbstractButton.IconOnly
            onClicked: row.removeRequested()
            QQC2.ToolTip.text: text
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        }
    }

    PlainLabel {
        Layout.fillWidth: true
        Layout.preferredWidth: Kirigami.Units.gridUnit * 10
        Layout.leftMargin: row.raw === null && typeBox.visible ? typeBox.width + Kirigami.Units.smallSpacing : 0
        visible: row.error.length > 0 && (row.touched || row.showErrors)
        text: row.error
        color: Kirigami.Theme.negativeTextColor
        wrapMode: Text.Wrap
        font: Kirigami.Theme.smallFont
    }

    PlainLabel {
        Layout.fillWidth: true
        Layout.preferredWidth: Kirigami.Units.gridUnit * 10
        Layout.leftMargin: typeBox.visible ? typeBox.width + Kirigami.Units.smallSpacing : 0
        visible: row.warning.length > 0
        text: row.warning
        color: Kirigami.Theme.neutralTextColor
        wrapMode: Text.Wrap
        font: Kirigami.Theme.smallFont
    }

    QQC2.Menu {
        id: suggestMenu
        Instantiator {
            model: row.menuSuggestions
            delegate: QQC2.MenuItem {
                required property var modelData
                text: Format.plain(modelData.text)
                checkable: row.multi
                checked: row.multi && valueField.text.replace(/\s+/g, "").split(",").includes(modelData.value)
                onTriggered: row.pick(modelData)
            }
            onObjectAdded: (index, object) => suggestMenu.insertItem(index, object)
            onObjectRemoved: (index, object) => suggestMenu.removeItem(object)
        }
    }
}
