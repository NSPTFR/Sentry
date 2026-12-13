import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

// One condition of the rule editor (RuleEditorDialog): what it matches, its
// value, and the "regular expression" / "case-sensitive" toggles.
//
// `spec` describes the kind of condition (see RuleEditorDialog.kinds); a
// null spec shows an operator the editor cannot edit (unknown operand, nested
// list...): it is kept exactly as loaded. A loaded condition that the user
// does not touch is also sent back unchanged, so editing a rule round-trips
// every field.
ColumnLayout {
    id: row

    /// Kind of condition, or null for an operator kept as is (read-only).
    required property var spec
    /// The operator loaded from the rule, null for a new condition.
    property var original: null
    /// Show errors of untouched fields too (after a save attempt).
    property bool showErrors: false
    /// Values offered besides the kind's own presets (e.g. this host's
    /// users or interfaces, for a local node).
    property var extraPresets: []
    /// The node is this host: directories of lists must exist here.
    property bool checkDirs: false

    signal removeRequested()
    /// Enter was pressed in a field.
    signal accepted()
    /// A "lists" condition wants a directory: call setText() with it.
    signal browseRequested()

    /// The user changed something: the operator is rebuilt from the inputs.
    property bool dirty: false
    property string text: ""
    property string envName: ""
    property bool regexp: false
    property bool sensitive: false

    /// {op, error}: the operator to save, or why it is invalid.
    readonly property var result: compute()
    readonly property string error: result.error
    readonly property bool errorVisible: error.length > 0 && (dirty || showErrors)

    readonly property var presets: spec === null ? [] : row.extraPresets.concat((spec.presets || [])
        .filter(p => !row.extraPresets.includes(p)))
    readonly property bool hasPresets: presets.length > 0
    readonly property bool isDir: spec !== null && spec.check === "dir"
    readonly property bool isEnv: spec !== null && spec.check === "env"

    readonly property var aliases: ["LAN", "MULTICAST"]
    /// Regular expressions for the LAN and MULTICAST source aliases (a
    /// source alias is written as the regular expression of its networks);
    /// they stay byte for byte as they are: rules already written hold them.
    /// Plain literals (every backslash doubled), not String.raw`...`:
    /// with Qt 6.10 the tagged templates of this binding failed for some
    /// rows ("TypeError: Value is undefined and could not be converted to
    /// an object": the row then shows no value) and crashed once, in
    /// QV4::Value::toObject.
    readonly property var aliasRegexps: ({
        LAN: "^(127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|169\\.254\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.1[6-9]\\.\\d+\\.\\d+|172\\.2[0-9]\\.\\d+\\.\\d+|172\\.3[0-1]+\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|::1|f[cde].*::.*)$",
        MULTICAST: "^(2[32][23459]\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})$"
    })
    readonly property string regexpHint: qsTr("This looks like a regular expression: turn on “.*” to use one.")
    readonly property string hostAddressError:
        qsTr("This is an address or a network, not a host name: use a “Destination IP or network” condition.")

    spacing: Kirigami.Units.smallSpacing
    Layout.fillWidth: true

    function setText(t) {
        row.text = t
        row.dirty = true
        row.showText()
    }

    /// Puts row.text into the field.
    function showText() {
        textField.text = row.text
    }

    /// The presets menu's items, filled when it opens (the presets of a
    /// local node come and go with the node chosen).
    property var menuPresets: []
    function openPresets() {
        row.menuPresets = row.presets
        presetMenu.popup(presetButton, 0, presetButton.height)
    }

    function focusField() {
        if (row.isEnv) {
            envField.forceActiveFocus()
        } else if (row.spec) {
            textField.forceActiveFocus()
        } else {
            removeButton.forceActiveFocus()
        }
    }

    // ---- operator <-> inputs ------------------------------------------------

    function escapeRegexp(s) {
        return s.replace(/[\\^$.|?*+()[\]{}]/g, "\\$&")
    }

    /// "a, b" -> "^(a|b)$" (values escaped), as upstream's comma lists.
    function commaToRegexp(parts) {
        return "^(" + parts.map(p => row.escapeRegexp(p)).join("|") + ")$"
    }

    /// The comma list a loaded regexp was made from, when rebuilding it gives
    /// the very same regexp; "" otherwise (then the regexp is shown as is).
    function regexpToComma(data) {
        const m = /^\^\((.*)\)\$$/.exec(data)
        if (!m) {
            return ""
        }
        const parts = m[1].split("|").map(p => p.replace(/\\(.)/g, "$1"))
        if (parts.some(p => p.length === 0 || p.includes(",") || /^\s|\s$/.test(p)
                || row.checkValue(p, true).length > 0)) {
            return ""
        }
        return row.commaToRegexp(parts) === data ? parts.join(", ") : ""
    }

    function load() {
        const op = row.original
        if (!row.spec || !op) {
            return
        }
        let text = op.data || ""
        let regexp = op.type === "regexp"
        const alias = Object.keys(row.aliasRegexps).find(k => row.aliasRegexps[k] === text)
        if (regexp && row.spec.check === "addr" && alias) {
            text = alias
            regexp = false
        } else if (regexp && row.spec.comma) {
            const list = row.regexpToComma(text)
            if (list.length > 0) {
                text = list
                regexp = false
            }
        }
        if (row.spec.upper) {
            text = text.toUpperCase()
        }
        row.text = text
        row.regexp = regexp
        row.sensitive = op.sensitive === true
        if (row.isEnv) {
            row.envName = op.operand.substring("process.env.".length)
        }
    }

    /// Error of an operator by the core's rules (RE2 regexps, networks,
    /// ranges), "" when valid.
    function check(op) {
        const r = Api.call("rules.validate", {
            rule: { name: "check", action: "allow", duration: "always", operator: op }
        })
        return r && !r.valid ? r.error : ""
    }

    function isIp(s) {
        return !s.includes("/") && !/^[A-Z_]+$/.test(s)
            && row.check({ type: "network", operand: "dest.network", data: s, sensitive: false, list: [] }) === ""
    }

    function isCidr(s) {
        const i = s.indexOf("/")
        if (i < 0) {
            return false
        }
        const ip = s.substring(0, i), bits = s.substring(i + 1)
        if (!row.isIp(ip) || !/^\d{1,3}$/.test(bits)) {
            return false
        }
        return Number(bits) <= (ip.includes(":") ? 128 : 32)
    }

    function isAddress(s) {
        return row.isIp(s) || row.isCidr(s)
    }

    /// Error of a loaded condition the daemons accept but that can never
    /// match, "" otherwise: a host that is an address (the host of a
    /// connection is the name it was resolved from, or none, never its
    /// address), as earlier versions of the editor saved.
    function neverMatches(op) {
        return row.spec.check === "host" && op.type === "simple" && row.isAddress((op.data || "").trim())
            ? row.hostAddressError : ""
    }

    function isPort(s) {
        return /^\d{1,5}$/.test(s) && Number(s) <= 65535
    }

    function fail(error) {
        return { op: null, error: error }
    }

    function done(op) {
        return { op: op, error: row.check(op) }
    }

    function compute() {
        const spec = row.spec
        if (!spec) {
            return { op: row.original, error: "" }
        }
        if (!row.dirty && row.original) {
            return { op: row.original, error: row.check(row.original) || row.neverMatches(row.original) }
        }
        const operand = row.isEnv ? "process.env." + row.envName.trim() : spec.operand
        if (row.isEnv) {
            if (row.envName.trim().length === 0) {
                return row.fail(qsTr("Enter the name of the variable."))
            }
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(row.envName.trim())) {
                return row.fail(qsTr("Variable names contain only letters, digits and underscores."))
            }
        }
        const text = row.text.trim()
        if (text.length === 0) {
            return row.fail(spec.emptyError || qsTr("Enter a value."))
        }
        const op = {
            type: "simple",
            operand: operand,
            data: spec.lower ? text.toLowerCase() : text,
            sensitive: spec.sensitive ? row.sensitive : false,
            list: []
        }
        if (spec.check === "dir") {
            op.type = "lists"
            if (!text.startsWith("/")) {
                return row.fail(qsTr("Enter the absolute path of a directory."))
            }
            if (row.checkDirs && Api.call("fs.isDir", { path: text }) !== true) {
                return row.fail(qsTr("This directory does not exist on this computer."))
            }
            return row.done(op)
        }
        if (row.regexp) {
            op.type = "regexp"
            if (spec.check === "addr") {
                op.operand = spec.operand
            }
            return row.done(op)
        }
        // Several values: a regexp matching any of them.
        if (spec.comma && text.includes(",")) {
            const parts = text.split(",").map(p => p.trim())
            if (parts.some(p => p.length === 0)) {
                return row.fail(qsTr("The list has an empty item."))
            }
            for (const p of parts) {
                const e = row.checkValue(p, true)
                if (e.length > 0) {
                    return row.fail(e)
                }
            }
            op.type = "regexp"
            op.data = row.commaToRegexp(parts.map(p => spec.lower ? p.toLowerCase() : p))
            return row.done(op)
        }
        const e = row.checkValue(text, false)
        if (e.length > 0) {
            return row.fail(e)
        }
        switch (spec.check) {
        case "port": {
            const m = /^(\d+)\s*-\s*(\d+)$/.exec(text)
            if (m) {
                op.type = "range"
                op.data = m[1] + "-" + m[2]
            }
            break
        }
        case "uid": {
            // "alice (1000)", as upstream's user list shows users
            const m = /\((\d+)\)$/.exec(text)
            if (m) {
                op.data = m[1]
            }
            break
        }
        case "addr":
            if (row.aliases.includes(text.toUpperCase()) && spec.key === "source.ip") {
                // a source alias: the regular expression of its networks
                op.type = "regexp"
                op.data = row.aliasRegexps[text.toUpperCase()]
            } else if (row.aliases.includes(text.toUpperCase())) {
                op.type = "network"
                op.operand = spec.networkOperand
                op.data = text.toUpperCase()
            } else if (text.includes("/")) {
                op.type = "network"
                op.operand = spec.networkOperand
            }
            break
        }
        return row.done(op)
    }

    /// Error for one value of this kind ("" when valid). `inList`: an item
    /// of a comma list (ranges, networks and aliases are not allowed there).
    function checkValue(v, inList) {
        switch (row.spec.check) {
        case "path":
            if (!v.startsWith("/")) {
                return qsTr("Enter an absolute path, or use a regular expression.")
            }
            // a literal "*" never matches: the user meant a pattern
            return v.includes("*") ? row.regexpHint : ""
        case "int":
            return /^\d+$/.test(v) ? "" : qsTr("Enter a number, or a list like 1234, 5678.")
        case "uid":
            if (/^\d+$/.test(v) || (!inList && /^\S.*\s\((\d+)\)$/.test(v))) {
                return ""
            }
            return qsTr("Enter a numeric user ID, or use a “User name” condition.")
        case "port":
            if (row.isPort(v)) {
                return ""
            }
            if (!inList) {
                const m = /^(\d+)\s*-\s*(\d+)$/.exec(v)
                if (m && row.isPort(m[1]) && row.isPort(m[2])) {
                    return Number(m[1]) <= Number(m[2]) ? "" : qsTr("The first port of a range must be the lowest.")
                }
            }
            return inList
                ? qsTr("“%1” is not a port number.").arg(v)
                : qsTr("Enter a port (0-65535), a range like 1000-2000, or a list like 80, 443.")
        case "addr":
            if (row.isIp(v)) {
                return ""
            }
            if (inList) {
                return qsTr("“%1” is not an IP address. Lists can only hold addresses.").arg(v)
            }
            if (row.aliases.includes(v.toUpperCase()) || row.isCidr(v)) {
                return ""
            }
            if (/^[A-Z_]+$/.test(v)) {
                return qsTr("Unknown network alias. Known aliases: %1.").arg(row.aliases.join(", "))
            }
            return qsTr("Enter an IP address, a network like 192.168.1.0/24, or an alias like LAN.")
        case "word":
            return /\s/.test(v) ? qsTr("Remove the spaces.") : ""
        case "host":
            if (/\s/.test(v)) {
                return qsTr("Remove the spaces.")
            }
            // the host of a connection is a name: an address matches nothing
            if (row.isAddress(v)) {
                return row.hostAddressError
            }
            // host names have none of these: the user meant a pattern
            return /[*?+^$|\\()[\]{}]/.test(v) ? row.regexpHint : ""
        case "proto":
            return /^[A-Za-z0-9]+$/.test(v) ? "" : qsTr("Enter a protocol name like TCP or UDP.")
        case "md5":
            return /^[0-9A-Fa-f]{32}$/.test(v) ? "" : qsTr("An MD5 checksum has 32 hexadecimal digits.")
        case "sha1":
            return /^[0-9A-Fa-f]{40}$/.test(v) ? "" : qsTr("A SHA1 checksum has 40 hexadecimal digits.")
        }
        return ""
    }

    Component.onCompleted: {
        row.load()
        row.showText()
        envField.text = row.envName
    }

    // ---- UI -------------------------------------------------------------------

    PlainLabel {
        Layout.fillWidth: true
        text: row.spec ? row.spec.label : qsTr("Unsupported condition")
        elide: Text.ElideRight
        font.weight: Font.DemiBold
    }

    RowLayout {
        Layout.fillWidth: true
        spacing: Kirigami.Units.smallSpacing

        QQC2.TextField {
            id: envField
            visible: row.isEnv
            Layout.preferredWidth: Kirigami.Units.gridUnit * 8
            placeholderText: qsTr("Name, e.g. LANG")
            font: Kirigami.Theme.fixedWidthFont
            Accessible.name: qsTr("Variable name")
            onTextEdited: {
                row.envName = text
                row.dirty = true
            }
            onAccepted: row.accepted()
        }

        QQC2.TextField {
            id: textField
            visible: row.spec !== null
            Layout.fillWidth: true
            placeholderText: row.spec ? row.spec.placeholder || "" : ""
            font: Kirigami.Theme.fixedWidthFont
            Accessible.name: row.spec ? row.spec.label : ""
            onTextEdited: {
                row.text = text
                row.dirty = true
            }
            onAccepted: row.accepted()
        }

        // The values offered for this kind: a menu beside the field, not an
        // editable combo box. That one completes what is typed with the
        // first value starting like it, and Enter then saves the completed
        // text ("192.168.1.1" became "192.168.1.105", an address of this
        // host): the field must hold what was typed, nothing else.
        QQC2.ToolButton {
            id: presetButton
            visible: row.hasPresets
            icon.name: "view-list-details"
            text: qsTr("Choose a value")
            display: QQC2.AbstractButton.IconOnly
            QQC2.ToolTip.text: text
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onClicked: row.openPresets()
        }
        Item {
            // so the fields of all rows line up
            visible: !presetButton.visible
            Layout.preferredWidth: presetButton.implicitWidth
        }

        // The unsupported operator, shown as is.
        PlainLabel {
            visible: row.spec === null
            Layout.fillWidth: true
            text: row.original ? [row.original.operand, row.original.type, row.original.type === "list"
                ? qsTr("%n condition(s)", "", (row.original.list || []).length)
                : row.original.data].filter(x => x).join(" · ") : ""
            font: Kirigami.Theme.fixedWidthFont
            elide: Text.ElideMiddle
            QQC2.ToolTip.text: qsTr("This condition cannot be edited here. It is saved unchanged.")
            QQC2.ToolTip.visible: unsupportedHover.hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            HoverHandler {
                id: unsupportedHover
            }
        }

        QQC2.ToolButton {
            visible: row.isDir
            // as wide as the two toggles it replaces, so fields line up
            Layout.preferredWidth: regexpToggle.implicitWidth + caseToggle.implicitWidth + parent.spacing
            icon.name: "document-open-folder"
            text: qsTr("Choose a directory…")
            display: QQC2.AbstractButton.IconOnly
            QQC2.ToolTip.text: text
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onClicked: row.browseRequested()
        }

        QQC2.ToolButton {
            id: regexpToggle
            // kept in the layout (transparent) so the toggles of all rows line up
            visible: !row.isDir
            readonly property bool applicable: row.spec !== null && row.spec.regexp === true
            opacity: applicable ? 1 : 0
            enabled: applicable
            Accessible.ignored: !applicable
            checkable: true
            checked: row.regexp
            text: qsTr(".*", "regular expression toggle")
            font: Kirigami.Theme.fixedWidthFont
            Accessible.name: qsTr("Regular expression")
            QQC2.ToolTip.text: qsTr("Regular expression")
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onToggled: {
                row.regexp = checked
                row.dirty = true
            }
        }

        QQC2.ToolButton {
            id: caseToggle
            visible: !row.isDir
            readonly property bool applicable: row.spec !== null && row.spec.sensitive === true
            opacity: applicable ? 1 : 0
            enabled: applicable
            Accessible.ignored: !applicable
            checkable: true
            checked: row.sensitive
            text: qsTr("Aa", "case-sensitive toggle")
            Accessible.name: qsTr("Case-sensitive")
            QQC2.ToolTip.text: qsTr("Case-sensitive")
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onToggled: {
                row.sensitive = checked
                row.dirty = true
            }
        }

        QQC2.ToolButton {
            id: removeButton
            icon.name: "list-remove"
            text: qsTr("Remove condition")
            display: QQC2.AbstractButton.IconOnly
            QQC2.ToolTip.text: text
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onClicked: row.removeRequested()
        }
    }

    PlainLabel {
        visible: row.errorVisible
        Layout.fillWidth: true
        text: row.error
        color: Kirigami.Theme.negativeTextColor
        wrapMode: Text.Wrap
        font: Kirigami.Theme.smallFont
    }

    QQC2.Menu {
        id: presetMenu
        Instantiator {
            model: row.menuPresets
            delegate: QQC2.MenuItem {
                required property var modelData
                text: Format.plain(modelData)
                onTriggered: {
                    row.setText(modelData)
                    textField.forceActiveFocus()
                }
            }
            onObjectAdded: (index, object) => presetMenu.insertItem(index, object)
            onObjectRemoved: (index, object) => presetMenu.removeItem(object)
        }
    }
}
