import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Dialogs as QtDialogs
import org.kde.kirigami as Kirigami
import org.sentry.ui

// Creates or edits a rule (OpenSnitch's rules editor):
//   openNew(node, template?)  a new rule for `node`; `template` is an optional
//                             partial rule (name, action, duration, operator...)
//   openEdit(node, name)      an existing rule; every field round-trips,
//                             conditions the editor cannot edit included.
// Saving validates the form (inline errors), then calls rules.save on the
// node or on all nodes; the daemon's answer is shown in the dialog.
Kirigami.Dialog {
    id: root

    /// Connected nodes the rule can be saved to: [{addr, name, local}].
    property var nodes: []

    /// The rule was applied: its node ("" for all nodes) and name.
    signal saved(string node, string name)

    property bool editing: false
    property string origNode: ""
    property string origName: ""
    property var origRule: null
    /// The operator of the rule or template loaded: sent as is while the
    /// conditions are untouched.
    property var loadedOperator: null
    /// Bumped on every opening: a save callback of a previous opening is ignored.
    property int _session: 0

    property string node: ""
    property bool applyAll: false
    property string action: "deny"
    property string duration: "always"
    /// A duration the menu does not offer (e.g. "2h" from a daemon), kept.
    property string extraDuration: ""
    /// Conditions were added, removed or edited: the operator is rebuilt.
    property bool conditionsChanged: false
    property bool showErrors: false
    property bool nameTouched: false
    property bool busy: false
    /// Error of the last save, shown at the top.
    property string message: ""
    property string ruleError: ""
    /// Error about the set of conditions, shown under them.
    property string conditionsError: ""

    /// The node is this host (and the rule goes to it only): its users,
    /// interfaces and addresses are offered, and list directories must exist.
    readonly property bool localNode: !root.applyAll && root.nodes.some(n => n.addr === root.node && n.local === true)
    /// This host's "name (uid)" users, interface names and addresses; read
    /// on opening.
    property var hostUsers: []
    property var hostInterfaces: []
    property var hostAddresses: []

    function loadHostInfo() {
        const users = Api.call("users.list") || []
        root.hostUsers = users.map(u => qsTr("%1 (%2)").arg(u.name).arg(u.uid))
        const ifs = Api.call("net.interfaces") || []
        root.hostInterfaces = ifs.map(i => i.name)
        const addrs = []
        for (const i of ifs) {
            for (const a of i.addresses) {
                // link-local IPv6 addresses only make sense with their interface
                if (!addrs.includes(a) && !a.toLowerCase().startsWith("fe80:")) {
                    addrs.push(a)
                }
            }
        }
        root.hostAddresses = addrs
    }

    /// Values offered for a kind of condition on this node.
    function hostPresets(spec) {
        if (!spec || !root.localNode) {
            return []
        }
        switch (spec.key) {
        case "user.id": return root.hostUsers
        case "iface.in":
        case "iface.out": return root.hostInterfaces
        case "source.ip":
        case "dest.ip": return root.hostAddresses
        }
        return []
    }

    // ---- what a condition can match ----------------------------------------

    readonly property var networks: ["LAN", "MULTICAST", "127.0.0.0/8", "192.168.0.0/24", "192.168.1.0/24",
        "192.168.2.0/24", "192.168.0.0/16", "169.254.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "::1/128",
        "fc00::/7", "ff00::/8", "fe80::/10", "fd00::/8"]
    readonly property var protocols: ["TCP", "UDP", "UDPLITE", "TCP6", "UDP6", "UDPLITE6", "ICMP", "ICMP6",
        "SCTP", "SCTP6"]

    readonly property var groups: [
        { key: "app", label: qsTr("Application"), icon: "application-x-executable" },
        { key: "user", label: qsTr("User"), icon: "user-identity" },
        { key: "dest", label: qsTr("Destination"), icon: "go-next" },
        { key: "source", label: qsTr("Source"), icon: "go-previous" },
        { key: "net", label: qsTr("Protocol and Interface"), icon: "network-wired" },
        { key: "lists", label: qsTr("Blocklists"), icon: "view-list-text" }
    ]

    // check: how values are validated (RulesConditionRow.checkValue);
    // regexp/sensitive: the toggles offered; comma: values may be a list;
    // lower: saved lower-cased (upper: shown upper-cased).
    readonly property var kinds: [
        { key: "process.path", operand: "process.path", group: "app", label: qsTr("Process path"),
          check: "path", regexp: true, sensitive: true, placeholder: "/usr/bin/curl",
          emptyError: qsTr("Enter the path of the program.") },
        { key: "process.command", operand: "process.command", group: "app", label: qsTr("Command line"),
          check: "text", regexp: true, sensitive: true, placeholder: "curl -L https://www.example.org" },
        { key: "process.parent.path", operand: "process.parent.path", group: "app",
          label: qsTr("Parent process path"), check: "path", regexp: true, sensitive: true,
          placeholder: "/usr/bin/bash" },
        { key: "process.id", operand: "process.id", group: "app", label: qsTr("Process ID"),
          check: "int", regexp: true, comma: true, placeholder: "1234" },
        { key: "process.env", operand: "process.env.", group: "app", label: qsTr("Environment variable"),
          check: "env", regexp: true, sensitive: true, placeholder: qsTr("Value") },
        { key: "process.hash.md5", operand: "process.hash.md5", group: "app", label: qsTr("MD5 checksum"),
          check: "md5", regexp: true, lower: true, placeholder: "d41d8cd98f00b204e9800998ecf8427e" },
        { key: "process.hash.sha1", operand: "process.hash.sha1", group: "app", label: qsTr("SHA1 checksum"),
          check: "sha1", regexp: true, lower: true, placeholder: "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
        { key: "user.id", operand: "user.id", group: "user", label: qsTr("User ID"),
          check: "uid", regexp: true, comma: true, placeholder: "1000" },
        // the daemon turns the name into a uid on its host, for exact names only
        { key: "user.name", operand: "user.name", group: "user", label: qsTr("User name"),
          check: "word", placeholder: "alice" },
        { key: "dest.host", operand: "dest.host", group: "dest", label: qsTr("Destination host"),
          check: "host", regexp: true, sensitive: true, comma: true, placeholder: "example.org, kde.org" },
        { key: "dest.ip", operand: "dest.ip", networkOperand: "dest.network", group: "dest",
          label: qsTr("Destination IP or network"), check: "addr", regexp: true, comma: true,
          presets: root.networks },
        { key: "dest.port", operand: "dest.port", group: "dest", label: qsTr("Destination port"),
          check: "port", regexp: true, comma: true, placeholder: qsTr("443, or 80, 443, or 1000-2000") },
        { key: "source.ip", operand: "source.ip", networkOperand: "source.network", group: "source",
          label: qsTr("Source IP or network"), check: "addr", regexp: true, comma: true,
          presets: root.networks },
        { key: "source.port", operand: "source.port", group: "source", label: qsTr("Source port"),
          check: "port", regexp: true, comma: true, placeholder: qsTr("443, or 80, 443, or 1000-2000") },
        { key: "protocol", operand: "protocol", group: "net", label: qsTr("Protocol"),
          check: "proto", regexp: true, comma: true, lower: true, upper: true, presets: root.protocols },
        { key: "iface.in", operand: "iface.in", group: "net", label: qsTr("Input interface"),
          check: "word", regexp: true, comma: true, placeholder: "eth0" },
        { key: "iface.out", operand: "iface.out", group: "net", label: qsTr("Output interface"),
          check: "word", regexp: true, comma: true, placeholder: "wlan0" },
        { key: "lists.domains", operand: "lists.domains", group: "lists", label: qsTr("Domain lists"),
          check: "dir", placeholder: "/etc/opensnitchd/blocklists/domains" },
        { key: "lists.domains_regexp", operand: "lists.domains_regexp", group: "lists",
          label: qsTr("Domain lists (regular expressions)"), check: "dir",
          placeholder: "/etc/opensnitchd/blocklists/regexp" },
        { key: "lists.ips", operand: "lists.ips", group: "lists", label: qsTr("IP address lists"),
          check: "dir", placeholder: "/etc/opensnitchd/blocklists/ips" },
        { key: "lists.nets", operand: "lists.nets", group: "lists", label: qsTr("Network lists"),
          check: "dir", placeholder: "/etc/opensnitchd/blocklists/nets" },
        { key: "lists.hash.md5", operand: "lists.hash.md5", group: "lists", label: qsTr("MD5 checksum lists"),
          check: "dir", placeholder: "/etc/opensnitchd/blocklists/md5" }
    ]

    function specFor(key) {
        return root.kinds.find(k => k.key === key) || null
    }

    /// The kind editing operator `op`, "" when the editor cannot edit it.
    function kindOf(op) {
        if (!op || !op.operand) {
            return ""
        }
        const t = op.type, o = op.operand
        const plain = t === "simple" || t === "regexp"
        if (o.startsWith("process.env.") && o.length > "process.env.".length) {
            return plain ? "process.env" : ""
        }
        if (o.startsWith("lists.")) {
            return t === "lists" && root.specFor(o) ? o : ""
        }
        if (o === "dest.network" || o === "source.network") {
            return t === "network" ? o.replace(".network", ".ip") : ""
        }
        if (o === "dest.port" || o === "source.port") {
            return plain || t === "range" ? o : ""
        }
        if (o === "user.name") {
            // daemons compare other types with the numeric uid: never a match
            return t === "simple" ? o : ""
        }
        return plain && root.specFor(o) && o !== "process.env." ? o : ""
    }

    // ---- nodes, names --------------------------------------------------------

    readonly property var nodeChoices: {
        const list = root.nodes.map(n => ({
            addr: n.addr,
            text: Format.plain(n.name ? qsTr("%1 (%2)").arg(n.name).arg(n.addr) : n.addr)
        }))
        if (root.origNode && !list.some(n => n.addr === root.origNode)) {
            list.push({ addr: root.origNode, text: Format.plain(qsTr("%1 (not connected)").arg(root.origNode)) })
        }
        return list
    }
    readonly property bool multiNode: root.nodes.length > 1
    // not "once": a rule for the connection asked about only, which no
    // daemon keeps
    readonly property var durations: Format.durations.filter(d => d.value !== "once")
    readonly property var durationChoices: root.extraDuration.length > 0
        ? root.durations.concat([{ value: root.extraDuration, text: root.extraDuration }])
        : root.durations
    readonly property var targets: root.applyAll ? root.nodes.map(n => n.addr) : (root.node ? [root.node] : [])

    function nodeLabel(addr) {
        const n = root.nodes.find(x => x.addr === addr)
        return n && n.name ? n.name : addr
    }

    function ruleExists(node, name) {
        return Api.call("rules.exists", { node: node, name: name }) === true
    }

    readonly property string nameError: {
        const n = nameField.text.trim()
        if (n.length === 0) {
            return qsTr("Enter a name for the rule.")
        }
        if (n.includes("/")) {
            return qsTr("Rule names cannot contain “/”.")
        }
        for (const t of root.targets) {
            // the rule itself, or the same rule pushed to all nodes
            if (root.editing && n === root.origName && (root.applyAll || t === root.origNode)) {
                continue
            }
            if (root.ruleExists(t, n)) {
                return root.multiNode
                    ? qsTr("A rule with this name already exists on %1.").arg(root.nodeLabel(t))
                    : qsTr("A rule with this name already exists.")
            }
        }
        return ""
    }

    // ---- opening ------------------------------------------------------------------

    function resetForm() {
        root._session++
        root.message = ""
        root.ruleError = ""
        root.conditionsError = ""
        root.showErrors = false
        root.nameTouched = false
        root.busy = false
        root.conditionsChanged = false
        root.editing = false
        root.origNode = ""
        root.origName = ""
        root.origRule = null
        root.loadedOperator = null
        root.applyAll = false
        root.extraDuration = ""
        conditions.clear()
        nameField.text = ""
        descriptionField.text = ""
        enabledCheck.checked = true
        precedenceCheck.checked = false
        nologCheck.checked = false
        root.action = "deny"
        root.duration = "always"
    }

    function fill(rule) {
        nameField.text = rule.name || ""
        descriptionField.text = rule.description || ""
        enabledCheck.checked = rule.enabled !== false
        precedenceCheck.checked = rule.precedence === true
        nologCheck.checked = rule.nolog === true
        root.action = rule.action || "deny"
        const d = rule.duration || "always"
        root.extraDuration = root.durations.some(x => x.value === d) ? "" : d
        root.duration = d
        const op = rule.operator || null
        root.loadedOperator = op
        const ops = !op ? [] : (op.type === "list" ? op.list || [] : [op])
        for (const o of ops) {
            conditions.append({ kind: root.kindOf(o), orig: JSON.stringify(o) })
        }
    }

    /// A new rule for `node`; `template` (optional) pre-fills it.
    function openNew(node, template) {
        root.resetForm()
        root.loadHostInfo()
        root.node = node || (root.nodes.length > 0 ? root.nodes[0].addr : "")
        if (template) {
            root.fill(template)
        }
        root.open()
    }

    /// A template using every kind of condition row (plain value, presets,
    /// environment variable, directory, a note, unsupported operand), for
    /// --selftest.
    function sampleRule() {
        const op = (type, operand, data) => ({ type: type, operand: operand, data: data, sensitive: false, list: [] })
        return {
            name: "allow-sample", description: "", enabled: true, precedence: false, nolog: false,
            action: "allow", duration: "always",
            operator: {
                type: "list", operand: "list", data: "", sensitive: false, list: [
                    op("simple", "process.path", "/usr/bin/curl"),
                    op("regexp", "dest.host", "^(example\\.org|kde\\.org)$"),
                    op("network", "dest.network", "LAN"),
                    op("simple", "process.env.LANG", "C"),
                    op("simple", "user.id", "1000"),
                    op("network", "source.network", "192.168.0.0/16"),
                    op("lists", "lists.domains", "/etc/opensnitchd/blocklists/domains"),
                    op("simple", "true", "")
                ]
            }
        }
    }

    /// Edits rule `name` of `node`. Returns false if it does not exist.
    function openEdit(node, name) {
        const rule = Api.call("rules.get", { node: node, name: name })
        if (!rule) {
            return false
        }
        root.resetForm()
        root.loadHostInfo()
        root.editing = true
        root.origNode = node
        root.origName = name
        root.origRule = rule
        root.node = node
        root.fill(rule)
        root.open()
        return true
    }

    // ---- editing ------------------------------------------------------------------

    function setAction(a) {
        // Like upstream, "allow-…" becomes "deny-…" when the action of an
        // existing rule changes; visible here, and checked like any name.
        const name = nameField.text
        if (root.editing && name.startsWith(root.action + "-")) {
            nameField.text = a + name.substring(root.action.length)
        }
        root.action = a
    }

    function addCondition(key) {
        conditions.append({ kind: key, orig: "" })
        root.conditionsChanged = true
        root.conditionsError = ""
        Qt.callLater(() => {
            const row = conditionRepeater.itemAt(conditions.count - 1)
            if (row) {
                row.focusField()
                root.ensureVisible(row)
            }
        })
    }

    function removeCondition(index) {
        root.ruleError = ""
        root.conditionsError = ""
        conditions.remove(index)
        root.conditionsChanged = true
    }

    property var _browseRow: null
    function browse(row) {
        root._browseRow = row
        if (row.text.startsWith("/")) {
            folderDialog.currentFolder = "file://" + row.text
        }
        folderDialog.open()
    }

    function localPath(url) {
        return decodeURIComponent(url.toString().replace(/^file:\/\//, ""))
    }

    /// Scrolls the form so that `item` shows.
    function ensureVisible(item) {
        const flick = root.contentItem ? root.contentItem.contentItem : null
        if (!flick || !item || flick.contentHeight === undefined) {
            return
        }
        const y = item.mapToItem(flick.contentItem, 0, 0).y
        const max = Math.max(0, flick.contentHeight - flick.height)
        flick.contentY = Math.max(0, Math.min(y - Kirigami.Units.gridUnit, max))
    }

    // ---- saving -------------------------------------------------------------------

    /// {rule} or {error, item, inline}: the rule the form describes, or the
    /// first error (`inline`: already shown next to `item`).
    function buildRule() {
        if (root.nameError.length > 0) {
            return { error: root.nameError, item: nameField, inline: true }
        }
        if (conditions.count === 0) {
            return { error: qsTr("Add at least one condition."), item: addButton, inline: true }
        }
        const ops = []
        for (let i = 0; i < conditionRepeater.count; i++) {
            const row = conditionRepeater.itemAt(i)
            if (row.error.length > 0) {
                return { error: row.error, item: row, inline: true }
            }
            ops.push(row.result.op)
        }
        if (root.conditionsChanged && ops.some(o => String(o.operand || "").startsWith("process.hash."))
                && !ops.some(o => o.operand === "process.path")) {
            return {
                error: qsTr("A checksum condition needs a “Process path” condition, to know which file to check."),
                item: addButton,
                conditions: true
            }
        }
        let operator
        const orig = root.loadedOperator
        if (!root.conditionsChanged && orig) {
            operator = orig
        } else if (ops.length === 1) {
            operator = ops[0]
        } else {
            operator = {
                type: "list", operand: "list", data: "",
                sensitive: orig && orig.type === "list" ? orig.sensitive === true : false,
                list: ops
            }
        }
        const rule = {
            created: root.editing && root.origRule ? root.origRule.created : Math.floor(Date.now() / 1000),
            name: nameField.text.trim(),
            description: descriptionField.text,
            enabled: enabledCheck.checked,
            precedence: precedenceCheck.checked,
            nolog: nologCheck.checked,
            action: root.action,
            duration: root.duration,
            operator: operator
        }
        const v = Api.call("rules.validate", { rule: rule })
        if (v && !v.valid) {
            return { error: v.error, item: null }
        }
        return { rule: rule }
    }

    function save() {
        if (root.busy) {
            return
        }
        root.showErrors = true
        root.message = ""
        const b = root.buildRule()
        // shown next to the conditions, where the focus goes
        root.conditionsError = b.error && b.conditions ? b.error : ""
        root.ruleError = b.error && !b.inline && !b.conditions ? b.error : ""
        if (b.error) {
            if (b.item) {
                root.ensureVisible(b.item)
                if (b.item.focusField) {
                    b.item.focusField()
                } else {
                    b.item.forceActiveFocus()
                }
            } else {
                root.ensureVisible(messageBox)
            }
            return
        }
        const args = { rule: b.rule }
        if (root.applyAll) {
            args.all = true
        } else {
            args.node = root.node
        }
        // Renamed: the old rule goes once the new one is applied (on the
        // same node; saving to another node copies the rule there).
        if (root.editing && b.rule.name !== root.origName && (root.applyAll || root.node === root.origNode)) {
            args.oldName = root.origName
        }
        root.busy = true
        const session = root._session
        const target = root.applyAll ? "" : root.node
        const editing = root.editing
        // A failure is shown in the form while it is open on this rule;
        // otherwise (closed, reopened, or destroyed: the callback is then
        // skipped) Api.failed reports it.
        Api.request("rules.save", args, (ok, res) => {
            if (ok) {
                const w = applicationWindow()
                w.notify(editing
                    ? qsTr("Rule “%1” saved").arg(b.rule.name)
                    : qsTr("Rule “%1” created").arg(b.rule.name))
                root.saved(target, b.rule.name)
            }
            if (session !== root._session || !root.opened) {
                return false
            }
            root.busy = false
            if (ok) {
                root.close()
            } else {
                root.message = String(res)
                root.ensureVisible(messageBox)
                return true // shown in the form
            }
        }, root)
    }

    title: root.editing ? qsTr("Edit Rule") : qsTr("New Rule")
    preferredWidth: Kirigami.Units.gridUnit * 36
    // Kirigami slides dialogs by 2 grid units while fading them: keep room
    // for that, a dialog pushed past the window edge gets resized in a loop
    maximumHeight: Math.max(Kirigami.Units.gridUnit * 12, absoluteMaximumHeight - Kirigami.Units.gridUnit * 4)
    padding: Kirigami.Units.largeSpacing
    // a stray click on the dimmed window must not throw the form away
    closePolicy: QQC2.Popup.CloseOnEscape
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: [
        Kirigami.Action {
            text: root.editing ? qsTr("Save") : qsTr("Create")
            icon.name: root.editing ? "document-save" : "list-add"
            enabled: !root.busy && root.nodeChoices.length > 0
            onTriggered: root.save()
        }
    ]
    footerLeadingComponent: QQC2.BusyIndicator {
        running: root.busy
        opacity: root.busy ? 1 : 0
        implicitWidth: Kirigami.Units.iconSizes.medium
        implicitHeight: Kirigami.Units.iconSizes.medium
    }

    onOpened: nameField.forceActiveFocus()

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.InlineMessage {
            id: messageBox
            Layout.fillWidth: true
            visible: text.length > 0
            type: root.message.length > 0 || root.ruleError.length > 0
                ? Kirigami.MessageType.Error : Kirigami.MessageType.Warning
            text: Format.plain(root.message.length > 0
                ? qsTr("The rule could not be applied: %1").arg(root.message)
                : root.nodeChoices.length === 0
                    ? qsTr("No node is connected: rules can only be saved to a connected node.")
                    : root.ruleError)
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            QQC2.ComboBox {
                Kirigami.FormData.label: qsTr("Node:")
                visible: root.nodeChoices.length > 1
                enabled: !root.applyAll
                Layout.fillWidth: true
                model: root.nodeChoices
                textRole: "text"
                valueRole: "addr"
                currentIndex: root.nodeChoices.findIndex(n => n.addr === root.node)
                onActivated: root.node = currentValue
            }
            QQC2.CheckBox {
                visible: root.multiNode
                text: qsTr("Apply to all nodes")
                checked: root.applyAll
                onToggled: root.applyAll = checked
            }
            PlainLabel {
                visible: root.editing && !root.applyAll && root.node !== root.origNode
                Layout.fillWidth: true
                text: qsTr("Saving copies the rule to this node. It stays on %1 as it is.").arg(root.nodeLabel(root.origNode))
                color: Kirigami.Theme.neutralTextColor
                wrapMode: Text.Wrap
                font: Kirigami.Theme.smallFont
            }

            ColumnLayout {
                Kirigami.FormData.label: qsTr("Name:")
                Kirigami.FormData.buddyFor: nameField
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing

                QQC2.TextField {
                    id: nameField
                    Layout.fillWidth: true
                    placeholderText: qsTr("e.g. allow-firefox")
                    Accessible.name: qsTr("Name")
                    onTextEdited: root.nameTouched = true
                    onAccepted: root.save()
                }
                PlainLabel {
                    visible: root.nameError.length > 0 && (root.nameTouched || root.showErrors)
                    Layout.fillWidth: true
                    text: root.nameError
                    color: Kirigami.Theme.negativeTextColor
                    wrapMode: Text.Wrap
                    font: Kirigami.Theme.smallFont
                }
            }

            QQC2.TextArea {
                id: descriptionField
                Kirigami.FormData.label: qsTr("Description:")
                Layout.fillWidth: true
                implicitHeight: Math.max(contentHeight + topPadding + bottomPadding, Kirigami.Units.gridUnit * 3)
                placeholderText: qsTr("Optional")
                wrapMode: TextEdit.Wrap
                Accessible.name: qsTr("Description")
                // Tab moves on (a description rarely needs tab characters)
                Keys.onTabPressed: event => {
                    descriptionField.nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
                    event.accepted = true
                }
                Keys.onBacktabPressed: event => {
                    descriptionField.nextItemInFocusChain(false).forceActiveFocus(Qt.BacktabFocusReason)
                    event.accepted = true
                }
            }

            RowLayout {
                Kirigami.FormData.label: qsTr("Action:")
                spacing: Kirigami.Units.largeSpacing

                Repeater {
                    model: Format.actions
                    delegate: QQC2.RadioButton {
                        required property var modelData
                        text: modelData.text
                        checked: root.action === modelData.value
                        onToggled: root.setAction(modelData.value)
                    }
                }
            }

            QQC2.ComboBox {
                Kirigami.FormData.label: qsTr("Duration:")
                textRole: "text"
                valueRole: "value"
                model: root.durationChoices
                currentIndex: root.durationChoices.findIndex(d => d.value === root.duration)
                onActivated: root.duration = currentValue
            }

            QQC2.CheckBox {
                id: enabledCheck
                Kirigami.FormData.label: qsTr("Options:")
                text: qsTr("Enabled")
            }
            RowLayout {
                spacing: 0
                QQC2.CheckBox {
                    id: precedenceCheck
                    text: qsTr("Priority rule")
                }
                Kirigami.ContextualHelpButton {
                    toolTipText: qsTr("Rules are checked in the alphabetical order of their names. A matching Deny or Reject rule always decides. A matching Allow rule decides only if it is a priority rule; otherwise a later Deny or Reject rule can still block the connection. Give a priority rule a name that sorts first, e.g. “000-allow-…”.")
                }
            }
            RowLayout {
                spacing: 0
                QQC2.CheckBox {
                    id: nologCheck
                    text: qsTr("Don't log connections")
                }
                Kirigami.ContextualHelpButton {
                    toolTipText: qsTr("Connections matching this rule are not added to the events list.")
                }
            }

            Item {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Conditions")
            }

            ColumnLayout {
                Kirigami.FormData.label: qsTr("Match:")
                Kirigami.FormData.buddyFor: matchRow
                // sets the width of the form's field column
                Layout.preferredWidth: Kirigami.Units.gridUnit * 26
                Layout.fillWidth: true
                spacing: Kirigami.Units.largeSpacing

                RowLayout {
                    id: matchRow
                    Layout.fillWidth: true
                    spacing: 0
                    PlainLabel {
                        Layout.fillWidth: true
                        text: conditions.count > 1
                            ? qsTr("Connections meeting all of these %n conditions", "", conditions.count)
                            : conditions.count === 1 ? qsTr("Connections meeting this condition")
                                                     : qsTr("Nothing yet: add at least one condition.")
                        color: conditions.count === 0 && root.showErrors ? Kirigami.Theme.negativeTextColor
                                                                         : Kirigami.Theme.textColor
                        wrapMode: Text.Wrap
                    }
                    Kirigami.ContextualHelpButton {
                        toolTipText: qsTr("Turn on “.*” to match a regular expression (RE2 syntax), and “Aa” to match the case. Ports, hosts, addresses and IDs also accept a comma-separated list of values.")
                    }
                }

                Repeater {
                    id: conditionRepeater
                    model: ListModel {
                        id: conditions
                    }
                    delegate: RulesConditionRow {
                        id: conditionRow
                        required property int index
                        required property string kind
                        required property string orig
                        spec: root.specFor(kind)
                        original: orig.length > 0 ? JSON.parse(orig) : null
                        extraPresets: root.hostPresets(spec)
                        checkDirs: root.localNode
                        showErrors: root.showErrors
                        onRemoveRequested: root.removeCondition(index)
                        onAccepted: root.save()
                        onBrowseRequested: root.browse(conditionRow)
                        onResultChanged: {
                            root.ruleError = ""
                            root.conditionsError = ""
                        }
                        onDirtyChanged: {
                            if (dirty) {
                                root.conditionsChanged = true
                            }
                        }
                    }
                }

                QQC2.Button {
                    id: addButton
                    text: qsTr("Add Condition")
                    icon.name: "list-add"
                    Accessible.description: root.conditionsError
                    onClicked: addMenu.popup(addButton, 0, addButton.height)
                }
                PlainLabel {
                    visible: root.conditionsError.length > 0
                    Layout.fillWidth: true
                    text: root.conditionsError
                    color: Kirigami.Theme.negativeTextColor
                    wrapMode: Text.Wrap
                    font: Kirigami.Theme.smallFont
                }
            }
        }
    }

    component KindMenu: QQC2.Menu {
        id: kindMenu
        property string group
        Instantiator {
            model: root.kinds.filter(k => k.group === kindMenu.group)
            delegate: QQC2.MenuItem {
                required property var modelData
                text: modelData.label
                onTriggered: root.addCondition(modelData.key)
            }
            onObjectAdded: (index, object) => kindMenu.insertItem(index, object)
            onObjectRemoved: (index, object) => kindMenu.removeItem(object)
        }
    }

    QQC2.Menu {
        id: addMenu
        KindMenu { title: root.groups[0].label; icon.name: root.groups[0].icon; group: root.groups[0].key }
        KindMenu { title: root.groups[1].label; icon.name: root.groups[1].icon; group: root.groups[1].key }
        KindMenu { title: root.groups[2].label; icon.name: root.groups[2].icon; group: root.groups[2].key }
        KindMenu { title: root.groups[3].label; icon.name: root.groups[3].icon; group: root.groups[3].key }
        KindMenu { title: root.groups[4].label; icon.name: root.groups[4].icon; group: root.groups[4].key }
        KindMenu { title: root.groups[5].label; icon.name: root.groups[5].icon; group: root.groups[5].key }
    }

    QtDialogs.FolderDialog {
        id: folderDialog
        title: qsTr("Choose the Directory of the Lists")
        onAccepted: {
            if (root._browseRow) {
                root._browseRow.setText(root.localPath(selectedFolder))
            }
        }
    }
}
