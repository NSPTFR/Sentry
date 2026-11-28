import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

// Creates or edits one rule of a node's system firewall (OpenSnitch's
// firewall rule editor):
//   openNew(node, chains, template?)   a rule for one of `chains`, inserted at
//                                      the top of the chain; `template` (a rule)
//                                      pre-fills it (duplicate)
//   openEdit(node, chains, location, rule)   the rule at `location`
//                                      ({group, chainIndex, ruleIndex}), kept in
//                                      its chain and position
//   openService(node, chains, inbound) a service: one destination port, accepted
//                                      in the inbound chain, or excluded from
//                                      the application rules (outbound)
// `chains` are the node's chains: [{key, group, chainIndex, Name, Table,
// Family, Type, Hook, Policy}]. Saving emits submitted({token, mode, node,
// chainKey, chain, location, uuid, rule}); the page changes the node's
// configuration and calls finish(token, ...) with the daemon's answer.
// Unsaved changes (`dirty`) are only discarded after asking; nothing closes
// the editor while it saves (`busy`).
Kirigami.Dialog {
    id: root

    property string node: ""
    property string nodeLabel: ""
    property bool multiNode: false
    property var chains: []

    /// "new", "edit", "service-in" or "service-out".
    property string mode: "new"
    readonly property bool editing: mode === "edit"
    readonly property bool service: mode === "service-in" || mode === "service-out"

    /// The edited rule (its other fields are kept) and where it is.
    property var origRule: null
    property var location: null
    property string uuid: ""
    property string chainKey: ""
    /// The chain was picked by the dialog, not by the user: it follows the
    /// target (OpenSnitch's direction logic).
    property bool chainAuto: true
    property string target: "accept"
    /// A target this editor does not know, kept as it is.
    property string extraTarget: ""
    property string origParams: ""
    property bool paramsTouched: false
    property bool showErrors: false
    property bool busy: false
    /// Changed since it was opened (or last sent to the node).
    property bool dirty: false
    property string message: ""
    property int messageType: Kirigami.MessageType.Error

    /// The rule to save, see above.
    signal submitted(var request)
    /// Delete the edited rule (the page confirms).
    signal deleteRequested(var location, string uuid)

    // ---- chains -------------------------------------------------------------------

    readonly property var hookNames: ({
        input: qsTr("Inbound"),
        output: qsTr("Outbound"),
        forward: qsTr("Forwarded"),
        prerouting: qsTr("Prerouting"),
        postrouting: qsTr("Postrouting")
    })

    function hookText(hook) {
        const h = String(hook || "").toLowerCase()
        return root.hookNames[h] || hook || qsTr("No hook")
    }

    function chainLabel(c) {
        if (!c) {
            return ""
        }
        const where = c.Family === "inet" && c.Table === "opensnitch" ? "" : " (" + c.Family + " " + c.Table + ")"
        return qsTr("%1: %2").arg(root.hookText(c.Hook)).arg(c.Name) + where
    }

    /// Chains, in hook order.
    readonly property var chainChoices: {
        const hooks = ["input", "output", "forward", "prerouting", "postrouting"]
        const rank = c => {
            const h = hooks.indexOf(String(c.Hook).toLowerCase())
            return h < 0 ? hooks.length : h
        }
        return root.chains.slice().sort((a, b) => rank(a) - rank(b)).map(c => Object.assign({ label: Format.plain(root.chainLabel(c)) }, c))
    }
    readonly property var currentChain: root.chains.find(c => c.key === root.chainKey) || null

    /// The chain of OpenSnitch's editor for a direction (hook) and target:
    /// the key of the node's chain with that exact identity, or "".
    function chainFor(direction, target) {
        let want
        if (direction === "output" && ["tproxy", "dnat", "redirect"].includes(target)) {
            want = ["nat_output", "natdest", "output"]
        } else if (direction === "forward") {
            want = ["mangle_forward", "mangle", "forward"]
        } else if (direction === "prerouting") {
            want = ["nat_prerouting", "natdest", "prerouting"]
        } else if (direction === "postrouting") {
            want = ["nat_postrouting", "natsource", "postrouting"]
        } else if (direction === "output") {
            want = ["mangle_output", "mangle", "output"]
        } else {
            want = ["filter_input", "filter", "input"]
        }
        const c = root.chains.find(x => x.Name === want[0] && x.Type === want[1] && x.Hook === want[2]
            && x.Table === "opensnitch" && x.Family === "inet")
        return c ? c.key : ""
    }

    // ---- targets ------------------------------------------------------------------

    readonly property var targets: [
        { value: "accept", text: qsTr("Accept") },
        { value: "drop", text: qsTr("Drop") },
        { value: "reject", text: qsTr("Reject") },
        { value: "return", text: qsTr("Return") },
        { value: "jump", text: qsTr("Jump to chain") },
        { value: "goto", text: qsTr("Go to chain") },
        { value: "queue", text: qsTr("Queue") },
        { value: "masquerade", text: qsTr("Masquerade") },
        { value: "snat", text: qsTr("Source NAT") },
        { value: "dnat", text: qsTr("Destination NAT") },
        { value: "redirect", text: qsTr("Redirect") },
        { value: "tproxy", text: qsTr("Transparent proxy") },
        { value: "", text: qsTr("None (continue)") }
    ]
    readonly property var targetChoices: root.extraTarget.length > 0
        ? root.targets.concat([{ value: root.extraTarget, text: root.extraTarget }])
        : root.targets

    function targetText(t) {
        const x = root.targetChoices.find(c => c.value === t)
        return x ? x.text : t
    }

    /// Parameters of a target: prefix ("num", "to"), whether they're needed.
    function paramSpec(t) {
        switch (t) {
        case "queue":
            return { prefix: "num", required: true, label: qsTr("Queue number:"), placeholder: "0" }
        case "redirect":
            return { prefix: "to", required: true, label: qsTr("To:"), placeholder: ":8080" }
        case "tproxy":
        case "snat":
        case "dnat":
            return { prefix: "to", required: true, label: qsTr("To:"), placeholder: qsTr("192.168.1.254, 192.168.1.254:8080 or :22") }
        case "masquerade":
            return { prefix: "to", required: false, label: qsTr("Ports:"), placeholder: qsTr(":1024-2048 (optional)") }
        case "jump":
        case "goto":
            return { prefix: "", required: true, label: qsTr("Chain:"), placeholder: "my_chain", chain: true }
        case "reject":
            return {
                prefix: "", required: false, label: qsTr("Reply with:"), placeholder: qsTr("Optional"), spaces: true,
                suggestions: ["with tcp reset", "with icmpx type port-unreachable", "with icmpx type admin-prohibited",
                    "with icmp type host-unreachable", "with icmpv6 type no-route"]
            }
        }
        if (t.length > 0 && t === root.extraTarget) {
            return { prefix: "", required: false, label: qsTr("Parameters:"), placeholder: "", spaces: true }
        }
        return null
    }
    readonly property var params: root.paramSpec(root.target)

    function paramsText(t, params) {
        const ps = root.paramSpec(t)
        const p = String(params || "").trim()
        if (!ps) {
            return ""
        }
        if (ps.prefix && p.toLowerCase().startsWith(ps.prefix + " ")) {
            return p.substring(ps.prefix.length + 1).trim()
        }
        return p
    }

    /// {value} (TargetParameters) or {error}.
    function targetParams() {
        const ps = root.params
        if (!ps) {
            return { value: "" }
        }
        // untouched: sent back as received
        if (root.origRule && !root.paramsTouched && String(root.origRule.Target).toLowerCase() === root.target) {
            return { value: root.origParams }
        }
        const text = ps.spaces ? paramsField.text.trim().replace(/\s+/g, " ") : paramsField.text.replace(/ /g, "")
        const name = root.target.toUpperCase()
        if (text.length === 0) {
            return ps.required ? { error: qsTr("Verdict (%1) parameters cannot be empty.").arg(name) } : { value: "" }
        }
        if (["redirect", "tproxy", "snat", "dnat"].includes(root.target)) {
            const to = root.natTarget(text)
            if (root.target === "redirect" ? !to || !to.port || to.addr : !to) {
                return {
                    error: root.target === "redirect" ? qsTr("Verdict (%1) parameters format is: :port.").arg(name)
                        : qsTr("Verdict (%1) parameters format is: <IP>, <IP>:port or :port.").arg(name)
                }
            }
        }
        if (root.target === "queue" && !/^[0-9]+$/.test(text)) {
            return { error: qsTr("Verdict (%1) parameters format must be a number.").arg(name) }
        }
        if (ps.chain && !/^[A-Za-z_][A-Za-z0-9_\-.]*$/.test(text)) {
            return { error: qsTr("Enter the name of an existing chain of the same table.") }
        }
        return { value: ps.prefix ? ps.prefix + " " + text : text }
    }
    readonly property var paramsResult: root.targetParams()

    /// "<IPv4>", "<IPv4>:port", ":port", "[<IPv6>]:port" or "<IPv6>" (ports
    /// can be ranges) -> {addr, port}, or null.
    function natTarget(text) {
        let addr = text
        let port = ""
        const m = /^\[([^\]]*)\](?::(.*))?$/.exec(text)
        if (m) {
            addr = m[1]
            port = m[2] !== undefined ? m[2] : ""
            if (statementCatalogue.parseV6(addr) === null || (m[2] !== undefined && port.length === 0)) {
                return null
            }
        } else if ((text.match(/:/g) || []).length > 1) {
            if (statementCatalogue.parseV6(addr) === null) {
                return null
            }
        } else if (text.indexOf(":") >= 0) {
            addr = text.substring(0, text.indexOf(":"))
            port = text.substring(text.indexOf(":") + 1)
            if (port.length === 0) {
                return null
            }
        }
        if (!m && addr.indexOf(":") < 0 && addr.length > 0 && statementCatalogue.parseV4(addr) === null) {
            return null
        }
        const ends = port.split("-")
        if (port.length > 0 && (ends.length > 2 || !ends.every(p => /^[0-9]+$/.test(p) && Number(p) > 0 && Number(p) <= 65535)
                || (ends.length === 2 && Number(ends[0]) > Number(ends[1])))) {
            return null
        }
        return addr.length > 0 || port.length > 0 ? { addr: addr, port: port } : null
    }

    readonly property var natTargets: ["snat", "dnat", "masquerade", "redirect"]

    function isNatChain(c) {
        return c !== null && ["nat", "natdest", "natsource"].includes(String(c.Type).toLowerCase())
    }

    /// OpenSnitch's advisory on the direction (non blocking).
    readonly property string advice: {
        const c = root.currentChain
        if (!c) {
            return ""
        }
        const h = String(c.Hook).toLowerCase()
        // nftables applies NAT verdicts in NAT chains only
        if (root.natTargets.includes(root.target) && !root.isNatChain(c)) {
            return qsTr("%1 needs a NAT chain (nat_output, nat_prerouting or nat_postrouting).").arg(root.targetText(root.target))
        }
        if (["redirect", "tproxy", "dnat"].includes(root.target) && (h === "input" || h === "postrouting")) {
            return qsTr("%1 cannot be used in inbound or postrouting chains.").arg(root.targetText(root.target))
        }
        if ((root.target === "snat" || root.target === "masquerade") && h !== "postrouting") {
            return qsTr("%1 can only be used in postrouting chains.").arg(root.targetText(root.target))
        }
        if (root.target === "goto") {
            return qsTr("OpenSnitch daemons ignore “Go to chain”: the rule would just continue. Use “Jump to chain” for them.")
        }
        if (root.target === "stop") {
            return qsTr("Daemons cannot apply the “stop” verdict: choose another one.")
        }
        return ""
    }

    function setTarget(t) {
        if (t === root.target) {
            return
        }
        root.target = t
        if (root.origRule && String(root.origRule.Target).toLowerCase() === t) {
            // back to the rule's target: its parameters too
            paramsField.text = root.paramsText(t, root.origParams)
            root.paramsTouched = false
        } else {
            paramsField.text = ""
            root.paramsTouched = true
        }
        if (root.editing || root.service) {
            return
        }
        // OpenSnitch's auto-direction: DNAT and redirections are outbound
        // (or prerouting), SNAT and masquerading postrouting; all of them
        // in NAT chains.
        const c = root.currentChain
        let dir = c ? String(c.Hook).toLowerCase() : "input"
        let forced = root.natTargets.includes(t) && !root.isNatChain(c)
        if ((t === "redirect" || t === "dnat") && dir !== "output" && dir !== "prerouting") {
            dir = "output"
            forced = true
        } else if ((t === "snat" || t === "masquerade") && dir !== "postrouting") {
            dir = "postrouting"
            forced = true
        }
        if (forced || root.chainAuto) {
            const key = root.chainFor(dir, t)
            if (key.length > 0) {
                root.chainKey = key
                root.chainAuto = true
            }
        }
    }

    // ---- statements ---------------------------------------------------------------

    FirewallStatements {
        id: statementCatalogue
    }

    /// A model row for a received statement (kept raw when the editor
    /// cannot represent it). `sOrig` is the statement itself: its row saves
    /// it as it is until it is edited (see FirewallStatementRow.original).
    function decode(st) {
        const d = statementCatalogue.decode(st)
        return d ? { sType: d.type, sOpts: d.opts, sOp: d.op, sValue: d.value, sRaw: "", sOrig: JSON.stringify(st) }
                 : { sType: "", sOpts: "", sOp: "==", sValue: "", sRaw: JSON.stringify(st), sOrig: "" }
    }

    function addStatement(type) {
        statements.append({ sType: type, sOpts: statementCatalogue.defaultOpts(type), sOp: "==", sValue: "", sRaw: "",
            sOrig: "" })
        root.edited()
        Qt.callLater(() => {
            const row = statementRepeater.itemAt(statements.count - 1)
            if (row) {
                row.focusField()
                root.ensureVisible(row)
            }
        })
    }

    function removeStatement(index) {
        statements.remove(index)
        root.edited()
    }

    function edited() {
        root.dirty = true
        if (!root.busy) {
            root.message = ""
        }
    }

    /// Cancel and Esc: asks before discarding changes.
    function cancel() {
        if (root.busy) {
            return
        }
        if (root.dirty) {
            discardDialog.open()
        } else {
            root.close()
        }
    }

    /// nft-like text of the rule, for the preview.
    readonly property string preview: {
        const parts = []
        for (let i = 0; i < statementRepeater.count; i++) {
            const row = statementRepeater.itemAt(i)
            if (row) {
                parts.push(row.nft.length > 0 ? row.nft : "…")
            }
        }
        let verdict = root.service ? "accept" : root.target
        if (!root.service && root.params) {
            const p = root.paramsResult.value !== undefined ? root.paramsResult.value : "…"
            verdict = (root.target + " " + p).trim()
        }
        if (verdict.length > 0) {
            parts.push(verdict)
        }
        return parts.join(" ")
    }

    // ---- opening ------------------------------------------------------------------

    function resetForm(node, chains) {
        root.node = node
        root.chains = chains || []
        statementCatalogue.loadInterfaces(node)
        root.mode = "new"
        root.origRule = null
        root.location = null
        root.uuid = ""
        root.chainKey = ""
        root.chainAuto = true
        root.target = "accept"
        root.extraTarget = ""
        root.origParams = ""
        root.paramsTouched = false
        root.showErrors = false
        root.busy = false
        root._submitted = null
        root._token = -1
        root.message = ""
        statements.clear()
        descriptionField.text = ""
        enabledCheck.checked = true
        paramsField.text = ""
    }

    function fill(rule) {
        descriptionField.text = rule.Description || ""
        enabledCheck.checked = rule.Enabled === true
        const t = String(rule.Target || "").toLowerCase()
        if (!root.targets.some(x => x.value === t)) {
            root.extraTarget = t
        }
        root.target = t
        root.origParams = rule.TargetParameters || ""
        paramsField.text = root.paramsText(t, root.origParams)
        for (const e of rule.Expressions || []) {
            if (e && e.Statement) {
                statements.append(root.decode(e.Statement))
            }
        }
    }

    /// A new rule; `template` (a rule, optional) pre-fills it, `chainKey`
    /// (optional) picks its chain.
    function openNew(node, chains, template, chainKey) {
        root.resetForm(node, chains)
        if (template) {
            root.fill(template)
            root.origParams = ""
            root.paramsTouched = true
        } else {
            root.addStatement("dport")
        }
        root.chainKey = chainKey && root.chains.some(c => c.key === chainKey) ? chainKey : root.chainFor("input", root.target)
        if (root.chainKey.length === 0 && root.chainChoices.length > 0) {
            root.chainKey = root.chainChoices[0].key
        }
        root.chainAuto = !chainKey
        root.dirty = false
        root.open()
    }

    function openEdit(node, chains, location, rule) {
        root.resetForm(node, chains)
        root.mode = "edit"
        root.origRule = rule
        root.location = location
        root.uuid = rule.UUID || ""
        root.chainKey = location.group + ":" + location.chainIndex
        root.fill(rule)
        root.dirty = false
        root.open()
    }

    /// A service: accept the connections to a port of this host
    /// (inbound), or let it connect to a port without application rules
    /// (outbound, OpenSnitch's "exclude service").
    function openService(node, chains, inbound) {
        root.resetForm(node, chains)
        root.mode = inbound ? "service-in" : "service-out"
        root.chainKey = root.chainFor(inbound ? "input" : "output", "accept")
        root.addStatement("dport")
        root.dirty = false
        root.open()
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

    function newUuid() {
        const hex = "0123456789abcdef"
        let s = ""
        for (let i = 0; i < 36; i++) {
            if (i === 8 || i === 13 || i === 18 || i === 23) {
                s += "-"
            } else if (i === 14) {
                s += "4"
            } else if (i === 19) {
                s += hex[8 + Math.floor(Math.random() * 4)]
            } else {
                s += hex[Math.floor(Math.random() * 16)]
            }
        }
        return s
    }

    /// {rule} or {error, item}.
    function buildRule() {
        if (!root.currentChain) {
            return { error: qsTr("Choose the chain of the rule."), item: chainBox }
        }
        if (statements.count === 0) {
            return { error: qsTr("Add at least one statement."), item: addButton }
        }
        const expressions = []
        let service = ""
        for (let i = 0; i < statementRepeater.count; i++) {
            const row = statementRepeater.itemAt(i)
            if (row.error.length > 0) {
                return { error: row.error, item: row, inline: true }
            }
            expressions.push({ Statement: row.statement })
            if (!service && row.serviceText) {
                service = row.serviceText
            }
        }
        const p = root.paramsResult
        if (p.error) {
            return { error: p.error, item: paramsField, inline: true }
        }
        const base = root.origRule || { Table: "", Chain: "", Position: "0", Parameters: "" }
        const rule = Object.assign({}, base, {
            UUID: root.uuid.length > 0 ? root.uuid : root.newUuid(),
            Enabled: root.service ? true : enabledCheck.checked,
            // like upstream, a service names the rule when it has no description
            Description: descriptionField.text.length > 0 ? descriptionField.text : service,
            Expressions: expressions,
            Target: root.service ? "accept" : root.target,
            TargetParameters: root.service ? "" : p.value
        })
        return { rule: rule }
    }

    property var _submitted: null
    /// The answer finish() waits for (a late one, for a rule closed
    /// meanwhile, is ignored).
    property int _seq: 0
    property int _token: -1

    function save() {
        if (root.busy) {
            return
        }
        root.showErrors = true
        root.message = ""
        const b = root.buildRule()
        if (b.error) {
            if (!b.inline) {
                root.message = b.error
                root.messageType = Kirigami.MessageType.Error
            }
            if (b.item) {
                root.ensureVisible(b.item)
                if (b.item.focusField) {
                    b.item.focusField()
                } else {
                    b.item.forceActiveFocus()
                }
            }
            return
        }
        root.busy = true
        root._submitted = b.rule
        root._token = ++root._seq
        root.submitted({
            token: root._token,
            mode: root.editing ? "edit" : "new",
            node: root.node,
            chainKey: root.chainKey,
            // the chain's identity: the node's chains may change meanwhile
            chain: root.currentChain,
            location: root.location,
            uuid: root.uuid,
            rule: b.rule
        })
    }

    /// The page's answer to submission `token`. `kind`: "local" (nothing
    /// changed), "rule" (the daemon rejected this rule), "others" (it
    /// rejected other rules), "general", "sent" (all nodes: sent, but some
    /// nodes failed; `error` lists them), or "cancelled" (the page's
    /// question was cancelled: back to editing).
    function finish(token, ok, error, kind) {
        if (token !== root._token || !root.opened) {
            return
        }
        root._token = -1
        root.busy = false
        if (kind === "cancelled") {
            descriptionField.forceActiveFocus()
            return
        }
        const rule = root._submitted
        if (ok || kind === "others") {
            applicationWindow().notify(kind === "others"
                ? qsTr("Rule saved, but other rules of this node have errors")
                : root.editing ? qsTr("Firewall rule saved") : qsTr("Firewall rule added"), kind === "others" ? "long" : "short")
            root.close()
            return
        }
        if (kind !== "local" && rule && !root.editing) {
            // The nodes' configurations have the rule now: saving again
            // updates it (same UUID). "sent" (all nodes) stays a new rule,
            // added again to the nodes that failed or differ.
            if (kind !== "sent") {
                root.mode = "edit"
                root.location = null
            }
            root.origRule = rule
            root.origParams = rule.TargetParameters
            root.paramsTouched = false
            root.uuid = rule.UUID
        }
        // the node has these changes now (with errors); the form can't be
        // edited while saving
        if (kind !== "local") {
            root.dirty = false
        }
        // "sent": the page's text lists each node's error
        root.message = kind === "local" || kind === "sent" ? String(error)
            : qsTr("The daemon could not apply the rule: %1").arg(String(error))
        root.messageType = Kirigami.MessageType.Error
        root.ensureVisible(messageBox)
        // the field that had the focus lost it while the form was disabled
        descriptionField.forceActiveFocus()
    }

    title: root.service
        ? (root.mode === "service-in" ? qsTr("Allow Inbound Service") : qsTr("Exclude Outbound Service"))
        : root.editing ? qsTr("Edit Firewall Rule") : qsTr("New Firewall Rule")
    preferredWidth: Kirigami.Units.gridUnit * 42
    // Kirigami slides dialogs by 2 grid units while fading them: keep room
    // for that, a dialog pushed past the window edge gets resized in a loop
    maximumHeight: Math.max(Kirigami.Units.gridUnit * 12, absoluteMaximumHeight - Kirigami.Units.gridUnit * 4)
    padding: Kirigami.Units.largeSpacing
    // a click outside never closes it; Cancel and Esc ask before
    // discarding changes, and wait while it saves
    closePolicy: root.busy || root.dirty ? QQC2.Popup.NoAutoClose : QQC2.Popup.CloseOnEscape
    showCloseButton: false
    standardButtons: Kirigami.Dialog.NoButton
    customFooterActions: [
        Kirigami.Action {
            text: qsTr("Delete…")
            icon.name: "edit-delete"
            visible: root.editing && root.location !== null
            enabled: !root.busy
            // the page asks, above the editor, and closes it once deleted
            onTriggered: root.deleteRequested(root.location, root.uuid)
        },
        Kirigami.Action {
            text: root.editing ? qsTr("Save") : qsTr("Add")
            icon.name: root.editing ? "document-save" : "list-add"
            enabled: !root.busy && root.currentChain !== null
            onTriggered: root.save()
        },
        Kirigami.Action {
            text: qsTr("Cancel")
            icon.name: "dialog-cancel"
            enabled: !root.busy
            onTriggered: root.cancel()
        }
    ]

    Shortcut {
        sequences: [StandardKey.Cancel]
        enabled: root.opened && root.dirty && !root.busy
        onActivated: root.cancel()
    }
    footerLeadingComponent: QQC2.BusyIndicator {
        running: root.busy
        opacity: root.busy ? 1 : 0
        implicitWidth: Kirigami.Units.iconSizes.medium
        implicitHeight: Kirigami.Units.iconSizes.medium
    }

    onOpened: descriptionField.forceActiveFocus()
    onClosed: {
        addMenu.dismiss()
        paramsMenu.dismiss()
        discardDialog.close()
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.InlineMessage {
            id: messageBox
            Layout.fillWidth: true
            visible: text.length > 0
            type: root.message.length > 0 ? root.messageType : Kirigami.MessageType.Warning
            text: Format.plain(root.message.length > 0 ? root.message
                : root.chains.length === 0 ? qsTr("This node has no firewall chain: rules can't be added.")
                : root.mode === "service-in" && !root.currentChain ? qsTr("This node has no “filter_input” chain to add the rule to.")
                : root.mode === "service-out" && !root.currentChain ? qsTr("This node has no “mangle_output” chain to add the rule to.")
                : "")
        }

        Kirigami.FormLayout {
            id: generalForm
            Layout.fillWidth: true
            // no edits while saving: the answer would not cover them
            enabled: !root.busy
            twinFormLayouts: [actionForm]

            PlainLabel {
                Kirigami.FormData.label: qsTr("Node:")
                visible: root.multiNode
                text: root.nodeLabel
                elide: Text.ElideRight
                Layout.fillWidth: true
            }

            QQC2.TextField {
                id: descriptionField
                Kirigami.FormData.label: qsTr("Description:")
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                placeholderText: root.service ? qsTr("e.g. SSH server") : qsTr("Optional")
                Accessible.name: qsTr("Description")
                onTextEdited: root.edited()
                onAccepted: root.save()
            }

            QQC2.CheckBox {
                id: enabledCheck
                visible: !root.service
                text: qsTr("Enabled")
                checked: true
                onToggled: root.edited()
            }

            QQC2.ComboBox {
                id: chainBox
                Kirigami.FormData.label: qsTr("Chain:")
                visible: !root.editing && !root.service
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                model: root.chainChoices
                textRole: "label"
                valueRole: "key"
                currentIndex: root.chainChoices.findIndex(c => c.key === root.chainKey)
                displayText: currentIndex < 0 ? qsTr("Choose a chain…") : currentText
                onActivated: {
                    root.chainKey = currentValue
                    root.chainAuto = false
                    root.edited()
                }
                Accessible.name: qsTr("Chain")
            }
            PlainLabel {
                Kirigami.FormData.label: qsTr("Chain:")
                visible: root.editing || root.service
                Layout.fillWidth: true
                text: root.currentChain ? root.chainLabel(root.currentChain) : qsTr("None")
                elide: Text.ElideRight
            }
            PlainLabel {
                visible: !root.editing && !root.service && root.currentChain !== null
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                text: qsTr("New rules go first in their chain.")
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.smallSpacing
            spacing: Kirigami.Units.smallSpacing
            PlainHeading {
                level: 4
                text: root.service ? qsTr("Service") : qsTr("Match")
            }
            Kirigami.ContextualHelpButton {
                toolTipText: qsTr("You can use “,” or “-” to give several ports, addresses or values, or ranges:\nports: 22 or 22,443 or 50000-60000\nIPs: 192.168.1.1 or 192.168.1.30-192.168.1.130\nvalues: echo-reply,echo-request or new,established,related")
            }
            Kirigami.Separator {
                Layout.fillWidth: true
            }
        }

        PlainLabel {
            Layout.fillWidth: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 20
            wrapMode: Text.Wrap
            text: root.mode === "service-in" ? qsTr("Allow inbound connections to the selected port.")
                : root.mode === "service-out" ? qsTr("Allow outbound connections to the selected port. They are not checked by application rules and never prompted.")
                : statements.count > 1 ? qsTr("Packets matching all of these %n statements", "", statements.count)
                : statements.count === 1 ? qsTr("Packets matching this statement")
                : qsTr("Nothing yet: add at least one statement.")
            color: statements.count === 0 && root.showErrors ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
        }

        Repeater {
            id: statementRepeater
            model: ListModel {
                id: statements
            }
            delegate: FirewallStatementRow {
                required property int index
                required property string sType
                required property string sOpts
                required property string sOp
                required property string sValue
                required property string sRaw
                required property string sOrig

                Layout.fillWidth: true
                enabled: !root.busy
                catalogue: statementCatalogue
                initType: sType
                initOpts: sOpts
                initOp: sOp
                initValue: sValue
                raw: sRaw.length > 0 ? JSON.parse(sRaw) : null
                original: sOrig.length > 0 ? JSON.parse(sOrig) : null
                fixedType: root.service
                removable: !root.service
                showErrors: root.showErrors
                onEdited: root.edited()
                onRemoveRequested: root.removeStatement(index)
                onServiceChosen: text => {
                    if (descriptionField.text.length === 0) {
                        descriptionField.text = text
                    }
                }
                onAccepted: root.save()
            }
        }

        QQC2.Button {
            id: addButton
            visible: !root.service
            enabled: !root.busy
            text: qsTr("Add Statement")
            icon.name: "list-add"
            onClicked: addMenu.popup(addButton, 0, addButton.height)
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.smallSpacing
            visible: !root.service
            spacing: Kirigami.Units.smallSpacing
            PlainHeading {
                level: 4
                text: qsTr("Action")
            }
            Kirigami.Separator {
                Layout.fillWidth: true
            }
        }

        Kirigami.FormLayout {
            id: actionForm
            Layout.fillWidth: true
            visible: !root.service
            enabled: !root.busy
            twinFormLayouts: [generalForm]

            QQC2.ComboBox {
                id: targetBox
                Kirigami.FormData.label: qsTr("Verdict:")
                Layout.preferredWidth: Kirigami.Units.gridUnit * 12
                model: root.targetChoices
                textRole: "text"
                valueRole: "value"
                currentIndex: root.targetChoices.findIndex(t => t.value === root.target)
                onActivated: {
                    root.setTarget(currentValue)
                    root.edited()
                }
                Accessible.name: qsTr("Verdict")
            }

            RowLayout {
                Kirigami.FormData.label: root.params ? root.params.label : ""
                Kirigami.FormData.buddyFor: paramsField
                visible: root.params !== null
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                spacing: Kirigami.Units.smallSpacing
                PlainLabel {
                    visible: root.params !== null && root.params.prefix.length > 0
                    text: root.params ? root.params.prefix : ""
                    font.family: Kirigami.Theme.fixedWidthFont.family
                }
                QQC2.TextField {
                    id: paramsField
                    Layout.fillWidth: true
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 10
                    placeholderText: root.params ? root.params.placeholder : ""
                    Accessible.name: root.params ? root.params.label : ""
                    onTextEdited: {
                        root.paramsTouched = true
                        root.edited()
                    }
                    onAccepted: root.save()
                }
                QQC2.ToolButton {
                    id: paramsSuggest
                    visible: root.params !== null && root.params.suggestions !== undefined
                    icon.name: "view-list-details"
                    text: qsTr("Choose a value")
                    display: QQC2.AbstractButton.IconOnly
                    onClicked: paramsMenu.popup(paramsSuggest, 0, paramsSuggest.height)
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                }
            }
            PlainLabel {
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                visible: root.params !== null && root.paramsResult.error !== undefined && (root.paramsTouched || root.showErrors)
                text: root.paramsResult.error || ""
                color: Kirigami.Theme.negativeTextColor
                wrapMode: Text.Wrap
                font: Kirigami.Theme.smallFont
            }

            PlainLabel {
                visible: root.advice.length > 0
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                text: root.advice
                color: Kirigami.Theme.neutralTextColor
                wrapMode: Text.Wrap
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.smallSpacing
            spacing: Kirigami.Units.smallSpacing
            PlainHeading {
                level: 4
                text: qsTr("Preview")
            }
            Kirigami.Separator {
                Layout.fillWidth: true
            }
        }

        QQC2.Frame {
            Layout.fillWidth: true
            Kirigami.Theme.colorSet: Kirigami.Theme.View
            Kirigami.Theme.inherit: false
            background: Rectangle {
                color: Kirigami.Theme.backgroundColor
                radius: Kirigami.Units.cornerRadius
                border.width: 1
                border.color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, 0.15)
            }

            ColumnLayout {
                anchors.fill: parent
                spacing: Kirigami.Units.smallSpacing
                PlainLabel {
                    Layout.fillWidth: true
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 10
                    text: root.currentChain
                        ? qsTr("table %1 %2, chain %3%4").arg(root.currentChain.Family).arg(root.currentChain.Table)
                            .arg(root.currentChain.Name)
                            .arg(root.editing ? "" : qsTr(", first rule"))
                        : qsTr("No chain")
                    opacity: 0.7
                    font: Kirigami.Theme.smallFont
                    elide: Text.ElideRight
                }
                PlainLabel {
                    Layout.fillWidth: true
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 10
                    text: root.preview
                    font.family: Kirigami.Theme.fixedWidthFont.family
                    wrapMode: Text.WrapAnywhere
                    opacity: root.service || enabledCheck.checked ? 1 : 0.6
                    Accessible.name: qsTr("Preview")
                }
                PlainLabel {
                    visible: !root.service && !enabledCheck.checked
                    text: qsTr("Disabled: the daemon does not apply it.")
                    color: Kirigami.Theme.neutralTextColor
                    font: Kirigami.Theme.smallFont
                }
            }
        }
    }

    Kirigami.PromptDialog {
        id: discardDialog
        objectName: "discardDialog"
        title: qsTr("Discard Changes?")
        subtitle: root.editing ? qsTr("The changes to this rule are not saved.") : qsTr("This rule is not added yet.")
        preferredWidth: Kirigami.Units.gridUnit * 20
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.NoButton
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Discard")
                icon.name: "edit-delete"
                onTriggered: {
                    discardDialog.close()
                    root.close()
                }
            },
            Kirigami.Action {
                text: qsTr("Keep Editing")
                icon.name: "document-edit"
                onTriggered: discardDialog.close()
            }
        ]
    }

    component TypeMenu: QQC2.Menu {
        id: typeMenu
        property string group
        Instantiator {
            model: statementCatalogue.types.filter(t => t.group === typeMenu.group)
            delegate: QQC2.MenuItem {
                required property var modelData
                text: Format.plain(modelData.label)
                onTriggered: root.addStatement(modelData.key)
            }
            onObjectAdded: (index, object) => typeMenu.insertItem(index, object)
            onObjectRemoved: (index, object) => typeMenu.removeItem(object)
        }
    }

    QQC2.Menu {
        id: addMenu
        TypeMenu {
            title: statementCatalogue.groups[0].label
            group: statementCatalogue.groups[0].key
        }
        TypeMenu {
            title: statementCatalogue.groups[1].label
            group: statementCatalogue.groups[1].key
        }
        TypeMenu {
            title: statementCatalogue.groups[2].label
            group: statementCatalogue.groups[2].key
        }
        TypeMenu {
            title: statementCatalogue.groups[3].label
            group: statementCatalogue.groups[3].key
        }
        TypeMenu {
            title: statementCatalogue.groups[4].label
            group: statementCatalogue.groups[4].key
        }
        TypeMenu {
            title: statementCatalogue.groups[5].label
            group: statementCatalogue.groups[5].key
        }
    }

    QQC2.Menu {
        id: paramsMenu
        Instantiator {
            model: root.params && root.params.suggestions ? root.params.suggestions : []
            delegate: QQC2.MenuItem {
                required property string modelData
                text: Format.plain(modelData)
                onTriggered: {
                    paramsField.text = modelData
                    root.paramsTouched = true
                    root.edited()
                }
            }
            onObjectAdded: (index, object) => paramsMenu.insertItem(index, object)
            onObjectRemoved: (index, object) => paramsMenu.removeItem(object)
        }
    }
}
