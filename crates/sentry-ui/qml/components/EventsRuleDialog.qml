import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Creates a rule from a stored connection event. The user picks the action,
/// the duration and what to match; the core builds the rule exactly like
/// answering that connection's prompt would (same conditions, same name),
/// and the generated rule is shown before it is sent.
Kirigami.Dialog {
    id: dialog

    /// The events row the rule is built from.
    property var event: ({})
    /// Addresses of the connected nodes.
    property var onlineNodes: []
    /// Display name of a node address.
    property var nodeName: addr => addr
    /// Whether a node address is a daemon on this host (its uids are this
    /// host's users).
    property var isLocal: addr => false

    /// "Edit in Rule Editor…": the full editor, filled with this rule.
    signal editRequested(string node, var rule)

    property string action: ""
    property string duration: "always"
    property string target: ""
    property bool checkDstPort: false
    property bool checkProtocol: false
    property bool checkUid: false
    property bool checkDstIp: false
    property bool allNodes: false

    /// {rule, summary, answer, targets, ipTargets, protocols} from
    /// rules.fromEvent.
    property var preview: null
    property var targets: []
    /// The protocols the protocol condition can match, without their IP
    /// version ("tcp", "udp"...: the core's offered_protocols).
    property var protocolChoices: []
    /// Those checked, in that order.
    property var protoSet: []
    property bool saving: false
    /// Why the daemons would refuse the rule (rules.validate), or "".
    property string ruleError: ""

    readonly property bool nodeOnline: onlineNodes.indexOf(event.node) >= 0
    readonly property bool canSave: preview !== null && !saving && ruleError.length === 0
        && (allNodes ? onlineNodes.length > 0 : nodeOnline)
    /// The event's protocol without its IP version ("UDP" for UDP6): the
    /// protocol condition matches it over IPv4 and IPv6.
    readonly property string protoFamily: {
        const p = String(event.protocol || "").toUpperCase()
        return /^[A-Z0-9]+$/.test(p) ? p.replace(/6$/, "") : ""
    }
    /// The event's protocol is not checked: the rule will not match
    /// connections like this one.
    readonly property bool protoMissesOwn: checkProtocol && protoSet.length > 0 && protoFamily !== ""
        && protoSet.indexOf(protoFamily.toLowerCase()) < 0
    readonly property bool targetIsDestination: /^(dst_ip|simple_host|regex_host:|regex_ip:|dst_network:)/.test(target)

    title: qsTr("Create Rule")
    preferredWidth: Kirigami.Units.gridUnit * 32
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: [
        Kirigami.Action {
            text: qsTr("Edit in Rule Editor…")
            icon.name: "document-edit"
            tooltip: qsTr("Refine this rule with every condition the rule editor offers")
            enabled: dialog.preview !== null
            onTriggered: {
                const rule = dialog.preview.rule
                dialog.close()
                dialog.editRequested(dialog.event.node || "", rule)
            }
        },
        Kirigami.Action {
            text: qsTr("Create Rule")
            icon.name: "dialog-ok-apply"
            enabled: dialog.canSave
            onTriggered: dialog.save()
        }
    ]

    /// Opens the dialog for `ev`; `action` and `target` preselect the
    /// choices (empty: the prompt defaults from the settings).
    function openFor(ev, action, target) {
        dialog.event = ev || ({})
        dialog.action = action || ""
        dialog.duration = "always"
        dialog.target = target || ""
        dialog.checkDstPort = false
        dialog.checkProtocol = false
        dialog.protoSet = dialog.ownProtocols()
        dialog.checkUid = false
        dialog.checkDstIp = false
        dialog.allNodes = false
        dialog.saving = false
        dialog.targets = []
        dialog.rebuild()
        dialog.targets = dialog.preview ? dialog.preview.targets : []
        dialog.protocolChoices = dialog.preview && dialog.preview.protocols ? dialog.preview.protocols
            : dialog.ownProtocols()
        dialog.open()
    }

    /// The event's protocol, as the only one checked.
    function ownProtocols() {
        return dialog.protoFamily !== "" ? [dialog.protoFamily.toLowerCase()] : []
    }

    /// Checks or unchecks protocol `p`; the condition is on while one is.
    function toggleProtocol(p, on) {
        dialog.protoSet = dialog.protocolChoices.filter(x => x === p ? on : dialog.protoSet.indexOf(x) >= 0)
        dialog.checkProtocol = dialog.protoSet.length > 0
        dialog.rebuild()
    }

    function rebuild() {
        const p = Api.call("rules.fromEvent", {
            event: dialog.event,
            action: dialog.action,
            duration: dialog.duration,
            target: dialog.target,
            checkDstPort: dialog.checkDstPort && dialog.target !== "dst_port" && (dialog.event.dst_port || 0) > 0,
            checkProtocol: dialog.checkProtocol && dialog.protoSet.length > 0,
            protocols: dialog.protoSet,
            checkUid: dialog.checkUid && dialog.target !== "user_id",
            checkDstIp: dialog.checkDstIp && !dialog.targetIsDestination
        })
        dialog.preview = p || null
        if (p) {
            dialog.action = p.answer.action
            dialog.target = p.answer.target
        }
        const v = p ? Api.call("rules.validate", { rule: p.rule }) : undefined
        dialog.ruleError = v && v.valid === false ? String(v.error || "") : ""
    }

    function save() {
        const rule = dialog.preview.rule
        const args = dialog.allNodes ? { all: true, rule: rule } : { node: dialog.event.node, rule: rule }
        dialog.saving = true
        Api.request("rules.save", args, (ok, result) => {
            dialog.saving = false
            if (ok) {
                applicationWindow().notify(qsTr("Rule “%1” created").arg(rule.name))
                dialog.close()
            }
        }, dialog)
    }

    /// The uid, with the user name for local nodes: uids belong to the
    /// daemon's host.
    function userText(uid) {
        const name = dialog.isLocal(dialog.event.node || "") ? Api.call("users.name", { uid: Number(uid) }) : null
        return name ? qsTr("%1 (%2)").arg(uid).arg(name) : String(uid)
    }

    /// A translated, self-explanatory label for a target from the core.
    function targetText(t) {
        const k = t.key
        if (k === "process_path") return qsTr("Executable: %1").arg(t.data)
        if (k === "process_args") return qsTr("Command line: %1").arg(t.data)
        if (k === "process_id") return qsTr("Process ID: %1").arg(t.data)
        if (k === "user_id") return qsTr("User: %1").arg(userText(t.data))
        if (k === "dst_port") return qsTr("Destination port: %1").arg(t.data)
        if (k === "dst_ip") return qsTr("Destination address: %1").arg(t.data)
        if (k === "simple_host") return qsTr("Destination host: %1").arg(t.data)
        if (k.startsWith("regex_host:")) return qsTr("Domain: *.%1").arg(k.substring(11))
        if (k.startsWith("regex_ip:")) return qsTr("Addresses: %1.*").arg(k.substring(9))
        if (k.startsWith("dst_network:")) return qsTr("Network: %1").arg(k.substring(12))
        return t.label
    }

    readonly property var durations: Format.durations.filter(d => d.value !== "once")
    /// Targets with something to match (e.g. no executable for a kernel
    /// connection).
    readonly property var targetItems: dialog.targets.filter(t => String(t.data || "").length > 0 || t.key === dialog.target)
        .map(t => ({ value: t.key, text: Format.plain(dialog.targetText(t)) }))

    ColumnLayout {
        spacing: 0

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.largeSpacing
            type: Kirigami.MessageType.Warning
            visible: !dialog.allNodes && !dialog.nodeOnline
            text: Format.plain(qsTr("%1 is not connected: the rule can't be sent to it.").arg(dialog.nodeName(dialog.event.node || "")))
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.largeSpacing
            Layout.maximumWidth: Kirigami.Units.gridUnit * 30
            type: Kirigami.MessageType.Error
            visible: dialog.ruleError.length > 0
            text: Format.plain(qsTr("This rule can't be created: %1. Choose something else to match.").arg(dialog.ruleError))
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.largeSpacing

            QQC2.ComboBox {
                id: actionCombo
                Kirigami.FormData.label: qsTr("Action:")
                model: Format.actions
                textRole: "text"
                valueRole: "value"
                currentIndex: Format.indexOfValue(Format.actions, dialog.action)
                onActivated: {
                    dialog.action = currentValue
                    dialog.rebuild()
                }
            }
            QQC2.ComboBox {
                Kirigami.FormData.label: qsTr("Duration:")
                model: dialog.durations
                textRole: "text"
                valueRole: "value"
                currentIndex: Format.indexOfValue(dialog.durations, dialog.duration)
                onActivated: {
                    dialog.duration = currentValue
                    dialog.rebuild()
                }
            }
            QQC2.ComboBox {
                id: targetCombo
                Kirigami.FormData.label: qsTr("Match:")
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                model: dialog.targetItems
                textRole: "text"
                valueRole: "value"
                currentIndex: Format.indexOfValue(dialog.targetItems, dialog.target)
                onActivated: {
                    dialog.target = currentValue
                    dialog.rebuild()
                }
            }
            // one of them is hidden when it is the main condition: grouped so
            // the label stays
            ColumnLayout {
                Kirigami.FormData.label: qsTr("Also require:")
                Kirigami.FormData.buddyFor: portCheck.visible ? portCheck : protoRow.visible ? protoCheck
                    : uidCheck.visible ? uidCheck : dstCheck
                spacing: 0
                QQC2.CheckBox {
                    id: portCheck
                    // port-less events (ICMP): no "dest.port is 0" condition
                    visible: dialog.target !== "dst_port" && (dialog.event.dst_port || 0) > 0
                    text: qsTr("Destination port %1").arg(dialog.event.dst_port || 0)
                    checked: dialog.checkDstPort
                    onToggled: {
                        dialog.checkDstPort = checked
                        dialog.rebuild()
                    }
                }
                RowLayout {
                    id: protoRow
                    visible: dialog.protocolChoices.length > 0
                    spacing: Kirigami.Units.largeSpacing
                    Layout.fillWidth: true

                    QQC2.CheckBox {
                        id: protoCheck
                        text: qsTr("Protocol")
                        Layout.alignment: Qt.AlignTop
                        checked: dialog.checkProtocol
                        onToggled: {
                            if (checked && dialog.protoSet.length === 0) {
                                dialog.protoSet = dialog.ownProtocols()
                            }
                            dialog.checkProtocol = checked
                            // (the protocols' boxes change it too)
                            checked = Qt.binding(() => dialog.checkProtocol)
                            dialog.rebuild()
                        }
                        QQC2.ToolTip.visible: hovered
                        QQC2.ToolTip.text: qsTr("The protocols checked beside, over IPv4 and IPv6")
                        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    }
                    // any protocol, the event's checked first
                    Flow {
                        spacing: Kirigami.Units.smallSpacing
                        Layout.fillWidth: true

                        Repeater {
                            model: dialog.protocolChoices

                            QQC2.CheckBox {
                                required property string modelData
                                text: Format.protocolName(modelData)
                                checked: dialog.protoSet.indexOf(modelData) >= 0
                                Accessible.name: qsTr("Protocol %1").arg(text)
                                onToggled: {
                                    dialog.toggleProtocol(modelData, checked)
                                    // (keeps following the choices)
                                    checked = Qt.binding(() => dialog.protoSet.indexOf(modelData) >= 0)
                                }
                            }
                        }
                    }
                }
                PlainLabel {
                    visible: protoRow.visible && dialog.protoMissesOwn
                    text: qsTr("%1 is not checked: the rule will not match connections like this one.").arg(dialog.protoFamily)
                    color: Kirigami.Theme.neutralTextColor
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                    Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                }
                QQC2.CheckBox {
                    id: uidCheck
                    visible: dialog.target !== "user_id"
                    text: Format.plain(qsTr("User %1").arg(dialog.userText(dialog.event.uid || 0)))
                    checked: dialog.checkUid
                    onToggled: {
                        dialog.checkUid = checked
                        dialog.rebuild()
                    }
                }
                QQC2.CheckBox {
                    id: dstCheck
                    visible: !dialog.targetIsDestination
                    text: Format.plain(qsTr("Destination %1").arg(Format.destination(dialog.event.dst_host, dialog.event.dst_ip) || ""))
                    checked: dialog.checkDstIp
                    onToggled: {
                        dialog.checkDstIp = checked
                        dialog.rebuild()
                    }
                }
            }
            QQC2.CheckBox {
                Kirigami.FormData.label: qsTr("Apply to:")
                visible: dialog.onlineNodes.length > 1
                text: qsTr("All connected nodes")
                checked: dialog.allNodes
                onToggled: dialog.allNodes = checked
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Rule")
            }
            PlainSelectableLabel {
                Kirigami.FormData.label: qsTr("Name:")
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                text: dialog.preview ? dialog.preview.rule.name : ""
                wrapMode: Text.WrapAnywhere
            }
            PlainSelectableLabel {
                Kirigami.FormData.label: qsTr("Condition:")
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                text: dialog.preview ? dialog.preview.summary : ""
                wrapMode: Text.Wrap
            }
        }
    }
}
