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

    property string action: ""
    property string duration: "always"
    property string target: ""
    property bool checkDstPort: false
    property bool checkUid: false
    property bool checkDstIp: false
    property bool allNodes: false

    /// {rule, summary, answer, targets, ipTargets} from rules.fromEvent.
    property var preview: null
    property var targets: []
    property bool saving: false

    readonly property bool nodeOnline: onlineNodes.indexOf(event.node) >= 0
    readonly property bool canSave: preview !== null && !saving
        && (allNodes ? onlineNodes.length > 0 : nodeOnline)
    readonly property bool targetIsDestination: /^(dst_ip|simple_host|regex_host:|regex_ip:|dst_network:)/.test(target)

    title: qsTr("Create Rule")
    preferredWidth: Kirigami.Units.gridUnit * 32
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: [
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
        dialog.checkUid = false
        dialog.checkDstIp = false
        dialog.allNodes = false
        dialog.saving = false
        dialog.targets = []
        dialog.rebuild()
        dialog.targets = dialog.preview ? dialog.preview.targets : []
        dialog.open()
    }

    function rebuild() {
        const p = Api.call("rules.fromEvent", {
            event: dialog.event,
            action: dialog.action,
            duration: dialog.duration,
            target: dialog.target,
            checkDstPort: dialog.checkDstPort && dialog.target !== "dst_port",
            checkUid: dialog.checkUid && dialog.target !== "user_id",
            checkDstIp: dialog.checkDstIp && !dialog.targetIsDestination
        })
        dialog.preview = p || null
        if (p) {
            dialog.action = p.answer.action
            dialog.target = p.answer.target
        }
    }

    function save() {
        const rule = dialog.preview.rule
        const args = dialog.allNodes ? { all: true, rule: rule } : { node: dialog.event.node, rule: rule }
        dialog.saving = true
        Api.request("rules.save", args, (ok, result) => {
            dialog.saving = false
            if (ok) {
                applicationWindow().showPassiveNotification(qsTr("Rule “%1” created").arg(rule.name))
                dialog.close()
            }
        }, dialog)
    }

    /// The uid, with the user name for local nodes: uids belong to the
    /// daemon's host.
    function userText(uid) {
        const local = String(dialog.event.node || "").startsWith("unix:")
        const name = local ? Api.call("users.name", { uid: Number(uid) }) : null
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
    readonly property var targetItems: dialog.targets.map(t => ({ value: t.key, text: dialog.targetText(t) }))

    ColumnLayout {
        spacing: 0

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.largeSpacing
            type: Kirigami.MessageType.Warning
            visible: !dialog.allNodes && !dialog.nodeOnline
            text: qsTr("%1 is not connected: the rule can't be sent to it.").arg(dialog.nodeName(dialog.event.node || ""))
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
                Kirigami.FormData.buddyFor: portCheck.visible ? portCheck : uidCheck
                spacing: 0
                QQC2.CheckBox {
                    id: portCheck
                    visible: dialog.target !== "dst_port"
                    text: qsTr("Destination port %1").arg(dialog.event.dst_port || 0)
                    checked: dialog.checkDstPort
                    onToggled: {
                        dialog.checkDstPort = checked
                        dialog.rebuild()
                    }
                }
                QQC2.CheckBox {
                    id: uidCheck
                    visible: dialog.target !== "user_id"
                    text: qsTr("User %1").arg(dialog.userText(dialog.event.uid || 0))
                    checked: dialog.checkUid
                    onToggled: {
                        dialog.checkUid = checked
                        dialog.rebuild()
                    }
                }
                QQC2.CheckBox {
                    visible: !dialog.targetIsDestination
                    text: qsTr("Destination %1").arg(Format.destination(dialog.event.dst_host, dialog.event.dst_ip) || "")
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
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Name:")
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                text: dialog.preview ? dialog.preview.rule.name : ""
                wrapMode: Text.WrapAnywhere
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Condition:")
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                text: dialog.preview ? dialog.preview.summary : ""
                wrapMode: Text.Wrap
            }
        }
    }
}
