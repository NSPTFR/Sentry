import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Every field of one connection event, with shortcuts to act on it.
Kirigami.Dialog {
    id: dialog

    /// The events row shown.
    property var event: ({})
    /// Display name of a node address.
    property var nodeName: addr => addr
    /// Whether a node address is a daemon on this host (its uids are this
    /// host's users).
    property var isLocal: addr => false
    /// Whether the event's node is connected (process details need it).
    property bool nodeOnline: false
    property bool multipleNodes: false

    signal createRuleRequested(var event)
    signal editRuleRequested(var event)
    signal copyRequested(string text)

    readonly property string process: event.process || ""
    readonly property string host: event.dst_host || ""
    /// Width of the values that wrap: without a limit, a long command line
    /// would widen the dialog to the window instead of wrapping.
    readonly property real valueWidth: Kirigami.Units.gridUnit * 22

    title: qsTr("Connection Details")
    preferredWidth: Kirigami.Units.gridUnit * 34
    maximumHeight: parent ? Math.round(parent.height * 0.85) : absoluteMaximumHeight
    standardButtons: Kirigami.Dialog.Close
    customFooterActions: [
        Kirigami.Action {
            text: qsTr("Edit Rule…")
            icon.name: "document-edit"
            visible: (dialog.event.rule || "").length > 0
            tooltip: qsTr("Edit the rule that matched this connection")
            onTriggered: {
                dialog.close()
                dialog.editRuleRequested(dialog.event)
            }
        },
        Kirigami.Action {
            text: qsTr("Create Rule…")
            icon.name: "list-add"
            onTriggered: {
                dialog.close()
                dialog.createRuleRequested(dialog.event)
            }
        }
    ]
    footerLeadingComponent: RowLayout {
        spacing: Kirigami.Units.smallSpacing
        QQC2.Button {
            text: qsTr("Copy")
            icon.name: "edit-copy"
            onClicked: dialog.copyRequested(dialog.detailsText(dialog.event))
        }
        QQC2.Button {
            visible: (dialog.event.pid || 0) > 0
            enabled: dialog.nodeOnline
            text: qsTr("Process Details")
            icon.name: "view-process-tree"
            QQC2.ToolTip.text: dialog.nodeOnline ? qsTr("Inspect the running process") : qsTr("The node is not connected")
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onClicked: {
                dialog.close()
                // the PID may belong to another program by now: the page
                // says so
                applicationWindow().pushPage("ProcessDetailsPage", {
                    node: dialog.event.node,
                    pid: dialog.event.pid,
                    expectedPath: dialog.event.process || ""
                })
            }
        }
    }

    function actionText(action) {
        switch (action) {
        case "allow": return qsTr("Allowed")
        case "deny": return qsTr("Denied")
        case "reject": return qsTr("Rejected")
        default: return action || qsTr("Unknown")
        }
    }

    function hostPort(ip, port) {
        const a = String(ip || "")
        return (a.indexOf(":") >= 0 ? "[" + a + "]" : a) + (port ? ":" + port : "")
    }

    /// The uid, with the user name for local nodes: uids belong to the
    /// daemon's host.
    function userText(e) {
        if (e.uid === undefined || e.uid === null) {
            return ""
        }
        const name = dialog.isLocal(e.node || "") ? Api.call("users.name", { uid: e.uid }) : null
        return name ? qsTr("%1 (%2)").arg(e.uid).arg(name) : String(e.uid)
    }

    function timeText(e) {
        return e.unixnano ? new Date(e.unixnano / 1e6).toLocaleString(Qt.locale(), Locale.LongFormat) : (e.time || "")
    }

    /// Plain-text summary of event `e`, for the clipboard.
    function detailsText(e) {
        const lines = [
            qsTr("Action: %1").arg(dialog.actionText(e.action)),
            qsTr("Time: %1").arg(dialog.timeText(e)),
            qsTr("Node: %1").arg(e.node || ""),
            qsTr("Rule: %1").arg(e.rule || ""),
            qsTr("Process: %1").arg(e.process || ""),
            qsTr("Command line: %1").arg(e.process_args || ""),
            qsTr("Working directory: %1").arg(e.process_cwd || ""),
            qsTr("Process ID: %1").arg(e.pid || 0),
            qsTr("User: %1").arg(dialog.userText(e)),
            qsTr("Connection: %1 %2 → %3").arg(String(e.protocol || "").toUpperCase())
                .arg(dialog.hostPort(e.src_ip, e.src_port))
                .arg(dialog.hostPort(e.dst_ip, e.dst_port) + (e.dst_host ? " (" + e.dst_host + ")" : ""))
        ]
        return lines.join("\n")
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        // Summary: what connected where, and what happened.
        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.largeSpacing
            Layout.leftMargin: Kirigami.Units.largeSpacing * 2
            Layout.rightMargin: Kirigami.Units.largeSpacing * 2
            spacing: Kirigami.Units.largeSpacing

            Kirigami.Icon {
                source: Format.basename(dialog.process)
                fallback: "application-x-executable"
                implicitWidth: Kirigami.Units.iconSizes.large
                implicitHeight: Kirigami.Units.iconSizes.large
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0
                Kirigami.Heading {
                    Layout.fillWidth: true
                    Layout.maximumWidth: dialog.valueWidth
                    level: 3
                    text: Format.basename(dialog.process) || qsTr("Unknown process")
                    elide: Text.ElideRight
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    Layout.maximumWidth: dialog.valueWidth
                    text: qsTr("%1 to %2").arg(String(dialog.event.protocol || "").toUpperCase())
                        .arg(dialog.hostPort(Format.destination(dialog.host, dialog.event.dst_ip), dialog.event.dst_port))
                    elide: Text.ElideMiddle
                    opacity: 0.8
                }
            }
            Kirigami.Chip {
                checkable: false
                closable: false
                interactive: false
                text: dialog.actionText(dialog.event.action)
                icon.name: Format.actionIcon(dialog.event.action)
                icon.color: Format.actionColor(dialog.event.action)
                iconMask: true
            }
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true
            Layout.leftMargin: Kirigami.Units.largeSpacing
            Layout.rightMargin: Kirigami.Units.largeSpacing
            Layout.bottomMargin: Kirigami.Units.largeSpacing

            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Time:")
                Layout.fillWidth: true
                Layout.maximumWidth: dialog.valueWidth
                text: dialog.timeText(dialog.event)
                wrapMode: Text.Wrap
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Node:")
                Layout.fillWidth: true
                Layout.maximumWidth: dialog.valueWidth
                visible: dialog.multipleNodes
                text: {
                    const addr = dialog.event.node || ""
                    const name = dialog.nodeName(addr)
                    return name && name !== addr ? qsTr("%1 (%2)").arg(name).arg(addr) : addr
                }
                wrapMode: Text.WrapAnywhere
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Rule:")
                Layout.fillWidth: true
                Layout.maximumWidth: dialog.valueWidth
                text: dialog.event.rule || qsTr("None")
                wrapMode: Text.WrapAnywhere
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Process")
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Executable:")
                Layout.fillWidth: true
                Layout.maximumWidth: dialog.valueWidth
                text: dialog.process || qsTr("Unknown")
                wrapMode: Text.WrapAnywhere
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Command line:")
                Layout.fillWidth: true
                Layout.maximumWidth: dialog.valueWidth
                visible: text.length > 0
                text: dialog.event.process_args || ""
                wrapMode: Text.WrapAnywhere
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Working directory:")
                Layout.fillWidth: true
                Layout.maximumWidth: dialog.valueWidth
                visible: text.length > 0
                text: dialog.event.process_cwd || ""
                wrapMode: Text.WrapAnywhere
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Process ID:")
                text: String(dialog.event.pid || 0)
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("User:")
                text: dialog.userText(dialog.event)
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Connection")
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Protocol:")
                text: String(dialog.event.protocol || "").toUpperCase()
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Source:")
                text: dialog.hostPort(dialog.event.src_ip, dialog.event.src_port)
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Destination host:")
                Layout.fillWidth: true
                Layout.maximumWidth: dialog.valueWidth
                visible: dialog.host.length > 0
                text: dialog.host
                wrapMode: Text.WrapAnywhere
            }
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Destination:")
                text: dialog.hostPort(dialog.event.dst_ip, dialog.event.dst_port)
            }
        }
    }
}
