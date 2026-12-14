import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// Editor of a daemon's configuration (its default-config.json), sent with
/// CHANGE_CONFIG. The keys it doesn't edit are kept as they are. With
/// several nodes, the changes can be applied to all of them: each node keeps
/// its own configuration and only gets the changed settings.
Kirigami.Dialog {
    id: dialog

    /// Emitted once the configuration was sent and acknowledged.
    signal saved()

    /// Address of the node being edited ("": a sample configuration).
    property string node: ""
    property string nodeName: ""
    /// The node's configuration as received.
    property var config: ({})
    /// Form values right after loading: the reference for changes.
    property var initial: ({})
    /// Connected nodes: [{addr, name}].
    property var onlineNodes: []
    property bool busy: false
    property string errorText: ""
    /// Bumped when the form shows another configuration: replies to an
    /// earlier Apply then leave the form alone.
    property int generation: 0
    /// The node sent a configuration that can be edited (a JSON object).
    property bool configValid: true
    /// Replies may arrive after the dialog is gone.
    property var _life: ({ alive: true })
    Component.onDestruction: _life.alive = false

    readonly property bool hasServer: dialog.config.Server !== null && typeof dialog.config.Server === "object"
    /// Current form values, by dotted JSON path.
    readonly property var values: dialog.readForm()
    readonly property var changedKeys: Object.keys(dialog.values).filter(k => dialog.values[k] !== dialog.initial[k])
    readonly property bool addressValid: String(dialog.values["Server.Address"] || "").trim().length > 0
    readonly property bool serverChanged: dialog.changedKeys.some(k => k.startsWith("Server.Address") || k.startsWith("Server.Authentication"))
    readonly property bool tls: authCombo.currentValue === "tls-simple" || authCombo.currentValue === "tls-mutual"
    /// The first of the DNS servers that is not one, if any.
    readonly property string badServer: dialog.serverList(dnsServers.text).find(s => !dialog.isServer(s)) || ""

    readonly property var monitorMethods: [
        { value: "proc", text: qsTr("/proc") },
        { value: "ebpf", text: qsTr("eBPF") }
    ]
    readonly property var logLevels: [
        { value: 0, text: qsTr("Debug") },
        { value: 1, text: qsTr("Info") },
        { value: 2, text: qsTr("Important") },
        { value: 3, text: qsTr("Warning") },
        { value: 4, text: qsTr("Error") },
        { value: 5, text: qsTr("Fatal") }
    ]
    readonly property var authTypes: [
        { value: "simple", text: qsTr("None (plain connection)") },
        { value: "tls-simple", text: qsTr("TLS") },
        { value: "tls-mutual", text: qsTr("Mutual TLS") }
    ]
    readonly property var clientAuthTypes: [
        { value: "no-client-cert", text: qsTr("No client certificate") },
        { value: "req-cert", text: qsTr("Request a certificate") },
        { value: "req-any-cert", text: qsTr("Require any certificate") },
        { value: "verify-cert", text: qsTr("Verify the certificate if given") },
        { value: "req-and-verify-cert", text: qsTr("Require and verify a certificate") }
    ]
    readonly property var dotModes: [
        { value: "", text: qsTr("systemd-resolved's default") },
        { value: "no", text: qsTr("No") },
        { value: "opportunistic", text: qsTr("When the server supports it") },
        { value: "yes", text: qsTr("Always (no answer otherwise)") }
    ]
    readonly property var dnssecModes: [
        { value: "", text: qsTr("systemd-resolved's default") },
        { value: "no", text: qsTr("No") },
        { value: "allow-downgrade", text: qsTr("When the server supports it") },
        { value: "yes", text: qsTr("Always (no answer otherwise)") }
    ]
    readonly property var firewalls: [
        { value: "nftables", text: qsTr("nftables") },
        { value: "iptables", text: qsTr("iptables") },
        { value: "none", text: qsTr("None (leave the system firewall alone)") }
    ]

    title: Format.plain(dialog.node
        ? qsTr("Configure %1").arg(dialog.nodeName || dialog.node)
        : qsTr("Node Configuration"))
    preferredWidth: Kirigami.Units.gridUnit * 34
    // room for the opening animation, which moves the dialog down
    maximumHeight: Math.min(Kirigami.Units.gridUnit * 36,
        (parent ? parent.height : Infinity) - Kirigami.Units.gridUnit * 5)
    padding: Kirigami.Units.largeSpacing
    standardButtons: Kirigami.Dialog.Cancel

    customFooterActions: [
        Kirigami.Action {
            text: applyAll.checked ? qsTr("Apply to All Nodes") : qsTr("Apply")
            icon.name: "dialog-ok-apply"
            enabled: dialog.node !== "" && dialog.configValid && !dialog.busy && dialog.addressValid
                && dialog.badServer === "" && dialog.changedKeys.length > 0
            onTriggered: dialog.apply()
        }
    ]

    // ---- JSON helpers -------------------------------------------------------

    function setPath(obj, key, value) {
        const parts = key.split(".")
        let o = obj
        for (let i = 0; i < parts.length - 1; i++) {
            if (o[parts[i]] === null || typeof o[parts[i]] !== "object") {
                o[parts[i]] = {}
            }
            o = o[parts[i]]
        }
        o[parts[parts.length - 1]] = value
    }

    /// The DNS servers of a text: separated by spaces or commas.
    function serverList(text) {
        return String(text || "").split(/[\s,]+/).filter(s => s.length > 0)
    }

    /// Whether `s` is a server as systemd-resolved takes them:
    /// address[:port][%interface][#name] (the daemon checks it too).
    function isServer(s) {
        const m = /^(?:\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?|([0-9.]+)(?::(\d{1,5}))?|([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*))(?:%[\w.-]{1,15})?(?:#[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?$/.exec(s)
        if (!m) {
            return false
        }
        const port = m[2] || m[4]
        if (port !== undefined && (Number(port) < 1 || Number(port) > 65535)) {
            return false
        }
        const v4 = m[3]
        return v4 === undefined || /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(v4)
            && v4.split(".").every(b => Number(b) <= 255)
    }

    /// Seconds of a Go duration ("15s", "1m30s", "500ms"); NaN if invalid.
    function durationSecs(text) {
        const s = String(text || "").trim()
        const re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g
        const scale = { ns: 1e-9, us: 1e-6, "µs": 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600 }
        let total = 0
        let consumed = 0
        let m
        while ((m = re.exec(s)) !== null) {
            total += parseFloat(m[1]) * scale[m[2]]
            consumed += m[0].length
        }
        return s.length > 0 && consumed === s.length ? total : NaN
    }

    /// Shows `value` in `combo`, whose choices are `list` ([{value, text}]).
    /// A value that is not one of them is added as is, so that it is kept.
    function setCombo(combo, list, value) {
        const i = list.findIndex(o => o.value === value)
        if (i >= 0 || value === undefined || value === null || value === "") {
            combo.model = list
            combo.currentIndex = Math.max(0, i)
        } else {
            combo.model = list.concat([{ value: value, text: String(value) }])
            combo.currentIndex = list.length
        }
    }

    function setEditable(combo, value) {
        const v = String(value || "")
        combo.currentIndex = combo.find(v)
        combo.editText = v
    }

    // ---- loading and saving -------------------------------------------------

    function openFor(addr) {
        dialog.onlineNodes = Api.query("nodes").filter(n => n.online).map(n => ({ addr: n.addr, name: n.name }))
        applyAll.checked = false
        dialog.load(addr)
        dialog.open()
    }

    function isObject(v) {
        return v !== null && v !== undefined && typeof v === "object" && !Array.isArray(v)
    }

    /// Loads the configuration of `addr` into the form, with the values the
    /// daemons use for missing keys.
    function load(addr) {
        // an Apply still running is for the previous configuration
        dialog.generation++
        dialog.busy = false
        let cfg = {}
        let logLevel = 1
        let local = false
        dialog.nodeName = ""
        dialog.configValid = true
        if (addr) {
            const n = Api.call("node.get", { node: addr })
            // a daemon that could not read its configuration file sends
            // none: there is nothing to edit
            dialog.configValid = n !== undefined && dialog.isObject(n.config)
            if (n) {
                cfg = dialog.isObject(n.config) ? n.config : {}
                logLevel = n.logLevel || 0
                local = n.local === true
                dialog.nodeName = n.name || ""
            }
        }
        dialog.errorText = ""
        dialog.node = addr || ""
        dialog.config = cfg
        nodeCombo.currentIndex = Math.max(0, dialog.onlineNodes.findIndex(n => n.addr === dialog.node))

        // upstream labels "deny" as "drop"
        const action = cfg.DefaultAction === "drop" ? "deny" : cfg.DefaultAction
        setCombo(actionCombo, Format.actions, action || "allow")
        setCombo(methodCombo, dialog.monitorMethods, cfg.ProcMonitorMethod || "proc")
        interceptUnknown.checked = cfg.InterceptUnknown === true
        setCombo(logLevelCombo, dialog.logLevels, cfg.LogLevel !== undefined && cfg.LogLevel !== null ? Number(cfg.LogLevel) : logLevel)
        logUtc.checked = cfg.LogUTC === true
        logMicro.checked = cfg.LogMicro === true

        // Without a Server section, the daemon got this application's
        // address from its command line: applying adds one, with the
        // address it uses (ours, for a daemon on this computer).
        const server = dialog.hasServer ? cfg.Server : {}
        const auth = dialog.isObject(server.Authentication) ? server.Authentication : {}
        const tlsOpts = dialog.isObject(auth.TLSOptions) ? auth.TLSOptions : {}
        const address = dialog.hasServer ? String(server.Address || "")
            : local || !addr ? String(Api.status.address || "") : ""
        addressCombo.model = [...new Set([address, Api.status.address || "", "unix:///tmp/sentry-ui.sock"].filter(a => a))]
        setEditable(addressCombo, address)
        setEditable(logFileCombo, server.LogFile || "")
        setCombo(authCombo, dialog.authTypes, auth.Type || "simple")
        caCert.text = tlsOpts.CACert || ""
        serverCert.text = tlsOpts.ServerCert || ""
        clientCert.text = tlsOpts.ClientCert || ""
        clientKey.text = tlsOpts.ClientKey || ""
        skipVerify.checked = tlsOpts.SkipVerify === true
        setCombo(clientAuthCombo, dialog.clientAuthTypes, tlsOpts.ClientAuthType || "no-client-cert")

        const rules = dialog.isObject(cfg.Rules) ? cfg.Rules : {}
        rulesPath.text = rules.Path || "/etc/sentryd/rules"
        checksums.checked = rules.EnableChecksums === true

        const fw = dialog.isObject(cfg.FwOptions) ? cfg.FwOptions : {}
        setCombo(firewallCombo, dialog.firewalls, cfg.Firewall || "nftables")
        const secs = durationSecs(fw.MonitorInterval)
        monitorInterval.value = isNaN(secs) ? 15 : Math.round(secs)
        // checked: block traffic when the daemon dies (no queue bypass,
        // the daemons' default)
        blockOnCrash.checked = fw.QueueBypass !== true

        const dns = dialog.isObject(cfg.DNS) ? cfg.DNS : {}
        const resolved = dialog.isObject(dns.Resolved) ? dns.Resolved : {}
        dnsRedirect.checked = dns.Redirect === true
        resolvedManage.checked = resolved.Manage === true
        dnsServers.text = (Array.isArray(resolved.Servers) ? resolved.Servers : []).join(" ")
        setCombo(dotCombo, dialog.dotModes, resolved.DNSOverTLS || "")
        setCombo(dnssecCombo, dialog.dnssecModes, resolved.DNSSEC || "")

        const internal = dialog.isObject(cfg.Internal) ? cfg.Internal : {}
        flushConns.checked = internal.FlushConnsOnStart === true
        gcPercent.value = internal.GCPercent !== undefined ? Number(internal.GCPercent) : 100
        const stats = dialog.isObject(cfg.Stats) ? cfg.Stats : {}
        maxEvents.value = stats.MaxEvents !== undefined ? Number(stats.MaxEvents) : 250
        maxStats.value = stats.MaxStats !== undefined ? Number(stats.MaxStats) : 50

        dialog.initial = dialog.readForm()
    }

    /// Form values by dotted JSON path.
    function readForm() {
        const v = {
            "DefaultAction": actionCombo.currentValue,
            "ProcMonitorMethod": methodCombo.currentValue,
            "InterceptUnknown": interceptUnknown.checked,
            "LogLevel": logLevelCombo.currentValue,
            "LogUTC": logUtc.checked,
            "LogMicro": logMicro.checked,
            "Firewall": firewallCombo.currentValue,
            "FwOptions.MonitorInterval": monitorInterval.value + "s",
            "FwOptions.QueueBypass": !blockOnCrash.checked,
            "DNS.Redirect": dnsRedirect.checked,
            "DNS.Resolved.Manage": resolvedManage.checked,
            "DNS.Resolved.Servers": dialog.serverList(dnsServers.text).join(" "),
            "DNS.Resolved.DNSOverTLS": dotCombo.currentValue,
            "DNS.Resolved.DNSSEC": dnssecCombo.currentValue,
            "Rules.Path": rulesPath.text,
            "Rules.EnableChecksums": checksums.checked,
            "Internal.FlushConnsOnStart": flushConns.checked,
            "Internal.GCPercent": gcPercent.value,
            "Stats.MaxEvents": maxEvents.value,
            "Stats.MaxStats": maxStats.value,
            "Server.Address": addressCombo.editText.trim(),
            "Server.LogFile": logFileCombo.editText.trim(),
            "Server.Authentication.Type": authCombo.currentValue,
            "Server.Authentication.TLSOptions.CACert": caCert.text,
            "Server.Authentication.TLSOptions.ServerCert": serverCert.text,
            "Server.Authentication.TLSOptions.ClientCert": clientCert.text,
            "Server.Authentication.TLSOptions.ClientKey": clientKey.text,
            "Server.Authentication.TLSOptions.SkipVerify": skipVerify.checked,
            "Server.Authentication.TLSOptions.ClientAuthType": clientAuthCombo.currentValue
        }
        return v
    }

    /// `base` (a node's configuration) with the form values of `keys`.
    function build(base, keys) {
        const cfg = JSON.parse(JSON.stringify(base))
        for (const k of keys) {
            // (a list in the configuration, a text in the form)
            const v = k === "DNS.Resolved.Servers" ? dialog.serverList(dialog.values[k]) : dialog.values[k]
            dialog.setPath(cfg, k, v)
        }
        return cfg
    }

    /// The configuration to send to `addr`, or an error message. Only the
    /// changed settings are written, on top of each node's own
    /// configuration: other keys, and defaults the daemon applies to
    /// missing keys, are left as they are.
    function configFor(addr) {
        if (addr === dialog.node) {
            // without a Server section the daemon would forget the address
            // it was started with: add it
            const keys = dialog.hasServer ? dialog.changedKeys
                : dialog.changedKeys.concat(dialog.changedKeys.indexOf("Server.Address") < 0 ? ["Server.Address"] : [])
            return { config: dialog.build(dialog.config, keys) }
        }
        const n = Api.call("node.get", { node: addr })
        const name = n && n.name ? n.name : addr
        if (!n) {
            return { error: qsTr("%1: unknown node").arg(addr) }
        }
        if (!dialog.isObject(n.config)) {
            return { error: qsTr("%1: this node did not send a readable configuration").arg(name) }
        }
        if (!dialog.isObject(n.config.Server)) {
            return { error: qsTr("%1: its configuration has no Server section; configure this node on its own").arg(name) }
        }
        return { config: dialog.build(n.config, dialog.changedKeys) }
    }

    function apply() {
        const targets = applyAll.checked ? dialog.onlineNodes.map(n => n.addr) : [dialog.node]
        const configs = targets.map(addr => dialog.configFor(addr))
        // A daemon whose server settings change may disconnect before it
        // replies: it is reconnecting, not failing.
        const reconnects = dialog.serverChanged || !dialog.hasServer
        const life = dialog._life
        dialog.busy = true
        dialog.errorText = ""
        let pending = targets.length
        const errors = []
        const reconnecting = []
        const generation = dialog.generation
        const node = dialog.node
        const name = dialog.nodeName || node
        // the window outlives the dialog: every outcome reaches the user,
        // even once the dialog is closed or destroyed (its page replaced)
        const win = applicationWindow()
        /// The form still shows this configuration.
        const current = () => generation === dialog.generation
        const done = () => {
            if (--pending > 0) {
                return
            }
            const alive = life.alive
            // errors are shown inline only on the form that was applied
            const shown = alive && current() && dialog.opened
            if (errors.length === 0) {
                if (alive) {
                    dialog.saved()
                }
                if (reconnecting.length > 0) {
                    win.notify(reconnecting.length > 1
                        ? qsTr("%n node(s) are reconnecting with the new server settings", "", reconnecting.length)
                        : qsTr("%1 is reconnecting with the new server settings").arg(reconnecting[0]))
                } else {
                    win.notify(targets.length > 1
                        ? qsTr("Configuration applied to %n node(s)", "", targets.length)
                        : qsTr("Configuration applied to %1").arg(name))
                }
            } else if (!shown) {
                win.notify(qsTr("The configuration could not be applied:\n%1").arg(errors.join("\n")), "long")
            }
            if (!alive || !current()) {
                return
            }
            dialog.busy = false
            if (errors.length > 0) {
                if (shown) {
                    dialog.errorText = errors.join("\n")
                }
                return
            }
            dialog.close()
        }
        targets.forEach((addr, i) => {
            if (configs[i].error) {
                errors.push(configs[i].error)
                done()
                return
            }
            Api.request("node.setConfig", { node: addr, config: configs[i].config }, (ok, result) => {
                const text = String(result)
                if (!ok && reconnects && /disconnected before replying|timeout waiting/.test(text)) {
                    reconnecting.push(addr === node ? name : addr)
                } else if (!ok) {
                    errors.push(text)
                }
                done()
            }, true)
        })
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.InlineMessage {
            visible: dialog.node === ""
            type: Kirigami.MessageType.Information
            text: qsTr("No node is connected: these are the default settings of a daemon.")
            Layout.fillWidth: true
        }

        Kirigami.InlineMessage {
            visible: dialog.node !== "" && !dialog.configValid
            type: Kirigami.MessageType.Error
            text: qsTr("This node did not send a readable configuration: it can't be edited here.")
            Layout.fillWidth: true
        }

        Kirigami.InlineMessage {
            visible: dialog.errorText.length > 0
            type: Kirigami.MessageType.Error
            text: Format.plain(qsTr("The configuration could not be applied:\n%1").arg(dialog.errorText))
            Layout.fillWidth: true
        }

        Kirigami.InlineMessage {
            visible: dialog.node !== "" && dialog.configValid && !dialog.hasServer
            type: Kirigami.MessageType.Warning
            text: qsTr("This configuration has no Server section: the daemon was given the address of this application on its command line. Applying adds a Server section with the address below; without one, the daemon would forget the address and disconnect.")
            Layout.fillWidth: true
        }

        Kirigami.InlineMessage {
            visible: dialog.serverChanged && dialog.addressValid
            type: Kirigami.MessageType.Warning
            text: Format.plain(qsTr("The daemon reconnects with the new server settings. If they don't match this application's (%1), the node will stay disconnected.").arg(Api.status.address || ""))
            Layout.fillWidth: true
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            QQC2.ComboBox {
                id: nodeCombo
                Kirigami.FormData.label: qsTr("Node:")
                visible: dialog.onlineNodes.length > 1
                // (the entries of a combo box are rich text in this style)
                model: dialog.onlineNodes.map(n => Format.plain(n.name ? qsTr("%1 (%2)").arg(n.name).arg(n.addr) : n.addr))
                enabled: !dialog.busy
                Layout.fillWidth: true
                onActivated: index => dialog.load(dialog.onlineNodes[index].addr)
            }

            QQC2.CheckBox {
                id: applyAll
                visible: dialog.onlineNodes.length > 1
                text: qsTr("Apply the changes to all the nodes")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("Every connected node gets the settings changed here; their other settings are kept.")
            }

            Kirigami.Separator {
                visible: dialog.onlineNodes.length > 1
                Kirigami.FormData.isSection: true
            }

            QQC2.ComboBox {
                id: actionCombo
                Kirigami.FormData.label: qsTr("Default action:")
                model: Format.actions
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }
            PlainLabel {
                text: qsTr("Applied to new connections while this daemon is not connected to a GUI.")
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }

            QQC2.ComboBox {
                id: methodCombo
                Kirigami.FormData.label: qsTr("Process monitor:")
                model: dialog.monitorMethods
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }
            PlainLabel {
                text: qsTr("eBPF also finds the programs that exit, or start another one, right after sending. If its probes cannot be loaded, the daemon uses /proc and says why.")
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }

            QQC2.CheckBox {
                id: interceptUnknown
                Kirigami.FormData.label: qsTr("Connections:")
                text: qsTr("Intercept connections of unknown processes")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("Ask about connections whose process can't be identified (InterceptUnknown), to debug invalid connections.")
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Logging")
            }

            QQC2.ComboBox {
                id: logLevelCombo
                Kirigami.FormData.label: qsTr("Level:")
                model: dialog.logLevels
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }

            QQC2.ComboBox {
                id: logFileCombo
                Kirigami.FormData.label: qsTr("File:")
                editable: true
                model: ["/var/log/sentryd.log", "/dev/stdout"]
                Layout.fillWidth: true
            }

            QQC2.CheckBox {
                id: logUtc
                Kirigami.FormData.label: qsTr("Timestamps:")
                text: qsTr("In UTC")
            }

            QQC2.CheckBox {
                id: logMicro
                text: qsTr("With microseconds")
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Connection to the GUI")
            }

            QQC2.ComboBox {
                id: addressCombo
                Kirigami.FormData.label: qsTr("Address:")
                editable: true
                Layout.fillWidth: true
                // The style's entries, shown as plain text: the first address
                // is the one of the node's configuration. (Not in the model:
                // choosing an entry puts the model's text in the field.)
                delegate: QQC2.MenuItem {
                    required property var modelData
                    required property int index
                    text: Format.plain(modelData)
                    highlighted: addressCombo.highlightedIndex === index
                }
            }
            PlainLabel {
                visible: !dialog.addressValid
                text: qsTr("The address can't be empty.")
                color: Kirigami.Theme.negativeTextColor
                font: Kirigami.Theme.smallFont
            }

            QQC2.ComboBox {
                id: authCombo
                Kirigami.FormData.label: qsTr("Authentication:")
                model: dialog.authTypes
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }

            QQC2.TextField {
                id: caCert
                Kirigami.FormData.label: qsTr("CA certificate:")
                enabled: dialog.tls
                placeholderText: qsTr("Path on the node")
                Layout.fillWidth: true
            }
            QQC2.TextField {
                id: serverCert
                Kirigami.FormData.label: qsTr("Server certificate:")
                enabled: dialog.tls
                placeholderText: qsTr("Path on the node")
                Layout.fillWidth: true
            }
            QQC2.TextField {
                id: clientCert
                Kirigami.FormData.label: qsTr("Client certificate:")
                enabled: dialog.tls
                placeholderText: qsTr("Path on the node")
                Layout.fillWidth: true
            }
            QQC2.TextField {
                id: clientKey
                Kirigami.FormData.label: qsTr("Client key:")
                enabled: dialog.tls
                placeholderText: qsTr("Path on the node")
                Layout.fillWidth: true
            }
            QQC2.ComboBox {
                id: clientAuthCombo
                Kirigami.FormData.label: qsTr("Client authentication:")
                enabled: dialog.tls
                model: dialog.clientAuthTypes
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }
            QQC2.CheckBox {
                id: skipVerify
                enabled: dialog.tls
                text: qsTr("Don't verify the certificates")
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Rules")
            }

            QQC2.TextField {
                id: rulesPath
                Kirigami.FormData.label: qsTr("Folder:")
                placeholderText: "/etc/sentryd/rules"
                Layout.fillWidth: true
            }

            QQC2.CheckBox {
                id: checksums
                text: qsTr("Verify the checksums of executables")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("Rules can match the MD5 hash of an executable; the daemon computes them when this is enabled.")
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Firewall")
            }

            QQC2.ComboBox {
                id: firewallCombo
                Kirigami.FormData.label: qsTr("Backend:")
                model: dialog.firewalls
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }

            RowLayout {
                Kirigami.FormData.label: qsTr("Check the rules every:")
                spacing: Kirigami.Units.smallSpacing
                QQC2.SpinBox {
                    id: monitorInterval
                    from: 1
                    to: 99999
                    editable: true
                }
                PlainLabel {
                    text: qsTr("seconds")
                }
            }

            QQC2.CheckBox {
                id: blockOnCrash
                Kirigami.FormData.label: qsTr("Safety:")
                text: qsTr("Block outgoing connections if the daemon dies unexpectedly")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("Without it, connections bypass the daemon's queue while it isn't running (QueueBypass).")
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("DNS")
            }

            QQC2.CheckBox {
                id: dnsRedirect
                Kirigami.FormData.label: qsTr("Queries:")
                text: qsTr("Send all DNS queries to systemd-resolved")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("DNS.Redirect: needs the firewall (nftables or iptables) and systemd-resolved.")
            }
            PlainLabel {
                text: qsTr("A query to another server goes to systemd-resolved instead; one that cannot (over IPv6, or DNS over TLS to another server) is refused. Both are in the daemon's log and in the events.")
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }

            QQC2.CheckBox {
                id: resolvedManage
                Kirigami.FormData.label: qsTr("Resolver:")
                text: qsTr("Manage systemd-resolved")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("DNS.Resolved: applied by sentryd-dns.service; see journalctl -u sentryd-dns.")
            }
            PlainLabel {
                text: qsTr("The daemon runs systemd-resolved as the system's resolver (/etc/resolv.conf points to it) with these settings. Unchecked, what it changed is put back.")
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }

            QQC2.TextField {
                id: dnsServers
                Kirigami.FormData.label: qsTr("Servers:")
                enabled: resolvedManage.checked
                placeholderText: qsTr("Those of the network")
                Layout.fillWidth: true
            }
            PlainLabel {
                visible: dialog.badServer !== ""
                text: qsTr("Not a server: %1").arg(dialog.badServer)
                color: Kirigami.Theme.negativeTextColor
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            PlainLabel {
                text: qsTr("Addresses separated by spaces, each followed if need be by :port, %interface, and #name: the name in the server's certificate, for DNS over TLS (1.1.1.1#cloudflare-dns.com).")
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }

            QQC2.ComboBox {
                id: dotCombo
                Kirigami.FormData.label: qsTr("DNS over TLS:")
                enabled: resolvedManage.checked
                model: dialog.dotModes
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }

            QQC2.ComboBox {
                id: dnssecCombo
                Kirigami.FormData.label: qsTr("DNSSEC:")
                enabled: resolvedManage.checked
                model: dialog.dnssecModes
                textRole: "text"
                valueRole: "value"
                implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Advanced")
            }

            QQC2.CheckBox {
                id: flushConns
                Kirigami.FormData.label: qsTr("Start-up:")
                text: qsTr("Close existing connections when the daemon starts")
            }

            QQC2.SpinBox {
                id: gcPercent
                Kirigami.FormData.label: qsTr("Garbage collector:")
                from: 0
                to: 200
                editable: true
                textFromValue: (value, locale) => qsTr("%1%").arg(value)
                valueFromText: (text, locale) => parseInt(text) || 0
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("Memory growth that triggers a collection (GCPercent): lower values use less memory and more CPU.")
            }

            QQC2.SpinBox {
                id: maxEvents
                Kirigami.FormData.label: qsTr("Events queue:")
                from: 0
                to: 999999
                editable: true
            }

            QQC2.SpinBox {
                id: maxStats
                Kirigami.FormData.label: qsTr("Statistics entries:")
                from: 0
                to: 999999
                editable: true
            }
        }
    }
}
