import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

/// The state of a node's systemd-resolved (the daemon's resolved-monitor
/// task), as `resolvectl status`, `show-server-state` and `statistics`
/// show it, refreshed periodically: its settings, global and per
/// interface, its servers, its statistics, and what the daemon does with
/// it.
Kirigami.ScrollablePage {
    id: page

    property string node
    property var nodeRow: null
    /// DNS of the node's configuration (DNS.Resolved.Manage...).
    property var dnsConfig: ({})
    readonly property string interval: "5s"

    property string taskId: ""
    property int retries: 0
    property string errorText: ""
    /// The last state the daemon sent, and when.
    property var status: null
    property bool loaded: false
    property date updated

    readonly property bool nodeOnline: page.nodeRow !== null && page.nodeRow.online === true
    readonly property bool windowShown: {
        const w = applicationWindow()
        return w ? w.visible : false
    }
    readonly property bool wanted: page.visible && page.windowShown && page.nodeOnline
        && (page.Kirigami.ColumnView.view ? page.Kirigami.ColumnView.inViewport : true)

    /// The state is shown: it came, and the node is still there.
    readonly property bool showing: page.nodeOnline && page.loaded && page.errorText === ""
    readonly property bool running: page.loaded && page.status.Running === true
    /// Its configurations and servers: replaced only when they change, so
    /// that their rows are not made again at each update.
    property var configs: []
    property var servers: []
    /// The global configuration, the interfaces with DNS settings, the
    /// names of the others.
    readonly property var global: page.configs.find(c => !c.ifname && !c.delegate) || null
    readonly property var links: page.configs.filter(c => (c.ifname || c.delegate) && page.hasDns(c))
    readonly property var quietLinks: page.configs.filter(c => c.ifname && !page.hasDns(c)).map(c => c.ifname)
    readonly property var stats: page.loaded && page.status.Statistics ? page.status.Statistics : null
    readonly property var errors: page.loaded && page.status.Errors ? page.status.Errors : ({})

    title: Format.plain(page.nodeRow && page.nodeRow.name
        ? qsTr("systemd-resolved of %1").arg(page.nodeRow.name) : qsTr("systemd-resolved"))

    /// A value of the form. Its width is only a hint (see NodeConfigDialog's
    /// Hint): Kirigami's FormLayout would lay a long one out wider than the
    /// page.
    component Value: PlainLabel {
        wrapMode: Text.Wrap
        Layout.fillWidth: true
        Layout.preferredWidth: Kirigami.Units.gridUnit * 24
    }

    /// An explanation, under a value.
    component Hint: Value {
        font: Kirigami.Theme.smallFont
        color: Kirigami.Theme.disabledTextColor
    }

    /// Why a part is missing.
    component Problem: Value {
        color: Kirigami.Theme.neutralTextColor
    }

    // ---- display helpers ----------------------------------------------------

    /// A list of the daemon's data as an array: in a delegate's modelData,
    /// its arrays are sequences (Array.isArray is false).
    function list(v) {
        return v !== null && typeof v === "object" && typeof v.length === "number" ? Array.from(v) : []
    }

    /// Whether a configuration has something to say: servers, domains or
    /// protocols in use.
    function hasDns(c) {
        return page.list(c.servers).length > 0 || page.list(c.searchDomains).length > 0
            || page.list(c.scopes).length > 0 || !!c.currentServer
    }

    function ipv6Text(bytes) {
        const groups = []
        for (let i = 0; i + 1 < bytes.length; i += 2) {
            groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16))
        }
        return groups.join(":")
    }

    /// A server (DNSServer), as resolved.conf writes them.
    function serverText(s) {
        if (!s) {
            return ""
        }
        const v6 = s.family === 10
        const bytes = page.list(s.address)
        let a = s.addressString || (bytes.length > 0 ? (v6 ? page.ipv6Text(bytes) : bytes.join(".")) : "?")
        if (s.port && s.port !== 53) {
            a = (v6 ? "[" + a + "]" : a) + ":" + s.port
        }
        if (s.name) {
            a += "#" + s.name
        }
        return s.accessible === false ? qsTr("%1 (unreachable)").arg(a) : a
    }

    function serversText(servers) {
        const l = page.list(servers)
        return l.length > 0 ? l.map(s => page.serverText(s)).join("\n") : qsTr("None")
    }

    function domainsText(domains) {
        const l = page.list(domains)
        return l.length > 0 ? l.map(d => (d.routeOnly ? "~" : "") + d.name).join(" ") : qsTr("None")
    }

    /// The protocols in use (DNSScope): "DNS, LLMNR (IPv4)"...
    function scopesText(scopes) {
        const l = page.list(scopes)
        if (l.length === 0) {
            return qsTr("None")
        }
        const names = { dns: "DNS", llmnr: "LLMNR", mdns: qsTr("Multicast DNS") }
        const family = { 2: qsTr("IPv4"), 10: qsTr("IPv6") }
        return l.map(s => {
            const n = names[s.protocol] || String(s.protocol)
            return family[s.family] ? qsTr("%1 (%2)").arg(n).arg(family[s.family]) : n
        }).join(", ")
    }

    function modeText(kind, value) {
        if (value === undefined || value === null || value === "") {
            return "–"
        }
        const texts = {
            dnssec: { yes: qsTr("Always (no answer otherwise)"), "allow-downgrade": qsTr("When the server supports it"), no: qsTr("No") },
            dnsOverTLS: { yes: qsTr("Always (no answer otherwise)"), opportunistic: qsTr("When the server supports it"), no: qsTr("No") },
            support: { yes: qsTr("Resolve and answer"), resolve: qsTr("Resolve only"), no: qsTr("No") }
        }
        return (texts[kind] || {})[value] || String(value)
    }

    function resolvConfText(mode) {
        switch (mode) {
        case "stub": return qsTr("Points to its stub (127.0.0.53)")
        case "static": return qsTr("Points to its stub (systemd's static file)")
        case "uplink": return qsTr("Lists its servers: the programs that read it ask them without it")
        case "missing": return qsTr("Missing")
        case "foreign": return qsTr("Not systemd-resolved's: the programs that read it don't ask it")
        default: return mode ? String(mode) : "–"
        }
    }

    /// A server of DumpServerState, and what it is.
    function serverLabel(s) {
        const name = String(s.Server || "?")
        return s.Type === "fallback" ? qsTr("%1 (fallback)").arg(name)
            : s.Interface ? qsTr("%1 (%2)").arg(name).arg(s.Interface)
            : name
    }

    /// How systemd-resolved talks to a server, and what went wrong.
    function serverState(s) {
        const parts = []
        const verified = s.VerifiedFeatureLevel && s.VerifiedFeatureLevel !== "n/a"
        parts.push(verified ? qsTr("Over %1").arg(s.VerifiedFeatureLevel)
            : qsTr("Not asked yet (%1 possible)").arg(s.PossibleFeatureLevel || "?"))
        if (s.DNSSECSupported === false) {
            parts.push(qsTr("without DNSSEC"))
        }
        if (s.FailedUDPAttempts > 0 || s.FailedTCPAttempts > 0) {
            parts.push(qsTr("%1 failed attempts over UDP, %2 over TCP").arg(s.FailedUDPAttempts || 0).arg(s.FailedTCPAttempts || 0))
        }
        const flaws = [
            [s.PacketTruncated, qsTr("truncated answers")],
            [s.PacketBadOpt, qsTr("bad EDNS0 options")],
            [s.PacketRRSIGMissing, qsTr("signatures missing")],
            [s.PacketInvalid, qsTr("invalid answers")],
            [s.PacketDoOff, qsTr("DNSSEC records refused")]
        ].filter(f => f[0] === true).map(f => f[1])
        return parts.concat(flaws).join(", ")
    }

    /// `n`, and how many of them were answered from stale records.
    function withStale(n, stale) {
        return stale > 0 ? qsTr("%1, %2 of them answered from expired records").arg(n).arg(stale) : String(n)
    }

    function cacheText(c) {
        const asked = (c.hits || 0) + (c.misses || 0)
        const rate = asked > 0 ? qsTr(" (%1% found)").arg(Math.round(100 * c.hits / asked)) : ""
        return qsTr("%n record(s)", "", c.size || 0) + " · " + qsTr("%1 found, %2 missed").arg(c.hits || 0).arg(c.misses || 0) + rate
    }

    /// Why a part (Configuration, Servers, Statistics) is missing.
    function partError(part) {
        const e = String(page.errors[part] || "")
        if (!e) {
            return ""
        }
        if (/MethodNotFound|InterfaceNotFound/.test(e)) {
            return part === "Configuration"
                ? qsTr("This systemd-resolved does not tell its settings: that needs systemd 258 or later.")
                : qsTr("This systemd-resolved does not tell them: that needs systemd 255 or later.")
        }
        if (/InteractiveAuthenticationRequired|PermissionDenied/.test(e)) {
            return qsTr("systemd-resolved tells them to root only, and the daemon does not run as root.")
        }
        return qsTr("systemd-resolved did not tell them: %1").arg(e)
    }

    // ---- data ---------------------------------------------------------------

    function readNode() {
        let first = null
        let row = null
        for (let i = 0; ; i++) {
            const n = nodesModel.get(i)
            if (!n) {
                break
            }
            if (!first && n.online) {
                first = n
            }
            if (n.addr === page.node) {
                row = n
            }
        }
        if (!page.node && first) {
            // no node given: the first connected one
            page.node = first.addr
            row = first
        }
        page.nodeRow = row
        const n = row ? Api.call("node.get", { node: page.node }) : null
        const cfg = n && n.config && typeof n.config === "object" ? n.config : {}
        page.dnsConfig = cfg.DNS && typeof cfg.DNS === "object" ? cfg.DNS : {}
    }

    function sync() {
        if (page.wanted && !page.taskId) {
            page.start()
        } else if (!page.wanted && page.taskId) {
            page.stop()
        }
    }

    function start() {
        const r = Api.call("task.start", { node: page.node, name: "resolved-monitor", data: { interval: page.interval } })
        if (r && r.task) {
            page.taskId = r.task
            page.errorText = ""
        } else {
            page.errorText = qsTr("Unable to ask this node.")
        }
    }

    function stop() {
        if (!page.taskId) {
            return
        }
        const args = { node: page.node, task: page.taskId, name: "resolved-monitor", data: {} }
        page.taskId = ""
        if (page.nodeOnline) {
            Api.request("task.stop", args, null)
        }
    }

    function onTask(p) {
        if (!page.taskId || p.task !== page.taskId) {
            return
        }
        if (p.code === 1) {
            const msg = String(p.data || "")
            if (msg.indexOf("already exists") >= 0 && page.retries < 2) {
                // left over from an earlier session: stop it, start again
                page.retries++
                page.stop()
                restartTimer.restart()
                return
            }
            page.errorText = msg.indexOf("unknown task") >= 0
                ? qsTr("The daemon of this node can't tell the state of systemd-resolved: it is older than this application.")
                : qsTr("Unable to ask this node: %1").arg(msg)
            return
        }
        try {
            const s = JSON.parse(p.data)
            if (s === null || typeof s !== "object") {
                throw new Error(qsTr("not an object"))
            }
            const configs = Array.isArray(s.Configuration) ? s.Configuration : []
            if (JSON.stringify(configs) !== JSON.stringify(page.configs)) {
                page.configs = configs
            }
            const servers = Array.isArray(s.Servers) ? s.Servers : []
            if (JSON.stringify(servers) !== JSON.stringify(page.servers)) {
                page.servers = servers
            }
            page.status = s
            page.updated = new Date()
            page.loaded = true
            page.errorText = ""
            page.retries = 0
        } catch (e) {
            page.errorText = qsTr("Invalid data from the node: %1").arg(e.message)
        }
    }

    // debounced: the page briefly leaves the viewport while pages move
    onWantedChanged: syncTimer.restart()

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.PlaceholderMessage {
            visible: !page.showing
            icon.name: page.errorText || !page.nodeOnline ? "network-disconnect" : "network-server-database"
            text: page.nodeRow === null ? qsTr("Node not connected")
                : !page.nodeOnline ? qsTr("Node offline")
                : page.errorText ? qsTr("Unable to show systemd-resolved")
                : qsTr("Asking systemd-resolved…")
            explanation: Format.plain(page.errorText)
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.gridUnit * 4
            Layout.leftMargin: Kirigami.Units.gridUnit * 2
            Layout.rightMargin: Kirigami.Units.gridUnit * 2
        }

        Kirigami.InlineMessage {
            visible: page.showing && !page.running
            type: Kirigami.MessageType.Warning
            text: qsTr("systemd-resolved does not answer on this node: it is not running, or not installed. The daemon can run it: “Manage systemd-resolved” in the node's configuration.")
            Layout.fillWidth: true
        }

        Kirigami.FormLayout {
            id: overview
            visible: page.showing
            Layout.fillWidth: true

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("systemd-resolved")
            }
            Value {
                Kirigami.FormData.label: qsTr("State:")
                text: page.running ? qsTr("Running") : qsTr("Not answering")
                color: page.running ? Kirigami.Theme.positiveTextColor : Kirigami.Theme.negativeTextColor
            }
            Value {
                Kirigami.FormData.label: qsTr("/etc/resolv.conf:")
                visible: page.global !== null
                text: page.resolvConfText(page.global ? page.global.resolvConfMode : "")
                color: page.global && page.global.resolvConfMode === "foreign"
                    ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.textColor
            }
            Value {
                Kirigami.FormData.label: qsTr("Managed by Sentry:")
                text: page.dnsConfig.Resolved && page.dnsConfig.Resolved.Manage === true
                    ? qsTr("Yes, with the settings of the node's configuration") : qsTr("No")
            }
            Value {
                Kirigami.FormData.label: qsTr("DNS queries:")
                text: !(page.status && page.status.Redirecting === true)
                    ? qsTr("Sent where the programs send them")
                    : page.status.RedirectingIPv6 === true
                    ? qsTr("All sent to it by the firewall")
                    : qsTr("Sent to it by the firewall; those to IPv6 servers are refused (it listens on [::1]:53 for them only when Sentry manages it)")
            }
            Value {
                Kirigami.FormData.label: qsTr("Names of connections:")
                text: page.status && page.status.Following === true
                    ? qsTr("Learned from what it resolves, and from DNS answers")
                    : qsTr("Learned from DNS answers only")
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Global settings")
                visible: page.running
            }
            Problem {
                visible: page.running && page.partError("Configuration") !== ""
                text: page.partError("Configuration")
            }
            Value {
                Kirigami.FormData.label: qsTr("Current server:")
                visible: page.global !== null
                text: page.global && page.global.currentServer ? page.serverText(page.global.currentServer) : qsTr("None")
            }
            Value {
                Kirigami.FormData.label: qsTr("Servers:")
                visible: page.global !== null
                text: page.serversText(page.global ? page.global.servers : null)
            }
            Value {
                Kirigami.FormData.label: qsTr("Fallback servers:")
                visible: page.global !== null
                text: page.serversText(page.global ? page.global.fallbackServers : null)
            }
            Value {
                Kirigami.FormData.label: qsTr("Domains:")
                visible: page.global !== null
                text: page.domainsText(page.global ? page.global.searchDomains : null)
            }
            Value {
                Kirigami.FormData.label: qsTr("DNSSEC:")
                visible: page.global !== null
                text: page.modeText("dnssec", page.global ? page.global.dnssec : "")
            }
            Value {
                Kirigami.FormData.label: qsTr("DNS over TLS:")
                visible: page.global !== null
                text: page.modeText("dnsOverTLS", page.global ? page.global.dnsOverTLS : "")
            }
            Value {
                Kirigami.FormData.label: qsTr("LLMNR:")
                visible: page.global !== null
                text: page.modeText("support", page.global ? page.global.llmnr : "")
            }
            Value {
                Kirigami.FormData.label: qsTr("Multicast DNS:")
                visible: page.global !== null
                text: page.modeText("support", page.global ? page.global.mDNS : "")
            }
            Value {
                Kirigami.FormData.label: qsTr("In use:")
                visible: page.global !== null
                text: page.scopesText(page.global ? page.global.scopes : null)
            }
            Value {
                Kirigami.FormData.label: qsTr("Unsigned domains:")
                visible: page.global !== null && page.list(page.global.negativeTrustAnchors).length > 0
                text: page.global ? page.list(page.global.negativeTrustAnchors).join(" ") : ""
                font: Kirigami.Theme.smallFont
                QQC2.ToolTip.visible: unsignedHover.hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                QQC2.ToolTip.text: qsTr("Negative trust anchors: DNSSEC does not check the names of these domains.")
                HoverHandler {
                    id: unsignedHover
                }
            }
        }

        Repeater {
            model: page.showing ? page.links : []

            delegate: Kirigami.FormLayout {
                id: linkForm
                required property var modelData
                twinFormLayouts: [overview]
                Layout.fillWidth: true

                Kirigami.Separator {
                    Kirigami.FormData.isSection: true
                    Kirigami.FormData.label: Format.plain(linkForm.modelData.ifname
                        ? qsTr("Interface %1").arg(linkForm.modelData.ifname)
                        : qsTr("Delegate %1").arg(linkForm.modelData.delegate))
                }
                Value {
                    Kirigami.FormData.label: qsTr("Default route:")
                    visible: linkForm.modelData.defaultRoute !== undefined
                    text: linkForm.modelData.defaultRoute === true
                        ? qsTr("Yes: its servers answer the names no domain sends elsewhere")
                        : qsTr("No: its servers answer its domains only")
                }
                Value {
                    Kirigami.FormData.label: qsTr("Current server:")
                    text: linkForm.modelData.currentServer ? page.serverText(linkForm.modelData.currentServer) : qsTr("None")
                }
                Value {
                    Kirigami.FormData.label: qsTr("Servers:")
                    text: page.serversText(linkForm.modelData.servers)
                }
                Value {
                    Kirigami.FormData.label: qsTr("Domains:")
                    text: page.domainsText(linkForm.modelData.searchDomains)
                }
                Value {
                    Kirigami.FormData.label: qsTr("DNSSEC:")
                    text: page.modeText("dnssec", linkForm.modelData.dnssec)
                }
                Value {
                    Kirigami.FormData.label: qsTr("DNS over TLS:")
                    text: page.modeText("dnsOverTLS", linkForm.modelData.dnsOverTLS)
                }
                Value {
                    Kirigami.FormData.label: qsTr("LLMNR:")
                    text: page.modeText("support", linkForm.modelData.llmnr)
                }
                Value {
                    Kirigami.FormData.label: qsTr("Multicast DNS:")
                    text: page.modeText("support", linkForm.modelData.mDNS)
                }
                Value {
                    Kirigami.FormData.label: qsTr("In use:")
                    text: page.scopesText(linkForm.modelData.scopes)
                }
            }
        }

        Kirigami.FormLayout {
            id: rest
            visible: page.showing && page.running
            twinFormLayouts: [overview]
            Layout.fillWidth: true

            Value {
                Kirigami.FormData.label: qsTr("Other interfaces:")
                visible: page.quietLinks.length > 0
                text: qsTr("%1: no DNS settings").arg(page.quietLinks.join(", "))
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Servers")
            }
            Problem {
                visible: page.partError("Servers") !== ""
                text: page.partError("Servers")
            }
            Repeater {
                model: page.servers
                // FormLayout places a row when it is added, before the
                // Repeater moves it after the previous one
                onItemAdded: Qt.callLater(rest.relayout)
                delegate: Value {
                    required property var modelData
                    Kirigami.FormData.label: Format.plain(qsTr("%1:").arg(page.serverLabel(modelData)))
                    text: page.serverState(modelData)
                }
            }
            Hint {
                visible: page.servers.length > 0
                text: qsTr("How systemd-resolved talks to each server: UDP or TCP, TLS (DNS over TLS), EDNS0 (larger answers), DO (with DNSSEC records).")
            }
            Value {
                visible: page.partError("Servers") === "" && page.servers.length === 0
                text: qsTr("None")
            }

            Kirigami.Separator {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: qsTr("Statistics")
            }
            Problem {
                visible: page.partError("Statistics") !== ""
                text: page.partError("Statistics")
            }
            Value {
                Kirigami.FormData.label: qsTr("Transactions:")
                visible: page.stats !== null && !!page.stats.transactions
                text: page.stats && page.stats.transactions
                    ? qsTr("%1 in all, %2 under way").arg(page.stats.transactions.totalTransactions || 0)
                        .arg(page.stats.transactions.currentTransactions || 0) : ""
            }
            Value {
                Kirigami.FormData.label: qsTr("Timeouts:")
                visible: page.stats !== null && !!page.stats.transactions
                text: page.stats && page.stats.transactions
                    ? page.withStale(page.stats.transactions.totalTimeouts || 0, page.stats.transactions.totalTimeoutsServedStale || 0) : ""
            }
            Value {
                Kirigami.FormData.label: qsTr("Failed answers:")
                visible: page.stats !== null && !!page.stats.transactions
                text: page.stats && page.stats.transactions
                    ? page.withStale(page.stats.transactions.totalFailedResponses || 0,
                        page.stats.transactions.totalFailedResponsesServedStale || 0) : ""
            }
            Value {
                Kirigami.FormData.label: qsTr("Cache:")
                visible: page.stats !== null && !!page.stats.cache
                text: page.stats && page.stats.cache ? page.cacheText(page.stats.cache) : ""
            }
            Value {
                Kirigami.FormData.label: qsTr("DNSSEC verdicts:")
                visible: page.stats !== null && !!page.stats.dnssec
                text: page.stats && page.stats.dnssec
                    ? qsTr("%1 secure, %2 insecure, %3 bogus, %4 indeterminate").arg(page.stats.dnssec.secure || 0)
                        .arg(page.stats.dnssec.insecure || 0).arg(page.stats.dnssec.bogus || 0)
                        .arg(page.stats.dnssec.indeterminate || 0) : ""
            }
        }

        PlainLabel {
            visible: page.showing
            text: qsTr("Updated at %1, every %2").arg(Qt.formatTime(page.updated, "hh:mm:ss")).arg(Format.interval(page.interval))
            color: Kirigami.Theme.disabledTextColor
            font: Kirigami.Theme.smallFont
            horizontalAlignment: Text.AlignHCenter
            Layout.fillWidth: true
        }
    }

    Timer {
        id: restartTimer
        interval: 1000
        onTriggered: page.sync()
    }

    Timer {
        id: syncTimer
        interval: Kirigami.Units.humanMoment / 4
        onTriggered: page.sync()
    }

    SentryListModel {
        id: nodesModel
        source: "nodes"
    }

    Connections {
        target: nodesModel
        function onModelReset() {
            page.readNode()
        }
    }

    Connections {
        target: Api
        function onEvent(topic, payload) {
            if (topic === "task" && payload) {
                page.onTask(payload)
            } else if (topic === "status" && payload && payload.node === page.node) {
                if (payload.event === "disconnected") {
                    page.taskId = ""
                } else if (payload.event === "connected") {
                    Qt.callLater(page.sync)
                }
            }
        }
    }

    Component.onCompleted: {
        page.readNode()
        syncTimer.restart()
    }

    Component.onDestruction: page.stop()
}
