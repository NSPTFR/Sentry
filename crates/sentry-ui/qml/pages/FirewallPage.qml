import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

// The system firewall of a node: on/off, inbound and outbound policies, and the rules of every
// chain. Every change edits the node's whole configuration (firewall.get)
// and sends it back complete with firewall.save (RELOAD_FW_RULES).
// With several nodes, "All nodes" (upstream's "All") changes the on/off
// state, the policies and adds new rules on every node, each with its own
// configuration, after confirmation.
Kirigami.ScrollablePage {
    id: page

    /// --selftest: open the dialogs so that they get loaded.
    property bool selftest: false
    /// --selftest: a case of selftestStep() to show once loaded.
    property string selftestCase: ""

    /// Known nodes [{addr, name, online, firewallType, config}]. Only
    /// replaced when they change: the nodes model refreshes on every ping.
    property var nodes: []
    /// The node shown.
    property string node: ""
    /// "All nodes" is chosen instead (no rules are listed then).
    property bool allNodes: false
    readonly property var nodeInfo: page.allNodes ? null : page.nodes.find(n => n.addr === page.node) || null
    readonly property bool multiNode: page.nodes.length > 1
    readonly property var otherNodes: page.nodes.filter(n => n.online && n.addr !== page.node)
    /// "All nodes": the nodes changed, [{addr, cfg}] (online, nftables, a
    /// configuration in the current format), and the others (labels with
    /// the reason).
    property var scope: []
    property var excluded: []
    readonly property int enabledCount: page.scope.filter(x => x.cfg.Enabled === true).length

    /// The node's firewall configuration (system-fw.json keys), or null.
    property var fw: null
    /// Chains of `fw`, for the dialog and the section headers:
    /// [{key, group, chainIndex, Name, Table, Family, Type, Hook, Policy, count}].
    property var chains: []
    readonly property bool outdated: page.fw !== null && Number(page.fw.Version || 0) === 0
    readonly property bool iptables: page.nodeInfo !== null && String(page.nodeInfo.firewallType).toLowerCase() === "iptables"
    readonly property bool offline: page.nodeInfo !== null && !page.nodeInfo.online
    /// Changes are not possible (outdated configuration, iptables, offline).
    readonly property bool readOnly: page.allNodes ? page.scope.length === 0
        : page.fw === null || page.outdated || page.iptables || page.offline
    /// There is a configuration to show (the node's, or "All nodes"').
    readonly property bool hasConfig: page.allNodes ? page.scope.length > 0 : page.fw !== null
    readonly property bool fwEnabled: page.allNodes ? page.scope.length > 0 && page.enabledCount === page.scope.length
        : page.fw !== null && page.fw.Enabled === true
    readonly property bool policiesEditable: page.allNodes ? page.enabledCount > 0 : page.fwEnabled
    /// "accept", "drop", "" (no such chain) or, for "All nodes", "mixed".
    readonly property string inPolicy: page.scopePolicy("input", "filter")
    readonly property string outPolicy: page.scopePolicy("output", "mangle")
    readonly property int ruleCount: page.chains.reduce((n, c) => n + c.count, 0)

    /// Requests in flight.
    property int busy: 0
    /// Enabled state and policies asked for, until the daemon answered.
    property var pendingEnabled: null
    property string pendingIn: ""
    property string pendingOut: ""
    /// The daemon's last error, and the rules it names (uuid -> true).
    property string errorText: ""
    property var errorUuids: ({})
    /// "All nodes": the rule a partial failure left to retry, and the
    /// nodes to send it again: {uuid, nodes} or null.
    property var _allRetry: null
    /// Select this rule once the list shows it (uuid or key).
    property string _focusKey: ""
    /// Search text: only the rules matching it are listed.
    property string filterText: ""
    onFilterTextChanged: page.reload()

    /// Request callbacks may outlive the page.
    property var _life: ({ alive: true })
    Component.onDestruction: _life.alive = false

    title: qsTr("Firewall")

    actions: [
        Kirigami.Action {
            id: newRuleAction
            text: qsTr("New Rule…")
            icon.name: "list-add"
            enabled: !page.readOnly
            shortcut: StandardKey.New
            onTriggered: page.newRule("")
        },
        Kirigami.Action {
            text: qsTr("Services")
            icon.name: "dialog-ok-apply"
            enabled: !page.readOnly
            tooltip: qsTr("Allow the connections to a port, or exclude them from the application rules")
            Kirigami.Action {
                text: qsTr("Allow Inbound Service…")
                tooltip: qsTr("Accept the connections other hosts make to a port of this one")
                onTriggered: page.openService(true)
            }
            Kirigami.Action {
                text: qsTr("Exclude Outbound Service…")
                tooltip: qsTr("Let this host connect to a port without application rules or prompts")
                onTriggered: page.openService(false)
            }
        }
    ]

    // the node, and messages about it: they stay above the list
    header: ColumnLayout {
        spacing: 0

        QQC2.ToolBar {
            Layout.fillWidth: true
            contentItem: RowLayout {
                spacing: Kirigami.Units.smallSpacing
                Kirigami.SearchField {
                    id: searchField
                    Layout.fillWidth: true
                    Layout.maximumWidth: Kirigami.Units.gridUnit * 18
                    placeholderText: qsTr("Search rules…")
                    // only the page shown claims the shortcuts
                    focusSequences: page.isCurrentPage ? [StandardKey.Find, "/"] : []
                    enabled: !page.allNodes
                    delaySearch: true
                    onAccepted: page.filterText = text.trim()
                }
                PlainLabel {
                    visible: page.multiNode
                    leftPadding: Kirigami.Units.largeSpacing
                    text: qsTr("Node:")
                }
                QQC2.ComboBox {
                    visible: page.multiNode
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 16
                    textRole: "text"
                    valueRole: "value"
                    // "" is "All nodes"
                    model: [{ value: "", text: qsTr("All nodes") }].concat(page.nodes.map(n => ({ value: n.addr, text: Format.plain(page.nodeLabel(n.addr)) })))
                    currentIndex: page.allNodes ? 0 : page.nodes.findIndex(n => n.addr === page.node) + 1
                    onActivated: {
                        if (currentValue === "") {
                            page.selectAll()
                        } else {
                            page.selectNode(currentValue)
                        }
                    }
                    Accessible.name: qsTr("Node")
                }
                Item {
                    Layout.fillWidth: true
                }
            }
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: page.allNodes && page.excluded.length > 0
            type: Kirigami.MessageType.Information
            text: Format.plain(qsTr("Changes made here do not apply to: %1.").arg(page.excluded.join(", ")))
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: page.fw !== null && page.offline
            type: Kirigami.MessageType.Information
            text: qsTr("This node is offline: its firewall can be changed once it reconnects.")
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: page.fw !== null && page.outdated
            type: Kirigami.MessageType.Warning
            text: qsTr("The firewall configuration of this node is outdated: update it to the new format to configure it from here.")
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: page.iptables
            type: Kirigami.MessageType.Warning
            text: qsTr("This node's daemon uses iptables: configuring firewall rules from here needs nftables.")
            actions: [
                Kirigami.Action {
                    text: qsTr("Switch to nftables…")
                    icon.name: "configure"
                    enabled: !page.offline
                    onTriggered: migrateDialog.open()
                }
            ]
        }

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Position.Header
            visible: page.errorText.length > 0
            type: Kirigami.MessageType.Error
            showCloseButton: true
            text: Format.plain(Object.keys(page.errorUuids).length > 0
                ? qsTr("The daemon reported errors for the highlighted rules: %1").arg(page.errorText)
                : qsTr("The daemon reported an error: %1").arg(page.errorText))
            onVisibleChanged: {
                // closed with its button (which breaks the binding)
                if (!visible && page.visible && page.errorText.length > 0) {
                    page.errorText = ""
                    page.errorUuids = {}
                    visible = Qt.binding(() => page.errorText.length > 0)
                }
            }
        }
    }

    // ---- profiles -------------------------------------------------------------------

    // Policy profiles: the drop profiles add helper rules, with
    // fixed UUIDs, so that applying them again changes nothing.
    function profileRule(uuid, description, ...statements) {
        return {
            Table: "", Chain: "", UUID: uuid, Enabled: true, Position: "0", Description: description,
            Parameters: "", Expressions: statements.map(s => ({ Statement: s })), Target: "accept", TargetParameters: ""
        }
    }
    // The virtual machines of libvirt's networks get their address and
    // their names from the dnsmasq of their network, on the host: their
    // DHCP requests and DNS queries are connections opened to it, through
    // the network's bridge (virbr0, virbr1...). In nftables a drop is
    // final, so the accept rules libvirt could add in its own table would
    // not let them through this chain's drop policy.
    readonly property var libvirtBridges: ({ Op: "", Name: "iifname", Values: [{ Key: "virbr*", Value: "" }] })
    // IPv6's neighbour and router discovery, and its multicast listener
    // messages (RFC 4890, 4.4.1): conntrack does not track them, so they
    // are never established, and the drop policy dropped them. Without
    // them a host finds neither its router nor its neighbours over IPv6.
    function icmpv6(types) {
        return { Op: "", Name: "icmpv6", Values: [{ Key: "type", Value: types }] }
    }
    function profile(name, type, hook, policy, rules) {
        return { Name: name, Table: "sentry", Family: "inet", Priority: "", Type: type, Hook: hook, Policy: policy, Rules: rules }
    }
    readonly property var profileAcceptInput: page.profile("accept-filter-input", "filter", "input", "accept", [])
    readonly property var profileDropInput: page.profile("drop-filter-input", "filter", "input", "drop", [
        page.profileRule("profile-drop-inbound-2d7e6fe4-c21d-11ec-99a6-3c970e298b0c",
            "[profile-drop-inbound] allow localhost connections",
            { Op: "", Name: "iifname", Values: [{ Key: "lo", Value: "" }] }),
        page.profileRule("profile-drop-inbound-e1fc1a1c-c21c-11ec-9a2a-3c970e298b0c",
            "[profile-drop-inbound] allow established,related connections",
            { Op: "", Name: "ct", Values: [{ Key: "state", Value: "related" }, { Key: "state", Value: "established" }] }),
        page.profileRule("profile-drop-inbound-c42fff6a-b292-45ce-a857-7bf17a667ffd",
            "[profile-drop-inbound] allow IPv6 neighbour and router discovery, and multicast listener queries",
            page.icmpv6("nd-router-solicit,nd-router-advert,nd-neighbor-solicit,nd-neighbor-advert,mld-listener-query")),
        page.profileRule("profile-drop-inbound-c71cb936-403d-49fd-abee-9e73948413d2",
            "[profile-drop-inbound] allow DHCP, DHCPv6 and DNS from libvirt's virtual machines",
            page.libvirtBridges,
            { Op: "", Name: "udp", Values: [{ Key: "dport", Value: "53,67,547" }] }),
        page.profileRule("profile-drop-inbound-d0cf28e5-795d-46e3-88b5-1fda785b5763",
            "[profile-drop-inbound] allow DNS over TCP from libvirt's virtual machines",
            page.libvirtBridges,
            { Op: "", Name: "tcp", Values: [{ Key: "dport", Value: "53" }] })
    ])
    readonly property var profileAcceptOutput: page.profile("accept-mangle-output", "mangle", "output", "accept", [])
    readonly property var profileDropOutput: page.profile("drop-mangle-output", "mangle", "output", "drop", [
        page.profileRule("profile-drop-outbound-e1fc1a1c-c21c-11ec-9a2a-3c970e298b0c",
            "[profile-drop-outbound] allow established,related connections",
            { Op: "", Name: "ct", Values: [{ Key: "state", Value: "established,related" }] }),
        page.profileRule("profile-drop-outbound-eff405af-4655-485b-a274-0d2d4dd7d868",
            "[profile-drop-outbound] allow IPv6 neighbour and router discovery, and multicast listener reports",
            page.icmpv6("nd-router-solicit,nd-router-advert,nd-neighbor-solicit,nd-neighbor-advert,"
                + "mld-listener-report,mld-listener-done,mld2-listener-report"))
    ])

    // ---- configuration helpers ------------------------------------------------------

    function lower(s) {
        return String(s || "").toLowerCase()
    }

    function allChains(cfg) {
        const out = []
        const groups = cfg && cfg.SystemRules ? cfg.SystemRules : []
        for (let g = 0; g < groups.length; g++) {
            const chains = groups[g].Chains || []
            for (let c = 0; c < chains.length; c++) {
                if (!chains[c].Rules) {
                    chains[c].Rules = []
                }
                out.push({ group: g, chainIndex: c, chain: chains[c] })
            }
        }
        return out
    }

    /// The chain holding the inbound (filter input) or outbound (mangle
    /// output) policy: the first inet chain with this hook and type, of
    /// the table "sentry" if it has one (case insensitive). Another table
    /// is taken when the configuration has none there: one written before
    /// Sentry had its own names puts its chains in "opensnitch". The
    /// policy shown and the one changed are this chain's.
    function policyChain(cfg, hook, type) {
        const all = page.allChains(cfg).filter(x => page.lower(x.chain.Hook) === hook && page.lower(x.chain.Type) === type
            && page.lower(x.chain.Family) === "inet")
        const c = all.find(x => page.lower(x.chain.Table) === "sentry") || all[0]
        return c ? c.chain : null
    }

    /// Policy of policyChain() ("" if none).
    function policyOf(cfg, hook, type) {
        const c = page.policyChain(cfg, hook, type)
        return c ? page.lower(c.Policy) : ""
    }

    /// The policy shown: the node's, or for "All nodes" the one they have
    /// in common ("mixed" if they differ).
    function scopePolicy(hook, type) {
        if (!page.allNodes) {
            return page.policyOf(page.fw, hook, type)
        }
        const all = page.scope.map(x => page.policyOf(x.cfg, hook, type))
        return all.length === 0 ? "" : all.every(p => p === all[0]) ? all[0] : "mixed"
    }

    /// The chain a profile applies to: the one whose policy is shown.
    function profileChain(cfg, p) {
        return page.policyChain(cfg, p.Hook, p.Type)
    }

    /// The chain with exactly the same identity as `like`.
    function sameChain(cfg, like) {
        const c = page.allChains(cfg).find(x => x.chain.Name === like.Name && x.chain.Hook === like.Hook
            && x.chain.Table === like.Table && x.chain.Family === like.Family && x.chain.Type === like.Type)
        return c ? c.chain : null
    }

    /// A rule without its UUID, to compare rules.
    function ruleContent(r) {
        return JSON.stringify([r.Table || "", r.Chain || "", r.Enabled === true, String(Number(r.Position) || 0),
            r.Description || "", r.Parameters || "",
            (r.Expressions || []).map(e => {
                const s = e.Statement || {}
                return [s.Op || "", s.Name || "", (s.Values || []).map(v => [v.Key || "", v.Value || ""])]
            }),
            r.Target || "", r.TargetParameters || ""])
    }

    /// Whether `chain` has `rule` already: same UUID, or same content.
    function isDuplicated(chain, rule) {
        const content = page.ruleContent(rule)
        return chain.Rules.some(r => (rule.UUID && r.UUID === rule.UUID) || page.ruleContent(r) === content)
    }

    /// Sets the profile's policy on its chain and appends its rules.
    function applyProfile(cfg, p) {
        const chain = page.profileChain(cfg, p)
        if (!chain) {
            return false
        }
        chain.Policy = p.Policy
        for (const r of p.Rules) {
            if (!page.isDuplicated(chain, r)) {
                chain.Rules.push(JSON.parse(JSON.stringify(r)))
            }
        }
        return true
    }

    /// Removes the profile's rules (by UUID) from its chain.
    function deleteProfile(cfg, p) {
        const chain = page.profileChain(cfg, p)
        if (chain) {
            chain.Rules = chain.Rules.filter(r => !p.Rules.some(x => x.UUID === r.UUID))
        }
    }

    /// A fresh copy of the node's configuration, to change.
    function config(node) {
        const cfg = node ? Api.call("firewall.get", { node: node }) : null
        return cfg && typeof cfg === "object" ? cfg : null
    }

    /// {chain, index} of a rule ({uuid, group, chainIndex, ruleIndex}).
    function ruleAt(cfg, ref) {
        const chains = page.allChains(cfg)
        if (ref.uuid) {
            for (const c of chains) {
                const i = c.chain.Rules.findIndex(r => r.UUID === ref.uuid)
                if (i >= 0) {
                    return { chain: c.chain, index: i }
                }
            }
            return null
        }
        const c = chains.find(x => x.group === ref.group && x.chainIndex === ref.chainIndex)
        return c && ref.ruleIndex >= 0 && ref.ruleIndex < c.chain.Rules.length ? { chain: c.chain, index: ref.ruleIndex } : null
    }

    /// The "copy rule" format (protobuf JSON: defaults omitted,
    /// Position as a string, two spaces indentation).
    function ruleJson(r) {
        const o = {}
        const str = (k, v) => {
            if (v !== undefined && v !== null && String(v).length > 0) {
                o[k] = String(v)
            }
        }
        str("Table", r.Table)
        str("Chain", r.Chain)
        str("UUID", r.UUID)
        if (r.Enabled === true) {
            o.Enabled = true
        }
        if (Number(r.Position) > 0) {
            o.Position = String(r.Position)
        }
        str("Description", r.Description)
        str("Parameters", r.Parameters)
        const exprs = (r.Expressions || []).map(e => {
            const s = e.Statement || {}
            const st = {}
            if (s.Op) {
                st.Op = s.Op
            }
            if (s.Name) {
                st.Name = s.Name
            }
            const vals = (s.Values || []).map(v => {
                const kv = {}
                if (v.Key) {
                    kv.Key = v.Key
                }
                if (v.Value) {
                    kv.Value = v.Value
                }
                return kv
            })
            if (vals.length > 0) {
                st.Values = vals
            }
            return { Statement: st }
        })
        if (exprs.length > 0) {
            o.Expressions = exprs
        }
        str("Target", r.Target)
        str("TargetParameters", r.TargetParameters)
        return JSON.stringify(o, null, 2)
    }

    // ---- data -----------------------------------------------------------------------

    SentryListModel {
        id: nodesModel
        source: "nodes"
    }

    SentryListModel {
        id: fwModel
        source: page.node.length > 0 && !page.allNodes ? "firewall" : ""
        params: JSON.stringify({ node: page.node })
    }

    Connections {
        target: nodesModel
        function onModelReset() {
            page.syncNodes()
        }
    }

    Connections {
        target: fwModel
        function onModelReset() {
            page.reload()
        }
    }

    // "All nodes": the configurations of every node
    Connections {
        target: Api
        enabled: page.allNodes
        function onEvent(topic, payload) {
            if (topic === "firewall") {
                page.reload()
            }
        }
    }

    /// Rules shown (the list keeps its delegates and position across
    /// refreshes).
    ListModel {
        id: view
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

    function syncNodes() {
        const list = page.rowsOf(nodesModel).map(n => ({
            addr: n.addr,
            name: n.name || "",
            online: n.online === true,
            firewallType: n.firewallType || "",
            config: n.config || null
        }))
        if (JSON.stringify(list) === JSON.stringify(page.nodes)) {
            return
        }
        page.nodes = list
        const known = list.some(n => n.addr === page.node)
        const online = list.find(n => n.online)
        const fallback = online ? online.addr : (list.length > 0 ? list[0].addr : "")
        if (page.allNodes && page.multiNode) {
            // the node shown when leaving "All nodes"
            if (!known) {
                page.node = fallback
            }
            page.reload()
        } else if (!known || page.allNodes) {
            page.selectNode(known ? page.node : fallback)
        }
    }

    function resetState() {
        page.errorText = ""
        page.errorUuids = {}
        page.pendingEnabled = null
        page.pendingIn = ""
        page.pendingOut = ""
        view.clear()
    }

    function selectNode(addr) {
        if (addr === page.node && !page.allNodes) {
            return
        }
        page.node = addr
        page.allNodes = false
        page.resetState()
        page.reload()
    }

    /// "All nodes" (several nodes).
    function selectAll() {
        if (page.allNodes) {
            return
        }
        page.allNodes = true
        page.resetState()
        page.reload()
    }

    function nodeLabel(addr) {
        const n = page.nodes.find(x => x.addr === addr)
        if (!n) {
            return addr
        }
        const label = n.name && n.name !== addr ? qsTr("%1 (%2)").arg(n.name).arg(addr) : addr
        return n.online ? label : qsTr("%1, offline").arg(label)
    }

    /// The chains of `cfg`, for the dialog and the section headers.
    function chainsOf(cfg) {
        return page.allChains(cfg).map(c => ({
            key: c.group + ":" + c.chainIndex,
            group: c.group,
            chainIndex: c.chainIndex,
            Name: c.chain.Name || "",
            Table: c.chain.Table || "",
            Family: c.chain.Family || "",
            Type: c.chain.Type || "",
            Hook: c.chain.Hook || "",
            Policy: c.chain.Policy || "",
            count: c.chain.Rules.length
        }))
    }

    /// "All nodes": the nodes changed and the others.
    function reloadScope() {
        const scope = []
        const excluded = []
        for (const n of page.nodes) {
            const cfg = n.online && page.lower(n.firewallType) !== "iptables" ? page.config(n.addr) : null
            const reason = !n.online ? qsTr("offline") : page.lower(n.firewallType) === "iptables" ? qsTr("iptables")
                : !cfg ? qsTr("no firewall configuration") : Number(cfg.Version || 0) === 0 ? qsTr("outdated configuration") : ""
            if (reason) {
                // (the label of an offline node says so)
                excluded.push(n.online ? qsTr("%1 (%2)").arg(page.nodeLabel(n.addr)).arg(reason) : page.nodeLabel(n.addr))
            } else {
                scope.push({ addr: n.addr, cfg: cfg })
            }
        }
        page.scope = scope
        page.excluded = excluded
    }

    /// The chains the editor offers: the node's, or for "All nodes" those
    /// of the first node (a rule goes to the chain with the same identity
    /// of each node).
    function editorChains() {
        return page.allNodes ? (page.scope.length > 0 ? page.chainsOf(page.scope[0].cfg) : []) : page.chains
    }

    /// Reloads the configuration and the rows.
    function reload() {
        if (page.allNodes) {
            page.fw = null
            page.chains = []
            page.reloadScope()
            view.clear()
            return
        }
        page.scope = []
        page.excluded = []
        const cfg = page.config(page.node)
        page.fw = cfg
        page.chains = page.chainsOf(cfg)
        // legacy iptables rules (chainIndex -1) are not shown, like upstream
        const rows = page.node.length > 0 ? page.rowsOf(fwModel).filter(r => r.chainIndex >= 0) : []
        const bySection = {}
        for (const r of rows) {
            const section = r.group + ":" + r.chainIndex
            if (!bySection[section]) {
                bySection[section] = []
            }
            bySection[section].push(r)
        }
        // chains in hook order (inbound first), each with its rules in
        // order; a chain without rules shows too (its policy and its "+"),
        // unless searching
        const hooks = ["input", "output", "forward", "prerouting", "postrouting"]
        const rank = c => {
            const h = hooks.indexOf(page.lower(c.Hook))
            return h < 0 ? hooks.length : h
        }
        const ordered = page.chains.slice().sort((a, b) => rank(a) - rank(b) || a.group - b.group || a.chainIndex - b.chainIndex)
        const items = []
        for (const c of ordered) {
            const all = bySection[c.key] || []
            for (const r of all.filter(x => page.matches(x, c, page.filterText))) {
                items.push({
                    key: r.uuid ? r.uuid : c.key + ":" + r.ruleIndex,
                    section: c.key,
                    uuid: r.uuid || "",
                    group: r.group,
                    chainIndex: r.chainIndex,
                    ruleIndex: r.ruleIndex,
                    ruleEnabled: r.enabled === true,
                    description: r.description || "",
                    expressions: r.expressions || "",
                    target: r.target || "",
                    targetParameters: r.targetParameters || "",
                    // moving is within the whole chain, whatever is shown
                    first: r.ruleIndex === 0,
                    last: r.ruleIndex >= c.count - 1,
                    placeholder: false
                })
            }
            if (all.length === 0 && page.filterText.length === 0) {
                items.push({
                    key: c.key + ":empty", section: c.key, uuid: "", group: c.group, chainIndex: c.chainIndex,
                    ruleIndex: -1, ruleEnabled: false, description: "", expressions: "", target: "",
                    targetParameters: "", first: true, last: true, placeholder: true
                })
            }
        }
        for (let i = 0; i < items.length; i++) {
            const item = items[i]
            item.sig = JSON.stringify(item)
            if (i < view.count) {
                if (view.get(i).sig !== item.sig) {
                    view.set(i, item)
                }
            } else {
                view.append(item)
            }
        }
        if (view.count > items.length) {
            view.remove(items.length, view.count - items.length)
        }
        if (list.currentIndex >= view.count) {
            list.currentIndex = view.count - 1
        }
        if (page._focusKey.length > 0) {
            for (let i = 0; i < view.count; i++) {
                if (view.get(i).key === page._focusKey) {
                    page._focusKey = ""
                    list.currentIndex = i
                    list.positionViewAtIndex(i, ListView.Contain)
                    break
                }
            }
        }
    }

    /// Whether rule row `r` of chain `c` matches the search `text`, like
    /// upstream's filter: its UUID, description, statements, target and
    /// parameters, or its chain's name, hook and family.
    function matches(r, c, text) {
        if (text.length === 0) {
            return true
        }
        const t = text.toLowerCase()
        return [r.uuid, r.description, r.expressions, r.target, r.targetParameters, c.Name, c.Hook, c.Family]
            .some(v => String(v || "").toLowerCase().indexOf(t) >= 0)
    }

    function chainOf(section) {
        return page.chains.find(c => c.key === section) || null
    }

    function hookText(hook) {
        switch (page.lower(hook)) {
        case "input": return qsTr("Inbound")
        case "output": return qsTr("Outbound")
        case "forward": return qsTr("Forwarded")
        case "prerouting": return qsTr("Prerouting")
        case "postrouting": return qsTr("Postrouting")
        }
        return hook
    }

    function targetColor(t) {
        switch (page.lower(t)) {
        case "accept": return Kirigami.Theme.positiveTextColor
        case "drop":
        case "reject": return Kirigami.Theme.negativeTextColor
        case "": return Kirigami.Theme.textColor
        }
        return Kirigami.Theme.neutralTextColor
    }

    function targetIcon(t) {
        switch (page.lower(t)) {
        case "accept": return "dialog-ok-apply"
        case "drop": return "dialog-cancel"
        case "reject": return "process-stop"
        }
        return "go-next"
    }

    function targetText(t) {
        switch (page.lower(t)) {
        case "accept": return qsTr("Accept")
        case "drop": return qsTr("Drop")
        case "reject": return qsTr("Reject")
        case "return": return qsTr("Return")
        case "jump": return qsTr("Jump")
        case "goto": return qsTr("Go to")
        case "queue": return qsTr("Queue")
        case "masquerade": return qsTr("Masquerade")
        case "snat": return qsTr("SNAT")
        case "dnat": return qsTr("DNAT")
        case "redirect": return qsTr("Redirect")
        case "tproxy": return qsTr("TProxy")
        case "stop": return qsTr("Stop")
        case "": return qsTr("Continue")
        }
        return t
    }

    function notify(text) {
        applicationWindow().notify(text)
    }

    // ---- changes ---------------------------------------------------------------------

    /// Records the daemon's error and the rules it names.
    function showError(text, cfg) {
        const uuids = {}
        for (const c of page.allChains(cfg)) {
            for (const r of c.chain.Rules) {
                if (r.UUID && text.indexOf(r.UUID) >= 0) {
                    uuids[r.UUID] = true
                }
            }
        }
        page.errorUuids = uuids
        // "<node>: err (uuid),err (uuid)," -> one error per line
        const prefix = page.node + ": "
        page.errorText = text.split("\n").map(l => l.startsWith(prefix) ? l.substring(prefix.length) : l)
            .join("\n").replace(/\),\s*/g, ")\n").replace(/[,\s]+$/, "")
    }

    /// Shows the node as the core has it now, when a request is answered.
    /// The core takes a configuration as the node's once the daemon accepted
    /// it: the model hears of it on its own, maybe after the answer, and of
    /// a refused change there is nothing to hear, so what the page showed
    /// ahead of the answer (the switch of a rule) must go back.
    function resync() {
        if (!page.allNodes) {
            fwModel.refresh()
        }
        page.reload()
    }

    /// Sends the node's whole configuration `cfg`; `done(ok, error)`.
    function commit(cfg, success, done) {
        const node = page.node
        const life = page._life
        page.busy++
        Api.request("firewall.save", { node: node, firewall: cfg }, (ok, res) => {
            if (!life.alive) {
                return
            }
            page.busy--
            if (node === page.node) {
                page.resync()
                if (ok) {
                    page.errorText = ""
                    page.errorUuids = {}
                } else {
                    page.showError(String(res), cfg)
                }
            }
            if (ok && success) {
                page.notify(success)
            }
            if (done) {
                done(ok, res)
            }
            // shown on the page: no passive notification too
            return !ok && node === page.node
        })
    }

    /// Changes the rule of `row` with `change(rule, chain, index)` (false:
    /// nothing to send), then sends the configuration.
    function changeRule(row, change, success) {
        const cfg = page.config(page.node)
        const at = cfg ? page.ruleAt(cfg, row) : null
        if (!at) {
            page.stale()
            return
        }
        if (change(at.chain.Rules[at.index], at.chain, at.index) === false) {
            return
        }
        page.commit(cfg, success)
    }

    function stale() {
        page.notify(qsTr("This rule changed meanwhile: try again."))
        page.resync()
    }

    function setRuleEnabled(row, enabled) {
        const i = page.indexOfKey(row.key)
        if (i >= 0) {
            // shown at once, ahead of the daemon's answer; without its
            // signature the row is set again from the node's rule by the
            // next reload (see resync())
            view.setProperty(i, "ruleEnabled", enabled)
            view.setProperty(i, "sig", "")
        }
        page.changeRule(row, r => {
            r.Enabled = enabled
        }, enabled ? qsTr("Rule enabled") : qsTr("Rule disabled"))
    }

    function setTarget(row, target) {
        page.changeRule(row, r => {
            if (page.lower(r.Target) === target) {
                return false
            }
            // like upstream, the parameters are kept
            r.Target = target
        }, qsTr("Rule action changed to “%1”").arg(page.targetText(target)))
    }

    /// Swaps the rule with the previous (-1) or next (+1) one of its chain.
    function move(row, delta) {
        page.changeRule(row, (r, chain, index) => {
            const j = index + delta
            if (j < 0 || j >= chain.Rules.length) {
                return false
            }
            chain.Rules[index] = chain.Rules[j]
            chain.Rules[j] = r
            page._focusKey = row.uuid ? row.uuid : row.section + ":" + j
        }, "")
    }

    function deleteRule(row) {
        page.changeRule(row, (r, chain, index) => {
            chain.Rules.splice(index, 1)
        }, qsTr("Rule deleted"))
    }

    function confirmDelete(row) {
        deleteDialog.row = row
        deleteDialog.open()
    }

    function copyRule(row) {
        const cfg = page.config(page.node)
        const at = cfg ? page.ruleAt(cfg, row) : null
        if (!at) {
            page.stale()
            return
        }
        clipboard.text = page.ruleJson(at.chain.Rules[at.index])
        clipboard.selectAll()
        clipboard.copy()
        clipboard.text = ""
        page.notify(qsTr("Rule copied to the clipboard"))
    }

    function newRule(chainKey) {
        if (!ruleDialog.opened) {
            ruleDialog.openNew(page.allNodes ? "" : page.node, page.editorChains(), null, chainKey)
        }
    }

    function openService(inbound) {
        if (!ruleDialog.opened) {
            ruleDialog.openService(page.allNodes ? "" : page.node, page.editorChains(), inbound)
        }
    }

    function edit(row) {
        const cfg = page.config(page.node)
        const at = cfg ? page.ruleAt(cfg, row) : null
        if (!at) {
            page.stale()
            return
        }
        ruleDialog.openEdit(page.node, page.chains,
            { group: row.group, chainIndex: row.chainIndex, ruleIndex: row.ruleIndex }, at.chain.Rules[at.index])
    }

    function duplicate(row) {
        const cfg = page.config(page.node)
        const at = cfg ? page.ruleAt(cfg, row) : null
        if (!at) {
            page.stale()
            return
        }
        ruleDialog.openNew(page.node, page.chains, at.chain.Rules[at.index], row.section)
    }

    /// The editor's rule: inserted at the top of its chain (new) or
    /// replacing the edited one, then the whole configuration is sent.
    function saveRule(req) {
        if (req.node === "") {
            const nodes = page.scopeNodes()
            page.confirmAll(nodes, qsTr("Add the Rule to All Nodes?"),
                qsTr("The rule will be added first in the chain %1 of %n node(s), with the same identifier:", "", nodes.length)
                    .arg(req.chain ? req.chain.Name : ""),
                qsTr("Add"), () => page.addToAll(req, nodes), () => ruleDialog.finish(req.token, false, "", "cancelled"))
            return
        }
        const cfg = page.config(req.node)
        if (!cfg || req.node !== page.node) {
            ruleDialog.finish(req.token, false, qsTr("The firewall configuration of this node is not available."), "local")
            return
        }
        const isNew = req.mode === "new"
        if (isNew) {
            // the chain with the same identity (not the same index: the
            // node's chains may have changed meanwhile)
            const chain = req.chain ? page.sameChain(cfg, req.chain) : null
            if (!chain) {
                ruleDialog.finish(req.token, false,
                    qsTr("The chains of this node changed meanwhile: choose the chain again."), "local")
                return
            }
            if (page.isDuplicated(chain, req.rule)) {
                ruleDialog.finish(req.token, false, qsTr("This rule already exists in the chain %1.").arg(chain.Name), "local")
                return
            }
            chain.Rules.splice(0, 0, req.rule)
        } else {
            const ref = req.uuid ? { uuid: req.uuid } : req.location
            const at = ref ? page.ruleAt(cfg, ref) : null
            if (!at) {
                ruleDialog.finish(req.token, false, qsTr("The rule was changed or deleted meanwhile."), "local")
                return
            }
            at.chain.Rules[at.index] = req.rule
        }
        page._focusKey = req.rule.UUID
        page.commit(cfg, "", (ok, res) => {
            if (ok) {
                ruleDialog.finish(req.token, true, "", "")
                return
            }
            const text = String(res)
            const kind = text.indexOf(req.rule.UUID) >= 0 ? "rule"
                : Object.keys(page.errorUuids).length > 0 ? "others" : "general"
            ruleDialog.finish(req.token, false, text, kind)
        })
    }

    /// "All nodes": the editor's new rule goes first in the chain with the
    /// same identity of every node (same UUID, like upstream); nodes having
    /// it already are skipped. After a partial failure the editor keeps the
    /// rule's UUID: adding it again replaces it where it differs, and
    /// retries the nodes that failed (`_allRetry`). `nodes`: see
    /// confirmAll().
    function addToAll(req, nodes) {
        const errors = []
        const failed = []
        let pending = 0
        let sent = 0
        let applied = 0
        let skipped = 0
        const uuid = req.rule.UUID
        const retry = page._allRetry && page._allRetry.uuid === uuid ? page._allRetry.nodes : []
        // answers can come at once (errors)
        let looping = true
        const finished = () => {
            if (pending > 0 || looping) {
                return
            }
            page.errorUuids = {}
            page.errorText = errors.join("\n")
            page._allRetry = failed.length > 0 ? { uuid: uuid, nodes: failed } : null
            if (errors.length === 0 && applied + skipped > 0) {
                if (applied === 0) {
                    ruleDialog.finish(req.token, false, qsTr("Every node has this rule already."), "local")
                } else {
                    ruleDialog.finish(req.token, true, "", "")
                }
            } else if (sent > 0) {
                // "sent": the nodes have the rule (or were sent it): the
                // editor keeps its UUID, adding it again updates them
                ruleDialog.finish(req.token, false, applied > 0
                    ? qsTr("The rule was added to %n node(s), but not to:", "", applied) + "\n" + errors.join("\n")
                    : qsTr("The rule could not be added:") + "\n" + errors.join("\n"), "sent")
            } else {
                // "local": nothing was sent, the editor stays as it is
                ruleDialog.finish(req.token, false, errors.length === 0 ? qsTr("No node can take the rule.")
                    : qsTr("The rule could not be added:") + "\n" + errors.join("\n"), "local")
            }
        }
        for (const addr of nodes) {
            const gone = page.leftScope(addr)
            if (gone) {
                errors.push(gone)
                continue
            }
            const cfg = page.config(addr)
            const chain = cfg && req.chain ? page.sameChain(cfg, req.chain) : null
            if (!chain) {
                errors.push(qsTr("%1: %2").arg(page.nodeLabel(addr)).arg(qsTr("firewall table/chain not properly configured.")))
                continue
            }
            const copy = JSON.parse(JSON.stringify(req.rule))
            // The rule may be on the node already (an earlier Add): in any
            // chain, as the editor lets the chain change after a failure.
            const at = page.ruleAt(cfg, { uuid: uuid })
            const i = at && at.chain === chain ? at.index : -1
            if (i >= 0 && retry.indexOf(addr) < 0 && page.ruleContent(chain.Rules[i]) === page.ruleContent(req.rule)) {
                skipped++
                continue
            } else if (i >= 0) {
                // a node that failed, or an earlier version of the rule
                chain.Rules[i] = copy
            } else if (at) {
                // moved to another chain: one UUID, one place
                at.chain.Rules.splice(at.index, 1)
                chain.Rules.splice(0, 0, copy)
            } else if (page.isDuplicated(chain, req.rule)) {
                skipped++
                continue
            } else {
                chain.Rules.splice(0, 0, copy)
            }
            pending++
            sent++
            page.busy++
            Api.request("firewall.save", { node: addr, firewall: cfg }, (ok, res) => {
                page.busy--
                pending--
                if (ok) {
                    applied++
                } else {
                    errors.push(qsTr("%1: %2").arg(page.nodeLabel(addr)).arg(String(res)))
                    failed.push(addr)
                }
                finished()
                return true
            }, page)
        }
        looping = false
        finished()
    }

    /// "All nodes": the addresses of the nodes changed, as they are now.
    function scopeNodes() {
        return page.scope.map(x => x.addr)
    }

    /// Why a node named by a question of "All nodes" is not changed after
    /// all, "" when it is still one of the nodes changed.
    function leftScope(addr) {
        return page.scope.some(x => x.addr === addr) ? ""
            : qsTr("%1: not changed, it is no longer available.").arg(page.nodeLabel(addr))
    }

    /// Asks before a change of every node: `proceed()`, or `cancelled()`.
    /// `nodes` (scopeNodes()) are the nodes the question is about; it names
    /// them, and `proceed` must change these and no other. The scope follows
    /// every firewall event and every node coming or going: read again once
    /// the user has answered, it holds nodes the question never mentioned.
    function confirmAll(nodes, title, text, actionText, proceed, cancelled) {
        allDialog.title = Format.plain(title)
        allDialog.subtitle = Format.plain(text + "\n\n" + nodes.map(a => page.nodeLabel(a)).join("\n"))
        allDialog.actionText = actionText
        allDialog.proceed = proceed
        allDialog.cancelled = cancelled || null
        allDialog.open()
    }

    /// Adds the rule to the same chain of other nodes (appended, same UUID;
    /// nodes having it already are skipped).
    function applyTo(row, targets) {
        const src = page.config(page.node)
        const at = src ? page.ruleAt(src, row) : null
        if (!at) {
            page.stale()
            return
        }
        const rule = at.chain.Rules[at.index]
        const errors = []
        let skipped = 0
        let pending = 0
        let applied = 0
        const life = page._life
        const finished = () => {
            if (pending > 0 || !life.alive) {
                return
            }
            if (applied > 0) {
                page.notify(qsTr("Rule applied to %n node(s)", "", applied))
            } else if (skipped > 0 && errors.length === 0) {
                page.notify(qsTr("The rule is already there"))
            }
        }
        for (const t of targets) {
            const n = page.nodes.find(x => x.addr === t)
            const cfg = page.config(t)
            let error = ""
            let dst = null
            if (n && page.lower(n.firewallType) === "iptables") {
                error = qsTr("the node uses iptables")
            } else if (!cfg) {
                error = qsTr("the node has no firewall configuration")
            } else if (Number(cfg.Version || 0) === 0) {
                error = qsTr("the firewall configuration of the node is outdated")
            } else {
                dst = page.sameChain(cfg, at.chain)
                if (!dst) {
                    error = qsTr("firewall table/chain not properly configured.")
                }
            }
            if (error) {
                errors.push(qsTr("%1: %2").arg(page.nodeLabel(t)).arg(error))
                continue
            }
            if (page.isDuplicated(dst, rule)) {
                skipped++
                continue
            }
            dst.Rules.push(JSON.parse(JSON.stringify(rule)))
            pending++
            Api.request("firewall.save", { node: t, firewall: cfg }, ok => {
                pending--
                if (ok) {
                    applied++
                }
                finished()
            })
        }
        if (errors.length > 0) {
            applicationWindow().notify(qsTr("Error adding rule %1 to %2").arg(rule.UUID || rule.Description)
                .arg(errors.join("; ")), "long")
        }
        finished()
    }

    function setFirewallEnabled(enable) {
        if (page.allNodes) {
            const nodes = page.scopeNodes()
            page.confirmAll(nodes, enable ? qsTr("Enable the Firewall of All Nodes?") : qsTr("Disable the Firewall of All Nodes?"),
                enable ? qsTr("The system firewall of %n node(s) will be enabled:", "", nodes.length)
                    : qsTr("The system firewall of %n node(s) will be disabled; deny policies are set to allow first:", "", nodes.length),
                enable ? qsTr("Enable") : qsTr("Disable"), () => page.setEnabledAll(enable, nodes))
            return
        }
        const node = page.node
        const life = page._life
        page.pendingEnabled = enable
        page.busy++
        Api.request("firewall.setEnabled", { node: node, enable: enable }, (ok, res) => {
            if (!life.alive) {
                return
            }
            page.busy--
            if (node === page.node) {
                page.resync()
            }
            page.pendingEnabled = null
            if (node !== page.node) {
                return
            }
            if (ok) {
                page.errorText = ""
                page.errorUuids = {}
                page.notify(enable ? qsTr("Firewall enabled") : qsTr("Firewall disabled"))
            } else {
                page.showError(String(res), page.fw)
                return true
            }
        })
    }

    /// "All nodes": firewall.setEnabled on each of `nodes` (see
    /// confirmAll()).
    function setEnabledAll(enable, nodes) {
        const errors = []
        let pending = 0
        // answers can come at once (errors)
        let looping = true
        const finished = () => {
            if (pending > 0 || looping) {
                return
            }
            page.pendingEnabled = null
            page.errorUuids = {}
            page.errorText = errors.join("\n")
            if (errors.length === 0 && nodes.length > 0) {
                page.notify(enable ? qsTr("Firewall enabled on all nodes") : qsTr("Firewall disabled on all nodes"))
            }
        }
        page.pendingEnabled = enable
        for (const addr of nodes) {
            const gone = page.leftScope(addr)
            if (gone) {
                errors.push(gone)
                continue
            }
            pending++
            page.busy++
            Api.request("firewall.setEnabled", { node: addr, enable: enable }, (ok, res) => {
                page.busy--
                pending--
                if (!ok) {
                    errors.push(qsTr("%1: %2").arg(page.nodeLabel(addr)).arg(String(res)))
                }
                finished()
                return true
            }, page)
        }
        looping = false
        finished()
    }

    /// "All nodes": the policy profile applied to each node's own
    /// configuration (not one configuration sent to all, upstream's bug).
    /// `nodes`: see confirmAll().
    function setPolicyAll(dir, policy, nodes) {
        const inbound = dir === "in"
        const drop = inbound ? page.profileDropInput : page.profileDropOutput
        const wanted = policy === "drop" ? drop : (inbound ? page.profileAcceptInput : page.profileAcceptOutput)
        const errors = []
        let pending = 0
        let looping = true
        const finished = () => {
            if (pending > 0 || looping) {
                return
            }
            if (inbound) {
                page.pendingIn = ""
            } else {
                page.pendingOut = ""
            }
            page.errorUuids = {}
            page.errorText = errors.join("\n")
            if (errors.length === 0) {
                page.notify(policy === "drop"
                    ? (inbound ? qsTr("Inbound connections are now denied on all nodes") : qsTr("Outbound connections are now denied on all nodes"))
                    : (inbound ? qsTr("Inbound connections are now allowed on all nodes") : qsTr("Outbound connections are now allowed on all nodes")))
            }
        }
        if (inbound) {
            page.pendingIn = policy
        } else {
            page.pendingOut = policy
        }
        for (const addr of nodes) {
            const gone = page.leftScope(addr)
            if (gone) {
                errors.push(gone)
                continue
            }
            const cfg = page.config(addr)
            if (cfg && policy === "accept") {
                page.deleteProfile(cfg, drop)
            }
            if (!cfg || !page.applyProfile(cfg, wanted)) {
                errors.push(qsTr("%1: %2").arg(page.nodeLabel(addr)).arg(qsTr("Policy not applied: the node has no %1 chain (%2, %3).")
                    .arg(inbound ? qsTr("inbound") : qsTr("outbound")).arg(wanted.Type).arg(wanted.Hook)))
                continue
            }
            pending++
            page.busy++
            Api.request("firewall.save", { node: addr, firewall: cfg }, (ok, res) => {
                page.busy--
                pending--
                if (!ok) {
                    errors.push(qsTr("%1: %2").arg(page.nodeLabel(addr)).arg(String(res)))
                }
                finished()
                return true
            }, page)
        }
        looping = false
        finished()
    }

    /// Inbound ("in") or outbound ("out") policy: "accept" or "drop".
    function setPolicy(dir, policy) {
        const cfg = page.config(page.node)
        if (!cfg) {
            return
        }
        const inbound = dir === "in"
        const drop = inbound ? page.profileDropInput : page.profileDropOutput
        const wanted = policy === "drop" ? drop : (inbound ? page.profileAcceptInput : page.profileAcceptOutput)
        if (policy === "accept") {
            page.deleteProfile(cfg, drop)
        }
        if (!page.applyProfile(cfg, wanted)) {
            page.errorUuids = {}
            page.errorText = qsTr("Policy not applied: the node has no %1 chain (%2, %3).")
                .arg(inbound ? qsTr("inbound") : qsTr("outbound")).arg(wanted.Type).arg(wanted.Hook)
            return
        }
        if (inbound) {
            page.pendingIn = policy
        } else {
            page.pendingOut = policy
        }
        page.commit(cfg, policy === "drop"
            ? (inbound ? qsTr("Inbound connections are now denied") : qsTr("Outbound connections are now denied"))
            : (inbound ? qsTr("Inbound connections are now allowed") : qsTr("Outbound connections are now allowed")), () => {
            if (inbound) {
                page.pendingIn = ""
            } else {
                page.pendingOut = ""
            }
        })
    }

    function requestPolicy(dir, policy) {
        if (page.allNodes) {
            const allow = policy === "accept"
            const nodes = page.scopeNodes()
            page.confirmAll(nodes, dir === "in" ? (allow ? qsTr("Allow Inbound Connections on All Nodes?") : qsTr("Deny Inbound Connections on All Nodes?"))
                    : (allow ? qsTr("Allow Outbound Connections on All Nodes?") : qsTr("Deny Outbound Connections on All Nodes?")),
                dir === "out" && !allow
                    ? qsTr("The outbound policy of %n node(s) will be deny. Only connections allowed by firewall rules (and established ones) will leave them; if a daemon stops, the outbound traffic of its host stays blocked. Nodes:", "", nodes.length)
                    : qsTr("The policy will change on %n node(s):", "", nodes.length),
                allow ? qsTr("Allow") : qsTr("Deny"), () => page.setPolicyAll(dir, policy, nodes))
        } else if (dir === "out" && policy === "drop") {
            outboundDialog.open()
        } else {
            page.setPolicy(dir, policy)
        }
    }

    /// Switches the node's daemon to nftables (CHANGE_CONFIG), keeping the
    /// rest of its configuration; like upstream, the firewall is enabled
    /// first.
    function migrate() {
        const n = page.nodeInfo
        // never send a partial daemon configuration
        if (!n || !n.config || typeof n.config !== "object" || Object.keys(n.config).length === 0) {
            page.errorUuids = {}
            page.errorText = qsTr("The configuration of this node's daemon is not known: it cannot be changed from here.")
            return
        }
        const cfg = JSON.parse(JSON.stringify(n.config))
        cfg.Firewall = "nftables"
        const node = page.node
        const label = page.nodeLabel(node)
        const life = page._life
        const change = () => {
            Api.request("node.setConfig", { node: node, config: cfg }, ok => {
                if (life.alive) {
                    nodesModel.refresh()
                    if (ok) {
                        page.notify(qsTr("%1 now uses nftables").arg(label))
                    }
                }
            })
        }
        if (page.fw) {
            Api.request("firewall.setEnabled", { node: node, enable: true }, () => change())
        } else {
            change()
        }
    }

    /// A copy of row `i` (list items change with the list).
    function rowAt(i) {
        const v = view.get(i)
        return {
            key: v.key, section: v.section, uuid: v.uuid, group: v.group, chainIndex: v.chainIndex,
            ruleIndex: v.ruleIndex, ruleEnabled: v.ruleEnabled, description: v.description, target: v.target,
            first: v.first, last: v.last, placeholder: v.placeholder
        }
    }

    function indexOfKey(key) {
        for (let i = 0; i < view.count; i++) {
            if (view.get(i).key === key) {
                return i
            }
        }
        return -1
    }

    function openMenu(index, item, x, y) {
        if (index < 0 || index >= view.count || view.get(index).placeholder) {
            return
        }
        list.currentIndex = index
        ruleMenu.row = page.rowAt(index)
        ruleMenu.popup(item, x, y)
    }

    function handleKey(event) {
        const i = list.currentIndex
        if (i < 0 || i >= view.count) {
            return
        }
        const row = page.rowAt(i)
        const alt = (event.modifiers & Qt.AltModifier) !== 0
        // "No rules": Enter adds one
        if (row.placeholder) {
            if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                if (!page.readOnly) {
                    page.newRule(row.section)
                }
                event.accepted = true
            }
            return
        }
        switch (event.key) {
        case Qt.Key_Up:
        case Qt.Key_Down:
            if (alt) {
                if (!page.readOnly && !(event.key === Qt.Key_Up ? row.first : row.last)) {
                    page.move(row, event.key === Qt.Key_Up ? -1 : 1)
                }
                event.accepted = true
            }
            return
        case Qt.Key_Return:
        case Qt.Key_Enter:
            if (!page.readOnly) {
                page.edit(row)
            }
            event.accepted = true
            return
        case Qt.Key_Space:
            if (!page.readOnly) {
                page.setRuleEnabled(row, !row.ruleEnabled)
            }
            event.accepted = true
            return
        case Qt.Key_Delete:
            if (!page.readOnly) {
                page.confirmDelete(row)
            }
            event.accepted = true
            return
        case Qt.Key_Menu:
            if (list.currentItem) {
                page.openMenu(i, list.currentItem, Kirigami.Units.gridUnit * 2, list.currentItem.height / 2)
            }
            event.accepted = true
            return
        case Qt.Key_F10:
            if ((event.modifiers & Qt.ShiftModifier) && list.currentItem) {
                page.openMenu(i, list.currentItem, Kirigami.Units.gridUnit * 2, list.currentItem.height / 2)
                event.accepted = true
            }
            return
        }
    }

    // ---- view -----------------------------------------------------------------------

    ListView {
        id: list

        model: view
        currentIndex: -1
        reuseItems: false
        activeFocusOnTab: true
        Accessible.name: qsTr("Firewall rules")
        Keys.onPressed: event => page.handleKey(event)

        header: ColumnLayout {
            width: list.width
            spacing: Kirigami.Units.largeSpacing

            // the card appears (or grows) after the rows are in: keep the
            // top in view unless scrolled down
            onHeightChanged: {
                if (!list.moving && list.contentY < list.originY + height) {
                    list.positionViewAtBeginning()
                }
            }

            Item {
                Layout.preferredHeight: Kirigami.Units.smallSpacing
            }

            Kirigami.AbstractCard {
                Layout.fillWidth: true
                Layout.leftMargin: Kirigami.Units.largeSpacing
                Layout.rightMargin: Kirigami.Units.largeSpacing
                visible: page.hasConfig

                contentItem: ColumnLayout {
                    spacing: Kirigami.Units.largeSpacing

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.largeSpacing

                        Kirigami.Icon {
                            source: page.fwEnabled ? "security-high" : "security-low"
                            implicitWidth: Kirigami.Units.iconSizes.large
                            implicitHeight: Kirigami.Units.iconSizes.large
                            opacity: page.fwEnabled ? 1 : 0.6
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 0
                            PlainHeading {
                                Layout.fillWidth: true
                                level: 2
                                text: qsTr("System Firewall")
                                elide: Text.ElideRight
                            }
                            PlainLabel {
                                Layout.fillWidth: true
                                text: {
                                    if (page.allNodes) {
                                        return qsTr("All nodes · enabled on %1 of %n node(s)", "", page.scope.length).arg(page.enabledCount)
                                    }
                                    const what = qsTr("%n rule(s)", "", page.ruleCount) + " · "
                                        + qsTr("%n chain(s)", "", page.chains.length)
                                    const type = page.nodeInfo && page.nodeInfo.firewallType ? page.nodeInfo.firewallType + " · " : ""
                                    return (page.fwEnabled ? qsTr("Enabled") : qsTr("Disabled")) + " · " + type + what
                                }
                                opacity: 0.7
                                elide: Text.ElideRight
                            }
                        }

                        QQC2.BusyIndicator {
                            running: page.busy > 0
                            visible: running
                            implicitWidth: Kirigami.Units.iconSizes.medium
                            implicitHeight: Kirigami.Units.iconSizes.medium
                        }

                        QQC2.Switch {
                            id: enableSwitch
                            text: qsTr("Enabled")
                            enabled: !page.readOnly && page.pendingEnabled === null
                            checked: page.pendingEnabled !== null ? page.pendingEnabled : page.fwEnabled
                            onToggled: {
                                page.setFirewallEnabled(checked)
                                checked = Qt.binding(() => page.pendingEnabled !== null ? page.pendingEnabled : page.fwEnabled)
                            }
                            Accessible.name: qsTr("System firewall enabled")
                        }
                    }

                    Kirigami.Separator {
                        Layout.fillWidth: true
                    }

                    GridLayout {
                        Layout.fillWidth: true
                        columns: width > Kirigami.Units.gridUnit * 34 ? 2 : 1
                        columnSpacing: Kirigami.Units.gridUnit * 2
                        rowSpacing: Kirigami.Units.largeSpacing

                        PolicyBox {
                            title: qsTr("Inbound connections")
                            explanation: qsTr("Connections other hosts open to this one. When denied, local and established connections are still allowed, and so are IPv6's neighbour discovery and the DHCP and DNS requests of libvirt's virtual machines (from the virbr* bridges).")
                            missing: qsTr("Error getting the INPUT chain policy: the node has no inbound filter chain.")
                            policy: page.pendingIn || page.inPolicy
                            editable: !page.readOnly && page.policiesEditable && page.pendingIn.length === 0
                            onChosen: policy => page.requestPolicy("in", policy)
                        }
                        PolicyBox {
                            title: qsTr("Outbound connections")
                            explanation: qsTr("Connections this host opens. The application firewall decides for each application while they are allowed.")
                            missing: qsTr("Error getting the OUTPUT chain policy: the node has no outbound mangle chain.")
                            policy: page.pendingOut || page.outPolicy
                            editable: !page.readOnly && page.policiesEditable && page.pendingOut.length === 0
                            onChosen: policy => page.requestPolicy("out", policy)
                        }
                    }

                    PlainLabel {
                        Layout.fillWidth: true
                        visible: page.outPolicy === "drop"
                        text: page.allNodes ? qsTr("Outbound connections are denied: if a daemon stops, the outbound network traffic of its host stays blocked.")
                            : qsTr("Outbound connections are denied: if the daemon stops, outbound network traffic stays blocked.")
                        color: Kirigami.Theme.neutralTextColor
                        wrapMode: Text.Wrap
                    }
                }
            }

            Item {
                Layout.preferredHeight: Kirigami.Units.smallSpacing
            }
        }

        section.property: "section"
        section.criteria: ViewSection.FullString
        section.delegate: Kirigami.ListSectionHeader {
            id: sectionHeader
            required property string section
            readonly property var chain: page.chainOf(section)
            width: ListView.view.width
            text: Format.plain(chain ? qsTr("%1: %2").arg(page.hookText(chain.Hook)).arg(chain.Name) : section)

            PlainLabel {
                text: sectionHeader.chain
                    ? qsTr("%1 %2 · %3 · policy %4").arg(sectionHeader.chain.Family).arg(sectionHeader.chain.Table)
                        .arg(sectionHeader.chain.Type).arg(sectionHeader.chain.Policy || qsTr("none"))
                    : ""
                opacity: 0.7
                font: Kirigami.Theme.smallFont
            }
            QQC2.ToolButton {
                icon.name: "list-add"
                text: Format.plain(qsTr("Add a rule to %1").arg(sectionHeader.chain ? sectionHeader.chain.Name : ""))
                display: QQC2.AbstractButton.IconOnly
                enabled: !page.readOnly
                focusPolicy: Qt.NoFocus
                onClicked: page.newRule(sectionHeader.section)
                QQC2.ToolTip.text: text
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            }
        }

        delegate: Item {
            id: d

            required property int index
            required property string key
            required property string section
            required property string uuid
            required property int group
            required property int chainIndex
            required property int ruleIndex
            required property bool ruleEnabled
            required property string description
            required property string expressions
            required property string target
            required property string targetParameters
            required property bool first
            required property bool last
            /// "No rules": a chain without rules.
            required property bool placeholder

            readonly property bool failed: d.uuid.length > 0 && page.errorUuids[d.uuid] === true
            /// What screen readers call the rule.
            readonly property string label: d.description || d.expressions || qsTr("No description")
            readonly property bool isCurrent: ListView.isCurrentItem
            readonly property var row: ({
                key: d.key, section: d.section, uuid: d.uuid, group: d.group, chainIndex: d.chainIndex,
                ruleIndex: d.ruleIndex, ruleEnabled: d.ruleEnabled, description: d.description, target: d.target,
                first: d.first, last: d.last
            })

            width: ListView.view.width
            implicitHeight: (d.placeholder ? emptyLabel.implicitHeight : content.implicitHeight) + Kirigami.Units.largeSpacing * 2

            Accessible.role: Accessible.ListItem
            Accessible.name: d.placeholder ? qsTr("No rules in %1").arg(page.chainOf(d.section) ? page.chainOf(d.section).Name : "")
                : d.ruleEnabled ? qsTr("%1, %2").arg(d.label).arg(page.targetText(d.target))
                : qsTr("%1, %2, disabled").arg(d.label).arg(page.targetText(d.target))
            Accessible.description: d.expressions

            Rectangle {
                anchors.fill: parent
                color: d.failed
                    ? Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.negativeTextColor, 0.15)
                    : d.isCurrent && list.activeFocus
                        ? Kirigami.ColorUtils.tintWithAlpha(Kirigami.Theme.backgroundColor, Kirigami.Theme.highlightColor, 0.2)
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
                    list.forceActiveFocus()
                    list.currentIndex = d.index
                    if (m.button === Qt.RightButton) {
                        page.openMenu(d.index, d, m.x, m.y)
                    }
                }
                onDoubleClicked: m => {
                    if (m.button === Qt.LeftButton && !page.readOnly) {
                        if (d.placeholder) {
                            page.newRule(d.section)
                        } else {
                            page.edit(d.row)
                        }
                    }
                }
                onPressAndHold: m => page.openMenu(d.index, d, m.x, m.y)
            }

            PlainLabel {
                id: emptyLabel
                anchors {
                    left: parent.left
                    right: parent.right
                    verticalCenter: parent.verticalCenter
                    leftMargin: Kirigami.Units.largeSpacing
                    rightMargin: Kirigami.Units.largeSpacing
                }
                visible: d.placeholder
                text: qsTr("No rules")
                font.italic: true
                opacity: 0.7
                elide: Text.ElideRight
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
                visible: !d.placeholder
                spacing: Kirigami.Units.largeSpacing

                QQC2.Switch {
                    // keyboard: Space, or the context menu
                    focusPolicy: Qt.NoFocus
                    enabled: !page.readOnly
                    checked: d.ruleEnabled
                    Accessible.name: qsTr("Enable rule “%1”").arg(d.label)
                    QQC2.ToolTip.text: d.ruleEnabled ? qsTr("Enabled", "a rule") : qsTr("Disabled", "a rule")
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    onToggled: {
                        page.setRuleEnabled(d.row, checked)
                        checked = Qt.binding(() => d.ruleEnabled)
                    }
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing
                        Kirigami.Icon {
                            visible: d.failed
                            source: "dialog-error"
                            implicitWidth: Kirigami.Units.iconSizes.small
                            implicitHeight: Kirigami.Units.iconSizes.small
                            QQC2.ToolTip.text: Format.plain(page.errorText)
                            QQC2.ToolTip.visible: errorHover.hovered
                            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                            HoverHandler {
                                id: errorHover
                            }
                        }
                        PlainLabel {
                            Layout.fillWidth: true
                            text: d.description.length > 0 ? d.description : qsTr("No description")
                            font.weight: Font.DemiBold
                            font.italic: d.description.length === 0
                            opacity: d.description.length > 0 ? 1 : 0.7
                            elide: Text.ElideRight
                        }
                        // disabled rules stay readable: marked, not faded
                        PlainLabel {
                            visible: !d.ruleEnabled
                            text: qsTr("Disabled", "a rule")
                            font.italic: true
                            opacity: 0.7
                        }
                    }
                    PlainLabel {
                        Layout.fillWidth: true
                        text: d.expressions.length > 0 ? d.expressions : qsTr("Every packet")
                        opacity: 0.7
                        font.family: Kirigami.Theme.fixedWidthFont.family
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                        elide: Text.ElideRight
                    }
                }

                RowLayout {
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 9
                    Layout.minimumWidth: Kirigami.Units.gridUnit * 9
                    Layout.maximumWidth: Kirigami.Units.gridUnit * 9
                    spacing: Kirigami.Units.smallSpacing

                    HoverHandler {
                        id: targetHover
                    }
                    QQC2.ToolTip.text: Format.plain((d.target + " " + d.targetParameters).trim())
                    QQC2.ToolTip.visible: targetHover.hovered && d.targetParameters.length > 0
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay

                    Kirigami.Icon {
                        source: page.targetIcon(d.target)
                        color: page.targetColor(d.target)
                        isMask: true
                        implicitWidth: Kirigami.Units.iconSizes.small
                        implicitHeight: Kirigami.Units.iconSizes.small
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 0
                        PlainLabel {
                            Layout.fillWidth: true
                            text: page.targetText(d.target)
                            color: page.targetColor(d.target)
                            elide: Text.ElideRight
                        }
                        PlainLabel {
                            Layout.fillWidth: true
                            visible: d.targetParameters.length > 0
                            text: d.targetParameters
                            opacity: 0.7
                            font.family: Kirigami.Theme.fixedWidthFont.family
                            font.pointSize: Kirigami.Theme.smallFont.pointSize
                            elide: Text.ElideRight
                        }
                    }
                }

                QQC2.ToolButton {
                    focusPolicy: Qt.NoFocus
                    icon.name: "go-up"
                    text: qsTr("Move up")
                    display: QQC2.AbstractButton.IconOnly
                    Accessible.name: qsTr("Move “%1” up").arg(d.label)
                    enabled: !page.readOnly && !d.first
                    onClicked: page.move(d.row, -1)
                    QQC2.ToolTip.text: qsTr("Move up (Alt+Up)")
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                }
                QQC2.ToolButton {
                    focusPolicy: Qt.NoFocus
                    icon.name: "go-down"
                    text: qsTr("Move down")
                    display: QQC2.AbstractButton.IconOnly
                    Accessible.name: qsTr("Move “%1” down").arg(d.label)
                    enabled: !page.readOnly && !d.last
                    onClicked: page.move(d.row, 1)
                    QQC2.ToolTip.text: qsTr("Move down (Alt+Down)")
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                }
                QQC2.ToolButton {
                    id: menuButton
                    focusPolicy: Qt.NoFocus
                    icon.name: "overflow-menu"
                    text: qsTr("Actions")
                    display: QQC2.AbstractButton.IconOnly
                    Accessible.name: qsTr("Actions for “%1”").arg(d.label)
                    onClicked: page.openMenu(d.index, menuButton, 0, menuButton.height)
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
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
                visible: !d.last
                opacity: 0.5
            }
        }

        Kirigami.PlaceholderMessage {
            // below the header (the list is empty: it shows whole)
            parent: list
            x: Kirigami.Units.gridUnit * 2
            y: (list.headerItem ? list.headerItem.height : 0)
                + Math.max(0, (list.height - (list.headerItem ? list.headerItem.height : 0) - height) / 2)
            width: list.width - Kirigami.Units.gridUnit * 4
            visible: list.count === 0
            // the server can't listen: daemons can't connect
            readonly property bool down: page.nodes.length === 0 && Api.serverError.length > 0
            readonly property bool searching: page.fw !== null && page.filterText.length > 0
            icon.name: down ? "dialog-error" : page.nodes.length === 0 ? "network-disconnect"
                : page.allNodes ? "network-workgroup-symbolic" : page.fw === null ? "security-low"
                : searching ? "edit-find" : "view-filter"
            text: down ? qsTr("Not listening for daemons") : page.nodes.length === 0 ? qsTr("No node connected")
                : page.allNodes ? (page.scope.length > 0 ? qsTr("All nodes") : qsTr("No node to configure"))
                : page.fw === null ? qsTr("No firewall configuration")
                : searching ? qsTr("No matching rules")
                : qsTr("No firewall rules")
            explanation: Format.plain(down ? Api.serverError : page.nodes.length === 0
                ? qsTr("The system firewall of nodes can be configured here once a daemon connects to %1.").arg(Api.status.address || qsTr("this application"))
                : page.allNodes ? (page.scope.length > 0
                    ? qsTr("The firewall switch, the policies and new rules apply to every online node using nftables (%n node(s)). Choose a node to see and edit its rules.", "", page.scope.length)
                    : qsTr("No node is online with an nftables firewall configuration in the current format."))
                : page.fw === null ? qsTr("This node did not send a system firewall configuration.")
                : searching ? qsTr("No rule of this node matches “%1”.").arg(page.filterText)
                : qsTr("Rules added to the system firewall chains appear here."))
            helpfulAction: down ? applicationWindow().serverSettingsAction
                : searching ? clearSearchAction
                : page.hasConfig && !page.readOnly ? newRuleAction : null
        }
    }

    /// A policy (accept, drop) and its explanation.
    component PolicyBox: ColumnLayout {
        id: box
        property string title
        property string explanation
        /// Shown when there is no policy (no such chain).
        property string missing
        property string policy
        property bool editable

        signal chosen(string policy)

        readonly property var choices: [
            { value: "accept", text: qsTr("Allow") },
            { value: "drop", text: qsTr("Deny") }
        ]

        Layout.fillWidth: true
        // both columns as wide, whatever their texts
        Layout.preferredWidth: Kirigami.Units.gridUnit * 10
        Layout.alignment: Qt.AlignTop
        spacing: Kirigami.Units.smallSpacing

        RowLayout {
            Layout.fillWidth: true
            spacing: Kirigami.Units.largeSpacing
            PlainLabel {
                Layout.fillWidth: true
                text: box.title
                font.weight: Font.DemiBold
                elide: Text.ElideRight
            }
            QQC2.ComboBox {
                Layout.preferredWidth: Kirigami.Units.gridUnit * 7
                enabled: box.editable && box.policy.length > 0
                model: box.choices
                textRole: "text"
                valueRole: "value"
                currentIndex: box.choices.findIndex(c => c.value === box.policy)
                displayText: currentIndex >= 0 ? currentText : box.policy === "mixed" ? qsTr("Mixed")
                    : box.policy.length > 0 ? box.policy : qsTr("Unknown")
                onActivated: {
                    const wanted = currentValue
                    // shows the actual policy until it changes
                    currentIndex = Qt.binding(() => box.choices.findIndex(c => c.value === box.policy))
                    if (wanted !== box.policy) {
                        box.chosen(wanted)
                    }
                }
                Accessible.name: box.title
            }
        }
        PlainLabel {
            Layout.fillWidth: true
            text: box.policy.length === 0 ? box.missing : box.policy === "mixed" ? qsTr("The nodes have different policies.") : box.explanation
            color: box.policy.length === 0 ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
            opacity: box.policy.length === 0 ? 1 : 0.7
            font: Kirigami.Theme.smallFont
            wrapMode: Text.Wrap
        }
    }

    // ---- menus and dialogs -------------------------------------------------------------

    QQC2.Menu {
        id: ruleMenu

        property var row: null
        readonly property bool basicTarget: row !== null && ["accept", "drop", "reject", "return"].includes(page.lower(row.target))

        QQC2.MenuItem {
            text: qsTr("Edit…")
            icon.name: "document-edit"
            enabled: !page.readOnly
            onTriggered: page.edit(ruleMenu.row)
        }
        QQC2.MenuItem {
            text: ruleMenu.row && ruleMenu.row.ruleEnabled ? qsTr("Disable") : qsTr("Enable")
            icon.name: ruleMenu.row && ruleMenu.row.ruleEnabled ? "media-playback-pause" : "media-playback-start"
            enabled: !page.readOnly
            onTriggered: page.setRuleEnabled(ruleMenu.row, !ruleMenu.row.ruleEnabled)
        }
        QQC2.MenuItem {
            text: qsTr("Move Up")
            icon.name: "go-up"
            enabled: !page.readOnly && ruleMenu.row !== null && !ruleMenu.row.first
            onTriggered: page.move(ruleMenu.row, -1)
        }
        QQC2.MenuItem {
            text: qsTr("Move Down")
            icon.name: "go-down"
            enabled: !page.readOnly && ruleMenu.row !== null && !ruleMenu.row.last
            onTriggered: page.move(ruleMenu.row, 1)
        }
        QQC2.MenuSeparator {}
        QQC2.Menu {
            id: actionMenu
            title: qsTr("Action")
            // like upstream, only between these verdicts
            enabled: !page.readOnly && ruleMenu.basicTarget
            Instantiator {
                model: ["accept", "drop", "reject", "return"]
                delegate: QQC2.MenuItem {
                    required property string modelData
                    text: Format.plain(page.targetText(modelData))
                    checkable: true
                    checked: ruleMenu.row !== null && page.lower(ruleMenu.row.target) === modelData
                    onTriggered: page.setTarget(ruleMenu.row, modelData)
                }
                onObjectAdded: (index, object) => actionMenu.insertItem(index, object)
                onObjectRemoved: (index, object) => actionMenu.removeItem(object)
            }
        }
        QQC2.MenuItem {
            text: qsTr("Duplicate…")
            icon.name: "edit-duplicate"
            enabled: !page.readOnly
            onTriggered: page.duplicate(ruleMenu.row)
        }
        QQC2.MenuItem {
            text: qsTr("Apply to Other Nodes…")
            icon.name: "document-send"
            visible: page.multiNode
            height: visible ? implicitHeight : 0
            enabled: page.otherNodes.length > 0
            onTriggered: {
                applyDialog.row = ruleMenu.row
                // asked anew: the node chosen last time, if it is still there
                if (!applyDialog.targetAvailable) {
                    applyDialog.target = ""
                }
                applyDialog.open()
            }
        }
        QQC2.MenuItem {
            text: qsTr("Copy as JSON")
            icon.name: "edit-copy"
            onTriggered: page.copyRule(ruleMenu.row)
        }
        QQC2.MenuSeparator {}
        QQC2.MenuItem {
            text: qsTr("Delete…")
            icon.name: "edit-delete"
            enabled: !page.readOnly
            onTriggered: page.confirmDelete(ruleMenu.row)
        }
    }

    Kirigami.PromptDialog {
        id: deleteDialog

        property var row: null

        title: qsTr("Delete Firewall Rule?")
        subtitle: Format.plain(row && row.description
            ? qsTr("“%1” will be removed from the system firewall of %2.").arg(row.description).arg(page.nodeLabel(page.node))
            : qsTr("You are about to delete this rule from the system firewall of %1.").arg(page.nodeLabel(page.node)))
        preferredWidth: Kirigami.Units.gridUnit * 24
        maximumWidth: Kirigami.Units.gridUnit * 24
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Delete")
                icon.name: "edit-delete"
                onTriggered: {
                    page.deleteRule(deleteDialog.row)
                    deleteDialog.close()
                    // asked from the editor (it stays open below until then)
                    if (ruleDialog.opened) {
                        ruleDialog.close()
                    }
                }
            }
        ]
    }

    Kirigami.PromptDialog {
        id: applyDialog

        property var row: null
        /// The node chosen ("": all the other nodes). The combo box cannot
        /// hold it: every change of the nodes (one connects, another is
        /// renamed) gives it a new list, and a new list selects its first
        /// item, "All other nodes". The rule then went to every node
        /// instead of the one chosen.
        property string target: ""
        /// The target can take the rule now (a node chosen may have left).
        readonly property bool targetAvailable: applyDialog.target === "" ? page.otherNodes.length > 0
            : page.otherNodes.some(n => n.addr === applyDialog.target)
        readonly property var choices: {
            const list = [{ value: "", text: qsTr("All other nodes") }].concat(page.otherNodes.map(n => ({
                value: n.addr,
                text: Format.plain(page.nodeLabel(n.addr))
            })))
            // The node chosen stays in the list when it leaves, with Apply
            // disabled: never another target in its place.
            if (applyDialog.target !== "" && !list.some(c => c.value === applyDialog.target)) {
                list.push({ value: applyDialog.target, text: Format.plain(page.nodeLabel(applyDialog.target)) })
            }
            return list
        }

        title: qsTr("Apply Rule to Other Nodes")
        preferredWidth: Kirigami.Units.gridUnit * 24
        maximumWidth: Kirigami.Units.gridUnit * 24
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Apply")
                icon.name: "dialog-ok-apply"
                enabled: applyDialog.targetAvailable
                onTriggered: {
                    const t = applyDialog.target
                    // what is applied is what the combo box shows
                    if (!applyDialog.targetAvailable || applyTarget.currentValue !== t) {
                        applyTarget.showTarget()
                        return
                    }
                    page.applyTo(applyDialog.row, t ? [t] : page.otherNodes.map(n => n.addr))
                    applyDialog.close()
                }
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing
            PlainLabel {
                Layout.fillWidth: true
                text: qsTr("The rule is added at the end of the same chain, with the same identifier. Nodes having it already are skipped.")
                wrapMode: Text.Wrap
            }
            QQC2.ComboBox {
                id: applyTarget
                Layout.fillWidth: true
                model: applyDialog.choices
                textRole: "text"
                valueRole: "value"
                Accessible.name: qsTr("Nodes")
                function showTarget() {
                    currentIndex = indexOfValue(applyDialog.target)
                }
                onActivated: applyDialog.target = currentValue
                // a new list selected its first item: back to the target
                onModelChanged: showTarget()
                Component.onCompleted: showTarget()
            }
            PlainLabel {
                visible: !applyDialog.targetAvailable
                Layout.fillWidth: true
                text: applyDialog.target === "" ? qsTr("No other node is connected.")
                    : qsTr("This node is no longer connected: wait for it, or choose another one.")
                color: Kirigami.Theme.neutralTextColor
                wrapMode: Text.Wrap
            }
        }
    }

    Kirigami.PromptDialog {
        id: outboundDialog

        title: qsTr("Deny Outbound Connections?")
        subtitle: qsTr("Only connections allowed by firewall rules (and established ones) will leave this host. If the daemon stops, outbound network traffic will be blocked.")
        preferredWidth: Kirigami.Units.gridUnit * 24
        maximumWidth: Kirigami.Units.gridUnit * 24
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Deny")
                icon.name: "dialog-cancel"
                onTriggered: {
                    page.setPolicy("out", "drop")
                    outboundDialog.close()
                }
            }
        ]
    }

    Kirigami.PromptDialog {
        id: migrateDialog

        title: qsTr("Switch to nftables?")
        subtitle: Format.plain(qsTr("Configuring firewall rules from here needs nftables instead of iptables. Change the default firewall of %1 to nftables? Its other settings are kept, and its system firewall is enabled.").arg(page.nodeLabel(page.node)))
        preferredWidth: Kirigami.Units.gridUnit * 24
        maximumWidth: Kirigami.Units.gridUnit * 24
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Switch to nftables")
                icon.name: "dialog-ok-apply"
                onTriggered: {
                    page.migrate()
                    migrateDialog.close()
                }
            }
        ]
    }

    /// A change of every node (see confirmAll()).
    Kirigami.PromptDialog {
        id: allDialog

        property var proceed: null
        property var cancelled: null
        property string actionText: ""

        preferredWidth: Kirigami.Units.gridUnit * 24
        maximumWidth: Kirigami.Units.gridUnit * 24
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: allDialog.actionText
                icon.name: "dialog-ok-apply"
                onTriggered: {
                    const proceed = allDialog.proceed
                    allDialog.proceed = null
                    allDialog.cancelled = null
                    allDialog.close()
                    if (proceed) {
                        proceed()
                    }
                }
            }
        ]
        onClosed: {
            const cancelled = allDialog.cancelled
            allDialog.proceed = null
            allDialog.cancelled = null
            if (cancelled) {
                cancelled()
            }
        }
        // "All nodes" is left when a single node remains: the question no
        // longer stands
        Connections {
            target: page
            function onAllNodesChanged() {
                if (!page.allNodes && allDialog.opened) {
                    allDialog.close()
                }
            }
        }
    }

    FirewallRuleDialog {
        id: ruleDialog
        multiNode: page.multiNode
        nodeLabel: ruleDialog.node.length > 0 ? page.nodeLabel(ruleDialog.node) : qsTr("All nodes")
        onSubmitted: req => page.saveRule(req)
        onDeleteRequested: (location, uuid) => {
            page.confirmDelete({
                uuid: uuid, group: location.group, chainIndex: location.chainIndex, ruleIndex: location.ruleIndex,
                description: ruleDialog.origRule ? ruleDialog.origRule.Description : ""
            })
        }
    }

    // copies text to the clipboard
    TextEdit {
        id: clipboard
        visible: false
    }

    readonly property Kirigami.Action clearSearchAction: Kirigami.Action {
        text: qsTr("Clear Search")
        icon.name: "edit-clear"
        onTriggered: {
            searchField.clear()
            page.filterText = ""
        }
    }

    /// --selftest: "discard" (the editor's question about unsaved
    /// changes), "delete" (deleting from the editor asks above it),
    /// "search" (rules matching "dport 22"), "all" (with several nodes,
    /// "All nodes" and its question for a policy change).
    function selftestStep(name) {
        if (name === "all") {
            if (page.multiNode) {
                page.selectAll()
                page.requestPolicy("in", "drop")
            }
        } else if (name === "search") {
            searchField.text = "dport 22"
            page.filterText = "dport 22"
        } else if (name === "discard") {
            if (!ruleDialog.opened) {
                page.newRule("")
            }
            ruleDialog.edited()
            ruleDialog.cancel()
        } else if (name === "delete") {
            let i = 0
            while (i < view.count && view.get(i).placeholder) {
                i++
            }
            if (i >= view.count) {
                return
            }
            page.edit(page.rowAt(i))
            if (ruleDialog.location !== null) {
                ruleDialog.deleteRequested(ruleDialog.location, ruleDialog.uuid)
            }
        }
    }

    Component.onCompleted: {
        page.syncNodes()
        page.reload()
        if (page.selftest) {
            Qt.callLater(() => page.newRule(""))
        }
        if (page.selftestCase.length > 0) {
            Qt.callLater(() => page.selftestStep(page.selftestCase))
        }
    }
}
