import QtQuick
import org.sentry.ui

// The statements of system firewall rules (system-fw.json "Expressions"),
// encoded exactly like OpenSnitch's rule editor does:
//   ports        {Name: "meta", Values: [l4proto "tcp,udp", dport|sport N]} or {Name: "tcp"…, Values: [dport|sport N]}
//   addresses    {Name: "ip"|"ip6", Values: [daddr|saddr V]} (networks become first-last ranges)
//   interfaces   {Name: "iifname"|"oifname", Values: [{Key: <name>, Value: ""}]}
//   conntrack    ct [state "a,b"] | [mark N] | [set "", mark N]
//   meta         meta [<key> V] | [set "", mark N]
//   icmp         icmp|icmpv6 [type "a,b"]
//   log          log [level L, prefix P]
//   quota        quota [over ""?, <unit> N]
//   limit        limit [over ""?, units N, rate-units R, time-units T] (no rate-units: packets)
//   counter      counter [packets "", name N]
//   notrack      notrack []
//   ether        ether [saddr|daddr MAC]
// Op is always one of == != < > <= >= ("==" when the type has no operator).
// Used by FirewallRuleDialog and FirewallStatementRow.
//
// OpenSnitch daemons support less than Sentry daemons: compatibility()
// warns about what they ignore or reject (the node's daemon type is not
// known reliably).
QtObject {
    id: cat

    /// The node runs on this host: its interfaces are suggested. Set by
    /// the dialog with loadInterfaces().
    property var interfaces: []

    function loadInterfaces(node) {
        const list = node ? Api.call("firewall.interfaces", { node: node }) : null
        cat.interfaces = Array.isArray(list) ? list : []
    }

    readonly property var operators: [
        { value: "==", text: "=", name: qsTr("equal to") },
        { value: "!=", text: "≠", name: qsTr("not equal to") },
        { value: "<", text: "<", name: qsTr("less than") },
        { value: ">", text: ">", name: qsTr("greater than") },
        { value: "<=", text: "≤", name: qsTr("less than or equal to") },
        { value: ">=", text: "≥", name: qsTr("greater than or equal to") }
    ]
    readonly property var operatorValues: cat.operators.map(o => o.value)

    readonly property var portProtocols: [
        { value: "tcp,udp", text: qsTr("TCP and UDP") },
        { value: "tcp", text: "TCP" },
        { value: "udp", text: "UDP" },
        { value: "udplite", text: "UDP-Lite" },
        { value: "sctp", text: "SCTP" },
        { value: "dccp", text: "DCCP" }
    ]
    readonly property var families: [
        { value: "ip", text: qsTr("IPv4") },
        { value: "ip6", text: qsTr("IPv6") }
    ]
    readonly property var metaKeys: [
        { value: "mark", text: qsTr("Mark") },
        { value: "l4proto", text: qsTr("Protocol (L4)") },
        { value: "skuid", text: qsTr("Socket user ID") },
        { value: "skgid", text: qsTr("Socket group ID") },
        { value: "protocol", text: qsTr("Protocol (L3)") },
        { value: "priority", text: qsTr("Priority") }
    ]
    readonly property var logLevels: ["emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit"]
        .map(l => ({ value: l, text: l }))
    readonly property var overUntil: [
        { value: "over", text: qsTr("Over") },
        { value: "until", text: qsTr("Until") }
    ]

    /// Suggested states; "untracked" is accepted too, for Sentry daemons.
    readonly property var ctStates: ["new", "established", "related", "invalid"]
    readonly property var ctStatesAll: cat.ctStates.concat(["untracked"])
    // OpenSnitch's ICMP types (ExprICMP), per family.
    readonly property var icmpTypes: ["echo-request", "echo-reply", "source-quench", "destination-unreachable",
        "router-advertisement", "router-solicitation", "redirect", "time-exceeded", "info-request", "info-reply",
        "parameter-problem", "timestamp-request", "timestamp-reply", "address-mask-request", "address-mask-reply"]
    readonly property var icmpv6Types: ["echo-request", "echo-reply", "destination-unreachable",
        "router-advertisement", "router-solicitation", "redirect", "time-exceeded", "parameter-problem",
        "packet-too-big", "neighbour-solicitation", "neighbour-advertisement"]
    readonly property var l4Protocols: ["tcp", "udp", "udplite", "sctp", "dccp", "icmp", "icmpv6", "ah", "ethernet",
        "gre", "ip", "ipip", "l2tp", "comp", "igmp", "esp", "raw", "encap"]
    readonly property var l3Protocols: ["ip", "ip6", "arp", "vlan"]
    readonly property var rateUnits: ["bytes", "kbytes", "mbytes", "gbytes"]
    readonly property var timeUnits: ["second", "minute", "hour", "day"]

    /// Well-known services ({name, port, proto, text}): the port
    /// suggestions, and the services known when this host has no
    /// /etc/services.
    readonly property var commonServices: [
        ["ftp-data", 20, "tcp"], ["ftp", 21, "tcp"], ["ssh", 22, "tcp"], ["telnet", 23, "tcp"], ["smtp", 25, "tcp"],
        ["domain", 53, "udp"], ["domain", 53, "tcp"], ["bootps", 67, "udp"], ["bootpc", 68, "udp"],
        ["tftp", 69, "udp"], ["http", 80, "tcp"], ["kerberos", 88, "tcp"], ["pop3", 110, "tcp"],
        ["sunrpc", 111, "tcp"], ["ntp", 123, "udp"], ["netbios-ns", 137, "udp"], ["netbios-dgm", 138, "udp"],
        ["netbios-ssn", 139, "tcp"], ["imap2", 143, "tcp"], ["snmp", 161, "udp"], ["ldap", 389, "tcp"],
        ["https", 443, "tcp"], ["https", 443, "udp"], ["microsoft-ds", 445, "tcp"], ["submissions", 465, "tcp"],
        ["syslog", 514, "udp"], ["submission", 587, "tcp"], ["ipp", 631, "tcp"], ["ldaps", 636, "tcp"],
        ["rsync", 873, "tcp"], ["imaps", 993, "tcp"], ["pop3s", 995, "tcp"], ["openvpn", 1194, "udp"],
        ["mysql", 3306, "tcp"], ["ms-wbt-server", 3389, "tcp"], ["mdns", 5353, "udp"], ["postgresql", 5432, "tcp"],
        ["x11", 6000, "tcp"], ["http-alt", 8080, "tcp"], ["wireguard", 51820, "udp"]
    ].map(s => ({ name: s[0], port: s[1], proto: s[2], text: s[0] + "/" + s[1] + " (" + s[2] + ")" }))
    /// Every service of this host's /etc/services (firewall.services).
    readonly property var services: {
        const list = Api.call("firewall.services")
        return Array.isArray(list) && list.length > 0 ? list : cat.commonServices
    }

    /// The service named `v` ("ssh" or "ssh/22 (tcp)"), preferably for one
    /// of the protocols `opts` ("tcp,udp"), or null.
    function serviceNamed(v, opts) {
        const named = cat.services.filter(x => x.text === v || x.name === v)
        const protos = String(opts || "").split(",")
        return named.find(x => protos.includes(x.proto)) || named[0] || null
    }

    readonly property string portsHint: qsTr("A port (22), a range (50000-60000), a list (80,443,8080) or a service (ssh): type part of its name, then choose it in the list of services.")
    readonly property string ipHint: qsTr("An address (192.168.1.1), a range (192.168.1.30-192.168.1.130) or a network (192.168.1.0/24). Sentry daemons also take several, separated by commas; OpenSnitch daemons need one per statement.")

    /// Groups of the "Add Statement" menu.
    readonly property var groups: [
        { key: "ports", label: qsTr("Ports") },
        { key: "addresses", label: qsTr("Addresses") },
        { key: "interfaces", label: qsTr("Interfaces") },
        { key: "conntrack", label: qsTr("Connection Tracking") },
        { key: "packet", label: qsTr("Packet") },
        { key: "logging", label: qsTr("Logging and Limits") }
    ]

    /// Statement types. op: the operator can be chosen; opts: the option
    /// menu (def: its default); multi: values combined with commas.
    readonly property var types: [
        { key: "dport", group: "ports", label: qsTr("Destination port"), opts: cat.portProtocols, def: "tcp,udp",
          op: true, placeholder: "22", hint: cat.portsHint },
        { key: "sport", group: "ports", label: qsTr("Source port"), opts: cat.portProtocols, def: "tcp,udp",
          op: true, placeholder: "22", hint: cat.portsHint },
        { key: "daddr", group: "addresses", label: qsTr("Destination IP"), opts: cat.families, def: "ip", op: true,
          placeholder: "192.168.1.0/24", hint: cat.ipHint },
        { key: "saddr", group: "addresses", label: qsTr("Source IP"), opts: cat.families, def: "ip", op: true,
          placeholder: "192.168.1.0/24", hint: cat.ipHint },
        { key: "ether-daddr", group: "addresses", label: qsTr("Destination MAC address"), op: true,
          placeholder: "de:ad:be:ef:00:01" },
        { key: "ether-saddr", group: "addresses", label: qsTr("Source MAC address"), op: true,
          placeholder: "de:ad:be:ef:00:01" },
        { key: "iifname", group: "interfaces", label: qsTr("Input interface"), op: true, placeholder: "eth0",
          hint: qsTr("Match the input interface. Regular expressions are not allowed: use * to match several interfaces (eth*).") },
        { key: "oifname", group: "interfaces", label: qsTr("Output interface"), op: true, placeholder: "wlan0",
          hint: qsTr("Match the output interface. Regular expressions are not allowed: use * to match several interfaces (wlan*).") },
        { key: "ct-state", group: "conntrack", label: qsTr("Connection state"), op: true,
          placeholder: "established,related", multi: cat.ctStates,
          hint: qsTr("Match the state of the connection: new, established, related, invalid (or untracked, Sentry daemons only). Separate several with commas.") },
        { key: "ct-mark", group: "conntrack", label: qsTr("Connection mark"), op: true, placeholder: "1",
          hint: qsTr("Match a conntrack mark of the connection, in decimal format.") },
        { key: "ct-set", group: "conntrack", label: qsTr("Set connection mark"), op: false, placeholder: "1",
          hint: qsTr("Set a conntrack mark on the connection, in decimal format.") },
        { key: "notrack", group: "conntrack", label: qsTr("Don't track connections"), op: false, novalue: true },
        { key: "meta", group: "packet", label: qsTr("Packet information"), opts: cat.metaKeys, def: "mark", op: true,
          placeholder: "1",
          hint: qsTr("Match information of the packet: its mark, protocol, socket user or group ID, or priority.") },
        { key: "meta-set", group: "packet", label: qsTr("Set packet mark"), op: false, placeholder: "1",
          hint: qsTr("Set a mark on the packet, in decimal format.") },
        { key: "icmp", group: "packet", label: qsTr("ICMP type"), op: true, placeholder: "echo-request",
          multi: cat.icmpTypes, hint: qsTr("Separate several types with commas.") },
        { key: "icmpv6", group: "packet", label: qsTr("ICMPv6 type"), op: true, placeholder: "echo-request",
          multi: cat.icmpv6Types, hint: qsTr("Separate several types with commas.") },
        { key: "log", group: "logging", label: qsTr("Log"), opts: cat.logLevels, def: "warn", op: false,
          placeholder: qsTr("Prefix"),
          hint: qsTr("Log matching packets to the kernel log, with this prefix (spaces are removed) and log level.") },
        { key: "counter", group: "logging", label: qsTr("Count packets"), op: false, placeholder: qsTr("Counter name"),
          hint: qsTr("Count matching packets and bytes in a named counter.") },
        { key: "limit", group: "logging", label: qsTr("Rate limit"), opts: cat.overUntil, def: "over", op: false,
          placeholder: "1024/kbytes/second",
          suggestions: ["10/minute", "3/second", "1/bytes/second", "1/kbytes/minute", "1/mbytes/hour", "1/gbytes/day"],
          hint: qsTr("Over: match when the rate is over the limit. Until: match until the rate reaches it. Format: packets/time (10/minute) or amount/unit/time (1024/kbytes/second), units being bytes, kbytes, mbytes or gbytes and times second, minute, hour or day.") },
        { key: "quota", group: "logging", label: qsTr("Bandwidth quota"), opts: cat.overUntil, def: "over", op: false,
          placeholder: "10/mbytes", suggestions: ["1/bytes", "1/kbytes", "1/mbytes", "1/gbytes"],
          hint: qsTr("Over: match once the quota is used up. Until: match until it is. Format: amount/unit, units being bytes, kbytes, mbytes or gbytes.") }
    ]

    function specOf(key) {
        return cat.types.find(t => t.key === key) || null
    }

    function defaultOpts(key) {
        const s = cat.specOf(key)
        return s && s.def ? s.def : ""
    }

    /// Whether suggestionsFor() has values for this type.
    function hasSuggestions(key, opts) {
        const s = cat.specOf(key)
        if (!s) {
            return false
        }
        if (key === "iifname" || key === "oifname") {
            return cat.interfaces.length > 0
        }
        if (key === "meta") {
            return opts === "l4proto" || opts === "protocol"
        }
        return key === "dport" || key === "sport" || s.multi !== undefined || s.suggestions !== undefined
    }

    /// Suggested values: [{text, value, proto?}]. For ports, `text` (what
    /// is typed) finds services by name, else the common ones are offered.
    function suggestionsFor(key, opts, text) {
        const s = cat.specOf(key)
        if (!s) {
            return []
        }
        if (key === "dport" || key === "sport") {
            const t = String(text || "").trim().toLowerCase()
            let list = cat.commonServices
            if (/[a-z]/.test(t)) {
                const found = cat.services.filter(x => x.name.toLowerCase().indexOf(t) >= 0)
                // names starting with the text first
                const first = found.filter(x => x.name.toLowerCase().startsWith(t))
                const found2 = first.concat(found.filter(x => !first.includes(x))).slice(0, 30)
                list = found2.length > 0 ? found2 : list
            }
            return list.map(x => ({ text: x.text, value: String(x.port), proto: x.proto }))
        }
        if (key === "iifname" || key === "oifname") {
            return cat.interfaces.map(x => ({ text: x, value: x }))
        }
        if (key === "meta") {
            const list = opts === "l4proto" ? cat.l4Protocols : opts === "protocol" ? cat.l3Protocols : []
            return list.map(x => ({ text: x, value: x }))
        }
        return (s.multi || s.suggestions || []).map(x => ({ text: x, value: x }))
    }

    /// What OpenSnitch daemons would do differently with this statement
    /// (non blocking), or "".
    function compatibility(type, op, value) {
        const v = String(value || "").replace(/\s+/g, "")
        const spec = cat.specOf(type)
        if (spec && spec.op && op !== "==" && (["ct-state", "icmp", "icmpv6", "ether-daddr", "ether-saddr"].includes(type)
                || ((type === "dport" || type === "sport") && v.indexOf(",") >= 0))) {
            return qsTr("OpenSnitch daemons ignore this operator and match equal values instead: the rule could match the opposite. Sentry daemons apply it.")
        }
        if ((type === "daddr" || type === "saddr") && v.indexOf(",") >= 0) {
            return qsTr("OpenSnitch daemons reject lists of addresses: use one address, range or network per statement (lists work with Sentry daemons only).")
        }
        if (type === "ct-state" && v.split(",").includes("untracked")) {
            return qsTr("OpenSnitch daemons reject the “untracked” state (Sentry daemons only).")
        }
        return ""
    }

    // ---- decoding -------------------------------------------------------------------

    /// The editable form ({type, opts, op, value}) of a received statement,
    /// or null when the editor cannot represent it.
    function decode(st) {
        const name = String(st.Name || "").toLowerCase()
        const vals = (st.Values || []).map(v => ({ Key: String(v.Key || ""), Value: String(v.Value || "") }))
        const keys = vals.map(v => v.Key)
        // "" means "=="
        const op = st.Op && st.Op.length > 0 ? st.Op : "=="
        if (!cat.operatorValues.includes(op)) {
            return null
        }
        const r = (type, opts, value) => ({ type: type, opts: opts, op: op, value: value })
        const value = k => {
            const v = vals.find(x => x.Key === k)
            return v ? v.Value : ""
        }
        const has = (list, v) => list.some(x => x.value === v)
        switch (name) {
        case "tcp":
        case "udp":
        case "udplite":
        case "sctp":
        case "dccp":
            if (vals.length === 1 && (keys[0] === "dport" || keys[0] === "sport")) {
                return r(keys[0], name, vals[0].Value)
            }
            break
        case "ip":
        case "ip6":
            if (vals.length === 1 && (keys[0] === "daddr" || keys[0] === "saddr")) {
                return r(keys[0], name, vals[0].Value)
            }
            break
        case "iifname":
        case "oifname":
            if (vals.length === 1) {
                return r(name, "", vals[0].Key || vals[0].Value)
            }
            break
        case "ether":
            if (vals.length === 1 && (keys[0] === "daddr" || keys[0] === "saddr")) {
                return r("ether-" + keys[0], "", vals[0].Value)
            }
            break
        case "ct":
            if (vals.length > 0 && keys.every(k => k === "state")) {
                const states = []
                for (const v of vals) {
                    for (const s of v.Value.split(",")) {
                        if (s.trim().length > 0 && !states.includes(s.trim())) {
                            states.push(s.trim())
                        }
                    }
                }
                return r("ct-state", "", states.join(","))
            }
            if (keys.length === 2 && keys[0] === "set" && keys[1] === "mark") {
                return r("ct-set", "", vals[1].Value)
            }
            if (keys.length === 1 && keys[0] === "mark") {
                return r("ct-mark", "", vals[0].Value)
            }
            break
        case "meta":
            if (keys.length === 2 && keys[0] === "set" && keys[1] === "mark") {
                return r("meta-set", "", vals[1].Value)
            }
            // l4proto must come before the port
            if (keys.length === 2 && keys[0] === "l4proto" && (keys[1] === "dport" || keys[1] === "sport")
                    && has(cat.portProtocols, vals[0].Value)) {
                return r(keys[1], vals[0].Value, vals[1].Value)
            }
            if (keys.length === 1 && has(cat.metaKeys, keys[0])) {
                return r("meta", keys[0], vals[0].Value)
            }
            break
        case "icmp":
        case "icmpv6":
            if (vals.length > 0 && keys.every(k => k === "type")) {
                return r(name, "", vals.map(v => v.Value).join(","))
            }
            break
        case "log":
            if (keys.includes("prefix") && keys.every(k => k === "level" || k === "prefix")) {
                const level = value("level").toLowerCase()
                return r("log", has(cat.logLevels, level) ? level : "warn", value("prefix"))
            }
            break
        case "quota": {
            const units = keys.filter(k => cat.rateUnits.includes(k))
            if (units.length === 1 && keys.every(k => k === "over" || k === "until" || cat.rateUnits.includes(k))) {
                return r("quota", keys.includes("over") ? "over" : "until", value(units[0]) + "/" + units[0])
            }
            break
        }
        case "limit":
            if (keys.includes("units") && keys.every(k => ["over", "until", "units", "rate-units", "time-units"].includes(k))) {
                // without rate units, a packet rate (per second by default)
                const time = value("time-units") || "second"
                return r("limit", keys.includes("over") ? "over" : "until", keys.includes("rate-units")
                    ? value("units") + "/" + value("rate-units") + "/" + time
                    : value("units") + "/" + time)
            }
            break
        case "counter":
            if (keys.includes("name") && keys.every(k => ["packets", "bytes", "name"].includes(k))) {
                return r("counter", "", value("name"))
            }
            break
        case "notrack":
            return r("notrack", "", "")
        }
        return null
    }

    // ---- encoding -------------------------------------------------------------------

    function isInt(v) {
        return /^[0-9]+$/.test(v)
    }

    /// 4 bytes, or null.
    function parseV4(s) {
        const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s)
        if (!m) {
            return null
        }
        const b = []
        for (let i = 1; i <= 4; i++) {
            if ((m[i].length > 1 && m[i][0] === "0") || Number(m[i]) > 255) {
                return null
            }
            b.push(Number(m[i]))
        }
        return b
    }

    /// 16 bytes, or null.
    function parseV6(s) {
        if (!/^[0-9a-fA-F:.]+$/.test(s) || s.split("::").length > 2) {
            return null
        }
        let tail = []
        if (s.indexOf(".") >= 0) {
            // embedded IPv4 address (::ffff:192.0.2.1)
            const i = s.lastIndexOf(":")
            const v4 = cat.parseV4(s.substring(i + 1))
            if (i < 0 || !v4) {
                return null
            }
            tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]]
            s = s.substring(0, i + 1)
            if (!s.endsWith("::")) {
                s = s.substring(0, s.length - 1)
            }
        }
        const group = g => /^[0-9a-fA-F]{1,4}$/.test(g) ? parseInt(g, 16) : null
        const parse = h => h.length === 0 ? [] : h.split(":").map(group)
        const halves = s.split("::")
        const head = parse(halves[0])
        const rest = halves.length > 1 ? parse(halves[1]) : []
        if (head.concat(rest).some(g => g === null)) {
            return null
        }
        const known = head.length + rest.length + tail.length
        let groups
        if (halves.length > 1) {
            if (known > 7) {
                return null
            }
            groups = head.concat(new Array(8 - known).fill(0), rest, tail)
        } else {
            groups = head.concat(tail)
        }
        if (groups.length !== 8) {
            return null
        }
        const b = []
        for (const g of groups) {
            b.push(g >> 8, g & 0xff)
        }
        return b
    }

    /// RFC 5952 text of 16 bytes.
    function formatV6(b) {
        const g = []
        for (let i = 0; i < 16; i += 2) {
            g.push((b[i] << 8) | b[i + 1])
        }
        // the longest run of zeros (2 groups at least) becomes "::"
        let best = -1, bestLen = 0
        for (let i = 0; i < 8;) {
            if (g[i] !== 0) {
                i++
                continue
            }
            let j = i
            while (j < 8 && g[j] === 0) {
                j++
            }
            if (j - i > bestLen && j - i >= 2) {
                best = i
                bestLen = j - i
            }
            i = j
        }
        const hex = list => list.map(x => x.toString(16)).join(":")
        return best < 0 ? hex(g) : hex(g.slice(0, best)) + "::" + hex(g.slice(best + bestLen))
    }

    /// "a.b.c.d/n" -> {value: "first-last"} or {error}; like Python's strict
    /// ip_network, the network and broadcast addresses are included.
    function networkRange(item, v6) {
        const parts = item.split("/")
        const bytes = v6 ? cat.parseV6(parts[0]) : cat.parseV4(parts[0])
        const max = v6 ? 128 : 32
        if (parts.length !== 2 || !bytes || !cat.isInt(parts[1]) || Number(parts[1]) > max) {
            return { error: qsTr("IP network format error: “%1” is not a valid %2 network.").arg(item).arg(v6 ? "IPv6" : "IPv4") }
        }
        const prefix = Number(parts[1])
        const first = [], last = []
        for (let i = 0; i < bytes.length; i++) {
            const bits = Math.max(0, Math.min(8, prefix - 8 * i))
            const mask = bits === 0 ? 0 : (0xff << (8 - bits)) & 0xff
            first.push(bytes[i] & mask)
            last.push(bytes[i] | (~mask & 0xff))
        }
        if (first.some((x, i) => x !== bytes[i])) {
            return { error: qsTr("IP network format error: %1 has host bits set.").arg(item) }
        }
        const fmt = b => v6 ? cat.formatV6(b) : b.join(".")
        return { value: fmt(first) + "-" + fmt(last) }
    }

    function isAddress(item, v6) {
        return v6 ? cat.parseV6(item) !== null : cat.parseV4(item) !== null
    }

    /// Comma separated addresses, ranges and networks -> {value} or {error}.
    function addresses(v, v6) {
        const out = []
        for (const item of v.split(",")) {
            if (item.length === 0) {
                return { error: qsTr("Remove the empty item of the list.") }
            }
            if (item.indexOf("/") >= 0) {
                const r = cat.networkRange(item, v6)
                if (r.error) {
                    return r
                }
                out.push(r.value)
                continue
            }
            const ends = item.split("-")
            if (ends.length > 2 || !ends.every(e => cat.isAddress(e, v6))) {
                if (ends.length <= 2 && ends.every(e => cat.isAddress(e, !v6))) {
                    return {
                        error: v6 ? qsTr("“%1” is an IPv4 address: choose IPv4.").arg(item)
                                  : qsTr("“%1” is an IPv6 address: choose IPv6.").arg(item)
                    }
                }
                return { error: qsTr("“%1” is not a valid %2 address.").arg(item).arg(v6 ? "IPv6" : "IPv4") }
            }
            out.push(item)
        }
        return { value: out.join(",") }
    }

    /// "22", "1000-2000" or "80,443": null or the error.
    function checkPorts(v) {
        const port = p => cat.isInt(p) && Number(p) <= 65535
        for (const item of v.split(",")) {
            const ends = item.split("-")
            if (ends.length > 2 || !ends.every(port) || (ends.length === 2 && Number(ends[0]) > Number(ends[1]))) {
                return qsTr("“%1” is not a valid port, range or list of ports.").arg(item)
            }
        }
        return null
    }

    /// nft-like value: lists become sets.
    function nftSet(v) {
        return v.indexOf(",") >= 0 ? "{ " + v.split(",").join(", ") + " }" : v
    }

    /// nft-like text of any statement, like the rule list's (core
    /// describe_expressions): the operator goes before each value
    /// (interfaces are keys), but only before the port when l4proto comes
    /// with one (`meta l4proto tcp,udp dport != 53`); flags have none.
    function describe(st) {
        const op = st.Op && st.Op !== "==" ? st.Op + " " : ""
        const iface = ["iifname", "oifname"].includes(String(st.Name).toLowerCase())
        const ports = (st.Values || []).some(v => v.Key === "dport" || v.Key === "sport")
        const vals = (st.Values || []).map(v => v.Value
            ? (v.Key ? v.Key + " " : "") + (ports && v.Key === "l4proto" ? "" : op) + v.Value
            : iface ? op + v.Key : v.Key).filter(s => s.length > 0).join(" ")
        return (st.Name + " " + vals).trim()
    }

    /// {statement, nft, service?} or {error}.
    function encode(type, opts, op, value) {
        const s = cat.specOf(type)
        if (!s) {
            return { error: qsTr("Choose what the statement matches.") }
        }
        const O = s.op ? op : "=="
        const nop = O === "==" ? "" : O + " "
        const st = (name, values) => ({ Op: O, Name: name, Values: values.map(kv => ({ Key: kv[0], Value: kv[1] })) })
        if (s.novalue) {
            return { statement: st(type, []), nft: "notrack" }
        }
        const v = value.trim()
        // like upstream: no empty values, and 0 only for packet information
        if (v.length === 0 || (v === "0" && type !== "meta")) {
            return { error: qsTr("The value cannot be empty or 0.") }
        }
        const compact = v.replace(/\s+/g, "")
        switch (type) {
        case "dport":
        case "sport": {
            let port = compact
            let service = ""
            const svc = /^[0-9,\- ]*$/.test(v) ? null : cat.serviceNamed(v, opts)
            if (svc) {
                port = String(svc.port)
                service = svc.text
            } else {
                const err = cat.checkPorts(port)
                if (err) {
                    return { error: err }
                }
            }
            if (opts === "tcp,udp") {
                return {
                    statement: st("meta", [["l4proto", "tcp,udp"], [type, port]]),
                    nft: "meta l4proto { tcp, udp } th " + type + " " + nop + cat.nftSet(port),
                    service: service
                }
            }
            return { statement: st(opts, [[type, port]]), nft: opts + " " + type + " " + nop + cat.nftSet(port), service: service }
        }
        case "daddr":
        case "saddr": {
            const r = cat.addresses(compact, opts === "ip6")
            if (r.error) {
                return r
            }
            return { statement: st(opts, [[type, r.value]]), nft: opts + " " + type + " " + nop + cat.nftSet(r.value) }
        }
        case "ether-daddr":
        case "ether-saddr": {
            const parts = compact.split(":")
            if (parts.length !== 6 || !parts.every(p => /^[0-9a-fA-F]{1,2}$/.test(p))) {
                return { error: qsTr("“%1” is not a valid MAC address.").arg(v) }
            }
            const dir = type.substring(6)
            const mac = parts.map(p => p.length === 1 ? "0" + p : p).join(":").toLowerCase()
            return { statement: st("ether", [[dir, mac]]), nft: "ether " + dir + " " + nop + mac }
        }
        case "iifname":
        case "oifname": {
            const name = compact.endsWith("*") ? compact.substring(0, compact.length - 1) : compact
            // IFNAMSIZ is 16 with the final NUL
            if (name.length === 0 || name.length > 15 || !/^[A-Za-z0-9_\-.:@+]+$/.test(name)) {
                return { error: qsTr("“%1” is not a valid interface name.").arg(v) }
            }
            // the interface goes in the key
            return { statement: st(type, [[compact, ""]]), nft: type + " " + nop + "\"" + compact + "\"" }
        }
        case "ct-state": {
            const bad = compact.split(",").find(x => !cat.ctStatesAll.includes(x))
            if (bad !== undefined) {
                return { error: qsTr("“%1” is not a connection state (new, established, related, invalid).").arg(bad) }
            }
            return { statement: st("ct", [["state", compact]]), nft: "ct state " + nop + cat.nftSet(compact) }
        }
        case "ct-mark":
        case "ct-set":
        case "meta-set": {
            if (!cat.isInt(compact)) {
                return { error: qsTr("Invalid value %1, a number is expected.").arg(v) }
            }
            if (type === "ct-mark") {
                return { statement: st("ct", [["mark", compact]]), nft: "ct mark " + nop + compact }
            }
            // set before mark
            const name = type === "ct-set" ? "ct" : "meta"
            return { statement: st(name, [["set", ""], ["mark", compact]]), nft: name + " mark set " + compact }
        }
        case "meta":
            return { statement: st("meta", [[opts, compact]]), nft: "meta " + opts + " " + nop + cat.nftSet(compact) }
        case "icmp":
        case "icmpv6": {
            const known = type === "icmp" ? cat.icmpTypes : cat.icmpv6Types
            const bad = compact.split(",").find(x => !known.includes(x))
            if (bad !== undefined) {
                return { error: qsTr("Invalid ICMP type “%1”.").arg(bad) }
            }
            return { statement: st(type, [["type", compact]]), nft: type + " type " + nop + cat.nftSet(compact) }
        }
        case "log": {
            // like upstream, the prefix loses all its spaces; level first
            const prefix = value.replace(/ /g, "")
            if (/["\\]/.test(prefix) || prefix.length > 127) {
                return { error: qsTr("The prefix cannot contain quotes or backslashes, nor be longer than 127 characters.") }
            }
            return { statement: st("log", [["level", opts], ["prefix", prefix]]), nft: "log prefix \"" + prefix + "\" level " + opts }
        }
        case "counter": {
            if (!/^[A-Za-z_][A-Za-z0-9_\-.]*$/.test(compact)) {
                return { error: qsTr("The counter name must start with a letter and contain only letters, digits, “_”, “-” and “.”.") }
            }
            return { statement: st("counter", [["packets", ""], ["name", compact]]), nft: "counter name \"" + compact + "\"" }
        }
        case "quota": {
            const parts = compact.split("/")
            if (parts.length !== 2 || !cat.rateUnits.includes(parts[1])) {
                return { error: qsTr("The value format is 1024/kbytes (or bytes, mbytes, gbytes).") }
            }
            if (!cat.isInt(parts[0]) || Number(parts[0]) === 0) {
                return { error: qsTr("The quota is invalid (%1): it must be value/unit, like 1/kbytes.").arg(parts[0]) }
            }
            // the unit is the key
            const values = (opts === "over" ? [["over", ""]] : []).concat([[parts[1], parts[0]]])
            return { statement: st("quota", values), nft: "quota " + (opts === "over" ? "over " : "") + parts[0] + " " + parts[1] }
        }
        case "limit": {
            // packets: 10/minute; bytes: 1024/kbytes/second
            const parts = compact.split("/")
            if (parts.length !== 2 && parts.length !== 3) {
                return { error: qsTr("The value format is 10/minute (packets) or 1024/kbytes/second (or bytes, mbytes, gbytes).") }
            }
            const bytes = parts.length === 3
            const time = parts[parts.length - 1]
            if (bytes && !cat.rateUnits.includes(parts[1])) {
                return { error: qsTr("The rate unit is not valid, use bytes, kbytes, mbytes or gbytes.") }
            }
            if (!cat.timeUnits.includes(time)) {
                return { error: qsTr("The time unit is not valid, use second, minute, hour or day.") }
            }
            if (!cat.isInt(parts[0]) || Number(parts[0]) === 0) {
                return { error: qsTr("The rate must be a number greater than 0.") }
            }
            const values = (opts === "over" ? [["over", ""]] : [])
                .concat([["units", parts[0]]], bytes ? [["rate-units", parts[1]]] : [], [["time-units", time]])
            return {
                statement: st("limit", values),
                nft: "limit rate " + (opts === "over" ? "over " : "") + parts[0] + (bytes ? " " + parts[1] : "") + "/" + time
            }
        }
        }
        return { error: qsTr("Choose what the statement matches.") }
    }
}
