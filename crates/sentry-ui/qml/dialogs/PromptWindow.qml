import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

// The connection prompt: a daemon asks whether a connection may go through.
// The core queues the questions and shows them one at a time (Main.qml calls
// showPrompt with prompt.current). When the countdown runs out the core
// answers with the defaults by itself; any interaction pauses the countdown.
QQC2.ApplicationWindow {
    id: win

    /// The prompt was answered, or went away: Main shows the next one.
    signal answered()

    /// The prompt shown, in `prompt.current` format; null when hidden.
    property var prompt: null
    /// `settings.prompt`, read again for every prompt.
    property var promptSettings: ({})
    /// Questions waiting behind this one.
    property int queued: 0
    /// Countdown: seconds left, and whether it is still running.
    property int remaining: 0
    property bool counting: false
    /// Seconds before the daemon stops waiting (then the core answers with
    /// the default action and the choices shown), also while paused; -1
    /// when unknown.
    property int deadline: -1
    /// Updating the rules expecting another checksum: "", "updating",
    /// "updated" or "error" (checksumError).
    property string checksumState: ""
    property string checksumError: ""
    /// The countdown bar animates only once the window shows the first value.
    property bool _barAnimated: false
    /// The answer buttons (and their mnemonics) answer this prompt: false
    /// for a moment after it appears (see armTimer).
    property bool armed: false
    /// The conditions of the rule the current choices create, one per line.
    property string previewText: ""
    /// Host name of a remote node.
    property string nodeName: ""
    /// Where place() put the window, to follow size changes until the user
    /// moves it.
    property real _placedX: NaN
    property real _placedY: NaN

    /// `samplePrompt()` (--selftest): never sent to the core.
    readonly property bool isSample: prompt !== null && prompt.id === 0
    /// The connection for display: hidden characters (bidi overrides,
    /// newlines...) are made visible by the core. The rule uses the raw one.
    readonly property var conn: prompt ? prompt.display || prompt.connection || ({}) : ({})
    readonly property var defaults: prompt && prompt.defaults ? prompt.defaults : ({})
    readonly property bool local: prompt ? prompt.local === true : true
    /// Applied on timeout and when the window is closed; its button shows
    /// the countdown.
    readonly property string defaultAction: defaults.action || "deny"

    readonly property string appName: prompt && prompt.app && prompt.app.name ? prompt.app.name : ""
    readonly property string appIcon: {
        const icon = prompt && prompt.app && prompt.app.icon ? prompt.app.icon : ""
        if (icon.startsWith("/")) {
            return "file://" + icon
        }
        return icon || "application-x-executable"
    }
    readonly property string path: conn.processPath || ""
    readonly property string args: (conn.processArgs || []).join(" ")
    readonly property string host: conn.dstHost && conn.dstHost !== conn.dstIp ? conn.dstHost : ""
    readonly property string ip: conn.dstIp || ""
    readonly property int port: conn.dstPort || 0
    readonly property string proto: (conn.protocol || "").toUpperCase()
    /// The protocol without its IP version ("UDP" for UDP6): the protocol
    /// condition matches it over IPv4 and IPv6.
    readonly property string protoFamily: /^[A-Z0-9]+$/.test(proto) ? proto.replace(/6$/, "") : ""
    /// The protocols the protocol condition can match, without their IP
    /// version ("tcp", "udp"...: the core's offered_protocols).
    readonly property var protocolChoices: prompt && Array.isArray(prompt.protocols) && prompt.protocols.length > 0
        ? prompt.protocols : ownProtocols()
    /// Those checked, in that order.
    property var protoSet: []
    readonly property string md5: conn.processChecksums ? (conn.processChecksums["process.hash.md5"] || "") : ""
    readonly property string node: prompt ? prompt.node || "" : ""
    /// Rules of the node expecting another checksum for this executable.
    readonly property var mismatches: prompt && prompt.checksumMismatch ? prompt.checksumMismatch : []
    readonly property string nodeText: nodeName ? fill(qsTr("%1 (%2)"), [nodeName, node]) : node
    /// "1000 (alice)"; the name only for local nodes (it is the GUI host's).
    readonly property string userText: {
        const uid = conn.userId !== undefined ? String(conn.userId) : ""
        const name = local && prompt ? prompt.user || "" : ""
        return name && name !== uid ? qsTr("%1 (%2)").arg(uid).arg(name) : uid
    }
    readonly property string treeText: {
        const tree = (conn.processTree || []).slice().reverse() // root first
        if (tree.length === 0) {
            return ""
        }
        const w = Math.max(...tree.map(e => String(e.pid).length))
        return tree.map((e, i) => String(e.pid).padStart(w, " ") + "  "
            + (i > 0 ? "   ".repeat(i - 1) + "└─ " : "") + e.path).join("\n")
    }
    readonly property string envText: {
        const env = conn.processEnv || {}
        return Object.keys(env).sort().map(k => k + "=" + env[k]).join("\n")
    }

    /// "Firefox wants to connect to kde.org on TCP port 443" (rich text,
    /// values escaped).
    readonly property string summary: {
        if (!prompt) {
            return ""
        }
        const who = "<b>" + esc(appName || qsTr("Unknown process")) + "</b>"
        const subject = local ? who : fill(qsTr("%1 on node %2"), [who, "<b>" + esc(nodeText) + "</b>"])
        const dest = "<b>" + esc(host || ip) + "</b>"
        if (port === 53 && host) {
            return fill(qsTr("%1 wants to resolve %2 via %3 (%4 port %5)"), [subject, dest, esc(ip), esc(proto), port])
        }
        if (port === 0) {
            return fill(qsTr("%1 wants to connect to %2 (%3)"), [subject, dest, esc(proto)])
        }
        return fill(qsTr("%1 wants to connect to %2 on %3 port %4"), [subject, dest, esc(proto), port])
    }

    /// "What" choices: targets with something to match (an empty path
    /// would match every path-less connection), even when it is the
    /// default target (see showPrompt).
    readonly property var whatModel: prompt
        ? (prompt.targets || []).filter(t => t.data !== "")
            .map(t => ({ key: t.key, text: Format.plain(targetText(t)) }))
        : []
    readonly property var ipModel: prompt
        ? (prompt.ipTargets || []).map(t => ({ key: t.key, text: Format.plain(targetText(t)) }))
        : []

    // Extra conditions that change the rule: a condition repeating the main
    // target is left out (upstream adds it again, or makes a one-item list).
    readonly property string _target: whatCombo.currentValue || ""
    readonly property bool _withDstIp: dstIpCheck.checked && _target !== "dst_ip"
        && (ipCombo.currentValue || "") !== _target
    readonly property bool _withPort: portCheck.checked && port > 0 && _target !== "dst_port"
    /// The range typed beside "Destination port", "first-last", when it
    /// holds the port and others (as the core's rulebuilder::port_range);
    /// "" for the port alone.
    readonly property string _portRange: portRangeOf(portField.text)
    /// Neither the port nor such a range is typed: the rule will have the
    /// port alone.
    readonly property bool _portRangeInvalid: portField.text.trim() !== String(port) && _portRange === ""
    readonly property bool _withProto: protoCheck.checked && protoSet.length > 0
    /// The connection's protocol is not checked: the rule will not match
    /// connections like this one.
    readonly property bool _protoMissesOwn: _withProto && protoFamily !== ""
        && protoSet.indexOf(protoFamily.toLowerCase()) < 0
    readonly property bool _withUid: uidCheck.checked && _target !== "user_id"
    readonly property bool _withSum: sumCheck.checked && md5 !== ""
    readonly property int extraConditions: (_withDstIp ? 1 : 0) + (_withPort ? 1 : 0) + (_withProto ? 1 : 0)
        + (_withUid ? 1 : 0) + (_withSum ? 1 : 0)

    readonly property real pad: Kirigami.Units.largeSpacing * 2
    /// Width of the values in the forms (labels take the rest).
    readonly property real fieldWidth: Math.max(Kirigami.Units.gridUnit * 12,
        body.width - Kirigami.Units.gridUnit * 9 - Kirigami.Units.largeSpacing)
    readonly property real neededHeight: body.implicitHeight + 2 * pad + footerBar.implicitHeight
    /// Available area (without panels) of the screen the prompt opens on,
    /// in virtual desktop coordinates: {x, y, width, height}.
    property var _area: null
    readonly property real maxHeight: _area
        ? _area.height * 0.85
        : screen ? Math.min(screen.height, screen.desktopAvailableHeight) * 0.85 : Kirigami.Units.gridUnit * 40

    title: qsTr("Connection request")
    flags: Qt.Dialog | Qt.WindowStaysOnTopHint
    transientParent: null
    visible: false
    color: Kirigami.Theme.backgroundColor
    width: Kirigami.Units.gridUnit * 34
    height: Math.min(neededHeight, maxHeight)
    minimumWidth: Kirigami.Units.gridUnit * 24
    minimumHeight: Math.min(neededHeight, Kirigami.Units.gridUnit * 14)

    // ---- API used by Main.qml ----------------------------------------------

    function showPrompt(p) {
        if (!p) {
            return
        }
        // Settings are read again for every prompt, so changes apply at once.
        promptSettings = (Api.call("settings.get") || {}).prompt || {}
        prompt = p
        queued = p.queued || 0
        const d = p.defaults || {}
        detailsButton.checked = false
        advancedButton.checked = promptSettings.showAdvanced === true
        // A default target with nothing to match (e.g. the executable of a
        // process whose path is unknown) falls back to the port, as
        // upstream does for path-less connections.
        const target = indexOfKey(whatModel, d.target)
        whatCombo.currentIndex = Math.max(0, target >= 0 ? target : indexOfKey(whatModel, "dst_port"))
        durationCombo.currentIndex = Format.indexOfValue(Format.durations, d.duration)
        ipCombo.currentIndex = Math.max(0, indexOfKey(ipModel, d.dstIpTarget))
        dstIpCheck.checked = d.checkDstIp === true
        portCheck.checked = d.checkDstPort === true
        portField.text = String(port)
        protoCheck.checked = d.checkProtocol === true
        const protocols = Array.isArray(d.protocols) ? protocolChoices.filter(p => d.protocols.indexOf(p) >= 0) : []
        protoSet = protocols.length > 0 ? protocols : ownProtocols()
        uidCheck.checked = d.checkUid === true
        sumCheck.checked = d.checkSum === true
        remaining = p.timeout > 0 && !p.paused ? Math.max(0, p.remaining || 0) : 0
        counting = remaining > 0
        deadline = p.deadline !== undefined ? p.deadline : -1
        checksumState = ""
        checksumError = ""
        _barAnimated = false
        armed = false
        armTimer.restart()
        nodeName = ""
        if (!p.local && !isSample) {
            const n = Api.call("node.get", { node: p.node })
            nodeName = n && n.name ? n.name : ""
        }
        refreshPreview()
        pickScreen()
        place()
        show()
        raise()
        requestActivate()
        // Nothing focused: a keystroke meant for another window must not
        // change the rule or answer. Tab reaches the controls. (The scroll
        // view would give the focus back to the control used last.)
        focusSink.forceActiveFocus()
        Qt.callLater(place)
    }

    /// A prompt in `prompt.current` format, for --selftest (id 0: answering
    /// it does not call the core).
    function samplePrompt() {
        const s = (Api.call("settings.get") || {}).prompt || {}
        const t = (key, label, type, operand, data) => ({ key: key, label: label, type: type, operand: operand, data: data })
        const host = "www.kde.org", ip = "198.51.100.10", path = "/usr/lib/firefox/firefox"
        const hostTargets = [
            t("simple_host", host, "simple", "dest.host", host),
            t("regex_host:kde.org", "to *.kde.org", "regexp", "dest.host", "^(|.*\\.)kde\\.org$")
        ]
        const prefixes = ["198", "198.51", "198.51.100"].map(p =>
            t("regex_ip:" + p, "to " + p + ".*", "regexp", "dest.ip", "^" + p.replace(/\./g, "\\.") + "\\..*"))
        const networks = ["198.51.100.0/24", "198.51.0.0/16", "198.0.0.0/8"].map(n =>
            t("dst_network:" + n, "to " + n, "network", "dest.network", n))
        const args = [path, "--new-window", "https://www.kde.org/announcements/"]
        const timeout = s.timeoutSecs !== undefined ? s.timeoutSecs : 30
        const md5 = "5d41402abc4b2a76b9719d911017c592", oldMd5 = "7d793037a0760186574b0282f2f435e7"
        const pinned = (sum) => ({
            created: 0, name: "allow-always-list-usr-lib-firefox-firefox-process-hash-md5", description: "",
            enabled: true, precedence: false, nolog: false, action: "allow", duration: "always",
            operator: { type: "list", operand: "list", data: "", sensitive: false, list: [
                { type: "simple", operand: "process.hash.md5", data: sum, sensitive: false, list: [] },
                { type: "simple", operand: "process.path", data: path, sensitive: false, list: [] }
            ] }
        })
        return {
            id: 0,
            node: "unix:/local",
            local: true,
            received: Qt.formatDateTime(new Date(), "yyyy-MM-dd hh:mm:ss"),
            queued: 2,
            timeout: timeout,
            remaining: timeout,
            deadline: 110,
            paused: false,
            user: "alice",
            app: { name: "Firefox", icon: "firefox", desktop_file: "/usr/share/applications/firefox.desktop" },
            connection: {
                protocol: "tcp", srcIp: "192.168.1.23", srcPort: 51432,
                dstIp: ip, dstHost: host, dstPort: 443,
                userId: 1000, processId: 4242, processPath: path, processCwd: "/home/alice",
                processArgs: args,
                processEnv: { HOME: "/home/alice", LANG: "en_US.UTF-8", XDG_SESSION_TYPE: "wayland", MOZ_ENABLE_WAYLAND: "1" },
                processChecksums: { "process.hash.md5": md5 },
                processTree: [
                    { path: path, pid: 4242 },
                    { path: "/usr/bin/plasmashell", pid: 1534 },
                    { path: "/usr/lib/systemd/systemd", pid: 1 }
                ]
            },
            targets: [
                t("process_path", "from this executable", "simple", "process.path", path),
                t("process_args", "from this command line", "simple", "process.command", args.join(" ")),
                t("dst_port", "to port 443", "simple", "dest.port", "443"),
                t("dst_ip", "to " + ip, "simple", "dest.ip", ip),
                t("user_id", "from user 1000 (alice)", "simple", "user.id", "1000"),
                t("process_id", "from this PID", "simple", "process.id", "4242"),
                ...networks, ...hostTargets, ...prefixes
            ],
            ipTargets: [...hostTargets, t("dst_ip", "to " + ip, "simple", "dest.ip", ip), ...prefixes, ...networks],
            protocols: ["tcp", "udp", "udplite", "sctp", "icmp"],
            checksumMismatch: [{ name: pinned(md5).name, expected: oldMd5, rule: pinned(md5) }],
            defaults: {
                id: 0,
                action: s.defaultAction || "deny",
                duration: s.defaultDuration || "12h",
                target: s.defaultTarget || "process_path",
                checkDstIp: s.advancedDstIp === true,
                dstIpTarget: "simple_host",
                checkDstPort: s.advancedDstPort === true,
                checkProtocol: s.advancedProtocol === true,
                protocols: ["tcp"],
                checkUid: s.advancedUid === true,
                checkSum: s.advancedChecksum === true
            }
        }
    }

    // ---- behavior -------------------------------------------------------------

    function esc(s) {
        return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;")
    }

    /// `fmt.arg(v1).arg(v2)...`, without a "%2" inside v1 being replaced
    /// by v2.
    function fill(fmt, values) {
        let s = fmt
        for (const v of values) {
            s = s.arg(String(v).replace(/%/g, "\u0001"))
        }
        return s.replace(/\u0001/g, "%")
    }

    /// "first-last" for a range holding the port and others ("19300 -
    /// 19305" too), "" otherwise.
    /// The connection's protocol, as the only one checked.
    function ownProtocols() {
        return protoFamily !== "" ? [protoFamily.toLowerCase()] : []
    }

    /// The name shown for a protocol of `protocolChoices`.
    function protocolLabel(p) {
        return p === "udplite" ? "UDP-Lite" : p.toUpperCase()
    }

    /// Checks or unchecks protocol `p`; the condition is on while one is.
    function toggleProtocol(p, on) {
        protoSet = protocolChoices.filter(x => x === p ? on : protoSet.indexOf(x) >= 0)
        protoCheck.checked = protoSet.length > 0
        changed()
    }

    function portRangeOf(text) {
        const m = /^\s*(\d+)\s*-\s*(\d+)\s*$/.exec(text)
        if (!m) {
            return ""
        }
        const first = Number(m[1]), last = Number(m[2])
        return first < last && last <= 65535 && first <= port && port <= last ? first + "-" + last : ""
    }

    function indexOfKey(list, key) {
        return list.findIndex(i => i.key === key)
    }

    /// Button labels with explicit mnemonics (Alt+A / Alt+D / Alt+R): the
    /// buttons handle them, and the Plasma style then assigns no automatic
    /// mnemonic that a separate Shortcut would make ambiguous.
    function actionText(action) {
        switch (action) {
        case "allow": return qsTr("&Allow")
        case "reject": return qsTr("&Reject")
        default: return qsTr("&Deny")
        }
    }

    /// "&Deny" -> "Deny" (screen readers).
    function withoutMnemonic(text) {
        return text.replace(/&(.)/g, "$1")
    }

    /// "Deny (12)" on the button of the default action while counting.
    function buttonText(action) {
        const text = actionText(action)
        return counting && remaining > 0 && action === defaultAction ? qsTr("%1 (%2)").arg(text).arg(remaining) : text
    }

    /// Translatable labels for the core's targets.
    function targetText(t) {
        const after = (prefix) => t.label.startsWith(prefix) ? t.label.substring(prefix.length) : t.label
        switch (t.key) {
        case "process_path": return qsTr("from this executable")
        case "process_args": return qsTr("from this command line")
        case "process_id": return qsTr("from this PID")
        case "user_id": return qsTr("from user %1").arg(userText)
        case "dst_port": return qsTr("to port %1").arg(t.data)
        case "simple_host": return t.label
        case "appimage_path":
        case "snap_path": return qsTr("from %1").arg(after("from "))
        default: return t.label.startsWith("to ") ? qsTr("to %1").arg(after("to ")) : t.label
        }
    }

    /// The answer for `action` with the current choices.
    function currentAnswer(action) {
        return {
            id: prompt ? prompt.id : 0,
            action: action,
            duration: durationCombo.currentValue || "once",
            target: _target,
            checkDstIp: _withDstIp,
            dstIpTarget: ipCombo.currentValue || "",
            checkDstPort: _withPort,
            dstPortRange: _withPort ? _portRange : "",
            checkProtocol: _withProto,
            protocols: _withProto ? protoSet : [],
            checkUid: _withUid,
            checkSum: _withSum
        }
    }

    /// The user is looking at the prompt: stop the countdown.
    function interact() {
        if (!counting) {
            return
        }
        counting = false
        if (prompt && !isSample) {
            Api.call("prompt.pause", { id: prompt.id })
        }
    }

    function changed() {
        interact()
        Qt.callLater(refreshPreview)
    }

    /// A section was collapsed: a control hidden with it must not keep the
    /// keyboard focus (keystrokes would change the rule unseen).
    function keepFocusVisible(expander) {
        Qt.callLater(() => {
            const f = win.activeFocusItem
            if (f && !f.visible) {
                expander.forceActiveFocus()
            }
        })
    }

    /// Updates the rules expecting another checksum to the executable's
    /// current one (CHANGE_RULE, like upstream's "Update rule"). The prompt
    /// stays pending.
    function updateChecksums() {
        interact()
        if (!prompt || mismatches.length === 0 || checksumState === "updating") {
            return
        }
        if (isSample) {
            checksumState = "updated"
            return
        }
        checksumState = "updating"
        const id = prompt.id, node = prompt.node
        const todo = mismatches.slice()
        const next = () => {
            if (!prompt || prompt.id !== id) {
                return
            }
            if (todo.length === 0) {
                checksumState = "updated"
                return
            }
            Api.request("rules.save", { node: node, rule: todo.shift().rule }, (ok, res) => {
                if (!prompt || prompt.id !== id) {
                    return
                }
                if (ok) {
                    next()
                } else {
                    // Shown in the prompt: not reported again by Api.failed.
                    checksumError = String(res)
                    checksumState = "error"
                    return true
                }
            })
        }
        next()
    }

    function checksumText() {
        const n = mismatches.length
        switch (checksumState) {
        case "updating": return qsTr("Updating the rule(s)…", "", n)
        case "updated": return qsTr("%n rule(s) updated to the current checksum.", "", n)
        // no markup here: shown as it is
        case "error": return Format.plain(qsTr("Could not update the rule(s): %1", "", n).arg(checksumError))
        }
        // The rule names come from the node: escaped (the text is rich).
        if (n === 1) {
            return fill(qsTr("<b>Checksum mismatch:</b> rule %1 expects another executable (MD5 %2, this one is %3). It may have been updated, or replaced."),
                ["<b>" + esc(mismatches[0].name) + "</b>", esc(mismatches[0].expected), esc(md5)])
        }
        return fill(qsTr("<b>Checksum mismatch:</b> %n rules expect another executable (this one is %1): %2. It may have been updated, or replaced.", "", n),
            [esc(md5), mismatches.map(m => "<b>" + esc(m.name) + "</b> (" + esc(m.expected) + ")").join(", ")])
    }

    function refreshPreview() {
        if (!prompt) {
            previewText = ""
            return
        }
        const a = currentAnswer(defaultAction)
        if (isSample) {
            previewText = sampleConditions(a).join("\n")
            return
        }
        const r = Api.call("prompt.preview", a)
        if (!r) {
            return
        }
        // "deny 12h: a AND b": the action is picked with the buttons. One
        // condition per line, unless a value contains " AND " itself.
        const s = r.summary || ""
        const i = s.indexOf(": ")
        const conditions = i >= 0 ? s.substring(i + 2) : s
        const op = r.rule ? r.rule.operator : null
        const count = op && op.type === "list" ? (op.list || []).length : 1
        const lines = conditions.split(" AND ")
        previewText = lines.length === count ? lines.join("\n") : conditions
    }

    /// The preview of the sample prompt, which the core does not know.
    function sampleConditions(a) {
        const describe = t => t.type === "regexp" ? t.operand + " matches " + t.data
            : t.type === "network" ? t.operand + " in " + t.data
            : t.operand + " is " + t.data
        const out = []
        const ipT = (prompt.ipTargets || []).find(t => t.key === a.dstIpTarget)
        if (a.checkDstIp && ipT) out.push(describe(ipT))
        if (a.checkDstPort) out.push(a.dstPortRange ? "dest.port in range " + a.dstPortRange : "dest.port is " + port)
        if (a.checkProtocol) {
            out.push("protocol matches ^(" + a.protocols.map(f => f + "|" + f + "6").join("|") + ")$")
        }
        if (a.checkUid) out.push("user.id is " + conn.userId)
        if (a.checkSum) out.push("process.hash.md5 is " + md5)
        const main = (prompt.targets || []).find(t => t.key === a.target)
        if (main) out.push(describe(main))
        return out
    }

    /// An answer from a button or its mnemonic. Ignored while the prompt
    /// has just appeared: it was meant for the previous one (or for no
    /// prompt at all), and starts the wait again.
    function userAnswer(action) {
        if (!armed) {
            armTimer.restart()
            return
        }
        answerWith(action)
    }

    function answerWith(action) {
        if (!prompt) {
            return
        }
        const p = prompt
        const a = currentAnswer(action)
        prompt = null
        counting = false
        hide()
        // Answered elsewhere or expired meanwhile: just go away.
        if (p.id !== 0) {
            const cur = Api.call("prompt.current")
            if (cur && cur.id === p.id) {
                Api.call("prompt.answer", a)
            }
        }
        answered()
    }

    /// The prompt is no longer pending (timeout, daemon gone): hide it.
    function dismiss() {
        prompt = null
        counting = false
        hide()
        answered()
    }

    function syncWithCore() {
        if (!prompt || isSample || !visible) {
            return
        }
        const cur = Api.call("prompt.current")
        if (!cur || cur.id !== prompt.id) {
            dismiss()
            return
        }
        queued = cur.queued || 0
        if (cur.deadline !== undefined) {
            deadline = cur.deadline
        }
        if (cur.paused) {
            counting = false
        }
    }

    /// Opens the prompt on the screen under the mouse pointer, the one in
    /// use (upstream), and records its available area (without panels).
    function pickScreen() {
        // desktopInfo: set up by cpp/app.cpp (cpp/desktopinfo.h)
        const info = typeof desktopInfo !== "undefined" ? desktopInfo.cursorScreen() : null
        const screens = Qt.application.screens
        for (let i = 0; info && i < screens.length; i++) {
            if (screens[i].name === info.name) {
                screen = screens[i]
                break
            }
        }
        if (info && info.width > 0 && info.height > 0) {
            _area = { x: info.x, y: info.y, width: info.width, height: info.height }
        } else if (screen) {
            _area = { x: screen.virtualX, y: screen.virtualY, width: screen.width, height: screen.height }
        } else {
            _area = null
        }
    }

    /// Moves the window to settings.prompt.position inside the available
    /// area of its screen (window managers may ignore this, e.g. on
    /// Wayland).
    function place() {
        const a = _area
        if (!a) {
            return
        }
        const pos = promptSettings.position || "center"
        const m = Kirigami.Units.gridUnit
        let nx = a.x + (a.width - width) / 2
        let ny = a.y + (a.height - height) / 2
        if (pos.indexOf("left") >= 0) {
            nx = a.x + m
        } else if (pos.indexOf("right") >= 0) {
            nx = a.x + a.width - m - width
        }
        if (pos.indexOf("top") >= 0) {
            ny = a.y + m
        } else if (pos.indexOf("bottom") >= 0) {
            ny = a.y + a.height - m - height
        }
        // Inside the area on every side (its top left corner when larger).
        x = Math.round(Math.max(a.x, Math.min(nx, a.x + a.width - width)))
        y = Math.round(Math.max(a.y, Math.min(ny, a.y + a.height - height)))
        _placedX = x
        _placedY = y
    }

    onHeightChanged: {
        if (visible && x === _placedX && y === _placedY) {
            place()
        }
    }

    // Closing the window answers with the default action (upstream), also
    // when the application quits.
    onClosing: close => {
        if (prompt) {
            answerWith(defaultAction)
        }
    }

    Connections {
        target: Api
        enabled: win.visible && win.prompt !== null && !win.isSample
        function onEvent(topic, payload) {
            if (topic === "prompt") {
                Qt.callLater(win.syncWithCore)
            }
        }
    }

    // The next question takes the place of the one just answered (or timed
    // out) at once, its buttons under the pointer: the second click of a
    // double click, a click aimed at the prompt that just went away or a
    // held Alt+A would answer a question nobody has read. The buttons answer
    // once the prompt has been there for a moment without such an attempt
    // (each one starts the wait again, so a held key never gets through).
    // Only the answers wait: the countdown and the other controls do not.
    Timer {
        id: armTimer
        interval: 500
        onTriggered: win.armed = true
    }

    Timer {
        interval: 1000
        repeat: true
        running: win.visible && (win.counting || win.deadline > 0)
        onTriggered: {
            if (win.deadline > 0) {
                win.deadline--
            }
            if (!win.counting) {
                return
            }
            win._barAnimated = true
            win.remaining = Math.max(0, win.remaining - 1)
            if (win.remaining === 0) {
                // The core applies the defaults and removes the prompt.
                win.counting = false
            }
        }
    }

    // ---- content -----------------------------------------------------------------

    /// A value in the forms: plain text, wrapped, elided after a few lines
    /// with the whole text as tooltip.
    component InfoLabel: PlainLabel {
        id: infoLabel
        wrapMode: Text.WrapAtWordBoundaryOrAnywhere
        maximumLineCount: 3
        elide: Text.ElideRight
        Layout.fillWidth: true
        Kirigami.FormData.labelAlignment: Qt.AlignTop
        HoverHandler {
            id: infoHover
        }
        QQC2.ToolTip.visible: infoHover.hovered && infoLabel.truncated
        QQC2.ToolTip.text: Format.plain(infoLabel.text)
        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
    }

    /// Copyable monospace text (checksum, process tree, environment).
    component CodeText: PlainSelectableLabel {
        font: Kirigami.Theme.fixedWidthFont
        wrapMode: Text.WrapAnywhere
        Layout.fillWidth: true
        Kirigami.FormData.labelAlignment: Qt.AlignTop
    }

    component Expander: QQC2.ToolButton {
        checkable: true
        icon.name: checked ? "arrow-down" : "arrow-right"
    }

    Item {
        anchors.fill: parent

        // Holds the keyboard focus when a prompt opens: takes no keys.
        Item {
            id: focusSink
            focus: true
        }

        QQC2.ScrollView {
            id: scroll
            anchors.fill: parent
            contentWidth: availableWidth
            activeFocusOnTab: false
            QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

            Item {
                width: scroll.availableWidth
                implicitHeight: body.implicitHeight + 2 * win.pad

                ColumnLayout {
                    id: body
                    x: win.pad
                    y: win.pad
                    width: parent.width - 2 * win.pad
                    spacing: Kirigami.Units.largeSpacing

                    RowLayout {
                        spacing: Kirigami.Units.largeSpacing
                        Layout.fillWidth: true

                        Kirigami.Icon {
                            source: win.appIcon
                            fallback: "application-x-executable"
                            Layout.preferredWidth: Kirigami.Units.iconSizes.large
                            Layout.preferredHeight: Kirigami.Units.iconSizes.large
                            Layout.alignment: Qt.AlignTop
                        }
                        ColumnLayout {
                            spacing: 0
                            Layout.fillWidth: true

                            PlainHeading {
                                level: 2
                                text: win.appName || qsTr("Outgoing connection")
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            PlainLabel {
                                visible: text !== ""
                                text: win.path
                                opacity: 0.7
                                elide: Text.ElideMiddle
                                Layout.fillWidth: true
                            }
                        }
                    }

                    // Markup on purpose: the values are escaped (esc()).
                    QQC2.Label {
                        text: win.summary
                        textFormat: Text.StyledText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                        Layout.topMargin: Kirigami.Units.smallSpacing
                    }

                    // The executable changed since a rule pinned its
                    // checksum (upstream "WARNING, bad checksum").
                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        visible: win.mismatches.length > 0
                        type: win.checksumState === "updated" ? Kirigami.MessageType.Positive
                            : win.checksumState === "error" ? Kirigami.MessageType.Error
                            : Kirigami.MessageType.Warning
                        text: win.checksumText()
                        actions: [
                            Kirigami.Action {
                                text: win.mismatches.length > 1
                                    ? qsTr("Update %n rule(s)", "", win.mismatches.length)
                                    : qsTr("Update rule")
                                tooltip: qsTr("Make the rule(s) expect the current checksum. The connection is still to be answered.", "", win.mismatches.length)
                                icon.name: "view-refresh"
                                visible: win.checksumState !== "updated"
                                enabled: win.checksumState !== "updating"
                                onTriggered: win.updateChecksums()
                            }
                        ]
                    }

                    // The daemon gives up after a while, also on a paused
                    // prompt.
                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        visible: win.prompt !== null && !win.counting && win.deadline >= 0 && win.deadline <= 20
                        type: Kirigami.MessageType.Warning
                        text: qsTr("The daemon stops waiting in %n second(s). Without an answer, “%1” is then applied with the choices shown.", "", win.deadline)
                            .arg(win.withoutMnemonic(win.actionText(win.defaultAction)))
                    }

                    Kirigami.FormLayout {
                        id: infoForm
                        Layout.fillWidth: true

                        InfoLabel {
                            id: commandLabel
                            Kirigami.FormData.label: qsTr("Command line:")
                            visible: win.args !== "" && win.args !== win.path
                            text: win.args
                            Layout.preferredWidth: win.fieldWidth
                        }
                        InfoLabel {
                            Kirigami.FormData.label: qsTr("Process:")
                            // pid 0: the daemon could not identify the process
                            text: (win.conn.processId || 0) > 0
                                ? qsTr("PID %1 · user %2").arg(win.conn.processId).arg(win.userText)
                                : qsTr("Unknown process · user %1").arg(win.userText)
                            Layout.preferredWidth: win.fieldWidth
                        }
                        InfoLabel {
                            Kirigami.FormData.label: qsTr("Destination:")
                            text: {
                                const where = win.host ? qsTr("%1 (%2)").arg(win.host).arg(win.ip) : win.ip
                                return win.port > 0 ? qsTr("%1 · %2 port %3").arg(where).arg(win.proto).arg(win.port)
                                                    : qsTr("%1 · %2").arg(where).arg(win.proto)
                            }
                            Layout.preferredWidth: win.fieldWidth
                        }
                        InfoLabel {
                            Kirigami.FormData.label: qsTr("Node:")
                            visible: !win.local
                            text: win.nodeText
                            Layout.preferredWidth: win.fieldWidth
                        }
                        Expander {
                            id: detailsButton
                            text: commandLabel.visible && commandLabel.truncated && !checked
                                ? qsTr("Details (full command line)") : qsTr("Details")
                            onToggled: {
                                win.interact()
                                win.keepFocusVisible(detailsButton)
                            }
                        }
                        CodeText {
                            Kirigami.FormData.label: qsTr("Command line:")
                            visible: detailsButton.checked && win.args !== ""
                            text: win.args
                            Layout.preferredWidth: win.fieldWidth
                        }
                        InfoLabel {
                            Kirigami.FormData.label: qsTr("Working directory:")
                            visible: detailsButton.checked
                            text: win.conn.processCwd || qsTr("Unknown")
                            Layout.preferredWidth: win.fieldWidth
                        }
                        InfoLabel {
                            Kirigami.FormData.label: qsTr("Source:")
                            visible: detailsButton.checked
                            text: qsTr("%1 port %2").arg(win.conn.srcIp || "").arg(win.conn.srcPort || 0)
                            Layout.preferredWidth: win.fieldWidth
                        }
                        CodeText {
                            Kirigami.FormData.label: qsTr("Checksum (MD5):")
                            visible: detailsButton.checked
                            text: win.md5 || qsTr("Unknown")
                            Layout.preferredWidth: win.fieldWidth
                        }
                        CodeText {
                            Kirigami.FormData.label: qsTr("Process tree:")
                            visible: detailsButton.checked && text !== ""
                            text: win.treeText
                            Layout.preferredWidth: win.fieldWidth
                        }
                        CodeText {
                            Kirigami.FormData.label: qsTr("Environment:")
                            visible: detailsButton.checked && text !== ""
                            text: win.envText
                            Layout.preferredWidth: win.fieldWidth
                        }
                        InfoLabel {
                            Kirigami.FormData.label: qsTr("Asked at:")
                            visible: detailsButton.checked
                            text: win.prompt ? win.prompt.received || "" : ""
                            Layout.preferredWidth: win.fieldWidth
                        }
                    }

                    Kirigami.Separator {
                        Layout.fillWidth: true
                    }

                    Kirigami.FormLayout {
                        id: ruleForm
                        twinFormLayouts: [infoForm]
                        Layout.fillWidth: true

                        QQC2.ComboBox {
                            id: whatCombo
                            // explicit mnemonics: Alt+A/D/R answer the prompt
                            Kirigami.FormData.label: qsTr("Appl&y to:")
                            model: win.whatModel
                            textRole: "text"
                            valueRole: "key"
                            Layout.preferredWidth: win.fieldWidth
                            // Scrolling over the prompt (it opens under the
                            // pointer) must not change the rule: the Plasma
                            // style lets the wheel step through the items,
                            // e.g. from "12h" to "forever".
                            wheelEnabled: false
                            onActivated: win.changed()
                            popup.onAboutToShow: win.interact()
                        }
                        QQC2.ComboBox {
                            id: durationCombo
                            Kirigami.FormData.label: qsTr("D&uration:")
                            model: Format.durations
                            textRole: "text"
                            valueRole: "value"
                            wheelEnabled: false
                            onActivated: win.changed()
                            popup.onAboutToShow: win.interact()
                        }
                        Expander {
                            id: advancedButton
                            onToggled: {
                                win.interact()
                                win.keepFocusVisible(advancedButton)
                            }
                            text: !checked && win.extraConditions > 0
                                ? qsTr("More conditions (%1 selected)").arg(win.extraConditions)
                                : qsTr("More conditions")
                        }
                        ColumnLayout {
                            // Conditions repeating the main target are hidden.
                            // No mnemonic: the buddy is not focusable or has
                            // its own (the check boxes).
                            Kirigami.FormData.label: qsTr("Also match:")
                            Kirigami.FormData.buddyFor: dstIpRow.visible ? dstIpRow
                                : portCheck.visible ? portCheck : protoRow.visible ? protoCheck
                                : uidCheck.visible ? uidCheck : sumCheck
                            visible: advancedButton.checked
                            spacing: 0
                            Layout.preferredWidth: win.fieldWidth

                            RowLayout {
                                id: dstIpRow
                                visible: win._target !== "dst_ip"
                                spacing: Kirigami.Units.smallSpacing
                                Layout.fillWidth: true

                                QQC2.CheckBox {
                                    id: dstIpCheck
                                    text: qsTr("Destination")
                                    onToggled: win.changed()
                                }
                                QQC2.ComboBox {
                                    id: ipCombo
                                    model: win.ipModel
                                    textRole: "text"
                                    valueRole: "key"
                                    Accessible.name: qsTr("Destination")
                                    Layout.fillWidth: true
                                    wheelEnabled: false
                                    onActivated: {
                                        dstIpCheck.checked = true
                                        win.changed()
                                    }
                                    popup.onAboutToShow: win.interact()
                                }
                            }
                            RowLayout {
                                id: portRow
                                visible: win.port > 0 && win._target !== "dst_port"
                                spacing: Kirigami.Units.smallSpacing
                                Layout.fillWidth: true

                                QQC2.CheckBox {
                                    id: portCheck
                                    text: qsTr("Destination port")
                                    onToggled: win.changed()
                                }
                                // the port, or a range holding it
                                QQC2.TextField {
                                    id: portField
                                    Accessible.name: qsTr("Destination ports")
                                    Accessible.description: portError.visible ? portError.text : ""
                                    Layout.preferredWidth: Kirigami.Units.gridUnit * 7
                                    inputMethodHints: Qt.ImhPreferNumbers
                                    onTextEdited: {
                                        portCheck.checked = true
                                        win.changed()
                                    }
                                    QQC2.ToolTip.visible: hovered
                                    QQC2.ToolTip.text: qsTr("Port %1, or a range that includes it, like %2-%3")
                                        .arg(win.port).arg(Math.max(0, win.port - 5)).arg(Math.min(65535, win.port + 5))
                                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                                }
                            }
                            PlainLabel {
                                id: portError
                                visible: portRow.visible && portCheck.checked && win._portRangeInvalid
                                text: qsTr("Not a range that includes port %1: the rule will match port %1 only.").arg(win.port)
                                color: Kirigami.Theme.negativeTextColor
                                wrapMode: Text.Wrap
                                Layout.fillWidth: true
                            }
                            RowLayout {
                                id: protoRow
                                visible: win.protocolChoices.length > 0
                                spacing: Kirigami.Units.largeSpacing
                                Layout.fillWidth: true

                                QQC2.CheckBox {
                                    id: protoCheck
                                    text: qsTr("Protocol")
                                    Layout.alignment: Qt.AlignTop
                                    onToggled: {
                                        if (checked && win.protoSet.length === 0) {
                                            win.protoSet = win.ownProtocols()
                                        }
                                        win.changed()
                                    }
                                    QQC2.ToolTip.visible: hovered
                                    QQC2.ToolTip.text: qsTr("The protocols checked beside, over IPv4 and IPv6")
                                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                                }
                                // any protocol, this connection's checked first
                                Flow {
                                    spacing: Kirigami.Units.smallSpacing
                                    Layout.fillWidth: true

                                    Repeater {
                                        model: win.protocolChoices

                                        QQC2.CheckBox {
                                            required property string modelData
                                            text: win.protocolLabel(modelData)
                                            checked: win.protoSet.indexOf(modelData) >= 0
                                            Accessible.name: qsTr("Protocol %1").arg(text)
                                            onToggled: {
                                                win.toggleProtocol(modelData, checked)
                                                // (toggling replaced the binding)
                                                checked = Qt.binding(() => win.protoSet.indexOf(modelData) >= 0)
                                            }
                                        }
                                    }
                                }
                            }
                            PlainLabel {
                                visible: protoRow.visible && win._protoMissesOwn
                                text: qsTr("%1 is not checked: the rule will not match connections like this one, which will be asked about again.").arg(win.protoFamily)
                                color: Kirigami.Theme.neutralTextColor
                                wrapMode: Text.Wrap
                                Layout.fillWidth: true
                            }
                            QQC2.CheckBox {
                                id: uidCheck
                                visible: win._target !== "user_id"
                                text: Format.plain(qsTr("User %1").arg(win.userText))
                                onToggled: win.changed()
                            }
                            QQC2.CheckBox {
                                id: sumCheck
                                text: qsTr("Executable checksum (MD5)")
                                enabled: win.md5 !== ""
                                onToggled: win.changed()
                                QQC2.ToolTip.visible: hovered
                                QQC2.ToolTip.text: Format.plain(win.md5)
                                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                            }
                        }
                        InfoLabel {
                            id: previewLabel
                            Kirigami.FormData.label: qsTr("Rule matches:")
                            text: win.previewText
                            maximumLineCount: 8
                            Layout.preferredWidth: win.fieldWidth
                        }
                    }
                }
            }
        }

        // A click anywhere stops the countdown (upstream), and so does
        // scrolling: watches presses and wheel events without taking them.
        MouseArea {
            anchors.fill: parent
            z: 1
            acceptedButtons: Qt.AllButtons
            onPressed: mouse => {
                win.interact()
                mouse.accepted = false
            }
            onWheel: wheel => {
                win.interact()
                wheel.accepted = false
            }
        }
    }

    footer: QQC2.Control {
        id: footerBar
        leftPadding: win.pad
        rightPadding: win.pad
        topPadding: Kirigami.Units.largeSpacing
        bottomPadding: Kirigami.Units.largeSpacing

        background: Rectangle {
            color: Kirigami.Theme.backgroundColor

            // A click beside the buttons stops the countdown too.
            MouseArea {
                anchors.fill: parent
                acceptedButtons: Qt.AllButtons
                onPressed: mouse => {
                    win.interact()
                    mouse.accepted = false
                }
            }
            Kirigami.Separator {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
            }
            // The countdown, draining.
            Rectangle {
                anchors.left: parent.left
                anchors.top: parent.top
                visible: win.counting
                height: Kirigami.Units.smallSpacing / 2
                width: win.prompt && win.prompt.timeout > 0 ? parent.width * win.remaining / win.prompt.timeout : 0
                color: Kirigami.Theme.highlightColor
                Behavior on width {
                    enabled: win._barAnimated
                    NumberAnimation {
                        duration: 1000
                    }
                }
            }
        }

        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing

            Kirigami.Icon {
                visible: win.queued > 0
                source: "dialog-information"
                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                Layout.preferredHeight: Kirigami.Units.iconSizes.small
            }
            PlainLabel {
                text: win.queued > 0 ? qsTr("%n more question(s) pending", "", win.queued) : ""
                color: Kirigami.Theme.neutralTextColor
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
            QQC2.Button {
                text: win.buttonText("reject")
                // without the countdown, which changes every second
                Accessible.name: win.withoutMnemonic(win.actionText("reject"))
                Accessible.description: win.counting && win.defaultAction === "reject"
                    ? qsTr("Applied automatically when the countdown ends") : ""
                icon.name: Format.actionIcon("reject")
                // dimmed until it answers (see armTimer)
                opacity: win.armed ? 1 : 0.5
                onClicked: win.userAnswer("reject")
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.text: qsTr("Refuse the connection: the application is told at once (Alt+R)")
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            }
            QQC2.Button {
                text: win.buttonText("deny")
                Accessible.name: win.withoutMnemonic(win.actionText("deny"))
                Accessible.description: win.counting && win.defaultAction === "deny"
                    ? qsTr("Applied automatically when the countdown ends") : ""
                icon.name: Format.actionIcon("deny")
                // dimmed until it answers (see armTimer)
                opacity: win.armed ? 1 : 0.5
                onClicked: win.userAnswer("deny")
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.text: qsTr("Drop the connection silently (Alt+D)")
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            }
            QQC2.Button {
                text: win.buttonText("allow")
                Accessible.name: win.withoutMnemonic(win.actionText("allow"))
                Accessible.description: win.counting && win.defaultAction === "allow"
                    ? qsTr("Applied automatically when the countdown ends") : ""
                icon.name: Format.actionIcon("allow")
                // dimmed until it answers (see armTimer)
                opacity: win.armed ? 1 : 0.5
                onClicked: win.userAnswer("allow")
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.text: qsTr("Allow the connection (Alt+A)")
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            }
        }
    }
}
