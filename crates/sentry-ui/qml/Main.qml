import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

Kirigami.ApplicationWindow {
    id: root

    title: qsTr("Sentry")
    // Kirigami shows its windows by default: Component.onCompleted decides
    // (--background, "Start hidden in the tray").
    visible: false
    minimumWidth: Kirigami.Units.gridUnit * 30
    minimumHeight: Kirigami.Units.gridUnit * 20
    width: Kirigami.Units.gridUnit * 64
    height: Kirigami.Units.gridUnit * 40

    readonly property var appInfo: Api.call("app.info") || ({})
    readonly property bool selftest: appInfo.args ? appInfo.args.selftest === true : false
    /// Started with --background: stays hidden, even without a system tray.
    readonly property bool startedInBackground: appInfo.args ? appInfo.args.background === true : false
    /// Sentry's icon is in a system tray (assumed until known). Without
    /// one, the window isn't hidden for good: closing it quits.
    property bool trayAvailable: appInfo.trayAvailable !== false
    property var settings: Api.call("settings.get") || ({})
    property string currentPage: "EventsPage"

    /// Pages shown in the drawer: file, title, icon.
    readonly property var pages: [
        { file: "EventsPage", title: qsTr("Events"), icon: "view-list-details" },
        { file: "NodesPage", title: qsTr("Nodes"), icon: "network-server" },
        { file: "RulesPage", title: qsTr("Rules"), icon: "view-filter" },
        { file: "StatsPage", title: qsTr("Statistics"), icon: "office-chart-bar" },
        { file: "AlertsPage", title: qsTr("Alerts"), icon: "data-warning" },
        { file: "FirewallPage", title: qsTr("Firewall"), icon: "security-high" },
        { file: "SettingsPage", title: qsTr("Settings"), icon: "configure" }
    ]

    function pageUrl(file) {
        return Qt.resolvedUrl("pages/" + file + ".qml")
    }

    property var _components: ({})

    /// Creates a page parented to the page stack (unparented creation makes
    /// Qt warn), with `props` set on it.
    function createPage(file, props) {
        let c = root._components[file]
        if (!c) {
            c = Qt.createComponent(pageUrl(file))
            root._components[file] = c
        }
        if (c.status === Component.Error) {
            console.warn(c.errorString())
            return null
        }
        return c.createObject(root.pageStack, props || {})
    }

    /// Replaces the whole stack by page `file`. A page with unsaved changes
    /// asks first (see confirmLeave).
    function showPage(file, props) {
        root.confirmLeave(() => root._replaceStack(file, props))
    }

    function _replaceStack(file, props) {
        const page = createPage(file, props)
        if (!page) {
            return
        }
        currentPage = file
        // Pop from the top first: clearing a multi-page stack at once trips
        // Kirigami's navigation buttons on the vanished previous page.
        // (Removed pages are destroyed by onPageRemoved.)
        while (pageStack.depth > 1) {
            pageStack.pop()
        }
        pageStack.clear()
        pageStack.push(page)
    }

    /// Navigation from the drawer, the tray and notifications: shows page
    /// `file`, or when it is the current one, goes back to it (closing its
    /// sub pages) instead of creating it again, so that its filters and
    /// unsaved changes stay. `props` then go to its `reopen(props)`.
    function openPage(file, props) {
        const top = pageStack.items.length > 0 ? pageStack.items[0] : null
        if (file !== root.currentPage || !top) {
            root.showPage(file, props)
            return
        }
        while (pageStack.depth > 1) {
            pageStack.pop()
        }
        pageStack.currentIndex = 0
        if (props && typeof top.reopen === "function") {
            top.reopen(props)
        }
    }

    /// Shows the Server category of the settings (e.g. when not listening).
    function showServerSettings() {
        root.openPage("SettingsPage", { initialCategory: "server" })
    }

    /// The page with changes not applied yet (`dirty`; its `apply()`
    /// saves them), or null.
    function _dirtyPage() {
        return pageStack.items.find(p => p && p.dirty === true) || null
    }

    /// Runs `proceed`, which destroys the pages (navigation, quitting).
    /// When a page has unsaved changes, asks first: Apply, Discard or
    /// Cancel, like System Settings.
    function confirmLeave(proceed) {
        const page = root._dirtyPage()
        if (!page) {
            proceed()
            return
        }
        leaveDialog.page = page
        leaveDialog.proceed = proceed
        leaveDialog.open()
    }

    /// Quits, after asking about unsaved changes.
    function quit() {
        root.confirmLeave(() => Qt.quit())
    }

    // Pages are created here with a parent (see createPage), so the page
    // row only hides the pages it removes (Back then another push, pop,
    // clear) instead of deleting them: destroy them, or their live models
    // keep querying until the application quits.
    Connections {
        target: root.pageStack
        function onPageRemoved(page) {
            root._release(page)
        }
    }

    function _release(page) {
        if (!page) {
            return
        }
        // A page sliding out (pop animation) leaves the page row when the
        // animation ends: it then gets its parent back.
        const gone = () => page.parent === root.pageStack || page.parent === null
        if (gone()) {
            page.destroy()
            return
        }
        const later = () => {
            if (gone()) {
                page.parentChanged.disconnect(later)
                page.destroy()
            }
        }
        page.parentChanged.connect(later)
    }

    /// For placeholders of pages that need daemons, when the server can't
    /// listen (`Api.serverError`).
    readonly property Kirigami.Action serverSettingsAction: Kirigami.Action {
        text: qsTr("Server Settings")
        icon.name: "configure"
        onTriggered: root.showServerSettings()
    }

    /// The server can't listen: daemons can't connect. Shown even when
    /// started hidden (e.g. another GUI holds the socket).
    function reportServerError() {
        if (root.selftest || Api.serverError.length === 0) {
            return
        }
        root.bringToFront()
        if (root.currentPage !== "SettingsPage") {
            root.notify(qsTr("Daemons cannot connect: %1").arg(Api.serverError),
                "long", qsTr("Server Settings"), root.showServerSettings)
        }
    }

    /// A passive notification showing `text` as it is. Every notification
    /// goes through here: the label of showPassiveNotification renders
    /// markup, and what daemons or processes send (a command line, a rule
    /// or node name, an error) must not turn into links, formatting or
    /// remote images.
    function notify(text, timeout, actionText, callBack) {
        root.showPassiveNotification(Format.plain(text), timeout, actionText, callBack)
    }

    /// Pushes a sub page (e.g. process details) on top of the current one.
    function pushPage(file, props) {
        const page = createPage(file, props)
        if (page) {
            pageStack.push(page)
        }
    }

    /// The window was maximized before being minimized or hidden.
    property bool _wasMaximized: false
    onVisibilityChanged: {
        if (root.visibility === Window.Maximized) {
            root._wasMaximized = true
        } else if (root.visibility === Window.Windowed || root.visibility === Window.FullScreen) {
            root._wasMaximized = false
        } else {
            return
        }
        if (!root.selftest) {
            windowState.maximized = root._wasMaximized
        }
    }

    // The window's size, maximized state and page are restored at the next
    // start (like upstream's statistics window), from appInfo.stateUrl.
    Settings {
        id: windowState
        location: root.appInfo.stateUrl || ""
        category: "MainWindow"
        property int width: 0
        property int height: 0
        property bool maximized: false
        property string page: ""
    }
    onWidthChanged: geometryTimer.restart()
    onHeightChanged: geometryTimer.restart()
    onCurrentPageChanged: {
        if (!root.selftest && root.pages.some(p => p.file === root.currentPage)) {
            windowState.page = root.currentPage
        }
    }
    // The size of the normal window only, once a maximize is settled.
    Timer {
        id: geometryTimer
        interval: 500
        onTriggered: {
            if (!root.selftest && root.visibility === Window.Windowed) {
                windowState.width = root.width
                windowState.height = root.height
            }
        }
    }

    /// Uses the XDG activation token another program gave us (a second
    /// launch, a notification), so that Wayland compositors let the next
    /// window activation through.
    function _useActivationToken(token) {
        if (token) {
            Api.call("app.activationToken", { token: token })
        }
    }

    /// Shows the main window (restored when minimized) in front of the
    /// others and activates it, or the question waiting on top of it.
    function bringToFront(token) {
        root._useActivationToken(token)
        if (root.visibility === Window.Minimized || (!root.visible && root._wasMaximized)) {
            if (root._wasMaximized) {
                root.showMaximized()
            } else {
                root.showNormal()
            }
        } else {
            root.show()
        }
        root.raise()
        if (promptWindow.visible) {
            root.raisePrompt()
        } else {
            root.requestActivate()
        }
    }

    /// Brings the waiting question to the front (it can end up behind
    /// other windows: on Wayland "stay on top" is not honoured).
    function raisePrompt(token) {
        if (!promptWindow.visible) {
            root.checkPrompt()
            return
        }
        root._useActivationToken(token)
        if (promptWindow.visibility === Window.Minimized) {
            promptWindow.showNormal()
        }
        promptWindow.raise()
        promptWindow.requestActivate()
    }

    function checkPrompt() {
        if (promptWindow.visible || root.selftest) {
            return
        }
        const p = Api.call("prompt.current")
        if (p) {
            promptWindow.showPrompt(p)
        }
    }

    globalDrawer: Kirigami.GlobalDrawer {
        id: drawer
        title: qsTr("Sentry")
        titleIcon: "security-high"
        isMenu: false
        modal: !root.wideScreen
        collapsible: true
        collapsed: !root.wideScreen
        showHeaderWhenCollapsed: true
        actions: root.pages.map(p => pageAction.createObject(drawer, { page: p }))
            .concat([separatorAction, helpAction, aboutAction, quitAction])

        // Connection status (a window footer is offset by Kirigami when the
        // sidebar is pinned, so it lives here).
        topContent: ColumnLayout {
            spacing: Kirigami.Units.smallSpacing
            Layout.fillWidth: true
            // The actions set the drawer's width, not the counters: else it
            // grows with each digit, shifting the page (and near the minimum
            // window width, flipping wideScreen in a binding loop).
            Layout.preferredWidth: 0
            Layout.leftMargin: Kirigami.Units.largeSpacing
            Layout.rightMargin: Kirigami.Units.largeSpacing
            visible: !drawer.collapsed

            RowLayout {
                spacing: Kirigami.Units.smallSpacing
                Kirigami.Icon {
                    source: Api.listening ? (Api.onlineNodes > 0 ? "network-connect" : "network-disconnect") : "dialog-error"
                    Layout.preferredWidth: Kirigami.Units.iconSizes.small
                    Layout.preferredHeight: Kirigami.Units.iconSizes.small
                }
                PlainLabel {
                    text: Api.listening
                        ? qsTr("%n node(s) connected", "", Api.onlineNodes)
                        : qsTr("Not listening")
                    // Wrapped, not elided: longer in some languages
                    // ("1 knooppunt verbonden") than the sidebar is wide.
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
            }
            PlainLabel {
                visible: !Api.listening && (Api.status.error || "").length > 0
                text: Api.status.error || ""
                wrapMode: Text.Wrap
                color: Kirigami.Theme.negativeTextColor
                font: Kirigami.Theme.smallFont
                Layout.fillWidth: true
            }
            QQC2.Button {
                id: questionsButton
                visible: (Api.status.pendingPrompts || 0) > 0
                flat: true
                // Shown by the content item. Not the button's `text`: the
                // Plasma style draws that itself, in the background, and it
                // would be there twice, one copy over the other.
                readonly property string title: qsTr("%n question(s) waiting", "", Api.status.pendingPrompts || 0)
                Accessible.name: title
                font: Kirigami.Theme.smallFont
                Layout.fillWidth: true
                Layout.leftMargin: -leftPadding
                // wraps rather than widening the drawer
                contentItem: RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    Kirigami.Icon {
                        source: "question"
                        isMask: true
                        color: Kirigami.Theme.neutralTextColor
                        Layout.preferredWidth: Kirigami.Units.iconSizes.small
                        Layout.preferredHeight: Kirigami.Units.iconSizes.small
                    }
                    PlainLabel {
                        text: questionsButton.title
                        font: questionsButton.font
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
                onClicked: root.raisePrompt()
                QQC2.ToolTip.text: qsTr("Show the connection request")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            }
            PlainLabel {
                text: qsTr("%1 connections · %2 dropped")
                    .arg(Number(Api.status.connections || 0).toLocaleString(Qt.locale(), "f", 0))
                    .arg(Number(Api.status.dropped || 0).toLocaleString(Qt.locale(), "f", 0))
                opacity: 0.7
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            Kirigami.Separator {
                Layout.fillWidth: true
                Layout.topMargin: Kirigami.Units.smallSpacing
            }
        }

        Component {
            id: pageAction
            Kirigami.Action {
                property var page
                text: page.title
                icon.name: page.icon
                // not checkable: triggering would uncheck the current page
                checked: root.currentPage === page.file
                onTriggered: root.openPage(page.file)
            }
        }
        Kirigami.Action {
            id: separatorAction
            separator: true
        }
        Kirigami.Action {
            id: helpAction
            text: qsTr("Help")
            icon.name: "help-contents"
            onTriggered: Qt.openUrlExternally("https://github.com/nsptfr/sentry#the-gui-sentry-ui")
        }
        Kirigami.Action {
            id: aboutAction
            text: qsTr("About Sentry")
            icon.name: "help-about"
            checked: root.currentPage === "AboutSentryPage"
            onTriggered: root.openPage("AboutSentryPage")
        }
        Kirigami.Action {
            id: quitAction
            text: qsTr("Quit")
            icon.name: "application-exit"
            tooltip: qsTr("Quit Sentry (%1)").arg(quitShortcut.nativeText)
            onTriggered: root.quit()
        }
    }

    // Ctrl+Q in the main window only: in the prompt it would be too easy
    // to quit by accident.
    Shortcut {
        id: quitShortcut
        sequence: StandardKey.Quit
        onActivated: root.quit()
    }

    PromptWindow {
        id: promptWindow
        onAnswered: Qt.callLater(root.checkPrompt)
    }

    /// Leaving a page with unsaved changes (see confirmLeave).
    Kirigami.PromptDialog {
        id: leaveDialog

        property var page: null
        property var proceed: null

        title: qsTr("Apply Changes?")
        subtitle: qsTr("The settings have changed. Apply the changes or discard them?")
        preferredWidth: Kirigami.Units.gridUnit * 22
        dialogType: Kirigami.PromptDialog.Warning
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: qsTr("Apply")
                icon.name: "dialog-ok-apply"
                onTriggered: {
                    const page = leaveDialog.page
                    const proceed = leaveDialog.proceed
                    leaveDialog.close()
                    // invalid settings stay, showing their errors
                    if (page && proceed && page.apply() !== false && page.dirty !== true) {
                        proceed()
                    }
                }
            },
            Kirigami.Action {
                text: qsTr("Discard")
                icon.name: "edit-delete"
                onTriggered: {
                    const proceed = leaveDialog.proceed
                    leaveDialog.close()
                    if (proceed) {
                        proceed()
                    }
                }
            }
        ]
    }

    /// Questions answered automatically: one passive notification at a
    /// time (as long as one shows), the next ones summed up after it. A
    /// burst would pile up notifications, and Kirigami fails on a 4th one
    /// while the oldest is not in its list yet (or scrolled out of it).
    property int _missedPrompts: 0

    /// Texts of the errors and warnings shown, and when (ms).
    property var _recentNotes: ({})

    /// A "long" passive notification, unless the same text shows already:
    /// a burst of identical errors shows once.
    function notifyOnce(text, timeout) {
        const now = Date.now()
        const recent = {}
        for (const k in root._recentNotes) {
            if (now - root._recentNotes[k] < 12000) {
                recent[k] = root._recentNotes[k]
            }
        }
        const again = recent[text] !== undefined
        recent[text] = again ? recent[text] : now
        root._recentNotes = recent
        if (!again) {
            root.notify(text, timeout)
        }
    }

    function notifyMissedPrompt(text) {
        if (missedPromptTimer.running) {
            root._missedPrompts++
            return
        }
        root.notify(text)
        missedPromptTimer.start()
    }

    Timer {
        id: missedPromptTimer
        // Kirigami's default passive notification timeout
        interval: 7000
        onTriggered: {
            if (root._missedPrompts > 0) {
                root.notify(qsTr("%n more question(s) answered automatically", "", root._missedPrompts))
                root._missedPrompts = 0
                missedPromptTimer.start()
            }
        }
    }

    Connections {
        target: Api
        function onEvent(topic, payload) {
            switch (topic) {
            case "prompt":
                root.checkPrompt()
                break
            case "prompt-timeout":
                // Like the desktop notification, unless turned off; only
                // while the window is shown (the tray signals it otherwise).
                if (root.visible && root.settings.ui && root.settings.ui.notifyMissedPrompts) {
                    root.notifyMissedPrompt(payload.title + ": " + payload.body.split("\n")[0])
                }
                break
            case "warning":
                root.notifyOnce(payload.body, "long")
                break
            case "server-error":
                // Api.status is refreshed by the "status" event sent before.
                Qt.callLater(root.reportServerError)
                break
            case "settings":
                root.settings = Api.call("settings.get") || root.settings
                break
            case "ui":
                if (payload.action === "show") {
                    root.bringToFront(payload.token)
                } else if (payload.action === "toggle") {
                    if (root.visible && root.active) root.hide(); else root.bringToFront(payload.token)
                } else if (payload.action === "prompt") {
                    root.raisePrompt(payload.token)
                } else if (payload.action === "quit") {
                    Qt.quit()
                } else if (payload.action === "tray") {
                    root.trayAvailable = payload.available === true
                    if (!root.trayAvailable) {
                        trayCheck.restart()
                    }
                } else if (payload.action === "page") {
                    root.bringToFront(payload.token)
                    root.openPage(payload.page, payload.props)
                }
                break
            }
        }
        function onFailed(message) {
            if (root.selftest) {
                // an error shown to the user fails the self-test (a warning)
                console.warn("selftest: error shown:", message)
            }
            root.notifyOnce(message, "long")
        }
    }

    onActiveChanged: {
        if (active) {
            Api.call("app.attentionSeen")
        }
    }

    onClosing: close => {
        if (root.settings.ui && root.settings.ui.closeToTray && root.trayAvailable && !root.selftest) {
            close.accepted = false
            root.hide()
        } else if (root._dirtyPage()) {
            close.accepted = false
            root.quit()
        } else {
            Qt.quit()
        }
    }

    // --selftest: visit every page and dialog, then exit (warnings make the
    // process fail, see cpp/app.cpp). --screenshots DIR saves each step.
    readonly property string screenshotDir: appInfo.args && appInfo.args.screenshots ? appInfo.args.screenshots : ""
    property int _selftestStep: 0
    property var _selftestSteps: [
        ...root.pages.map(p => ({ name: p.file, run: () => root.showPage(p.file) })),
        { name: "ProcessDetailsPage", run: () => root.pushPage("ProcessDetailsPage", { node: "unix:/local", pid: 1 }) },
        { name: "NetstatPage", run: () => root.pushPage("NetstatPage", { node: "unix:/local" }) },
        { name: "ResolvedPage", run: () => root.pushPage("ResolvedPage", { node: "unix:/local" }) },
        { name: "DnsNamesPage", run: () => root.pushPage("DnsNamesPage", { node: "unix:/local" }) },
        { name: "DnsNamesPage-blocked", run: () => root.pushPage("DnsNamesPage", { node: "unix:/local", stateFilter: "blocked" }) },
        { name: "PromptWindow", window: () => promptWindow, run: () => promptWindow.showPrompt(promptWindow.samplePrompt()) },
        { name: "PromptClosed", run: () => promptWindow.close() },
        { name: "EventsPage-dialogs", run: () => root.showPage("EventsPage", { selftest: true }) },
        { name: "RulesPage-dialogs", run: () => root.showPage("RulesPage", { selftest: true }) },
        // sorted by last match: read from the database, in the background
        { name: "RulesPage-lastHit", run: () => root.showPage("RulesPage", { sortKey: "lastHit" }) },
        { name: "NodesPage-dialogs", run: () => root.showPage("NodesPage", { selftest: true }) },
        { name: "FirewallPage-dialogs", run: () => root.showPage("FirewallPage", { selftest: true }) },
        { name: "FirewallPage-discard", run: () => root.pageStack.items[0].selftestStep("discard") },
        { name: "FirewallPage-delete", run: () => root.showPage("FirewallPage", { selftestCase: "delete" }) },
        { name: "FirewallPage-search", run: () => root.showPage("FirewallPage", { selftestCase: "search" }) },
        { name: "FirewallPage-all", run: () => root.showPage("FirewallPage", { selftestCase: "all" }) },
        { name: "AlertsPage-selection", run: () => root.showPage("AlertsPage", { selftest: true }) },
        { name: "AlertsPage-export", run: () => {
            const alerts = root.pageStack.items[0]
            alerts.exportRows([{ id: 1 }])
        } },
        { name: "SettingsPage-notifications", run: () => root.showPage("SettingsPage", { initialCategory: "notifications" }) },
        { name: "SettingsPage-server", run: () => root.showServerSettings() },
        { name: "SettingsPage-database", run: () => root.showPage("SettingsPage", { initialCategory: "database" }) },
        { name: "SettingsPage-behavior-notray", run: () => {
            root.trayAvailable = false
            root.showPage("SettingsPage", { initialCategory: "behavior" })
        } },
        // an unsaved change: leaving asks first
        { name: "SettingsPage-leave", run: () => {
            const settings = root.pageStack.items[0]
            settings.set("ui.refreshSecs", (settings.v("ui.refreshSecs") || 0) + 7)
            root.openPage("EventsPage")
        } },
        { name: "SettingsPage-discarded", run: () => leaveDialog.customFooterActions[1].trigger() },
        // Back then another drill-down: the replaced page must be destroyed
        { name: "StatsPage-drilldown", run: () => {
            root.showPage("StatsPage")
            root.pushPage("EventsPage", { filterColumn: "dst_host", filterValue: "a", title: "a" })
            root.pageStack.currentIndex = 0
            root.pushPage("EventsPage", { filterColumn: "dst_host", filterValue: "b", title: "b" })
        } },
        { name: "StatsPage-released", run: () => root._checkReleased() },
        { name: "AboutSentryPage", run: () => aboutAction.trigger() },
        { name: "BringToFront", run: () => { root.showMinimized(); root.bringToFront() } }
    ]

    /// Self-test: pages removed from the stack are gone.
    function _checkReleased() {
        const stale = Array.from(root.pageStack.children)
            .filter(c => c instanceof Kirigami.Page && !root.pageStack.items.includes(c))
        if (stale.length > 0 || root.pageStack.depth !== 2) {
            console.warn("pages removed but not destroyed:", stale.length, "depth:", root.pageStack.depth)
        }
    }

    function _grab(step, done) {
        const win = step.window ? step.window() : root
        const file = root.screenshotDir + "/" + String(root._selftestStep).padStart(2, "0") + "-" + step.name + ".png"
        if (win.visible) {
            screenshot.grab(win, file)
        }
        done()
    }

    /// Self-test: a page is going through a sequence of its own
    /// (`selftestBusy`: its dialogs one after the other, its tabs).
    function _selftestSequence() {
        return Array.from(root.pageStack.items).some(p => p.selftestBusy === true)
    }

    // A step runs once the last one is over, and not before the pace of
    // the run (with --screenshots, the time to look at the window). On the
    // pace alone, a fast run would replace a page before it is whole: its
    // own sequence would be cut short, and what it had not built yet would
    // not be checked.
    Timer {
        id: selftestTimer
        interval: 50
        repeat: true
        running: root.selftest
        /// Time since the last step, and for how long nothing has been
        /// created in the background (ms).
        property int since: 0
        property int quiet: 0
        onTriggered: {
            since += interval
            quiet = screenshot.incubating(root) > 0 ? 0 : quiet + interval
            const pace = root.screenshotDir ? 1200 : 150
            if (since < pace) {
                return
            }
            if (root._selftestSequence()) {
                // a page's own sequence is waited for, to its end
                if (since < 20000) {
                    return
                }
                // (a warning: the run fails, and goes on)
                console.warn("self-test: a page is still busy 20 s after",
                             root._selftestStep > 0 ? root._selftestSteps[root._selftestStep - 1].name : "the start")
            } else if (quiet < 100 && since < pace + 2000) {
                // What is being created in the background (the buttons of
                // Kirigami's toolbars) is waited for too, but not for long:
                // with live data, rows keep coming.
                return
            }
            if (root._selftestStep >= root._selftestSteps.length) {
                console.info("SELFTEST_OK")
                Qt.exit(0)
                return
            }
            const step = root._selftestSteps[root._selftestStep]
            step.run()
            const next = () => {
                root._selftestStep++
                selftestTimer.since = 0
                selftestTimer.quiet = 0
                selftestTimer.start()
            }
            if (root.screenshotDir) {
                // let the page load and lay out before grabbing it
                selftestTimer.stop()
                Qt.callLater(() => grabDelay.start())
                grabDelay.step = step
                grabDelay.next = next
            } else {
                next()
            }
        }
    }
    Timer {
        id: grabDelay
        property var step
        property var next
        interval: 900
        onTriggered: root._grab(step, next)
    }

    /// Like upstream: a window hidden while no tray shows Sentry's icon
    /// (at login it may come a bit later) is shown after 10 s, unless
    /// --background asked to stay hidden.
    Timer {
        id: trayCheck
        interval: 10000
        onTriggered: {
            if (!root.trayAvailable && !root.visible && !root.selftest && (!root.startedInBackground || root._shown)) {
                root.bringToFront()
                root.notify(qsTr("No system tray is available: closing the window quits Sentry."), "long")
            }
        }
    }
    /// The window was shown at least once.
    property bool _shown: false
    onVisibleChanged: {
        if (visible) {
            root._shown = true
        }
    }

    Component.onCompleted: {
        const page = root.selftest ? "" : windowState.page
        showPage(root.pages.some(p => p.file === page) ? page : "EventsPage")
        if (!root.selftest && windowState.width > 0 && windowState.height > 0) {
            root.width = Math.max(root.minimumWidth, windowState.width)
            root.height = Math.max(root.minimumHeight, windowState.height)
        }
        root._wasMaximized = !root.selftest && windowState.maximized
        const hidden = root.startedInBackground || (settings.ui && settings.ui.startHidden)
        if (!hidden || root.selftest) {
            if (root._wasMaximized) {
                root.showMaximized()
            } else {
                root.show()
            }
        } else {
            trayCheck.start()
        }
        Qt.callLater(root.checkPrompt)
        // e.g. settings that could not be read
        for (const w of appInfo.warnings || []) {
            root.notify(w.body, "long")
        }
        Qt.callLater(root.reportServerError)
    }
}
