pragma Singleton
import QtQuick
import org.sentry.ui

// Thin JS layer over the Rust Backend: JSON in/out, async completions and
// core events as a QML signal.
QtObject {
    id: api

    /// Emitted for every core event: topic and parsed payload.
    signal event(string topic, var payload)
    /// Emitted when a command fails (for passive notifications).
    signal failed(string message)

    /// Aggregated status (nodes, counters, server state), kept up to date.
    readonly property var status: Backend.status ? JSON.parse(Backend.status) : ({})
    readonly property bool listening: status.listening === true
    readonly property int onlineNodes: status.onlineNodes || 0
    /// Why the server can't listen ("" while listening or restarting).
    readonly property string serverError: listening ? "" : (status.error || "")
    /// `serverError` is another program (or user) holding the address.
    readonly property bool serverBusy: !listening && status.serverBusy === true

    /// Callbacks of commands waiting for daemons: token -> {cb, quiet, guard}.
    property var _pending: ({})
    /// Watches a callback's owner: `owner` turns null once it is destroyed
    /// (a reference kept in a JS object would not).
    readonly property Component _guard: Component {
        QtObject {
            property QtObject owner
        }
    }

    /// Runs a command synchronously. Returns the result, or undefined on
    /// error (and emits failed). For daemon round-trips use request().
    function call(method, args) {
        const r = JSON.parse(Backend.call(method, JSON.stringify(args || {})))
        if (r.pending !== undefined) {
            return r
        }
        if (!r.ok) {
            api.failed(r.error)
            return undefined
        }
        return r.result
    }

    /// Runs a command and calls onDone(ok, resultOrError) when it completes,
    /// including commands that wait for daemons' replies.
    /// - A failure is reported by `failed` (a passive notification) unless
    ///   onDone returns true: it shows the error itself.
    /// - With `owner` (the page or dialog the callback works on), onDone is
    ///   not called once the owner is destroyed (replies can take up to 10 s).
    ///   `true` instead of an owner: the caller reports every error itself.
    function request(method, args, onDone, owner) {
        const quiet = owner === true
        if (quiet) {
            owner = null
        }
        const r = JSON.parse(Backend.call(method, JSON.stringify(args || {})))
        const entry = { cb: onDone || null, quiet: quiet, guard: onDone && owner ? api._guard.createObject(api, { owner: owner }) : null }
        if (r.pending !== undefined) {
            api._pending[r.pending] = entry
            return
        }
        api._complete(entry, r.ok, r.ok ? r.result : r.error)
    }

    function _complete(entry, ok, value) {
        let handled = false
        if (entry && entry.cb && (!entry.guard || entry.guard.owner !== null)) {
            try {
                handled = entry.cb(ok, value) === true
            } catch (e) {
                console.warn("Api.request callback failed:", e)
            }
        }
        if (entry && entry.guard) {
            entry.guard.destroy()
        }
        if (!ok && !handled && !(entry && entry.quiet)) {
            api.failed(String(value))
        }
    }

    /// Rows of a memory source (nodes, rules, firewall), synchronously.
    /// Database sources (events, alerts, statistics) are read in the
    /// background: use a SentryListModel, or request("query", {source, params}, onDone).
    function query(source, params) {
        const r = api.call("query", { source: source, params: params || {} })
        if (r && r.pending !== undefined) {
            console.warn("Api.query(\"" + source + "\") reads the database: use request(\"query\", ...)")
            return []
        }
        return r || []
    }

    readonly property Connections _backend: Connections {
        target: Backend
        function onBusEvent(topic, payload) {
            const p = payload && payload.length ? JSON.parse(payload) : null
            if (topic === "result" && p) {
                const entry = api._pending[p.token]
                delete api._pending[p.token]
                api._complete(entry, p.ok, p.ok ? p.result : p.error)
            }
            api.event(topic, p)
        }
    }
}
