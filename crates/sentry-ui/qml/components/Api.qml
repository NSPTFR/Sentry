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

    property var _pending: ({})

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
    function request(method, args, onDone) {
        const r = JSON.parse(Backend.call(method, JSON.stringify(args || {})))
        if (r.pending !== undefined) {
            api._pending[r.pending] = onDone || null
            return
        }
        if (!r.ok) {
            api.failed(r.error)
        }
        if (onDone) {
            onDone(r.ok, r.ok ? r.result : r.error)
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
                const cb = api._pending[p.token]
                delete api._pending[p.token]
                if (!p.ok) {
                    api.failed(p.error)
                }
                if (cb) {
                    cb(p.ok, p.ok ? p.result : p.error)
                }
            }
            api.event(topic, p)
        }
    }
}
