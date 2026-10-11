# Sentry GUI architecture

The GUI (`sentry-ui`) is a KDE Plasma application built with Qt 6 and
Kirigami, written in Rust with [cxx-qt](https://github.com/KDAB/cxx-qt) and
QML. It is the gRPC **server** of `proto/ui.proto`: Sentry and OpenSnitch
daemons connect to it.

```
crates/sentry-ui-core   Rust, no Qt: gRPC server, node state, prompts, rules,
                        SQLite storage, settings. Unit and integration tested.
crates/sentry-ui        the app: cxx-qt bridge (Backend, SentryListModel),
                        cpp/app.cpp (QApplication, style), QML pages and dialogs.
```

## Building and running

```sh
scripts/setup-qt6-env.sh /opt/qt6      # only if your distro lacks Qt 6 / Kirigami
source /opt/qt6/env.sh
cargo build -p sentry-ui
./target/debug/sentry-ui --socket unix:///tmp/osui.sock

# A fake daemon, for development (no root needed):
cargo run -p sentry-ui-core --example demo_daemon -- unix:///tmp/osui.sock 20

# Headless check: loads every page and dialog, fails on any QML warning.
QT_QUICK_BACKEND=software QT_QPA_PLATFORM=offscreen \
  ./target/debug/sentry-ui --selftest [--screenshots DIR] --settings /tmp/s.json --socket unix:///tmp/t.sock
```

## Core API (used from QML through `Api`)

`Api.call(method, args)` returns the result, or `undefined` after emitting
`Api.failed(message)`. Commands that talk to daemons complete later:
`Api.request(method, args, (ok, resultOrError) => ...)` works for both kinds;
`Api.request(method, args, onDone, true)` (quiet) does not emit
`Api.failed`, for callers that show the error themselves (a dialog, or one
summary for many requests).
`Api.query(source, params)` returns rows (plain JS objects).

| Method | Arguments | Result |
| --- | --- | --- |
| `app.info` | | `{version, args: {socket, settings, background, selftest, screenshots}}` |
| `status` | | `{address, listening, error, nodes, onlineNodes, pendingPrompts, connections, dropped, accepted, ruleHits, ruleMisses, storedEvents, rules}` (also live as `Api.status`) |
| `settings.get` / `settings.set` | settings object | see `Settings` below |
| `prompt.current` | | the prompt to show or `null` (see Prompt) |
| `prompt.pause` | `{id}` | stops the countdown (user interacting) |
| `prompt.preview` | answer | `{rule, summary}` (`summary` made display-safe); the answer is kept for the timeout |
| `prompt.answer` | answer | the rule sent to the daemon; when the daemon stopped waiting, an error and a `warning` event |
| `node.get` | `{node}` | node object (see `nodes` rows) |
| `node.setConfig` | `{node \| all:true, config}` | async; CHANGE_CONFIG with the daemon JSON config (keys kept in their order). A node's `config` and `logLevel` change once its daemon accepted it |
| `node.interception` | `{node \| all:true, enable}` | async; ENABLE/DISABLE_INTERCEPTION (pause). A node's `interception`, and the remembered state (`ui.interceptionEnabled`), change once its daemon applied it |
| `node.forget` | `{node}` | removes an offline node from the list, with its rules (stored events are kept); an error for a connected node. It comes back when it connects again |
| `rules.get` | `{node, name}` | rule |
| `rules.exists` | `{node, name}` | `true` if the node has that rule (exact name; no error for an unknown node) |
| `rules.validate` | `{rule}` | `{valid, error?}`: the checks of `rules.save`, without sending |
| `rules.save` | `{node \| all:true, rule, oldName?}` | async; CHANGE_RULE (+ DELETE_RULE of `oldName` when renamed). Validated first. Listed once the daemon accepted it |
| `rules.enable` | `{node, name, enabled}` | async; ENABLE_RULE / DISABLE_RULE |
| `rules.delete` | `{node, name}` | async; DELETE_RULE |
| `rules.duplicate` | `{node, names: [] \| name}` | async; `{names, name}` (`name`: the first); saves copies named `<base>-duplicated-N`, unique among the node's rules and the copies being sent (also by earlier calls still running) |
| `rules.exportText` | `{node, names: []}` | text for the clipboard (upstream JSON) |
| `rules.export` | `{dir, node?, names?}` | `{exported}`; files `<dir>/<node-slug>/<rule>.json`, the node folder private (0700) |
| `rules.import` | `{dir, node? \| all}` | async; `{nodes, rules}`. The `*.json` files of `dir`, or of its only subfolder with some (the Export All layout; several: an error naming them). One CHANGE_RULE per node; when the daemon refuses some, each rule is sent again alone: the error names the refused ones, and only the accepted ones are listed |
| `rules.fromEvent` | `{event: events row, ...answer}` | `{rule, summary, answer, targets, ipTargets}`: the rule answering that connection's prompt would create (see Prompt); missing choices take the prompt defaults. The row's `process_args` is used as stored (the arguments joined by spaces, as the daemons match `process.command`) |
| `users.name` | `{uid}` | the user name on this host, or `null` |
| `users.list` | | `[{name, uid}]`: the users of this host (`/etc/passwd`), by uid |
| `net.interfaces` | | `[{name, addresses: []}]`: the network interfaces of this host |
| `fs.isDir` | `{path}` | whether `path` is a directory on this host |
| `firewall.get` | `{node}` | the node's system firewall as JSON (system-fw.json keys) or `null` |
| `firewall.save` | `{node \| all:true, firewall}` | async; RELOAD_FW_RULES with the **complete** configuration |
| `firewall.setEnabled` | `{node, enable}` | async; RELOAD_FW_RULES with `Enabled` changed (accept policies restored first when disabling) |
| `task.start` | `{node, name, data}` | `{task}`; results arrive as `task` events |
| `task.stop` | `{node, task, name, data}` | async; TASK_STOP |
| `events.clear` / `alerts.clear` | | |
| `events.summary` | `events` query params | `{count, oldest, newest}` of the matching events (`unixnano`s, 0 without events) |
| `events.delete` | `events` query params | `{deleted}`; deletes the matching events (all of them, not only a page) |
| `events.export` | `{path, source?, ...query params}` | async; `{rows, path}`. Writes every matching row of `source` (`events`, the default, or an aggregate) as CSV, without `limit`: a header, then the rows (times are local, `YYYY-MM-DD HH:MM:SS`). `addresses` add a `network` column, `users` of local nodes a `user` column |
| `state.get` | | what the pages remember: an object, `{}` at first |
| `state.set` | `{key, value}` | remembers `value` under `key` (`null` forgets it), in `<settings name>.state.json` beside the settings file |
| `alerts.delete` | `{ids: []}` | |

### Rules (JSON)

```json
{"created": 1760000000, "name": "allow-always-simple-usr-bin-curl", "description": "",
 "enabled": true, "precedence": false, "nolog": false, "action": "allow",
 "duration": "always",
 "operator": {"type": "simple", "operand": "process.path", "data": "/usr/bin/curl",
              "sensitive": false, "list": []}}
```

- Missing fields take their protobuf defaults (as OpenSnitch exports
  leave out false booleans): a rule without `enabled` is disabled.
- Actions: `allow`, `deny`, `reject`.
- Durations: `once`, `30s`, `5m`, `15m`, `30m`, `1h`, `12h`, `until restart`, `always`,
  or any Go duration the daemons accept (`1h30m`, `1.5h`, `90s`).
- Simple and regexp conditions may have empty `data` (e.g. a connection
  without host name), as in the daemons.
- Temporary rules (a Go duration) leave the rules list when their duration
  has elapsed since the daemon last applied them (saved, enabled, imported
  or answered), as sentryd drops them; disabling one stops that.
- The daemons check rules in the order of their names: a matching deny or
  reject rule decides; a matching allow rule decides only if it has
  `precedence` (priority), otherwise a later deny can still block.
- Operator types: `simple`, `regexp`, `network`, `lists`, `range`, `list`. A `list` operator has `operand: "list"` and its conditions in `list`.
- Operands are the daemon's:
  - `process.path`, `process.command`, `process.id`, `process.parent.path`, `process.env.NAME`, `process.hash.md5`, `process.hash.sha1`
  - `user.id`, `user.name`
  - `dest.ip`, `dest.host`, `dest.port`, `dest.network`, `source.ip`, `source.port`, `source.network`
  - `protocol`, `iface.in`, `iface.out`
  - `lists.domains`, `lists.domains_regexp`, `lists.ips`, `lists.nets`, `lists.hash.md5`

### Query sources and row fields

| Source | Params | Row fields |
| --- | --- | --- |
| `events` | `node, action, text, column, value, limit, offset, sort, desc` | `id, time, unixnano, node, action, rule, protocol, src_ip, src_port, dst_ip, dst_host, dst_port, uid, pid, process, process_args, process_cwd` (newest first by default) |
| `hosts`, `apps`, `addresses`, `ports`, `users`, `protocols`, `rules-hits` | `node, action, text, limit` | `what, hits, last, allowed, denied, rejected`, and `asn` for `addresses` (most hit first, then by `what`) |
| `counters` | `view, node, text, limit` | `what, hits`, and `asn` for `addresses`: the daemons' own counters of every connection since they started (`by_host`, `by_executable`, `by_address`, `by_port`, `by_uid`, `by_proto` of their statistics, summed over the nodes) for `view` `hosts`, `apps`, `addresses`, `ports`, `users` or `protocols` (most hit first). Refreshed by the stats of each ping, not by `events` alone |
| `alerts` | `text, limit` | `id, time, node, type, action, priority, what, body` |
| `nodes` | | `addr, local, name, version, daemonVersion, online, lastSeen, logLevel, interception, firewallEnabled, firewallVersion, firewallType, rules, uptime, connections, dropped, accepted, ignored, dnsResponses, ruleHits, ruleMisses, config` |
| `rules` | `node, text, sort` | rule fields + `node, summary`; with `sort: "lastHit"` also `hits, lastHit` (`unixnano` of the last stored event, 0 if none) |
| `firewall` | `node` | `group, chainIndex, ruleIndex, chain, table, family, hook, policy, uuid, enabled, description, expressions, target, targetParameters` |

`nodes`: `local` is true for a daemon on this host (`nodes::is_local`, see
Prompt): only then do this host's users, interfaces and folders apply to it.

`rules`: `text` matches the values of a rule (node, name, description,
action, duration, `enabled`/`disabled`, and the type, operand and data of
each condition), not JSON key names or times. `sort` orders the rules of
each node: `name` (default; the daemons' evaluation order), `created`
(newest first), `action`, `duration` (shortest-lived first), `lastHit`
(most recently matched first, from the stored events).

The `column` param filters events on one column (e.g. `{column: "dst_host", value: "kde.org"}`); allowed columns are `node, action, rule, protocol, src_ip, dst_ip, dst_host, process, process_args, uid, dst_port`. The value is compared as is (no `CAST`), so the column indexes apply; integer columns take the text values the aggregates return (`"443"`).

`events`:
- `text` holds search words and conditions. Words (all of them as one
  phrase, spaces included) match host, IPs, ports, process, command line,
  working directory, rule, protocol, node, uid and pid. A `key<op>value`
  word is a condition, as in upstream's search: `dst_port>1024`,
  `uid=1000`, `conn.dstport>123 AND conn.dstport<1024`, `pid=42 OR pid=43`.
  Keys: upstream's `conn.*` keys (`conn.dsthost`, `conn.dstport`,
  `conn.srcport`, `conn.dstip`, `conn.srcip`, `conn.pid`, `conn.uid`,
  `conn.rule`, `conn.process`, `conn.process_args`, `conn.process_cwd`,
  `conn.proto`, `conn.action`, `conn.node`, `conn.time`, `node.addr`,
  `rule.action`, `rule.name`), the column names, and `host`, `ip`, `port`,
  `proto`, `cmdline`, `cwd`. Operators: `=`, `!=` (`<>`), `~` (contains),
  `!~`, `>~` (starts with), `<~` (ends with), and `>`, `>=`, `<`, `<=` with
  a number. Conditions are joined by AND, or by OR where a word `OR`
  separates them; the other words must match too.
- `sort`: `time` (default), `process`, `destination` (host, else IP),
  `dst_host`, `dst_ip`, `dst_port`, `src_ip`, `src_port`, `protocol`, `rule`,
  `node`, `action`, `uid`, `pid`, `process_args`, `process_cwd`; an unknown
  key is an error. `desc` (default true) reverses it; equal values keep the
  newest first.

Aggregates: `last` is the `unixnano` of the newest event (the daemons'
`time` strings are in their own time zone). `denied` and `rejected` count
the deny and reject actions. `hosts` leaves out connections without a host
name (or with the IP as host name), like the daemons' by-host counters:
they are in `addresses`. `text` matches the aggregated value; for `users`
of local nodes it also matches user names. `addresses` rows have `asn`, the
network (AS) name, when a pyasn database is installed, as upstream:
`ipasn_db.dat.gz` (pyasn IPASN format, gzipped or not) and `asnames.json`,
looked up in the settings folder, then `~/.config/opensnitch/`, then
python3-pyasn's `/usr/lib/python3/dist-packages/data/`. It loads in the
background on first use; the views refresh (an `events` event) when it is
ready.

In QML, prefer the live model to calling `query` yourself:

```qml
SentryListModel { id: events; source: "events"; params: JSON.stringify({ limit: 500 }) }
ListView { model: events; delegate: ItemDelegate { required property var row; text: row.process } }
```

It refreshes itself (debounced) when the core reports changes relevant to its
source. Set `live: false` to freeze it, and call `refresh()` to reload by hand.
`count` and `error` are properties; `get(i)` returns row `i`.

### Events (`Api.event(topic, payload)`)

| Topic | Payload |
| --- | --- |
| `status` | `{listening}` or `{node, event: "connected" \| "disconnected"}` |
| `nodes`, `stats`, `rules`, `firewall` | `{node}` or `null` |
| `events` | `{node, count}` |
| `alerts` | `{node, type, priority, what, action, title, body, show}` |
| `prompt` | `{pending}` |
| `prompt-timeout` | `{node, title, body, rule}`: a question was answered automatically |
| `node-connected` | `{node, name}` (remote nodes) |
| `warning` | `{title, body}` (e.g. version mismatch) |
| `task` | `{task, node, code, data}`: a task result; `code` 1 is an error, `data` is JSON |
| `result` | `{token, ok, result \| error}`: completion of an async command (handled by `Api.request`) |
| `settings` | `null` |
| `ui` | `{action: "show" \| "toggle" \| "quit" \| "page", page?}` from the tray |

### Prompt

`prompt.current` returns:

```
{id, node, local, received, queued, timeout, remaining, deadline, paused, user,
 app: {name, icon, desktop_file},
 connection: {protocol, srcIp, srcPort, dstIp, dstHost, dstPort, userId, processId, processPath,
              processCwd, processArgs[], processEnv{}, processChecksums{}, processTree[{path, pid}]},
 display:   connection,                            // the same, display-safe
 targets:   [{key, label, type, operand, data}],   // "What": main target
 ipTargets: [{key, label, type, operand, data}],   // advanced "Destination IP" choices
 defaults:  answer,
 checksumMismatch: [{name, expected, rule}]}
```

- `local`: the daemon runs on this host: a unix socket, or TCP from a
  loopback address or an address of this host's interfaces
  (`nodes::is_local`). `user` (the uid's name on this host) is only set then.
- `deadline`: seconds before the core answers anyway (the daemon gives up
  after 120 s), counted from the question, also while paused or queued.
  `remaining` (the countdown, 0 when paused or without timeout) never
  exceeds it.
- `display` and the `label`s of the targets are for display: control and
  format characters (newlines, bidi overrides such as U+202E, zero-width
  and tag characters) are replaced by a visible `‹U+202E›`, so a process
  cannot make the prompt show something else than what the rule matches.
  `app.name` and `user` are display-safe too. Rules use the raw values.
- `checksumMismatch`: enabled, non-`once` list rules of the node matching
  this executable (`process.path`) whose `process.hash.md5` differs from
  the connection's, newest first, with `rule`: that rule expecting the
  current MD5, to send with `rules.save` ("Update rule"; the prompt stays
  pending).
- A prompt whose AskRule call is cancelled (daemon restarted or gone, link
  down) leaves the queue at once, and the next one is shown.

An answer is:

```
{id, action, duration, target, checkDstIp, dstIpTarget, checkDstPort, checkUid, checkSum}
```

Rule construction mirrors OpenSnitch exactly: same targets, same operators,
same rule names. Conditions that would add nothing are left out (one
repeating the main target, the port of a port-less connection, an unknown
checksum), a target with nothing to match falls back to the port, and an
unidentified process (pid 0) has no "from this PID" target. The countdown is
`timeout` seconds (0 = none). When it expires, or at the `deadline`, the
core answers with the default action and the choices last sent to
`prompt.preview` (what the window shows), or `defaults` when none were.

### Settings

```
{server: {address, authType, caCert, serverCert, serverKey, nodeTimeoutSecs},
 prompt: {timeoutSecs, defaultAction, defaultDuration, defaultTarget, position, disablePopups,
          showAdvanced, advancedDstIp, advancedDstPort, advancedUid, advancedChecksum},
 db:     {file, maxDays, maxRows},
 ui:     {notifications, notifyAlerts, notifyMissedPrompts, missedPromptTemplate, notifyNodes,
          closeToTray, startHidden, persistInterception, interceptionEnabled, refreshSecs}}
```

`defaultTarget` is one of `process_path, process_args, dst_port, dst_ip, user_id, process_id`.

## QML conventions

- `import org.sentry.ui` gives:
  - `Backend` (raw bridge; prefer `Api`)
  - `Api`, `Format` (shared helpers: `bytes, duration, basename, destination, actionColor, actionIcon, actions, durations, durationText, indexOfValue`)
  - `SentryListModel`
- Pages are `Kirigami.ScrollablePage`/`Kirigami.Page` files in `qml/pages`. `Main.qml` creates them with `root.showPage(file, props)` and `root.pushPage(file, props)`; call those through `applicationWindow()`.
- Dialogs are `Kirigami.Dialog`/`Kirigami.PromptDialog` files in `qml/dialogs`, instantiated by the page that uses them.
- **Self-test contract:** `Main.qml --selftest` shows every page. It shows EventsPage, RulesPage, NodesPage and FirewallPage again with `selftest: true`, and those pages must then open each of their dialogs (e.g. in `Component.onCompleted`) so they get loaded too. It also pushes `ProcessDetailsPage {node, pid}` and `NetstatPage {node}`, and calls `PromptWindow.showPrompt(PromptWindow.samplePrompt())`. Any QML warning fails the run.
- `desktopInfo.cursorScreen()` (context property, `cpp/desktopinfo.h`) gives `{name, x, y, width, height}`: the screen under the mouse pointer and its available area (without panels), in virtual desktop coordinates. The prompt opens there.
- Pages remember their filters with `state.get`/`state.set` (EventsPage
  under `events`: `limit, action, search, node, sort, desc, columns`;
  StatsPage under `stats`: `tab, limit, action, search, node`; NetstatPage
  under `netstat`: `proto, family, state, sort, desc`). Drill-down
  pages (opened with a `filterColumn`) don't. An EventsPage opened with a
  `nodeFilter` (a node card's "Show Events") shows that node.
- `ProcessDetailsPage {node, pid, expectedPath?, pids?}`: with `expectedPath` (the
  executable of an event), a warning says when the PID now belongs to
  another program. `pids` (`[{node, pid}]`, e.g. the processes of an
  application's events, from EventsPage's "Process Details" action) adds a
  list to switch the process monitored. The open files and environment
  lists are updated in place; the memory maps, stack and status texts are
  only laid out while their tab is shown.
- Use `qsTr()` for every user-visible string.
- Use Kirigami units (`Kirigami.Units.*`) and theme colors (`Kirigami.Theme.*`), never hard-coded pixels or colors.
- Follow the KDE HIG: header actions on pages, `Kirigami.FormLayout` for forms, `Kirigami.PlaceholderMessage` for empty views, `Kirigami.InlineMessage` for errors, `showPassiveNotification` for transient results.
