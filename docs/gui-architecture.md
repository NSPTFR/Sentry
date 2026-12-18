# Sentry GUI architecture

The GUI (`sentry-ui`) is a KDE Plasma application built with Qt 6 and
Kirigami, written in Rust with [cxx-qt](https://github.com/KDAB/cxx-qt) and
QML. It is the gRPC **server** of `proto/ui.proto`: Sentry daemons connect
to it.

```
crates/sentry-ui-core   Rust, no Qt: gRPC server, node state, prompts, rules,
                        SQLite storage, settings. Unit and integration tested.
crates/sentry-ui        the app: cxx-qt bridge (Backend, SentryListModel),
                        cpp/app.cpp (QApplication, style, translations), QML pages and dialogs,
                        i18n/ (the translations' catalogues).
```

## Building and running

```sh
scripts/setup-qt6-env.sh /opt/qt6      # only if your distro lacks Qt 6 / Kirigami
source /opt/qt6/env.sh
cargo build -p sentry-ui
./target/debug/sentry-ui --socket unix:///tmp/sentry-ui.sock

# A fake daemon, for development (no root needed):
cargo run -p sentry-ui-core --example demo_daemon -- unix:///tmp/sentry-ui.sock 20

# Headless check: loads every page and dialog, fails on any QML warning
# (but two that KDE's components give, shown all the same: cpp/app.cpp).
QT_QUICK_BACKEND=software QT_QPA_PLATFORM=offscreen \
  ./target/debug/sentry-ui --selftest [--screenshots DIR] --settings /tmp/s.json --socket unix:///tmp/t.sock
```

## Core API (used from QML through `Api`)

`Api.call(method, args)` returns the result, or `undefined` after emitting
`Api.failed(message)`. Commands that talk to daemons (and the other async
ones, marked "async" below) complete later: `Api.call` then only returns
`{pending: token}`, and their outcome arrives as a `result` event, so call
them with `Api.request(method, args, (ok, resultOrError) => ..., owner)`,
which works for both kinds. A failure is also reported by `Api.failed` (Main shows it as a passive
notification, once while the same text shows) unless the callback returns
`true` because it shows the error itself. With `owner` (the page or dialog the callback works on) the
callback is not called once the owner is destroyed (replies can take up to
10 s); a callback that throws is logged and doesn't stop event delivery.
`true` instead of an owner (quiet) never emits `Api.failed`, for callers that
report every error themselves (one summary for many requests, itself sent
with `Api.failed(summary)`, even once the page is gone, so that Main shows
it as plain text, once).
`app.*` commands are the GUI bridge's (`src/bridge/backend.rs`), the others
the core's; the bridge runs its async commands with `Core::spawn_job`, like
the core. `Api.query(source, params)` returns the rows of a memory source (`nodes`,
`rules`, `firewall`) at once; database sources (and `rules` with `sort:
"lastHit"`, whose hits are stored events) are never read on the GUI thread:
use a `SentryListModel`, or `Api.request("query", {source, params}, cb)`.

| Method | Arguments | Result |
| --- | --- | --- |
| `app.info` | | `{version, args: {socket, settings, background, selftest, screenshots}, warnings: [{title, body}], trayAvailable}` (`warnings`: problems found at startup, e.g. an unreadable settings file moved to `settings.json.bak`; `trayAvailable`: Sentry's icon is in a system tray, `null` while the tray starts, then followed by `ui {action: "tray"}` events; `stateUrl`: the `file://` URL of the window state file, `sentry-uistaterc` in `$XDG_STATE_HOME` or next to the `--settings` file) |
| `query` | `{source, params}` | rows (see Query sources). Memory sources (`nodes`, `rules`, `firewall`) answer at once; database sources, and `rules` with `sort: "lastHit"`, run as an async job on a blocking thread (`api::is_memory_source(source, params)` tells which) |
| `app.activationToken` | `{token}` | sets the XDG activation token the next window activation uses (Wayland), see `ui` events |
| `app.testNotification` | `{summary?, body?}` | async; shows a desktop notification whatever the notification settings (Settings, Notifications, Send Test Notification), and fails with the reason when no notification server shows it |
| `app.attentionSeen` | | `null`; the user saw the window (Main calls it when the window becomes active): clears the tray's attention state (an automatic answer was given) and publishes `ui {action: "seen"}` |
| `app.autostart` | `{enable?}` | whether Sentry starts at login (its XDG autostart entry); with `enable`, writes (or removes) the user's entry first, and returns the new state |
| `status` | | `{address, listening, error, serverBusy, dbFile, dbError, nodes, onlineNodes, pendingPrompts, connections, dropped, accepted, ruleHits, ruleMisses, storedEvents, rules}` (also live as `Api.status`, computed off the GUI thread and updated before the events that change it are delivered; `Api.serverError` is `error` while not listening; `serverBusy`, `Api.serverBusy`: that error is another program, or user, holding the address). `dbFile` is the database file in use (`""` in memory), `dbError` why the configured one could not be opened (events are then kept in memory) |
| `settings.get` / `settings.set` | settings object | see `Settings` below. `settings.set` opens a new database file first and fails without saving anything if it can't (it also retries when `dbError` is set). It restarts the server only when the address, TLS files/mode or `maxMessageMiB` change. |
| `settings.addressPresets` | | local socket addresses to suggest for `server.address`: `unix:///tmp/sentry-ui.sock`, then `sentry-ui.sock` in the user's runtime directory (`/run/user/UID`, which only the user can write to) when it exists |
| `settings.validate` | settings object | `{settings, errors, warnings, missedPrompt}`: messages keyed by field (e.g. `server.address`) |
| `prompt.current` | | the prompt to show or `null` (see Prompt) |
| `prompt.pause` | `{id}` | stops the countdown (user interacting) |
| `prompt.preview` | answer | `{rule, summary}` (`summary` made display-safe); the answer is kept for the timeout |
| `prompt.answer` | answer | the rule sent to the daemon; when the daemon stopped waiting, an error and a `warning` event |
| `node.get` | `{node}` | node object (see `nodes` rows) |
| `node.setConfig` | `{node \| all:true, config}` | async; CHANGE_CONFIG with the daemon JSON config (keys kept in their order). A node's `config` and `logLevel` change once its daemon accepted it |
| `node.interception` | `{node \| all:true, enable}` | async; ENABLE/DISABLE_INTERCEPTION (pause). A node's `interception` changes once its daemon applied it. For a change of every online node (`all:true`, or every online node listed), the remembered state (`ui.interceptionEnabled`, with `ui.persistInterception`; a `settings` event follows) follows the nodes': paused once every online node is (never if one refused), resumed as soon as one daemon resumed. A single node's switch is not remembered |
| `node.forget` | `{node}` | removes an offline node from the list, with its rules (stored events are kept); an error for a connected node. It comes back when it connects again |
| `rules.get` | `{node, name}` | rule |
| `rules.exists` | `{node, name}` | `true` if the node has that rule (exact name; no error for an unknown node) |
| `rules.validate` | `{rule}` | `{valid, error?}`: the checks of `rules.save`, without sending |
| `rules.save` | `{node \| all:true, rule, oldName?}` | async; CHANGE_RULE (+ DELETE_RULE of `oldName` when renamed). Validated first. Listed once the daemon accepted it |
| `rules.enable` | `{node, name, enabled}` | async; ENABLE_RULE / DISABLE_RULE |
| `rules.delete` | `{node, name}` | async; DELETE_RULE |
| `rules.duplicate` | `{node, names: [] \| name}` | async; `{names, name, errors}` (`name`: the first copy; `errors`: one line per rule that could not be copied: unknown, invalid or refused by the daemon); saves copies named `<base>-duplicated-N`, unique among the node's rules and the copies being sent (also by earlier calls still running). An error only when no copy was made |
| `rules.exportText` | `{node, names: []}` | text for the clipboard (JSON) |
| `rules.export` | `{dir, node?, names?}` | `{exported, dir, skipped}`; files `<dir>/<node-slug>/<rule>.json`, the node folder private (0700). `skipped` lists the rules that are not exported because their name cannot be a file name (it holds a `/`, or is too long): a node does not choose where the GUI writes |
| `rules.import` | `{dir, node? \| all}` | async; `{nodes, rules}`. The `*.json` files of `dir`, or of its only subfolder with some (the Export All layout; several: an error naming them). One CHANGE_RULE per node; when the daemon refuses some, each rule is sent again alone: the error names the refused ones, and only the accepted ones are listed |
| `rules.fromEvent` | `{event: events row, ...answer}` | `{rule, summary, answer, targets, ipTargets}`: the rule answering that connection's prompt would create (see Prompt); missing choices take the prompt defaults. The row's `process_args` is used as stored (the arguments joined by spaces, as the daemons match `process.command`) |
| `users.name` | `{uid}` | the user name on this host, or `null` |
| `users.list` | | `[{name, uid}]`: the users of this host (`/etc/passwd`), by uid |
| `net.interfaces` | | `[{name, addresses: []}]`: the network interfaces of this host |
| `fs.isDir` | `{path}` | whether `path` is a directory on this host |
| `now` | | the current time, in seconds since the Unix epoch (UTC) |
| `firewall.get` | `{node}` | the node's system firewall as JSON (system-fw.json keys) or `null` |
| `firewall.save` | `{node \| all:true, firewall}` | async; RELOAD_FW_RULES with the **complete** configuration. It becomes the node's (and a `firewall` event `{node}` is published) once its daemon accepted it: a refused configuration changes nothing |
| `firewall.setEnabled` | `{node, enable}` | async; RELOAD_FW_RULES with `Enabled` changed (accept policies restored first when disabling). Recorded step by step, as the daemon accepts each |
| `firewall.services` | | `[{name, port, proto, text}]`: the services of this host's `/etc/services` (or `/usr/etc/services`), read once (`text` like `ssh/22 (tcp)`), plus `wireguard/51820 (udp)`; `[]` when neither file can be read |
| `firewall.interfaces` | `{node}` | the names of this host's network interfaces when the node's daemon runs here (a unix socket, or one of this host's addresses), else `[]` (suggestions for `iifname`/`oifname`) |
| `task.start` | `{node, name, data}` | `{task}`; results arrive as `task` events |
| `task.stop` | `{node, task, name, data}` | async; TASK_STOP |
| `events.clear` | | async (the table may be large); deletes every event |
| `alerts.clear` | | |
| `events.summary` | `events` query params | async; `{count, oldest, newest}` of the matching events (`unixnano`s, 0 without events); counts them, so it is for one-off actions |
| `events.oldest` | `{node?}` | async; `unixnano` of the oldest stored event (of `node`), 0 without events (read on a blocking thread: with a node it can scan the table) |
| `events.delete` | `events` query params | async; `{deleted}`; deletes the matching events (all of them, not only a page) |
| `events.export` | `{path, source?, ...query params}` | async; `{rows, path}`. Writes every matching row of `source` (`events`, the default, or an aggregate) as CSV, without `limit`: a header, then the rows (times are local, `YYYY-MM-DD HH:MM:SS`). `addresses` add a `network` column, `users` of local nodes a `user` column. A new file is created 0600. Text that a spreadsheet would run as a formula (starting with `=`, `+`, `@`, a tab or CR, or with a `-` that is not a number and is followed by a non-letter or used with `(` or `|`) is prefixed with `'`. |
| `state.get` | | what the pages remember: an object, `{}` at first |
| `state.set` | `{key, value}` | remembers `value` under `key` (`null` forgets it), in `<settings name>.state.json` beside the settings file |
| `alerts.delete` | `{ids: []}` | |
| `alerts.export` | `{path, ids?}` | async; `{exported, path}`. Writes the alerts with these ids (every stored one without `ids`), newest first, to `path` (absolute) as CSV: a `time,node,type,priority,source,text` header, the protocol's names (`ERROR`, `HIGH`, `KERNEL EVENT`, ...) and the text without the `node:` header of remote nodes. A new file is created 0600. Text that a spreadsheet would run as a formula (starting with `=`, `+`, `@`, a tab or CR, or with a `-` that is not a number and is followed by a non-letter or used with `(` or `|`) is prefixed with `'`. |

### Rules (JSON)

```json
{"created": 1760000000, "name": "allow-always-simple-usr-bin-curl", "description": "",
 "enabled": true, "precedence": false, "nolog": false, "action": "allow",
 "duration": "always",
 "operator": {"type": "simple", "operand": "process.path", "data": "/usr/bin/curl",
              "sensitive": false, "list": []}}
```

- Missing fields take their protobuf defaults (exports leave out false
  booleans): a rule without `enabled` is disabled.
- Actions: `allow`, `deny`, `reject`.
- Durations: `30s`, `5m`, `15m`, `30m`, `1h`, `12h`, `until restart`, `always`,
  or any Go duration the daemons accept (`1h30m`, `1.5h`, `90s`). Not `once`:
  that is the answer to a prompt, for that connection only, and sentryd
  refuses a rule saved with it.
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
| `alerts` | `text, type, limit` | `id, time, node, type, action, priority, what, body` (newest first; `text` matches the body or the node, `type` is 0 error, 1 warning, 2 information) |
| `nodes` | | `addr, local, name, version, daemonVersion, online, lastSeen, logLevel, interception, firewallEnabled, firewallVersion, firewallType, rules, uptime, connections, dropped, accepted, ignored, dnsResponses, ruleHits, ruleMisses, config` |
| `rules` | `node, text, sort` | rule fields + `node, summary`; with `sort: "lastHit"` also `hits, lastHit` (`unixnano` of the last stored event, 0 if none), read from the database (in the background, like a database source) |
| `firewall` | `node` | `group, chainIndex, ruleIndex, chain, table, family, hook, policy, uuid, enabled, description, expressions, target, targetParameters` (`expressions` is nft-like text with the operators, e.g. `iifname != lo tcp dport != 22`) |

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
  word is a condition: `dst_port>1024`,
  `uid=1000`, `conn.dstport>123 AND conn.dstport<1024`, `pid=42 OR pid=43`.
  Keys: the `conn.*` keys (`conn.dsthost`, `conn.dstport`,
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
network (AS) name, when a pyasn database is installed:
`ipasn_db.dat.gz` (pyasn IPASN format, gzipped or not) and `asnames.json`,
looked up in the settings folder, then in python3-pyasn's `/usr/lib/python3/dist-packages/data/`. It loads in the
background on first use; the views refresh (an `events` event) when it is
ready.

In QML, prefer the live model to calling `query` yourself:

```qml
SentryListModel { id: events; source: "events"; params: JSON.stringify({ limit: 500 }) }
ListView { model: events; delegate: ItemDelegate { required property var row; text: row.process } }
```

It refreshes itself (debounced) when the core reports changes relevant to its
source. Set `live: false` to freeze it (a refresh already scheduled is then
dropped), and call `refresh()` to reload by hand. `count`, `error` and
`loading` are properties; `get(i)` returns row `i`.

Database sources (`events`, `alerts` and the statistics) are queried on a
blocking thread: their rows arrive later, with `modelReset`. `loading` is true
until the first rows of the current source are in (hide "empty" placeholders
meanwhile); after a `params` change the previous rows stay until the new ones
arrive. Setting `source` and `params` together queries once, a refresh asked
while a query runs is done once after it, and a result identical to the rows
shown doesn't reset the model. Live refreshes of statistics come at most every
3 s, and a slow query waits twice its duration before the next live one.
Memory sources (`nodes`, `rules`, `firewall`) are read at once, except `rules`
sorted by `lastHit`, read in the background like a database source (live
refreshes for rule changes are not throttled; RulesPage reloads the hits at
most every 3 s while events arrive, and only while it is shown). An empty
`source` empties the model.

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
| `warning` | `{title, body}` (e.g. version mismatch, a daemon message above `maxMessageMiB`) |
| `server-error` | `{address, error, busy}`: the server can't listen (`busy`: another program, or user, holds the address; published when the error changes; it retries every 5 s). The window is shown, even when started hidden |
| `task` | `{task, node, code, data}`: a task result; `code` 1 is an error, `data` is JSON |
| `result` | `{token, ok, result \| error}`: completion of an async command (handled by `Api.request`) |
| `reply` | `{node, id, action, code, data}`: a daemon's reply to a notification the core sent it (`id` the notification's, `action` its type, `code` 0 ok or 1 error, `data` the daemon's text); `Api.request` already gives each command's outcome |
| `settings` | `null` |
| `ui` | `{action: "show" \| "toggle" \| "prompt" \| "quit" \| "page", page?, props?, token?}` from the tray, notifications, a second launch and signals (`props` are given to the page, e.g. `SettingsPage {initialCategory: "server"}`; `prompt` brings the waiting question to the front; `token` is an XDG activation token for `app.activationToken`). `{action: "tray", available}` when the system tray appears or goes away; `{action: "seen"}` when the tray's attention state was cleared (`app.attentionSeen`) |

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
{id, action, duration, target, checkDstIp, dstIpTarget, checkDstPort, dstPortRange, checkProtocol, checkUid, checkSum}
```

`dstPortRange` (`first-last`, e.g. `19300-19305`) makes the port condition
`dest.port` in that range (type `range`). It must hold the connection's
port and others: anything else gives the port alone.

`checkProtocol` adds the connection's protocol over IPv4 and IPv6: the
daemons name it after the IP version (`udp`, `udp6`), and the condition is
`protocol` matching `^(udp|udp6)$`.

A rule matches no more than the user chose:

- "from this command line" also requires the executable: a program chooses
  its command line, any can show another's.
- An AppImage's rule also requires the user (its mount point is in `/tmp`,
  where any user can make one of that name), and its regexp the program's
  name after a `/` (`.../evil-firefox` is not `firefox`).

Conditions that would add nothing are left out (one
repeating the main target, the port of a port-less connection, an unknown
checksum), a target with nothing to match falls back to the port, and an
unidentified process (pid 0) has no "from this PID" target. The countdown is
`timeout` seconds (0 = none). When it expires, or at the `deadline`, the
core answers with the default action and the choices last sent to
`prompt.preview` (what the window shows), or `defaults` when none were.

### Settings

```
{server: {address, authType, caCert, serverCert, serverKey, nodeTimeoutSecs, maxMessageMiB},
 prompt: {timeoutSecs, defaultAction, defaultDuration, defaultTarget, position, disablePopups,
          showAdvanced, advancedDstIp, advancedDstPort, advancedProtocol, advancedUid, advancedChecksum},
 db:     {file, maxDays, maxRows},
 ui:     {notifications, notifyAlerts, notifyMissedPrompts, missedPromptTemplate, notifyNodes,
          closeToTray, startHidden, persistInterception, interceptionEnabled, refreshSecs}}
```

`defaultTarget` is one of `process_path, process_args, dst_port, dst_ip, user_id, process_id`.

`server.address` is `unix:///path` (also `unix:/path`), `unix-abstract:name`
(also `unix:@name`), `IP:port`, `[IPv6]:port`, `:port` or
`host:port` (resolved when the server starts; it listens on every address
resolved, e.g. 127.0.0.1 and ::1 for localhost). The server error says
whether another program holds the address (`busy`). `--socket` overrides it for
one run without being saved (`Core::set_address_override`). A unix socket
is created with mode 0600, and only root and the GUI's user may connect to
unix and abstract sockets (peer credentials). A path that exists and is not
a socket is never deleted. TLS (`authType` `tls-simple` / `tls-mutual`)
applies to every address, unix sockets included (sentryd then
expects a certificate valid for `localhost`). `maxMessageMiB` (4, 8, 16 or
32; default 16) is the largest message accepted from daemons, compressed
(gzip) messages being measured once inflated; HTTP/2
keepalive pings idle daemons every 5 s and drops them after 20 s without an
answer. The events database file is created 0600, in directories created
0700.

`db.maxDays` and `db.maxRows` are applied every minute. Both also limit the
alerts, and at most 10,000 alerts are kept (`db::MAX_ALERTS`) even without
a size limit: daemons can send many (kernel events, task errors).

## Desktop integration (`src/integration.rs`)

- **Tray** (StatusNotifierItem, ksni): started even when no tray is there
  yet (at login); `trayAvailable` follows it. While the main window is
  hidden and no tray shows Sentry's icon for 10 s, the window is shown
  (unless started with `--background`), and closing it quits instead of
  hiding. Click and middle click toggle the window; the attention icon
  differs per reason (error, question waiting, automatic answer). A
  refused interception switch is reported by a desktop notification.
- **Notifications** (org.freedesktop.Notifications over zbus): bodies are
  escaped when the server renders markup. `app.testNotification` sends one
  from the settings, reporting a missing notification server. Their actions open the window,
  the Alerts page (alerts) or the server settings, with the activation
  token the server sends, so the window can come to the front on Wayland.
  An automatic answer sets the tray's attention state even when
  notifications are off.
- **Single instance:** the instance is the process holding a lock
  (`flock`) on `sentry-ui.instance.lock`, beside the socket
  `$XDG_RUNTIME_DIR/sentry-ui.instance` (without XDG_RUNTIME_DIR, in
  `/tmp/sentry-ui-UID`, which must be a private directory of ours). The
  lock goes with the process, so a socket left by a crash is nobody's, and
  two starts a moment apart cannot both run. A second launch writes
  `show [TOKEN]` to the socket, passing on its `XDG_ACTIVATION_TOKEN` /
  `DESKTOP_STARTUP_ID`, and exits; when the instance holds the lock but
  does not take the request within 3 s, it exits with status 1 rather than
  run beside it.
- **Text from daemons and processes** (paths, command lines, hosts, rule
  and node names, errors) is shown as it is, never as markup: labels are
  `PlainLabel` / `PlainHeading` / `PlainSelectableLabel`, controls without
  a text format take `Format.plain(text)`, and notifications go through
  `Main.notify()`. The few labels that render markup on purpose state their
  format and escape their values. Behind that, the QML engine has no
  network access (`cpp/app.cpp`): a remote image or font is never fetched.
  `src/qml_sources.rs` checks these rules on every QML file in `cargo test`.
- **Buttons with a content item of their own** (the column titles of the
  events and sockets pages, "questions waiting" in the sidebar) have no
  `text`: the Plasma style (`org.kde.desktop`) draws a button's text itself,
  in its background, so the text would be there twice, one copy over the
  other. The content item takes it from another property, and
  `Accessible.name` says it. The same check file enforces this. In CI, only
  the Arch Linux and Fedora jobs have that style, and they take no
  screenshots: run the self-test with `XDG_CURRENT_DESKTOP=KDE` and look at
  the screenshots after a change to such a control.
- **Autostart:** `~/.config/autostart/io.github.nsptfr.sentry-ui.desktop`
  starts `sentry-ui` (or the quoted path of this executable when PATH finds
  another one) without `--background`: "Start hidden in the tray" decides.
  A system entry in `$XDG_CONFIG_DIRS/autostart` counts as enabled, and is
  turned off by a user entry with `Hidden=true`.
- **Command line:** Qt's standard options (`-session ID`, `-platform`,
  `-style`, `-reverse`, ...) are left to QApplication, so X11 session
  restore can start Sentry.
- **Signals:** SIGTERM, SIGINT and SIGHUP quit cleanly, also when they
  arrive before QML listens. A second signal, or a quit taking more than
  3 s, ends the process at once.

## Translations

The GUI's texts are written in English and translated into Dutch, French,
German, Italian, Portuguese (Portugal's) and Spanish. The catalogue of each
language is `crates/sentry-ui/i18n/sentry-ui_<language>.ts` (Qt Linguist's
format). `build.rs` compiles it into Qt's binary form, byte for byte as
`lrelease` would (`src/i18n/catalog.rs`, whose test compares with
`lrelease`'s output), and the program carries it: building needs no Qt
tool. At start (`i18n::init()`, then `cpp/app.cpp`), the GUI takes the
first of the system's languages (`LANGUAGE`, else `LC_ALL`, `LC_MESSAGES`
or `LANG`, as `QLocale::system().uiLanguages()` lists them) that has a
catalogue (of that language, else of that language in another country:
`pt_PT` for `pt_BR`), unless English comes first, and loads Qt's own
catalogue for that language too (the texts of its standard buttons and
dialogs, when the distribution installs them; where Qt has none of its
buttons for that country, as for Portugal, that of another country of the
language supplements it: Brazil's "Cancelar", "Fechar"). Kirigami loads
its own, a moment after the window's texts are set: the QML's texts are
translated again when a catalogue comes (`Retranslator`).

- **QML:** `qsTr()`; its context is the file's name (`RulesPage`).
- **Rust** (the tray, the desktop notifications, the startup warnings):
  `tr!("Quit")`, `tr!("Node %1 disconnected", node)` and
  `trn!("%n node(s) connected", n)` (`src/i18n/mod.rs`); their context is
  the Rust file's name (`integration`). They translate before Qt starts,
  from any thread.
- **The test** `i18n::tests::catalogues_translate_every_text` reads the
  texts of `qml/` and `src/` and fails on a text a catalogue does not
  translate (or marks `unfinished`), on one it translates with other
  placeholders (`%1`…`%9`, `%n`), keyboard mnemonics (`&`) or markup, and on
  one the sources no longer have. A text added or changed in the sources so
  needs its translation in the same change: add a `<message>` to the
  `<context>` of its file, the text in `<source>` (XML-escaped), the
  disambiguation in `<comment>`, the translation in `<translation>`, or for
  a count `numerus="yes"` and one `<numerusform>` per plural form (French:
  for 0 and 1, then for the rest; Dutch, German, Italian, Portuguese of
  Portugal and Spanish: for 1, then for the rest, 0 included). Qt's plural rules
  can depend on the country: `language="pt_PT"`, not `pt` (Brazil's).
  Each catalogue has every text (the test checks it).
- **lupdate and Qt Linguist** can maintain the catalogue:
  `lupdate qml -extensions qml -locations none -ts i18n/sentry-ui_*.ts`
  (from `crates/sentry-ui`) adds the new QML texts as unfinished. It does
  not read Rust: it marks the Rust texts `vanished`. Put back their
  `<translation>` without `type="vanished"` before committing (the test
  reports them).
- **Another language:** add `i18n/sentry-ui_<language>.ts` with
  `language="<language>"` (e.g. `de`); its plural rules to
  `numerus_rules()` in `src/i18n/catalog.rs` (those of Qt's
  `numerus.cpp`); the language to `<languages>` in
  `data/desktop/io.github.nsptfr.sentry-ui.metainfo.xml`, with its summary
  and description; and its names to the desktop file. Those two use KDE's
  language codes (`pt` is Portugal's Portuguese, `pt_BR` Brazil's).
- The texts follow the conventions of KDE's translation teams. Dutch:
  "u", compounds in one word ("firewallregel"), quotes “…”,
  "Instellen…". French:
  sentence case, a non-breaking space before `:`, `;`, `?`, `!` and inside
  « ». German: "Sie", quotes „…“, a space before the `…` of an action that
  opens a dialog ("Einrichten …"). Italian: "tu", the imperative for
  actions ("Configura…"), quotes «…». Portuguese: Portugal's
  ("ficheiro", "ecrã"), the infinitive for actions ("Configurar…"),
  quotes «…». Spanish: "usted", `¿` and `¡`,
  quotes «…», no space before the `…` ("Configurar…").
- The messages the core and the daemons send (errors, alerts, the
  notification of an automatic answer and its default text) stay in
  English.

## QML conventions

- `import org.sentry.ui` gives:
  - `Backend` (raw bridge; prefer `Api`)
  - `Api`, `Format` (shared helpers: `bytes, duration, basename, destination, actionColor, actionIcon, actions, durations, durationText, indexOfValue`)
  - `SentryListModel`
- Pages are `Kirigami.ScrollablePage`/`Kirigami.Page` files in `qml/pages`. `Main.qml` creates them with `root.showPage(file, props)` (replaces the stack) and `root.pushPage(file, props)` (a sub page after the current one); call those through `applicationWindow()`. Every page the page row removes (Back then another push, pops, `showPage`) is destroyed, so its models and handlers stop. The drawer, the tray and notifications use `root.openPage(file, props)`: on the current page it only closes the sub pages and calls the page's `reopen(props)` if it has one (e.g. `SettingsPage` shows `props.initialCategory`), keeping its state.
- A page with unsaved changes exposes `dirty: true` and `apply()` (returns whether it saved). While one is in the stack, `showPage`, quitting from the drawer or Ctrl+Q, and closing the window (when it quits) ask first: Apply, Discard or Cancel (`root.confirmLeave(proceed)`).
- Pages that refresh live stop while not shown: check `page.visible`, the window's `visible` and that it is not minimized (e.g. `EventsPage.shown`).
- The window's size, maximized state and drawer page are saved in the window state file (`app.info` `stateUrl`) and restored at start (not in `--selftest`).
- Dialogs are `Kirigami.Dialog`/`Kirigami.PromptDialog` files in `qml/dialogs`, instantiated by the page that uses them.
- **Self-test contract:** `Main.qml --selftest` shows every page. It shows EventsPage, RulesPage, NodesPage and FirewallPage again with `selftest: true`, and those pages must then open each of their dialog components (`qml/dialogs`, `qml/components`, e.g. in `Component.onCompleted`) so they get loaded too; inline `Kirigami.PromptDialog`s and Qt Quick Dialogs are checked when the page is created (their bindings are evaluated then) and need not be opened. Right after that RulesPage it shows `RulesPage {sortKey: "lastHit"}` (rules sorted by last match, read in the background). FirewallPage then asks its rule editor to cancel unsaved changes (`selftestStep("discard")`: the Discard Changes question), a new `FirewallPage {selftestCase: "delete"}` edits the first rule and deletes it from the editor (the question shows above the editor), `FirewallPage {selftestCase: "search"}` lists the rules matching `dport 22`, and `FirewallPage {selftestCase: "all"}` chooses "All nodes" and asks to deny inbound connections on all of them (with several nodes only). `AlertsPage {selftest: true}` selects its first alerts (the demo daemon posts some) and opens their menu, then the export file dialog is opened. It also pushes `ProcessDetailsPage {node, pid}`, `NetstatPage {node}`, `ResolvedPage {node}`, `DnsNamesPage {node}` and `DnsNamesPage {node, stateFilter: "blocked"}`, and calls `PromptWindow.showPrompt(PromptWindow.samplePrompt())`. Finally it shows the Notifications, Server, Database and Behavior (as without a system tray) categories of SettingsPage (`initialCategory`), changes a setting and leaves the page (the Apply/Discard question, then Discard), drills down twice from Statistics with Back in between and checks that the replaced page was destroyed, shows the About page, and brings the minimized window to the front. Any QML warning fails the run, and so does an error shown to the user (`Api.failed`: a passive notification). A page that goes through a sequence of its own (timers: the dialogs of EventsPage, the tabs of StatsPage) says so with `selftestBusy`: the window runs its next step once that sequence is over and what was being created in the background is there (waited for 2 s at most: live data keeps creating rows), and not before 150 ms, or 1.2 s with `--screenshots`. A run without screenshots so checks what a run with them does. One message is not counted, as it says nothing about the pages: Kirigami's `ActionToolBar.qml: Object or context destroyed during incubation`, about the first of the two headers it builds for a pushed page when a frame comes in between (`discardedToolBar()` in `cpp/app.cpp`).
- `desktopInfo.cursorScreen()` (context property, `cpp/desktopinfo.h`) gives `{name, x, y, width, height}`: the screen under the mouse pointer and its available area (without panels), in virtual desktop coordinates. The prompt opens there.
- Pages remember their filters with `state.get`/`state.set` (EventsPage
  under `events`: `limit, action, search, node, sort, desc, columns`;
  StatsPage under `stats`: `tab, limit, action, search, node, counters`; NetstatPage
  under `netstat`: `proto, family, state, sort, desc`; DnsNamesPage under
  `dnsNames`: `state, sort, desc`). Drill-down
  pages (opened with a `filterColumn`) don't, nor does any page in
  `--selftest` (the user's state is neither restored nor changed). An
  EventsPage opened with a `nodeFilter` (a node card's "Show Events")
  shows that node.
- `ProcessDetailsPage {node, pid, expectedPath?, pids?}`: with `expectedPath` (the
  executable of an event), a warning says when the PID now belongs to
  another program. `pids` (`[{node, pid}]`, e.g. the processes of an
  application's events, from EventsPage's "Process Details" action) adds a
  list to switch the process monitored. The open files and environment
  lists are updated in place; the memory maps, stack and status texts are
  only laid out while their tab is shown.
- Use `qsTr()` for every user-visible string, with a literal text (the catalogues are made from the sources: see [Translations](#translations)). Counts go through `%n`: `qsTr("%n rule(s)", "", n)` reads "1 rule" / "2 rules" (cpp/app.cpp installs an English plural translator for `(s)`; the catalogue of the user's language takes precedence). Values go through `%1`…`%9` and `.arg()`, never by gluing pieces of sentences or units together (`qsTr("%1s", "a duration in seconds").arg(s)`, not `s + "s"`): word order and units differ between languages. A text that needs another translation in another place gets a disambiguation, its second argument (`qsTr("Disabled", "a rule")`: a rule is feminine in French). Format other numbers with `Number(n).toLocaleString(Qt.locale(), "f", decimals)`.
- Use Kirigami units (`Kirigami.Units.*`) and theme colors (`Kirigami.Theme.*`), never hard-coded pixels or colors. Secondary text (hints, times, details) is `textColor` with `opacity: 0.7` (0.9 on selected rows), not `disabledTextColor`, which is for disabled controls and unreadable on a selection.
- Lists that refresh live while the user works in them (e.g. AlertsPage) merge the new rows by key (insert, remove, update in place) instead of rewriting rows by index, and keep the current row and the Shift-selection anchor by key, so that new rows don't move the focus or the content under the reader.
- Follow the KDE HIG: header actions on pages, `Kirigami.FormLayout` for forms, `Kirigami.PlaceholderMessage` for empty views, `Kirigami.InlineMessage` for errors, `showPassiveNotification` for transient results (never several at once: Kirigami fails on a 4th one that arrives before the first is laid out; Main shows identical errors and warnings once, and sums up missed questions).
