# Calling the modules

What a caller must know besides the names and arguments, which are in the source. The comment at the top of
each file says what the module does. When the source and this page differ, the source is right.

Related pages: [architecture.md](architecture.md), [kryos-notes.md](kryos-notes.md).

## Runtime calls

- `recv_within`: 0 the other end is done, -1 failed or closed by you from another thread, -2 time is up.
  `ms` 0 means no limit.
- `udp_recv` loses a datagram larger than the room given: use 65,535 bytes.
- `tls_wrap` and `tls_accept_within` use up the TCP handle even when they fail.
- An address is 16 raw bytes. IPv4 is `::ffff:a.b.c.d`.
- A 32 KB copy buffer was faster than 128 KB.

## addr, wire, exit

- `wire_welcome_read(buf, prefix_out, public4_out)` gives `(flags, bits)`. `flags` is -1 and nothing is
  written when the welcome cannot be used.
- `wire_request_read` gives kind 0 for a bad request, also an invalid host or TCP to port 0. UDP and echo
  need an empty host.
- `wire_hello_read` always copies the token; the server checks that the version is 2.
- Capabilities: `addr_*`, `host_*` and `wire_*` (not `pair_*`) need `ffi`. `pair_*` and `exit_*` need `ffi`
  and `crypto`. Importing `exit` runs an initialiser that needs both.
- `exit_next_change(now)` is seconds until the next change, or 0. Timer windows are aligned to Unix time, so
  the first can be shorter.
- `exit_set` with a missing prefix or a length outside 32 to 120 means the server's own address. An unknown
  choice means `site`.
- With a prefix of 112 to 120 there are too few bits for the rule "own part 65536 or more", so it is 2 or
  more.
- When all 200 rows of `exit` are full, the oldest row without connections goes.
- `addr_public` is strict: it refuses everything outside 2000::/3 and several ranges inside it. It does not
  know the server's own addresses; the server checks those.
- `host_valid` accepts `_`, a trailing dot and bracketed IPv6. It refuses a leading `-` or `.`, non-ASCII,
  and names whose last label is a number.
- `host_site` uses a short list of two-part endings. Endings not in it are cut to two labels, so unrelated
  sites can share one generated address.

## pool and flow

- `pool_request(kind, exit, family, host, port, local_out)` gives `(status, handle)`. The status is that of
  the server protocol, or 8 when the tunnel is down. With 0 the TLS handle is the caller's.
- `pool_ping(limit_ms)` is the round trip in ms, -1 without an answer.
- `flow_open` asks the rules, opens the way and counts the connection. `flow_run` copies both ways, closes
  both and ends the row. Call it also for a flow that is not open: it then only closes your handle.
- To close everything use `flow_end_all`. Connections beyond the 2,048 rows of the live table are not in it.

## rules and dns

- Callers need `ffi`; `trackers_load` also `fs:read`.
- `rule_add` gives -1 when there are 512 rules and 0 for a bad kind, action or match. The same match keeps
  its id.
- `trackers_load` gives -1 (unreadable, over 32 MB or over 786,432 names) or 0 (no names). The old list
  stays in both cases.
- `rule_decide` does not call `rule_seen`; the caller does.
- Type 0 from `dns_question` means invalid. Names come back in lower case.
- `dns_query`'s id is a counter. Overwrite bytes 0 and 1 before sending it over plain UDP.
- `dns_blocked`, `dns_failed` and `dns_only6` give 0 when they cannot answer. Their out buffer needs 300
  bytes.
- The cache does not check the client's UDP size limit: a caller answering over UDP truncates itself.

## stats

- `stats_open` gives a handle (or -1). `ConnRow.id` is a different number: send only the id to the window.
  `stats_moved` takes only the handle; anything else is counted in the totals only.
- `stats_socket(row, kind, handle)` gives false when you must close the handle now (a close was asked for,
  the connection ended, or it has 4 handles).
- `stats_take_sockets(row, out)` needs 64 bytes and gives the handles only once.
- Call `stats_end` once for every `stats_open`, also when it gave -1.
- `stats_row(i, recent)` ends at id 0. Open rows are in no order; recent ones are newest first. A row that
  ends during a walk can be missed or seen twice.
- `stats_history(up, down)` needs 2,400 bytes each. `stats_tick(now)` takes seconds.
- Text is cut at a character boundary: event 200 bytes, program 128, host 253.

## win, json, http

- Registry keys are paths under HKCU. `win_reg_delete_tree` only takes keys starting `Software\knet`.
- `win_start` and friends open no window; close the handle with `win_close`. A handle of 0 means it failed.
- `win_run_admin(path, args)` gives a handle, 0 when the user said no, -1 when Windows could not start it.
- `win_ask` has fixed Yes and No buttons, so the text says what each does.
- `win_proxy_read(key)` gives the setting to save; `""` as key means the real setting.
- `win_pid_facts(pid)` gives the Windows session of a process and when it started (0 for Windows' services);
  (-2, 0) when the process is gone or not in Windows' list; (-1, 0) when Windows cannot be asked. The start
  is 0 when only the session could be found out. With an ordinary user's rights Windows' own processes
  cannot be opened, and it reads the list of all processes instead: a few milliseconds, so ask once for a
  connection. `win_pid_session(pid)` gives the session alone.
- `win_peer_owner(fd)` gives the process that made the socket at the other end of a loopback connection,
  and when; `win_peer_pid(fd)` the id alone, 0 when it is not known. That process may have ended: Windows
  keeps it, and its id, while the connection lives. Underneath, `win_tcp_owner(local, port, remote, peer)`
  looks a connection up by both ends, addresses as 16 bytes (0 for any): (0, 0) when there is no such
  connection, (-1, 0) when the table cannot be read. Ask with the addresses wherever the answer decides who
  may do something: two port numbers can be had a second time at another address of the PC.
  `win_port_pid(port, peer)` goes by the numbers alone and only names the program of a flow. `win_now()` is
  the time in the same count.
- `win_pid_service(pid)` says whether a process holds a running service of Windows (1, 0, or -1 when the
  Service Control Manager cannot be asked); `win_pid_mine(pid)` whether Windows says it runs under our own
  account (1 or 0; for Windows' own processes an ordinary user is told no account, so 0). Each reads a
  whole list: ask for a connection, not for a packet.
- Every Windows function `win.kry` looks up has a numbered slot of its own (`win_fn`, `win_k`, `win_a`,
  `win_user`). Take a free number for a new one; `test/win/run.py` fails when two share a slot.
- JSON writer: `json_new`, then `json_obj`, `json_kstr` and so on, then `json_take` (which frees). Reader:
  `d = json_read(text)`, 0 means refused; root node 0; `json_done(d)` when finished.
- `http_open` gives 0 when it cannot listen. The handler is
  `fn(req: i64, out: i64) -> i64`: write JSON into `out` and return the status. It runs on the connection's
  thread, so requests run side by side and shared state needs locks. A throw becomes a 500; a panic ends the
  process.
- `http` answers `/api/hello` and `/api/wake` itself. The handler's capabilities are not hidden: the caller
  of `http_run` needs them.

## Helper, link and the parts around them

- Every word to the helper gets exactly one `done [sentence]`. A change that cannot be made sends only that.
- `link_up(addrs, count, port, kill, lan, quic, trial)` gives "" or a sentence. A count of 0 means this PC
  is the way out. Calling it again changes things in place.
- `link_ask` returns at once. After "refused", `link_ask_says` is "" when the user said no.
- `link_trial` is seconds left, 0 none, -1 it ran out.
- Call `link_dns_set` again after every change of server, choice or welcome.
- `around_source(dest, out16)` is false when there is no way; true with zeros means bind nothing.
- `server_direct_set` is called before `server_main` and on every change. The practice server must run
  direct whenever the knet adapter carries the PC.
- Call `core_changed` after every change of settings, servers or rules.
- `up` is refused for a server on loopback, and without the path of the main program.
- An update does not ask the old helper to leave first: it keeps blocking until the new one has its block up.
- `guard_*` and `netcfg` changes only print in a dry run (`net_dry`).

## far, way

- One `far` state belongs to one thread at a time. See the comment at the top of `far.kry` for the order of
  calls.
- One tunnel at a time. `way_start(kind, file text, user, password, names)` ends the old one first and gives
  "" or a sentence. `way_state` is `(0 none, 1 starting, 2 up, 3 no answer, 4 failed, sentence)`.

## wg and ovpn

Both need their Rust file in the runtime (`runtime/src/wg.rs`, `runtime/src/ovpn.rs`). Neither has sockets or a
clock: time and packets come in, packets go out into your memory. A state is not thread safe.

- WireGuard: `conf = wg_conf_read(ptr, n)`; `conf.error` is a sentence or "". `s = wg_new(conf)` (0:
  unusable keys), then `wg_conf_free`, later `wg_free`. Zero your own copy of the file text.
- `wg_from_adapter` and `wg_from_network`: a result above 0 is bytes to pass on. Call `wg_tick` until it
  gives 0 after either, and every 100 to 250 ms.
- `out` holds 2,048 bytes for `wg_from_adapter` and `wg_tick`, and at least the datagram's length for
  `wg_from_network`.
- WireGuard has no "failed" state: `wg_up` staying false says it. A handshake begun by the server is
  ignored. Only accept datagrams from the server's address.
- OpenVPN: `ovpn_conf_text`, `ovpn_new(conf, user, pass)`, `ovpn_start(o, tcp, now)`; call `ovpn_tick`
  until 0 after every call, and every 100 ms. Every `out` holds `OV_OUT` (4,096) bytes and buffers must not
  overlap.

## Tests

`test/app`, `test/e2e` and anything that writes the registry use `HKCU\Software\knet-test`. Set
`KNET_TEST_KEY` to keep two runs apart.
