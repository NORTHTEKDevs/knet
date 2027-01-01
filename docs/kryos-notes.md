# Writing Kryos for knet

knet is built with Kryos 1.4.1 and a changed runtime (`runtime/`). These are the things that catch a
contributor. The language reference is in the Kryos repository: https://github.com/NORTHTEKDevs/kryos-lang

## Names

- All modules share one flat namespace, for functions and for module-level names. Two modules with the same
  constant do not build (E0205). Start every name with the module's prefix.
- Some words are reserved, among them `in`, `match`, `type`, `spawn`, `select`, `send`, `recv`, `shared` and
  `none`.
- A circular-dependency error among module-level values (E0102) goes by name: a function elsewhere named
  like a local inside such an initialiser can cause it.
- A function parameter cannot be assigned to.
- Modules may `use` each other in a circle.

## Strings and text

- `{` in a string literal starts an interpolation: `"v={x}"`. For a brace itself write `{{` or `\{`.
- `"\u{feff}"` is not an escape. Use `char_from(65279)`.
- `str` has no `index_of`; use `split`. `find` is not a builtin.
- `contains`, `trim`, `to_lower`, `replace` and `split` end the program on text that is not valid UTF-8.
  Check text from outside with `is_valid` from `std::utf8` first. `substr` cuts by bytes and can split a
  character.
- `s = s + x` in a loop is slow. Use a string builder or a raw buffer.
- `str_to_ptr` on a computed local string means the string is never freed. Pass it to a small function and
  take the pointer there, or use `cstr` from `std::ffi` on a `let` (never on a temporary like `a + b`).

## Errors end the program

- An uncaught `throw` or a panic (index out of range, integer overflow, division by zero) ends the whole
  process. Use `wrapping_add` and masks for numbers that wrap.
- `file_read` ends the program on a missing file and on a file that is not valid UTF-8. For files from
  outside, read bytes with `kryos_file_open`, `kryos_file_read` and `kryos_file_close`.
- `std::json` can end the program on bad input. Use `src/json.kry`.
- `println` ends a process whose output nobody reads any more. A process that may outlive its starter must
  not print.

## Threads and shared data

- `spawn f(a, b)` copies strings, arrays and structs. Threads share only numbers: pointers, handles and the
  block in `mem.kry`.
- `std::sync`'s `Mutex` does not work as a module-level value (the struct is copied). Use `lock_new`,
  `lock_take`, `lock_give`. A lock cannot be freed, so never make one per connection.
- `lock_take` is not fair: a thread that takes it again at once can starve the others.

## Module-level values and speed

- A module-level `let` with a literal costs as much as a local. One computed by a call is looked up by name
  through a table on every read (about 100 ns): copy it to a local before a loop.
- A module-level value cannot call an extern directly, only a function that has the capability.
- A call to a Kryos function costs about 14 ns. In hot loops read memory directly and copy runs with
  `kryos_mem_copy`.

## Capabilities

- `@capabilities(ffi, net)` goes on the line above the function. A caller needs what its callees need, up to
  `main`.
- Some errors about a missing capability name no file or line. `kryos check` on one file can report ones
  that the build of the project does not.

## Lists, numbers and control flow

- Lists are values: `push` returns the list (`out = push(out, x)`).
- A function with a return type needs a `return` after its last loop, also after `while true`.
- A line that begins with `-` continues the line before as a subtraction. The compiler warns.
- `if` is also an expression.
- In the quick build an `extern` that takes or returns `f64` gets or gives garbage; the optimised build is
  right. Pass the bits as a whole number (`gx_bits` in `gfx.kry`).

## Calling out

- An `extern` block may only name `kryos_*` runtime functions (E0508). Arguments are `i64` or `i32`. A new
  `kryos_` function needs no compiler change, only the runtime.
- Windows functions come from `std::ffi` (`open`, `sym`, `call0` to `call6`), with `kryos_ffi_calln` for
  more arguments. A 32-bit result leaves junk in the upper half: mask with `& 4294967295`.
- What Windows calls back (window procedures, service control) must be written in Rust, in the runtime.
- Load DLLs that are not part of the core of Windows with `LoadLibraryExW(name, 0, 0x800)`, not `open`,
  which looks in the program's folder first. This matters for anything that runs with more rights.
- The `linux/` server is a static musl program: `open` gives 0 there.

## What the changed runtime adds

All arguments and results are `i64`. An address is 16 bytes. A pointer of 0 means "not given". TCP, TLS and
UDP handles are separate number spaces. `test/natives/src/main.kry` declares and calls the memory, address,
socket, TLS, UDP, HMAC and message functions; copy the `extern` lines from there. For the others, copy them
from the module in `src/` that uses them.

| Group | Functions (`kryos_` in front) |
| --- | --- |
| memory | `mem_copy`, `mem_zero`, `mem_add64`, `mem_cas64` (atomic), `inet_sum` |
| Windows calls | `ffi_calln`, `ffi_last_error` |
| names and addresses | `net_resolve`, `net_parse_ip`, `net_ip_text` |
| TCP | `tcp_connect_addr`, `tcp_listen_addr`, `tcp_names`, `tcp_recv_within`, `tcp_finish`, `tcp_tune` |
| TLS | `tls_identity`, `tls_fingerprint`, `tls_connect_pin` (TLS 1.3, one certificate), `tls_wrap`, `tls_server_config13`, `tls_accept_within`, `tls_recv_within`, `tls_finish`, `tls_tune` |
| UDP | `udp_open`, `udp_send`, `udp_recv`, `udp_close` |
| secrets | `hmac_sha256_raw` |
| messages | `msgwin_open`, `msgwin_next` (tray, sleep, shutdown) |
| window, service | `win_*`, `service_*` |
| WireGuard, OpenVPN | `wg_*`, `tlsmem_*`, `aead_*`, `cbc_*`, `ctr_*`, `mac_*`, `key_free`, `prf_tls1` |

Threads and memory also no longer grow without end, and a socket can be read and written at the same time.
