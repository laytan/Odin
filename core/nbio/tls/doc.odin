// Package `nbio_tls` defines a backend-agnostic, non-blocking TLS transport interface
// layered over `nbio.TCP_Socket`, designed as a single unified `Provider` + `Connection`
// interface suitable for both client and future server TLS implementations, together with
// built-in providers:
//
// - `core_tls_provider` (default on all native platforms): backed by Odin's pure-Odin
//   `core:crypto/tls`. Zero external dependencies; delivers callbacks asynchronously via
//   `nbio.next_tick_poly`, though its underlying `core:crypto/tls` syscalls remain
//   blocking for now. Switch to `schannel_provider` (Windows) or
//   `vendor:openssl.nbio_tls_provider` when fully non-blocking TLS is required (such as
//   inside `core:http/server` handlers or high-concurrency HTTPS workloads).
// - `schannel_provider` (Windows only): fully non-blocking TLS backed by Windows' native
//   SSPI/SChannel stack driven over `nbio.send`/`nbio.recv`.
//
// Custom TLS backends (such as `vendor:openssl`, BearSSL, or WolfSSL) can be plugged in
// by implementing `Provider_VTable` and passing the resulting `Provider` to callers such
// as `core:http/client`. Backends that support kernel TLS TX offload (KTLS) may also
// implement the optional `sendfile` vtable procedure for zero-copy file transmission
// (returning `TLS_Error.Unsupported` when KTLS is inactive on a connection).
//
// Ownership, Concurrency, and Event-Loop Contract:
// - A `Provider` is safe to share concurrently across threads and connections once
//   created, and must outlive all `Connection` instances created from it.
// - A `Connection` is bound to a single thread / `nbio.Event_Loop` and must not be
//   accessed concurrently from multiple threads. A `Connection` may only be moved/copied
//   by value while completely idle (no in-flight operations, e.g. `http.connection_detach`).
// - All providers expect the calling thread to have an acquired `nbio` event loop and
//   `socket` to be associated with `nbio` (e.g. from `nbio.dial`, `nbio/dns.dial`,
//   `nbio.accept`, or `nbio.associate_socket`). Non-blocking providers
//   (`schannel_provider`, `vendor:openssl.nbio_tls_provider`) additionally require
//   `socket` to remain non-blocking.
// - On success, `connection_init` takes exclusive ownership of `socket`: `close` (and
//   `connection_destroy` if `close` was not called) closes `conn.socket` and clears it
//   to `{}`. Callers must not perform raw socket I/O on or close `socket` directly
//   after a successful `connection_init`.
// - After `connection_destroy` returns, providers retain no pointers to caller-provided
//   send/recv buffers or to the `Connection` struct itself.
// - All providers deliver callbacks asynchronously without re-entering user callbacks
//   synchronously.
//   Non-blocking providers additionally support full-duplex concurrent `recv` +
//   `send`/`sendfile` (at most one in-flight `recv` and one in-flight `send`/`sendfile`
//   per connection; higher layers such as HTTP own send queuing).
// - `send` copies the outer `[][]byte` slice descriptor internally so callers may pass
//   stack-allocated slice literals; the underlying byte buffers must remain valid until
//   the send callback fires.
// - `recv` distinguishes an authenticated TLS `close_notify` (`TLS_Error.Close_Notify`)
//   from an unauthenticated TCP EOF / truncation (`TLS_Error.Closed`). A `recv` timeout
//   is non-fatal when no ciphertext was lost; a `send` timeout/cancel mid-record marks
//   the TX stream unusable (`TLS_Error.Closed` on subsequent sends).
// - `sendfile` accepts `nbio.SEND_ENTIRE_FILE` (-1) and loops to transmit all requested
//   bytes (or until EOF, error, timeout, or cancel), matching `nbio.sendfile` and `send`.
package nbio_tls
